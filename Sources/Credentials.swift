import Foundation
import Security

import CryptoKit

// The form is transient. The raw password is never part of a saved credential.
enum LoginInput {
    case token(String)
    case account(String, String, ndw2:Bool = false)
}

// The NDW2 digest or NDW4 key is scoped to the router. Treat it as
// password-equivalent. It is never sent as-is, logged or written to a file.
enum LoginSecret: Codable {
    case token(String)
    case account(user: String, realm: String, digest: String)
    case ndw4(user: String, credential: String)

    private static func hex<D: Digest>(_ bytes: D) -> String {
        bytes.map { String(format:"%02x", $0) }.joined()
    }
    static func account(_ username:String, _ password:String, realm:String) throws -> Self {
        let user = username.trimmingCharacters(in:.whitespacesAndNewlines)
        guard !user.isEmpty, !password.isEmpty, !user.contains(":"), !realm.isEmpty,
              user.utf8.count <= 256, password.utf8.count <= 4096,
              user.rangeOfCharacter(from:.controlCharacters) == nil else {throw Problem.badAccount}
        return .account(user:user,realm:realm,
                        digest:hex(Insecure.MD5.hash(data:Data((user+":"+realm+":"+password).utf8))))
    }
    func response(realm:String, challenge:String) throws -> Data {
        guard case let .account(user, savedRealm, digest) = self, savedRealm == realm else {throw Problem.binding}
        let proof = Self.hex(SHA256.hash(data:Data((challenge+digest).utf8)))
        return try JSONEncoder().encode(["login":user, "password":proof])
    }
}

// Written only to a generic-password item in the local login keychain.
struct RouterAccess: Codable {
    let owner: UUID
    let origin: String
    let model: String
    let serverKey: Data
    let secret: LoginSecret
    var privatePath: PrivatePath? = nil
    var explicitNDW2: Bool? = nil  // Missing in existing Keychain entries.

    static func validate(_ input: String) throws -> String {
        let value = input.trimmingCharacters(in:.whitespacesAndNewlines)
        guard (1...4096).contains(value.utf8.count),
              value.utf8.allSatisfy({ (33...126).contains($0) }) else { throw Problem.badToken }
        return value
    }

    func matches(_ site: Site) -> Bool {
        owner == site.id && privatePath == site.privatePath && site.base == origin && origin.hasPrefix("https://")
            && Site.address(origin) == origin && !serverKey.isEmpty && !model.isEmpty
    }
}

// Use the local macOS login keychain. The ad-hoc app cannot rely on the Apple
// Developer access-group entitlements required by the data-protection keychain.
struct LoginKeychain: Sendable {
    private let service: String
    init(service: String = "local.domset.monitor.Keenetic.RCI.v1") {self.service = service}

    private func query(_ id: UUID) -> [String:Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: service,
         kSecAttrAccount as String: id.uuidString,
         kSecAttrSynchronizable as String: false]
    }
    private func requireSuccess(_ code: OSStatus) throws {
        if code == errSecInteractionNotAllowed || code == errSecUserCanceled || code == errSecAuthFailed {
            throw Problem.locked
        }
        guard code == errSecSuccess else { throw Problem.keychain }
    }
    func read(_ site: Site) throws -> RouterAccess {
        guard site.base.hasPrefix("https://") else { throw Problem.httpsRequired }
        var q = query(site.id)
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        q[kSecReturnData as String] = true
        var item: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &item)
        if status == errSecItemNotFound { throw Problem.missingToken }
        try requireSuccess(status)
        guard let data = item as? Data,
              let access = try? JSONDecoder().decode(RouterAccess.self,from:data),
              access.matches(site) else { throw Problem.binding }
        return access
    }
    func save(_ access: RouterAccess, for site: Site) throws {
        guard access.matches(site) else {throw Problem.binding}
        if case .token(let token) = access.secret { _ = try RouterAccess.validate(token) }
        let q = query(site.id)
        let changes: [String:Any] = [
            kSecValueData as String:try JSONEncoder().encode(access),
            kSecAttrLabel as String:"ДомСеть · Keenetic · " + site.id.uuidString.prefix(8)
        ]
        let status = SecItemAdd(q.merging(changes){_,value in value} as CFDictionary,nil)
        if status == errSecDuplicateItem {
            try requireSuccess(SecItemUpdate(q as CFDictionary,changes as CFDictionary))
        } else {try requireSuccess(status)}
    }
    func remove(_ id: UUID) throws {
        let status = SecItemDelete(query(id) as CFDictionary)
        if status != errSecItemNotFound { try requireSuccess(status) }
    }
}

// The original binding is stored separately so replacing the login never
// loses the restore point. No router credential is copied into this item.
struct AccessReceipts {
    static let cascades = AccessReceipts(service:"local.domset.monitor.cascade.v1")
    func rememberEndpoint(_ id:UUID, key:String, endpoint:String)throws->[String:String] {
        guard service==Self.cascades.service, key.count==64, !endpoint.isEmpty else {throw Problem.binding}
        var saved=try load(id)
        saved[key]=endpoint
        return try persist(id,saved)
    }
    private let service:String
    init(service:String = "local.domset.monitor.internet.v1") {self.service=service}
    private func query(_ id:UUID)->[String:Any] {
        [kSecClass as String:kSecClassGenericPassword,kSecAttrService as String:service,
         kSecAttrAccount as String:id.uuidString,kSecAttrSynchronizable as String:false]
    }
    func load(_ id:UUID)throws->[String:String] {
        var q=query(id)
        q[kSecReturnData as String]=true
        q[kSecMatchLimit as String]=kSecMatchLimitOne
        var item:CFTypeRef?
        let status=SecItemCopyMatching(q as CFDictionary,&item)
        if status==errSecItemNotFound{return [:]}
        guard status==errSecSuccess,let data=item as? Data,
              let stored=try? JSONDecoder().decode([String:String].self,from:data) else {throw Problem.keychain}
        return stored
    }
    func forget(_ id:UUID)throws {
        let status=SecItemDelete(query(id) as CFDictionary)
        guard status==errSecSuccess || status==errSecItemNotFound else {throw Problem.keychain}
    }
    func update(_ id:UUID,mac:String,receipt:String,removing:Bool=false)throws->[String:String] {
        var records=try load(id)
        guard !receipt.isEmpty,records[mac]==receipt || (!removing && records[mac]==nil) else {throw Problem.binding}
        records[mac]=removing ? nil : receipt
        return try persist(id,records)
    }
    private func persist(_ id:UUID,_ records:[String:String])throws->[String:String] {
        if records.isEmpty {try forget(id)}
        else {
            var q=query(id)
            let data=try JSONEncoder().encode(records)
            let update=[kSecValueData as String:data]
            var status=SecItemUpdate(q as CFDictionary, update as CFDictionary)
            if status==errSecItemNotFound {
                q[kSecValueData as String]=data
                let purpose=service==Self.cascades.service ? "Каскад Amnezia":"Политики устройств"
                q[kSecAttrLabel as String]="ДомСеть · "+purpose+" · "+String(id.uuidString.prefix(8))
                q[kSecAttrAccessible as String]=kSecAttrAccessibleWhenUnlockedThisDeviceOnly
                status=SecItemAdd(q as CFDictionary,nil)
            }
            guard status==errSecSuccess else {throw Problem.keychain}
        }
        guard try load(id)==records else {throw Problem.keychain}
        return records
    }
}
