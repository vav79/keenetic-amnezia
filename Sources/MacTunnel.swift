import Foundation
import Security
import CryptoKit
import Darwin

// Only the site identity and selected mode are in the local library.
// A distinct, non-synchronising Keychain item owns the AWG secrets.
struct MacTunnel: Codable {
    let owner:UUID
    let origin:String
    let client:String
    let router:String
    let endpoint:String
    let options:[String:String]
    let peerKey:Data
    let privateKey:Data
    let psk:Data
    struct Setup:Codable {
        let owner:UUID
        let client:String
        let router:String
        let endpoint:String
        let options:[String:String]
        let peerKey:Data
        let psk:Data
    }
    private static func query(_ id:UUID, management:Bool,hub:Bool=false)->[String:Any] {
        [kSecClass as String:kSecClassGenericPassword,
         kSecAttrService as String:hub ? "local.domset.monitor.Hub.v1" : (management ? "local.domset.monitor.ManagementAWG.v1" : "local.domset.monitor.AmneziaWG.v1"),
         kSecAttrAccount as String:id.uuidString,kSecAttrSynchronizable as String:false]
    }
    private static func require(_ status:OSStatus)throws{
        if status==errSecAuthFailed || status==errSecInteractionNotAllowed || status==errSecUserCanceled {throw Problem.locked}
        if status != errSecSuccess {throw Problem.keychain}
    }
    static func read(for site:Site)throws->Self{
        var q=query(site.id,management:site.link == .management,hub:site.hubActive)
        q[kSecReturnData as String]=true
        var item:CFTypeRef?
        try require(SecItemCopyMatching(q as CFDictionary,&item))
        guard let data=item as? Data, let p=try? JSONDecoder().decode(Self.self,from:data),
              p.owner==site.id, p.origin==site.base, site.privatePath==nil,
              site.base.hasPrefix("https://") else {throw Problem.binding}
        return p
    }
    static func remove(_ id:UUID,management:Bool=false,hub:Bool=false)throws{
        let code=SecItemDelete(query(id,management:management,hub:hub) as CFDictionary)
        if code != errSecItemNotFound {try require(code)}
    }
    static func discardStaged(_ original:Site,expected:Data)throws {
        guard original.useManagementTunnel == nil,
              let text=String(data:expected,encoding:.utf8),
              let pub=Data(base64Encoded:text.trimmingCharacters(in:.whitespacesAndNewlines)) else {throw Problem.binding}
        var site=original
        site.useManagementTunnel=true
        try site.select(.management)
        let stored=try read(for:site)
        let key=try Curve25519.KeyAgreement.PrivateKey(rawRepresentation:stored.privateKey)
        guard key.publicKey.rawRepresentation==pub else {throw Problem.binding}
        try remove(site.id,management:true)
    }
    // Called only during explicit provisioning. No private key export path.
    static func create(_ input:Setup, for site:Site, management:Bool=false)throws->Data{
        let target=PrivatePath(kind:.current,router:input.router,client:input.client)
        let addr=input.endpoint.split(separator:":")
        guard input.owner==site.id, target.valid, site.autoMode == .enabled,
              site.privatePath==nil, site.base.hasPrefix("https://"),
              let url=URL(string:site.base),(url.port ?? 443)==443,let host=url.host,
              !PrivatePath.ipv4(host),AccessPlan.hostName(host),
              input.peerKey.count==32,input.psk.count==32,
              addr.count==2,PrivatePath.ipv4(String(addr[0])), !PrivatePath.local(String(addr[0])),
              let port=UInt16(addr[1]),port>0, input.options.count<=20,
              input.options.allSatisfy({ k,v in
                if k=="header_protection_key" {return v.count==64 && v.utf8.allSatisfy{(48...57).contains($0) || (97...102).contains($0)}}
                if k=="random_trailers" || k=="disable_cookies" {return ["true","false"].contains(v)}
                return ["jc","jmin","jmax","s1","s2","s3","s4","h1","h2","h3","h4","rekey_after_time","rekey_timeout","reject_after_time","keepalive_timeout","max_handshake_attempts","content_padding_addition"].contains(k) &&
                v.range(of:"^[0-9]{1,10}(-[0-9]{1,10})?$",options:.regularExpression) != nil
              }) else {throw Problem.invalid}
        let key=Curve25519.KeyAgreement.PrivateKey()
        let profile=Self(owner:site.id,origin:site.base,client:input.client,router:input.router,
                         endpoint:input.endpoint,options:input.options,peerKey:input.peerKey,privateKey:key.rawRepresentation,psk:input.psk)
        var q=query(site.id,management:management)
        q[kSecAttrLabel as String]=(management ? "ДомСеть Mac · VPN управления · " : "ДомСеть Mac · AmneziaWG · ")+site.id.uuidString.prefix(8)
        q[kSecValueData as String]=try JSONEncoder().encode(profile)
        try require(SecItemAdd(q as CFDictionary,nil))
        return key.publicKey.rawRepresentation
    }
}

final class TunnelSession: @unchecked Sendable {
    private let task=Process()
    private let input=Pipe()
    private let output=Pipe()
    private let lock=NSLock()
    private let host:String
    private let origin:String
    private struct Initial:Encodable {
        let Client,Router,Endpoint,Host:String
        let PrivateKey,PeerKey,PSK,TLSPin:Data
        let Options:[String:String]
    }
    private struct Operation:Encodable {
        let Method,Path,Token:String
        let Body:Data
    }
    private struct Reply:Decodable {
        let Status:Int
        let Realm,Challenge:String
        let NDW4,NDW2:Bool?
        let AuthData:String?
        let Cookie:Bool
        let Data:Foundation.Data?
        let Failure:String
        let Handshake:Bool
        let ConnectTimeout:Bool?
        let TCPReady:Bool?
        let TLSReady:Bool?
    }
    // A first enrollment can inspect only /auth over an already provisioned profile.
    // The returned server key never acts as a saved login or authorizes another route.
    struct Proof:Sendable {
        let site:Site
        let key:Data
        fileprivate let issued:ContinuousClock.Instant
        func matches(_ candidate:Site,_ pin:Data)->Bool {
            site == candidate && !pin.isEmpty && key == pin && issued.duration(to:.now) < .seconds(300)
        }
    }
    private struct ProbeReply:Decodable {
        let Failure:String
        let Status:Int
        let Handshake:Bool
        let PublicKey:Data?
    }
    static func enrollmentProof(for site:Site) async throws -> Proof {
        try await Task.detached {
            let session=try TunnelSession(site:site,pin:nil)
            defer {withExtendedLifetime(session){}}
            let packet=try readFrame(session.output.fileHandleForReading)
            guard let reply=try? JSONDecoder().decode(ProbeReply.self,from:packet) else {throw Problem.tunnel}
            switch reply.Failure {
            case "":break
            case "tls":throw Problem.tls
            case "redirect":throw Problem.redirect
            case "transport":throw reply.Handshake ? Problem.vpnPanel : Problem.tunnel
            default:throw Problem.invalid
            }
            if reply.Status==403 {throw Problem.vpnDenied}
            if reply.Status==429 {throw Problem.rateLimited}
            guard reply.Handshake,reply.Status==401, let key=reply.PublicKey,!key.isEmpty else {throw Problem.notProtected}
            return Proof(site:site,key:key,issued:.now)
        }.value
    }
    convenience init(site:Site,access:RouterAccess,trial:MacTunnel?=nil)throws {
        guard access.matches(site) else {throw Problem.binding}
        try self.init(site:site,pin:access.serverKey,trial:trial)
    }
    convenience init(site:Site,proof:Proof)throws {
        guard proof.matches(site,proof.key) else {throw Problem.binding}
        try self.init(site:site,pin:proof.key)
    }
    private init(site:Site,pin:Data?,trial:MacTunnel?=nil)throws {
        guard site.link != .local,site.useMacTunnel != true || site.useManagementTunnel != true,
              pin?.isEmpty != true,site.privatePath==nil,let url=URL(string:site.base),
              (url.port ?? 443)==443, let h=url.host,!PrivatePath.ipv4(h) else {throw Problem.binding}
        host=h;origin=site.base
        guard let binary=Bundle.main.executableURL?.deletingLastPathComponent().appendingPathComponent("DomSetTunnel"),
              let code=try? Data(contentsOf:binary,options:.mappedIfSafe),
              SHA256.hash(data:code).map({String(format:"%02x",$0)}).joined()==TunnelBuild.digest else {throw Problem.invalid}
        let p:MacTunnel
        if let trial {
            guard site.hubActive,trial.owner==site.id,trial.origin==site.base,pin != nil else {throw Problem.binding}
            p=trial
        } else {p=try MacTunnel.read(for:site)}
        task.executableURL=binary
        if pin == nil {task.arguments=["--probe-vpn-panel"]}
        task.environment=["PATH":"/usr/bin:/bin","GOTRACEBACK":"none"]
        task.standardInput=input
        task.standardOutput=output
        task.standardError=FileHandle.nullDevice
        // A terminated helper reports a failed write, never a SIGPIPE to the UI.
        _ = fcntl(input.fileHandleForWriting.fileDescriptor,F_SETNOSIGPIPE,1)
        try task.run()
        let payload=Initial(Client:p.client,Router:p.router,Endpoint:p.endpoint,Host:h,PrivateKey:p.privateKey,
                            PeerKey:p.peerKey,PSK:p.psk,TLSPin:pin ?? Data(),Options:p.options)
        try write(payload)
    }
    deinit{
        try? input.fileHandleForWriting.close()
        try? output.fileHandleForReading.close()
        if task.isRunning {task.terminate()}
    }
    private func write<T:Encodable>(_ payload:T)throws{
        guard task.isRunning else {throw Problem.tunnel}
        var bytes=try JSONEncoder().encode(payload)
        bytes.append(10)
        try input.fileHandleForWriting.write(contentsOf:bytes)
    }
    // Foundation's read(upToCount:) may wait for a full buffer on macOS.
    // The peer keeps the pipe open to preserve the same authenticated session.
    static func readFrame(_ pipe:FileHandle)throws->Data{
        var bytes=Data()
        var buffer=[UInt8](repeating:0,count:32768)
        while bytes.count<11_000_000 {
            var descriptor=pollfd(fd:pipe.fileDescriptor,events:Int16(POLLIN),revents:0)
            let ready=Darwin.poll(&descriptor,1,18_000)
            if ready<0 && errno==EINTR {continue}
            guard ready>0 else {throw Problem.slow}
            let count=buffer.withUnsafeMutableBytes {raw in Darwin.read(pipe.fileDescriptor,raw.baseAddress,raw.count)}
            if count<0 && errno==EINTR {continue}
            guard count>0 else {throw Problem.tunnel}
            bytes.append(contentsOf:buffer.prefix(count))
            if bytes.last==10 {return bytes}
        }
        throw Problem.invalid
    }
    private func roundtrip(_ request:Operation)throws->Reply{
        try lock.withLock {
            try write(request)
            let bytes=try Self.readFrame(output.fileHandleForReading)
            return try JSONDecoder().decode(Reply.self,from:bytes)
        }
    }
    func send(_ req:URLRequest)async throws->(HTTPURLResponse,Data) {
        try Task.checkCancellation()
        guard let url=req.url,url.absoluteString==origin+url.path,url.host==host else {throw Problem.binding}
        let request=Operation(Method:req.httpMethod ?? "GET",Path:url.path,Token:req.value(forHTTPHeaderField:"X-NDMA-TKN") ?? "",Body:req.httpBody ?? Data())
        let r=try await Task.detached {try self.roundtrip(request)}.value
        try Task.checkCancellation()
        switch r.Failure {
        case "":break
        case "tls":throw Problem.tls
        case "redirect":throw Problem.redirect
        case "auth-scheme":throw Problem.badV4
        case "transport":
            if r.TLSReady == true {throw Problem.vpnResponse}
            if r.TCPReady == true {throw Problem.vpnTLS}
            guard r.Handshake else {throw Problem.tunnel}
            throw r.ConnectTimeout == true ? Problem.vpnTCPTimeout : Problem.vpnPanel
        default:throw Problem.invalid
        }
        if CommandLine.arguments.contains(where:{["--check-management","--check-amnezia"].contains($0)}),request.Path=="/auth" {
            print("HTTPS",request.Method,"/auth",r.Status,"realm",!r.Realm.isEmpty,"challenge",!r.Challenge.isEmpty,"session",r.Cookie)
        }
        var fields=["X-NDM-Realm":r.Realm,"X-NDM-Challenge":r.Challenge]
        // The helper owns the ephemeral cookie jar. Only presence is needed here.
        if r.Cookie {fields["Set-Cookie"]="present"}
        var schemes=[String]()
        if r.NDW4 == true {schemes.append("x-ndw4-interactive endpoint=\"/auth\"")}
        if r.NDW2 == true {schemes.append("x-ndw2-interactive")}
        if !schemes.isEmpty {fields["WWW-Authenticate"]=schemes.joined(separator:", ")}
        if let header=r.AuthData {fields["X-NDM-Data"]=header}
        guard let http=HTTPURLResponse(url:url,statusCode:r.Status,httpVersion:nil,headerFields:fields) else {throw Problem.invalid}
        return (http,r.Data ?? Data())
    }
}

// Local installer protocol. Only accepts a setup for an existing enrolled site.
// The only stdout value is the new public key, never the client's private key.
func installTunnel(management:Bool=false)->Never {
    do {
        guard isatty(STDIN_FILENO)==0, isatty(STDOUT_FILENO)==0 else {exit(64)}
        let source=FileHandle.standardInput.readDataToEndOfFile()
        guard source.count<=16384 else {exit(64)}
        let setup=try JSONDecoder().decode(MacTunnel.Setup.self,from:source)
        let db=Library()
        var sites=db.sites()
        guard let i=sites.firstIndex(where:{$0.id==setup.owner}) else {exit(65)}
        if management {
            guard sites[i].useManagementTunnel == nil else {exit(65)}
            let pub=try MacTunnel.create(setup,for:sites[i],management:true)
            do {try FileHandle.standardOutput.write(contentsOf:Data((pub.base64EncodedString()+"\n").utf8))}
            catch {try? MacTunnel.remove(setup.owner,management:true); throw error}
            exit(0)
        }
        guard sites[i].useMacTunnel==nil else {exit(65)}
        let publicKey=try MacTunnel.create(setup,for:sites[i])
        do {
            // Keep the existing local mode until a VPN trial succeeds.
            sites[i].useMacTunnel=false
            try db.save(sites,file:"sites.json")
            try FileHandle.standardOutput.write(contentsOf:Data((publicKey.base64EncodedString()+"\n").utf8))
        } catch {
            try? MacTunnel.remove(setup.owner)
            sites[i].useMacTunnel=nil
            try? db.save(sites,file:"sites.json")
            throw error
        }
        exit(0)
    } catch {exit(66)}
}

// Local protocol worker. It receives no origin, cookies or VPN material.
// Swift owns the authenticated connection and verifies the returned router model.
final class LoginWorker: @unchecked Sendable {
    private struct Start:Encodable { let User:String,NewPassword:Data,V4Key:String }
    private struct Response:Encodable { let Status:Int,Data:String }
    struct Step:Decodable {
        let Body:[String:String]?
        let Result,Code:String?
    }
    private let child=Process()
    private let inbox=Pipe(),outbox=Pipe()
    init() throws {
        guard let url=Bundle.main.executableURL?.deletingLastPathComponent().appendingPathComponent("DomSetTunnel"),
              let data=try? Data(contentsOf:url,options:.mappedIfSafe),
              SHA256.hash(data:data).map({String(format:"%02x",$0)}).joined()==TunnelBuild.digest else {throw Problem.invalid}
        child.executableURL=url
        child.arguments=["--ndw4"]
        child.environment=["GOTRACEBACK":"none","PATH":"/usr/bin:/bin"]
        child.standardInput=inbox
        child.standardOutput=outbox
        child.standardError=FileHandle.nullDevice
        _=fcntl(inbox.fileHandleForWriting.fileDescriptor,F_SETNOSIGPIPE,1)
        try child.run()
    }
    func close() {
        try? inbox.fileHandleForWriting.close()
        try? outbox.fileHandleForReading.close()
        if child.isRunning {child.terminate()}
    }
    func begin(_ user:String,_ password:String?,_ key:String) async throws -> Step {
        try await next(Start(User:user,NewPassword:Data((password ?? "").utf8),V4Key:key))
    }
    func receive(_ status:Int,_ data:String) async throws -> Step {
        try await next(Response(Status:status,Data:data))
    }
    private func next<T:Encodable & Sendable>(_ obj:T) async throws -> Step {
        try Task.checkCancellation()
        let step=try await Task.detached { [self] in
            var buffer=try JSONEncoder().encode(obj)
            buffer.append(10)
            defer {buffer.resetBytes(in:0..<buffer.count)}
            try inbox.fileHandleForWriting.write(contentsOf:buffer)
            guard let reply=try? TunnelSession.readFrame(outbox.fileHandleForReading) else {throw Problem.loginUncertain}
            guard reply.count<8192, let value=try? JSONDecoder().decode(Step.self,from:reply) else {throw Problem.badV4}
            return value
        }.value
        try Task.checkCancellation()
        switch step.Code {
        case nil:return step
        case "missing-start":throw Problem.v4NoChallenge
        case "missing-proof":throw Problem.v4NoProof
        case "signature":throw Problem.v4Signature
        case "stale":throw Problem.changedLogin
        case "denied":throw Problem.rejected
        case "limited":throw Problem.rateLimited
        default:throw Problem.badV4
        }
    }
}

extension MacTunnel {
    // The setup screen only adds a new account. No update/delete of earlier profiles.
    static func addImported(_ profile:MacTunnel,management:Bool,hub:Bool=false)throws {
        guard profile.privateKey.count==32,profile.peerKey.count==32,profile.psk.count==32,
              PrivatePath.local(profile.router),PrivatePath.local(profile.client),profile.client != profile.router
        else {throw Problem.binding}
        var fields=query(profile.owner,management:management,hub:hub)
        fields[kSecValueData as String]=try JSONEncoder().encode(profile)
        fields[kSecAttrLabel as String]=hub ? "ДомСеть Mac · DomSet Hub · "+profile.owner.uuidString.prefix(8) : (management ? "ДомСеть Mac · VPN управления · " : "ДомСеть Mac · AmneziaWG · ")+profile.owner.uuidString.prefix(8)
        try require(SecItemAdd(fields as CFDictionary,nil))
    }
}
