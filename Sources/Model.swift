import Foundation
import CryptoKit

typealias JSON = [String: Any]
func string(_ value: Any?) -> String? {
    guard let s = value as? String else { return nil }
    let text = s.components(separatedBy: .controlCharacters).joined(separator:" ").trimmingCharacters(in:.whitespacesAndNewlines)
    return text.isEmpty ? nil : String(text.prefix(120))
}
func number(_ value: Any?) -> Int? {
    (value as? NSNumber)?.intValue ?? Int(string(value) ?? "")
}
private func byteCount(_ raw: Any?) -> Int? {
    guard let text=(raw as? NSNumber)?.stringValue ?? string(raw),
          let bytes=Int(text),bytes>=0 else {return nil}
    return bytes
}
func flag(_ value: Any?) -> Bool? {
    if let b = value as? Bool { return b }
    switch string(value)?.lowercased() {
    case "yes","true","up","connected","online","1": return true
    case "no","false","down","disconnected","offline","0": return false
    default: return nil
    }
}
func duration(_ sec: Int?) -> String {
    guard let s = sec, s >= 0, s < Int(Int32.max) else { return "нет данных" }
    if s >= 86400 {return "\(s / 86400) д \(s / 3600 % 24) ч"}
    if s >= 3600 {return "\(s / 3600) ч \(s / 60 % 60) мин"}
    return s >= 60 ? "\(s / 60) мин \(s % 60) с" : "\(s) с"
}
func sizeString(_ bytes: Int?) -> String {
    guard let n = bytes, n >= 0 else {return "—"}
    let units = ["Б","КБ","МБ","ГБ","ТБ"]
    var b = Double(n), i = 0
    while b >= 1024 && i < units.count-1 {b /= 1024; i += 1}
    return String(format:i == 0 ? "%.0f " : "%.1f ",b) + units[i]
}
struct Peer: Codable, Identifiable {
    var id: Int
    var online: Bool?
    var enabled: Bool?
    var handshake: Int?
    var rx: Int?
    var tx: Int?
    var handshakeText: String {
        guard let t = handshake, t >= 0, t < Int(Int32.max) else {return "Нет данных об обмене"}
        return "Обмен ключами за " + duration(t) + " до опроса"
    }
}
struct Tunnel: Codable, Identifiable {
    var id: String
    var name: String
    var kind: String
    var enabled: Bool?
    var connected: Bool?
    var peers: [Peer]
    var counterTag: String? = nil
    var live: Bool? {
        if enabled == false { return false }
        let current = peers.filter { $0.enabled != false }
        if current.contains(where: { $0.online == true }) {return connected == false ? nil : true}
        if !current.isEmpty && current.allSatisfy({$0.online == false}) {return false}
        return peers.isEmpty ? connected : nil
    }
    var state: String {
        if enabled == false {return "Выключен"}
        if !peers.isEmpty && peers.allSatisfy({$0.enabled == false}) {return "Пиры выключены"}
        if live == nil {return "Нет данных"}
        if live == true {return peers.isEmpty ? "Подключён" : "Пир на связи"}
        return peers.isEmpty ? "Нет соединения" : "Нет связи с пиром"
    }
}
struct Client: Codable, Identifiable {
    var id: Int
    var name: String
    var ip: String
    var mac: String
    var active: Bool?
    var details: String
    var policy: String
    var ipv6Global: Bool?
    var receivedBytes:Int?=nil, sentBytes:Int?=nil
    var segment:String? = nil,mesh:Bool? = nil,vendor:String? = nil,deviceKind:String? = nil
}
struct Snapshot: Codable {
    var when: Date
    var model: String
    var os: String
    var uptime: Int?
    var cpu: Int?
    var memory: Int?
    var wan: Bool?
    var wanIP: String?
    var internet: Bool?
    var tunnels: [Tunnel]?
    var clients: [Client]?
    var ipv6: IPv6Info?
    var wanInfo: WANInfo?
    var security: SecurityInfo?
    var totals: String {
        guard let t = tunnels else {return "—"}
        return "\(t.filter{$0.live == true}.count) из \(t.count)"
    }
}
enum Problem: Error, Equatable {
    case cloudDenied, rateLimited, v4NoChallenge, v4NoProof, noNDW2
    case vpnTLS, vpnResponse, loginUncertain, changedLogin, v4Signature, badV4
    case tunnel, vpnPanel, vpnTCPTimeout, vpnDenied, login, refused, network, invalid, redirect, tls, slow, unknownRouter
    case noPath, privateDNS, paused, badAccount, unsupportedLogin, disk, httpsRequired, badToken, missingToken, rejected, binding, keychain, locked, notProtected, notAvailable
    var label: String {
        switch self {
        case .rateLimited: return "Панель временно ограничила запросы (HTTP 429). Повторите проверку позже."
        case .cloudDenied: return "Удалённый доступ запрещён (403, 0x14). Проверьте в локальной панели режим доступа и правила для HTTPS."
        case .tunnel: return "Сервер AmneziaWG не подтвердил соединение"
        case .vpnDenied:return "Панель запретила доступ через VPN (HTTP 403). Проверьте права пользователя и путь к панели."
        case .vpnTLS: return "До панели установлено TCP-соединение. Согласование TLS не завершилось."
        case .vpnResponse: return "TLS установлен. Не получен полный ответ HTTPS."
        case .changedLogin: return "Параметры входа изменились. Введите пароль заново через настройки автовхода."
        case .v4Signature: return "NDW4 · Подпись ответа роутера не подтверждена. Вход остановлен."
        case .v4NoChallenge: return "NDW4 · На первом шаге панель не прислала параметры входа (HTTP 401). Пароль не проверялся. Если роутер поддерживает NDW2, его можно выбрать вручную."
        case .v4NoProof: return "NDW4 · На втором шаге нет подписи панели. Вход не подтверждён. Повторного запроса не было."
        case .noNDW2: return "Панель не подтвердила поддержку NDW2. Вход остановлен до проверки пароля."
        case .badV4: return "NDW4 · Некорректный ответ панели. Повторного входа не было."
        case .loginUncertain: return "Ответ на вход не получен. Автоматический повтор остановлен."
        case .vpnTCPTimeout:return "VPN до сервера работает. Истекло время подключения к HTTPS-панели роутера до начала TLS."
        case .vpnPanel: return "VPN до сервера работает. Нет ответа от панели роутера по HTTPS."
        case .noPath: return "Проверьте VPN. Маршрут к роутеру не использует указанный адрес Mac."
        case .privateDNS: return "Проверьте частный DNS. Имя панели должно указывать только на VPN-адрес роутера."
        case .paused: return "Автовход приостановлен. Проверьте адрес и учётные данные."
        case .badAccount: return "Введите имя пользователя и пароль."
        case .unsupportedLogin: return "Панель не вернула ожидаемый ответ для входа. Проверьте адрес и доступность панели."
        case .disk: return "Не удалось сохранить настройки на Mac."
        case .httpsRequired: return "Для автовхода нужен проверенный HTTPS-адрес."
        case .badToken: return "Проверьте токен. Пробелы и переносы внутри него недопустимы."
        case .missingToken: return "Запись в связке ключей не найдена. Настройте автовход заново."
        case .rejected: return "Роутер отклонил вход. Проверьте учётную запись или срок действия токена."
        case .binding: return "Изменился адрес или ключ сервера. Проверьте роутер перед повторной привязкой."
        case .keychain: return "Ошибка связки ключей. Проверьте доступ приложения."
        case .locked: return "Нет доступа к связке ключей. Разблокируйте её и повторите проверку."
        case .notProtected: return "Не удалось подтвердить, что панель требует входа."
        case .notAvailable: return "Для этого адреса уже есть объект или его настройки изменились."
        case .login: return "Панель доступна · нужен вход"
        case .refused: return "Недостаточно прав"
        case .network: return "Нет ответа по сети"
        case .invalid: return "Неизвестный ответ RCI"
        case .tls: return "Проверьте сертификат"
        case .redirect: return "Перенаправление заблокировано"
        case .slow: return "Истекло время ожидания"
        case .unknownRouter: return "Изменился роутер · проверьте адрес"
        }
    }
}
extension HTTPURLResponse {
    var cloudAccessDenied: Bool {
        guard statusCode == 403, let detail = value(forHTTPHeaderField:"X-Detail") else {return false}
        return detail.trimmingCharacters(in:.whitespacesAndNewlines).lowercased() == "access denied (0x14)"
    }
}
enum Endpoint: String, CaseIterable {
    case version, system, interface, clients = "ip/hotspot", internet = "internet/status", prefixes = "ipv6/prefixes"
    case routes6 = "ipv6/route", subnets6 = "ipv6/subnets"
    var optionalIPv6: Bool { self == .prefixes || self == .routes6 || self == .subnets6 }
    var path: String { "/rci/show/" + rawValue }
    var filename: String {String(describing:self) + ".json"}
}
enum RCI {
    static func parse(_ data: Data) throws -> JSON {
        guard data.count <= 8_000_000, let obj = (try? JSONSerialization.jsonObject(with:data)) as? JSON,
              obj["error"] == nil else {throw Problem.invalid}
        return obj
    }
    static func read(_ replies: [Endpoint:JSON], time: Date = Date()) throws -> Snapshot {
        guard let v = replies[.version],let model = string(v["model"]) ?? string(v["device"]),
              let os = string(v["title"]) ?? string(v["release"]) else { throw Problem.invalid }
        let sys = replies[.system] ?? [:], interfaces = replies[.interface] ?? [:]
        let ram = (string(sys["memory"]) ?? "").split(separator:"/").compactMap{Double($0)}
        let memory = ram.count == 2 && ram[1] > 0 && ram[0] >= 0 && ram[0] <= ram[1] ? Int(100 * (ram[0]/ram[1])) : nil
        let links = interfaces.compactMap { key,value -> (String,JSON)? in
            guard let obj = value as? JSON, obj["type"] is String else {return nil}
            return (key,obj)
        }.sorted{$0.0.localizedStandardCompare($1.0) == .orderedAscending}
        let wan = WANInfo(interfaces)
        let internet = replies[.internet] ?? [:]
        let tunnels: [Tunnel]? = links.isEmpty ? nil : links.compactMap { key,o in
            let type = string(o["type"]) ?? key
            let supported = ["wireguard","openvpn","sstp","pptp","l2tp","ipsec","ikev2","openconnect","zerotier"]
            guard supported.contains(where:{type.lowercased().hasPrefix($0) || key.lowercased().hasPrefix($0)}) else {return nil}
            let wg = o["wireguard"] as? JSON
            let p = (wg?["peer"] as? [JSON] ?? []).enumerated().map { n,row in
                Peer(id:n,online:flag(row["online"]),enabled:flag(row["enabled"]),handshake:number(row["last-handshake"]),rx:byteCount(row["rxbytes"]),tx:byteCount(row["txbytes"]))
            }
            let row=(wg?["peer"] as? [JSON])?.first
            let identity=[string(wg?["public-key"]) ?? "",string(row?["public-key"]) ?? ""].joined(separator:"\u{0}")
            let tag=wg == nil ? nil : Data(SHA256.hash(data:Data(identity.utf8)).prefix(16)).base64EncodedString()
            return Tunnel(id:key,name:string(o["description"]) ?? key,kind:wg == nil ? type : "WireGuard",enabled:flag(o["state"]),connected:flag(o["connected"]) ?? flag(o["link"]),peers:p,counterTag:tag)
        }
        let hosts = replies[.clients]?["host"] as? [JSON]
        let clients = hosts?.enumerated().map { n,row -> Client in
            let iface = row["interface"] as? JSON
            var details = string(iface?["description"]) ?? string(iface?["name"]) ?? "—"
            if let mode = string(row["mode"]) {details = "Wi-Fi " + mode}
            if let signal = number(row["rssi"]) {details += " · \(signal) дБм"}
            let policy = string(row["policy"]) ?? (row["policy"] as? String == "" ? "По умолчанию" : "—")
            return Client(id:n,name:string(row["name"]) ?? string(row["hostname"]) ?? "Без имени",
                ip:string(row["ip"]) ?? "—",mac:string(row["mac"]) ?? "—",active:flag(row["active"]),details:details,policy:policy,ipv6Global:IPv6Info.clientGlobal(row),
                receivedBytes:byteCount(row["rxbytes"] ?? row["rx-bytes"]),sentBytes:byteCount(row["txbytes"] ?? row["tx-bytes"]),
                segment:string(iface?["description"]) ?? string(iface?["name"]),mesh:flag(row["mesh"])==true || flag(row["extender"])==true,
                vendor:string(row["vendor"]) ?? string(row["manufacturer"]),deviceKind:string(row["device-type"]))
        }.sorted{a,b in
            if (a.active == true) != (b.active == true) {return a.active == true}
            return a.name.localizedStandardCompare(b.name) == .orderedAscending
        }
        return Snapshot(when:time,model:model,os:os,uptime:number(sys["uptime"]),cpu:number(sys["cpuload"]),memory:memory,
            wan:wan.rows.isEmpty ? (links.contains{flag($0.1["defaultgw"])==true && IPv6Info.link($0.0,$0.1) == .wan && flag($0.1["connected"])==false} ? false : nil) : true,wanIP:wan.rows.count==1 ? string(wan.rows[0].address) : nil,internet:flag(internet["internet"]) ?? flag(internet["connected"]),tunnels:tunnels,clients:clients,
            ipv6:IPv6Info.detect(interfaces:interfaces,hosts:hosts ?? [],prefixes:replies[.prefixes],
                                 routes:replies[.routes6],subnets:replies[.subnets6]),wanInfo:wan)
    }
}
struct Site: Identifiable, Codable, Equatable {
    var id = UUID()
    var name: String
    var base: String
    var upstream: Bool
    // nil = manual, enabled = saved in Keychain, paused = authentication denied.
    enum AutoMode: String, Codable {case enabled, paused}
    var autoMode: AutoMode? = nil
    var suggestedHTTPS: String? = nil
    var accessPlan: AccessPlan? = nil
    var privatePath: PrivatePath? = nil
    // nil means that no embedded profile has been installed.
    var localOnly:Bool? = nil
    var useMacTunnel:Bool? = nil
    // Independent profile and key. Absent in older versions of sites.json.
    var useManagementTunnel:Bool? = nil
    // nil means no Hub client has ever been imported. The underlying
    // path remains the previously enrolled VPN, even when Hub is preferred.
    var useHub:Bool? = nil
    var hubActive:Bool { useHub == true && link != .local && privatePath == nil }
    var routeTitle:String { hubActive ? "DomSet Hub" : link.title }
    var canManageVPN:Bool { link == .management || hubActive }
    enum Link:String,Hashable {
        case local,amnezia,management
        var title:String {
            switch self {
            case .local:return "Локально"
            case .management:return "VPN управления"
            case .amnezia:return "AmneziaWG"
            }
        }
    }
    var loginLink:Link {
        if autoMode != .enabled && useManagementTunnel != nil {return .management}
        return link
    }
    var loginLinks:[Link] {
        [.local] + (useManagementTunnel == nil ? [] : [.management]) + (useMacTunnel == nil ? [] : [.amnezia])
    }
    var hasTunnel:Bool {useMacTunnel != nil || useManagementTunnel != nil}
    var link:Link {useManagementTunnel == true ? .management : useMacTunnel == true ? .amnezia : .local}
    mutating func select(_ mode:Link) throws {
        if mode == .management && useManagementTunnel == nil {throw Problem.notAvailable}
        if mode == .amnezia && useMacTunnel == nil {throw Problem.notAvailable}
        if useHub != nil && mode != link {useHub=false}
        useManagementTunnel=useManagementTunnel.map{_ in mode == .management}
        useMacTunnel=useMacTunnel.map{_ in mode == .amnezia}
    }
    func reserveLink(enabled:Bool)->Link? {
        if hubActive && autoMode == .enabled {return link}
        guard enabled,autoMode == .enabled,privatePath==nil,link != .local,
              useMacTunnel != nil,useManagementTunnel != nil else {return nil}
        return link == .management ? .amnezia : .management
    }
    func standby(after failure:Problem,allowed:Link?) -> Site? {
        guard let allowed, allowed == reserveLink(enabled:true),
              [.tunnel,.vpnTCPTimeout,.vpnPanel].contains(failure) else {return nil}
        var next=self
        if next.hubActive {next.useHub=false}
        do {try next.select(allowed)} catch {return nil}
        return next
    }
    var configured: Bool { !base.isEmpty }
    var host: String { URL(string:base)?.host ?? "" }
    static func address(_ raw: String) -> String? {
        let cleaned = raw.trimmingCharacters(in:.whitespacesAndNewlines)
        if cleaned.isEmpty {return ""}
        let urlText = cleaned.contains("://") ? cleaned : "https://"+cleaned
        guard let url = URLComponents(string:urlText), let host = url.host, !host.isEmpty,
              url.user == nil, url.password == nil, url.query == nil, url.fragment == nil,
              url.path.isEmpty || url.path == "/", url.port.map({1...65535 ~= $0}) ?? true,
              host.range(of:"^[A-Za-z0-9.-]+$",options:.regularExpression) != nil else {return nil}
        if url.scheme == "http" {
            let parts = host.components(separatedBy:".")
            let ip = parts.compactMap{UInt8($0)}
            guard ip.count == 4, ip.map({String($0)}) == parts,
                  ip[0] == 10 || (ip[0] == 172 && (16...31).contains(ip[1])) || (ip[0] == 192 && ip[1] == 168) else {return nil}
        } else if url.scheme != "https" {return nil}
        return url.scheme! + "://" + host + (url.port.map{":\($0)"} ?? "")
    }
    static func initial() -> [Site] {
        [Site(name:"Локальная сеть",base:"http://192.168.1.1",upstream:true)] +
            (2...5).map { Site(name:"Объект \($0)",base:"",upstream:$0 <= 3) }
    }
}
