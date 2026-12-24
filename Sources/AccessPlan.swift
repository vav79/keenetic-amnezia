import Foundation
import Darwin

enum FirstContact:String,Codable,CaseIterable {
    case onsite, helper, remote
    var title:String {
        switch self {
        case .onsite: return "Я на объекте"
        case .helper: return "Помощник на месте"
        case .remote: return "Удалённый доступ"
        }
    }
    var guide:String {
        switch self {
        case .onsite: return "Подключите Mac к Wi-Fi или LAN второго Keenetic. Откройте его локальную панель, сверьте модель, версию ОС и имя HTTPS. Можно сначала войти по локальной сети."
        case .helper: return "Попросите помощника в сети Keenetic сверить модель, версию ОС, имя HTTPS и доступные компоненты. Передайте ему инструкцию по VPN. Обмениваться можно только открытыми ключами. Пароль вводите на своём Mac."
        case .remote: return "Войдите на доверенный компьютер объекта или используйте уже работающий VPN. Через удалённый рабочий стол можно подготовить роутер. Для опроса этому Mac нужен собственный маршрут к нему."
        }
    }
}
enum HubKind:String,Codable,CaseIterable {
    case vps, keenetic, zeroTier, current
    var wireguard:Bool {self == .vps || self == .keenetic}
    var title:String {
        switch self {
        case .vps: return "Свой VPS"
        case .keenetic: return "Keenetic с публичным IP"
        case .zeroTier: return "ZeroTier"
        case .current: return "Уже есть VPN"
        }
    }
    var guide:String {
        switch self {
        case .vps: return "WireGuard на вашем сервере. Mac и роутер за NAT подключаются к VPS как отдельные участники. Серверу нужен доступный UDP-порт."
        case .keenetic: return "Центральный Keenetic принимает подключения WireGuard по UDP. Используйте публичный IP или прямое DNS-имя. Облачный адрес веб-панели для этого не подходит."
        case .zeroTier: return "Частная сеть без собственного сервера. Проверьте поддержку компонента на втором Keenetic и установите клиент на Mac. Одобрите только эти устройства."
        case .current: return "Используйте уже действующий частный маршрут от Mac до второго Keenetic. Уточните адреса обеих сторон и права доступа к HTTPS."
        }
    }
}
struct PrivatePath:Codable,Equatable {
    let kind:HubKind
    let router:String
    let client:String
    static func ipv4(_ s:String)->Bool {
        var addr = in_addr()
        return !s.utf8.contains(0) && inet_pton(AF_INET,s,&addr) == 1
    }
    static func local(_ ip:String)->Bool {
        ipv4(ip) && Site.address("http://"+ip) == "http://"+ip
    }
    var valid:Bool {Self.local(router) && Self.local(client) && router != client}

    // Resolve only the configured TLS name. Do not select one answer if
    // another answer could address a different endpoint (including IPv6).
    static func addresses(_ host:String) throws -> Set<String> {
        var list:UnsafeMutablePointer<addrinfo>?
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        guard getaddrinfo(host,nil,&hints,&list) == 0, let head=list else {throw Problem.privateDNS}
        defer {freeaddrinfo(head)}
        var node = list
        var results = Set<String>()
        while let record=node?.pointee {
            var buffer=[CChar](repeating:0,count:Int(NI_MAXHOST))
            guard record.ai_family == AF_INET,
                  getnameinfo(record.ai_addr,record.ai_addrlen,&buffer,socklen_t(buffer.count),nil,0,NI_NUMERICHOST) == 0
            else {throw Problem.privateDNS}
            results.insert(String(cString:buffer))
            node = record.ai_next
        }
        return results
    }
    // A connected datagram socket selects a source IP without sending data.
    static func sourceIP(_ ip:String) throws -> String {
        var peer=sockaddr_in()
        peer.sin_len=UInt8(MemoryLayout<sockaddr_in>.size)
        peer.sin_family=sa_family_t(AF_INET)
        peer.sin_port=UInt16(443).bigEndian
        guard inet_pton(AF_INET,ip,&peer.sin_addr)==1 else {throw Problem.noPath}
        let fd=socket(AF_INET,SOCK_DGRAM,0)
        guard fd >= 0 else {throw Problem.noPath}
        defer {close(fd)}
        let status=withUnsafePointer(to:&peer){ addr in
            addr.withMemoryRebound(to:sockaddr.self,capacity:1) {connect(fd,$0,socklen_t(MemoryLayout<sockaddr_in>.size))}
        }
        var src=sockaddr_in()
        var size=socklen_t(MemoryLayout<sockaddr_in>.size)
        let result=withUnsafeMutablePointer(to:&src){addr in
            addr.withMemoryRebound(to:sockaddr.self,capacity:1){getsockname(fd,$0,&size)}
        }
        var buf=[CChar](repeating:0,count:Int(INET_ADDRSTRLEN))
        guard status == 0, result == 0, inet_ntop(AF_INET,&src.sin_addr,&buf,socklen_t(buf.count)) != nil else {throw Problem.noPath}
        return String(cString:buf)
    }
    func verify(host:String, resolve:(String)throws->Set<String> = Self.addresses,
                source:(String)throws->String = Self.sourceIP) throws {
        guard valid, try source(router) == client else {throw Problem.noPath}
        guard try resolve(host) == [router] else {throw Problem.privateDNS}
    }
}
struct AccessPlan:Codable,Equatable {
    var first:FirstContact = .onsite
    var kind:HubKind = .vps
    var endpoint = ""
    var port = "51820"
    var router = ""
    var client = ""
    var panel = ""
    var path:PrivatePath {PrivatePath(kind:kind,router:router,client:client)}
    enum Field: Hashable {case endpoint,port,router,client,panel}
    struct Issue:Error {let field:Field;let message:String}
    static func hostName(_ s:String)->Bool {
        if PrivatePath.ipv4(s) {return true}
        guard s.utf8.count <= 253, s.contains("."), s.last?.isLetter == true else {return false}
        return s.split(separator:".",omittingEmptySubsequences:false).allSatisfy {
            !$0.isEmpty && $0.count <= 63 && $0.first != "-" && $0.last != "-" &&
            $0.allSatisfy {c in c.isASCII && (c.isLetter || c.isNumber || c == "-")}
        }
    }
    func sanitized() throws -> Self {
        var p=self
        for key in [\Self.panel, \Self.endpoint, \Self.port, \Self.router, \Self.client] {
            p[keyPath:key] = self[keyPath:key].trimmingCharacters(in:.whitespacesAndNewlines)
        }
        if !kind.wireguard {p.endpoint="";p.port="51820"}
        if !p.endpoint.isEmpty && (!Self.hostName(p.endpoint) || PrivatePath.local(p.endpoint)) {
            throw Issue(field:.endpoint,message:"Укажите публичный IPv4 или имя узла без протокола и порта.")
        }
        if UInt16(p.port) == nil || UInt16(p.port) == 0 || !p.port.allSatisfy({$0.isNumber}) {
            throw Issue(field:.port,message:"Порт UDP должен быть от 1 до 65535.")
        }
        if !p.router.isEmpty && !PrivatePath.local(p.router) {
            throw Issue(field:.router,message:"Укажите частный IPv4 роутера внутри VPN без маски.")
        }
        if !p.client.isEmpty && (!PrivatePath.local(p.client) || p.router == p.client) {
            throw Issue(field:.client,message:"Укажите отдельный частный IPv4 этого Mac внутри VPN.")
        }
        if !p.panel.isEmpty {
            guard let url=Site.address(p.panel),url.hasPrefix("https://"),
                  let host=URL(string:url)?.host,Self.hostName(host),!PrivatePath.ipv4(host) else {
                throw Issue(field:.panel,message:"Нужно DNS-имя из сертификата панели без пути, логина и пароля.")
            }
            p.panel=url
        }
        return p
    }
    var instructions:String {
        let r=router.isEmpty ? "IP роутера" : router
        let c=client.isEmpty ? "IP Mac" : client
        let portHTTPS=URL(string:panel)?.port ?? 443
        let host=URL(string:panel)?.host ?? "Имя панели"
        let target=(endpoint.isEmpty ? "имя узла" : endpoint)+":"+port
        var lines=[String]()
        if kind.wireguard {
            lines.append(kind == .vps ?
                "VPS. Настройте WireGuard на UDP "+port+". Разрешите пересылку IPv4 между пирами только для указанного ниже соединения и ответов. Сохраните исходные адреса без NAT." :
                "Центральный Keenetic. Выберите отдельное подключение WireGuard с портом UDP "+port+". Разрешите пересылку между пирами только для указанного ниже соединения и ответов.")
            lines += [
                "На узле создайте два пира. В AllowedIPs укажите для роутера "+r+"/32, для Mac "+c+"/32. У каждого узла своя пара ключей.",
                "На втором Keenetic укажите узел "+target+", открытый ключ узла, AllowedIPs "+c+"/32 и PersistentKeepalive 25 с. Проверьте обратный маршрут к Mac.",
                "На Mac укажите тот же узел, его открытый ключ и AllowedIPs "+r+"/32. Не заменяйте маршрут по умолчанию."]
        } else if kind == .zeroTier {
            lines.append("Одобрите Mac и роутер в закрытой сети ZeroTier. Закрепите их адреса. Ограничьте обмен правилами сети. Не публикуйте маршруты домашних подсетей.")
        } else {
            lines.append("Проверьте маршрут с Mac к "+r+"/32 и обратный маршрут к "+c+"/32. Удалённый рабочий стол сам по себе такого маршрута не создаёт.")
        }
        lines.append("На VPN-интерфейсе второго Keenetic разрешите "+c+" → "+r+" только по TCP на порт "+String(portHTTPS)+". Остальные новые входящие соединения запретите. Не открывайте веб-панель на WAN.")
        lines.append("В частном DNS для Mac направьте "+host+" только на "+r+". Проверьте, что при выключенном VPN доступ к панели извне отсутствует.")
        return lines.enumerated().map {String($0.offset+1)+". "+$0.element}.joined(separator:"\n\n")
    }
}
