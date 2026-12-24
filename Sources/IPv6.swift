import Foundation
import Darwin

// The map reads RCI directly. The VPN panel decodes the same facts from Go.
// Optional facts preserve build 17 snapshots. Never persist raw IPv6 addresses.
struct IPv6Info: Codable {
    enum Scope: String, Codable { case unknown, local, uplink, lan, client }
    enum CodingKeys: String, CodingKey { case scope = "Scope", prefixesRead = "PrefixesRead", facts = "Facts" }
    struct Facts: Codable {
        var GlobalInterfaces, NATCandidates, DefaultRoutes, LocalNetworks: [String]?
        var RoutesRead=false, SegmentsRead=false, OutsideVPN=false, VPN=false, PublicLAN=false, PublicPrefix=false
    }
    var scope: Scope = .unknown
    var prefixesRead = false
    var facts: Facts?
    private var f: Facts {facts ?? Facts()}
    var risk: Bool {scope == .client || scope == .lan || scope == .uplink || f.OutsideVPN}
    var title: String {
        switch scope {
        case .client: return "У устройства"
        case .lan: return "Глобальный префикс"
        case .uplink: return "На интерфейсе"
        case .local: return "Локальные адреса"
        case .unknown: return "Нет данных"
        }
    }
    private var interfaceIDs:[String] {
        var ids=[String]()
        for label in f.GlobalInterfaces ?? [] {
            let id=label.components(separatedBy:" /")[0]
            if !ids.contains(id) {ids.append(id)}
        }
        return ids
    }
    var mapTitle:String {
        let ids=interfaceIDs
        guard scope == .uplink,let first=ids.first else {return title}
        return first + (ids.count>1 ? " +\(ids.count-1)" : "")
    }
    var detail: String {
        var text: String
        switch scope {
        case .client: text = "У активного устройства есть глобальный IPv6."
        case .lan: text = "Обнаружен глобальный префикс или адрес локального сегмента."
        case .uplink: text = "На активном интерфейсе есть глобальный IPv6."
        case .local: text = "Видны только локальные адреса IPv6."
        case .unknown: text = "Роутер не сообщил адреса IPv6."
        }
        let labels=interfaceIDs.map{ id -> String in
            let lengths=(f.GlobalInterfaces ?? []).filter{$0.hasPrefix(id+" /")}.map{String($0.dropFirst(id.count+1))}
            return lengths.isEmpty ? id : id+" ("+lengths.joined(separator:", ")+")"
        }
        if !labels.isEmpty {text="Глобальный IPv6 · "+labels.joined(separator:", ")}
        return text + (prefixesRead ? "" : "  Нет данных о префиксах.")
    }
    var lanText:String {
        var text:String
        if f.PublicLAN {text="Есть глобальная адресация в локальной сети."}
        else if let ids=f.LocalNetworks,!ids.isEmpty {text="Локальная адресация · "+ids.joined(separator:", ")}
        else {text=f.SegmentsRead ? "В сегментах не видно глобальных адресов." : "Данные о сегментах недоступны."}
        return text + (f.PublicPrefix ? "  Есть глобальный префикс." : "")
    }
    var routeText:String {
        if let routes=f.DefaultRoutes,!routes.isEmpty {
            return routes.joined(separator:", ")+(f.RoutesRead ? "" : " (неполные данные)")
        }
        return f.RoutesRead ? "Основной маршрут IPv6 не найден." : "Таблица маршрутов недоступна."
    }
    var nat66:String {
        if let ids=f.NATCandidates,!ids.isEmpty {return "Возможен при /128 на "+ids.joined(separator:", ")+". Работа не подтверждена."}
        return scope == .unknown ? "Недостаточно данных." : "Признаков по /128 не найдено."
    }
    var vpnRisk:String {
        if f.OutsideVPN {return "Есть маршрут вне VPN. Трафик устройства не проверен."}
        if !f.RoutesRead {return "Недостаточно данных о маршрутах."}
        if f.VPN {return "Виден путь через VPN. Маршрут устройства не проверен."}
        if f.DefaultRoutes?.isEmpty == false {return "Не удалось определить тип выхода."}
        return "Основного маршрута вне VPN не видно."
    }
    var blockRisk:String {
        if !risk {return "Блокировка IPv6 не проверена."}
        if scope != .client && !f.PublicLAN && !f.PublicPrefix && f.NATCandidates?.isEmpty != false {
            return "Доступ устройств по IPv6 и обход запрета не подтверждены."
        }
        return "Обход возможен. Нужен тест на устройстве с запретом."
    }
    var evidence:String {
        if scope == .client {return "Подтверждён только адрес клиента"}
        if f.PublicLAN {return "Глобальная адресация в локальной сети"}
        if risk {return "Косвенные признаки"}
        if scope == .unknown || !f.RoutesRead || !prefixesRead || !f.SegmentsRead {return "Неполные данные"}
        return "Признаков выхода не найдено"
    }
    var warning: String {
        if f.OutsideVPN {return "Возможен обход VPN и блокировки по IPv6. Нужна проверка с устройства."}
        return risk ? "Возможен обход блокировки по IPv6. Проверьте доступ с устройства."
                    : "Блокировка IPv6 не проверена. Проверьте доступ с устройства."
    }
    private enum Kind: Int { case none, local, global }
    private static let keys = ["address","addresses","ip","prefix","prefixes","ipv6","ipv6-address",
                               "ipv6-addresses","ipv6-prefix","ipv6-prefixes","ip6","address6"]
    private static func address(_ raw: String) -> Kind {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard text.utf8.count <= 100, text.contains(":"), !text.utf8.contains(0) else {return .none}
        let parts = text.split(separator:"/", omittingEmptySubsequences:false)
        if parts.count == 2 {
            guard let bits = Int(parts[1]), String(bits)==parts[1], (3...128).contains(bits),
                  !parts[0].contains("%") else {return .none}
        } else if parts.count != 1 {return .none}
        let zones = parts[0].split(separator:"%",maxSplits:1,omittingEmptySubsequences:false)
        guard zones.count == 1 || !zones[1].isEmpty else {return .none}
        var ip = in6_addr()
        guard inet_pton(AF_INET6,String(zones[0]),&ip) == 1 else {return .none}
        return withUnsafeBytes(of: ip) { b in
            if (b[0] & 0xfe) == 0xfc || b[0] == 0xfe && b[1] & 0xc0 == 0x80 {return .local}
            guard b[0] & 0xe0 == 0x20 else {return .none}
            if b[0]==0x20 && b[1]==1 && (b[2]==0x0d && b[3]==0xb8 ||
                b[2]==0 && b[3]==2 && b[4]==0 && b[5]==0) {return .none}
            if b[0]==0x3f && b[1]==0xff && b[2] & 0xf0==0 {return .none}
            return .global
        }
    }
    private static func scan(_ value: Any, depth: Int = 0) -> Kind {
        guard depth<=6 else {return .none}
        if let text=value as? String {return address(text)}
        let children: [Any]
        if let row=value as? JSON {
            guard usable(row) else {return .none}
            children=keys.compactMap{row[$0]}
        } else if let list=value as? [Any] {children=list}
        else {return .none}
        var best=Kind.none
        for child in children {
            let item=scan(child,depth:depth+1)
            if item == .global {return .global}
            if item == .local {best = .local}
        }
        return best
    }
    static func clientGlobal(_ row: JSON) -> Bool {flag(row["active"]) == true && scan(row) == .global}
    private mutating func record(_ kind:Kind, source:Scope) {
        if kind == .local && scope == .unknown {scope = .local}
        if kind == .global && scope != .client && !(scope == .lan && source == .uplink) {scope=source}
    }
    private static func usable(_ row:JSON)->Bool {
        !["enabled","active","state","connected","valid-lifetime"].contains{flag(row[$0])==false}
            && flag(row["tentative"]) != true && flag(row["expired"]) != true
    }
    static func safeID(_ value:String)->String {
        guard value.utf8.count<=63, value.range(of:#"\A[A-Za-z][A-Za-z0-9._/-]*\z"#,options:.regularExpression) != nil
        else {return "неизвестный интерфейс"}
        return value
    }
    enum Link {case lan,wan,vpn,other}
    static func link(_ id:String,_ row:JSON)->Link {
        let names=[id.lowercased(),string(row["type"])?.lowercased() ?? ""]
        for name in names {
            if name=="home" || name=="guest" || name.hasPrefix("bridge") {return .lan}
            if ["wireguard","amneziawg","openvpn","ipsec","ikev2","sstp","openconnect","zerotier","pptp","l2tp","vpn"].contains(where:name.hasPrefix) {return .vpn}
        }
        for name in names {
            if ["gigabitethernet","fastethernet","ethernet","isp","wan","pppoe","usblte","usbmodem","lte","mobile","wifista","vlan"].contains(where:name.hasPrefix) {return .wan}
        }
        return .other
    }
    // A route to a single host or a peer's AllowedIPs cannot establish NAT66.
    private static func assigned(_ value:Any, bits:Int?=nil,depth:Int=0, record:(Int?)->Void) {
        guard depth<=6 else {return}
        if let raw=value as? String,address(raw) == .global {
            let parts=raw.trimmingCharacters(in:.whitespacesAndNewlines).split(separator:"/")
            record(parts.count==2 ? Int(parts[1]) : bits)
        } else if let row=value as? JSON,usable(row) {
            var length=bits
            if let raw=row["prefix-length"] {
                let text=String(describing:raw)
                length=Int(text).flatMap{String($0)==text && (3...128).contains($0) ? $0 : nil}
            }
            for key in ["address","addresses","ipv6","ip","ipv6-address","ipv6-addresses","ip6","address6"] {
                if let child=row[key] {assigned(child,bits:length,depth:depth+1,record:record)}
            }
        } else if let list=value as? [Any] {
            for item in list {assigned(item,bits:bits,depth:depth+1,record:record)}
        }
    }
    private static func remember(_ bag:inout [String]?,_ text:String) {
        var list=bag ?? []
        guard list.count<64,!list.contains(text) else {return}
        list.append(text)
        bag=list.sorted()
    }
    static func detect(interfaces:JSON,hosts:[JSON],prefixes:JSON?,routes:JSON?=nil,subnets:JSON?=nil)->Self {
        var info=Self(), facts=Facts()
        var kinds=[String:Link](), down=Set<String>(), aliases=[String:String]()
        for (key,value) in interfaces {
            guard let row=value as? JSON else {continue}
            let id=safeID(key), kind=link(key,row)
            kinds[id]=kind
            if let alias=string(row["interface-name"]),alias != id {
                aliases[alias]=(aliases[alias] ?? id)==id ? id : ""
            }
            guard usable(row) else {down.insert(id);continue}
            guard ["state","connected","link"].contains(where:{flag(row[$0])==true}) else {continue}
            let k=scan(row)
            info.record(k,source:kind == .lan ? .lan : .uplink)
            if k == .global {
                if kind == .lan {facts.PublicLAN=true}
                assigned(row) { bits in
                    remember(&facts.GlobalInterfaces,id+(bits.map{" /\($0)"} ?? ""))
                    if kind != .lan && bits==128 {remember(&facts.NATCandidates,id)}
                }
            }
        }
        func resolve(_ raw:String)->String {
            if kinds[raw]==nil,let alias=aliases[raw],!alias.isEmpty {return alias}
            return safeID(raw)
        }
        for row in hosts where flag(row["active"])==true {info.record(scan(row),source:.client)}
        if let p=prefixes,p["error"]==nil {
            for key in ["prefix","prefixes"] {
                guard let entries=p[key] else {continue}
                let kind=scan(entries)
                if kind != .none || (entries as? [Any])?.isEmpty == true {info.prefixesRead=true}
                if kind == .global {facts.PublicPrefix=true}
                info.record(kind,source:.lan)
            }
        }
        if let r=routes,r["error"]==nil,let rows=(r["route6"] ?? r["route"]) as? [Any] {
            facts.RoutesRead=true
            for raw in rows {
                guard let row=raw as? JSON else {facts.RoutesRead=false;continue}
                guard usable(row),!["disabled","reject","blackhole"].contains(where:{flag(row[$0])==true}) else {continue}
                let dest=string(row["destination"]) ?? ""
                let parts=(dest=="default" ? "::/0" : dest).split(separator:"/",omittingEmptySubsequences:false)
                var ip=in6_addr()
                guard parts.count==2,let length=Int(parts[1]),String(length)==parts[1],(0...128).contains(length),
                      inet_pton(AF_INET6,String(parts[0]),&ip)==1 else {facts.RoutesRead=false;continue}
                guard length<=1,withUnsafeBytes(of:ip,{b in
                    (b[0]==0 || (length==1 && b[0]==128)) && b.dropFirst().allSatisfy{$0==0}
                }) else {continue}
                let id=resolve(string(row["interface"]) ?? "")
                guard !down.contains(id) else {continue}
                var tag="Другой"
                switch kinds[id] ?? link(id,[:]) {
                case .wan: facts.OutsideVPN=true;tag="Провайдер"
                case .vpn: facts.VPN=true;tag="VPN"
                default:break
                }
                remember(&facts.DefaultRoutes,tag+(length==1 ? " (часть /1)" : "")+" · "+id)
            }
        }
        if let s=subnets,s["error"]==nil {
            var rows=s["subnet"] as? [Any]
            if let map=s["subnet"] as? JSON {rows=map["interface"]==nil ? Array(map.values) : [map]}
            if let rows {
                facts.SegmentsRead=true
                for item in rows {
                    guard let row=item as? JSON,let name=string(row["interface"]) else {facts.SegmentsRead=false;continue}
                    let id=resolve(name)
                    guard !down.contains(id),usable(row) else {continue}
                    let k=scan(row)
                    if k == .global {facts.PublicLAN=true}
                    if k == .local {remember(&facts.LocalNetworks,id)}
                    info.record(k,source:.lan)
                }
            }
        }
        info.facts=facts
        return info
    }
}
