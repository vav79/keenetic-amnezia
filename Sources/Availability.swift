import Foundation

// Local results of completed polls only. Never persist URLs, credentials or raw responses.
struct Availability: Codable, Equatable {
    static let limit = 50
    var when: Date
    var link: String
    var ok: Bool
    var millis: Int
    var route: String
    var error: String?
    var first: String?
    var notice: String?
    var recovered: Bool
    var attempts: Int { first == nil ? 1 : 2 }
    var title: String {
        if !ok {return "Ошибка проверки"}
        if first != nil {return "На связи после повтора"}
        return recovered ? "Связь восстановлена" : "На связи"
    }
    static func route(_ site: Site, _ issue: Problem?) -> String {
        let local = site.link == .local
        let first = site.privatePath == nil ? "Прямое подключение" : "Частная сеть"
        var path = local ? first : "До VPS · VPN на связи"
        let outcome: String
        switch issue {
        case nil: outcome = site.base.hasPrefix("https://") ? "HTTPS и вход подтверждены" : "Данные получены"
        case .tunnel: return "До VPS · обмен не подтверждён\nПанель · нет данных"
        case .vpnTCPTimeout: outcome = "тайм-аут TCP до начала TLS"
        case .vpnPanel: outcome = "нет полного ответа HTTPS"
        case .vpnTLS: outcome = "TCP установлен, TLS не подтверждён"
        case .vpnResponse: outcome = "TLS установлен, нет полного ответа"
        case .tls: outcome = "сертификат не подтверждён"
        case .login,.vpnDenied,.refused,.rejected,.rateLimited,.cloudDenied,.unsupportedLogin,.changedLogin,.v4Signature,.badV4,.v4NoChallenge,.v4NoProof,.noNDW2:
            outcome = "получен ответ, вход не подтверждён"
        case .unknownRouter,.invalid,.redirect:
            outcome = "ответ не прошёл проверку"
        case .loginUncertain: outcome = "ответ на вход не получен"
        case .network,.slow:
            if !local {path = "До VPS · нет данных"}
            outcome = "опрос не завершён"
        default: return "Подключение не подтверждено\nПанель · нет данных"
        }
        return path + "\nПанель · " + outcome
    }
    static func change(from old: Snapshot?, to current: Snapshot?) -> String? {
        guard let old, let current, old.model == current.model, current.when > old.when else {return nil}
        if let a = old.uptime, let b = current.uptime, b > 0, b < a {
            return "Время работы уменьшилось. Возможна перезагрузка роутера."
        }
        guard let links = current.tunnels, let previous = old.tunnels else {return nil}
        let reset = links.compactMap { link -> String? in
            guard link.id.range(of:"^Wireguard[0-9]{1,3}$",options:.regularExpression) != nil,
                  link.enabled == true, link.peers.count == 1, let p = link.peers.first, p.enabled != false,
                  let before = previous.first(where: {$0.id == link.id && $0.name == link.name && $0.kind == link.kind}),
                  before.enabled == true, before.peers.count == 1,
                  before.counterTag == link.counterTag,
                  let prev = before.peers.first, prev.enabled != false,
                  let rx = p.rx, let tx = p.tx, let a = prev.rx, let b = prev.tx,
                  min(rx,tx,a,b) >= 0, rx < a || tx < b else {return nil}
            return link.id
        }.sorted()
        return reset.isEmpty ? nil : "Возможный сброс счётчиков VPN · " + reset.joined(separator:", ")
    }

    static func record(site:Site, result:Problem?, previous:Snapshot?, snapshot:Snapshot?,
                       retry:Problem?, millis:Int, history:[Self], now:Date = Date(), viaReserve:Bool=false) -> [Self] {
        let recent = history.first
        let chosen=site.hubActive && !viaReserve ? "hub" : viaReserve && !site.hubActive ? (site.reserveLink(enabled:true)?.rawValue ?? site.link.rawValue) : site.link.rawValue
        let path=viaReserve ? "Резервный VPN · " : site.hubActive ? "DomSet Hub · " : ""
        let row = Self(when:now, link:chosen, ok:result == nil,
            millis:max(0,millis),route:path+route(site,result),error:result?.label,first:retry?.label,
            notice:result == nil ? change(from:previous,to:snapshot) : nil,
            recovered:result == nil && recent?.ok == false && recent?.link == chosen)
        return [row] + history.prefix(limit-1)
    }
}
