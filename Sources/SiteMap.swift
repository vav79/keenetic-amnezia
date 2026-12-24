import Foundation

// Each batch owns its pending work. A late reply cannot finish a newer batch.
final class SiteReads {
    private var waiting: [Site]
    private var active = [UUID:String]()
    let total: Int
    private(set) var completed = 0
    var progress: String { "Проверено \(completed) из \(total)" }
    init(_ targets: [Site]) {
        var seen = Set<UUID>()
        waiting = targets.filter { seen.insert($0.id).inserted }
        total = waiting.count
    }
    func take() -> Site? {
        guard active.count < 3,
              let i = waiting.firstIndex(where:{ !active.values.contains($0.base.lowercased()) })
        else { return nil }
        let site = waiting.remove(at:i)
        active[site.id] = site.base.lowercased()
        return site
    }
    func finish(_ id:UUID) -> Bool {
        guard active.removeValue(forKey:id) != nil else { return false }
        completed += 1
        return true
    }
    func stop() { waiting.removeAll(); active.removeAll() }
}

struct Reading {
    var data: Snapshot?
    var pending = false
    var failure: Problem?
    var attempt: Date?
    var live = false
    var viaReserve=false
    var retry: Problem?
    var result: Availability?
    var caption: String {
        if pending {return retry == nil ? "Проверка…" : "Повторная проверка…"}
        if let failure {return failure.label}
        return live ? (viaReserve ? "На связи · резервный VPN" : "На связи") : "Нет свежих данных"
    }
}

struct SiteCard: Identifiable {
    let site: Site
    let reading: Reading
    var id: UUID {site.id}
    var isPlan: Bool {!site.configured}
    var login: Bool {
        !isPlan && !reading.pending && !reading.live &&
        (site.autoMode != .enabled || reading.failure == .login)
    }
    var snapshot: Snapshot? {reading.live && !reading.pending && reading.failure == nil ? reading.data : nil}
    var idle: [Tunnel] {snapshot?.tunnels?.filter {$0.enabled == true && $0.live == false} ?? []}
    var attention: Bool {
        !isPlan && !reading.pending && (login || reading.failure != nil || snapshot?.internet == false || (snapshot?.security?.findings ?? 0)>0 || snapshot?.ipv6?.risk == true || !idle.isEmpty || reading.result?.notice != nil)
    }
    var status: String {
        if isPlan {return "План подключения"}
        if reading.pending {return reading.caption}
        if login {return "Требуется вход"}
        if reading.failure != nil {return "Ошибка проверки"}
        if snapshot == nil {return "Нет свежих данных"}
        return attention ? "На связи · Требует внимания" : "На связи"
    }
    var path: String {
        if site.hubActive {return reading.viaReserve && reading.live ? "Резерв · "+site.link.title : "DomSet Hub"}
        switch site.link {
        case .management: return "VPN управления"
        case .amnezia: return "AmneziaWG"
        case .local: return site.privatePath == nil ? "Прямое подключение" : "Частная сеть"
        }
    }
    var diagnosis: String? {
        if isPlan || reading.pending {return nil}
        if let error = reading.failure {return error.label}
        if login {return site.autoMode == .paused ? Problem.paused.label : "Настройте автовход в карточке объекта."}
        guard let data = snapshot else {return nil}
        var hints = [String]()
        if let notice=reading.result?.notice {hints.append(notice)}
        if data.internet == false {hints.append("Роутер на связи. Встроенная проверка не подтвердила доступ в интернет.")}
        if let info=data.ipv6,info.risk {hints.append(info.warning)}
        if !idle.isEmpty {
            let names = idle.prefix(2).map(\.name).joined(separator:", ")
            hints.append("Без обмена · " + names + (idle.count > 2 ? "  +\(idle.count - 2)" : ""))
        }
        let missing = [data.tunnels == nil ? "VPN" : nil, data.clients == nil ? "устройства" : nil].compactMap{$0}
        if !missing.isEmpty {hints.append("Нет данных · " + missing.joined(separator:", "))}
        return hints.isEmpty ? nil : hints.joined(separator:"\n")
    }
    var vpnLine: String {
        guard let data = snapshot, let links = data.tunnels else {return "Нет данных"}
        guard !links.isEmpty else {return "Нет туннелей"}
        let off = links.filter{$0.enabled == false}.count
        let unknown = links.count - links.filter{$0.live == true}.count - off - idle.count
        var line = data.totals
        if !idle.isEmpty {line += " · Без обмена \(idle.count)"}
        if off > 0 {line += " · Выключено \(off)"}
        if unknown > 0 {line += " · Нет данных \(unknown)"}
        return line
    }
}

struct SiteSummary {
    var online = 0, eligible = 0, attention = 0, plans = 0, checked = 0
    var vpnUp = 0, vpnTotal = 0, active = 0, clients = 0, vpnReports = 0, deviceReports = 0
    init(_ cards:[SiteCard]) {
        for card in cards {
            if card.isPlan {plans += 1; continue}
            if card.attention {attention += 1}
            if card.login {continue}
            eligible += 1
            if !card.reading.pending && (card.reading.failure != nil || card.snapshot != nil) {checked += 1}
            guard let data = card.snapshot else {continue}
            online += 1
            if let links = data.tunnels {
                vpnReports += 1
                vpnUp += links.filter{$0.live == true}.count
                vpnTotal += links.count
            }
            if let list = data.clients {
                deviceReports += 1
                active += list.filter{$0.active == true}.count
                clients += list.count
            }
        }
    }
}
