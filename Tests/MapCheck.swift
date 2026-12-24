import Foundation

@main struct MapCheck {
    static func main() throws {
        var standbySite=Site(name:"Lab",base:"https://router.example.org",upstream:true,autoMode:.enabled)
        standbySite.useManagementTunnel=true
        precondition(standbySite.reserveLink(enabled:true)==nil)
        standbySite.useMacTunnel=false
        precondition(standbySite.reserveLink(enabled:false)==nil && standbySite.reserveLink(enabled:true) == .amnezia)
        var trial=standbySite
        try trial.select(.amnezia)
        precondition(trial.reserveLink(enabled:true) == .management && standbySite.link == .management)
        try trial.select(.local)
        precondition(trial.reserveLink(enabled:true)==nil)
        let oldData=try JSONEncoder().encode(standbySite)
        let same=try JSONDecoder().decode(Site.self,from:oldData)
        precondition(same==standbySite && same.localOnly==nil)
        let sites = (0..<5).map { Site(name:"Объект \($0)",base:"https://site\($0).example.org",upstream:false,autoMode:.enabled) }
        let batch = SiteReads(sites + [sites[0]])
        precondition(batch.total == 5)
        for i in 0..<3 {precondition(batch.take() == sites[i])}
        precondition(batch.take() == nil)
        precondition(batch.finish(sites[1].id) && !batch.finish(sites[1].id))
        precondition(batch.take() == sites[3] && batch.finish(sites[3].id))
        precondition(batch.take() == sites[4])
        for i in [2,0,4] {precondition(batch.finish(sites[i].id))}
        precondition(batch.progress == "Проверено 5 из 5")
        var copy = sites[1]
        copy.base = sites[0].base.uppercased()
        let shared = SiteReads([sites[0],copy,sites[2]])
        precondition(shared.take() == sites[0] && shared.take() == sites[2] && shared.take() == nil)
        precondition(shared.finish(sites[0].id) && shared.take() == copy)
        shared.stop()
        precondition(!shared.finish(copy.id) && shared.take() == nil)

        let interfaces: JSON = [
            "Wireguard0":["type":"Wireguard","state":"up","connected":"yes","wireguard":["peer":[["online":true]]]],
            "Wireguard1":["type":"Wireguard","state":"up","description":"Office","wireguard":["peer":[["online":false]]]],
            "Wireguard2":["type":"Wireguard","state":"down","connected":"yes"],
            "Wireguard3":["type":"Wireguard","state":"up","connected":"yes","wireguard":["peer":[["enabled":true]]]]
        ]
        let data = try RCI.read([.version:["model":"Lab","title":"5.2"],.internet:["internet":true],
                                .clients:["host":[["active":true],["active":false]]],.interface:interfaces])
        let warning = SiteCard(site:sites[0],reading:Reading(data:data,live:true))
        precondition(warning.attention && warning.diagnosis == "Без обмена · Office")
        precondition(warning.vpnLine == "1 из 4 · Без обмена 1 · Выключено 1 · Нет данных 1")
        var healthy = data
        healthy.tunnels?.remove(at:1)
        let ok = SiteCard(site:sites[1],reading:Reading(data:healthy,live:true))
        precondition(!ok.attention && ok.diagnosis == nil)
        let error = SiteCard(site:sites[2],reading:Reading(data:data,failure:.slow))
        let stale = SiteCard(site:sites[3],reading:Reading(data:data,pending:true))
        let draft = SiteCard(site:Site(name:"План",base:"",upstream:false),reading:Reading())
        let map = SiteSummary([warning,ok,error,stale,draft])
        precondition(map.checked == 3 && map.eligible == 4 && map.plans == 1 && map.online == 2 && map.attention == 2)
        precondition(map.vpnUp == 2 && map.vpnTotal == 7 && map.active == 2 && map.clients == 4)
        let old = SiteCard(site:sites[3],reading:Reading(data:data))
        precondition(old.snapshot == nil && !old.attention && old.status == "Нет свежих данных")
        var paused = sites[4]; paused.autoMode = .paused
        let login = SiteCard(site:paused,reading:Reading(data:data))
        precondition(login.login && login.attention && login.snapshot == nil)
        healthy.internet = false
        precondition(SiteCard(site:sites[0],reading:Reading(data:healthy,live:true)).attention)
        var vpn=sites[0]
        vpn.useManagementTunnel = true
        let now=Date()
        func sample(_ rx:Int?, uptime:Int=120, peer:String="test-link", count:Int=1) throws -> Snapshot {
            var p:JSON=["txbytes":1024,"public-key":peer,"online":true]
            if let rx {p["rxbytes"]=rx}
            let wg:JSON=["type":"Wireguard","state":"up","wireguard":["peer":Array(repeating:p,count:count)]]
            return try RCI.read([.version:["model":"Lab","title":"5"],.interface:["Wireguard3":wg],
                .system:["uptime":uptime]],time:now.addingTimeInterval(1))
        }
        var prior=try sample(12_000_000_000)
        prior.when=now
        let reduced=try sample(100)
        precondition(Availability.change(from:prior,to:reduced)?.contains("Wireguard3")==true)
        let restarted=try sample(1,uptime:10)
        precondition(Availability.change(from:prior,to:restarted)?.contains("перезагрузка")==true)
        for fresh in [try sample(nil), try sample(5,peer:"new-id"), try sample(4,count:2),
                      try sample(-2), try sample(13_000_000_000)] {
            precondition(Availability.change(from:prior,to:fresh)==nil)
        }
        let failure=Availability.record(site:vpn,result:.vpnTCPTimeout,previous:prior,snapshot:nil,
            retry:.vpnTCPTimeout,millis:25505,history:[])
        precondition(failure[0].attempts==2 && !failure[0].ok && failure[0].route.contains("тайм-аут TCP"))
        precondition(Availability.route(vpn,.tunnel).contains("обмен не подтверждён"))
        precondition(!Availability.route(sites[0],.slow).contains("VPS"))
        var history=Availability.record(site:vpn,result:nil,previous:prior,snapshot:reduced,
            retry:.vpnTCPTimeout,millis:14221,history:failure)
        let recovery=history[0]
        precondition(recovery.ok && recovery.recovered && recovery.notice != nil && recovery.attempts==2)
        for i in 1...58 {
            history=Availability.record(site:vpn,result:nil,previous:reduced,snapshot:reduced,
                retry:nil,millis:i,history:history)
        }
        precondition(history.count==50 && history.last?.millis==9 && history.first?.millis==58)
        precondition(history.allSatisfy{$0.ok && !$0.recovered && $0.notice==nil && $0.attempts==1})
        let bytes=try JSONEncoder().encode(history + [recovery])
        let content=String(decoding:bytes,as:UTF8.self)
        precondition(!content.contains("test-link") && !content.contains("example.org") && !content.contains("public-key"))
        print("OK · Swift availability · timeout, recovery, counter reset, replacement, uptime, 50 results")
        print("OK · Swift map · 5 sites, shared path, cancellation, stale data, partial and offline peers, login")
    }
}
