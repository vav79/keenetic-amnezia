import Foundation
@main struct IPv6Check {
    static func texts(_ i:IPv6Info)->[String:String] {
        ["Scope":i.scope.rawValue, "MapTitle":i.mapTitle, "Title":i.title, "Detail":i.detail,
         "Warning":i.warning, "Evidence":i.evidence, "VPNRisk":i.vpnRisk, "BlockRisk":i.blockRisk,
         "LANText":i.lanText, "NAT66":i.nat66, "RouteText":i.routeText]
    }
    static func main() throws {
        let data=try Data(contentsOf:URL(fileURLWithPath:"Tests/ipv6-cases.txt"))
        let cases=try JSONSerialization.jsonObject(with:data) as! [JSON]
        precondition(cases.count>=33)
        let site=Site(name:"Lab",base:"https://router.example.org",upstream:false,autoMode:.enabled)
        var reports=[JSON](), decodedReports=[IPv6Info]()
        if CommandLine.arguments.count==2 {
            let fromGo=try Data(contentsOf:URL(fileURLWithPath:CommandLine.arguments[1]))
            reports=try JSONSerialization.jsonObject(with:fromGo) as! [JSON]
            decodedReports=try JSONDecoder().decode([IPv6Info].self,from:fromGo)
            precondition(reports.count==cases.count && decodedReports.count==cases.count)
        }
        for (index,row) in cases.enumerated() {
            let name=row["name"] as! String
            var inputs:[Endpoint:JSON]=[.version:["model":"Lab","title":"5.2"],.clients:["host":row["hosts"] ?? []]]
            inputs[.interface]=row["interfaces"] as? JSON
            inputs[.prefixes]=row["prefixes"] as? JSON
            inputs[.routes6]=row["routes"] as? JSON
            inputs[.subnets6]=row["subnets"] as? JSON
            let snapshot=try RCI.read(inputs)
            let info=snapshot.ipv6!
            if !reports.isEmpty {
                // Three presentations: Swift direct, Swift via VPN panel, Android and Windows via Go.
                let vpn=texts(decodedReports[index])
                for (key,value) in texts(info) {
                    precondition(reports[index][key] as? String==value && vpn[key]==value,name+" "+key)
                }
            }
            precondition(info.scope.rawValue==row["scope"] as? String,name)
            precondition(info.prefixesRead==(row["read"] as? Bool ?? false),name)
            let x=row["expect"] as? JSON
            let risk=(info.scope != .local && info.scope != .unknown) || x?["wan"] as? Bool == true
            if let x {
                let f=info.facts!
                precondition((f.GlobalInterfaces ?? [])==(x["interfaces"] as? [String] ?? []),name)
                precondition((f.NATCandidates ?? [])==(x["nat"] as? [String] ?? []),name)
                precondition((f.LocalNetworks ?? [])==(x["local"] as? [String] ?? []),name)
                precondition((f.DefaultRoutes ?? [])==(x["routes"] as? [String] ?? []),name)
                precondition(f.OutsideVPN==(x["wan"] as? Bool ?? false) && f.VPN==(x["vpn"] as? Bool ?? false),name)
                precondition(f.RoutesRead==(x["read"] as? Bool ?? false),name)
                precondition(f.SegmentsRead==(x["segments"] as? Bool ?? false),name)
                precondition(f.PublicLAN==(x["public"] as? Bool ?? false),name)
                if let level=x["evidence"] as? String {precondition(info.evidence==level,name)}
                precondition(info.nat66.contains("Возможен")==((f.NATCandidates ?? []).count>0),name)
            }
            let card=SiteCard(site:site,reading:Reading(data:snapshot,live:true))
            precondition(card.attention==risk && (card.diagnosis?.contains("обход") ?? false)==risk,name)
            precondition((snapshot.clients?.contains{$0.ipv6Global == true} ?? false)==(info.scope == .client),name)
            let stale=SiteCard(site:site,reading:Reading(data:snapshot,pending:true))
            precondition(!stale.attention && stale.snapshot==nil && stale.diagnosis==nil,name)
            let encoded=try JSONEncoder().encode(snapshot)
            let decoded=try JSONDecoder().decode(Snapshot.self,from:encoded)
            precondition(!String(decoding:encoded,as:UTF8.self).contains("::") && decoded.ipv6?.scope==info.scope,name)
        }
        let previous=try JSONDecoder().decode(IPv6Info.self,from:Data(#"{"Scope":"uplink","PrefixesRead":true}"#.utf8))
        precondition(previous.facts==nil && previous.risk && previous.routeText.contains("недоступна"))
        let old=Data(#"{"model":"Old","os":"5.1","when":1,"clients":[{"name":"TV","id":1,"ip":"0.0.0.0","mac":"—","details":"—","policy":"default"}]}"#.utf8)
        let prior=try JSONDecoder().decode(Snapshot.self,from:old)
        precondition(prior.ipv6==nil && prior.clients?.first?.ipv6Global==nil)
        print("OK · \(cases.count) IPv6 cases, attention, freshness, privacy and legacy data")
    }
}
