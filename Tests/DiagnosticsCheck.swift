import Foundation
@main struct DiagnosticsCheck {
    static func main() throws {
        let obj=try RCI.parse(Data(contentsOf:URL(fileURLWithPath:CommandLine.arguments[1])))
        let addresses=obj["addresses"] as! [[String:String]]
        for x in addresses {precondition(WANInfo.classify(x["ip"]!).1==x["kind"])}
        let cases=obj["cases"] as! [JSON]
        for c in cases {
            let links=c["interfaces"] as! JSON, audit=c["audit"] as! [String:JSON]
            var d=[AuditPath:JSON]()
            for a in AuditPath.allCases {d[a]=audit[a.path]}
            let report=SecurityInfo.read(d,interfaces:links)
            let expected=c["security"] as! JSON
            precondition(report.findings==expected["Findings"] as! Int)
            precondition(report.partial==expected["Partial"] as! Bool)
            precondition(report.detail==expected["Detail"] as! String)
            precondition(report.summary==expected["Summary"] as! String)
            let wan=c["wan"] as! JSON
            var snapshot=try RCI.read([.version:["model":"Lab","title":"5.2"],.interface:links])
            precondition(snapshot.wanInfo?.summary==wan["Summary"] as? String)
            precondition(snapshot.wanInfo?.detail==wan["Detail"] as? String)
            snapshot.security=report
            let site=Site(name:"Test",base:"https://router.example.org",upstream:false,autoMode:.enabled)
            let current=SiteCard(site:site,reading:Reading(data:snapshot,live:true))
            precondition(current.attention==(report.findings>0))
            snapshot.internet=false
            let alert=SiteCard(site:site,reading:Reading(data:snapshot,live:true))
            precondition(alert.diagnosis?.contains("не подтвердила доступ")==true)
            let old=SiteCard(site:site,reading:Reading(data:snapshot,live:false))
            precondition(!old.attention && old.snapshot==nil && old.diagnosis==nil)
            let data=try JSONEncoder().encode(snapshot)
            precondition(!String(decoding:data,as:UTF8.self).contains("top-secret"))
            var doc=try RCI.parse(data)
            doc["security"]=nil;doc["wanInfo"]=nil
            let legacy=try JSONDecoder().decode(Snapshot.self,from:JSONSerialization.data(withJSONObject:doc))
            precondition(legacy.security==nil && legacy.wanInfo==nil)
        }
        print("OK · Swift/Go · \(addresses.count) IPv4 cases, \(cases.count) audit and WAN scenarios, stale and legacy snapshots")
    }
}
