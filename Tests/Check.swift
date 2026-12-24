import Foundation
@main struct Check {
    static func main() throws {
        precondition(Site.initial().count == 5 && Site.initial().filter{$0.upstream}.count == 3)
        for bad in ["http://1.1.1.1","http://192.168.01.1","http://172.32.0.1","http://192.168.1.1/other","https://u:pass@example.org","https://host:99999","file:///tmp/test","http://192.168.1.1?query"] {
            precondition(Site.address(bad) == nil,bad)
        }
        precondition(Site.address("http://192.168.1.1/") == "http://192.168.1.1")
        precondition(Site.address("router.example.org:443") == "https://router.example.org:443")
        precondition(Endpoint.allCases.allSatisfy{$0.path.hasPrefix("/rci/show/")})
        for first in FirstContact.allCases {
            for kind in HubKind.allCases {
                let plan = AccessPlan(first:first,kind:kind,endpoint:"vpn.example.org",router:"10.242.38.2",client:"10.242.38.10",panel:"router.example.org:8443")
                let valid = try plan.sanitized()
                precondition(valid.panel == "https://router.example.org:8443")
                precondition(valid.instructions.contains("8443") && !valid.instructions.contains("0.0.0.0/0"))
                precondition(valid.instructions.contains("vpn.example.org:51820") == kind.wireguard)
                precondition(valid.instructions.contains("10.242.38.2") && valid.instructions.contains("10.242.38.10"))
                let restored=try JSONDecoder().decode(AccessPlan.self,from:JSONEncoder().encode(valid))
                precondition(restored == valid)
                try valid.path.verify(host:"router.example.org",resolve:{_ in [valid.router]},source:{_ in valid.client})
                for resolution:Set<String> in [[], ["8.8.8.8"], [valid.router,"::1"], [valid.router,"10.242.38.3"]] {
                    do {
                        try valid.path.verify(host:"router.example.org",resolve:{_ in resolution},source:{_ in valid.client})
                        preconditionFailure("Wrong DNS accepted")
                    } catch Problem.privateDNS {}
                }
                do {
                    try valid.path.verify(host:"router.example.org",resolve:{_ in preconditionFailure("Source not verified before DNS")},source:{_ in "10.242.38.25"})
                    preconditionFailure("Wrong source accepted")
                } catch Problem.noPath {}
            }
        }
        let loopbackSource = try PrivatePath.sourceIP("127.0.0.1")
        let loopbackIPs = try PrivatePath.addresses("127.0.0.1")
        precondition(loopbackSource == "127.0.0.1" && loopbackIPs == ["127.0.0.1"])
        for bad in [AccessPlan(port:"0"),AccessPlan(port:"65536"),AccessPlan(endpoint:"user:pw@server.example.com"),
                    AccessPlan(endpoint:"http://vpn.example.org"),AccessPlan(endpoint:"192.168.1.1"),
                    AccessPlan(panel:"http://192.168.1.1"),AccessPlan(panel:"https://router.example.org/auth?q=1"),
                    AccessPlan(client:"8.8.8.8"),AccessPlan(router:"10.0.0.2",client:"10.0.0.2")] {
            precondition((try? bad.sanitized()) == nil)
        }
        print("OK · 12 setup combinations, private IP and DNS validation, socket routing, port checks")
        let v = ["model":"Test","title":"5.2"]
        let minimal = try RCI.read([.version:v])
        precondition(minimal.clients == nil && minimal.tunnels == nil && minimal.internet == nil)
        let fixture:JSON = ["Wireguard0":["type":"Wireguard","state":"up","connected":"no","wireguard":["peer":[["online":false,"last-handshake":2147483647]]]],"Wireguard1":["type":"Wireguard","state":"down","connected":"yes"],"OpenVPN0":["type":"OpenVPN","connected":"yes"]]
        let example = try RCI.read([.version:v,.interface:fixture,.clients:["host":[["ip":"10.0.0.1","active":false],["ip":"10.0.0.2","active":true]]]])
        precondition(example.clients?.first?.active == true && example.tunnels?.count == 3 && example.totals == "1 из 3")
        precondition(example.tunnels?.first(where:{$0.id=="Wireguard0"})?.peers.first?.handshakeText == "Нет данных об обмене")
        precondition((try? RCI.parse(Data("<html>login</html>".utf8))) == nil)
        let temp = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let mock = Library(temp)
        let list = Site.initial() + [Site(name:"6",base:"",upstream:false)]
        try mock.save(list,file:"sites.json")
        precondition(mock.sites() == list)
        try FileManager.default.removeItem(at:temp)
        print("OK · 5+ sites, address validation, incomplete data, VPN, clients, local storage")
        guard CommandLine.arguments.count > 1 else {return}
        let folder = URL(fileURLWithPath:CommandLine.arguments[1])
        var data = [Endpoint:JSON]()
        var time = Date.distantFuture
        for item in [Endpoint.version,.system,.interface,.clients] {
            let url = folder.appendingPathComponent(item.filename)
            data[item] = try RCI.parse(Data(contentsOf:url))
            time = min(time,try url.resourceValues(forKeys:[.contentModificationDateKey]).contentModificationDate ?? Date())
        }
        let snapshot = try RCI.read(data,time:time)
        print(snapshot.model,snapshot.os,"VPN",snapshot.totals,"Clients",snapshot.clients?.filter{$0.active == true}.count ?? -1,"/",snapshot.clients?.count ?? -1)
        let text = String(decoding:try JSONEncoder().encode(snapshot),as:UTF8.self)
        for secret in ["public-key","private-key","endpoint-address","ssid","service-tag"] { precondition(!text.contains(secret)) }
        if CommandLine.arguments.contains("--seed") {
            let db = Library()
            let sites = db.sites()
            guard let site = sites.first, site.base == "http://192.168.1.1", db.last(site.id) == nil, snapshot.model.contains("1810") else {throw Problem.unknownRouter}
            try db.save(sites,file:"sites.json")
            try db.save(snapshot,file:site.id.uuidString+".json")
            precondition(db.last(site.id)?.totals == snapshot.totals)
        }
    }
}
