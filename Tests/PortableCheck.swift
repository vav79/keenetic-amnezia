import Foundation
import AppKit
@main @MainActor struct PortableCheck {
    struct Response:Decodable{let Error:String;let Plans:[PortablePlan]?;let Archive:String?}
    static func main() throws {
        let root=FileManager.default.temporaryDirectory.appendingPathComponent("domset-transfer-"+UUID().uuidString)
        let db=Library(root)
        defer {try? FileManager.default.removeItem(at:root)}
        var source=Site(name:"Дача",base:"https://router.example.org",upstream:true)
        source.autoMode = .enabled;source.useManagementTunnel = true
        source.accessPlan=AccessPlan(first:.helper,kind:.vps,endpoint:"hub.example.org",router:"10.5.0.4",client:"10.5.0.17",panel:source.base)
        try db.save(Place(label:"Север",lat:"67.20",lon:"33.1"),file:Place.file(source.id))
        try db.save(["02:00:00:00:00:02":Equipment(alias:"ТВ",room:"Зал")],file:Equipment.file(source.id))
        let plan=PortablePlan(source,db:db,labels:true)
        let obj=try JSONSerialization.jsonObject(with:JSONEncoder().encode(plan))
        let encoded=String(decoding:try JSONEncoder().encode(plan),as:UTF8.self)
        precondition(!encoded.contains("10.5.0.17") && !encoded.contains("autoMode") && !encoded.contains("useManagementTunnel"))
        func run(_ op:String,_ fields:JSON)throws->Response {
            let input:JSON=["Op":op,"Catalogue":fields]
            let data=try OfflineEngine.send(JSONSerialization.data(withJSONObject:input))
            return try JSONDecoder().decode(Response.self,from:data)
        }
        let password=UUID().uuidString+"пароль"
        let sealed=try run("exportPlans",["Plans":[obj],"Password":password])
        guard let archive=sealed.Archive,archive.hasPrefix("DOMSET1.") else{throw Problem.invalid}
        let opened=try run("importPlans",["Archive":archive,"Password":password])
        guard let plans=opened.Plans,plans.count==1 else{throw Problem.invalid}
        let other=Site(name:"First",base:"",upstream:false)
        try db.save([other],file:"sites.json")
        let m=Overview(db:db,observe:false)
        try m.appendPlans(plans)
        guard let restored=db.sites().last,db.sites().count==2 else{throw Problem.invalid}
        precondition(!restored.configured && restored.autoMode==nil && !restored.hasTunnel)
        precondition(restored.accessPlan?.panel==source.base && restored.accessPlan?.client=="" && restored.accessPlan?.router=="10.5.0.4")
        precondition(db.read(Place.self,Place.file(restored.id))?.label=="Север")
        precondition(db.read([String:Equipment].self,Equipment.file(restored.id))?.values.first?.room=="Зал")
        let again=try run("importPlans",["Archive":archive,"Password":password,"Existing":[obj]])
        precondition(again.Plans==nil)
        // Simulate an existing profile without touching system credentials.
        try db.save([source],file:"sites.json")
        try db.save(Place(label:"Оставить"),file:Place.file(source.id))
        var patch=plan;patch.Match=1
        let live=Overview(db:db,observe:false)
        try live.appendPlans([patch])
        precondition(db.sites()==[source] && db.read(Place.self,Place.file(source.id))?.label=="Оставить")
        precondition(db.read(Place.self,Place.file(source.id))?.lat=="67.20")
        var wrong=patch;wrong.Match=5
        try db.save(Place(label:"Оставить"),file:Place.file(source.id))
        do {try live.appendPlans([patch,wrong]);preconditionFailure("accepted bad target")}catch{}
        precondition(db.read(Place.self,Place.file(source.id))?.lat=="")
        let snap=try RCI.read([.version:["model":"Lab","title":"5.2"],.system:["uptime":20],
            .clients:["host":[["mac":"02:00:00:00:00:02","name":"ТВ","active":true,"rxbytes":"257","txbytes":"50"]]]])
        let event=try NetworkPulse.measure(snap,"")
        precondition(event.Usage.contains("257 Б") && event.Latest.isEmpty)
        print("OK · Swift / Go, portable plans, contacts, no client credentials, duplicate, merge, rollback, counters")
    }
}
