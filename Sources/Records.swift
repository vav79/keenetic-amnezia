import Foundation

struct AuditEntry:Codable {
    let At:Int64
    let Head,Body,Checks,Grade:String
    var line:String { Date(timeIntervalSince1970:Double(At)).formatted(date:.numeric,time:.shortened)+" · "+Head }
}
struct Place:Codable {
    var label="", lat="",lon=""
    static func file(_ id:UUID)->String{"place-"+id.uuidString+".json"}
    var point:CGPoint? {
        guard let x=Double(lon.replacingOccurrences(of:",",with:".")),
              let y=Double(lat.replacingOccurrences(of:",",with:".")),
              abs(x)<=180,abs(y)<=90 else{return nil}
        return CGPoint(x:x,y:y)
    }
}
struct Equipment:Codable,Equatable{
    var alias="",room="",kind="",vendor=""
    static func file(_ id:UUID)->String{"devices-"+id.uuidString+".json"}
    var clean:Equipment{
        func tidy(_ value:String)->String{String(value.trimmingCharacters(in:.whitespacesAndNewlines).prefix(64))}
        return Equipment(alias:tidy(alias),room:tidy(room),kind:tidy(kind),vendor:tidy(vendor))
    }
}
