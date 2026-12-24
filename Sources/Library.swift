import Foundation

struct Library {
    let dir: URL
    init(_ url: URL? = nil) {
        dir = url ?? FileManager.default.urls(for:.applicationSupportDirectory,in:.userDomainMask)[0].appendingPathComponent("DomSet.local",isDirectory:true)
    }
    func save<T: Encodable>(_ value:T, file:String) throws {
        let fm = FileManager.default
        try fm.createDirectory(at:dir,withIntermediateDirectories:true,attributes:[.posixPermissions:0o700])
        let target = dir.appendingPathComponent(file)
        try JSONEncoder().encode(value).write(to:target,options:.atomic)
        try fm.setAttributes([.posixPermissions:0o600],ofItemAtPath:target.path)
    }
    func read<T: Decodable>(_ type:T.Type, _ file:String) -> T? {
        guard let data = try? Data(contentsOf:dir.appendingPathComponent(file)) else {return nil}
        return try? JSONDecoder().decode(type,from:data)
    }
    func sites() -> [Site] {
        let valid = read([Site].self,"sites.json")?.filter{Site.address($0.base) == $0.base} ?? []
        return valid.isEmpty ? Site.initial() : valid
    }
    func last(_ id: UUID) -> Snapshot? {read(Snapshot.self,id.uuidString+".json")}
    static func portStamp(_ id:UUID)->String {"upnp-read-"+id.uuidString+".json"}
    static func portFile(_ id:UUID)->String {"upnp-"+id.uuidString+".json"}
    func forgetPorts(_ id:UUID) throws {
        let stamp=dir.appendingPathComponent(Self.portStamp(id))
        if FileManager.default.fileExists(atPath:stamp.path) {try FileManager.default.removeItem(at:stamp)}
        let url=dir.appendingPathComponent(Self.portFile(id))
        if FileManager.default.fileExists(atPath:url.path) {try FileManager.default.removeItem(at:url)}
    }
    func forgetChecks(_ id:UUID) throws {
        let url=dir.appendingPathComponent("checks-"+id.uuidString+".json")
        if FileManager.default.fileExists(atPath:url.path) {try FileManager.default.removeItem(at:url)}
    }
    func forget(_ id: UUID) throws {
        let url = dir.appendingPathComponent(id.uuidString+".json")
        if FileManager.default.fileExists(atPath:url.path) {try FileManager.default.removeItem(at:url)}
    }
}
