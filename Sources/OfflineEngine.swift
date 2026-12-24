import Foundation
import CryptoKit
// Offline IPC. This type has no access to the Keychain or the VPN profiles.
enum OfflineEngine {
    static func send(_ input: Data) throws -> Data {
        guard input.count < 3_500_000,
              let bin=Bundle.main.executableURL?.deletingLastPathComponent().appendingPathComponent("DomSetTunnel"),
              let data=try? Data(contentsOf:bin,options:.mappedIfSafe),
              SHA256.hash(data:data).map({String(format:"%02x",$0)}).joined()==TunnelBuild.digest else {throw Problem.binding}
        let p=Process(), a=Pipe(), b=Pipe()
        p.executableURL=bin;p.arguments=["--control"]
        p.environment=["GOTRACEBACK":"none","PATH":"/usr/bin:/bin"]
        p.standardInput=a;p.standardOutput=b;p.standardError=FileHandle.nullDevice
        try p.run()
        defer{if p.isRunning{p.terminate()}}
        let writer=a.fileHandleForWriting
        _=fcntl(writer.fileDescriptor,F_SETNOSIGPIPE,1)
        try writer.write(contentsOf:input)
        try writer.close()
        guard let output=try b.fileHandleForReading.readToEnd(),output.count<8_000_000 else{throw Problem.invalid}
        return output
    }
}

struct NetworkPulse:Codable {
    let At:Int64
    let Usage,Memory,Latest:String
    let Events:[String]?
    private struct Reply:Decodable{let Pulse:NetworkPulse}
    static func measure(_ s:Snapshot,_ memory:String)throws->NetworkPulse {
        let clients=(s.clients ?? []).map{ c -> JSON in
            ["ID":c.mac.lowercased(),"Name":c.name,"Status":c.active == true ? "online":"",
             "RX":c.receivedBytes.map(String.init) ?? "","TX":c.sentBytes.map(String.init) ?? ""]
        }
        let links=(s.tunnels ?? []).map{ t -> JSON in
            let p=t.peers.count==1 ? t.peers.first:nil
            return ["ID":t.id,"Name":t.name,"Tag":t.counterTag ?? t.name,
                    "Status":t.enabled == false ? "Выключен":t.live == true ? "На связи":t.enabled == true && t.live == false ? "Нет обмена":"Нет данных",
                    "RX":p?.rx.map(String.init) ?? "","TX":p?.tx.map(String.init) ?? ""]
        }
        let frame:JSON=["Uptime":s.uptime ?? 0,"HasVPN":s.tunnels != nil,"HasDevices":s.clients != nil,
                        "VPN":links,"Devices":clients,"Security":s.security?.partial == false ? s.security?.detail ?? "":""]
        let input:JSON=["Op":"observe","PreviousPulse":memory,"Frame":frame]
        return try JSONDecoder().decode(Reply.self,from:OfflineEngine.send(JSONSerialization.data(withJSONObject:input))).Pulse
    }
}

struct SetupReply:Decodable {
    let Error,Message:String?
    struct ImportedProfile:Decodable {
        let Client,Router,Endpoint:String
        let Options:[String:String]?
        let PrivateKey,PeerKey,PSK:Data
    }
    let Imported:ImportedProfile?
    static func run(_ spec:[String:String],file:String?=nil)async throws->Self {
        try await Task.detached {
            let q:[String:Any]=["Op":file==nil ? "onboard":"importLocalProfile","File":file ?? "","Onboard":spec]
            return try JSONDecoder().decode(Self.self,from:OfflineEngine.send(JSONSerialization.data(withJSONObject:q)))
        }.value
    }
}
