import SwiftUI

// In-memory replacements for the session and the credentials/transport.
// Includes the application's own controls, request, and JSON decoder.
final class Overview: ObservableObject {
    var sites=[Site(name:"Sample",base:"https://router.invalid",upstream:false,autoMode:.enabled,useManagementTunnel:true)]
    struct Reading { var live=true }
    var state: [UUID:Reading]=[:]
    private var entries=[UUID:[AuditEntry]]()
    func recordAudit(_ entry:AuditEntry?,site:Site){if let entry {entries[site.id,default:[]].insert(entry,at:0)}}
    func audits(_ id:UUID)->[AuditEntry]{entries[id] ?? []}
    init(){state[sites[0].id]=Reading()}
    func check(_ site:Site){preconditionFailure("An unconfirmed write requested a refresh")}
}
final class SessionGate: ObservableObject {var model:Overview?}
extension Manager {
    static func run(_ job:Request)throws->VPNAnswer{
        precondition(job.op=="securityAudit" && !job.write && job.issued==0 && job.selected.isEmpty)
        let fixture=Data(#"{"Error":"","UPnP":{"Events":[{"Key":"event-demo","At":1234,"When":"22.12.2026 12:53:50","Device":"Test phone","Mapping":"UDP 1234 → 192.168.1.12:1234","Proof":"По журналу DHCP","Identified":true}],"Notice":"New event","Updated":true},"Message":"","Revision":"example","Model":"Router","Writable":true,"Security":{"Summary":"Audit","Detail":"Checks","Partial":false},"Hardening":{"Issued":1111111111,"Access":"Validated","Tokens":"Tokens counted","Limit":"","Checks":"WPS, Telnet, UPnP","Storage":"Verified storage","Labels":{"WifiMaster0/AccessPoint0":"Отключить WPS · WifiMaster0/AccessPoint0","WifiMaster1/AccessPoint0":"Отключить WPS · WifiMaster1/AccessPoint0","telnet":"Отключить Telnet","upnp":"Отключить UPnP"},"Effects":{"WifiMaster0/AccessPoint0":"Wi-Fi","WifiMaster1/AccessPoint0":"Wi-Fi","telnet":"CLI","upnp":"Ports"},"Advice":["Manual check"],"Actions":["WifiMaster0/AccessPoint0","WifiMaster1/AccessPoint0","telnet","upnp"]}}"#.utf8)
        let result=try JSONDecoder().decode(VPNAnswer.self,from:fixture)
        precondition(result.Hardening?.confirmation(["telnet"])=="Отключить Telnet\n\nCLI")
        precondition(result.Hardening?.confirmation(["upnp"])=="Отключить UPnP\n\nPorts")
        return result
    }
}
