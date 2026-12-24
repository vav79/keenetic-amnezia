import Foundation

/// A provider address is neither a routing test nor the IP of an individual client.
struct WANInfo: Codable {
    struct Row: Codable { let id, address, kind:String }
    var rows=[Row]()
    var summary:String {
        guard let first=rows.first else {return "Нет данных"}
        return rows.count>1 ? "Активных выходов · \(rows.count)" : title(first)
    }
    private func title(_ item:Row)->String {
        item.address.isEmpty ? "Нет данных об IPv4" : item.kind+" · "+item.address
    }
    var detail:String {
        rows.isEmpty ? "Не удалось определить активный выход провайдера." :
            rows.map{$0.id+" · "+title($0)}.joined(separator:"\n")
    }
    static func classify(_ raw:String)->(String,String) {
        let a=raw.split(separator:".",omittingEmptySubsequences:false).compactMap{UInt8($0)}
        guard a.count==4, a.map({String($0)}).joined(separator:".")==raw,
              raw != "0.0.0.0" else{return ("","Нет данных")}
        let (x,y,z,t)=(a[0],a[1],a[2],a[3])
        if x==10 || x==172 && (16...31).contains(y) || x==192 && y==168 {return (raw,"Частный")}
        if x==100 && (64...127).contains(y) {return (raw,"Диапазон CGNAT")}
        if x==0 || x==127 || x>=224 || x==169 && y==254 ||
           x==192 && y==0 && (z==0 && t != 9 && t != 10 || z==2) ||
           x==192 && y==88 && z==99 || x==198 && (y==18 || y==19 || y==51 && z==100) ||
           x==203 && y==0 && z==113 {return (raw,"Служебный")}
        return (raw,"Публичный («белый»)")
    }
    static func provider(_ id:String,_ o:JSON)->Bool {
        let level=string(o["security-level"])
        return IPv6Info.safeID(id)==id && IPv6Info.link(id,o) == .wan &&
            (flag(o["defaultgw"])==true || (flag(o["global"])==true && level=="public")) &&
            flag(o["connected"])==true && !["state","link","enabled"].contains{flag(o[$0])==false} &&
            o["wireguard"]==nil && level != "private" && level != "protected"
    }
    init(_ ifaces:JSON) {
        for id in ifaces.keys.sorted() {
            guard let o=ifaces[id] as? JSON, Self.provider(id,o) else{continue}
            let (ip,kind)=Self.classify(o["address"] as? String ?? "")
            rows.append(Row(id:id,address:ip,kind:kind))
        }
    }
}

// Read only these specific sections over pinned HTTPS after checking the model.
// No raw settings, identifiers, logins or keys are part of SecurityInfo.
enum AuditPath:String,CaseIterable {
    case service="service", web="ip/http", wifi="interface", telnet="ip/telnet", ssh="ip/ssh", cloud="cloud/control2"
    var path:String {"/rci/"+rawValue}
}
struct SecurityInfo: Codable {
    var summary:String
    var detail:String
    var findings:Int
    var partial:Bool
    static func accessPoint(_ id:String)->Bool {
        id.range(of:#"\AWifiMaster[0-9]{1,3}/AccessPoint[0-9]{1,3}\z"#,options:.regularExpression) != nil
    }
    static func read(_ d:[AuditPath:JSON],interfaces:JSON)->Self {
        guard !d.isEmpty else {return Self(summary:"Нет данных",detail:"Нет доступа к параметрам или нет ответа.",findings:0,partial:true)}
        var rows=[String](), count=0, partial=false
        func add(_ name:String,_ text:String,_ risk:Bool) {
            if text.contains("нет данных"){partial=true}
            if risk {count+=1}
            rows.append(name+" · "+text+(risk ? " · проверить" : ""))
        }
        func state(_ v:Any?)->String {flag(v).map{$0 ? "вкл." : "выкл."} ?? "нет данных"}
        func child(_ o:JSON?,_ key:String)->JSON? {o?[key] as? JSON}
        func level(_ o:JSON?)->String {
            let l=child(o,"security-level")
            return ["public","private","protected"].first{flag(l?[$0])==true} ?? "нет данных"
        }
        let service=d[.service], panel=d[.web]
        func listed(_ key:String)->String {
            if service?[key]==nil && flag(service?["http"])==true {return "нет в списке включённых"}
            return state(service?[key])
        }
        add("Веб-панель",level(panel),level(panel)=="public")
        for (name,key) in [("HTTPS","ssl"),("Защита входа","lockout-policy")] {
            let value=child(panel,key)?["enable"]
            add(name,state(value),flag(value)==false)
        }
        for (k,name) in [("telnet","Telnet"),("ssh","SSH"),("ftp","FTP"),("upnp","UPnP")] {
            let enabled=flag(service?[k])==true
            let scope=level(d[k=="telnet" ? .telnet : .ssh])
            let showScope=enabled && (k=="telnet" || k=="ssh")
            add(name,listed(k)+(showScope ? " · "+scope : ""),enabled && (k != "ssh" || scope=="public"))
        }
        let dav=level(child(panel,"webdav")), cloud=level(d[.cloud])
        add("WebDAV","уровень "+dav+" · служба "+listed("webdav"),dav=="public" || flag(service?["webdav"])==true)
        add("Cloud Control2","уровень "+cloud,cloud=="public")
        var active=[String](), coverage = !interfaces.isEmpty
        for (id,item) in interfaces where accessPoint(id) {
            let o=item as? JSON
            if flag(o?["state"])==false || flag(o?["enabled"])==false {continue}
            if flag(o?["state"])==true || flag(o?["connected"])==true {active.append(id)}
            else {coverage=false}
        }
        for wps in [true,false] {
            var hits=0, missing=false
            for id in active {
                let row=child(child(d[.wifi],id),wps ? "wps":"encryption")
                guard let value=flag(row?[wps ? "enabled":"enable"]) else{missing=true;continue}
                if value==wps {hits+=1}
            }
            var value=active.isEmpty ? "нет активных точек" : "\(hits) из \(active.count) активных точек"
            if missing || !coverage {value="обнаружено \(hits) · нет данных по части точек"}
            var title=wps ? "WPS включён":"Wi-Fi без шифрования"
            if wps && (missing || !coverage) {
                title="WPS"
                partial=true
                value=hits==0 ? "краткий ответ не содержит статуса. Сверьте дату расширенного аудита." :
                    "подтверждено включение на \(hits) · нет данных по части точек. Откройте «Проверить безопасность»."
            } else if wps && hits==0 && !active.isEmpty {
                title="WPS"
                value="выключен на \(active.count) из \(active.count) активных точек"
            }
            add(title,value,hits>0)
        }
        return Self(summary:"Замечаний · \(count)"+(partial ? " · неполные данные":""),
                    detail:rows.joined(separator:"\n"),findings:count,partial:partial)
    }
}
