import SwiftUI
import AppKit

@main @MainActor struct RouteCheck {
    static func main() throws {
        NSApplication.shared.setActivationPolicy(.accessory); NSApp.finishLaunching()
        NSApp.accessibilitySetValue(true,forAttribute:NSAccessibility.Attribute(rawValue:"AXEnhancedUserInterface"))
        let ip="9.9.9.9"
        for invalid in ["::1","10.0.0.1","127.0.0.1","192.168.3.8","169.254.1.1","100.64.0.1","192.0.2.1","224.0.0.8","example.org","1.1.1.1?x"]{
            precondition(!GeoIP.publicV4(invalid))
        }
        let geo=Data(#"{"success":true,"ip":"9.9.9.9","city":"Test","region":"State","country":"Country"}"#.utf8)
        let text=try GeoIP.parse(geo,ip:ip)
        precondition(text=="Test, State, Country")
        precondition((try? GeoIP.parse(geo,ip:"8.8.8.8"))==nil)
        let input=Data(#"{"Error":"","Message":"","Model":"","Revision":"","Writable":false,"Route":{"Total":4,"Unknown":1,"Paths":[{"ID":"Wireguard4","Name":"Demo","Local":"10.90.10.2","Count":3,"Replies":2}]}}"#.utf8)
        let traffic=try JSONDecoder().decode(VPNAnswer.self,from:input).Route!
        let mac="02:00:00:00:11:12"
        let link=VPNAnswer.VPNLine(ID:"Wireguard4",Name:"Demo",Endpoint:ip+":51820",IP:"10.90.10.2",MTU:1280,Active:true,Enabled:true,Protected:false,CanCreatePolicy:false)
        precondition(traffic.Paths.first!.server(in:[link])==ip)
        precondition(traffic.Paths.first!.server(in:[])==nil)
        func inspect(_ result:RouteResult?,busy:Bool=false)->[String] {
            let view=RouteRow(name:"Test phone",mac:mac,checking:busy,result:result,links:[link],check:{})
            return inspectView(view)
        }
        func inspectView<V:View>(_ view:V)->[String] {
            let host=NSHostingView(rootView:view)
            let window=NSWindow(contentRect:NSRect(x:0,y:0,width:700,height:600),styleMask:[.titled],backing:.buffered,defer:false)
            window.contentView=host
            window.isReleasedWhenClosed=false
            window.alphaValue=0.01
            window.orderFrontRegardless()
            defer {window.orderOut(nil)}
            host.layoutSubtreeIfNeeded()
            RunLoop.current.run(until:Date().addingTimeInterval(0.18))
            var output=[String]()
            func walk(_ item:Any,depth:Int=0){
                guard depth<18 else{return}
                // SwiftUI virtual nodes do not all conform to NSAccessibilityProtocol.
                guard let e=item as? NSAccessibilityProtocol else {
                    if let node=item as? NSObject {
                        func attribute(_ name:String) -> Any? {
                            let selector=NSSelectorFromString(name)
                            guard node.responds(to:selector) else{return nil}
                            return node.perform(selector)?.takeUnretainedValue()
                        }
                        let attrs=["accessibilityRole","accessibilityLabel","accessibilityTitle","accessibilityValue"]
                        let values=attrs.map{attribute($0) as? String ?? ""}
                        if values[0]=="AXButton"{precondition(!values[1].isEmpty || !values[2].isEmpty)}
                        output.append(values.joined(separator:" "))
                        for sub in attribute("accessibilityChildren") as? [Any] ?? [] {walk(sub,depth:depth+1)}
                    }
                    return
                }
                let name=e.accessibilityLabel() ?? ""
                let title=e.accessibilityTitle() ?? ""
                let value=(e.accessibilityValue() as? String) ?? ""
                let role=e.accessibilityRole()?.rawValue ?? ""
                // AppKit exposes native scrollbar steps as buttons identified by
                // their AX subrole. Keep checking every application button.
                let scrollStep=["AXIncrementArrow","AXDecrementArrow","AXIncrementPage","AXDecrementPage"]
                    .contains(e.accessibilitySubrole()?.rawValue ?? "")
                if role=="AXButton" && !scrollStep {precondition(!name.isEmpty || !title.isEmpty,"unnamed button")}
                output.append([role,name,title,value].joined(separator:" "))
                for child in e.accessibilityChildren() ?? [] {walk(child,depth:depth+1)}
            }
            walk(host)
            return output
        }
        let normal=inspect(RouteResult(mac:mac,traffic:traffic,error:nil))
        func verify(_ rows:[String],_ text:String,button:Bool=false){
            guard rows.contains(where:{ $0.contains(text) && (!button || $0.hasPrefix("AXButton"))}) else {
                print("Missing",text,rows);exit(1)
            }
        }
        var dual=Site(name:"Test",base:"https://router.example.org",upstream:false,useMacTunnel:true,useManagementTunnel:false)
        let login=inspectView(LoginRoutePicker(site:dual,selection:.constant(dual.loginLink)))
        for title in ["Локально","VPN управления","AmneziaWG"] {verify(login,title)}
        var pilot=dual
        pilot.autoMode = .enabled
        pilot.useHub=true
        let liveHub=inspectView(LoginRoutePicker(site:pilot,selection:.constant(pilot.loginLink)))
        verify(liveHub,"DomSet Hub")
        verify(liveHub,"Основной канал")
        verify(liveHub,"VPN управления")
        dual.useMacTunnel=nil
        let single=inspectView(LoginRoutePicker(site:dual,selection:.constant(dual.loginLink)))
        verify(single,"VPN управления")
        precondition(!single.contains(where:{$0.contains("AmneziaWG")}))
        print("OK · SwiftUI autologin route choices and unavailable profiles")
        let off=inspectView(CascadeFields(draft:.constant(CascadeDraft())))
        verify(off,"Каскад Amnezia")
        precondition(!off.contains(where:{$0.contains("Адрес VPN и UDP-порт Каскада")}))
        let on=inspectView(CascadeFields(draft:.constant(CascadeDraft(enabled:true,route:"8.8.4.4:35495",issue:"Проверьте сервер профиля"))))
        verify(on,"Проверьте сервер профиля")
        verify(on,"Строка SSH не подходит")
        verify(on,"8.8.4.4:35495")
        precondition(on.contains(where:{$0.hasPrefix("AXTextField") && $0.contains("Адрес VPN и UDP-порт Каскада")}))
        print("OK · SwiftUI cascade opt-in, endpoint label, hint and validation error")
        verify(normal,"Проверить маршрут",button:true)
        verify(normal,"Test phone")
        verify(normal,"Проверить регион узла",button:true)
        verify(normal,"соединений 3, с ответом 2")
        verify(normal,"определить выход")
        verify(normal,"ipwho.is")
        let empty=inspect(RouteResult(mac:mac,traffic:ClientTraffic(Total:0,Unknown:0,Paths:[]),error:nil))
        verify(empty,"Нет внешних")
        precondition(!empty.contains(where:{$0.contains("Проверить регион")}))
        verify(inspect(RouteResult(mac:mac,traffic:nil,error:"Connection unavailable")),"Connection unavailable")
        verify(inspect(nil,busy:true),"Проверяю соединения")
        let model=Overview(), gate=SessionGate()
        gate.model=model
        let site=model.sites[0]
        let security=inspectView(SecurityPanel(site:site).environmentObject(model).environmentObject(gate))
        verify(security,"Tokens counted")
        verify(security,"История UPnP · 1")
        verify(security,"Отключить WPS · WifiMaster0/AccessPoint0")
        verify(security,"Отключить WPS · WifiMaster1/AccessPoint0")
        verify(security,"Отключить Telnet")
        verify(security,"Отключить UPnP")
        verify(security,"Verified storage")
        verify(security,"Выбрано действий · 0")
        verify(security,"Применить действия",button:true)
        verify(security,"Проверить заново",button:true)
        verify(security,"Manual check")
        let sum=inspectView(SecurityOverview().environmentObject(model).environmentObject(gate))
        verify(sum,"Tokens counted")
        verify(sum,"История UPnP · 1")
        let folder=FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let db=Library(folder)
        defer {try? FileManager.default.removeItem(at:folder)}
        let record=try Manager.run(.init(site:site,op:"securityAudit")).UPnP!
        try db.save(record.Events,file:Library.portFile(site.id))
        precondition(db.read([VPNAnswer.PortEvent].self,Library.portFile(site.id))?.first?.Device=="Test phone")
        precondition(db.read([VPNAnswer.PortEvent].self,Library.portFile(UUID()))==nil)
        try db.forgetPorts(site.id)
        precondition(db.read([VPNAnswer.PortEvent].self,Library.portFile(site.id))==nil)
        precondition(!sum.contains(where:{$0.contains("Применить действия")}))
        print("OK · SwiftUI security actions, initial empty selection, read-only overview")
        print("OK · SwiftUI route states and native AX labels, roles, privacy text, GeoIP validation")
    }
}
