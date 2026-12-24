import SwiftUI
import AppKit
import CryptoKit

struct VPNAnswer:Decodable {
    var Review:AuditEntry?
    struct Protection:Decodable {
        let Issued:Int64
        let Access,Tokens,Limit,Checks,Storage:String
        let Labels,Effects:[String:String]
        var available:String {
            var items=[String]()
            let points=Actions.filter{SecurityInfo.accessPoint($0)}.count
            if points>0 {items.append("WPS (точек · "+String(points)+")")}
            if Actions.contains("telnet"){items.append("Telnet")}
            if Actions.contains("upnp"){items.append("UPnP")}
            if Actions.contains("private-webdav"){items.append("Ограничить WebDAV")}
            if Actions.contains("private-cloud"){items.append("Ограничить Cloud Control2")}
            return items.joined(separator:", ")
        }
        func confirmation(_ ids:[String])->String {
            var lines=[String](), notes=[String]()
            for id in ids {
                if let title=Labels[id] {lines.append(title)}
                if let note=Effects[id], !notes.contains(note) {notes.append(note)}
            }
            return lines.joined(separator:"\n")+"\n\n"+notes.joined(separator:"\n")
        }
        let Advice,Actions:[String]
    }
    struct Audit:Decodable {
        let Summary,Detail:String
        let Partial:Bool
    }
    struct PortEvent:Codable,Identifiable {
        let Key,When,Device,Mapping,Proof:String
        let At:Int64
        let Identified:Bool
        var id:String {Key}
    }
    struct PortHistory:Decodable {
        let Limit:Int?
        var ReadAt:Int64?
        let Events:[PortEvent]
        let Updated:Bool
        var Notice:String
    }
    var UPnP:PortHistory?
    var Hardening:Protection?
    var Security:Audit?
    var IPv6:IPv6Info?
    var Route:ClientTraffic?
    let Error,Model,Revision:String
    var Message:String
    var CascadeFrom:String?
    var CascadeSavedKey:String?
    var returnAddresses:[String:String]?
    let Writable:Bool
    var Links:[VPNLine]?
    var Clients:[VPNDevice]?
    var Policies:[String]?
    var PolicyLabels:[String:String]?
    struct VPNLine:Decodable,Identifiable{
        let ID,Name,Endpoint,IP:String
        var CascadeKey:String?
        let MTU:Int
        var Detailed:String?
        let Active,Enabled,Protected,CanCreatePolicy:Bool
        var ChoiceName:String? = nil
        var DeleteBlock:String? = nil
        var DeleteNotice:String? = nil
        var CanRecover:Bool?
        var Recovery:String?
        var StartBlock:String? = nil
        var InPolicy:Bool? = nil
        var id:String{self.ID}
    }
    struct VPNDevice:Decodable,Identifiable {
        let Name,Mac,IP,Policy:String
        var CanSchedule:Bool?
        var Window:String?
        var ExpectedExit:String?
        let Protected,Active:Bool
        var IPv6Global:Bool?
        var Internet,AccessOp,AccessReceipt,AccessPolicy:String?
        var id:String{Mac}
    }
}
enum Manager {
    struct Request:Sendable{
        let site:Site
        var op="control",id="",mac="",policy="",name="",file="",revision="",model=""
        var mtu=0, endpoint=""
        var cascade:String?
        var expectedIP="", receipt=""
        var selected:[String]=[]
        var issued:Int64=0
        var internet:Bool {op=="blockInternet" || op=="restoreInternet"}
        var write:Bool{!["trafficSummary","control","preview","previewCascade","route","securityAudit"].contains(op)}
    }
    static func run(_ job:Request)throws->VPNAnswer{
        let site=job.site,host=job.site.host
        guard let bin=Bundle.main.executableURL?.deletingLastPathComponent().appendingPathComponent("DomSetTunnel"),
              let code=try? Data(contentsOf:bin,options:.mappedIfSafe),SHA256.hash(data:code).map({String(format:"%02x",$0)}).joined()==TunnelBuild.digest else {throw Problem.binding}
        var q:JSON=["Op":job.op,"File":job.file,"ID":job.id,"Name":job.name,"Mac":job.mac,"Policy":job.policy,"ExpectedIP":job.expectedIP,"MTU":job.mtu,"Endpoint":job.endpoint,
                    "Revision":job.revision,"Model":job.model,"Confirm":job.write]
        if let route=job.cascade {q["Cascade"]=route}
        if job.op=="assignGroup" {q["Selected"]=job.selected}
        if job.op=="securityAudit" {
            q["CollectUPnP"]=true
            let rows=Library().read([VPNAnswer.PortEvent].self,Library.portFile(site.id)) ?? []
            q["PreviousUPnP"]=try JSONSerialization.jsonObject(with:JSONEncoder().encode(Array(rows.prefix(100))))
        }
        if job.op=="applySecurity" {
            guard !job.selected.isEmpty,job.issued>0,!job.model.isEmpty,!job.revision.isEmpty else{throw Problem.binding}
            q["Selected"]=job.selected
            q["Issued"]=job.issued
        }
        if !["preview","previewCascade","externalIPv4"].contains(job.op){
            guard site.canManageVPN,site.autoMode == .enabled, site.privatePath==nil,
                  !host.isEmpty,Library().sites().contains(site) else{throw Problem.binding}
            let login=try LoginKeychain().read(site)
            let p=try MacTunnel.read(for:site)
            guard login.matches(site),job.model.isEmpty || login.model==job.model else{throw Problem.binding}
            let vault=AccessReceipts()
            if !["trafficSummary","route","securityAudit","applySecurity"].contains(job.op) {
                var records=try vault.load(site.id)
                if job.op=="blockInternet" {
                    try Task.checkCancellation()
                    records=try vault.update(site.id,mac:job.mac,receipt:job.receipt)
                }
                if job.internet && (job.receipt.isEmpty || records[job.mac] != job.receipt) {throw Problem.binding}
                q["AccessRecords"]=records
            }
            q["Host"]=host;q["Router"]=p.router;q["Model"]=login.model
            q["Profile"]=["Client":p.client,"Router":p.router,"Endpoint":p.endpoint,"Host":host,
                          "PrivateKey":p.privateKey.base64EncodedString(),"PeerKey":p.peerKey.base64EncodedString(),
                          "PSK":p.psk.base64EncodedString(),"TLSPin":login.serverKey.base64EncodedString(),"Options":p.options] as JSON
            switch login.secret{
            case .token(let token): q["Token"]=try RouterAccess.validate(token)
            case let .ndw4(user,key): q["User"]=user;q["V4Key"]=key
            case let .account(user,realm,digest):
                q["User"]=user;q["Realm"]=realm;q["Digest"]=digest
                if login.explicitNDW2 == true {q["ExplicitNDW2"]=true}
            }
        }
        let proc=Process(),inbox=Pipe(),out=Pipe()
        proc.executableURL=bin;proc.arguments=["--control"]
        proc.environment=["GOTRACEBACK":"none","PATH":"/usr/bin:/bin"]
        proc.standardInput=inbox;proc.standardOutput=out;proc.standardError=FileHandle.nullDevice
        let bytes=try JSONSerialization.data(withJSONObject:q)
        guard bytes.count<3500000 else{throw Problem.invalid}
        try Task.checkCancellation()
        try proc.run()
        defer{if proc.isRunning{proc.terminate()}}
        _=fcntl(inbox.fileHandleForWriting.fileDescriptor,F_SETNOSIGPIPE,1)
        try inbox.fileHandleForWriting.write(contentsOf:bytes)
        try inbox.fileHandleForWriting.close()
        let result=try out.fileHandleForReading.readToEnd() ?? Data()
        guard result.count<8000000,var v=try? JSONDecoder().decode(VPNAnswer.self,from:result) else {throw Problem.slow}
        if job.op=="securityAudit", v.Error.isEmpty, let history=v.UPnP, history.Updated {
            try Task.checkCancellation()
            let db=Library()
            guard db.sites().contains(site), history.Events.count<=100 else{throw Problem.binding}
            do {
                try db.save(history.Events,file:Library.portFile(site.id))
                if let at=history.ReadAt {try db.save(at,file:Library.portStamp(site.id))}
            }
            catch {v.UPnP?.Notice += " Не удалось сохранить историю на Mac."}
        }
        if v.Error.isEmpty,let links=v.Links,links.contains(where:{$0.CascadeKey != nil}) {
            do {
                if let key=v.CascadeSavedKey, job.cascade != nil, job.write {
                    v.returnAddresses=try AccessReceipts.cascades.rememberEndpoint(site.id,key:key,endpoint:job.endpoint)
                } else {
                    v.returnAddresses=try AccessReceipts.cascades.load(site.id)
                }
            } catch {
                v.Message += " Прежний адрес недоступен в Связке ключей. Для возврата используйте исходный профиль."
            }
        }
        if job.op=="restoreInternet" && v.Error.isEmpty && !v.Revision.isEmpty {
            do {_ = try AccessReceipts().update(site.id,mac:job.mac,receipt:job.receipt,removing:true)}
            catch {v.Message+=". Не удалось удалить локальную запись восстановления."}
        }
        return v
    }
}
struct VPNPanel:View{
    let site:Site
    var offline=false
    var initialPage=0
    @Environment(\.dismiss) var dismiss
    @EnvironmentObject var model:Overview
    @EnvironmentObject var gate:SessionGate
    @LocalState private var state:VPNAnswer?
    @LocalState private var message=""
    @LocalState private var file=""
    @LocalState private var summary=""
    @LocalState private var usage=""
    @LocalState private var name=""
    @LocalState private var editing=""
    @LocalState private var mtu=""
    @LocalState private var endpoint=""
    @LocalState private var importFrom=""
    @LocalState private var importCascade=CascadeDraft()
    @LocalState private var editCascade=CascadeDraft()
    @LocalState private var page=0
    @LocalState private var busy=false
    @LocalState private var changed=false
    @LocalState private var pending:Manager.Request?
    @LocalState private var explanation=""
    @LocalState private var selected:[String:String]=[:]
    @LocalState private var task:Task<Void,Never>?
    @LocalState private var routeResult:RouteResult?
    @LocalState private var checkingMac=""
    @LocalState private var picked=Set<String>()
    @LocalState private var groupPolicy=""
    @LocalState private var echoConsent=false
    private var groupRows:[VPNAnswer.VPNDevice] {
        (state?.Clients ?? []).filter{$0.Active && !$0.Protected && $0.AccessOp=="blockInternet"}
    }
    @ViewBuilder private var groupMenu:some View {
        if let v=state,v.Writable,groupRows.count>1,let choices=v.Policies,let labels=v.PolicyLabels {
            DisclosureGroup("Назначить политику группе") {
                VStack(alignment:.leading,spacing:8) {
                    Picker("Новая политика",selection:$groupPolicy){
                        Text("Выберите выход").tag("")
                        ForEach(choices,id:\.self){key in Text(labels[key] ?? key).tag(key)}
                    }.onChange(of:groupPolicy){_,_ in picked=[]}
                    ForEach(groupRows) { c in
                        Toggle(c.Name+" · "+c.Mac+" · "+(labels[c.Policy] ?? c.Policy),isOn:Binding(
                            get:{picked.contains(c.id)},set:{yes in if yes{picked.insert(c.id)}else{picked.remove(c.id)}}))
                        .disabled(groupPolicy.isEmpty || c.Policy==groupPolicy)
                    }
                    Button("Просмотреть изменения · \(picked.count)") {
                        let rows=groupRows.filter{picked.contains($0.id) && $0.Policy != groupPolicy}
                        guard rows.count==picked.count else{return}
                        var j=request("assignGroup");j.policy=groupPolicy;j.selected=rows.map(\.Mac)
                        let list=rows.map{$0.Name+" · "+$0.Mac+" · "+(labels[$0.Policy] ?? $0.Policy)}
                        ask(j,"Назначить «"+(labels[groupPolicy] ?? groupPolicy)+"»?\n"+list.joined(separator:"\n")+"\nСвязь может прерваться. Исключите узлы Mesh и устройства управления.")
                    }.disabled(picked.count<2 || picked.count>32 || groupPolicy.isEmpty)
                }.padding(.top,8)
            }.panel()
        }
        Button("Внешний IPv4 этого Mac…"){echoConsent=true}
            .confirmationDialog("api.ipify.org увидит адрес выхода этого Mac. Для сверки используйте Wi-Fi выбранного роутера.",isPresented:$echoConsent,titleVisibility:.visible) {
                Button("Проверить этот Mac"){run(Manager.Request(site:site,op:"externalIPv4"))}
            }
    }
    private func request(_ op:String)->Manager.Request{
        Manager.Request(site:site,op:op,revision:state?.Revision ?? "",model:state?.Model ?? "")
    }
    private func ask(_ job:Manager.Request,_ text:String){
        guard !busy,!job.revision.isEmpty else{return}
        explanation=text+(job.op=="recoverVPN" ? "\nБез сохранения конфигурации.":"\nБудет сохранена текущая конфигурация роутера. Завершите другие изменения перед подтверждением.");pending=job
    }
    private func previewCascade(_ job:Manager.Request, _ title:String) {
        guard !busy,let raw=job.cascade,gate.model === model else{return}
        var preview=Manager.Request(site:site,op:"previewCascade")
        preview.endpoint=job.endpoint;preview.cascade=raw
        busy=true;message=""
        task=Task {
            let check=preview
            let result=try? await Task.detached{try Manager.run(check)}.value
            guard !Task.isCancelled,gate.model === model else{return}
            busy=false
            if let result,result.Error.isEmpty,!result.Message.isEmpty {
                ask(job,title+"\n"+result.Message)
            } else {
                let reason=result?.Error ?? "Проверка не завершена. Повторите попытку."
                if job.op=="edit" {editCascade.issue=reason} else {importCascade.issue=reason}
                AccessibilityNotification.Announcement(reason).post()
            }
        }
    }
    private func run(_ job:Manager.Request){
        guard !busy, gate.model === model else{return}
        busy=true;message=""
        routeResult=nil
        checkingMac=job.op=="route" ? job.mac : ""
        task=Task{
            defer{busy=false;checkingMac=""}
            do{
                let work=Task.detached{try Manager.run(job)}
                let v=try await withTaskCancellationHandler(operation:{try await work.value},onCancel:{work.cancel()})
                guard !Task.isCancelled, gate.model === model else{return}
                if job.op=="trafficSummary" {usage=v.Error.isEmpty ? v.Message:v.Error;return}
                if job.op=="externalIPv4" {message=v.Error.isEmpty ? v.Message:v.Error;return}
                if job.op=="route" {
                    let error=v.Error.isEmpty ? nil : v.Error
                    routeResult=RouteResult(mac:job.mac,traffic:error==nil ? v.Route : nil,error:error)
                    routeResult?.announce()
                    return
                }
                if !v.Error.isEmpty{message=v.Error;if job.write || job.op=="control"{state=nil};if job.write{changed=true};return}
                if job.op=="preview"{summary=v.Message;file=offline ? "":job.file;importFrom=v.CascadeFrom ?? "";return}
                state=v;selected=[:];message=v.Message;editing=""
                picked=[];groupPolicy=""
                if job.write{changed=true;page=(job.op=="schedule" || job.op=="clearSchedule" || job.op=="assignGroup" || job.op=="assign" || job.op=="assignVPN" || job.internet) ? 1:0;file="";summary="";name=""}
            }catch{
                guard !Task.isCancelled, gate.model === model else{return}
                let failure=(error as? Problem)?.label ?? "Проверка не завершена. Обновите состояние."
                if job.op=="route"{
                    routeResult=RouteResult(mac:job.mac,traffic:nil,error:failure)
                    routeResult?.announce()
                }else{
                    if job.write || job.op=="control"{state=nil;selected=[:];editing=""}
                    if job.write {changed=true}
                    message=(job.internet ? "Результат неизвестен. " : "")+failure+(job.write ? "\nОбновите объект и проверьте изменения перед повтором." : "")
                }
            }
        }
    }
    private func pick(){
        let panel=NSOpenPanel();panel.canChooseDirectories=false;panel.allowsMultipleSelection=false
        guard panel.runModal() == .OK,let url=panel.url else{return}
        file="";summary="";importFrom="";importCascade=CascadeDraft()
        guard let h=try? FileHandle(forReadingFrom:url) else{message="Не удалось открыть файл.";return}
        defer{try? h.close()}
        guard let bytes=try? h.read(upToCount:524289),bytes.count<=524288 else{message="Максимальный размер файла 512 КБ.";return}
        var j=request("preview")
        j.file=String(data:bytes,encoding:.utf8) ?? ("vpn://"+bytes.base64EncodedString().replacingOccurrences(of:"+",with:"-").replacingOccurrences(of:"/",with:"_"))
        run(j)
    }
    @ViewBuilder func tunnel(_ t:VPNAnswer.VPNLine)->some View {
        VStack(alignment:.leading,spacing:9){
            HStack{
                VStack(alignment:.leading){
                    Text(t.Name).bold()
                    Text([t.ID,t.IP,t.Endpoint,"MTU \(t.MTU)"].filter{!$0.isEmpty}.joined(separator:"  ·  ")).foregroundStyle(.secondary).font(.caption)
                }
                Spacer()
                Badge(title:t.Active ? "На связи":t.Enabled ? "Нет обмена":"Выключен",color:t.Active ? teal:.secondary)
            }
            if let key=t.CascadeKey,let old=state?.returnAddresses?[key] {
                Label("Каскад Amnezia · прежний адрес "+old,systemImage:"arrow.triangle.branch")
                    .font(.callout).textSelection(.enabled)
            }
            if let d=t.Detailed,!d.isEmpty {Text(d).font(.callout)}
            if let reason=t.Recovery,!reason.isEmpty {Text(reason).font(.callout).fixedSize(horizontal:false,vertical:true)}
            if t.CanRecover == true, state?.Writable==true {
                Button("Перезапустить VPN") {
                    var j=request("recoverVPN");j.id=t.ID
                    ask(j,"Перезапустить "+t.Name+" ("+t.ID+")?\n"+(t.Recovery ?? ""))
                }.accessibilityLabel("Перезапустить VPN · "+t.Name)
            }
            if t.Protected || state?.Writable != true{Label("Защищённое подключение или только просмотр",systemImage:"lock").font(.caption)}
            else{
                if let reason=t.StartBlock,!reason.isEmpty{
                    Label(reason, systemImage:"exclamationmark.triangle").fixedSize(horizontal:false, vertical:true)
                }
                if let reason=t.DeleteBlock,!reason.isEmpty,!t.Enabled{
                    Label(reason, systemImage:"link").font(.callout).fixedSize(horizontal:false, vertical:true)
                }else if !t.Enabled,let impact=t.DeleteNotice,!impact.isEmpty{
                    Label("При удалении\n"+impact,systemImage:"person.2").font(.callout).fixedSize(horizontal:false, vertical:true)
                }
                HStack{
                    let action=t.Enabled ? "Выключить":"Включить"
                    Button(action){
                        var j=request(t.Enabled ? "stop":"start");j.id=t.ID
                        let context = t.InPolicy==true ? "\nТуннель используется в политике доступа." : ""
                        ask(j,action+" "+t.Name+" ("+t.ID+")? Это может повлиять на клиентов туннеля."+context)
                    }.disabled(t.StartBlock?.isEmpty == false)
                    if !t.Enabled{
                        Button(editing==t.ID ? "Закрыть настройки":"Настроить"){
                            editing=editing==t.ID ? "":t.ID
                            mtu=String(t.MTU);endpoint=t.Endpoint;editCascade=CascadeDraft()
                        }.accessibilityLabel((editing==t.ID ? "Закрыть настройки · ":"Настроить · ")+t.Name)
                        Spacer()
                        Button("Удалить",role:.destructive){
                            var j=request("retire");j.id=t.ID
                            ask(j,["Удалить \(t.Name) (\(t.ID))?",t.DeleteNotice ?? "","Для восстановления потребуется исходный файл."].filter{!$0.isEmpty}.joined(separator:"\n"))
                        }.disabled(t.DeleteBlock?.isEmpty != true || t.DeleteNotice==nil)
                         .accessibilityLabel("Удалить туннель "+t.Name)
                    }
                }
                if !t.Enabled && editing==t.ID {tunnelEditor(t)}
            }
        }.panel()
    }
    @ViewBuilder private func tunnelEditor(_ t:VPNAnswer.VPNLine)->some View {
        Divider()
        if let key=t.CascadeKey,!t.Active {
            if let old=state?.returnAddresses?[key] {
                Button("Вернуть прежний адрес"){
                    var j=request("edit");j.id=t.ID;j.mtu=t.MTU;j.endpoint=old
                    ask(j,t.Name+"\n"+t.Endpoint+" → "+old+"\nТуннель останется выключенным.")
                }
            } else {CascadeFields(draft:$editCascade)}
        }
        if !editCascade.enabled {
            HStack {
                Text("Сервер и порт")
                TextField("Сервер:порт",text:$endpoint).accessibilityLabel("Сервер и порт")
                Text("MTU")
                TextField("MTU",text:$mtu).frame(width:74).accessibilityLabel("MTU")
            }
        }
        Button(editCascade.enabled ? "Проверить каскад…":"Сохранить"){
            var j=request("edit");j.id=t.ID
            if editCascade.enabled {
                j.endpoint=t.Endpoint;j.mtu=t.MTU;j.cascade=editCascade.route
                previewCascade(j,t.Name+" · "+t.ID)
            } else {
                j.mtu=Int(mtu) ?? 0;j.endpoint=endpoint
                ask(j,"\(t.Name)\n\(t.Endpoint) → \(endpoint)\nMTU \(t.MTU) → \(mtu)")
            }
        }.buttonStyle(.borderedProminent)
    }
    private var policyTargets:[VPNAnswer.VPNLine]{ (state?.Links ?? []).filter{ $0.CanCreatePolicy } }
    @ViewBuilder private func internetRow(_ c:VPNAnswer.VPNDevice)->some View {
        if c.IPv6Global == true {
            Label("Глобальный IPv6-адрес",systemImage:"network").font(.callout.weight(.medium))
        }
        if c.AccessOp=="restoreInternet" {
            Text((state?.IPv6 ?? IPv6Info()).warning).font(.callout).fixedSize(horizontal:false,vertical:true)
        }
        if let status=c.Internet,!status.isEmpty {
            HStack(alignment:.center,spacing:10) {
                Label(status,systemImage:c.Protected ? "lock.shield" : "globe")
                    .font(.callout).fixedSize(horizontal:false,vertical:true)
                Spacer(minLength:0)
                if state?.Writable==true,let op=c.AccessOp,let token=c.AccessReceipt,!token.isEmpty,
                    let policy=c.AccessPolicy,!policy.isEmpty,op=="blockInternet" || op=="restoreInternet" {
                    let block=op=="blockInternet"
                    let title=block ? "Запретить интернет" : "Восстановить доступ"
                    Button(title) {
                        var job=request(op)
                        job.mac=c.id; job.receipt=token; job.expectedIP=c.IP
                        let detail=block
                            ? "Роутер применит запрет только к этому устройству. Сохраним политику «\(policy)» на этом Mac. Локальная сеть останется доступна. Убедитесь, что это не управляющее устройство или узел Mesh."
                            : "Снять запрет и вернуть исходную политику «\(policy)». Если выход недоступен, интернет может не заработать."
                        let caution=block ? "\n\n" + (state?.IPv6 ?? IPv6Info()).warning + " Мобильная сеть работает вне роутера." : ""
                        ask(job,"\(c.Name) · \(c.Mac)\n\(detail)\(caution)")
                    }.accessibilityLabel(title+" · "+c.Name+" · "+String(c.Mac.suffix(5)))
                }
            }
        }
    }
    @ViewBuilder func client(_ c:VPNAnswer.VPNDevice)->some View{
        let current=state?.PolicyLabels?[c.Policy] ?? c.Policy
        let choices=state?.Policies ?? []
        let listed=choices.contains(c.Policy)
        let choice=selected[c.id] ?? (listed ? c.Policy : "")
        VStack(alignment:.leading,spacing:10){
        HStack{
            VStack(alignment:.leading){
                Text(c.Name).bold()
                Text([c.IP,c.Mac].joined(separator:"  ·  ")).font(.caption)
                Text(c.AccessOp=="restoreInternet" ? "Исходная политика · "+(c.AccessPolicy ?? current) : "Сейчас · "+current).foregroundStyle(.secondary)
            }
            Spacer()
            if c.Protected || state?.Writable != true{
                if c.AccessOp=="restoreInternet" {Label("Запрет интернета",systemImage:"lock").font(.caption)}
                else {Label("Только просмотр",systemImage:"lock").font(.caption)}
            }
            else{
                Picker("Политика для "+c.Name,selection:Binding(get:{choice},set:{selected[c.id]=$0})){
                    if !listed { Text("Выберите выход").tag("").disabled(true) }
                    ForEach(choices,id:\.self){p in Text(state?.PolicyLabels?[p] ?? p).tag(p)}
                    if c.Active {
                        ForEach(policyTargets) { (t:VPNAnswer.VPNLine) in
                            Text("Новая политика · "+(t.ChoiceName ?? t.Name)).tag(t.ID)
                        }
                    }
                }.labelsHidden().frame(maxWidth:240)
                Button("Назначить"){
                    guard !choice.isEmpty else{return}
                    var j=request("assign");j.mac=c.id;j.policy=choice
                    if let tunnel=state?.Links?.first(where:{$0.ID==j.policy && $0.CanCreatePolicy}) {
                        j.op="assignVPN";j.id=tunnel.ID;j.policy=c.Policy
                        ask(j,"\(c.Name) · \(c.Mac)\n\(current) → отдельная политика через \(tunnel.ChoiceName ?? tunnel.Name). Без других выходов для этого клиента. VPN получает минимальный приоритет и может стать последним резервом общей сети. При недоступности VPN у клиента не будет интернета. Убедитесь, что это не управляющее устройство.")
                    }else{
                    ask(j,"\(c.Name) · \(c.Mac)\n\(current) → \(state?.PolicyLabels?[j.policy] ?? j.policy)\nМеняется только выбранное устройство. Убедитесь, что это не узел Mesh или ваше управляющее устройство.")
                    }
                }.disabled(choice.isEmpty || choice==c.Policy)
            }
        }
        internetRow(c)
        if c.CanSchedule == true, state?.Writable == true {
            DailyWindow(client:c) { interval,remove in
                var j=request(remove ? "clearSchedule":"schedule")
                j.mac=c.Mac;j.expectedIP=c.IP;j.name=interval
                ask(j,c.Name+" · "+c.Mac+"\n"+(remove ? "Снять расписание "+interval+"?":"Разрешить интернет только с "+interval+" ежедневно по часам роутера?")+"\nПроверьте время и часовой пояс. Связь может прерваться. Блокировку IPv6 нужно проверить отдельно.")
            }
        }
        if c.Active && PrivatePath.local(c.IP) {
            RouteRow(name:c.Name,mac:c.Mac,checking:checkingMac==c.id,
                     result:routeResult?.mac==c.id ? routeResult : nil,links:state?.Links ?? []) {
                var j=request("route");j.id=c.ExpectedExit ?? ""
                j.mac=c.id;j.expectedIP=c.IP;j.policy=c.Policy
                run(j)
            }
        }
        }.frame(maxWidth:.infinity,alignment:.leading).panel()
    }
    var body:some View {
        VStack(alignment:.leading,spacing:14){
            HStack{
                VStack(alignment:.leading){Text(offline ? "Проверка файла VPN":"Управление VPN").font(.title2.bold());Text(offline ? "Локально, без отправки данных на роутер":site.name+" · Защищённый канал").foregroundStyle(.secondary)}
                Spacer()
                if busy{ProgressView().controlSize(.small)}
                if !offline{Button("Обновить"){run(request("control"))}.disabled(busy)}
                Button("Готово"){dismiss()}.disabled(busy)
            }
            if !message.isEmpty{Text(message).foregroundStyle(.primary).padding(10).background(teal.opacity(0.1),in:RoundedRectangle(cornerRadius:10))}
            if !offline{Picker("Действие",selection:$page){Text("Туннели").tag(0);Text("Устройства").tag(1);Text("Добавить").tag(2)}.labelsHidden().pickerStyle(.segmented).disabled(busy)}
            ScrollView{
                LazyVStack(alignment:.leading,spacing:12){
                    switch offline ? 2:page{
                    case 0:
                        if state?.Writable == false{Text("Только просмотр. Для изменений требуется подтверждённый VPN управления и ОС 5.x.").foregroundStyle(.secondary)}
                        if state?.Links?.isEmpty != false && !busy{Text("Нет данных о туннелях")}
                        DisclosureGroup("История VPN · последние 30 опросов"){
                            ForEach(Array(model.linkHistory(site.id).enumerated()),id:\.offset){_,line in Text(line).font(.callout).padding(.bottom,5)}
                        }.panel()
                        ForEach(state?.Links ?? []) {t in tunnel(t)}
                    case 1:
                        if state != nil {
                            Button("Сводка трафика роутера"){usage="";run(request("trafficSummary"))}
                            if !usage.isEmpty {Text(usage).textSelection(.enabled).fixedSize(horizontal:false,vertical:true).panel()}
                        }
                        groupMenu
                        if let info=state?.IPv6 {IPv6Panel(info:info)}
                        Text("«Проверить маршрут» показывает текущие IPv4-соединения. Для смены политики выберите выход и нажмите «Назначить».").font(.callout)
                        ForEach(Array((state?.Clients ?? []).enumerated()),id:\.offset){_,c in client(c)}
                    default:
                        Text("Импорт WireGuard и AmneziaWG").font(.headline)
                        Text("Выберите клиентский профиль. Для AmneziaWG 3.1 поддерживаются DNS интерфейса и оба маршрута по умолчанию.").foregroundStyle(.secondary)
                        Button("Выбрать файл…",systemImage:"doc.badge.plus"){pick()}
                        if !summary.isEmpty{
                            Text(summary).fixedSize(horizontal:false,vertical:true).panel()
                            if !offline{
                            TextField("Имя туннеля без пробелов",text:$name)
                            if !importFrom.isEmpty {CascadeFields(draft:$importCascade)}
                            Button(importCascade.enabled ? "Проверить каскад…":"Создать выключенным"){
                                var j=request("create");j.name=name;j.file=file
                                if importCascade.enabled {
                                    j.endpoint=importFrom;j.cascade=importCascade.route
                                    previewCascade(j,"Создать выключенным · "+name+"?\n"+summary)
                                } else {ask(j,"Создать \(name)?\n"+summary)}
                            }.buttonStyle(.borderedProminent).disabled(state?.Writable != true || name.isEmpty)
                            }
                        }
                    }
                }.padding(3)
            }.disabled(busy)
        }.padding(24).frame(width:730,height:570).tint(teal)
        .onAppear{if !offline{page=initialPage;run(request("control"))}}
        .onDisappear{task?.cancel();file="";pending=nil;if changed && gate.model === model {model.check(site)}}
        .alert("Подтвердите изменение · "+site.name,isPresented:Binding(get:{pending != nil},set:{if !$0{pending=nil}}),presenting:pending){job in
            Button("Отмена",role:.cancel){}
            Button(job.op=="retire" ? "Удалить" : job.op=="blockInternet" ? "Запретить интернет" : job.op=="restoreInternet" ? "Восстановить доступ" : "Применить",role:(job.op=="retire" || job.op=="blockInternet") ? .destructive:nil){run(job)}
        } message:{_ in Text(explanation)}
    }
}


private struct CascadeDraft {
    var enabled=false
    var route="", issue=""
}
private struct CascadeFields:View {
    @Binding var draft:CascadeDraft
    @FocusState private var focused:Bool
    private let help="В кабинете Amnezia Cloud Hosting дождитесь статуса «Активен». Вставьте строку UDP целиком или адрес VPN и порт слева от стрелки. Строка SSH не подходит."
    var body:some View {
        VStack(alignment:.leading,spacing:7) {
            Toggle("Каскад Amnezia",isOn:$draft.enabled)
                .onChange(of:draft.enabled){_,on in draft.issue="";focused=on}
            if draft.enabled {
                Text(help).font(.callout).fixedSize(horizontal:false,vertical:true)
                Text("Адрес VPN и UDP-порт Каскада · обязательно").bold()
                TextField("IPv4:порт",text:$draft.route)
                    .accessibilityLabel("Адрес VPN и UDP-порт Каскада · обязательно")
                    .accessibilityHint(draft.issue.isEmpty ? help : draft.issue)
                    .autocorrectionDisabled().focused($focused)
                    .onChange(of:draft.route){_,_ in draft.issue=""}
                    .onChange(of:draft.issue){_,s in if !s.isEmpty {focused=true}}
                if !draft.issue.isEmpty {
                    Label(draft.issue,systemImage:"exclamationmark.triangle")
                        .fixedSize(horizontal:false,vertical:true)
                }
            }
        }
    }
}

private struct DailyWindow: View {
    let client:VPNAnswer.VPNDevice
    let apply:(String,Bool)->Void
    @LocalState private var interval="08:00-21:30"
    var body:some View {
        DisclosureGroup("Расписание доступа") {
            VStack(alignment:.leading,spacing:8) {
                if let current=client.Window,!current.isEmpty {
                    Button("Снять расписание · "+current){apply(current,true)}
                }else{
                    Text("Ежедневно по часам роутера · ЧЧ:ММ-ЧЧ:ММ")
                    TextField("Время доступа",text:$interval).accessibilityLabel("Время доступа · "+client.Name).frame(width:180)
                    Button("Назначить расписание"){apply(interval,false)}
                }
            }.frame(maxWidth:.infinity,alignment:.leading).padding(6)
        }.accessibilityLabel("Расписание доступа · "+client.Name)
    }
}
