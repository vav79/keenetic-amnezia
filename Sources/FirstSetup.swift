import SwiftUI
import UniformTypeIdentifiers

struct FirstSetup:View {
    @Environment(\.dismiss) private var done
    @EnvironmentObject private var model:Overview
    @EnvironmentObject private var gate:SessionGate
    @AppStorage("setup50.reserve") private var reserve=false
    @LocalState private var method = -1
    @LocalState private var server=""
    @LocalState private var port="51871"
    @LocalState private var network="1"
    @LocalState private var name=""
    @LocalState private var host=""
    @LocalState private var message=""
    @LocalState private var error=""
    @LocalState private var step=1
    @LocalState private var path:URL?
    @LocalState private var login:Site?
    @LocalState private var transfer=false
    @LocalState private var busy=false
    @LocalState private var task:Task<Void,Never>?
    private let modes=["lan","vpn","awg","vps","hub"]
    private let titles=["Локально","VPN управления","AmneziaWG","Свой VPS","Центральный Keenetic"]
    private let icons=["wifi","lock.shield","network","server.rack","wifi.router"]
    private var spec:[String:String] {["Mode":modes[method],"Server":server,"Port":port,"Segment":network]}
    private func review(){
        error="";busy=true
        task=Task { @MainActor in
            defer {busy=false}
            do {
                let r=try await SetupReply.run(spec)
                try Task.checkCancellation()
                if let m=r.Message,!m.isEmpty {message=m} else {error=r.Error ?? Problem.invalid.label}
            }catch{self.error="Не удалось проверить план."}
        }
    }
    private func pick(){
        let panel=NSOpenPanel()
        panel.allowedContentTypes=[UTType(filenameExtension:"conf") ?? .data]
        panel.canChooseDirectories=false
        if panel.runModal() == .OK {path=panel.url;error=""}
    }
    private func start(){
        error=""
        let title=name.trimmingCharacters(in:.whitespacesAndNewlines)
        let domain=host.trimmingCharacters(in:.whitespacesAndNewlines).lowercased()
        guard !title.isEmpty,title.count<=70,AccessPlan.hostName(domain),!PrivatePath.ipv4(domain),
              let origin=Site.address(domain),origin=="https://"+domain else {
            error="Укажите название и DNS-имя из сертификата панели без https://.";return
        }
        guard !model.sites.contains(where:{$0.base.lowercased()==origin || $0.accessPlan?.panel.lowercased()==origin}) else{
            error="Этот объект уже есть на карте. Откройте его настройки автовхода.";return
        }
        busy=true
        task=Task { @MainActor in
            defer {busy=false}
            var site=Site(name:title,base:origin,upstream:false)
            site.localOnly=method==0 ? true:nil
            var profile:MacTunnel?
            let managed=method != 2
            do {
                if method != 0 {
                    guard let path,path.pathExtension.lowercased()=="conf",
                          let handle=try? FileHandle(forReadingFrom:path) else {error="Выберите файл .conf этого Mac.";return}
                    defer {try? handle.close()}
                    guard let bytes=try handle.read(upToCount:65537),bytes.count<=65536,
                          let file=String(data:bytes,encoding:.utf8) else {error="Проверьте размер и кодировку файла.";return}
                    let reply=try await SetupReply.run(["Mode":managed ? "vpn":"awg"],file:file)
                    try Task.checkCancellation()
                    guard let p=reply.Imported else {error=reply.Error ?? Problem.invalid.label;return}
                    if method>=3 {
                        guard p.Endpoint==server+":"+port,p.Router=="10.176."+network+".2" else {
                            error="Узел или адрес панели отличается от проверенного плана.";return
                        }
                        var plan=AccessPlan()
                        plan.kind=method==3 ? .vps:.keenetic
                        plan.endpoint=server;plan.port=port;plan.router=p.Router;plan.client=p.Client;plan.panel=origin
                        site.accessPlan=try plan.sanitized()
                    }
                    profile=MacTunnel(owner:site.id,origin:origin,client:p.Client,router:p.Router,
                        endpoint:p.Endpoint,options:p.Options ?? [:],peerKey:p.PeerKey,privateKey:p.PrivateKey,psk:p.PSK)
                    if managed {site.useManagementTunnel=true} else {site.useMacTunnel=true}
                }
                try Task.checkCancellation()
                guard gate.model === model,!model.anyPending,
                    !model.sites.contains(where:{$0.base.lowercased()==origin}) else {throw Problem.notAvailable}
                var next=model.sites
                // Only replace the unsaved factory placeholder. Never recycle a stored site ID.
                if !FileManager.default.fileExists(atPath:model.db.dir.appendingPathComponent("sites.json").path),
                   next.first?.base=="http://192.168.1.1",next.first?.hasTunnel==false,next.first?.autoMode==nil {
                    next[0]=site
                } else {next.append(site)}
                if let profile {try MacTunnel.addImported(profile,management:managed)}
                do {try model.db.save(next,file:"sites.json")}
                catch {
                    if profile != nil {try MacTunnel.remove(site.id,management:managed)}
                    throw Problem.disk
                }
                model.sites=next;model.selected=site.id;model.state[site.id]=Reading()
                login=site
            } catch {self.error=(error as? Problem)?.label ?? "Не удалось добавить профиль."}
        }
    }
    private var choices:some View {
        VStack(alignment:.leading,spacing:10) {
            ForEach(0..<5,id:\.self){ i in
                if i==0 {Text("В своей сети достаточно Wi-Fi или кабеля. Для удалённого входа используйте профиль этого Mac.").foregroundStyle(.secondary)}
                if i==3 {Divider();Text("Нужен новый VPN для объекта за NAT?").font(.headline)}
                Button {
                    method=i;step=2;error="";message="";path=nil
                    if i<3 {review()}
                } label: {
                    HStack {Label(titles[i],systemImage:icons[i]);Spacer();Image(systemName:"chevron.right").foregroundStyle(.secondary)}
                        .padding(9).background(teal.opacity(0.08),in:RoundedRectangle(cornerRadius:10))
                }.buttonStyle(.plain)
            }
            Button("Перенести из .domset"){transfer=true}
            if model.sites.contains(where:{$0.hasTunnel}){
                Toggle("Резервный VPN при опросе",isOn:$reserve)
                Text("Для двух обычных VPN. При подключённом DomSet Hub резерв для опроса включён автоматически.").font(.caption).foregroundStyle(.secondary)
            }
        }
    }
    var body:some View {
        if transfer {TransferView().environmentObject(gate).environmentObject(model)}
        else if let login {AutoLoginSheet(site:login).environmentObject(model)}
        else {
            VStack(alignment:.leading,spacing:14) {
                HStack {Text(step==1 ? "Первое подключение":titles[method]).font(.title2.bold());Spacer();Text("Шаг \(step) из 3").foregroundStyle(.secondary)}
                Divider()
                ScrollView {
                    VStack(alignment:.leading,spacing:12) {
                        if step==1 {choices}
                        else if step==2 {
                            if method>=3 && message.isEmpty {
                                Text("Проверка плана выполняется на Mac. Доступность узла и занятость порта проверяются отдельно.")
                                TextField("Публичный IPv4 узла",text:$server)
                                LabeledContent("Порт UDP"){TextField("1024–65535",text:$port)}
                                LabeledContent("Номер сети"){TextField("1–254",text:$network)}
                            }
                            if !message.isEmpty {Text(message).fixedSize(horizontal:false,vertical:true).textSelection(.enabled)}
                        } else {
                            Text("Новый объект").font(.headline)
                            TextField("Название",text:$name)
                            TextField("Имя HTTPS-сертификата без https://",text:$host)
                            if method != 0 {
                                Button("Выбрать .conf этого Mac"){pick()}
                                Text(path?.lastPathComponent ?? "Файл не выбран")
                            }
                            Text("Приложение сохранит новый объект на Mac и проверит HTTPS. После подтверждения сертификата можно настроить автовход.").foregroundStyle(.secondary)
                        }
                    }.frame(maxWidth:.infinity,alignment:.leading).padding(3)
                }
                if !error.isEmpty {Text(error).foregroundStyle(.orange)}
                HStack {
                    Button("К карте"){done()}.keyboardShortcut(.cancelAction)
                    if step>1 {Button("Назад"){error="";step-=1;if step==1 {message=""}}}
                    Spacer()
                    if busy {ProgressView().controlSize(.small)}
                    if step==2 {
                        if message.isEmpty {Button("Проверить план"){review()}.buttonStyle(.borderedProminent)}
                        else {Button(method>=3 ? "Профиль готов · продолжить":"Далее · данные объекта"){step=3}.buttonStyle(.borderedProminent)}
                    }else if step==3 {Button("Сохранить и проверить HTTPS"){start()}.buttonStyle(.borderedProminent)}
                }
            }.disabled(busy).padding(22).textFieldStyle(.roundedBorder).controlSize(.large).frame(width:590,height:570)
            .onDisappear{task?.cancel()}
        }
    }
}

struct HubMenu: View {
    @EnvironmentObject private var model:Overview
    let site:Site
    @LocalState private var remove=false
    private func choose(){
        let panel=NSOpenPanel()
        panel.title="Клиентский профиль DomSet Hub для этого Mac"
        panel.allowedContentTypes=[UTType(filenameExtension:"conf") ?? .data]
        panel.canChooseDirectories=false
        panel.message="После проверки Hub станет основным, а "+site.link.title+" — резервом для опроса. Профили и автовход сохранятся."
        panel.prompt="Проверить и подключить"
        if panel.runModal() == .OK,let url=panel.url {model.changeHub(site,file:url)}
    }
    var body:some View {
        Menu {
            if site.useHub == nil {
                Button("Выбрать клиентский .conf…"){choose()}
            } else {
                Button(site.hubActive ? "Вернуться на "+site.link.title : "Проверить и включить Hub"){model.changeHub(site)}
                if !site.hubActive {Button("Удалить профиль Hub с Mac…",role:.destructive){remove=true}}
            }
        } label:{
            Label(site.useHub == nil ? "Подключить DomSet Hub" : "Профиль DomSet Hub",systemImage:"network")
        }
        .fixedSize().disabled(model.anyPending)
        .alert("Удалить профиль DomSet Hub с Mac?",isPresented:$remove){
            Button("Отмена",role:.cancel){}
            Button("Удалить",role:.destructive){model.forgetHub(site)}
        } message:{Text("Прежний VPN и автовход сохранятся. Для отзыва ключа на сервере удалите клиента отдельно.")}
    }
}
