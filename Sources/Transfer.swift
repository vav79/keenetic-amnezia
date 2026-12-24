import SwiftUI
import CryptoKit
import AppKit

struct PortablePlan:Codable {
    struct Location:Codable {let Label,Lat,Lon:String}
    struct Tag:Codable {let Alias,Room,Kind,Vendor:String}
    var Match:Int?=nil
    let Name,Host,Router,HubHost,HubPort:String
    let First,Hub:Int
    let Upstream:Bool
    let Place:Location
    let Inventory:[String:Tag]
    init(_ site:Site,db:Library,labels:Bool) {
        let p=site.accessPlan ?? AccessPlan()
        Name=site.name; Upstream=site.upstream
        Host=URL(string:site.base.hasPrefix("https://") ? site.base : (p.panel.isEmpty ? site.suggestedHTTPS ?? "":p.panel))?.host ?? ""
        Router=site.privatePath?.router ?? (site.base.hasPrefix("http://") ? site.host:p.router)
        HubHost=p.endpoint;HubPort=p.port
        First=FirstContact.allCases.firstIndex(of:p.first) ?? 0
        Hub=HubKind.allCases.firstIndex(of:p.kind) ?? 0
        let place=db.read(PlaceRecord.self,PlaceRecord.file(site.id)) ?? PlaceRecord()
        Place=Location(Label:place.label,Lat:place.lat,Lon:place.lon)
        Inventory=labels ? (db.read([String:Equipment].self,Equipment.file(site.id)) ?? [:]).mapValues{Tag(Alias:$0.alias,Room:$0.room,Kind:$0.kind,Vendor:$0.vendor)} : [:]
    }
    func draft() throws -> Site {
        guard FirstContact.allCases.indices.contains(First),HubKind.allCases.indices.contains(Hub) else{throw Problem.invalid}
        var site=Site(name:Name,base:"",upstream:Upstream)
        site.accessPlan=AccessPlan(first:FirstContact.allCases[First],kind:HubKind.allCases[Hub],endpoint:HubHost,port:HubPort,router:Router,client:"",panel:Host.isEmpty ? "":"https://"+Host)
        return site
    }
}
typealias PlaceRecord=Place

extension Overview {
    func appendPlans(_ plans:[PortablePlan]) throws {
        guard !anyPending,!plans.isEmpty else {throw Problem.invalid}
        var next=sites
        var backup=[URL:Data](),created=[URL]()
        func capture(_ name:String)throws {
            let url=db.dir.appendingPathComponent(name)
            if FileManager.default.fileExists(atPath:url.path) {backup[url]=try Data(contentsOf:url)}
            else{created.append(url)}
        }
        do {
            for p in plans {
                var location=Place(label:p.Place.Label,lat:p.Place.Lat,lon:p.Place.Lon)
                var tags=p.Inventory.mapValues{Equipment(alias:$0.Alias,room:$0.Room,kind:$0.Kind,vendor:$0.Vendor)}
                let s:Site
                if let match=p.Match {
                    guard match>0,match<=sites.count else{throw Problem.invalid}
                    s=sites[match-1]
                    let target=PortablePlan(s,db:db,labels:true)
                    guard !p.Host.isEmpty,p.Host.lowercased()==target.Host.lowercased(),s.name==p.Name else{throw Problem.binding}
                    if !target.Place.Label.isEmpty {location.label=target.Place.Label}
                    if !target.Place.Lat.isEmpty || !target.Place.Lon.isEmpty{location.lat=target.Place.Lat;location.lon=target.Place.Lon}
                    let tagFile=Equipment.file(s.id)
                    if FileManager.default.fileExists(atPath:db.dir.appendingPathComponent(tagFile).path) {
                        guard let original=db.read([String:Equipment].self,tagFile) else{throw Problem.disk}
                        tags.merge(original){_,old in old}
                    }
                    if FileManager.default.fileExists(atPath:db.dir.appendingPathComponent(Place.file(s.id)).path),
                       db.read(Place.self,Place.file(s.id)) == nil {throw Problem.disk}
                }else{ s=try p.draft();next.append(s) }
                try capture(Place.file(s.id));try capture(Equipment.file(s.id))
                try db.save(location,file:Place.file(s.id))
                try db.save(tags,file:Equipment.file(s.id))
            }
            if next != sites {try db.save(next,file:"sites.json");sites=next}
            else{objectWillChange.send()}
        } catch {
            for url in created {try? FileManager.default.removeItem(at:url)}
            for (url,data) in backup {
                try data.write(to:url,options:.atomic)
                try FileManager.default.setAttributes([.posixPermissions:0o600],ofItemAtPath:url.path)
            }
            throw error
        }
    }
}
struct TransferView:View {
    @Environment(\.dismiss) var dismiss
    @EnvironmentObject var model:Overview
    @EnvironmentObject var gate:SessionGate
    @LocalState private var password=""
    @LocalState private var repeatValue=""
    @LocalState private var status=""
    @LocalState private var importing=false
    @LocalState private var busy=false
    @LocalState private var includeTags=true
    @LocalState private var fillMissing=false
    @LocalState private var picked=Set<UUID>()
    @LocalState private var preview:[PortablePlan]=[]
    @LocalState private var baseline:[Site]=[]
    @FocusState private var focus:Bool
    private struct Request:Encodable {
        struct Content:Encodable {let Password,Archive:String;let FillMissing:Bool;let Plans,Existing:[PortablePlan]}
        let Op:String,Catalogue:Content
    }
    private struct Result:Decodable,Sendable {let Error,Message:String;let Plans:[PortablePlan]?;let Archive:String?}
    var body:some View {
        VStack(alignment:.leading,spacing:14) {
            HStack {Label("Перенос объектов",systemImage:"lock.doc").font(.title2.bold()).accessibilityAddTraits(.isHeader)
                Spacer();Button("Готово"){dismiss()}.keyboardShortcut(.cancelAction).disabled(busy)}
            Picker("Действие",selection:$importing){Text("Экспорт").tag(false);Text("Импорт").tag(true)}
                .pickerStyle(.segmented).disabled(busy).onChange(of:importing){_,_ in reset()}
            Text("В файле будут названия, параметры подключения, группы и координаты. Пароли, ключи VPN, PIN, история и команды остаются на устройстве.")
            if preview.isEmpty {
                if importing {
                    Toggle("Дополнить пустые поля групп, координаты и недостающие подписи при совпадении имени и адреса",isOn:$fillMissing)
                }
                if !importing {
                    List(model.sites,selection:$picked){s in Text(s.name).tag(s.id)}.frame(minHeight:90)
                    Toggle("Включить подписи устройств, комнаты и MAC-адреса",isOn:$includeTags)
                }
                Text("Пароль файла · 14–128 знаков").font(.headline)
                SecureField("Пароль файла",text:$password).focused($focus)
                if !importing {SecureField("Повторите пароль файла",text:$repeatValue)}
                if !importing {Text("Для выбора нескольких объектов используйте ⌘ или Shift.").font(.caption)}
                Button(importing ? "Открыть файл и проверить":"Создать зашифрованный файл"){begin()}
                    .buttonStyle(.borderedProminent).disabled(busy)
            }
            if busy {ProgressView("Обработка файла…")}
            ScrollView{Text(status).frame(maxWidth:.infinity,alignment:.leading).textSelection(.enabled)}.frame(minHeight:65)
            if !preview.isEmpty {
                HStack{
                    Button("Отмена"){reset()}
                    Button("Применить перенос · \(preview.count)"){
                        guard !model.anyPending,baseline==model.sites,gate.model === model else {reset();status="Список изменился. Откройте файл заново.";return}
                        do{let n=preview.count;try model.appendPlans(preview);reset();status="Обработано объектов · \(n). Проверьте подключения новых планов."}
                        catch{status="Не удалось сохранить планы."}
                    }.buttonStyle(.borderedProminent)
                }
            }
        }.padding(24).frame(width:590,height:590).interactiveDismissDisabled(busy)
        .onAppear{picked=Set(model.sites.filter{$0.configured || $0.accessPlan != nil}.map(\.id))}
        .onDisappear{reset()}
    }
    func reset(){password="";repeatValue="";preview=[];baseline=[];status=""}
    func begin(){
        guard !busy,!model.anyPending,gate.model === model else{return}
        guard password.utf16.count<=128,password.trimmingCharacters(in:.whitespacesAndNewlines).unicodeScalars.count>=14,importing || password.utf8.elementsEqual(repeatValue.utf8) else{status="Проверьте длину пароля (14–128 знаков) и повтор.";focus=true;return}
        var file=""
        if importing {
            let p=NSOpenPanel()
            guard p.runModal() == .OK,let url=p.url,gate.model === model else{return}
            guard let h=try? FileHandle(forReadingFrom:url) else{status="Файл недоступен.";return}
            defer{try? h.close()}
            guard let bytes=try? h.read(upToCount:524289),bytes.count<=524288,let value=String(data:bytes,encoding:.ascii) else{status="Выберите файл .domset до 512 КБ.";return}
            file=value
        }
        let list=model.sites.filter{importing || picked.contains($0.id)}.map{PortablePlan($0,db:model.db,labels:importing ? fillMissing:includeTags)}
        if !importing && list.isEmpty {status="Выберите объекты.";return}
        baseline=model.sites
        if !importing && model.sites.contains(where:{site in
            guard picked.contains(site.id) else{return false}
            return [site.base,site.accessPlan?.panel ?? "",site.suggestedHTTPS ?? ""].contains{ address in
                guard let port=URL(string:address)?.port else{return false}
                return port != 443 && port != 80
            }
        }) {status="У выбранного объекта нестандартный порт панели. Снимите его выделение и настройте этот объект вручную.";return}
        let request=Request(Op:importing ? "importPlans":"exportPlans",Catalogue:.init(Password:password,Archive:file,FillMissing:importing && fillMissing,Plans:importing ? []:list,Existing:importing ? list:[]))
        password="";repeatValue="";busy=true;status=""
        Task {
            defer{busy=false}
            do {
                let answer=try await Task.detached {
                    try JSONDecoder().decode(Result.self,from:OfflineEngine.send(JSONEncoder().encode(request)))
                }.value
                guard gate.model === model else{return}
                if !answer.Error.isEmpty{status=answer.Error;focus=true;return}
                if importing {preview=answer.Plans ?? [];status=answer.Message;return}
                guard let body=answer.Archive,body.hasPrefix("DOMSET1.") else{throw Problem.invalid}
                let save=NSSavePanel();save.nameFieldStringValue="ДомСеть.domset"
                guard save.runModal() == .OK,let url=save.url,gate.model === model else{return}
                try Data(body.utf8).write(to:url,options:.atomic)
                status="Зашифрованный файл сохранён. Передайте пароль отдельно."
            }catch{status="Файл не обработан. Проверьте путь и размер."}
        }
    }
}
