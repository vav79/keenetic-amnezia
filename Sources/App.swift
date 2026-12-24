import SwiftUI
import AppKit

@main struct DomSet:App {
    @StateObject private var gate=SessionGate()
    var body: some Scene {
        Window("ДомСеть",id:"home") {GateRoot(gate:gate)}
            .defaultSize(width:1120,height:755)
            .commands {
                CommandGroup(replacing:.newItem) {}
                CommandGroup(after:.toolbar) {
                    Button("Обновить все объекты") {if let model=gate.model,NSApp.keyWindow?.sheetParent == nil { Task{await model.checkAll()} }}.keyboardShortcut("r").disabled(gate.model == nil)
                    Button("Заблокировать") {gate.lock()}.keyboardShortcut("l").disabled(gate.model == nil)
                    Button("PIN и Touch ID…") {gate.lock(true)}.disabled(gate.model == nil)
                }
            }
    }
}
enum Modal:Identifiable {
    case onboarding,transfer,inventory(Site),geography,securityOverview,security(Site),ports(Site),history(Site),password(Site),editor(Site),login(Site),automatic(Site),wizard(Site),manage(Site),inspect(Site)
    var id: String {
        switch self {case .onboarding:return "onboarding";case .transfer:return "transfer";case .inventory(let s):return "inventory"+s.id.uuidString;case .geography:return "geography";case .securityOverview: return "securityOverview";case .security(let s): return "security"+s.id.uuidString;case .ports(let s): return "ports"+s.id.uuidString;case .history(let s): return "history"+s.id.uuidString;case .password(let s): return "p"+s.id.uuidString;case .inspect: return "offline";case .manage(let s): return "m"+s.id.uuidString;case .wizard(let s): return "w"+s.id.uuidString;case .automatic(let s):return "a"+s.id.uuidString;case .editor(let s): return "e"+s.id.uuidString;case .login(let s):return "l"+s.id.uuidString}
    }
}
struct Dashboard:View {
    @EnvironmentObject var gate:SessionGate
    @EnvironmentObject var model:Overview
    @LocalState private var showMap = true
    @LocalState private var alertsOnly = false
    @LocalState private var page=0
    @LocalState private var sheet:Modal?
    @LocalState private var confirmDelete=false
    @LocalState private var remove=false
    var site:Site {model.current}
    var entry:Reading {model.state[site.id] ?? Reading()}
    var body:some View {
        NavigationSplitView {
            VStack(alignment:.leading,spacing:12) {
                HStack(spacing:10){
                    Image(systemName:"point.3.connected.trianglepath.dotted").font(.title2).foregroundStyle(.white).frame(width:36,height:36).background(teal.gradient,in:RoundedRectangle(cornerRadius:10))
                    VStack(alignment:.leading,spacing:2){Text("ДомСеть").font(.title2.bold());Text("Центр управления").font(.caption).foregroundStyle(.secondary)}
                }.padding(.horizontal,16).padding(.top,18)
                Button {sheet = .onboarding} label:{Label("Мастер подключения",systemImage:"point.3.connected.trianglepath.dotted").frame(maxWidth:.infinity,alignment:.leading)}.buttonStyle(.plain).padding(.horizontal,18).disabled(model.anyPending)
                Button {sheet = .transfer} label:{Label("Перенос объектов",systemImage:"lock.doc").frame(maxWidth:.infinity,alignment:.leading)}.buttonStyle(.plain).padding(.horizontal,18).disabled(model.anyPending)
                Button {sheet = .geography} label:{Label("География и сеть",systemImage:"map").frame(maxWidth:.infinity,alignment:.leading)}.buttonStyle(.plain).padding(.horizontal,18)
                Button {showMap = true} label:{
                    Label("Карта объектов",systemImage:"square.grid.2x2").font(.headline)
                        .frame(maxWidth:.infinity,alignment:.leading).padding(11)
                        .background(showMap ? teal.opacity(0.15) : Color.clear,in:RoundedRectangle(cornerRadius:10))
                        .contentShape(Rectangle())
                }.buttonStyle(.plain).padding(.horizontal,8).accessibilityAddTraits(showMap ? .isSelected : [])
                HStack {
                    Text("Объекты · \(model.sites.count)").fontWeight(.semibold).foregroundStyle(.secondary)
                    Spacer()
                    Button {sheet = .editor(Site(name:"",base:"",upstream:false))} label:{Image(systemName:"plus.circle").font(.title3)}.buttonStyle(.plain).disabled(model.anyPending).help("Добавить объект").accessibilityLabel("Добавить объект")
                }.padding(.horizontal,16).padding(.top,10)
                ScrollView {
                    VStack(spacing:4) {
                        ForEach(model.sites) { row in
                            let state = model.state[row.id] ?? Reading()
                            Button {
                                showMap=false
                                model.selected=row.id
                                page=0
                            } label:{
                                HStack(spacing:10){
                                    Image(systemName:row.upstream ? "network" : "wifi.router").font(.title3).foregroundStyle(!showMap && model.selected==row.id ? teal : muted).frame(width:22)
                                    VStack(alignment:.leading,spacing:4){
                                        Text(row.name).fontWeight(.medium).lineLimit(1)
                                        Text(row.configured ? (state.failure == .login ? "Нужен вход" : state.caption) : (row.accessPlan?.kind.title ?? (row.upstream ? "За NAT · без адреса" : "Адрес не задан"))).font(.caption).foregroundStyle(.secondary).lineLimit(2)
                                    }
                                    Spacer(minLength:0)
                                    if state.pending {ProgressView().controlSize(.small)}
                                    else {Circle().fill(state.live ? teal : state.failure != nil ? Color.orange : muted.opacity(0.35)).frame(width:7,height:7)}
                                }.padding(.horizontal,11).padding(.vertical,11).contentShape(Rectangle()).background(!showMap && model.selected==row.id ? teal.opacity(0.13) : Color.clear,in:RoundedRectangle(cornerRadius:11))
                            }.buttonStyle(.plain)
                        }
                    }.padding(.horizontal,8)
                }
                VStack(alignment:.leading,spacing:10) {
                    Text("С адресом · \(model.sites.filter{$0.configured}.count) из \(model.sites.count)").font(.caption).foregroundStyle(.secondary)
                    if showMap {
                        Button {sheet = .securityOverview} label:{Label("Сводка безопасности",systemImage:"checkmark.shield").frame(maxWidth:.infinity)}.controlSize(.large)
                            .disabled(model.anyPending || !model.sites.contains(where:{$0.configured}))
                    }
                    if !showMap { Button {sheet = .inventory(site)} label:{Label("Инвентарь",systemImage:"shippingbox").frame(maxWidth:.infinity)}.controlSize(.large) }
                    Button{sheet = .inspect(site)} label:{Label("Проверить файл VPN",systemImage:"doc.text.magnifyingglass").frame(maxWidth:.infinity)}.controlSize(.large)
                    if !showMap {
                    Button{
                        if model.anyPending { model.stopReads() }
                        else { Task { await model.checkAll() } }
                    } label:{
                        Label(model.anyPending ? "Остановить опрос" : "Обновить все",systemImage:model.anyPending ? "stop.circle" : "arrow.clockwise")
                            .frame(maxWidth:.infinity)
                    }.controlSize(.large).buttonStyle(.borderedProminent)
                    }
                    Text("ДомСеть 1.0.0 · сборка 51").font(.caption2).foregroundStyle(.secondary)
                }.padding(14)
            }.navigationSplitViewColumnWidth(min:206,ideal:231,max:310)
        } detail:{
            if showMap {
                ObjectMap(alertsOnly:$alertsOnly,open:{row in
                    model.selected=row.id; page=0; showMap=false
                },setup:{row in
                    model.selected=row.id; page=0; showMap=false; sheet = .wizard(row)
                },add:{sheet = .editor(Site(name:"",base:"",upstream:false))})
            } else {
            VStack(alignment:.leading,spacing:0) {
                header
                Divider()
                if site.configured {
                    ScrollView {
                        VStack(alignment:.leading,spacing:16){
                            if page==0 {
                                AuditTrail(site:site)
                                if let pulse=model.pulse[site.id] {PulsePanel(pulse:pulse)}
                            }
                            if !entry.live {
                                HStack(alignment:.center,spacing:10){
                                    Image(systemName:entry.pending ? "clock" : "info.circle").foregroundStyle(.secondary)
                                    VStack(alignment:.leading,spacing:3){
                                        Text(entry.caption).fontWeight(.semibold)
                                        if let date = entry.data?.when {Text("Сохранённый снимок от "+timestamp(date)+". Показатели могли измениться.").font(.caption).foregroundStyle(.secondary)}
                                        else {Text("Свежих данных с роутера пока нет.").font(.caption).foregroundStyle(.secondary)}
                                    }
                                    Spacer()
                                    if !model.anyPending && site.autoMode != .enabled {
                                        Button(site.autoMode == nil ? "Настроить автовход" : "Проверить вход"){sheet = .automatic(site)}.buttonStyle(.borderedProminent)
                                    }
                                }.padding(13).background(Color.orange.opacity(0.10),in:RoundedRectangle(cornerRadius:11))
                            }
                            HStack(alignment:.center) {
                                if let visit=entry.result, !entry.pending {
                                    VStack(alignment:.leading,spacing:5) {
                                        Text(visit.route).font(.callout).lineSpacing(3)
                                        if let notice=visit.notice {Text(notice).fontWeight(.medium)}
                                        if visit.first != nil || visit.recovered {Text(visit.title).fontWeight(.medium)}
                                    }
                                }
                                Spacer()
                                Button {sheet = .security(site)} label:{Label("Проверить безопасность",systemImage:"checkmark.shield")}
                                    .disabled(model.anyPending)
                                Menu {
                                    Button("История доступности"){sheet = .history(site)}
                                    Button("История UPnP"){sheet = .ports(site)}
                                } label:{Label("История",systemImage:"clock.arrow.circlepath")}
                                    .fixedSize()
                                    .disabled(model.anyPending)
                            }
                            if let data = entry.data {
                                HStack {
                                    Picker("Раздел",selection:$page){Text("Сводка").tag(0);Text("VPN").tag(1);Text("Устройства").tag(2)}.labelsHidden().pickerStyle(.segmented).frame(width:313)
                                    Spacer()
                                    if let time=entry.attempt { Text("Попытка  "+time.formatted(date:.omitted,time:.standard)).font(.caption).foregroundStyle(.secondary) }
                                }
                                if page==1 || page==2 {
                                    HStack {
                                        Button(page==1 ? "Управление VPN и импорт…" : "Доступ и политики…"){sheet = .manage(site)}
                                            .buttonStyle(.borderedProminent).disabled(model.anyPending || !entry.live || entry.viaReserve || !site.canManageVPN)
                                        if entry.live && entry.viaReserve {Text("Через резерв доступен только опрос. Проверьте основной VPN.").foregroundStyle(.secondary)}
                                        else if !site.canManageVPN { Text("Выберите VPN управления").foregroundStyle(.secondary) }
                                        Spacer()
                                    }
                                }
                                Report(data:data,page:$page).id(site.id)
                            }
                        }.padding(22).frame(maxWidth:.infinity,alignment:.leading)
                    }.id("\(site.id)-\(page)")
                } else {
                    PendingSite(site:site,start:{sheet = .wizard(site)},edit:{sheet = .editor(site)}).disabled(model.anyPending)
                }
            }.background(Color(nsColor:.windowBackgroundColor))
            }
        }.frame(minWidth:950,minHeight:605).tint(teal)
        .task {
            if CommandLine.arguments.contains("--setup-second"),model.sites.count>1,!model.sites[1].configured {
                showMap=false
                model.selected=model.sites[1].id
                sheet = .wizard(model.sites[1])
                return
            }
            if !FileManager.default.fileExists(atPath:model.db.dir.appendingPathComponent("sites.json").path),
               !UserDefaults.standard.bool(forKey:"setup50.seen"),sheet==nil {
                UserDefaults.standard.set(true,forKey:"setup50.seen")
                sheet = .onboarding
                return
            }
            await model.checkAll()
            if gate.showSecurityOnce, sheet == nil, !model.anyPending, !Task.isCancelled, gate.model === model {
                gate.showSecurityOnce=false
                sheet = .securityOverview
                return
            }
            if CommandLine.arguments.contains("--configure-login"), site.configured, site.autoMode == nil, sheet == nil, !Task.isCancelled {
                showMap=false
                sheet = .automatic(site)
            }
        }
        .sheet(item:$sheet) { item in
            switch item {
            case .onboarding: FirstSetup().environmentObject(model).environmentObject(gate).interactiveDismissDisabled()
            case .transfer: TransferView().environmentObject(model).environmentObject(gate)
            case .inventory(let s): InventoryView(site:s).environmentObject(model).environmentObject(gate)
            case .geography: RegionsView().environmentObject(model).environmentObject(gate)
            case .securityOverview: SecurityOverview().environmentObject(model).environmentObject(gate).interactiveDismissDisabled()
            case .security(let s): SecurityPanel(site:s).environmentObject(model).environmentObject(gate).interactiveDismissDisabled()
            case .ports(let s): SavedPortSheet(site:s)
            case .history(let s): AvailabilitySheet(site:s).environmentObject(model)
            case .password(let s): PasswordCheck(site:s).environmentObject(model).interactiveDismissDisabled()
            case .wizard(let s): AccessWizard(site:s).environmentObject(model).interactiveDismissDisabled()
            case .inspect(let s): VPNPanel(site:s,offline:true).environmentObject(model).environmentObject(gate)
            case .manage(let s): VPNPanel(site:s,initialPage:page==2 ? 1:0).environmentObject(model).environmentObject(gate).interactiveDismissDisabled()
            case .automatic(let s): AutoLoginSheet(site:s).environmentObject(model).interactiveDismissDisabled()
            case .editor(let s): Editor(site:s).environmentObject(model)
            case .login(let s): LoginSheet(site:s).environmentObject(model).interactiveDismissDisabled()
            }
        }
        .alert(remove ? "Удалить объект с этого Mac?" : "Удалить снимок и закрыть сеанс?",isPresented:$confirmDelete){
            Button("Отмена",role:.cancel){}
            Button("Удалить",role:.destructive){model.forget(site,remove:remove);page=0}
        } message:{Text((remove && site.hasTunnel ? "Профили VPN и запись для входа будут удалены с Mac. На сервере нужно отдельно отозвать ключи." : site.autoMode == nil ? "Настройки роутера останутся без изменений." : remove ? "Запись в связке ключей и снимок будут удалены с Mac. Настройки роутера останутся без изменений." : "Автовход останется включённым. При следующем опросе появится новый снимок.") + (remove ? "\nЛокальные записи для восстановления политик будут удалены. Запреты на роутере сохранятся." : ""))}
        .alert("ДомСеть",isPresented:Binding(get:{model.errorMessage != nil},set:{if !$0 {model.errorMessage=nil}})){Button("OK"){model.errorMessage=nil}}message:{Text(model.errorMessage ?? "")}
    }
    var header:some View {
        HStack(spacing:12) {
            VStack(alignment:.leading,spacing:5){
                Text(site.name).font(.system(size:24,weight:.bold)).lineLimit(1)
                if let data=entry.data {Text("Keenetic "+data.model+"  ·  KeeneticOS "+data.os).fontWeight(.medium)}
                if site.hasTunnel && site.autoMode == .enabled {
                    if site.hubActive {
                        Text(entry.live && entry.viaReserve ? "Резерв · "+site.link.title : "DomSet Hub · резерв "+site.link.title)
                            .font(.callout.weight(.medium)).foregroundStyle(teal)
                    } else {
                    Picker("Подключение",selection:Binding(get:{site.link},set:{model.preferTunnel($0,for:site)})) {
                        Text("Локально").tag(Site.Link.local)
                        if site.useManagementTunnel != nil {Text("VPN управления").tag(Site.Link.management)}
                        if site.useMacTunnel != nil {Text("AmneziaWG").tag(Site.Link.amnezia)}
                    }.labelsHidden().pickerStyle(.segmented).frame(width:site.useManagementTunnel != nil ? 355 : 225).disabled(model.anyPending)
                    .help("Смена подключения сохранится после успешного входа.")
                    }
                    if site.link != .local && site.privatePath == nil {
                        HubMenu(site:site).environmentObject(model)
                    }
                    if model.checkingRoute==site.id {
                        ProgressView("Проверяю новый путь…").controlSize(.small)
                    }
                }
                if let path=site.privatePath {Text("Через VPN · "+path.kind.title).font(.caption.weight(.medium))}
                Text((site.configured ? site.base : "Без адреса") + (site.upstream ? "  ·  В настройках указан шлюз провайдера" : "")).font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
            }
            Spacer()
            if site.configured {
                if entry.live {Badge(title:"На связи",color:teal)}
                if entry.live || site.autoMode == .enabled || site.hasTunnel {
                    Button {sheet = .automatic(site)} label:{
                        Label(site.autoMode == .enabled ? "Автовход включён" : "Автовход",systemImage:site.autoMode == .enabled ? "lock.fill" : "key")
                    }.disabled(model.anyPending)
                }
                Button {model.check(site)} label:{Label("Проверить",systemImage:"arrow.clockwise")}.disabled(model.anyPending || site.autoMode == .paused).controlSize(.large)
            }
            Menu {
                Button("Управление VPN…"){sheet = .manage(site)}.disabled(model.anyPending || !entry.live || entry.viaReserve || !site.canManageVPN)
                Button("PIN и Touch ID…"){gate.lock(true)}
                Button("Заблокировать"){gate.lock()}
                Divider()
                Button("Мастер подключения…"){sheet = .wizard(site)}.disabled(model.anyPending)
                Button("Настройки объекта"){sheet = .editor(site)}.disabled(model.anyPending)
                if site.configured {
                    if site.autoMode == .enabled && site.canManageVPN {
                        Button("Проверить пароль…"){sheet = .password(site)}.disabled(model.anyPending || !entry.live)
                    }
                    Button("Автовход…"){sheet = .automatic(site)}.disabled(model.anyPending)
                    if site.autoMode == nil && site.privatePath == nil {
                        Button("Разовый вход в Keenetic…"){sheet = .login(site)}.disabled(model.anyPending)
                        Button("Закрыть сеанс"){model.reset(site)}.disabled(model.anyPending)
                    }
                    if entry.data != nil {Button("Удалить снимок…"){remove=false;confirmDelete=true}.disabled(model.anyPending)}
                }
                Divider()
                Button("Удалить объект…",role:.destructive){remove=true;confirmDelete=true}.disabled(model.anyPending || model.sites.count<2)
            } label:{Image(systemName:"ellipsis.circle")}.menuStyle(.borderlessButton).frame(width:40).accessibilityLabel("Действия с объектом")
        }.padding(22)
    }
}

// Use the property wrapper on Command Line Tools installations without SwiftUIMacros.
typealias LocalState<Value> = SwiftUI.State<Value>
