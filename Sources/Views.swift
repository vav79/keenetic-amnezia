import SwiftUI
import AppKit

let teal = Color(red:0.05,green:0.60,blue:0.55)
let muted = Color.secondary
let surface = Color(nsColor:.controlBackgroundColor)
func timestamp(_ date:Date) -> String {date.formatted(.dateTime.day().month(.twoDigits).year().hour().minute().second().locale(Locale(identifier:"ru_RU")))}
struct Badge: View {
    let title: String
    let color: Color
    var body: some View {
        HStack(spacing:6){Circle().fill(color).frame(width:7,height:7);Text(title).font(.system(size:12,weight:.medium))}
          .padding(.horizontal,9).padding(.vertical,5).background(color.opacity(0.10),in:Capsule())
    }
}
extension View {
    func panel() -> some View {
        self.background(surface,in:RoundedRectangle(cornerRadius:13))
          .overlay(RoundedRectangle(cornerRadius:13).stroke(.primary.opacity(0.10),lineWidth:1))
    }
}
struct Metric:View {
    let title: String
    let value: String
    let icon: String
    let detail: String
    var body: some View {
        VStack(alignment:.leading,spacing:7) {
            Label(title,systemImage:icon).font(.system(size:12,weight:.medium)).foregroundStyle(.secondary)
            Text(value).font(.system(size:21,weight:.semibold,design:.rounded)).monospacedDigit()
            Text(detail).font(.system(size:11)).foregroundStyle(.secondary).lineLimit(1).minimumScaleFactor(0.75)
        }.frame(maxWidth:.infinity,alignment:.leading).padding(14).panel()
    }
}
struct LineView: View {
    let vpn: Tunnel
    let full: Bool
    var body: some View {
        VStack(alignment:.leading,spacing:8) {
            HStack(spacing:12) {
                Image(systemName:"lock.shield").font(.title3).foregroundStyle(.secondary).frame(width:25)
                VStack(alignment:.leading,spacing:2) {
                    Text(vpn.name).fontWeight(.medium).lineLimit(1).truncationMode(.middle).help(vpn.name)
                    Text(vpn.kind + "  ·  " + vpn.id).font(.caption).foregroundStyle(.secondary)
                }.frame(maxWidth:.infinity,alignment:.leading)
                if !full, let p = vpn.peers.first {
                    Text(p.handshakeText).font(.caption).foregroundStyle(.secondary).lineLimit(2).frame(maxWidth:195,alignment:.leading)
                }
                Badge(title:vpn.state,color:vpn.enabled == false || vpn.live == nil ? muted : vpn.live == true ? teal : .orange)
                    .frame(width:157,alignment:.trailing)
            }
            if full {
                ForEach(vpn.peers) { peer in
                    HStack {
                        Text("Пир \(peer.id+1) · " + (peer.enabled == false ? "выключен" : peer.online == true ? "на связи" : peer.online == false ? "нет связи" : "неизвестно"))
                        Spacer()
                        Text(peer.handshakeText)
                        Spacer()
                        Text("↓ "+sizeString(peer.rx)+"    ↑ "+sizeString(peer.tx)).monospacedDigit()
                    }.padding(.leading,37).font(.caption).foregroundStyle(.secondary)
                }
            }
        }.padding(.horizontal,14).padding(.vertical,10)
    }
}
struct ClientsView: View {
    let clients: [Client]
    var short = false
    @LocalState private var all = false
    @LocalState private var query = ""
    var filtered: [Client] {
        let eligible = clients.filter { $0.active == true || (all && !short) }
        if short {return Array(eligible.prefix(5))}
        return eligible.filter{ c in query.isEmpty || [c.name,c.ip,c.mac,c.policy].joined(separator:" ").localizedCaseInsensitiveContains(query)}
    }
    var body: some View {
        VStack(spacing:10){
            if !short {
                HStack {
                    Picker("Фильтр",selection:$all) {
                        Text("В сети · \(clients.filter{$0.active==true}.count)").tag(false)
                        Text("Все · \(clients.count)").tag(true)
                    }.labelsHidden().pickerStyle(.segmented).frame(width:235)
                    Spacer()
                    TextField("Имя, IP или MAC",text:$query).textFieldStyle(.roundedBorder).frame(width:210)
                }
            }
            VStack(spacing:0){
                if filtered.isEmpty {Text("Нет подходящих устройств").foregroundStyle(.secondary).padding()}
                ForEach(filtered) { c in
                    if filtered.first?.id != c.id { Divider().padding(.leading,16) }
                    HStack(spacing:12) {
                        Image(systemName:c.details.hasPrefix("Wi-Fi") ? "wifi" : "network").foregroundStyle(c.active == true ? teal : muted).frame(width:23)
                        VStack(alignment:.leading,spacing:2) {
                            Text(c.name).fontWeight(.medium).lineLimit(1).help(c.name)
                            Text(c.details).font(.caption).foregroundStyle(.secondary)
                            if c.ipv6Global == true {Text("Глобальный IPv6-адрес").font(.callout.weight(.medium))}
                        }.frame(maxWidth:.infinity,alignment:.leading)
                        VStack(alignment:.leading,spacing:2) {
                            Text(c.ip).monospacedDigit()
                            Text(c.mac.uppercased()).font(.system(size:11,design:.monospaced)).foregroundStyle(.secondary)
                        }.frame(width:140,alignment:.leading)
                        Text(c.policy).font(.caption).foregroundStyle(.secondary).frame(width:100,alignment:.leading)
                        Text(c.active == true ? "В сети" : c.active == false ? "Вне сети" : "Неизвестно").font(.caption).frame(width:72,alignment:.trailing)
                    }.padding(.horizontal,14).padding(.vertical,10)
                }
            }.panel()
        }
    }
}
struct IPv6Panel: View {
    let info: IPv6Info
    private func row(_ title:String,_ value:String)->some View {
        GridRow {
            Text(title).foregroundStyle(.secondary).fixedSize()
            Text(value).frame(maxWidth:.infinity,alignment:.leading)
        }
    }
    @Environment(\.colorScheme) var scheme
    var body: some View {
        let accent = info.risk ? (scheme == .dark ? Color.orange : Color(red:0.66,green:0.26,blue:0.04)) : Color.secondary
        VStack(alignment:.leading,spacing:6) {
            Label("IPv6 · " + info.title,systemImage:info.risk ? "exclamationmark.triangle.fill" : "network")
                .font(.headline).foregroundStyle(accent)
            Text(info.detail).font(.callout).textSelection(.enabled)
            Divider()
            Grid(alignment:.topLeading,horizontalSpacing:18,verticalSpacing:6) {
                row("Маршрут",info.routeText)
                row("Домашняя сеть",info.lanText)
                row("NAT66",info.nat66)
                row("VPN-политика",info.vpnRisk)
                row("Блокировка",info.blockRisk)
            }.font(.callout)
            Text(info.evidence).font(.callout.weight(.semibold)).foregroundStyle(accent)
        }
        .fixedSize(horizontal:false,vertical:true)
        .frame(maxWidth:.infinity,alignment:.leading).padding(13)
        .background(accent.opacity(0.09),in:RoundedRectangle(cornerRadius:12))
        .accessibilityElement(children:.combine)
    }
}

struct Report:View {
    let data: Snapshot
    @Binding var page:Int
    var body: some View {
        VStack(alignment:.leading,spacing:16) {
            if page == 0 {
                HStack(spacing:10){
                    Metric(title:"WAN",value:data.wan.map{$0 ? "Подключён" : "Отключён"} ?? "—",icon:"globe",detail:data.wanIP ?? "Адрес неизвестен")
                    Metric(title:"Время работы",value:data.uptime.map{duration($0)} ?? "—",icon:"clock",detail:"ЦП \(data.cpu.map{"\($0)%"} ?? "—")  ·  ОЗУ \(data.memory.map{"\($0)%"} ?? "—")")
                    Metric(title:"VPN на связи",value:data.totals,icon:"lock.shield",detail:"По данным роутера")
                    Metric(title:"Клиенты в сети",value:data.clients.map{"\($0.filter{$0.active == true}.count)"} ?? "—",icon:"desktopcomputer",detail:data.clients.map{"Всего известных · \($0.count)"} ?? "Нет данных")
                }
                Text(data.internet.map{$0 ? "Роутер сообщает о доступе в интернет." : "Роутер на связи. Встроенная проверка не подтвердила доступ в интернет."} ?? "WAN показывает состояние подключения к провайдеру. Доступ в интернет отдельно не подтверждён.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            if page == 0 {
                VStack(alignment:.leading,spacing:7) {
                    Label("IPv4 WAN",systemImage:"globe").font(.headline)
                    Text(data.wanInfo?.detail ?? "Нет данных").textSelection(.enabled)
                    Text("По данным интерфейсов роутера · "+timestamp(data.when)).font(.caption).foregroundStyle(.secondary)
                    Divider()
                    if let audit=data.security {
                        DisclosureGroup {
                            Text(audit.detail).textSelection(.enabled).frame(maxWidth:.infinity,alignment:.leading).padding(.vertical,6)
                            Text("Уровень public у службы означает разрешение в настройках. Внешняя доступность не проверялась.").font(.caption).foregroundStyle(.secondary)
                        } label:{
                            Label("Аудит безопасности · "+audit.summary,systemImage:audit.findings>0 ? "exclamationmark.shield" : "shield").font(.headline)
                        }
                    } else {Text("В этом снимке нет данных аудита. Нужен свежий опрос через защищённое соединение.")}
                }.font(.callout).fixedSize(horizontal:false,vertical:true).padding(14).panel()
            }
            if page == 0 || page == 2 {IPv6Panel(info:data.ipv6 ?? IPv6Info())}
            if page != 2 {
                HStack {
                    Text("VPN-туннели").font(.title3.bold())
                    Spacer()
                    if page == 0 { Button("Подробнее"){page=1}.buttonStyle(.link) }
                }
                if let list = data.tunnels {
                    if list.isEmpty {Text("В ответе нет распознанных VPN-интерфейсов.").foregroundStyle(.secondary)}
                    else {
                        VStack(spacing:0) {
                            ForEach(list) { vpn in
                                if list.first?.id != vpn.id {Divider().padding(.leading,16)}
                                LineView(vpn:vpn,full:page==1)
                            }
                        }.panel()
                    }
                } else {Text("Интерфейсы недоступны для чтения.").foregroundStyle(.secondary)}
                if page == 1 {Text("Состояние и счётчики получены от роутера. Передача через конкретный маршрут не проверялась. Отсутствие обмена с пиром в простое само по себе не доказывает неисправность.").foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)}
            }
            if page != 1 {
                HStack {
                    Text(page == 0 ? "Устройства в сети" : "Устройства").font(.title3.bold())
                    Spacer()
                    if page == 0 {Button("Показать все"){page=2}.buttonStyle(.link)}
                }
                if let clients = data.clients {ClientsView(clients:clients,short:page==0)}
                else {Text("Список клиентов недоступен для чтения.").foregroundStyle(.secondary)}
            }
        }.textSelection(.enabled)
    }
}
struct Editor:View {
    @Environment(\.dismiss) var dismiss
    @EnvironmentObject var model: Overview
    @LocalState var site: Site
    var isNew:Bool { !model.sites.contains{$0.id==site.id} }
    var address:String? {Site.address(site.base)}
    var duplicate:Bool {model.sites.contains{$0.id != site.id && $0.base == address && $0.configured}}
    var body: some View {
        VStack(alignment:.leading,spacing:16){
            Text(isNew ? "Добавить объект" : "Настройки объекта").font(.title2.bold())
            TextField("Название",text:$site.name)
            TextField("Адрес панели, например https://router.example.org",text:$site.base).disabled(site.autoMode != nil)
            Toggle("Установлен за роутером провайдера",isOn:$site.upstream)
            if site.autoMode != nil {
                Text("Перед сменой адреса отключите автовход в меню объекта.").foregroundStyle(.secondary)
            } else if address == nil || duplicate {
                Text(duplicate ? "Этот адрес занят. Для одинаковых локальных подсетей используйте разные адреса управления." : "Укажите адрес без пути, логина и пароля. HTTP разрешён только для частного IPv4.").foregroundStyle(.orange)
            } else {
                Text("Можно оставить адрес пустым. Для удалённого доступа используйте HTTPS через частную сеть. При смене адреса старый снимок будет удалён с Mac.").foregroundStyle(.secondary)
            }
            HStack{Spacer();Button("Отмена"){dismiss()}.keyboardShortcut(.cancelAction)
                Button("Сохранить"){
                    if let address {site.base=address;site.name=site.name.trimmingCharacters(in:.whitespacesAndNewlines);model.save(site);dismiss()}
                }.keyboardShortcut(.defaultAction).disabled(site.name.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty || address == nil || duplicate)
            }
        }.textFieldStyle(.roundedBorder).fixedSize(horizontal:false,vertical:true).padding(24).frame(width:460)
    }
}
struct LoginSheet:View {
    @Environment(\.dismiss) var dismiss
    @EnvironmentObject var model:Overview
    let site: Site
    @LocalState private var ready = false
    var body:some View {
        VStack(alignment:.leading,spacing:12) {
            Text("Вход в Keenetic · "+site.name).font(.title2.bold())
            Text(site.base).monospaced().textSelection(.enabled)
            if ready {
                Text("Войдите на странице роутера и нажмите «Проверить». Не меняйте параметры в панели.").foregroundStyle(.secondary)
                LoginBrowser(session:model.connection(site))
                    .clipShape(RoundedRectangle(cornerRadius:10))
            } else {
                if site.base.hasPrefix("http://") {
                    Label("Локальное подключение без шифрования",systemImage:"exclamationmark.triangle").foregroundStyle(.orange).font(.headline)
                    Text("Вход по HTTP допускает перехват сессии. Используйте только свою доверенную локальную сеть. Если доступен HTTPS с действительным сертификатом, укажите его в настройках объекта.")
                }
                Text("Откроется штатная страница роутера. По возможности используйте пользователя только для чтения. Приложение не сохраняет пароль и не использует сеанс Chrome. Вход действует до закрытия приложения или окончания сессии.")
            }
            HStack {
                Button("Отмена"){model.reset(site);dismiss()}.keyboardShortcut(.cancelAction)
                Spacer()
                if ready {Button("Проверить"){dismiss();model.check(site)}.buttonStyle(.borderedProminent)}
                else {Button("Открыть страницу входа"){ready=true}.buttonStyle(.borderedProminent)}
            }
        }.padding(22).frame(width:ready ? 790 : 480,height:ready ? 572 : nil).fixedSize(horizontal:false,vertical:!ready)
    }
}
