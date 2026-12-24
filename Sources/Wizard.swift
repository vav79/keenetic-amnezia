import SwiftUI

struct AccessWizard: View {
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var model:Overview
    let site:Site
    @LocalState private var draft:AccessPlan
    @LocalState private var page=0
    @LocalState private var message=""
    @LocalState private var issue:AccessPlan.Field?
    @LocalState private var launchVPN:Bool?
    @FocusState private var focus:AccessPlan.Field?
    @AccessibilityFocusState private var alertFocused:Bool

    init(site:Site) {
        self.site=site
        var plan=site.accessPlan ?? AccessPlan()
        if plan.panel.isEmpty {plan.panel=site.base.hasPrefix("https://") ? site.base : site.suggestedHTTPS ?? ""}
        _draft=LocalState(initialValue:plan)
    }
    private func clean() {message=""; issue=nil}
    private func submit(_ next:()->Void) {
        clean()
        do {
            draft = try model.checkPlan(draft,for:site)
            next()
        } catch let error as AccessPlan.Issue {
            page=1
            issue=error.field
            message=error.message
            DispatchQueue.main.async {focus=error.field}
        } catch {
            message=(error as? Problem)?.label ?? Problem.disk.label
            alertFocused=true
        }
    }
    private func save() {
        submit {
            do {
                try model.savePlan(draft,for:site)
                dismiss()
            } catch {
                message=(error as? Problem)?.label ?? Problem.disk.label
                alertFocused=true
            }
        }
    }
    private func begin(vpn:Bool) {
        submit {
            if draft.panel.isEmpty {
                missing(.panel,"Введите имя HTTPS из панели роутера.")
            } else if vpn && !draft.path.valid {
                if draft.router.isEmpty {missing(.router,"Укажите адрес роутера в VPN.")}
                else {missing(.client,"Укажите адрес этого Mac в VPN.")}
            } else {
                launchVPN=vpn
            }
        }
    }
    private func missing(_ field:AccessPlan.Field,_ text:String) {
        message=text
        issue=field
        page=1
        DispatchQueue.main.async {focus=field}
    }
    var body:some View {
        if let vpn=launchVPN {
            AutoLoginSheet(site:site,plan:draft,useVPN:vpn)
        } else {
            VStack(alignment:.leading,spacing:15) {
                HStack(spacing:12) {
                    Image(systemName:"point.3.connected.trianglepath.dotted").font(.title).foregroundStyle(teal).accessibilityHidden(true)
                    VStack(alignment:.leading,spacing:3){
                        Text("Подключение Keenetic").font(.title2.bold()).accessibilityAddTraits(.isHeader)
                        Text(site.name).lineLimit(1)
                    }
                    Spacer()
                    Text("Шаг \(page+1) из 3").fontWeight(.medium)
                }
                Picker("Шаг настройки",selection:$page) {
                    Text("1. Способ доступа").tag(0)
                    Text("2. Адреса").tag(1)
                    Text("3. Подключение").tag(2)
                }.pickerStyle(.segmented).labelsHidden().accessibilityLabel("Шаг настройки")
                .onChange(of:page){_,new in
                    if new != 1 {clean()}
                    if new == 2 {submit {}}
                }
                ScrollView {
                    VStack(alignment:.leading,spacing:16) {
                        if page == 0 {methods}
                        else if page == 1 {fields}
                        else {summary}
                    }.frame(maxWidth:.infinity,alignment:.leading).padding(4).fixedSize(horizontal:false,vertical:true)
                }.id(page)
                if !message.isEmpty {
                    Label(message,systemImage:"exclamationmark.triangle")
                        .accessibilityFocused($alertFocused)
                        .padding(9).frame(maxWidth:.infinity,alignment:.leading).background(Color.orange.opacity(0.13),in:RoundedRectangle(cornerRadius:8))
                        .fixedSize(horizontal:false,vertical:true)
                }
                Divider()
                HStack {
                    Button("Отмена"){dismiss()}.keyboardShortcut(.cancelAction)
                    if page>0 {Button("Назад"){clean();page-=1}}
                    Spacer()
                    Button("Сохранить план"){save()}.help("Записать на этом Mac без сетевых запросов и изменения действующего подключения")
                    if page<2 {
                        Button("Далее"){submit {page+=1}}.keyboardShortcut(.defaultAction)
                    } else {
                        Button("Войти через VPN"){begin(vpn:true)}.buttonStyle(.borderedProminent)
                    }
                }.controlSize(.large)
            }.padding(22).frame(width:650,height:565)
                .accessibilityElement(children:.contain).accessibilityLabel("Подключение Keenetic")
        }
    }
    private var methods:some View {
        Group {
            VStack(alignment:.leading,spacing:10) {
                Text("Как вы впервые подключитесь?").font(.headline).accessibilityAddTraits(.isHeader)
                Picker("Первый доступ",selection:$draft.first){
                    ForEach(FirstContact.allCases,id:\.self){ k in Text(k.title).tag(k) }
                }.pickerStyle(.segmented).labelsHidden().accessibilityLabel("Первый доступ").accessibilityHint(draft.first.guide)
                Text(draft.first.guide).fixedSize(horizontal:false,vertical:true)
            }.padding(15).panel()
            VStack(alignment:.leading,spacing:10) {
                Picker("Постоянный канал",selection:$draft.kind){
                    ForEach(HubKind.allCases,id:\.self){k in Text(k.title).tag(k)}
                }.pickerStyle(.menu).accessibilityHint(draft.kind.guide)
                Text(draft.kind.guide).fixedSize(horizontal:false,vertical:true)
            }.padding(15).panel()
            Label("Можно сохранить план сейчас и вернуться позже. Приложение не меняет роутеры и не устанавливает VPN.",systemImage:"lock.shield")
                .fixedSize(horizontal:false,vertical:true)
        }
    }
    private func field(_ title:String,_ hint:String,_ field:AccessPlan.Field, _ value:Binding<String>) -> some View {
        HStack {
            Text(title).frame(width:194,alignment:.leading)
            TextField(title,text:value,prompt:Text(hint)).labelsHidden().textFieldStyle(.roundedBorder)
                .accessibilityLabel(title).accessibilityHint(issue==field ? message:hint)
                .focused($focus,equals:field)
                .onChange(of:value.wrappedValue){_,_ in if issue==field {clean()} }
        }
    }
    private var fields:some View {
        Group {
            Text("Для черновика все поля необязательны. Для входа нужен адрес HTTPS. Для VPN дополнительно нужны оба частных IPv4.").fixedSize(horizontal:false,vertical:true)
            VStack(alignment:.leading,spacing:10) {
                field("Имя панели HTTPS","https://router.example.org",.panel,$draft.panel)
                field("Роутер в VPN","Например, 10.242.38.2",.router,$draft.router)
                field("Этот Mac в VPN","Например, 10.242.38.10",.client,$draft.client)
            }.padding(14).panel()
            if draft.kind.wireguard {
                VStack(alignment:.leading,spacing:9) {
                    field(draft.kind == .vps ? "Адрес VPS" : "Публичный Keenetic","vpn.example.org",.endpoint,$draft.endpoint)
                    field("Порт UDP","51820",.port,$draft.port)
                }.padding(14).panel()
            }
            Text("Адреса в подсказках приведены для примера. Проверьте пересечения с домашними сетями и другими VPN. Не вводите здесь пароли или ключи.").fixedSize(horizontal:false,vertical:true)
        }.controlSize(.large)
    }
    private var summary:some View {
        Group {
            if draft.first == .onsite && site.privatePath == nil {
                HStack {
                    VStack(alignment:.leading,spacing:4) {
                        Text("Сейчас на объекте").font(.headline)
                        Text("Можно выполнить первый вход в доверенной сети до настройки VPN.").fixedSize(horizontal:false,vertical:true)
                    }
                    Spacer()
                    Button("Войти локально"){begin(vpn:false)}.controlSize(.large)
                }.padding(12).background(teal.opacity(0.1),in:RoundedRectangle(cornerRadius:10))
            }
            VStack(alignment:.leading,spacing:8) {
                Text(draft.kind.title).font(.headline).accessibilityAddTraits(.isHeader)
                Text(draft.first.guide).fixedSize(horizontal:false,vertical:true)
                Divider()
                Text(draft.instructions).textSelection(.enabled).fixedSize(horizontal:false,vertical:true)
            }.padding(14).panel()
            Text("Настройте VPN отдельно. После успешного входа через VPN приложение будет проверять маршрут при каждом опросе.").fixedSize(horizontal:false,vertical:true)
        }
    }
}

struct PendingSite:View {
    let site:Site
    let start:()->Void
    let edit:()->Void
    var body:some View {
        VStack(spacing:16) {
            Image(systemName:"wifi.router").font(.system(size:36)).foregroundStyle(teal).accessibilityHidden(true)
            Text(site.accessPlan == nil ? "Подключите Keenetic" : "План подключения сохранён")
                .font(.title2.bold()).accessibilityAddTraits(.isHeader)
            if let plan=site.accessPlan {
                Text(plan.first.title+"  ·  "+plan.kind.title).font(.headline)
                Text(plan.first.guide).multilineTextAlignment(.center).frame(maxWidth:480)
            }
            Text("До подключения приложение пропускает этот объект при опросе.").foregroundStyle(.secondary)
            HStack {
                Button("Настроить объект",action:edit)
                Button(site.accessPlan == nil ? "Мастер подключения" : "Продолжить настройку",action:start).buttonStyle(.borderedProminent)
            }.controlSize(.large)
        }.padding(24).frame(maxWidth:.infinity,maxHeight:.infinity)
    }
}
