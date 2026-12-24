import SwiftUI

struct LoginRoutePicker:View {
    let site:Site
    @Binding var selection:Site.Link
    var body:some View {
        VStack(alignment:.leading,spacing:6) {
            Text("Способ подключения").fontWeight(.medium)
            Picker("Способ подключения",selection:$selection) {
                ForEach(site.loginLinks,id:\.self) {link in
                    Text(link == site.link ? site.routeTitle : link.title).tag(link)
                }
            }.labelsHidden().pickerStyle(.segmented).accessibilityLabel("Способ подключения")
            Text(site.hubActive && selection == site.link
                ? "Основной канал — DomSet Hub. Чтобы вернуться на прежний VPN, откройте «Профиль DomSet Hub» в карточке."
                : selection == .local
                ? "Только через частный адрес панели в вашей сети."
                : selection == .management
                    ? "Отдельный VPN управления для опроса и настройки роутера."
                    : "Отдельный профиль AmneziaWG. Панель должна разрешать вход через этот туннель.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
        }
    }
}

struct AutoLoginSheet:View {
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var model:Overview
    let site: Site
    var plan:AccessPlan? = nil
    var useVPN = false
    @LocalState private var address = ""
    @LocalState private var chosen:Site.Link?
    @LocalState private var usingSaved=false
    private var canChoose:Bool {site.hasTunnel && site.privatePath==nil && plan==nil && !useVPN}
    private var link:Site.Link? {canChoose ? (chosen ?? site.loginLink) : nil}
    private var linkSelection:Binding<Site.Link> {
        Binding(get:{link ?? site.link},set:{new in
            guard !busy,link != new else{return}
            chosen=new
            invalidateProbe()
        })
    }
    private func invalidateProbe(){
        clear();serverKey=nil
        model.discardLoginProof()
    }
    private func useSavedLogin(){
        guard !busy,let link else{return}
        busy=true;usingSaved=true
        invalidateProbe()
        action=Task { @MainActor in
            defer {busy=false;usingSaved=false}
            do {
                try await model.checkSavedRoute(link,for:site)
                try Task.checkCancellation()
                dismiss()
            } catch {
                if !Task.isCancelled {issue=error as? Problem ?? .network}
            }
        }
    }
    @LocalState private var serverKey: Data?
    @LocalState private var tokenMode = false
    @LocalState private var ndw2 = false
    @LocalState private var user = ""
    @LocalState private var secret = ""
    @LocalState private var issue:Problem?
    @LocalState private var busy = false
    @LocalState private var confirmRemoval = false
    @LocalState private var action:Task<Void,Never>?

    private var ready:Bool {
        !busy && (serverKey == nil ? !address.isEmpty :
                    !secret.isEmpty && (tokenMode || !user.trimmingCharacters(in:.whitespacesAndNewlines).isEmpty))
    }
    private func clear() {secret = ""; user = ""; ndw2=false; issue = nil}
    private func stop() {action?.cancel();clear();dismiss()}
    @MainActor private func run() {
        guard ready else {return}
        busy = true
        issue = nil
        action = Task { @MainActor in
            defer {busy = false}
            do {
                guard let origin = Site.address(address) else {throw Problem.httpsRequired}
                if let key = serverKey {
                    let input:LoginInput = tokenMode ? .token(secret) : .account(user,secret,ndw2:ndw2)
                    secret = ""
                    try await model.enableAuto(for:site,at:origin,key:key,input:input,plan:plan,useVPN:useVPN,link:link)
                    clear()
                    dismiss()
                } else {
                    let candidate = try model.candidate(for:site,at:origin,plan:plan,useVPN:useVPN,link:link)
                    let verified = try await model.probeAuto(candidate)
                    try Task.checkCancellation()
                    address = origin
                    serverKey = verified
                }
            } catch {
                guard !Task.isCancelled else {return}
                let failure = error as? Problem ?? .network
                if [.binding,.tls,.redirect,.unknownRouter,.cloudDenied].contains(failure) {
                    clear()
                    serverKey = nil
                }
                issue = failure
            }
        }
    }
    var body:some View {
        VStack(alignment:.leading,spacing:16) {
            HStack(spacing:12) {
                Image(systemName:"lock.shield.fill").font(.title).foregroundStyle(teal)
                VStack(alignment:.leading,spacing:3) {
                    Text("Автовход в Keenetic").font(.title2.bold())
                    Text(site.name).lineLimit(1).foregroundStyle(.secondary)
                }
                Spacer()
                if site.autoMode != nil {
                    Badge(title:site.autoMode == .paused ? "Приостановлен" : "Включён",color:site.autoMode == .paused ? .orange : teal)
                }
            }
            if canChoose {
                LoginRoutePicker(site:site,selection:linkSelection).disabled(busy)
                if site.autoMode != nil && (site.autoMode == .paused || link != site.link) {
                    Button("Проверить и использовать сохранённый вход"){useSavedLogin()}.disabled(busy)
                }
            } else if site.link != .local {
                Label("Вход через "+site.routeTitle, systemImage:"network")
            } else if useVPN || site.privatePath != nil {
                Label("Вход через VPN · "+(plan?.router ?? site.privatePath?.router ?? ""),systemImage:"network")
            }
            if serverKey == nil {
                VStack(alignment:.leading,spacing:8) {
                    Text("HTTPS-адрес панели").fontWeight(.medium)
                    TextField("https://router.example.org",text:$address)
                        .disabled(busy || site.autoMode != nil || site.hasTunnel)
                        .accessibilityLabel("HTTPS-адрес панели")
                    Text(site.hasTunnel ? "Адрес привязан к профилю. Новый способ подключения сохранится после успешного входа." : site.autoMode == nil ?
                         "Сверьте имя роутера. Приложение проверит сертификат без отправки данных для входа. Адрес объекта изменится только после успешного входа." :
                         "Для смены адреса сначала отключите автовход на этом Mac.")
                        .font(.callout).foregroundStyle(.secondary)
                }
            } else {
                HStack(spacing:10) {
                    Image(systemName:"checkmark.shield.fill").foregroundStyle(teal).font(.title3)
                    VStack(alignment:.leading,spacing:3) {
                        Text("Сертификат HTTPS проверен").font(.callout.weight(.medium))
                        Text(address).font(.system(.caption,design:.monospaced)).textSelection(.enabled).fixedSize(horizontal:false,vertical:true)
                    }
                    Spacer()
                    if site.autoMode == nil && plan == nil && !site.hasTunnel {
                        Button("Изменить"){clear();serverKey = nil}.disabled(busy)
                    }
                }.padding(12).background(teal.opacity(0.09),in:RoundedRectangle(cornerRadius:10))
                VStack(alignment:.leading,spacing:11) {
                    Picker("Способ входа",selection:$tokenMode) {
                        Text("Логин и пароль").tag(false)
                        Text("Токен доступа").tag(true)
                    }.pickerStyle(.segmented).labelsHidden().onChange(of:tokenMode){_,_ in clear()}
                    if tokenMode {
                        Text("В панели KeeneticOS 5.2 откройте «Пользователи и доступ» → «Токены доступа». Токен может давать права администратора.").font(.callout).foregroundStyle(.secondary)
                    } else {
                        Toggle("Использовать NDW2 для этого роутера",isOn:$ndw2)
                            .onChange(of:ndw2){_,_ in secret="";issue=nil}
                        Text(ndw2 ? "Вход только при подтверждённой поддержке NDW2." : "Автоматический выбор с приоритетом NDW4.")
                            .font(.callout).foregroundStyle(.secondary)
                        TextField("Логин",text:$user).textContentType(.username).accessibilityLabel("Логин роутера").privacySensitive()
                    }
                    SecureField(tokenMode ? "Токен доступа" : "Пароль",text:$secret)
                        .accessibilityLabel(tokenMode ? "Токен доступа" : "Пароль роутера").privacySensitive().id(tokenMode)
                }.disabled(busy)
                Label(tokenMode ?
                      "Токен сохранится в связке ключей этого Mac. При запуске приложение обновит данные автоматически." :
                      "В связке ключей этого Mac сохранится ключ входа. Пароль не сохраняется. При запуске приложение обновит данные автоматически.",
                      systemImage:"key.fill").font(.callout).foregroundStyle(.secondary)
            }
            if let issue {
                Label(issue.label,systemImage:"exclamationmark.triangle").foregroundStyle(.primary)
                    .padding(10).frame(maxWidth:.infinity,alignment:.leading).background(Color.orange.opacity(0.12),in:RoundedRectangle(cornerRadius:8))
            }
            Divider()
            HStack(spacing:10) {
                if busy {
                    ProgressView().controlSize(.small)
                    Text(usingSaved ? "Проверка входа…" : serverKey == nil ? "Проверка HTTPS…" : "Получение данных…").font(.callout).foregroundStyle(.secondary)
                } else if site.autoMode != nil {
                    Button("Отключить автовход…",role:.destructive){confirmRemoval = true}
                }
                Spacer()
                Button("Отмена"){stop()}.keyboardShortcut(.cancelAction)
                Button(serverKey == nil ? "Проверить HTTPS" : "Войти и сохранить"){run()}
                    .keyboardShortcut(.defaultAction).buttonStyle(.borderedProminent).disabled(!ready)
            }
        }
        .textFieldStyle(.roundedBorder).controlSize(.large).padding(24).frame(width:584)
        .fixedSize(horizontal:false,vertical:true)
        .onAppear {
            address = plan?.panel ?? (site.base.hasPrefix("https://") ? site.base : site.suggestedHTTPS ?? "")
            if !address.isEmpty {run()}
        }
        .onChange(of:issue){_,problem in
            if let problem {AccessibilityNotification.Announcement(problem.label).post()}
        }
        .onDisappear {action?.cancel();invalidateProbe()}
        .alert("Отключить автовход на этом Mac?",isPresented:$confirmRemoval) {
            Button("Отмена",role:.cancel){}
            Button("Удалить из связки ключей",role:.destructive){
                do {try model.disableAuto(site);stop()}
                catch {issue = error as? Problem ?? .keychain}
            }
        } message:{Text("Приложение удалит сохранённый ключ входа. Снимок останется на Mac. Если использовали токен, его можно отдельно отозвать на роутере.")}
    }
}

struct PasswordCheck: View {
    let site:Site
    @Environment(\.dismiss) private var dismiss
    @EnvironmentObject private var model:Overview
    @LocalState private var user="admin"
    @LocalState private var password=""
    @LocalState private var result=""
    @LocalState private var task:Task<Void,Never>?
    private func test() {
        guard task==nil, result.isEmpty, !model.anyPending, model.current==site,
              site.canManageVPN, model.state[site.id]?.live==true else{return}
        let login=user, value=password
        password=""
        task=Task { @MainActor in
            defer {task=nil}
            do {
                let binding=try LoginKeychain().read(site)
                try Task.checkCancellation()
                let message=try await SecureRCI.checkPassword(site:site,access:binding,user:login,password:value)
                if !Task.isCancelled {result=message}
            } catch {
                if !Task.isCancelled {result=(error as? Problem)?.label ?? "Не удалось завершить проверку."}
            }
        }
    }
    var body:some View {
        VStack(alignment:.leading,spacing:14) {
            Text("Проверка пароля").font(.title2.bold()).accessibilityAddTraits(.isHeader)
            Text(site.name+" · "+site.routeTitle).font(.headline)
            Text("Один вход в отдельном сеансе. Учитывается выбор NDW2 в настройках автовхода. Пароль не сохраняется, автовход останется прежним.")
            if result.isEmpty && task==nil {
                TextField("Логин роутера",text:$user)
                SecureField("Пароль роутера",text:$password)
                Text("Несколько отказов подряд могут временно заблокировать вход с общего адреса VPN.").font(.callout).foregroundStyle(.secondary)
            } else if task != nil {ProgressView("Проверяем вход…")}
            else {Text(result).font(.headline).textSelection(.enabled).accessibilityAddTraits(.isStaticText)}
            HStack {
                Spacer()
                Button("Закрыть"){dismiss()}.keyboardShortcut(.cancelAction).disabled(task != nil)
                if result.isEmpty {Button("Проверить один раз",action:test).keyboardShortcut(.defaultAction)
                    .disabled(task != nil || user.isEmpty || password.isEmpty || model.anyPending)}
            }
        }.textFieldStyle(.roundedBorder).padding(24).frame(width:475).fixedSize(horizontal:false,vertical:true)
         .onDisappear{task?.cancel();password=""}
    }
}
