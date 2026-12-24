import SwiftUI

struct ObjectMap: View {
    @EnvironmentObject var model: Overview
    @EnvironmentObject var gate: SessionGate
    @LocalState private var query=""
    @Binding var alertsOnly: Bool
    let open: (Site) -> Void
    let setup: (Site) -> Void
    let add: () -> Void

    var body: some View {
        let cards = model.cards
        let stats = SiteSummary(cards)
        let count = stats.attention + cards.filter{!$0.attention && $0.snapshot != nil && model.pulse[$0.id]?.Latest.isEmpty == false}.count
        let term=query.trimmingCharacters(in:.whitespacesAndNewlines)
        let visible = cards.filter { card in
            (!alertsOnly || card.attention || (card.snapshot != nil && model.pulse[card.id]?.Latest.isEmpty == false)) && (term.isEmpty || [card.site.name, card.reading.data?.model ?? "", model.db.read(Place.self,Place.file(card.id))?.label ?? ""].joined(separator:" ").localizedCaseInsensitiveContains(term))
        }
        VStack(alignment:.leading,spacing:15) {
            HStack(spacing:12) {
                VStack(alignment:.leading,spacing:4) {
                    Text("ОБЗОР СЕТИ").font(.caption.bold()).tracking(1.6).foregroundStyle(.secondary)
                    Text("Карта объектов").font(.system(size:26,weight:.bold,design:.rounded)).accessibilityAddTraits(.isHeader)
                }
                Spacer()
                Button(action:add){Label("Добавить объект",systemImage:"plus")}.disabled(model.anyPending)
                Button {
                    if model.anyPending {model.stopReads()}
                    else {Task {await model.checkAll()}}
                } label:{
                    Label(model.anyPending ? "Остановить опрос" : "Обновить все",
                          systemImage:model.anyPending ? "stop.circle" : "arrow.clockwise")
                }.buttonStyle(.borderedProminent).tint(Color(red:0,green:0.43,blue:0.39)).disabled(!model.anyPending && stats.eligible == 0)
                Button{gate.lock()} label:{Label("Заблокировать",systemImage:"lock")}.labelStyle(.iconOnly)
                    .help("Заблокировать ДомСеть")
            }
            HStack(spacing:10) {
                Metric(title:"На связи",value:"\(stats.online) из \(stats.eligible)",icon:"wifi.router",
                       detail:"Планы · \(stats.plans)")
                Metric(title:"VPN на связи",value:stats.vpnReports == 0 ? "—" : "\(stats.vpnUp) из \(stats.vpnTotal)",
                       icon:"lock.shield",detail:"По данным \(stats.vpnReports) из \(stats.online)")
                Metric(title:"Устройства",value:stats.deviceReports == 0 ? "—" : "\(stats.active) из \(stats.clients)",
                       icon:"laptopcomputer.and.iphone",detail:"В сети · по данным \(stats.deviceReports) из \(stats.online)")
                Metric(title:"Внимание",value:"\(count)",icon:"exclamationmark.triangle",
                       detail:"Требуют проверки")
            }
            HStack(spacing:10) {
                TextField("Объект, группа или модель",text:$query).accessibilityLabel("Поиск по объектам").textFieldStyle(.roundedBorder).frame(maxWidth:235)
                Toggle("Только требующие внимания",isOn:$alertsOnly).toggleStyle(.checkbox)
                Spacer()
                if let fraction = model.fraction {
                    ProgressView(value:fraction).frame(maxWidth:145)
                        .accessibilityLabel("Ход опроса")
                }
                Text(model.progress.isEmpty ? "Проверено \(stats.checked) из \(stats.eligible)" : model.progress)
                    .font(.callout).monospacedDigit().foregroundStyle(.secondary)
                    .accessibilityLabel("Опрос объектов")
                    .accessibilityValue(model.progress.isEmpty ? "Проверено \(stats.checked) из \(stats.eligible)" : model.progress)
            }
            ScrollView {
                if visible.isEmpty && !term.isEmpty {
                    ContentUnavailableView.search(text:term)
                    Button("Сбросить фильтры"){query="";alertsOnly=false}
                } else if visible.isEmpty {
                    ContentUnavailableView(model.anyPending ? "Идёт проверка…" :
                        stats.checked < stats.eligible ? "Не все объекты проверены" : "Нет предупреждений по результатам проверок",
                        systemImage:model.anyPending ? "hourglass" : "checkmark.circle",
                        description:Text("Снимите фильтр, чтобы увидеть все объекты."))
                }
                LazyVGrid(columns:[GridItem(.adaptive(minimum:300,maximum:510),spacing:14,alignment:.top)],alignment:.leading,spacing:14) {
                    ForEach(visible) {card in
                        ObjectCard(card:card,open:{open(card.site)},setup:{setup(card.site)})
                    }
                }.padding(.bottom,10)
            }
        }.padding(.horizontal,22).padding(.top,20)
    }
}

private struct ObjectCard: View {
    @EnvironmentObject var model: Overview
    let card: SiteCard
    @LocalState private var showHistory=false
    let open: () -> Void
    let setup: () -> Void
    @Environment(\.colorScheme) var scheme
    var accent: Color {
        if card.attention {return scheme == .dark ? .orange : Color(red:0.66,green:0.26,blue:0.04)}
        if card.snapshot != nil {return scheme == .dark ? .mint : Color(red:0,green:0.41,blue:0.38)}
        return .secondary
    }
    func metric(_ label:String,_ value:String,_ icon:String) -> some View {
        HStack(alignment:.firstTextBaseline,spacing:7) {
            Label(label,systemImage:icon).foregroundStyle(.secondary)
            Spacer(minLength:5)
            Text(value).monospacedDigit().multilineTextAlignment(.trailing).fixedSize(horizontal:false,vertical:true)
        }.accessibilityElement(children:.combine)
    }
    var body: some View {
        let site = card.site
        let entry = card.reading
        VStack(alignment:.leading,spacing:10) {
            HStack(alignment:.firstTextBaseline) {
                Image(systemName:card.isPlan ? "doc":"wifi.router").foregroundStyle(accent).padding(8)
                    .background(accent.opacity(0.10),in:RoundedRectangle(cornerRadius:10)).accessibilityHidden(true)
                Text(site.name).font(.title3.bold()).lineLimit(2).accessibilityAddTraits(.isHeader)
                Spacer()
                if entry.pending {ProgressView().controlSize(.small)}
                else if let time = entry.attempt {
                    Text(time.formatted(date:.omitted,time:.standard)).monospacedDigit().font(.caption).foregroundStyle(.secondary)
                        .help("Последняя попытка · " + timestamp(time))
                }
            }
            if !card.isPlan {
                Text([entry.data?.model,card.path,site.upstream ? "В настройках указан шлюз провайдера" : nil]
                    .compactMap{$0}.joined(separator:"  ·  ")).font(.callout).foregroundStyle(.secondary)
            }
            Label(card.status,systemImage:card.attention ? "exclamationmark.triangle.fill" :
                    card.snapshot != nil ? "checkmark.circle.fill" : card.isPlan ? "doc" : "clock")
                .font(.callout.weight(.semibold)).foregroundStyle(accent)
            if let data = card.snapshot {
                Divider()
                metric("Интернет",data.internet.map{$0 ? "На связи" : "Проверка не пройдена"} ?? "Нет данных","globe")
                metric("IPv4 WAN",data.wanInfo?.summary ?? "Нет данных","network")
                metric("Безопасность",data.security?.summary ?? "Нет данных","shield")
                DisclosureGroup("Сведения аудита и IPv6") {
                if let audit=model.audits(site.id).first {
                    Text("Последний аудит · "+audit.line+"\n"+audit.Checks).font(.caption).foregroundStyle(.secondary)
                }
                metric("IPv6",data.ipv6?.mapTitle ?? "Нет данных","network")
                }.font(.callout)
                metric("VPN",card.vpnLine,"lock.shield")
                let devices = data.clients.map{"\($0.filter{$0.active == true}.count) из \($0.count)"} ?? "Нет данных"
                metric("Устройств в сети",devices,"desktopcomputer")
            } else if card.isPlan {
                Text("Опрос отключён до настройки подключения.").font(.callout).foregroundStyle(.secondary)
            } else if !entry.pending, let when = entry.data?.when {
                Text("Последний снимок · " + timestamp(when)).font(.callout).foregroundStyle(.secondary)
            }
            if let visit=entry.result, !entry.pending {
                if entry.live {
                    Label((visit.link == "local" ? "Панель на связи" : "VPS и панель на связи") + " · " + String(visit.millis) + " мс",
                          systemImage:"point.3.connected.trianglepath.dotted").font(.callout).monospacedDigit()
                        .help("Время всего опроса, включая повтор")
                    if visit.recovered || visit.first != nil { Text(visit.title).font(.callout.weight(.medium)) }
                } else {
                    Text(visit.route).font(.callout).fixedSize(horizontal:false,vertical:true)
                    if visit.first != nil {Text("Выполнены обе попытки").font(.callout)}
                }
            }
            if entry.live,!entry.pending,let pulse=model.pulse[site.id],!pulse.Latest.isEmpty {
                Label(pulse.Latest,systemImage:"bell.badge").font(.callout.weight(.medium))
                    .accessibilityLabel("Новые события · "+site.name+". "+pulse.Latest)
                    .padding(9).background(teal.opacity(0.10),in:RoundedRectangle(cornerRadius:9))
            }
            if let hint = card.diagnosis {
                Text(hint).font(.callout).foregroundStyle(accent).fixedSize(horizontal:false,vertical:true)
            }
            Spacer(minLength:0)
            HStack {
                if card.isPlan {
                    Button("Продолжить настройку",action:setup).accessibilityLabel("Продолжить настройку · "+site.name)
                } else {
                    Button("Открыть",action:open).accessibilityLabel("Открыть · "+site.name)
                    Button("История"){showHistory=true}.accessibilityLabel("История доступности · "+site.name)
                    Spacer()
                    if !card.login {
                        Button {model.check(site)} label:{Label("Проверить",systemImage:"arrow.clockwise")}
                            .accessibilityLabel("Проверить · "+site.name)
                    }
                }
            }.controlSize(.regular).disabled(model.anyPending)
        }.padding(16).frame(maxWidth:.infinity,alignment:.leading).panel()
        .overlay(alignment:.leading){Capsule().fill(accent.opacity(0.7)).frame(width:3).padding(.vertical,16)}
        .sheet(isPresented:$showHistory){AvailabilitySheet(site:card.site).environmentObject(model)}
    }
}

struct AvailabilitySheet: View {
    @EnvironmentObject var model: Overview
    @Environment(\.dismiss) private var dismiss
    @LocalState private var confirm = false
    let site: Site
    var rows: [Availability] {model.history[site.id] ?? []}

    var body: some View {
        VStack(alignment:.leading,spacing:14) {
            HStack {
                VStack(alignment:.leading,spacing:4) {
                    Text("История доступности").font(.title2.bold()).accessibilityAddTraits(.isHeader)
                    Text(site.name).font(.headline).foregroundStyle(.secondary)
                }
                Spacer()
                Button("Готово") {dismiss()}.keyboardShortcut(.cancelAction)
            }
            if rows.isEmpty {
                ContentUnavailableView("Проверок пока нет",systemImage:"clock",
                    description:Text("Здесь появятся результаты опросов с этого Mac."))
            } else {
                HStack(spacing:16) {
                    Label("Успешно \(rows.filter(\.ok).count) из \(rows.count)",systemImage:"checkmark.circle")
                    Label("С повтором · \(rows.filter{$0.attempts>1}.count)",systemImage:"arrow.clockwise")
                }.font(.callout.weight(.medium)).monospacedDigit()
                ScrollView {
                    LazyVStack(alignment:.leading,spacing:10) {
                        ForEach(rows.indices,id:\.self) { i in
                            let row=rows[i]
                            VStack(alignment:.leading,spacing:6) {
                                HStack(alignment:.firstTextBaseline) {
                                    Label(row.title,systemImage:row.ok ? "checkmark.circle.fill":"exclamationmark.triangle.fill")
                                        .font(.headline)
                                    Spacer()
                                    Text(timestamp(row.when)).monospacedDigit().foregroundStyle(.secondary)
                                }
                                Text(row.route).lineSpacing(3)
                                if let failure=row.error {Text(failure).fontWeight(.medium)}
                                if let first=row.first, first != row.error {Text("Первая попытка · "+first).font(.callout)}
                                if let notice=row.notice {Label(notice,systemImage:"waveform.path.ecg").font(.callout.bold())}
                                Text("Попыток · \(row.attempts)    Весь опрос · \(String(row.millis)) мс")
                                    .foregroundStyle(.secondary).font(.callout).monospacedDigit()
                            }.fixedSize(horizontal:false,vertical:true).padding(14)
                                .frame(maxWidth:.infinity,alignment:.leading).panel()
                                .accessibilityElement(children:.combine)
                        }
                    }.padding(.trailing,6)
                }
            }
            HStack {
                Text("До 50 завершённых опросов на этом Mac. Время между проверками не учитывается.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
                Spacer()
                Button("Очистить историю…",role:.destructive){confirm=true}.disabled(rows.isEmpty || model.anyPending)
            }
        }.padding(22).frame(width:580,height:540)
        .alert("Очистить историю этого объекта на Mac?",isPresented:$confirm) {
            Button("Отмена",role:.cancel){}
            Button("Очистить",role:.destructive){model.clearHistory(site.id)}
        } message:{Text("Последний снимок и параметры подключения сохранятся.")}
    }
}
