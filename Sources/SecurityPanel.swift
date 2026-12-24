import SwiftUI

struct SecurityPanel: View {
    let site: Site
    @EnvironmentObject private var model: Overview
    @EnvironmentObject private var gate: SessionGate
    @Environment(\.dismiss) private var dismiss
    @LocalState private var response: VPNAnswer?
    @LocalState private var selected = Set<String>()
    @LocalState private var pending: Manager.Request?
    @LocalState private var task: Task<Void,Never>?
    @LocalState private var progress = ""
    @LocalState private var error = ""
    @LocalState private var refresh = false

    private var busy: Bool { !progress.isEmpty }
    private var ready: Bool { site.canManageVPN && site.autoMode == .enabled }

    private func run(_ job: Manager.Request) {
        guard ready, !busy, gate.model === model, model.sites.contains(site) else {return}
        response=nil
        selected.removeAll()
        error=""
        progress=job.write ? "Сверяем настройки и проверяем повторный вход…" : "Проверяем настройки через VPN…"
        if job.write { refresh=true }
        task=Task {
            defer {progress=""}
            do {
                let work=Task.detached {try Manager.run(job)}
                let result=try await withTaskCancellationHandler(operation:{try await work.value},onCancel:{work.cancel()})
                guard !Task.isCancelled, gate.model === model else {return}
                guard result.Error.isEmpty else {error=result.Error;return}
                guard result.Hardening != nil, result.Security != nil else {throw Problem.invalid}
                model.recordAudit(result.Review,site:site)
                response=result
            } catch let failure {
                guard !Task.isCancelled, gate.model === model else {return}
                error=job.write ? "Ответ не получен. Проверьте безопасность заново перед следующей попыткой." :
                    (failure as? Problem)?.label ?? "Не удалось получить ответ. Повторите проверку."
            }
        }
    }

    private func confirm() {
        guard let r=response, let p=r.Hardening, r.Writable, !selected.isEmpty, !busy else {return}
        var job=Manager.Request(site:site,op:"applySecurity",revision:r.Revision,model:r.Model)
        job.selected=p.Actions.filter {selected.contains($0)}
        job.issued=p.Issued
        pending=job
    }

    @ViewBuilder private func findings(_ result: VPNAnswer, _ plan: VPNAnswer.Protection, _ audit: VPNAnswer.Audit) -> some View {
        VStack(alignment:.leading,spacing:7) {
            HStack {
                Text(result.Model).font(.headline)
                Spacer()
                Text(Date(timeIntervalSince1970:Double(plan.Issued)),style:.time).foregroundStyle(.secondary)
            }
            if let e=result.Review {Text(e.Head).font(.headline)}
            Text(plan.Access)
            Text(plan.Tokens)
            Text(plan.Checks).fontWeight(.medium)
            if !plan.Storage.isEmpty { Text(plan.Storage).fixedSize(horizontal:false,vertical:true) }
            if let history=result.UPnP {
                PortDisclosure(site:site,history:history)
            }
            DisclosureGroup(audit.Summary) {
                Text(audit.Detail).frame(maxWidth:.infinity,alignment:.leading).padding(.top,5)
            }
            Text("Проверены настройки роутера. Доступность служб из интернета не проверялась.").font(.callout).foregroundStyle(.secondary)
        }.padding(12).panel()
        if !result.Message.isEmpty {Label(result.Message,systemImage:"checkmark.circle").fontWeight(.medium)}
        if !plan.Actions.isEmpty {
            VStack(alignment:.leading,spacing:10) {
                Text("Выберите действия").font(.headline)
                ForEach(plan.Actions,id:\.self) {id in
                    Toggle(plan.Labels[id] ?? id,isOn:Binding(get:{selected.contains(id)},set:{on in
                        if on {selected.insert(id)} else {selected.remove(id)}
                    }))
                    if let effect=plan.Effects[id], let first=plan.Actions.first(where:{plan.Effects[$0]==effect}), first==id {
                        Text(effect).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal:false,vertical:true)
                    }
                }
                Text("Проверка действует 5 минут. Перед применением приложение ещё раз сверит настройки.").font(.callout).foregroundStyle(.secondary)
            }.padding(12).panel()
        } else if !plan.Limit.isEmpty {
            Label(plan.Limit,systemImage:"info.circle").fixedSize(horizontal:false,vertical:true)
        }
        if !plan.Advice.isEmpty {
            Text("Проверить вручную").font(.headline)
            ForEach(plan.Advice,id:\.self) {item in
                Text(item).fixedSize(horizontal:false,vertical:true).frame(maxWidth:.infinity,alignment:.leading)
                Divider()
            }
        }
    }

    var body: some View {
        VStack(alignment:.leading,spacing:14) {
            HStack {
                VStack(alignment:.leading,spacing:4) {
                    Label("Безопасность",systemImage:"checkmark.shield").font(.title2.bold())
                    Text(site.name).foregroundStyle(.secondary)
                }
                Spacer()
                Button("Проверить заново") {run(.init(site:site,op:"securityAudit"))}.disabled(!ready || busy)
                Button("Готово") {dismiss()}.disabled(busy)
            }
            Divider()
            ScrollView {
                VStack(alignment:.leading,spacing:13) {
                    if !ready {
                        Text("Для углублённой проверки выберите VPN управления и настройте автовход. Базовый аудит доступен в сводке объекта.")
                    } else if busy {
                        HStack {ProgressView().controlSize(.small); Text(progress)}
                    } else if !error.isEmpty {
                        Label(error,systemImage:"exclamationmark.triangle").fixedSize(horizontal:false,vertical:true)
                    } else if let result=response, let plan=result.Hardening, let audit=result.Security {
                        findings(result,plan,audit)
                    }
                }.frame(maxWidth:.infinity,alignment:.leading).padding(4)
            }
            Divider()
            HStack {
                Text("Выбрано действий · \(selected.count)").foregroundStyle(.secondary)
                Spacer()
                Button("Применить действия") {confirm()}.buttonStyle(.borderedProminent)
                    .disabled(busy || selected.isEmpty || response?.Writable != true)
            }
        }.padding(22).frame(width:680,height:565).tint(teal)
        .onAppear {if ready {run(.init(site:site,op:"securityAudit"))}}
        .onDisappear {task?.cancel(); if refresh && gate.model === model {model.check(site)}}
        .alert("Применить действия на объекте «\(site.name)»?",isPresented:Binding(get:{pending != nil},set:{if !$0 {pending=nil}}),presenting:pending) {job in
            Button("Отмена",role:.cancel){}
            Button("Применить") {run(job)}
        } message:{job in
            Text((response?.Hardening?.confirmation(job.selected) ?? "")+"\nБудет сохранена текущая конфигурация роутера. Завершите другие изменения перед подтверждением.")
        }
    }
}

// An optional read-only overview. No stored verdict authorizes an action.
// A site must be opened and checked again before selecting individual fixes.
struct SecurityOverview: View {
    @EnvironmentObject private var model: Overview
    @EnvironmentObject private var gate: SessionGate
    @Environment(\.dismiss) private var dismiss
    @LocalState private var results: [UUID:VPNAnswer] = [:]
    @LocalState private var failures: [UUID:String] = [:]
    @LocalState private var busy = true
    @LocalState private var checking: UUID?

    private var sites: [Site] {model.sites.filter {$0.configured}}
    private func examine() async {
        defer {busy=false;checking=nil}
        for site in sites {
            guard !Task.isCancelled, gate.model === model else {return}
            guard site.canManageVPN, site.autoMode == .enabled, model.state[site.id]?.live == true else {
                failures[site.id]="Пропущено. Нужен свежий опрос через VPN управления с автовходом."
                continue
            }
            checking=site.id
            let job=Manager.Request(site:site,op:"securityAudit")
            do {
                let work=Task.detached {try Manager.run(job)}
                let r=try await withTaskCancellationHandler(operation:{try await work.value},onCancel:{work.cancel()})
                guard !Task.isCancelled, gate.model === model else {return}
                if r.Error.isEmpty, r.Hardening != nil, r.Security != nil {model.recordAudit(r.Review,site:site);results[site.id]=r}
                else {failures[site.id]=r.Error.isEmpty ? "Ответ неполный" : r.Error}
            } catch {
                failures[site.id]=(error as? Problem)?.label ?? "Не удалось получить ответ."
            }
        }
    }

    var body: some View {
        VStack(alignment:.leading,spacing:12) {
            HStack {
                Label("Сводка безопасности",systemImage:"checkmark.shield").font(.title2.bold())
                Spacer()
                if busy {ProgressView().controlSize(.small)}
                Button("Готово") {dismiss()}.disabled(busy)
            }
            Text("Только чтение. Чтобы выбрать действия, откройте нужный объект и нажмите «Проверить безопасность».").foregroundStyle(.secondary)
            ScrollView {
                VStack(alignment:.leading,spacing:10) {
                    ForEach(sites) {site in
                        VStack(alignment:.leading,spacing:5) {
                            Text(site.name).font(.headline)
                            if let r=results[site.id], let p=r.Hardening, let info=r.Security {
                                Text(r.Model+" · "+p.Access).font(.callout)
                                if let entry=r.Review {Text(entry.line).font(.headline)}
                                Text(p.Tokens+" · "+info.Summary)
                                Text(p.Checks).fontWeight(.medium)
                                if !p.Storage.isEmpty {Text(p.Storage).font(.callout)}
                                if p.Limit.isEmpty {
                                    Text("Доступные действия · "+p.available).font(.callout)
                                } else {Text(p.Limit).fixedSize(horizontal:false,vertical:true)}
                                if let history=r.UPnP {PortDisclosure(site:site,history:history)}
                                DisclosureGroup("Подробности и рекомендации") {
                                    Text(([info.Detail]+p.Advice).joined(separator:"\n\n")).frame(maxWidth:.infinity,alignment:.leading).padding(.top,5)
                                }
                            } else if let failure=failures[site.id] {
                                Text(failure).foregroundStyle(.secondary)
                            } else {Text(checking==site.id ? "Проверка…":"В очереди").foregroundStyle(.secondary)}
                        }.frame(maxWidth:.infinity,alignment:.leading).padding(.horizontal,12).padding(.vertical,8).panel()
                    }
                }.padding(3)
            }
        }.padding(22).frame(width:750,height:715).tint(teal).task {await examine()}
    }
}

private struct PortRows:View {
    let events:[VPNAnswer.PortEvent]
    var body: some View {
        VStack(alignment:.leading,spacing:9) {
            Text("Создание пробросов по часам роутера. Правила могли уже закрыться. Имя устройства определяется по выдаче адреса DHCP.").font(.callout).foregroundStyle(.secondary)
            if events.isEmpty {Text("Сохранённых событий нет.")}
            ForEach(events) { row in
                VStack(alignment:.leading,spacing:4) {
                    Text(row.When).font(.callout.monospacedDigit()).foregroundStyle(.secondary)
                    Text(row.Device).fontWeight(.semibold)
                    Text(row.Mapping).monospacedDigit()
                    Text(row.Proof).font(.caption).foregroundStyle(.secondary)
                }.accessibilityElement(children:.combine)
                Divider()
            }
        }.frame(maxWidth:.infinity,alignment:.leading).fixedSize(horizontal:false,vertical:true)
    }
}

private func portWhen(_ id:UUID, _ at:Int64?=nil)->String {
    guard let t=at ?? Library().read(Int64.self,Library.portStamp(id)) else{return "Время чтения журнала неизвестно"}
    return "Последнее чтение UPnP · "+Date(timeIntervalSince1970:Double(t)).formatted(date:.numeric,time:.standard)
}
private struct PortDisclosure:View {
    let site:Site
    let history:VPNAnswer.PortHistory
    private var title:String {
        let count = "История UPnP · "+String(history.Events.count)
        guard history.Updated else {return count+" · нет свежих данных"}
        if let n=history.Limit {return count+" · выборка до "+String(n)+" записей"}
        return count
    }
    var body: some View {
        DisclosureGroup {
            Text(portWhen(site.id,history.ReadAt)).font(.callout)
            Text(history.Notice).frame(maxWidth:.infinity,alignment:.leading).padding(.vertical,4)
            PortRows(events:history.Events)
        } label:{
            Text(title)
        }
    }
}

struct SavedPortSheet:View {
    let site:Site
    @Environment(\.dismiss) var dismiss
    @LocalState private var rows=[VPNAnswer.PortEvent]()
    @LocalState private var confirm=false
    @LocalState private var failed=false
    var body: some View {
        VStack(alignment:.leading,spacing:12) {
            HStack {
                Text("История UPnP").font(.title2.bold())
                Spacer()
                Button("Готово") {dismiss()}.keyboardShortcut(.cancelAction)
            }
            Text(site.name).font(.headline)
            Text(portWhen(site.id)).font(.callout)
            Text("До 100 событий на этом Mac. Для обновления выберите «Проверить безопасность».")
            Divider()
            ScrollView {PortRows(events:rows).padding(.trailing,8)}
            if failed {Text("Не удалось очистить историю.")}
            Button("Очистить историю UPnP",role:.destructive){confirm=true}.disabled(rows.isEmpty)
        }.padding(22).frame(width:620,height:520).tint(teal)
        .onAppear {rows=Library().read([VPNAnswer.PortEvent].self,Library.portFile(site.id)) ?? []}
        .alert("Очистить историю UPnP на этом Mac?",isPresented:$confirm) {
            Button("Отмена",role:.cancel){}
            Button("Очистить",role:.destructive) {
                do {try Library().forgetPorts(site.id); rows=[];failed=false}
                catch {failed=true}
            }
        } message:{Text("Журнал роутера сохранится. При новой проверке события могут появиться снова.")}
    }
}

struct AuditTrail:View {
    @EnvironmentObject var model: Overview
    let site: Site
    var body:some View {
        let rows=model.audits(site.id)
        if let latest=rows.first {
            DisclosureGroup("Последний расширенный аудит · "+latest.line) {
                ForEach(rows.indices,id:\.self) { i in
                    VStack(alignment:.leading,spacing:4){
                        Text(rows[i].line).bold()
                        Text(rows[i].Checks)
                        Text(rows[i].Body).font(.callout).foregroundStyle(.secondary)
                        Divider()
                    }.frame(maxWidth:.infinity,alignment:.leading)
                }
            }.padding(12).panel()
        }
    }
}
