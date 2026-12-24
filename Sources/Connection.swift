import Foundation
import WebKit
import Network
import SwiftUI

// Manual login only. No cookie export or saved credential enters WebKit.
// The automatic path uses a separate, short-lived native HTTPS session.
@MainActor final class RouterSession: NSObject, WKNavigationDelegate {
    let origin: String
    let store = WKWebsiteDataStore.nonPersistent()
    private var reader: WKWebView?
    private var waiting: CheckedContinuation<JSON, Error>?
    private var replyError: Problem?
    private var timeout: Task<Void,Never>?
    init(_ site:Site) { origin = site.base }
    func makeView(login: Bool) -> WKWebView {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = store
        config.defaultWebpagePreferences.allowsContentJavaScript = login
        config.preferences.javaScriptCanOpenWindowsAutomatically = false
        let view = WKWebView(frame:.zero,configuration:config)
        view.navigationDelegate = self
        return view
    }
    func loginView() -> WKWebView {
        let v = makeView(login:true)
        if let url = URL(string:origin+"/") {v.load(URLRequest(url:url))}
        return v
    }
    private func complete(_ result:Result<JSON,Error>) {
        let continuation = waiting
        waiting = nil
        timeout?.cancel()
        timeout = nil
        // The WebKit response callback still owns a provisional page. Do not
        // tear down the page or its data store inside that callback.
        if let page = reader {
            reader = nil
            let dataStore = store
            DispatchQueue.main.asyncAfter(deadline: .now()+0.5) {
                page.navigationDelegate = nil
                page.stopLoading()
                withExtendedLifetime(dataStore) {}
            }
        }
        continuation?.resume(with:result)
    }
    func cancel() { complete(.failure(Problem.network)) }
    private func permitted(_ url:URL?) -> Bool {
        guard let url, let base = URL(string:origin),url.user == nil,url.password == nil else {return false}
        return url.scheme == base.scheme && url.host == base.host && url.port == base.port
    }
    func get(_ endpoint: Endpoint) async throws -> JSON {
        guard waiting == nil, let url = URL(string:origin+endpoint.path), permitted(url) else {throw Problem.invalid}
        return try await withCheckedThrowingContinuation { continuation in
            waiting = continuation
            replyError = nil
            let v = makeView(login:false)
            reader = v
            var request = URLRequest(url:url,cachePolicy:.reloadIgnoringLocalAndRemoteCacheData,timeoutInterval:endpoint.optionalIPv6 ? 3 : 8)
            request.httpMethod = "GET"
            request.setValue("application/json",forHTTPHeaderField:"Accept")
            timeout = Task { [weak self] in
                do {try await Task.sleep(nanoseconds:endpoint.optionalIPv6 ? 4_000_000_000 : 9_000_000_000)} catch {return}
                self?.complete(.failure(Problem.slow))
            }
            v.load(request)
        }
    }
    func webView(_ view:WKWebView, decidePolicyFor action: WKNavigationAction,decisionHandler:@escaping(WKNavigationActionPolicy)->Void) {
        let request = action.request
        let isReading = reader === view
        let getAllowed = request.httpMethod == "GET" && Endpoint.allCases.contains(where:{origin+$0.path == request.url?.absoluteString})
        let ok = permitted(request.url) && (isReading ? getAllowed : action.targetFrame != nil)
        decisionHandler(ok ? .allow : .cancel)
        if isReading && !ok {complete(.failure(Problem.redirect))}
    }
    func webView(_ view:WKWebView, didReceiveServerRedirectForProvisionalNavigation navigation:WKNavigation!) {
        if reader === view {complete(.failure(Problem.redirect))}
    }
    func webView(_ view:WKWebView, decidePolicyFor nav:WKNavigationResponse,decisionHandler:@escaping (WKNavigationResponsePolicy)->Void) {
        guard view === reader else {decisionHandler(permitted(nav.response.url) ? .allow : .cancel); return}
        let status = (nav.response as? HTTPURLResponse)?.statusCode ?? 0
        if nav.response.expectedContentLength > 8_000_000 || !permitted(nav.response.url) {
            decisionHandler(.cancel)
            complete(.failure(Problem.invalid))
            return
        }
        if (nav.response as? HTTPURLResponse)?.cloudAccessDenied == true {
            replyError = .cloudDenied
        } else if status != 200 {replyError = status == 401 ? .login : status == 403 ? .refused : .invalid}
        decisionHandler(.allow)
    }
    func webView(_ view:WKWebView,didFinish navigation:WKNavigation!) {
        guard reader === view else {return}
        if let replyError {complete(.failure(replyError)); return}
        view.evaluateJavaScript("document.body.innerText",in:nil,in:.defaultClient) { [weak self,weak view] result in
            guard let self,let view,self.reader === view else {return}
            guard case .success(let value) = result, let text = value as? String else {self.complete(.failure(Problem.invalid));return}
            self.complete(Result{try RCI.parse(Data(text.utf8))})
        }
    }
    private func fail(_ view: WKWebView,_ error: Error) {
        guard reader === view else {return}
        switch (error as NSError).code {
        case -1206 ... -1200: complete(.failure(Problem.tls))
        case -1001: complete(.failure(Problem.slow))
        case -1013: complete(.failure(Problem.login))
        default: complete(.failure(Problem.network))
        }
    }
    func webView(_ view:WKWebView,didFailProvisionalNavigation navigation:WKNavigation!,withError error:Error){fail(view,error)}
    func webView(_ view:WKWebView,didFail navigation:WKNavigation!,withError error:Error){fail(view,error)}
    func webViewWebContentProcessDidTerminate(_ view: WKWebView) {if view === reader {cancel()}}
    func snapshot(expectedModel: String?) async throws -> Snapshot {
        let version = try await get(.version)
        var replies = [Endpoint.version:version]
        let current = try RCI.read(replies)
        if let expectedModel,expectedModel != current.model {throw Problem.unknownRouter}
        for item in Endpoint.allCases.dropFirst() {
            try Task.checkCancellation()
            do { replies[item] = try await get(item) }
            catch let problem as Problem {
                if item.optionalIPv6 && [.login,.network,.slow,.cloudDenied].contains(problem) {break}
                switch problem {
                case .login,.redirect,.tls,.network,.slow,.cloudDenied: throw problem
                default: continue
                }
            }
        }
        return try RCI.read(replies)
    }
}
struct LoginBrowser: NSViewRepresentable {
    let session: RouterSession
    func makeNSView(context:Context) -> WKWebView {session.loginView()}
    func updateNSView(_ view: WKWebView,context:Context) {}
    static func dismantleNSView(_ view: WKWebView, coordinator: ()) {view.stopLoading();view.navigationDelegate = nil}
}

@MainActor final class Overview: ObservableObject {
    @Published var sites: [Site]
    @Published var pulse=[UUID:NetworkPulse]()
    private func pulseFile(_ id:UUID)->String{"pulse-"+id.uuidString+".json"}
    @Published var state: [UUID:Reading] = [:]
    @Published var selected: UUID
    @Published private(set) var history = [UUID:[Availability]]()
    @Published private var reviews=[UUID:[AuditEntry]]()
    func linkHistory(_ id:UUID)->[String] {
        db.read([String].self,"vpn-log-"+id.uuidString+".json") ?? []
    }
    private func observeLinks(_ site:Site,_ tunnels:[Tunnel]) {
        let sections=tunnels.prefix(64).map{ t in
            let exchanges=t.peers.prefix(4).map{$0.handshakeText}.joined(separator:", ")
            return String(t.name.prefix(80))+" ("+t.id+") · "+t.state+(exchanges.isEmpty ? "":" · "+exchanges)
        }
        let text=Date().formatted(date:.numeric,time:.standard)+"\n"+sections.joined(separator:"\n")
        do {try db.save(Array(([text]+linkHistory(site.id)).prefix(30)),file:"vpn-log-"+site.id.uuidString+".json")}
        catch {errorMessage="Не удалось сохранить историю VPN."}
    }
    func audits(_ id:UUID)->[AuditEntry] {
        reviews[id] ?? db.read([AuditEntry].self,"audit-\(id.uuidString).json") ?? []
    }
    func recordAudit(_ entry:AuditEntry?, site:Site) {
        guard sites.contains(site),let entry else{return}
        var rows=audits(site.id)
        if rows.first?.Body==entry.Body && rows.first?.Checks==entry.Checks && rows.first?.Grade==entry.Grade {rows.removeFirst()}
        rows.insert(entry,at:0)
        rows=Array(rows.prefix(16))
        do {try db.save(rows,file:"audit-\(site.id.uuidString).json");reviews[site.id]=rows}
        catch {errorMessage="Не удалось записать результат аудита."}
    }
    private func forgetReview(_ id:UUID)throws {
        try db.save([String](),file:"vpn-log-"+id.uuidString+".json")
        try db.save([String:Equipment](),file:Equipment.file(id))
        pulse[id]=nil
        try db.save([String](),file:pulseFile(id))
        try db.save(Place(),file:Place.file(id))
        reviews[id]=nil
        try db.save([AuditEntry](),file:"audit-\(id.uuidString).json")
    }
    private func historyFile(_ id:UUID) -> String {"checks-"+id.uuidString+".json"}
    func clearHistory(_ id:UUID) {
        do {
            try db.save([Availability](),file:historyFile(id))
            try db.save([String](),file:"vpn-log-"+id.uuidString+".json")
            try db.save([String](),file:pulseFile(id))
            pulse[id]=nil
            history[id]=[]
            state[id]?.result=nil
        } catch {errorMessage="Не удалось очистить историю."}
    }
    private func remember(_ site:Site, item:inout Reading, old:Snapshot?, elapsed:TimeInterval) {
        let id=site.id
        if item.live,let links=item.data?.tunnels {observeLinks(site,links)}
        let results=Availability.record(site:site,result:item.failure,previous:old,
            snapshot:item.live ? item.data : nil,retry:item.retry,millis:Int(elapsed*1000),history:history[id] ?? [],viaReserve:item.viaReserve)
        history[id]=results
        item.result=results.first
        do {try db.save(results,file:historyFile(id))}
        catch {errorMessage="Не удалось сохранить историю проверок на Mac."}
    }
    @Published var errorMessage: String?
    let db:Library
    private let vault:LoginKeychain
    private var enrolling = Set<UUID>()
    private var enrollmentProof:TunnelSession.Proof?
    @Published private(set) var checkingRoute:UUID?
    private var routeTask:Task<Void,Never>?
    private var sessionEpoch=UUID()
    private var sessions = [UUID: RouterSession]()
    private var jobs = [UUID:Task<Void,Never>]()
    private var batch:SiteReads?
    @Published private(set) var progress = ""
    var fraction:Double? {
        guard let batch, batch.total > 0 else {return nil}
        return Double(batch.completed)/Double(batch.total)
    }
    var cards:[SiteCard] {sites.map{SiteCard(site:$0,reading:state[$0.id] ?? Reading())}}
    private let network = NWPathMonitor()
    private var lastPath: NWPath?
    var current: Site {sites.first{$0.id == selected} ?? sites[0]}
    var anyPending: Bool {checkingRoute != nil || state.values.contains{$0.pending}}
    init(db:Library = Library(), vault:LoginKeychain = LoginKeychain(), observe:Bool = true) {
        self.db = db
        self.vault = vault
        let list = db.sites()
        sites = list
        selected = list[0].id
        for site in list {
            pulse[site.id]=db.read(NetworkPulse.self,pulseFile(site.id))
            state[site.id] = Reading(data:db.last(site.id))
            history[site.id]=Array((db.read([Availability].self,historyFile(site.id)) ?? []).prefix(Availability.limit))
        }
        guard observe else {return}
        network.pathUpdateHandler = { [weak self] path in
            Task { @MainActor in
                guard let self else {return}
                if let old = self.lastPath, old.status != path.status || old.gateways != path.gateways || old.availableInterfaces != path.availableInterfaces {
                    self.stopReads()
                    for site in self.sites where site.configured {self.reset(site)}
                }
                self.lastPath = path
            }
        }
        network.start(queue:DispatchQueue(label:"local.domset.path"))
    }
    func connection(_ site: Site) -> RouterSession {
        if let session = sessions[site.id] {return session}
        let session = RouterSession(site)
        sessions[site.id] = session
        return session
    }
    func reset(_ site:Site) {
        if state[site.id]?.pending == true {stopReads()}
        if batch == nil {progress = ""}
        sessions.removeValue(forKey:site.id)?.cancel()
        state[site.id] = Reading(data:state[site.id]?.data)
    }
    func checkPlan(_ draft:AccessPlan, for site:Site) throws -> AccessPlan {
        guard sites.contains(site), jobs[site.id] == nil else {throw Problem.notAvailable}
        let plan = try draft.sanitized()
        for other in sites where other.id != site.id {
            if !plan.panel.isEmpty && [other.base,other.suggestedHTTPS,other.accessPlan?.panel].contains(where:{$0?.lowercased() == plan.panel.lowercased()}) {
                throw AccessPlan.Issue(field:.panel,message:"Это имя панели уже указано у другого объекта.")
            }
            if !plan.router.isEmpty && [other.privatePath?.router,other.accessPlan?.router].contains(plan.router) {
                throw AccessPlan.Issue(field:.router,message:"Этот VPN-адрес уже выделен другому объекту.")
            }
        }
        if site.autoMode != nil && !plan.panel.isEmpty && site.base != plan.panel {
            throw AccessPlan.Issue(field:.panel,message:"Для смены имени сначала отключите автовход в меню объекта.")
        }
        return plan
    }
    func savePlan(_ draft:AccessPlan, for site:Site) throws {
        guard !enrolling.contains(site.id) else {throw Problem.notAvailable}
        let plan=try checkPlan(draft,for:site)
        var new=site
        new.accessPlan=plan
        let next=sites.map {$0.id == site.id ? new : $0}
        do {try db.save(next,file:"sites.json")} catch {throw Problem.disk}
        sites=next
    }
    func candidate(for original: Site, at origin:String, plan:AccessPlan? = nil, useVPN:Bool = false, link:Site.Link? = nil) throws -> Site {
        guard origin.hasPrefix("https://"), Site.address(origin) == origin else { throw Problem.httpsRequired }
        guard sites.contains(original), jobs[original.id] == nil,
              original.autoMode == nil || original.base == origin,
              !sites.contains(where:{$0.id != original.id && $0.base.lowercased() == origin.lowercased()})
        else {throw Problem.notAvailable}
        var candidate = original
        guard !original.hasTunnel || (!useVPN && original.base == origin) else {throw Problem.notAvailable}
        if let link {
            guard plan==nil, !useVPN, original.privatePath==nil,
                  original.loginLinks.contains(link) else {throw Problem.noPath}
            try candidate.select(link)
        }
        if let plan {
            var updated = plan
            updated.panel = origin
            let checked = try checkPlan(updated,for:original)
            guard useVPN || (checked.first == .onsite && original.privatePath == nil) else {throw Problem.noPath}
            if useVPN {
                guard checked.path.valid else {throw Problem.noPath}
                candidate.privatePath = checked.path
            }
            candidate.accessPlan = checked
        } else if useVPN {throw Problem.noPath}
        candidate.base = origin
        candidate.suggestedHTTPS = nil
        candidate.autoMode = .enabled
        return candidate
    }
    func discardLoginProof() {enrollmentProof=nil}
    private func tunnelBinding(for site:Site) async throws -> RouterAccess? {
        guard site.link != .local || site.hasTunnel else {return nil}
        let storage=vault
        do {return try await Task.detached {try storage.read(site)}.value}
        catch Problem.missingToken {
            // Recover only known, previously enrolled objects through their own profile.
            guard let saved=sites.first(where:{$0.id==site.id}), saved.autoMode != .enabled,
                  saved.hasTunnel, saved.base==site.base, site.privatePath==nil,
                  saved.loginLinks.contains(site.link) else {throw Problem.missingToken}
            return nil
        }
    }
    func probeAuto(_ site:Site) async throws -> Data {
        enrollmentProof=nil
        let epoch=sessionEpoch
        let binding = try await tunnelBinding(for:site)
        if site.link != .local && binding == nil {
            let proof=try await TunnelSession.enrollmentProof(for:site)
            try Task.checkCancellation()
            guard epoch==sessionEpoch else {throw Problem.binding}
            enrollmentProof=proof
            return proof.key
        }
        return try await SecureRCI(site:site,key:binding?.serverKey,binding:binding).probe()
    }
    func enableAuto(for original:Site, at origin:String, key:Data, input:LoginInput, plan:AccessPlan? = nil, useVPN:Bool = false, link:Site.Link? = nil) async throws {
        let site = try candidate(for:original,at:origin,plan:plan,useVPN:useVPN,link:link)
        let epoch=sessionEpoch
        guard !key.isEmpty, enrolling.insert(site.id).inserted else {throw Problem.notAvailable}
        defer {enrolling.remove(site.id)}
        let binding = try await tunnelBinding(for:site)
        let proof=site.link != .local && binding==nil ? enrollmentProof : nil
        if site.link != .local && binding==nil {
            guard proof?.matches(site,key)==true else {throw Problem.binding}
        }
        if let binding, binding.serverKey != key {throw Problem.binding}
        try Task.checkCancellation()
        guard epoch==sessionEpoch else {throw Problem.binding}
        let (access,snapshot) = try await SecureRCI.enroll(input,site:site,serverKey:key,expected:binding?.model ?? state[site.id]?.data?.model,binding:binding,proof:proof)
        try Task.checkCancellation()
        guard sessionEpoch==epoch,try candidate(for:original,at:origin,plan:plan,useVPN:useVPN,link:link) == site else {throw Problem.notAvailable}
        let next = sites.map { $0.id == site.id ? site : $0 }
        // Never activate a credential on another host. Persist metadata first so
        // a disk error leaves the previous Keychain entry entirely untouched.
        do {try db.save(next,file:"sites.json")} catch {throw Problem.disk}
        do {try vault.save(access,for:site)}
        catch {
            do {try db.save(sites,file:"sites.json")} catch {throw Problem.disk}
            throw error
        }
        enrollmentProof=nil
        reset(original)
        sites = next
        state[site.id] = Reading(data:snapshot,attempt:Date(),live:true)
        cache(snapshot,at:site.id)
    }
    func disableAuto(_ site:Site) throws {
        guard sites.contains(site), !enrolling.contains(site.id), site.autoMode != nil else {throw Problem.notAvailable}
        try vault.remove(site.id)
        reset(site)
        var manual = site
        manual.autoMode = nil
        sites = sites.map { $0.id == site.id ? manual : $0 }
        do {try db.save(sites,file:"sites.json")} catch {throw Problem.disk}
    }
    private func cache(_ snapshot:Snapshot, at id:UUID) {
        do {try db.save(snapshot,file:id.uuidString+".json")}
        catch {errorMessage = "Не удалось сохранить снимок на Mac."}
    }
    func save(_ input: Site) {
        var site = input
        guard Site.address(site.base) == site.base, !enrolling.contains(site.id) else {errorMessage = Problem.notAvailable.label;return}
        var next = sites
        let existing = sites.first{$0.id == site.id}
        guard existing?.autoMode == nil || site.base == existing?.base else {
            errorMessage = "Перед сменой адреса отключите автовход."
            return
        }
        site.autoMode = existing?.autoMode
        site.useMacTunnel = existing?.useMacTunnel
        site.useManagementTunnel = existing?.useManagementTunnel
        site.useHub = existing?.useHub
        if existing?.hasTunnel == true && existing?.base != site.base {
            errorMessage="Удалите профили VPN перед сменой адреса панели."
            return
        }
        site.accessPlan = existing?.accessPlan
        site.privatePath = existing?.base == site.base ? existing?.privatePath : nil
        if let existing, existing.base != site.base {site.accessPlan?.panel = ""}
        site.suggestedHTTPS = existing?.base == site.base ? existing?.suggestedHTTPS : nil
        if let idx = next.firstIndex(where:{$0.id == site.id}) {next[idx]=site}
        else {next.append(site)}
        do {
            if let existing, existing.base != site.base {
                try db.forget(site.id)
                try db.forgetChecks(site.id)
                try db.forgetPorts(site.id)
                if existing.configured {try forgetReview(site.id);try AccessReceipts.cascades.forget(site.id)}
                history[site.id] = nil
                reset(existing)
                state[site.id] = Reading()
            }
            try db.save(next,file:"sites.json")
            sites = next
            selected = site.id
            if existing?.base != site.base { check(site) }
        } catch {errorMessage = "Не удалось записать список объектов."}
    }
    func forget(_ site:Site, remove:Bool) {
        guard sites.contains(site), !enrolling.contains(site.id), !remove || sites.count > 1 else {return}
        do {
            if remove, site.autoMode != nil {try vault.remove(site.id)}
            if remove, site.useHub != nil {try MacTunnel.remove(site.id,hub:true)}
            if remove, site.useMacTunnel != nil {try MacTunnel.remove(site.id)}
            if remove, site.useManagementTunnel != nil {try MacTunnel.remove(site.id,management:true)}
            try db.forget(site.id)
            reset(site)
            state[site.id] = Reading()
            if remove && sites.count > 1 {
                try db.forgetChecks(site.id)
                try db.forgetPorts(site.id)
                try forgetReview(site.id)
                history[site.id]=nil
                let next = sites.filter{$0.id != site.id}
                try db.save(next,file:"sites.json")
                selected = next[0].id
                sites = next
                try AccessReceipts().forget(site.id)
                try AccessReceipts.cascades.forget(site.id)
            }
        } catch let issue as Problem {errorMessage = issue.label}
        catch {errorMessage = "Не удалось удалить локальные данные."}
    }
    // A trial never replaces the working route or pauses its saved login on failure.
    func checkSavedRoute(_ link:Site.Link,for original:Site) async throws {
        guard original.hasTunnel,original.autoMode != nil,!anyPending,batch==nil,enrolling.isEmpty,
              let index=sites.firstIndex(of:original) else {throw Problem.notAvailable}
        let candidate=try candidate(for:original,at:original.base,link:link)
        let epoch=sessionEpoch,started=ProcessInfo.processInfo.systemUptime
        let old=state[original.id]?.data
        checkingRoute=original.id
        defer {if sessionEpoch==epoch {checkingRoute=nil}}
        let storage=vault
        let access=try await Task.detached {try storage.read(candidate)}.value
        try Task.checkCancellation()
        guard epoch==sessionEpoch else {throw CancellationError()}
        let snapshot=try await SecureRCI.read(site:candidate,access:access)
        try Task.checkCancellation()
        guard epoch==sessionEpoch, sites.indices.contains(index),sites[index]==original,
              db.sites()==sites else {throw Problem.notAvailable}
        var next=sites
        next[index]=candidate
        do {try db.save(next,file:"sites.json")} catch {throw Problem.disk}
        reset(original)
        sites=next
        var item=Reading(data:snapshot,attempt:Date(),live:true)
        cache(snapshot,at:candidate.id)
        remember(candidate,item:&item,old:old,elapsed:ProcessInfo.processInfo.systemUptime-started)
        state[candidate.id]=item
    }
    func changeHub(_ site:Site,file:URL?=nil) {
        guard site.autoMode == .enabled, site.link != .local,site.privatePath == nil,
              !anyPending,routeTask==nil,batch==nil,enrolling.isEmpty,
              (file != nil) == (site.useHub == nil), let index=sites.firstIndex(of:site) else {return}
        let epoch=sessionEpoch,storage=vault
        checkingRoute=site.id
        routeTask=Task {
            defer {if sessionEpoch==epoch {checkingRoute=nil;routeTask=nil}}
            do {
                var candidate=site
                candidate.useHub = !site.hubActive
                var imported:MacTunnel?
                if let file {
                    guard file.pathExtension.lowercased()=="conf",let source=try? FileHandle(forReadingFrom:file) else {throw Problem.invalid}
                    defer {try? source.close()}
                    guard let bytes=try source.read(upToCount:65537),bytes.count<65537,let raw=String(data:bytes,encoding:.utf8) else{throw Problem.invalid}
                    let reply=try await SetupReply.run(["Mode":"domset"],file:raw)
                    try Task.checkCancellation()
                    guard let p=reply.Imported else {throw Problem.invalid}
                    imported=MacTunnel(owner:site.id,origin:site.base,client:p.Client,router:p.Router,
                        endpoint:p.Endpoint,options:p.Options ?? [:],peerKey:p.PeerKey,privateKey:p.PrivateKey,psk:p.PSK)
                }
                let access=try await Task.detached {try storage.read(site)}.value
                try Task.checkCancellation()
                if candidate.hubActive {
                    let paired=candidate,incoming=imported
                    try await Task.detached {
                        var base=paired;base.useHub=false
                        let prior=try MacTunnel.read(for:base)
                        let next=try incoming ?? MacTunnel.read(for:paired)
                        guard next.privateKey != prior.privateKey,next.peerKey != prior.peerKey,next.psk != prior.psk,
                              next.endpoint != prior.endpoint else {throw Problem.binding}
                    }.value
                }
                try Task.checkCancellation()
                let result=try await SecureRCI.readOnce(site:candidate,access:access,trial:imported)
                try Task.checkCancellation()
                guard sessionEpoch==epoch,sites.indices.contains(index),sites[index]==site,db.sites()==sites,
                      result.model==access.model else {throw Problem.binding}
                var next=sites
                next[index]=candidate
                if let imported {try MacTunnel.addImported(imported,management:false,hub:true)}
                do {try db.save(next,file:"sites.json")}
                catch {
                    if imported != nil {try MacTunnel.remove(site.id,hub:true)}
                    throw Problem.disk
                }
                reset(site)
                sites=next
                state[site.id]=Reading(data:result,attempt:Date(),live:true)
                cache(result,at:site.id)
            } catch {
                guard epoch==sessionEpoch,!Task.isCancelled else{return}
                errorMessage="DomSet Hub · "+((error as? Problem) ?? .invalid).label+"\nПрежний путь и автовход сохранены."
            }
        }
    }
    func forgetHub(_ site:Site){
        guard !anyPending,site.useHub==false,let i=sites.firstIndex(of:site),db.sites()==sites else{return}
        do {
            var next=sites
            next[i].useHub=nil
            try db.save(next,file:"sites.json")
            do {try MacTunnel.remove(site.id,hub:true)}
            catch {try db.save(sites,file:"sites.json");throw error}
            sites=next
        } catch {errorMessage="Не удалось удалить локальный профиль Hub."}
    }

    func preferTunnel(_ use:Site.Link,for site:Site) {
        guard !anyPending,site.autoMode == .enabled,use != site.link,routeTask==nil else {return}
        let epoch=sessionEpoch
        routeTask=Task {
            defer {if epoch==sessionEpoch {routeTask=nil}}
            do {try await checkSavedRoute(use,for:site)}
            catch {
                guard epoch==sessionEpoch,!Task.isCancelled else{return}
                errorMessage=use.title+" · "+((error as? Problem) ?? Problem.network).label +
                    "\nСохранён прежний способ подключения · "+site.link.title+"."
            }
        }
    }
    func stopReads() {
        sessionEpoch=UUID()
        enrollmentProof=nil
        routeTask?.cancel()
        routeTask=nil
        checkingRoute=nil
        guard let current = batch else {return}
        batch = nil
        current.stop()
        for job in jobs.values {job.cancel()}
        jobs.removeAll()
        for id in state.keys.filter({state[$0]?.pending == true}) {
            sessions.removeValue(forKey:id)?.cancel()
            state[id] = Reading(data:state[id]?.data)
        }
        progress = "Опрос остановлен · " + current.progress
    }
    private func start(_ targets:[Site]) {
        guard batch == nil, checkingRoute==nil, !targets.isEmpty, enrolling.isEmpty else {return}
        let current = SiteReads(targets)
        batch = current
        for site in targets {
            state[site.id] = Reading(data:state[site.id]?.data,pending:true)
        }
        pump(current)
    }
    private func pump(_ current:SiteReads) {
        guard batch === current else {return}
        progress = current.progress
        if current.completed == current.total {batch = nil; return}
        while let site = current.take() {launch(site,in:current)}
    }
    func check(_ site:Site) {
        guard site.configured, sites.contains(site), jobs[site.id] == nil, !enrolling.contains(site.id) else {return}
        guard site.autoMode != .paused else {
            state[site.id] = Reading(data:state[site.id]?.data, failure:state[site.id]?.failure ?? .paused)
            return
        }
        start([site])
    }
    private func launch(_ site:Site,in current:SiteReads) {
        let id = site.id
        var item = state[id] ?? Reading()
        item.attempt = Date()
        item.viaReserve=false
        let old=item.data, started=ProcessInfo.processInfo.systemUptime
        state[id] = item
        jobs[id] = Task {
            guard !Task.isCancelled, batch === current else {return}
            do {
                let snap:Snapshot
                if site.autoMode == .enabled {
                    let keychain = vault
                    let access = try await Task.detached {try keychain.read(site)}.value
                    try Task.checkCancellation()
                    let reserve=site.reserveLink(enabled:UserDefaults.standard.bool(forKey:"setup50.reserve"))
                    snap = try await SecureRCI.read(site:site,access:access,reserve:reserve) { first in
                        guard !Task.isCancelled, self.batch === current else {return}
                        item.viaReserve=site.standby(after:first,allowed:reserve) != nil
                        item.retry=first
                        self.state[id]=item
                    }
                } else if site.privatePath != nil {
                    throw Problem.login
                } else {
                    let session=connection(site)
                    do {snap = try await session.snapshot(expectedModel:item.data?.model)}
                    catch let issue as Problem where [.network,.slow].contains(issue) {
                        guard !Task.isCancelled, batch === current else {return}
                        item.retry=issue
                        state[id]=item
                        try await Task.sleep(nanoseconds:1_500_000_000)
                        try Task.checkCancellation()
                        snap = try await session.snapshot(expectedModel:item.data?.model)
                    }
                }
                guard !Task.isCancelled, batch === current else {return}
                let previous=pulse[id]?.Memory ?? ""
                let result=await Task.detached {try? NetworkPulse.measure(snap,previous)}.value
                guard !Task.isCancelled, batch === current else{return}
                if let result {
                    pulse[id]=result
                    do{try db.save(result,file:pulseFile(id))}catch{errorMessage="Статистика не сохранена."}
                }
                item.data = snap
                item.live = true
                cache(snap,at:id)
            } catch {
                guard !Task.isCancelled, batch === current else {return}
                let problem = error as? Problem ?? .network
                item.failure = problem
                if !site.hubActive, !item.viaReserve, site.autoMode == .enabled, [.missingToken,.rejected,.refused,.vpnDenied,.binding,.unknownRouter,.changedLogin,.v4Signature].contains(problem),
                   let index = sites.firstIndex(where:{$0.id == id}) {
                    sites[index].autoMode = .paused
                    do {try db.save(sites,file:"sites.json")} catch {errorMessage = Problem.disk.label}
                }
            }
            item.pending = false
            remember(site,item:&item,old:old,elapsed:ProcessInfo.processInfo.systemUptime-started)
            state[id] = item
            jobs[id] = nil
            if current.finish(id) {pump(current)}
        }
    }
    func checkAll() async {
        guard batch == nil, !Task.isCancelled else {return}
        let targets = sites.filter {site in
            site.configured && (site.autoMode == .enabled || (site.autoMode == nil && sessions[site.id] != nil))
        }
        guard !targets.isEmpty else {progress = ""; return}
        start(targets)
        guard let current = batch else {return}
        while batch === current, let job = jobs.values.first {await job.value}
    }
}
