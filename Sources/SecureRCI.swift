import Foundation
import Security

// Never load the API token into WebKit. Each short-lived HTTPS session has
// one origin and accepts only a trusted certificate for that name.
private final class TrustGate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    private let origin: URL
    private let lock = NSLock()
    private var allowedKey: Data?
    private var failure: Problem?
    var key: Data? {lock.withLock {allowedKey}}
    var error: Problem? {lock.withLock {failure}}
    init(origin: URL, key: Data?) {self.origin = origin; self.allowedKey = key}

    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        lock.withLock {failure = .redirect}
        completionHandler(nil)
    }
    private func verify(_ space: URLProtectionSpace) throws -> URLCredential {
        guard space.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              space.host.lowercased() == origin.host?.lowercased(),
              space.port == (origin.port ?? 443),
              let trust = space.serverTrust else {throw Problem.tls}
        #if DOMSET_TEST
        // Private test CA in memory only. Never compiled into the .app.
        if origin.host == "localhost", let ca = TestAnchor.certificate {
            SecTrustSetAnchorCertificates(trust,[ca] as CFArray)
            SecTrustSetAnchorCertificatesOnly(trust,true)
        }
        #endif
        guard SecTrustEvaluateWithError(trust,nil),
              let key = SecTrustCopyKey(trust),
              let raw = SecKeyCopyExternalRepresentation(key,nil) as Data? else {throw Problem.tls}
        try lock.withLock {
            if let previous = allowedKey, previous != raw { throw Problem.binding }
            allowedKey = raw
        }
        return URLCredential(trust:trust)
    }
    func urlSession(_ session:URLSession,didReceive challenge:URLAuthenticationChallenge,
                    completionHandler:@escaping(URLSession.AuthChallengeDisposition,URLCredential?)->Void) {
        do {completionHandler(.useCredential,try verify(challenge.protectionSpace))}
        catch {
            lock.withLock {failure = error as? Problem ?? .tls}
            completionHandler(.cancelAuthenticationChallenge,nil)
        }
    }
    func urlSession(_ session:URLSession,task:URLSessionTask,didReceive challenge:URLAuthenticationChallenge,
                    completionHandler:@escaping(URLSession.AuthChallengeDisposition,URLCredential?)->Void) {
        if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust {
            urlSession(session,didReceive:challenge,completionHandler:completionHandler)
        } else {
            // Refuse Basic, Digest, proxy and client-identity prompts. Never try
            // credentials from the system or an unrelated website.
            completionHandler(.rejectProtectionSpace,nil)
        }
    }
}

final class SecureRCI {
    private let gate: TrustGate
    private let session: URLSession
    private let origin: String
    private let path: PrivatePath?
    private let managed:TunnelSession?
    private var receivedPanelResponse=false
    private let requireLAN:Bool
    init(site:Site, key:Data? = nil, accountLogin:Bool = false, binding:RouterAccess? = nil, proof:TunnelSession.Proof? = nil,trial:MacTunnel? = nil) throws {
        guard let url = URL(string:site.base), url.scheme == "https",
              Site.address(site.base) == site.base else {throw Problem.httpsRequired}
        guard site.useMacTunnel != true || site.useManagementTunnel != true else {throw Problem.binding}
        requireLAN = (site.hasTunnel || site.localOnly == true) && site.link == .local && site.privatePath == nil
        if site.link == .local {
            guard proof == nil else {throw Problem.binding}
            managed = nil
        } else if let proof {
            guard binding == nil,let key,proof.matches(site,key) else {throw Problem.binding}
            managed = try TunnelSession(site:site,proof:proof)
        } else {
            // Replacing an expired credential must use the selected tunnel and
            // its existing TLS pin. Never try the public origin as a fallback.
            guard let binding, binding.matches(site), binding.serverKey == key else {throw Problem.binding}
            managed = try TunnelSession(site:site,access:binding,trial:trial)
        }
        origin = site.base
        path = site.privatePath
        gate = TrustGate(origin:url,key:key)
        let cfg = URLSessionConfiguration.ephemeral
        if site.privatePath != nil || requireLAN {
            cfg.connectionProxyDictionary = [:]
            cfg.allowsCellularAccess = false
        }
        cfg.urlCache = nil
        cfg.urlCredentialStorage = nil
        // Ephemeral configurations use a private, memory-only cookie store.
        if !accountLogin { cfg.httpCookieStorage = nil }
        cfg.httpShouldSetCookies = accountLogin
        cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        cfg.timeoutIntervalForRequest = 8
        cfg.timeoutIntervalForResource = 12
        cfg.tlsMinimumSupportedProtocolVersion = .TLSv12
        session = URLSession(configuration:cfg,delegate:gate,delegateQueue:nil)
    }
    deinit {session.invalidateAndCancel()}

    static func request(origin:String,endpoint:Endpoint,token:String?) throws -> URLRequest {
        guard Site.address(origin) == origin, origin.hasPrefix("https://"),
              let url = URL(string:origin+endpoint.path) else {throw Problem.httpsRequired}
        var r = URLRequest(url:url)
        if endpoint.optionalIPv6 {r.timeoutInterval=3}
        r.httpMethod = "GET"
        r.setValue("application/json",forHTTPHeaderField:"Accept")
        r.setValue("no-store",forHTTPHeaderField:"Cache-Control")
        if let token {r.setValue(try RouterAccess.validate(token),forHTTPHeaderField:"X-NDMA-TKN")}
        return r
    }
    private func send(_ req:URLRequest) async throws -> (HTTPURLResponse,Data) {
        try Task.checkCancellation()
        do {
            if let managed {
                do {
                    let result=try await managed.send(req)
                    receivedPanelResponse=true
                    return result
                } catch let failure as Problem where receivedPanelResponse && [.tunnel,.vpnTCPTimeout,.vpnPanel].contains(failure) {
                    // A prior response proves the session reached the panel.
                    // It must never be treated as a pre-login reachability failure.
                    throw Problem.vpnResponse
                }
            }
            if requireLAN {
                guard let host=req.url?.host else {throw Problem.privateDNS}
                let addresses=try PrivatePath.addresses(host)
                guard !addresses.isEmpty,addresses.allSatisfy(PrivatePath.local) else {throw Problem.privateDNS}
                try Task.checkCancellation()
            }
            if let path {
                guard let host = req.url?.host else {throw Problem.privateDNS}
                try path.verify(host:host)
                try Task.checkCancellation()
            }
            let (stream,response) = try await session.bytes(for:req)
            if let issue = gate.error {throw issue}
            guard let http = response as? HTTPURLResponse, http.url == req.url,
                  !(300...399).contains(http.statusCode) else {throw Problem.redirect}
            defer { stream.task.cancel() }
            if http.cloudAccessDenied {throw Problem.cloudDenied}
            guard http.statusCode == 200 else {return (http,Data())}
            guard http.expectedContentLength <= 8_000_000 else {throw Problem.invalid}
            var data = Data()
            for try await byte in stream {
                guard data.count < 8_000_000 else {throw Problem.invalid}
                data.append(byte)
            }
            return (http,data)
        } catch {
            if let problem = gate.error {throw problem}
            if let problem = error as? Problem {throw problem}
            if let urlError = error as? URLError {
                if (-1206 ... -1200).contains(urlError.errorCode) {throw Problem.tls}
                if urlError.code == .timedOut {throw Problem.slow}
            }
            throw Problem.network
        }
    }
    private func fetch(_ endpoint:Endpoint,token:String?) async throws -> (Int,Data) {
        let req = try Self.request(origin:origin,endpoint:endpoint,token:token)
        let (http,body) = try await send(req)
        return (http.statusCode,body)
    }
    func probe() async throws -> Data {
        let (status,_) = try await fetch(.version,token:nil)
        if status == 429 {throw Problem.rateLimited}
        guard status == 401 || status == 403 else {throw Problem.notProtected}
        guard let key = gate.key else {throw Problem.tls}
        return key
    }
    private struct Offer {
        let v4:Bool
        let legacy:(String,String)?
    }
    // Parse only scheme names. Quoted parameters can contain commas or another scheme name.
    static func offersNDW2(_ header:String)->Bool {
        var quoted=false,escaped=false,found=false
        var item=""
        for c in header + "," {
            if escaped {escaped=false;continue}
            if quoted && c=="\\" {escaped=true;continue}
            if c=="\"" {quoted.toggle();item.append(c);continue}
            if quoted {continue}
            if c=="," {
                if item.split(whereSeparator:{$0.isWhitespace}).first?.lowercased()=="x-ndw2-interactive" {found=true}
                item=""
            } else {item.append(c)}
        }
        return !quoted && found
    }
    private func challenge(explicitNDW2:Bool=false) async throws -> Offer {
        guard gate.key != nil, let url = URL(string:origin+"/auth") else {throw Problem.tls}
        let (response,_) = try await send(URLRequest(url:url))
        if response.statusCode == 429 {throw Problem.rateLimited}
        if response.statusCode == 403 {throw managed != nil ? Problem.vpnDenied : Problem.refused}
        guard response.statusCode == 401, response.value(forHTTPHeaderField:"Set-Cookie") != nil else {
            throw Problem.unsupportedLogin
        }
        let offers=(response.value(forHTTPHeaderField:"WWW-Authenticate") ?? "").lowercased()
        let v4=offers.split(separator:",").first { $0.split(whereSeparator: { $0.isWhitespace }).first == "x-ndw4-interactive" }
        if let method=v4, method.range(of:#"(?:^|\s)endpoint\s*=\s*"/auth"(?:\s|$)"#,options:.regularExpression)==nil {throw Problem.badV4}
        var legacy:(String,String)?
        if let realm=response.value(forHTTPHeaderField:"X-NDM-Realm"),
           let nonce=response.value(forHTTPHeaderField:"X-NDM-Challenge"),
           !realm.isEmpty,realm.utf8.count<=512,!nonce.isEmpty,nonce.utf8.count<=256 {
            legacy=(realm,nonce)
        }
        if explicitNDW2 {
            guard legacy != nil, Self.offersNDW2(offers) else {throw Problem.noNDW2}
            return Offer(v4:false,legacy:legacy)
        }
        guard v4 != nil || legacy != nil else {throw Problem.unsupportedLogin}
        return Offer(v4:v4 != nil,legacy:legacy)
    }

    private func loginV4(user:String,password:String?=nil,key:String="") async throws -> LoginSecret {
        let name=user.trimmingCharacters(in:.whitespacesAndNewlines)
        guard !name.isEmpty,!name.contains(":"),name.utf8.count<=256,
              name.rangeOfCharacter(from:.controlCharacters)==nil,
              password.map({!$0.isEmpty && $0.utf8.count<=4096}) ?? !key.isEmpty else {throw Problem.badAccount}
        guard let url=URL(string:origin+"/auth") else {throw Problem.httpsRequired}
        let worker=try LoginWorker()
        defer {worker.close()}
        var step=try await worker.begin(name,password,key)
        for phase in 1...3 {
            try Task.checkCancellation()
            guard let body=step.Body else {throw Problem.badV4}
            var req=URLRequest(url:url)
            req.httpMethod="POST"
            req.setValue("application/json",forHTTPHeaderField:"Content-Type")
            req.setValue("no-store",forHTTPHeaderField:"Cache-Control")
            req.httpBody=try JSONEncoder().encode(body)
            let reply:HTTPURLResponse
            do {reply=try await send(req).0}
            catch let problem as Problem where [.network,.slow,.tunnel,.vpnPanel,.vpnTCPTimeout,.vpnTLS,.vpnResponse].contains(problem) {
                throw Problem.loginUncertain
            }
            if reply.statusCode==403 {throw managed != nil ? Problem.vpnDenied : Problem.refused}
            if reply.statusCode==429 {throw Problem.rateLimited}
            let header=reply.value(forHTTPHeaderField:"X-NDM-Data") ?? ""
            guard header.utf8.count<=8192 else {throw Problem.badV4}
            step=try await worker.receive(reply.statusCode,header)
            if let value=step.Result {
                guard phase==3, reply.statusCode==200, !value.isEmpty else {throw Problem.badV4}
                return .ndw4(user:name,credential:value)
            }
        }
        throw Problem.badV4
    }

    private func submitLogin(_ secret:LoginSecret, with challenge:(String,String)) async throws -> HTTPURLResponse {
        guard let url = URL(string:origin+"/auth") else {throw Problem.httpsRequired}
        var request = URLRequest(url:url)
        request.httpMethod = "POST"
        request.setValue("application/json",forHTTPHeaderField:"Content-Type")
        request.setValue("no-store",forHTTPHeaderField:"Cache-Control")
        request.httpBody = try secret.response(realm:challenge.0,challenge:challenge.1)
        let (http,_) = try await send(request)
        return http
    }
    private func signIn(_ secret:LoginSecret, with challenge:(String,String)) async throws {
        let http:HTTPURLResponse
        do {http=try await submitLogin(secret,with:challenge)}
        catch let issue as Problem where [.network,.slow,.tunnel,.vpnPanel,.vpnTCPTimeout,.vpnTLS,.vpnResponse].contains(issue) {
            throw Problem.loginUncertain
        }
        guard http.statusCode == 200 || http.statusCode == 204 else {
            if http.statusCode == 429 {throw Problem.rateLimited}
            if http.statusCode == 403 {throw managed != nil ? Problem.vpnDenied : Problem.refused}
            if [400,401].contains(http.statusCode) {throw Problem.rejected}
            throw Problem.unsupportedLogin
        }
    }
    // A separate cookie jar, one authentication exchange, no enrollment and no retry.
    static func checkPassword(site:Site, access:RouterAccess, user:String, password:String) async throws -> String {
        guard access.matches(site) else {throw Problem.binding}
        let client=try SecureRCI(site:site,key:access.serverKey,accountLogin:true,binding:access)
        let offer=try await client.challenge(explicitNDW2:access.explicitNDW2 == true)
        if offer.v4 {
            do { _ = try await client.loginV4(user:user,password:password) }
            catch Problem.rejected {return "NDW4 · Роутер отклонил вход. Прежний автовход сохранён."}
        } else {
            guard let pair=offer.legacy else {throw Problem.unsupportedLogin}
            let secret=try LoginSecret.account(user,password,realm:pair.0)
            let reply=try await client.submitLogin(secret,with:pair)
            switch reply.statusCode {
            case 200,204:break
            case 400:return "HTTP 400. Панель не приняла формат запроса входа. Правильность пароля не установлена."
            case 401:return "HTTP 401. Роутер отклонил вход по паролю. Проверьте логин, регистр и раскладку. Повторной попытки не было."
            case 403:return "HTTP 403 при отправке данных. Доступ запрещён. Проверьте права веб-панели и ограничения входа."
            case 429:throw Problem.rateLimited
            default:return "Не удалось подтвердить вход. Ответ панели HTTP \(reply.statusCode)."
            }
        }
        let (status,data)=try await client.fetch(.version,token:nil)
        guard status==200 else {return "Авторизация прошла. Чтение модели вернуло HTTP \(status). Проверьте права и сессию."}
        let model=try RCI.read([.version:RCI.parse(data)]).model
        guard model==access.model else {throw Problem.unknownRouter}
        return (offer.v4 ? "NDW4" : "NDW2")+" · Вход по паролю подтверждён. Получена модель "+model+". Автовход сохранён."
    }
    static func enroll(_ input:LoginInput, site:Site, serverKey:Data, expected:String?, binding:RouterAccess? = nil, proof:TunnelSession.Proof? = nil) async throws -> (RouterAccess,Snapshot) {
        let secret: LoginSecret
        let snap: Snapshot
        var explicitNDW2:Bool?
        switch input {
        case .token(let text):
            let token = try RouterAccess.validate(text)
            let client = try SecureRCI(site:site,key:serverKey,binding:binding,proof:proof)
            // Access may have been closed while the login form was open.
            _ = try await client.probe()
            secret = .token(token)
            snap = try await client.snapshot(token:token,expected:expected)
        case .account(let user,let password,let ndw2):
            let client = try SecureRCI(site:site,key:serverKey,accountLogin:true,binding:binding,proof:proof)
            let offer=try await client.challenge(explicitNDW2:ndw2)
            if ndw2 {explicitNDW2=true}
            if offer.v4 {
                secret=try await client.loginV4(user:user,password:password)
            } else {
                guard let pair=offer.legacy else {throw Problem.unsupportedLogin}
                secret=try LoginSecret.account(user,password,realm:pair.0)
                try await client.signIn(secret,with:pair)
            }
            snap = try await client.snapshot(token:nil,expected:expected)
        }
        let access = RouterAccess(owner:site.id,origin:site.base,model:snap.model,serverKey:serverKey,secret:secret,privatePath:site.privatePath,explicitNDW2:explicitNDW2)
        return (access,snap)
    }
    private func snapshot(token:String?,expected:String?) async throws -> Snapshot {
        guard gate.key != nil else {throw Problem.tls}
        var result = [Endpoint:JSON]()
        var allowAudit=true
        for endpoint in Endpoint.allCases {
            let status:Int, data:Data
            do { (status,data) = try await fetch(endpoint,token:token) }
            catch let problem as Problem where endpoint.optionalIPv6 && [.network,.slow,.invalid,.tunnel,.vpnPanel,.vpnTCPTimeout,.vpnTLS,.vpnResponse].contains(problem) {
                try Task.checkCancellation()
                allowAudit=false
                break
            }
            if endpoint.optionalIPv6 && status != 200 {
                if [401,408,429,502,503,504].contains(status) {allowAudit=false;break}
                continue
            }
            if [408,502,503,504].contains(status){throw Problem.network}
            if status == 429 {throw Problem.rateLimited}
            if status == 401 {throw Problem.rejected}
            if status == 403 && endpoint == .version {throw Problem.refused}
            guard status == 200 else {
                if endpoint == .version {throw Problem.invalid}
                continue
            }
            if endpoint == .version {
                result[.version] = try RCI.parse(data)
                let model = try RCI.read(result).model
                if let expected,model != expected {throw Problem.unknownRouter}
            } else {
                result[endpoint] = try? RCI.parse(data)
            }
        }
        var snap = try RCI.read(result)
        guard snap.uptime != nil || snap.tunnels != nil || snap.clients != nil else {throw Problem.refused}
        var sections=[AuditPath:JSON]()
        let clock=ContinuousClock()
        let deadline=clock.now.advanced(by:.seconds(12))
        if allowAudit {
            for section in AuditPath.allCases {
                try Task.checkCancellation()
                guard clock.now<deadline,let url=URL(string:origin+section.path) else{break}
                var request=URLRequest(url:url,cachePolicy:.reloadIgnoringLocalAndRemoteCacheData,timeoutInterval:section == .wifi ? 8 : 3)
                request.setValue("application/json",forHTTPHeaderField:"Accept")
                request.setValue("no-store",forHTTPHeaderField:"Cache-Control")
                if let token {request.setValue(try RouterAccess.validate(token),forHTTPHeaderField:"X-NDMA-TKN")}
                do {
                    let (r,data)=try await send(request)
                    if [401,408,429,502,503,504].contains(r.statusCode){break}
                    if r.statusCode==200 {sections[section]=try? RCI.parse(data)}
                } catch let problem as Problem where [.tls,.binding,.redirect].contains(problem) {throw problem}
                catch {try Task.checkCancellation();break}
            }
        }
        snap.security=SecurityInfo.read(sections,interfaces:result[.interface] ?? [:])
        return snap
    }
    static func read(site:Site,access:RouterAccess,reserve:Site.Link?=nil,onRetry: (Problem) async -> Void = {_ in}) async throws -> Snapshot {
        do { return try await readOnce(site:site,access:access) }
        catch let failure as Problem where [.network,.slow,.tunnel,.vpnPanel,.vpnTCPTimeout,.vpnTLS,.vpnResponse].contains(failure) {
            try Task.checkCancellation()
            await onRetry(failure)
            try await Task.sleep(nanoseconds:1_500_000_000)
            try Task.checkCancellation()
            if let copy=site.standby(after:failure,allowed:reserve) {
                return try await readOnce(site:copy,access:access)
            }
            return try await readOnce(site:site,access:access)
        }
    }
    static func readOnce(site:Site,access:RouterAccess,trial:MacTunnel?=nil) async throws -> Snapshot {
        guard access.matches(site) else {throw Problem.binding}
        let account:Bool
        if case .token=access.secret {account=false} else {account=true}
        let connection=try SecureRCI(site:site,key:access.serverKey,accountLogin:account,binding:access,trial:trial)
        switch access.secret {
        case .token(let token):
            return try await connection.snapshot(token:token,expected:access.model)
        case .ndw4(let user,let key):
            guard try await connection.challenge().v4 else {throw Problem.changedLogin}
            _ = try await connection.loginV4(user:user,key:key)
            return try await connection.snapshot(token:nil,expected:access.model)
        case .account:
            guard let pair=try await connection.challenge(explicitNDW2:access.explicitNDW2 == true).legacy else {throw Problem.changedLogin}
            try await connection.signIn(access.secret,with:pair)
            return try await connection.snapshot(token:nil,expected:access.model)
        }
    }
}
