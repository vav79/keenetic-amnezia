import Foundation
import Security
import AppKit

enum TestAnchor {static var certificate:SecCertificate?}

@main @MainActor struct AutoCheck {
    static func main() async {
        NSApplication.shared.setActivationPolicy(.prohibited)
        do {try await run()}
        catch {
            print("Test failed during", CommandLine.arguments.last ?? "", (error as? Problem)?.label ?? String(describing:error))
            exit(1)
        }
    }
    static func run() async throws {
        let args = CommandLine.arguments
        let db = Library(URL(fileURLWithPath:args[1],isDirectory:true))
        let base = args[2]
        guard base.hasPrefix("https://localhost:"),let id = UUID(uuidString:args[3]) else {throw Problem.invalid}
        let vault = LoginKeychain(service:"local.domset.unit."+id.uuidString)
        let initial = Site(id:id,name:"Test",base:"http://192.168.1.1",upstream:false)
        var site = initial
        site.base = base
        if args.last == "clean" {
            try vault.remove(id)
            try AccessReceipts(service:"local.domset.test.access."+id.uuidString).forget(id)
            return
        }
        let certData = try Data(contentsOf:URL(fileURLWithPath:args[4]))
        if args.last == "enroll" {
            do {
                _ = try await SecureRCI(site:site).probe()
                preconditionFailure("Untrusted CA accepted")
            } catch Problem.tls {}
            try db.save([initial],file:"sites.json")
        }
        TestAnchor.certificate = SecCertificateCreateWithData(nil,certData as CFData)
        let overview = Overview(db:db,vault:vault,observe:false)
        switch args.last {
        case "enroll":
            let savedRules=AccessReceipts(service:"local.domset.test.access."+id.uuidString)
            _ = try savedRules.update(id,mac:"02:00:00:00:00:03",receipt:"mock-policy")
            var plan = AccessPlan()
            try overview.savePlan(plan,for:initial)
            let saved = overview.current
            precondition(db.sites().first?.accessPlan == plan && saved.autoMode == nil && saved.base == initial.base)
            precondition(overview.state[id]?.attempt == nil)
            var slot = Site(name:"Other",base:"",upstream:true)
            plan.panel = "https://vpn.test.example"
            plan.router = "10.242.38.2"
            plan.client = "10.242.38.10"
            overview.save(slot)
            try overview.savePlan(plan,for:slot)
            slot = overview.current
            precondition(!slot.configured && !overview.anyPending && overview.state[slot.id]?.attempt == nil)
            do {
                try overview.savePlan(plan,for:saved)
                preconditionFailure("Duplicate address accepted")
            } catch is AccessPlan.Issue {}
            let guarded = try overview.candidate(for:slot,at:plan.panel,plan:plan,useVPN:true)
            precondition(guarded.privatePath == plan.path && guarded.autoMode == .enabled)
            var remote=plan
            remote.first = .helper
            do {
                _ = try overview.candidate(for:slot,at:plan.panel,plan:remote,useVPN:false)
                preconditionFailure("Remote path downgraded")
            } catch Problem.noPath {}
            let old = try JSONSerialization.jsonObject(with:JSONEncoder().encode([initial])) as! [[String:Any]]
            precondition(old.first?["accessPlan"] == nil && old.first?["privatePath"] == nil)
            try db.save([initial],file:"sites.json")
            overview.sites=[initial]
            overview.selected=initial.id
            print("OK · offline draft, duplicate rejection, local/remote separation, legacy profile migration")
            precondition((try? SecureRCI(site:initial)) == nil)
            precondition((try? SecureRCI.request(origin:initial.base,endpoint:.system,token:"test")) == nil)
            precondition((try? RouterAccess.validate("bad\r\nInjected: true")) == nil)
            let key = try await SecureRCI(site:site).probe()
            do {
                try await overview.enableAuto(for:initial,at:base,key:Data([7]),input:.token("never-out"))
                preconditionFailure("Unpinned cert accepted")
            } catch Problem.binding {}
            do {
                try await overview.enableAuto(for:initial,at:base,key:key,input:.token("redirect-stop"))
                preconditionFailure("Followed redirect")
            } catch Problem.redirect {}
            do {
                try await overview.enableAuto(for:initial,at:base,key:key,input:.account("test-user","wrong"))
                preconditionFailure("Invalid password accepted")
            } catch Problem.rejected {}
            precondition(overview.current == initial && (try? vault.read(site)) == nil)
            try await overview.enableAuto(for:initial,at:base,key:key,input:.account("test-user","demo-secret-string"))
            let stored = try vault.read(site)
            var managed = site
            managed.useManagementTunnel = true
            do {
                _ = try SecureRCI(site:managed,key:key)
                preconditionFailure("Unbound VPN login allowed")
            } catch Problem.binding {}
            do {
                _ = try SecureRCI(site:managed,key:Data([99]),binding:stored)
                preconditionFailure("VPN pin changed")
            } catch Problem.binding {}
            do {
                _ = try await overview.probeAuto(managed)
                preconditionFailure("Missing VPN allowed a direct HTTPS probe")
            } catch Problem.invalid {} catch Problem.tunnel {} catch Problem.binding {}
            // The currently saved route must survive a failed trial. The synthetic
            // object has no real VPN profile and the test host is loopback only.
            let prior=overview.sites
            var dual=overview.current
            dual.useManagementTunnel=true
            dual.useMacTunnel=false
            overview.sites=[dual]
            try db.save([dual],file:"sites.json")
            precondition(dual.loginLinks == [.local,.management,.amnezia] && dual.loginLink == .management)
            var hub=dual
            precondition(hub.useHub==nil && hub.reserveLink(enabled:false)==nil)
            hub.useHub=true
            precondition(hub.hubActive && hub.reserveLink(enabled:false) == .management)
            for outage in [Problem.tunnel,.vpnTCPTimeout,.vpnPanel] {
                let standby=hub.standby(after:outage,allowed:hub.reserveLink(enabled:false))
                precondition(standby?.link == .management && standby?.useHub == false)
                precondition(standby?.id==hub.id && standby?.base==hub.base && hub.hubActive)
            }
            for issue in [Problem.tls,.vpnTLS,.vpnResponse,.loginUncertain,.rejected,.binding,.rateLimited,.unknownRouter] {
                precondition(hub.standby(after:issue,allowed:.management)==nil)
            }
            precondition(hub.standby(after:.tunnel,allowed:.amnezia)==nil)
            precondition(hub.standby(after:.tunnel,allowed:nil)==nil)
            var awgBackup=dual
            try awgBackup.select(.amnezia)
            awgBackup.useHub=true
            precondition(awgBackup.standby(after:.vpnPanel,allowed:.amnezia)?.routeTitle=="AmneziaWG")
            precondition(awgBackup.hubActive && awgBackup.routeTitle=="DomSet Hub")
            var switched=hub
            try switched.select(.local)
            precondition(!switched.hubActive && switched.reserveLink(enabled:true)==nil)
            let dataHub=try JSONEncoder().encode(hub)
            let reopened=try JSONDecoder().decode(Site.self,from:dataHub)
            precondition(reopened.hubActive && reopened.autoMode == .enabled && reopened.useMacTunnel==false)
            precondition((try? vault.read(hub).matches(hub))==true)
            var denied=dual
            try denied.select(.amnezia)
            precondition(denied.loginLink == .amnezia)
            denied.autoMode = .paused
            precondition(denied.loginLink == .management)
            for route in dual.loginLinks {
                let draft=try overview.candidate(for:dual,at:dual.base,link:route)
                precondition(draft.link==route && draft.base==dual.base && draft.autoMode == .enabled)
                precondition(overview.current==dual && db.sites()==[dual])
            }
            do {
                try await overview.checkSavedRoute(.amnezia,for:dual)
                preconditionFailure("An unavailable profile was activated")
            } catch {}
            precondition(overview.current==dual && db.sites()==[dual] && !overview.anyPending)
            precondition((try? vault.read(dual).matches(dual))==true)
            try db.save(prior,file:"sites.json")
            overview.sites=prior
            precondition((try? overview.candidate(for:overview.current,at:base,link:.amnezia))==nil)
            print("OK · link selection, recovery preference, saved login and route preserved on failed trial")
            let encoded = try JSONEncoder().encode(stored)
            precondition(!String(decoding:encoded,as:UTF8.self).contains("demo-secret-string"))
            var rerouted = site
            rerouted.privatePath = plan.path
            precondition(!stored.matches(rerouted))
            var other = site
            other.base += "1"
            precondition(!stored.matches(other))
            other = site; other.id = UUID()
            precondition(!stored.matches(other) && (try? vault.read(other)) == nil)
            precondition(overview.current.autoMode == .enabled && overview.state[id]?.live == true)
            print("OK · trust, pin, redirect, bad password, HTTPS login, Keychain write")
        case "cloud":
            let records=AccessReceipts(service:"local.domset.test.access."+id.uuidString)
            let previousRecord=try records.load(id)
            precondition(previousRecord["02:00:00:00:00:03"]=="mock-policy")
            let foreign=try records.load(UUID())
            precondition(foreign.isEmpty)
            let empty=try records.update(id,mac:"02:00:00:00:00:03",receipt:"mock-policy",removing:true)
            precondition(empty.isEmpty)
            print("OK · restore receipt survives restart, scoped by site, removed after restore")
            let key = try vault.read(site).serverKey
            let previous = db.last(id)?.when
            do {
                _ = try await SecureRCI(site:site).probe()
                preconditionFailure("Cloud denial accepted as a login prompt")
            } catch Problem.cloudDenied {}
            for input in [LoginInput.account("test-user","demo-secret-string"), .token("never-out")] {
                do {
                    try await overview.enableAuto(for:overview.current,at:base,key:key,input:input)
                    preconditionFailure("Enrolled with remote access disabled")
                } catch Problem.cloudDenied {}
            }
            await overview.checkAll()
            precondition(overview.state[id]?.failure == .cloudDenied && overview.state[id]?.live == false)
            precondition(previous == db.last(id)?.when && overview.current.autoMode == .enabled)
            if ProcessInfo.processInfo.environment["TEST_SCHEME"] == "NDW4" {
                guard case .ndw4 = try vault.read(site).secret else {throw Problem.invalid}
            } else {
                guard case .account = try vault.read(site).secret else {throw Problem.invalid}
            }
            let plain = HTTPURLResponse(url:URL(string:base)!,statusCode:403,httpVersion:nil,headerFields:nil)!
            precondition(!plain.cloudAccessDenied)
            print("OK · cloud 403 blocked before login and token enrollment, saved profile retained")
        case "missing-start","no-ndw2","choose-ndw2","reopen-ndw2","restore-auto":
            let phase=args.last!
            precondition(!SecureRCI.offersNDW2(#"Basic realm="guest, x-ndw2-interactive foo""#))
            precondition(!SecureRCI.offersNDW2("x-ndw2-interactive-fake"))
            precondition(SecureRCI.offersNDW2(#"x-ndw4-interactive endpoint="/auth", X-NDW2-interactive realm="ok""#))
            let old=try vault.read(site)
            if phase=="reopen-ndw2" {
                guard case .account=old.secret,old.explicitNDW2==true else {throw Problem.invalid}
                await overview.checkAll()
                precondition(overview.state[id]?.live==true && overview.history[id]?.first?.ok==true)
            } else {
                let key=try await SecureRCI(site:site).probe()
                let optIn=phase=="no-ndw2" || phase=="choose-ndw2"
                do {
                    try await overview.enableAuto(for:overview.current,at:base,key:key,input:.account("test-user","demo-secret-string",ndw2:optIn))
                    precondition(phase=="choose-ndw2" || phase=="restore-auto")
                } catch Problem.v4NoChallenge where phase=="missing-start" {
                } catch Problem.noNDW2 where phase=="no-ndw2" {}
                let next=try vault.read(site)
                if phase=="choose-ndw2" {
                    guard case .account=next.secret,next.explicitNDW2==true else {throw Problem.invalid}
                } else {
                    guard case .ndw4=next.secret,next.explicitNDW2==nil else {throw Problem.invalid}
                }
            }
            print("OK · protocol choice and session",phase)
        case "account","token":
            let previous = db.last(id)?.when
            let before=overview.history[id] ?? []
            overview.check(overview.current)
            overview.stopReads()
            precondition(overview.history[id] == before)
            precondition(!overview.anyPending && overview.cards.first?.snapshot == nil)
            await overview.checkAll()
            precondition(!overview.anyPending && overview.progress == "Проверено 1 из 1")
            if let error = overview.state[id]?.failure {throw error}
            let latest=overview.history[id]?.first
            precondition(latest?.ok==true && latest?.attempts==2 && latest?.recovered==true)
            let reloaded=Overview(db:db,vault:vault,observe:false)
            precondition(reloaded.history[id] == overview.history[id] && reloaded.cards.first?.snapshot == nil)
            guard let snap = overview.state[id]?.data, overview.state[id]?.live == true else {throw Problem.invalid}
            precondition(previous != snap.when && snap.clients?.count == 1 && snap.totals == "1 из 1")
            precondition(snap.ipv6?.scope == .local && snap.ipv6?.prefixesRead == true)
            precondition(snap.ipv6?.facts?.RoutesRead == true && snap.ipv6?.facts?.LocalNetworks == ["Bridge0"])
            precondition(snap.security?.findings==5 && snap.security?.partial==false)
            precondition(snap.wanInfo?.summary=="Диапазон CGNAT · 100.64.0.10")
            if args.last == "token" {
                let t=try vault.read(site)
                let bad=try await SecureRCI.checkPassword(site:site,access:t,user:"test-user",password:"bad")
                precondition(bad.contains("отклонил"))
                let good=try await SecureRCI.checkPassword(site:site,access:t,user:"test-user",password:"demo-secret-string")
                precondition(good.contains("подтверждён") && good.contains(ProcessInfo.processInfo.environment["TEST_SCHEME"] ?? "NDW2"))
                guard case .token("demo-good-token") = try vault.read(site).secret else {throw Problem.invalid}
            }
            if args.last == "account" {
                let key = try await SecureRCI(site:site).probe()
                try await overview.enableAuto(for:overview.current,at:base,key:key,input:.token("demo-good-token"))
                do {
                    try await overview.enableAuto(for:overview.current,at:base,key:key,input:.token("bad-token"))
                    preconditionFailure("Invalid token accepted")
                } catch Problem.rejected {}
                let access = try vault.read(site)
                guard case .token("demo-good-token") = access.secret else {throw Problem.invalid}
            }
            print("OK · new process, Keychain read and refresh via",args.last!)
        case "limit":
            let previous = db.last(id)?.when
            await overview.checkAll()
            precondition(overview.state[id]?.failure == .rateLimited && overview.current.autoMode == .enabled)
            precondition(overview.cards.first?.snapshot == nil && overview.cards.first?.attention == true)
            precondition(previous == db.last(id)?.when)
            precondition(overview.history[id]?.first?.attempts == 1)
            print("OK · HTTP 429 keeps the saved login and excludes old counts")
        case "outage":
            let previous = db.last(id)?.when
            await overview.checkAll()
            precondition(overview.state[id]?.live == false && overview.state[id]?.failure == .network)
            precondition(overview.current.autoMode == .enabled && previous == overview.state[id]?.data?.when)
            precondition(overview.history[id]?.first?.attempts == 2 && overview.history[id]?.first?.ok == false)
            print("OK · bounded retry, stale snapshot retained, login still enabled")
        case "revoked":
            let previous = db.last(id)?.when
            await overview.checkAll()
            precondition(!overview.state[id]!.live && overview.state[id]!.failure == .rejected)
            precondition(overview.current.autoMode == .paused && previous == overview.state[id]?.data?.when)
            await overview.checkAll()
            precondition(overview.history[id]?.first?.attempts == 1)
            print("OK · rejected credential paused, cached snapshot retained")
        case "forget":
            precondition(overview.current.autoMode == .paused)
            await overview.checkAll()
            try overview.disableAuto(overview.current)
            do {_ = try vault.read(site); preconditionFailure("Credential not deleted")} catch Problem.missingToken {}
            precondition(db.sites().first?.autoMode == nil && db.last(id) != nil)
            overview.clearHistory(id)
            let reloaded=Overview(db:db,vault:vault,observe:false)
            precondition(reloaded.history[id]?.isEmpty == true && db.last(id) != nil)
            print("OK · pause after relaunch and explicit Keychain deletion")
        default:throw Problem.invalid
        }
    }
}
