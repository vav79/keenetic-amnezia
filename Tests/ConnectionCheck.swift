import AppKit
import WebKit
import Foundation

@main @MainActor struct TestSession {
    static func main() async throws {
        NSApplication.shared.setActivationPolicy(.prohibited)
        let site = Site(name:"Test",base:CommandLine.arguments[1],upstream:false)
        precondition(site.base.hasPrefix("http://127.0.0.1:"))
        let session = RouterSession(site)
        func expectLogin(_ s: RouterSession) async throws {
            do {
                _ = try await s.get(.version)
                preconditionFailure("anonymous session succeeded")
            } catch Problem.login {}
        }
        try await expectLogin(session)
        try await expectLogin(session)
        // The loopback server grants a synthetic session on its landing page.
        // No real credentials or router data are used.
        let login = session.loginView()
        for _ in 0..<90 {
            if !login.isLoading && login.url != nil {break}
            try await Task.sleep(nanoseconds:50_000_000)
        }
        for _ in 0..<3 {
            let result = try await session.snapshot(expectedModel:"TestRouter")
            precondition(result.model == "TestRouter" && result.clients?.count == 1 && result.totals == "1 из 1")
            precondition(result.internet == true)
            precondition(result.ipv6?.facts?.RoutesRead == true && result.ipv6?.facts?.LocalNetworks == ["Bridge0"])
        }
        try await expectLogin(RouterSession(site))
        do {
            _ = try await session.snapshot(expectedModel:"OtherModel")
            preconditionFailure("model check")
        } catch Problem.unknownRouter {}
        try await Task.sleep(nanoseconds:750_000_000)
        print("OK · 401 twice, login, 3 authenticated refreshes, session isolation, model mismatch")
    }
}
