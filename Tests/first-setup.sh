#!/bin/zsh
set -eu
umask 077
cd "${0:A:h:h}"
mkdir -p .build
d=$(mktemp -d .build/first-setup.XXXXXXXX)
trap 'rm -rf -- "$d"' EXIT
# Host the actual SwiftUI view with an empty library and a test-only app entry point.
sed 's/^@main struct DomSet:App/struct DomSet:App/' Sources/App.swift >"$d/App.swift"
echo 'enum TunnelBuild {static let digest=""}' > "$d/TunnelBuild.swift"
{
sed -n '1,/NSApp.accessibilitySetValue/p; /func inspectView</,/^        }$/p' Tests/RouteCheck.swift |sed 's/struct RouteCheck/struct FirstSetupCheck/'
cat <<'EOF'
        let root=FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let model=Overview(db:Library(root),observe:false)
        let gate=SessionGate()
        let rows=inspectView(FirstSetup().environmentObject(model).environmentObject(gate))
        for title in ["Первое подключение","Локально","VPN управления","AmneziaWG","Свой VPS","Центральный Keenetic","Перенести из .domset","К карте"] {
            guard rows.contains(where:{$0.contains(title)}) else{print("Missing",title,rows.prefix(25));exit(1)}
        }
        precondition(!FileManager.default.fileExists(atPath:root.appendingPathComponent("sites.json").path))
        print("OK · SwiftUI wizard, all connection branches, transfer, cancel, no profile write")
    }
}
EOF
} >"$d/FirstSetupCheck.swift"
setopt extendedglob
swiftc -swift-version 5 -parse-as-library -target "$(uname -m)-apple-macosx14.0" Sources/*.swift~Sources/App.swift "$d/"*.swift -o "$d/Fixture"
"$d/Fixture"
