#!/bin/zsh
set -eu
cd "${0:A:h}"
umask 077
mkdir -p .build
if [[ -x .build/toolchain/go/bin/go ]]; then
 export PATH="$PWD/.build/toolchain/go/bin:$PATH" GOPATH="$PWD/.build/gopath" GOCACHE="$PWD/.build/gocache"
fi
work=$(mktemp -d "$PWD/.build/login.XXXXXXXX")
trap 'rm -f -- "$work"/{DomSetTunnel,TunnelBuild.swift,AutoCheck}; rmdir "$work"' EXIT
(cd Transport && go build -mod=readonly -trimpath -o "$work/DomSetTunnel" .)
digest=$(shasum -a 256 "$work/DomSetTunnel" | awk '{print $1}')
echo "enum TunnelBuild {static let digest=\"$digest\"}" > "$work/TunnelBuild.swift"
swiftc -D DOMSET_TEST -swift-version 5 -parse-as-library Sources/{OfflineEngine,Records,AccessPlan,SiteMap,Availability,Connection,Library,Model,Diagnostics,IPv6,SecureRCI,Credentials,MacTunnel}.swift "$work/TunnelBuild.swift" Tests/AutoCheck.swift -o "$work/AutoCheck"
python3 Tests/secure_server.py "$work/AutoCheck"
python3 Tests/secure_server.py "$work/AutoCheck" --ndw4
