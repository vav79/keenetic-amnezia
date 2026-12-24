#!/bin/zsh
set -eu
umask 077
cd "${0:A:h:h}"
if [[ -x .build/toolchain/go/bin/go ]]; then
 export PATH="$PWD/.build/toolchain/go/bin:$PATH" GOPATH="$PWD/.build/gopath" GOCACHE="$PWD/.build/gocache"
fi
mkdir -p .build
work=$(mktemp -d "$PWD/.build/portable.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
(cd Transport && go build -mod=readonly -trimpath -o "$work/DomSetTunnel" .)
digest=$(shasum -a 256 "$work/DomSetTunnel" | awk '{print $1}')
echo "enum TunnelBuild {static let digest=\"$digest\"}" > "$work/TunnelBuild.swift"
# Compile the production models and the preview/merge code, without launching a UI.
sed '/^struct TransferView:/,$d' Sources/Transfer.swift >"$work/Plans.swift"
swiftc -swift-version 5 -parse-as-library Sources/{OfflineEngine,Records,AccessPlan,SiteMap,Availability,Connection,Library,Model,Diagnostics,IPv6,SecureRCI,Credentials,MacTunnel}.swift "$work/Plans.swift" "$work/TunnelBuild.swift" Tests/PortableCheck.swift -o "$work/PortableCheck"
"$work/PortableCheck"
