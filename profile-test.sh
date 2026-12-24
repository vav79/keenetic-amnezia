#!/bin/zsh
set -eu
cd "${0:A:h}"
umask 077
mkdir -p .build
swiftc -swift-version 5 -parse-as-library Sources/{AccessPlan,Model,Diagnostics,IPv6,Library,MacTunnel,Credentials}.swift Tests/{TunnelBuild,ProfileCheck}.swift -o .build/TestProfile
.build/TestProfile
if [[ -x "$PWD/.build/toolchain/go/bin/go" ]];then
    export PATH="$PWD/.build/toolchain/go/bin:$PATH" GOPATH="$PWD/.build/gopath" GOCACHE="$PWD/.build/gocache"
fi
(cd Transport && go test -timeout 25s -count=1 -v .)
