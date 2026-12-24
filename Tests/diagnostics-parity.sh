#!/bin/zsh
set -eu
umask 077
cd "${0:A:h:h}"
mkdir -p .build
work=$(mktemp -d "$PWD/.build/diagnostics-parity.XXXXXXXX")
trap 'rm -f -- "$work/DiagnosticsCheck" "$work/reports.json"; rmdir "$work"' EXIT
if [[ -x .build/toolchain/go/bin/go ]]; then
    export PATH="$PWD/.build/toolchain/go/bin:$PATH" GOPATH="$PWD/.build/gopath" GOCACHE="$PWD/.build/gocache"
fi
(cd Transport && DOMSET_TEST_DIAGNOSTICS="$work/reports.json" go test -mod=readonly -count=1 -run '^TestAuditShared$' .)
swiftc -swift-version 5 Sources/{AccessPlan,Model,Diagnostics,IPv6,SiteMap,Availability}.swift Tests/DiagnosticsCheck.swift -o "$work/DiagnosticsCheck"
"$work/DiagnosticsCheck" "$work/reports.json"
