#!/bin/zsh
set -eu
umask 077
cd "${0:A:h:h}"
mkdir -p .build
work=$(mktemp -d "$PWD/.build/ipv6-parity.XXXXXXXX")
trap 'rm -f -- "$work/IPv6Check" "$work/reports.json"; rmdir "$work"' EXIT
if [[ -x .build/toolchain/go/bin/go ]]; then
    export PATH="$PWD/.build/toolchain/go/bin:$PATH" GOPATH="$PWD/.build/gopath" GOCACHE="$PWD/.build/gocache"
fi
(cd Transport && DOMSET_TEST_IPV6_OUTPUT="$work/reports.json" go test -mod=readonly -count=1 -run '^TestIPv6SharedCases$' .)
swiftc -swift-version 5 Sources/{AccessPlan,Model,Diagnostics,IPv6,SiteMap,Availability}.swift Tests/IPv6Check.swift -o "$work/IPv6Check"
"$work/IPv6Check" "$work/reports.json"
