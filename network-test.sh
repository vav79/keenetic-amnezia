#!/bin/zsh
set -eu
cd "${0:A:h}"
mkdir -p .build
swiftc -swift-version 5 -parse-as-library Sources/{OfflineEngine,Records,AccessPlan,SiteMap,Availability,Connection,Library,Model,Diagnostics,IPv6,SecureRCI,Credentials,MacTunnel}.swift Tests/TunnelBuild.swift Tests/ConnectionCheck.swift -o .build/TestSession
python3 Tests/serve.py .build/TestSession
