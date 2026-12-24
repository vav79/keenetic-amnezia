#!/bin/zsh
set -eu
cd "${0:A:h}"
mkdir -p .build
swiftc -swift-version 5 Sources/AccessPlan.swift Sources/Model.swift Sources/Diagnostics.swift Sources/IPv6.swift Sources/Library.swift Tests/Check.swift -o .build/Check
.build/Check "$@"
swiftc -swift-version 5 Sources/{AccessPlan,Model,Diagnostics,IPv6,SiteMap,Availability}.swift Tests/MapCheck.swift -o .build/MapCheck
.build/MapCheck
swiftc -swift-version 5 Sources/{AccessPlan,Model,Diagnostics,IPv6,SiteMap,Availability}.swift Tests/IPv6Check.swift -o .build/IPv6Check
.build/IPv6Check
