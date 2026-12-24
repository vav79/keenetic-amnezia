#!/bin/zsh
set -eu
umask 077
cd "${0:A:h:h}"
mkdir -p .build
dir=$(mktemp -d .build/route-tests.XXXXXXXX)
trap 'rm -f -- "$dir"/{Bindings.swift,RouteCheck}; rmdir "$dir"' EXIT
# Use the actual report decoder and state alias without launching the main
# app, network sessions or Keychain while exercising SwiftUI.
sed '/^    static func run(_ job:Request)/,$d' Sources/VPNPanel.swift > "$dir/Bindings.swift"
echo '}' >> "$dir/Bindings.swift"
sed -n '/^struct LoginRoutePicker:View {/,/^}/p' Sources/AutoLogin.swift >> "$dir/Bindings.swift"
sed -n '/^private struct CascadeDraft {/,/^private struct DailyWindow: View {/p' Sources/VPNPanel.swift | sed '$d; s/^private struct Cascade/struct Cascade/' >> "$dir/Bindings.swift"
sed -n '/^extension View {/,/^}/p' Sources/Views.swift >> "$dir/Bindings.swift"
grep -E '^let (surface|teal) =' Sources/Views.swift >> "$dir/Bindings.swift"
grep '^typealias LocalState' Sources/App.swift >> "$dir/Bindings.swift"
swiftc -swift-version 5 -parse-as-library -target "$(uname -m)-apple-macosx14.0" \
    "$dir/Bindings.swift" Sources/{Records,AccessPlan,Model,Diagnostics,IPv6,RouteRow,Library}.swift Sources/SecurityPanel.swift Tests/SecurityCheck.swift Tests/RouteCheck.swift -o "$dir/RouteCheck"
"$dir/RouteCheck"
