#!/bin/zsh
set -eu
umask 077
cd "$(dirname "$0")/.."
: "${SDK:=$PWD/.build/v6/sdk}"
mkdir -p .build/v6/pin
dir="$PWD/.build/v6/pin"
swiftc -swift-version 5 -parse-as-library Sources/{AccessPlan,Model,Diagnostics,IPv6,PINRecord}.swift Tests/PINCheck.swift -o "$dir/SwiftPin"
"$dir/SwiftPin"
javac -encoding UTF-8 -d "$dir" Android/src/Pin.java Tests/PinCheck.java
java -cp "$dir" local.domset.monitor.PinCheck
refs=()
for dll in "$SDK"/packs/Microsoft.NETCore.App.Ref/*/ref/net8.0/*.dll;do refs+=("-r:$dll");done
"$SDK/dotnet" "$SDK/sdk/8.0.428/Roslyn/bincore/csc.dll" -nologo -noconfig -nostdlib+ -target:exe -langversion:latest -out:"$dir/WinPin.dll" $refs Tests/PinCheck.cs Windows/Guard.cs
echo '{"runtimeOptions":{"tfm":"net8.0","framework":{"name":"Microsoft.NETCore.App","version":"8.0.0"}}}' >"$dir/WinPin.runtimeconfig.json"
"$SDK/dotnet" "$dir/WinPin.dll"
