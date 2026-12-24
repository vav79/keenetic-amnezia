#!/bin/zsh
set -eu
umask 077
cd "$(dirname "$0")/.."
[[ $# == 2 ]] || { echo "Usage Tests/msix-check.sh file.msix file.cer"; exit 2; }
: "${SDK:=$PWD/.build/v6/sdk}"
mkdir -p .build/v6
dir=$(mktemp -d "$PWD/.build/v6/check52.XXXXXXXX")
trap 'rm -rf -- "$dir"' EXIT
refs=()
for dll in "$SDK"/packs/Microsoft.NETCore.App.Ref/*/ref/net8.0/*.dll;do refs+=("-r:$dll");done
"$SDK/dotnet" "$SDK/sdk/8.0.428/Roslyn/bincore/csc.dll" -nologo -noconfig -nostdlib+ -target:exe -langversion:latest -out:"$dir/Check.dll" $refs Windows/PackageCheck.cs Tests/MsixCheck.cs
echo '{"runtimeOptions":{"tfm":"net8.0","framework":{"name":"Microsoft.NETCore.App","version":"8.0.0"}}}' >"$dir/Check.runtimeconfig.json"
"$SDK/dotnet" "$dir/Check.dll" "$1" "$2"
