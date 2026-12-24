#!/bin/zsh
set -eu
umask 077
cd "$(dirname "$0")/.."
: "${SDK:=$PWD/.build/v6/sdk}"
mkdir -p .build/v6
dir=$(mktemp -d "$PWD/.build/v6/client-check.XXXXXXXX")
trap 'rm -rf "$dir"' EXIT
javac -encoding UTF-8 -d "$dir" Android/src/ClientTools.java Android/src/ProfileDraft.java Android/src/SiteMap.java Tests/ClientCheck.java
java -cp "$dir" local.domset.monitor.ClientCheck
# Compile the production profile types without WPF on the macOS build machine.
{
  echo 'using System; using System.Linq; using System.Collections.Generic; using ScriptIgnore = System.Text.Json.Serialization.JsonIgnoreAttribute;'
  sed -n '/^namespace DomSet/,$p' Windows/DomSet.cs | sed '/^static class Storage/,$d'
  echo '}'
} > "$dir/Site.cs"
refs=()
for dll in "$SDK"/packs/Microsoft.NETCore.App.Ref/*/ref/net8.0/*.dll;do refs+=("-r:$dll");done
"$SDK/dotnet" "$SDK/sdk/8.0.428/Roslyn/bincore/csc.dll" -nologo -noconfig -nostdlib+ -target:exe -langversion:latest -out:"$dir/Clients.dll" $refs "$dir/Site.cs" Windows/ClientTools.cs Windows/SiteMap.cs Windows/ManagementSetup.cs Tests/ClientCheck.cs
echo '{"runtimeOptions":{"tfm":"net8.0","framework":{"name":"Microsoft.NETCore.App","version":"8.0.0"}}}' >"$dir/Clients.runtimeconfig.json"
"$SDK/dotnet" "$dir/Clients.dll"
