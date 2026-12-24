#!/bin/zsh
set -euo pipefail
umask 077
old="$1"
cd "$(dirname "$0")/.."
: "${SDK:=$PWD/.build/v6/sdk}"
dir=$(mktemp -d "$PWD/.build/v6/profile52.XXXXXXXX")
trap 'rm -rf -- "$dir"' EXIT
cmp "$old/Guard.cs" Windows/Guard.cs
for root in "$old" Windows; do
    sed -n '/static readonly byte\[\] purpose =/,/^partial class MainWindow : Window/p' "$root/DomSet.cs" >"$dir/contract"
    if [[ -f "$dir/previous" ]]; then cmp "$dir/previous" "$dir/contract"; else cp "$dir/contract" "$dir/previous"; fi
done
refs=()
for dll in "$SDK"/packs/Microsoft.NETCore.App.Ref/*/ref/net8.0/*.dll;do refs+=("-r:$dll");done
function compile_msix_profile_fixture {
    local src="$1" out="$2"
    {
        echo 'using System; using System.Linq; using System.Collections.Generic; using ScriptIgnore = System.Text.Json.Serialization.JsonIgnoreAttribute;'
        sed -n '/^namespace DomSet/,$p' "$src/DomSet.cs" | sed '/^static class Storage/,$d'
        echo '}'
    } >"$dir/Site.cs"
    "$SDK/dotnet" "$SDK/sdk/8.0.428/Roslyn/bincore/csc.dll" -nologo -noconfig -nostdlib+ -target:exe -langversion:latest -out:"$dir/$out.dll" $refs "$dir/Site.cs" "$src/ClientTools.cs" "$src/SiteMap.cs" "$src/ManagementSetup.cs" "$src/Guard.cs" Tests/MsixProfiles.cs
    echo '{"runtimeOptions":{"tfm":"net8.0","framework":{"name":"Microsoft.NETCore.App","version":"8.0.0"}}}' >"$dir/$out.runtimeconfig.json"
}
compile_msix_profile_fixture "$old" old
compile_msix_profile_fixture Windows new
"$SDK/dotnet" "$dir/old.dll" write | "$SDK/dotnet" "$dir/new.dll" read
