#!/bin/zsh
set -eu
umask 077
cd "$(dirname "$0")/.."
if [[ -x .build/toolchain/go/bin/go ]]; then
 export PATH="$PWD/.build/toolchain/go/bin:$PATH" GOPATH="$PWD/.build/gopath" GOCACHE="$PWD/.build/gocache"
fi
: "${SDK:=$PWD/.build/v6/sdk}"
: "${REF:=$PWD/.build/v6/net48/build/.NETFramework/v4.8}"
dist="${DOMSET_WINDOWS_OUT:-$PWD/dist}"
mkdir -p "$dist"
dist="${dist:A}"
out="$dist/1.0.0/windows-x64"
mkdir -p "$out"
package=$(mktemp -d "$dist/.windows.XXXXXXXX")
trap 'rm -rf -- "$package"' EXIT
# Cross-compile the engine in its own module copy. No .syso in the shared
# Transport tree or in the binaries for Android and macOS.
mkdir "$package/Transport"
cp Transport/*.go Transport/go.mod Transport/go.sum "$package/Transport/"
(cd Windows/Resources && go mod verify && go run -mod=readonly . "$package/Transport/brand_windows_amd64.syso")
flags='-s -w'
if [[ -n "${DOMSET_WINDOWS_HINTS:-}" ]];then
    hints=$(<"$DOMSET_WINDOWS_HINTS")
    [[ "$hints" =~ '^[a-zA-Z0-9_-]+(\.[a-zA-Z0-9_-]+)*$' && "${#hints}" -le 64000 ]] || exit 3
    flags="$flags -X main.windowsHints=$hints"
fi
engine="$package/DomSetEngine.exe"
(cd "$package/Transport" && go mod verify && GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -mod=readonly -buildvcs=false -trimpath -ldflags "$flags" -o "$engine" .)
python3 Windows/package.py --unsigned --engine "$engine" --sdk "$SDK" --ref "$REF" --output "$dist"
file "$out/"*.exe
