#!/bin/zsh
set -eu
cd "${0:A:h}"
version=$(plutil -extract CFBundleShortVersionString raw Info.plist)
app="$PWD/dist/$version/ДомСеть.app"
umask 077
identityFile="$HOME/Library/Application Support/DomSet-build/mac-release-id"
identity="-"
signArgs=()
verifyArgs=()
if [[ "${DOMSET_PREVIEW:-}" = 1 ]]; then
    identity="-"
elif [[ -f "$identityFile" ]]; then
    identity=$(<"$identityFile")
    if [[ ! "$identity" =~ ^[0-9A-F]{40}$ ]] || ! /usr/bin/security find-identity -p codesigning | /usr/bin/grep -Fq "$identity \"DomSet Local Release\""; then
        echo "Не найден сохранённый ключ подписи ДомСети. Сборка остановлена." >&2
        exit 1
    fi
    requirement="identifier \"local.domset.monitor\" and certificate leaf = H\"$identity\""
    signArgs=(--timestamp=none --requirements "=designated => $requirement")
    verifyArgs=("-R=$requirement")
elif /usr/bin/security find-certificate -c "DomSet Local Release" >/dev/null 2>&1; then
    echo "Уточните отпечаток локальной подписи в mac-release-id. Сборка остановлена." >&2
    exit 1
fi
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" .build
if [[ -x "$PWD/.build/toolchain/go/bin/go" ]];then
    export PATH="$PWD/.build/toolchain/go/bin:$PATH" GOPATH="$PWD/.build/gopath" GOCACHE="$PWD/.build/gocache"
fi
(cd Transport && go mod verify && go build -mod=readonly -trimpath -o ../.build/DomSetTunnel .)
codesign --force --options runtime --sign - --identifier local.domset.tunnel .build/DomSetTunnel
digest=$(shasum -a 256 .build/DomSetTunnel | awk '{print $1}')
echo "enum TunnelBuild { static let digest=\"$digest\" }" >.build/TunnelBuild.swift
swiftc -swift-version 5 -parse-as-library -target "$(uname -m)-apple-macosx14.0" Sources/*.swift .build/TunnelBuild.swift -o .build/DomSet
for binary in DomSet DomSetTunnel;do
  cp ".build/$binary" "$app/Contents/MacOS/$binary.next"
  mv -f "$app/Contents/MacOS/$binary.next" "$app/Contents/MacOS/$binary"
done
cp Info.plist "$app/Contents/"
zsh macOS/icon.sh "$app/Contents/Resources/DomSet.icns"
cp Transport/Land.txt "$app/Contents/Resources/"
if [[ -e Transport/NOTICE.txt ]];then cp Transport/NOTICE.txt "$app/Contents/Resources/";fi
/usr/bin/codesign --force --options runtime --sign "$identity" --identifier local.domset.monitor "${signArgs[@]}" "$app"
[[ "${DOMSET_PREVIEW:-}" = 1 ]] || /usr/bin/codesign --verify --deep --strict "${verifyArgs[@]}" "$app"
ditto -c -k --sequesterRsrc --keepParent "$app" "dist/ДомСеть-macOS-$(uname -m)-$version.zip"
echo "$app"
