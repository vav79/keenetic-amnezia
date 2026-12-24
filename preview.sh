#!/bin/zsh
# Compile in a private staging tree, never run clients or sign with the Mac release key.
set -eu
umask 077
cd "${0:A:h}"
root="$PWD"
build=$(plutil -extract CFBundleVersion raw Info.plist)
win_build=$(sed -n 's/^.*AssemblyFileVersion("1\.0\.0\.\([0-9]*\)").*$/\1/p' Windows/DomSet.cs)
android_build=$(sed -n 's/^.*android:versionName="1\.0\.0 (\([0-9]*\))".*$/\1/p' Android/AndroidManifest.xml)
[[ -n "$android_build" ]]
preview="$build"
if [[ "$win_build" != "$build" && ( "${1:-all}" == windows || "${1:-all}" == all ) ]];then
 preview="$win_build"
fi
if [[ "${1:-all}" == android || ( "${1:-all}" == all && "$android_build" -gt "$preview" ) ]];then
 preview="$android_build"
fi
dest="$root/dist/preview/$preview"
stage="$root/.build/preview/$preview"
mkdir -p "$stage" "$dest"
work=$(mktemp -d "$stage/sources.XXXXXX")
mkdir -p "$work/.build"
export GOPATH="$root/.build/gopath" GOCACHE="$root/.build/gocache" PATH="$root/.build/toolchain/go/bin:$PATH"
export SDK="$root/.build/v6/sdk" REF="$root/.build/v6/net48/build/.NETFramework/v4.8"
export DOMSET_PREVIEW=1 GOPROXY=off
cp -R Hub Android Windows macOS Sources Transport Tests Deferred Info.plist preview.sh build.sh test.sh network-test.sh auto-test.sh profile-test.sh "$work/"
mkdir -p "$work/Docs"
cp Docs/0.6.0.md Docs/Build-37.md Docs/Build-42.md Docs/Build-43.md Docs/Build-50.md Docs/Build-51.md Docs/INSTALL.ru.md "$work/Docs/"
cd "$work"
mkdir -p dist
zip -qrX source.zip Hub Android Windows macOS Sources Transport Tests Docs Deferred Info.plist *.sh -x '*.DS_Store' '*.p12' '*.keystore' '*.conf' '*.uu' '*.password' '*.key' '*.pem' '*.jks' '*.pfx' '*.mobileprovision' '*__pycache__*' '*.pyc'
mv -f source.zip "$dest/DomSet-$preview-source.zip"
case "${1:-all}" in
 mac|android|windows|all) ;;
 *) exit 2 ;;
esac
if [[ "${1:-all}" = mac || "${1:-all}" = all ]]; then
 zsh build.sh
 cp dist/*macOS*.zip "$dest/DomSet-$build-macOS-arm64-adhoc.zip"
fi
if [[ "${1:-all}" = windows || "${1:-all}" = all ]]; then
 zsh Windows/build.sh
 cp dist/*Windows*.zip "$dest/DomSet-$win_build-Windows-x64.zip"
fi
if [[ "${1:-all}" = android || "${1:-all}" = all ]]; then
 zsh Android/build.sh
 cp dist/*.apk "$dest/DomSet-$android_build-Android-arm64.apk"
fi

if [[ "${1:-all}" = all ]]; then
 zsh Hub/build.sh "$dest"
fi
if [[ "${1:-all}" = all || "${1:-all}" = android || ( "${1:-all}" = windows && "$preview" != "$build" ) ]]; then
 if [[ "$preview" == 52 ]]; then
  printf '%s\n' '# Предварительная сборка 52' 'Тестовый ZIP без подписи. Для выпуска MSIX используйте собственную подпись по инструкции Windows/BUILD.md.' > "$dest/Build-$preview.md"
 else
  cp "Docs/Build-$preview.md" "$dest/Build-$preview.md"
 fi
 if [[ -f "Docs/Build-$preview-tests.md" ]]; then cp "Docs/Build-$preview-tests.md" "$dest/"; fi
 (cd "$dest"; shasum -a 256 DomSet-* Build-*.md > SHA256SUMS.txt)
fi
