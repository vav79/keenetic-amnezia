#!/bin/zsh
set -eu
umask 077
cd "$(dirname "$0")/.."
: "${BT:?Set BT to Android build-tools directory}" "${PLATFORM:?Set PLATFORM to Android 35 android.jar}"
if [[ -x .build/toolchain/go/bin/go ]]; then
 export PATH="$PWD/.build/toolchain/go/bin:$PATH" GOPATH="$PWD/.build/gopath" GOCACHE="$PWD/.build/gocache"
fi
mkdir -p .build/v6 dist
work=$(mktemp -d "$PWD/.build/v6/apk.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir -p "$work"/{classes,files/lib/arm64-v8a,files/assets}
cp Transport/Land.txt Transport/NOTICE.txt "$work/files/assets/"
mkdir -p "$work/generated"
"$BT/aapt2" compile --dir Android/res -o "$work/res.zip"
"$BT/aapt2" link --java "$work/generated" -I "$PLATFORM" --manifest Android/AndroidManifest.xml --min-sdk-version 30 --target-sdk-version 35 -o "$work/raw.apk" "$work/res.zip"
javac -encoding UTF-8 -source 8 -target 8 -bootclasspath "$PLATFORM:$BT/core-lambda-stubs.jar" -d "$work/classes" Android/src/*.java "$work/generated/local/domset/monitor/R.java"
jar cf "$work/classes.jar" -C "$work/classes" .
"$BT/d8" --min-api 30 --lib "$PLATFORM" --output "$work/files" "$work/classes.jar"
(cd Transport && go mod verify && GOOS=android GOARCH=arm64 CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags '-s -w -R 16384' -o "$work/files/lib/arm64-v8a/libdomset.so" .)
(cd "$work/files" && zip -q -X ../raw.apk classes.dex lib/arm64-v8a/libdomset.so assets/NOTICE.txt)
"$BT/zipalign" -f 4 "$work/raw.apk" "$work/aligned.apk"
: "${KEYDIR:=$HOME/Library/Application Support/DomSet-build}"
mkdir -p "$KEYDIR"
ks="$KEYDIR/android-v06.p12"; pass="$KEYDIR/android-v06.password"
if [[ "${DOMSET_PREVIEW:-}" = 1 && ( ! -f "$ks" || ! -f "$pass" ) ]]; then
 echo "Ожидается существующий ключ Android"; exit 1
fi
if [[ ! -e "$ks" && ! -e "$pass" ]]; then
 openssl rand -hex 24 > "$pass"
 keytool -genkeypair -storepass:file "$pass" -keystore "$ks" -alias domset -validity 10000 -dname "CN=DomSet Development" -storetype PKCS12 -keyalg RSA -keysize 3072
fi
"$BT/apksigner" sign --ks "$ks" --ks-pass file:"$pass" --ks-key-alias domset --out "$work/signed.apk" "$work/aligned.apk"
[[ "${DOMSET_PREVIEW:-}" = 1 ]] || "$BT/apksigner" verify --verbose "$work/signed.apk"
"$BT/aapt" dump badging "$work/signed.apk" | grep -E '^package:|native-code|sdkVersion|launchable-activity'
mv "$work/signed.apk" dist/ДомСеть-Android-arm64-1.0.0.apk
