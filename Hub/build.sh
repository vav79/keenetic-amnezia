#!/bin/zsh
set -eu
umask 077
cd "${0:A:h}"
dest="$1"
mkdir -p "$dest"
work="$(mktemp -d "$dest/.hub.XXXXXXXX")"
trap 'rm -rf -- "$work"' EXIT
export GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0
go mod verify
for arch in arm64 amd64;do
 GOOS=linux GOARCH="$arch" go build -mod=readonly -trimpath -ldflags="-s -w" -o "$work/domset-hub-linux-$arch" .
done
GOOS=darwin GOARCH=arm64 go build -mod=readonly -trimpath -ldflags="-s -w" -o "$work/domset-hub-mac-arm64" .
cp README.md WireGuard-LICENSE.txt ../Transport/NOTICE.txt "$work/"
(cd "$work"; shasum -a 256 domset-hub-* > SHA256SUMS.txt; zip -qX package.zip domset-hub-* README.md WireGuard-LICENSE.txt NOTICE.txt SHA256SUMS.txt)
mv "$work/package.zip" "$dest/DomSet-51-Hub.zip"
