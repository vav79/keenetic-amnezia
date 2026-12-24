#!/bin/zsh
# Run only the in-memory management experiment, with no system VPN or Keychain.
set -eu
umask 077
cd "${0:A:h}"
root="${PWD:h:h}"
if [[ -x "$root/.build/toolchain/go/bin/go" ]]; then
    export PATH="$root/.build/toolchain/go/bin:$PATH"
    export GOPATH="$root/.build/gopath" GOCACHE="$root/.build/gocache"
fi
export GOWORK=off GOTOOLCHAIN=local
work="$(mktemp -d "${TMPDIR:-/tmp}/domset-check.XXXXXXXX")"
trap 'rm -f -- "$work"/go.mod "$work"/go.sum "$work"/*.go(N); rmdir "$work"' EXIT
cp lab.mod "$work/go.mod"
cp lab.sum "$work/go.sum"
# Compile the production transport and its read-only audit allowlist together.
for file in "$root"/Transport/*.go; do
    [[ "$file" == *_test.go ]] || cp "$file" "$work/"
done
cp "$root/Transport/main_test.go" hub_test.go "$work/"
cd "$work"
go test -mod=readonly -v -timeout 30s -count=3 -run '^Test(Restricted|Redirect|TrustAndPin|Management)$' .
