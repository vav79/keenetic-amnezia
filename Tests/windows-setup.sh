#!/bin/zsh
# Test only synthetic in-memory WireGuard input. No packets or real archives.
set -euo pipefail
umask 077
cd "${0:A:h:h}"
if [[ -x .build/toolchain/go/bin/go ]]; then
 export PATH="$PWD/.build/toolchain/go/bin:$PATH" GOPATH="$PWD/.build/gopath" GOCACHE="$PWD/.build/gocache"
fi
mkdir -p .build
work=$(mktemp -d "$PWD/.build/setup.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
(cd Transport; go build -mod=readonly -trimpath -tags domset_provision -o "$work/lab" .)
python3 - "$work" <<'PY'
import os,sys,subprocess as sp,json,base64
from pathlib import Path
d=Path(sys.argv[1])
def key(): return base64.b64encode(os.urandom(32)).decode()
cfg=f"""[Interface]
Address=10.77.1.11/32
PrivateKey={key()}
[Peer]
PublicKey={key()}
PresharedKey={key()}
AllowedIPs=10.77.1.2/32
Endpoint=8.8.8.8:51180
"""
label=dict(Host='lab.example.org',Name='Приёмка',Upstream=True)
payload=[dict(File=cfg,Router='10.77.1.2',Client='10.77.1.11',Label=label)]
p=sp.run([d/'lab','--make-windows-hints'],input=json.dumps(payload).encode(),capture_output=True,check=True)
assert p.stdout and not p.stderr
sp.run(['go','build','-mod=readonly','-trimpath','-ldflags','-s -w -X main.windowsHints='+p.stdout.decode(),'-o',d/'test-engine','.'],cwd='Transport',check=True)
def preview(body):
 p=sp.run([d/'test-engine','--control'],input=json.dumps(dict(Op='inspectManagement',File=body)).encode(),capture_output=True,timeout=10,check=True)
 assert not p.stderr and all(line.split('=',1)[1].encode() not in p.stdout for line in cfg.splitlines() if 'Key=' in line)
 return p.stdout
result=preview(cfg.replace('\n','\r\n'))
assert json.loads(result)['Setup']['Recognized']
assert not json.loads(preview(cfg.replace('51180','51181')))['Setup']['Recognized']
(d/'mock.json').write_bytes(result)
PY
DOMSET_TEST_SETUP=1 zsh Tests/client-check.sh < "$work/mock.json"
