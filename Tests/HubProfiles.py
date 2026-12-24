"""Check a newly created disposable kit against the exact helper shipped in the Mac client."""
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

hub, engine = [str(Path(p).resolve()) for p in sys.argv[1:]]
def run(directory,*args,ok=True):
    r=subprocess.run([hub,*args], cwd=directory, capture_output=True, timeout=10)
    assert (r.returncode==0)==ok
    assert b"PrivateKey" not in r.stdout+r.stderr
def inspect(path,previous=None,ok=True):
    assert stat.S_IMODE(path.stat().st_mode)==0o600
    raw=path.read_text()
    request={"Op":"inspectManagement","File":raw}
    prior=""
    if previous:
        prior=previous.read_text()
        request.update(Op="inspectHub",Management=prior)
    req=json.dumps(request).encode()
    r=subprocess.run([engine,"--control"],input=req,capture_output=True,check=True,timeout=10)
    assert not r.stderr and b"PrivateKey" not in r.stdout
    for line in (raw+"\n"+prior).splitlines():
        if line.startswith(("PrivateKey","PresharedKey")):
            assert line.split(" = ")[1].encode() not in r.stdout
    doc=json.loads(r.stdout)
    assert not doc.get("Imported")
    if not ok:
        assert doc["Error"] and not doc.get("Setup")
        return
    assert not doc["Error"]
    return doc["Setup"]

with tempfile.TemporaryDirectory() as root:
    for mode,n in [("central",7),("prepare",8),("prepare-awg",9)]:
        run(root,mode,"8.8.8.8",str(51871+n),str(n))
        site=Path(root)/("domset-"+str(n))
        s=inspect(site/"client.conf")
        prefix="10.176."+str(n)+"."
        assert s["Client"]==prefix+"3" and s["Router"]==prefix+"2"
        assert s["Server"]=="8.8.8.8" and s["Port"]==str(51871+n) and not s["Recognized"]
        run(root,mode,"8.8.8.8",str(51871+n),str(n),ok=False)
        assert s["Amnezia"]==(mode=="prepare-awg")
        if mode=="prepare-awg":
            old=Path(root)/"domset-8"/"client.conf"
            assert inspect(site/"client.conf",old)==s
            inspect(site/"router.conf",old,False)
            inspect(site/"client.conf",site/"client.conf",False)
            inspect(site/"server.json",old,False)
        if mode!="central":
            run(root,"issue",str(site),"tablet","--confirm")
            assert inspect(site/"tablet.conf")["Client"]==prefix+"4"
            run(root,"revoke",str(site),"tablet","--confirm")
            assert "tablet" not in json.loads((site/"server.json").read_text())["Peers"]
            assert inspect(site/"client.conf")==s
    print("OK · central and server kit, independent companion, revoke, no secret in report")
