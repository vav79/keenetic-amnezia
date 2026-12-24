"""Independent SDK unpack plus offline verification of all package bytes."""
import base64, hashlib, subprocess, xml.etree.ElementTree as ET
from pathlib import Path
from zipfile import ZipFile

def require(test, message):
    if not test:
        raise ValueError(message)

def sha(data):
    return hashlib.sha256(data).hexdigest().upper()

def check(bundle, cer, tools, temp, files):
    result = temp/"unpacked"
    # Allow a private leaf on this isolated build host. The Java pass independently
    # verifies the CMS signature, compares the exact public key and recomputes digests.
    subprocess.run([tools.sdk,"unpack","-ac","-p",bundle,"-d",result],check=True)
    names = {p.relative_to(files).as_posix() for p in files.rglob("*") if p.is_file()}
    with ZipFile(bundle) as z:
        require(z.testzip() is None, "Bad ZIP")
        require(len(z.namelist()) == len(set(z.namelist())) and set(z.namelist()) ==
                names|{"[Content_Types].xml","AppxBlockMap.xml","AppxSignature.p7x"}, "Unexpected package member")
        require(names == {"DomSet.exe","DomSetEngine.exe","DomSet.exe.config","NOTICE.txt","AppxManifest.xml"} |
                {"Assets/"+n+s+".png" for n in ("StoreLogo","Square44x44Logo","Square150x150Logo")
                 for s in ("",".scale-200",".scale-400")}, "Invalid payload")
        require(z.read("AppxSignature.p7x").startswith(b"PKCX"), "No MSIX signature")
        blocks=ET.fromstring(z.read("AppxBlockMap.xml"))
        require(blocks.get("HashMethod")=="http://www.w3.org/2001/04/xmlenc#sha256","Unsupported digest")
        checked=set()
        count=0
        for record in blocks:
            name=record.get("Name").replace("\\","/")
            require(name in names and name not in checked, "Bad block map")
            checked.add(name)
            content=z.read(name)
            require(len(content)==int(record.get("Size")) and
                    (files/name).read_bytes()==content==(result/name).read_bytes(), "SDK comparison failed")
            hashes=[base64.b64encode(hashlib.sha256(content[i:i+65536]).digest()).decode()
                    for i in range(0,len(content),65536)]
            require(hashes==[e.get("Hash") for e in record], "Content mismatch")
            count+=len(hashes)
        require(checked==names,"Missing block map members")
        gui=z.read("DomSet.exe")
        for bound in (z.read("DomSetEngine.exe"),cer.read_bytes()):
            require(sha(bound).encode("utf-16le") in gui, "Missing digest binding")
        print("Verified",len(checked),"payload files and",count,"SHA-256 blocks")
    def verify(path, expect_valid=True):
        proc=subprocess.run([*tools.java, path,cer], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if expect_valid and proc.returncode:
            raise RuntimeError(proc.stderr.decode()[:500])
        if not expect_valid:
            require(proc.returncode!=0 and b"Signed content did not match file" in proc.stderr,
                    "Modified file did not fail as expected")
    for path in [bundle, result/"DomSet.exe", result/"DomSetEngine.exe"]:
        verify(path)
        # Keep the original signature. Corrupt only payload bytes.
        data=bytearray(path.read_bytes())
        pos=1024
        if path==bundle:
            with ZipFile(path) as z:
                image=z.getinfo("Assets/StoreLogo.png")
                pos=image.header_offset+30+len(image.filename)+len(image.extra)+200
        data[pos]^=1
        tampered=temp/("bad-"+path.name)
        tampered.write_bytes(data)
        verify(tampered,False)
    print("Rejected modified MSIX, GUI and engine")
