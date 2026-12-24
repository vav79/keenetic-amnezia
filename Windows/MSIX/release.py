"""Build the Windows MSIX offline on the developer Mac. Never export the private key."""
from datetime import datetime, timezone, timedelta
from pathlib import Path
import os, re, secrets, shutil, subprocess, sys, tempfile
from types import SimpleNamespace
import xml.etree.ElementTree as ET
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import package
ROOT = package.ROOT
CN = "DomSet Windows Release"
CER = "DomSet-Windows-Release.cer"
KEYS = Path.home()/"Library/Application Support/DomSet-build/WindowsRelease"
JAR_SHA256 = "61045BFF112A523422FC0A8AA90B45C3606666608AD07B180809ADC25DEA4DB1"

def require(ok, msg):
    if not ok:
        raise ValueError(msg)

def provision(folder, vault):
    if folder.exists():
        raise FileExistsError("Use the existing signing identity. Automatic replacement is disabled.")
    folder.mkdir(mode=0o700, parents=True)
    password = secrets.token_hex(32).encode("ascii")
    private = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, CN)])
    now = datetime.now(timezone.utc).replace(microsecond=0)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(private.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=1095))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(private.public_key()), critical=False)
        .sign(private, hashes.SHA256()))
    encrypted = pkcs12.serialize_key_and_certificates(b"domset", private, cert, None,
                                                      ser.BestAvailableEncryption(password))
    with (folder/"release.p12").open("xb") as file:
        file.write(encrypted)
    with (folder/CER).open("xb") as file:
        file.write(cert.public_bytes(ser.Encoding.DER))
    if vault:
        subprocess.run([vault, "create"], input=password, check=True)
    return password

class Tools:
    def __init__(self, path):
        self.jar = path/"jsign.jar"
        require(package.digest(self.jar) == JAR_SHA256, "Check Jsign 7.7 SHA-256")
        self.vault = path/"DomSetWindowsRelease"
        self.java = ["java","-cp", os.pathsep.join(map(str,[self.jar,path])), "WindowsSigner"]
        self.sdk = path/"msbuild/bin/makemsix"
        require(self.vault.is_file() and self.sdk.is_file() and (path/"WindowsSigner.class").is_file(), "Build tools missing")

    def sign(self, file, keys, password):
        subprocess.run([*self.java, file, keys/CER, keys/"release.p12"],
                       input=password+b"\n", check=True)

def build(work, mode, engine, expected):
    tools = Tools(work/"tools")
    manifest = HERE/"AppxManifest.xml"
    identity = ET.parse(manifest).find("{*}Identity")
    version = identity.get("Version")
    require(version == re.search(r'AssemblyFileVersion\("([0-9.]+)"\)', (HERE.parent/"DomSet.cs").read_text())[1],
            "Windows version mismatch")
    require(identity.get("Name") == "DomSet.Windows" and identity.get("Publisher") == "CN="+CN
            and identity.get("ProcessorArchitecture") == "x64", "Package identity mismatch")
    require(package.digest(engine) == expected, "Review the original engine SHA-256")
    with tempfile.TemporaryDirectory(dir=work) as temporary:
        temp = Path(temporary)
        files = temp/"payload"
        files.mkdir()
        shutil.copyfile(manifest, files/manifest.name)
        subprocess.run(["swift", HERE.parent/"Icon.swift","--msix",files/"Assets"], cwd=ROOT, check=True)
        keys = temp/"ephemeral" if mode == "test" else KEYS
        if mode in ("create","test"):
            password = provision(keys, None if mode=="test" else tools.vault)
        else:
            require((keys/"release.p12").is_file() and (keys/CER).is_file(), "Missing signing identity")
            password = subprocess.run([tools.vault,"read"],check=True,stdout=subprocess.PIPE).stdout
        require(len(password) == 64, "Signing credential unavailable")
        args = SimpleNamespace(sdk=Path(os.environ["SDK"]), sdk_version="8.0.428",
            ref=Path(os.environ["REF"]),output=temp/"prepared", unsigned=False,
            engine=engine, engine_sha256=expected,signer_pin=package.digest(keys/CER))
        def sign(path, args):
            tools.sign(path, keys, password)
        package.package(args, signer=sign)
        payload = args.output/"1.0.0/windows-x64-signed"
        for name in package.MEMBERS:
            shutil.copyfile(payload/name, files/name)
        bundle = temp/"DomSet.msix"
        subprocess.run([tools.sdk, "pack", "-d",files,"-p",bundle],check=True)
        tools.sign(bundle, keys, password)
        del password
        from verify import check
        check(bundle, keys/CER, tools, temp, files)
        target = Path(tempfile.mkdtemp(dir=work,prefix=mode+"-verified-"))
        shutil.copyfile(bundle,target/"DomSet.msix")
        shutil.copyfile(keys/CER,target/CER)
        shutil.copyfile(next(args.output.glob("*-signed.zip")), target/"signed-payload.zip")
        print(target)

if __name__ == "__main__":
    os.umask(0o077)
    if len(sys.argv)!=5 or sys.argv[1] not in ("test","create","existing"):
        sys.exit("release.py test|create|existing private-work-directory engine.exe ENGINE_SHA256")
    build(Path(sys.argv[2]).resolve(),sys.argv[1],Path(sys.argv[3]).resolve(),sys.argv[4].upper())
