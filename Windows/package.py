"""Assemble the Windows client. Sign the engine before binding it to the GUI."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from urllib.parse import urlsplit
from zipfile import ZipFile, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parents[1]
REFERENCES = ("mscorlib System System.Core System.Security System.Web.Extensions System.Xaml "
              "System.Xml System.IO.Compression System.Data PresentationCore PresentationFramework WindowsBase "
              "UIAutomationTypes UIAutomationProvider").split()
MEMBERS = ("DomSet.exe", "DomSetEngine.exe", "DomSet.exe.config", "NOTICE.txt")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest().upper()


def sign_and_verify(path, args):
    # /sha1 selects a certificate in the current user's store. Both digest algorithms are SHA-256.
    subprocess.run([args.signtool, "sign", "/sha1", args.certificate, "/fd", "SHA256",
                    "/tr", args.timestamp, "/td", "SHA256", path], check=True)
    subprocess.run([args.signtool, "verify", "/pa", "/all", "/tw", path], check=True)


def package(args, signer=None):
    sign = signer or sign_and_verify
    tool = args.sdk / ("dotnet.exe" if os.name == "nt" else "dotnet")
    csc = args.sdk / "sdk" / args.sdk_version / "Roslyn/bincore/csc.dll"
    if not tool.is_file() or not csc.is_file():
        raise SystemExit("Missing .NET SDK or compiler")
    dist = args.output.resolve()
    dist.mkdir(parents=True, exist_ok=True)
    stem = "ДомСеть-Windows-x64-1.0.0" + ("" if args.unsigned else "-signed")
    archive = dist / (stem + ".zip")
    if not args.unsigned and archive.exists():
        raise SystemExit("Use a new directory for the signed release")
    with tempfile.TemporaryDirectory(dir=dist) as temp:
        stage = Path(temp)
        core = stage / "DomSetEngine.exe"
        gui = stage / "DomSet.exe"
        shutil.copyfile(args.engine, core)
        if not args.unsigned:
            if digest(core) != args.engine_sha256.upper():
                raise SystemExit("Engine does not match the reviewed input")
            sign(core, args)
        expected = digest(core)
        binding = stage / "Binary.cs"
        pin = getattr(args, "signer_pin", "")
        if pin and (args.unsigned or not re.fullmatch(r"[A-F0-9]{64}", pin)):
            raise ValueError("Invalid release pin")
        binding.write_text('namespace DomSet { static class Binary { public const string Digest="' +
                           expected + '"; public const string Signer="' + pin + '"; } }\n', encoding="ascii")
        subprocess.run([tool, csc, "-nologo", "-noconfig", "-nostdlib+", "@Windows/client.rsp",
                        "-out:" + str(gui), *["-r:" + str(args.ref / (r + ".dll")) for r in REFERENCES],
                        binding, *sorted((ROOT / "Windows").glob("*.cs"))], cwd=ROOT, check=True)
        if not args.unsigned:
            sign(gui, args)
        if expected != digest(core) or expected.encode("utf-16le") not in gui.read_bytes():
            raise SystemExit("Engine binding failed")
        shutil.copyfile(ROOT / "Windows/App.config", stage / MEMBERS[2])
        shutil.copyfile(ROOT / "Transport/NOTICE.txt", stage / MEMBERS[3])
        tmp = stage / "package.zip"
        with ZipFile(tmp, "w", compression=ZIP_DEFLATED) as z:
            for name in MEMBERS:
                z.write(stage / name, name)
        with ZipFile(tmp) as z:
            if z.testzip() is not None or any(z.read(n) != (stage / n).read_bytes() for n in MEMBERS):
                raise SystemExit("Archive validation failed")
        target = dist / "1.0.0" / ("windows-x64" if args.unsigned else "windows-x64-signed")
        target.mkdir(parents=True, exist_ok=True)
        for name in MEMBERS:
            os.replace(stage / name, target / name)
        os.replace(tmp, archive)
    print(archive)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("engine", "sdk", "ref", "output"):
        parser.add_argument("--" + key, required=True, type=lambda s: Path(s).resolve())
    parser.add_argument("--sdk-version", default="8.0.428")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--unsigned", action="store_true")
    mode.add_argument("--signtool", type=Path)
    parser.add_argument("--certificate")
    parser.add_argument("--timestamp")
    parser.add_argument("--engine-sha256")
    args = parser.parse_args()
    if args.unsigned:
        if args.certificate or args.timestamp or args.engine_sha256:
            parser.error("Cannot combine signing inputs with --unsigned")
    else:
        if (os.name != "nt" or not args.signtool.is_absolute() or not args.signtool.is_file()
                or args.signtool.name.lower() != "signtool.exe"):
            parser.error("Use an absolute path to the installed Windows SDK SignTool on Windows")
        if not re.fullmatch(r"[a-fA-F0-9]{40}", args.certificate or ""):
            parser.error("A code signing certificate thumbprint is required")
        if not re.fullmatch(r"[a-fA-F0-9]{64}", args.engine_sha256 or ""):
            parser.error("An independently checked engine SHA-256 is required")
        url = urlsplit(args.timestamp or "")
        if url.scheme != "https" or not url.hostname or url.username or url.password:
            parser.error("Provide an HTTPS RFC 3161 timestamp service URL without credentials")
    package(args)


if __name__ == "__main__":
    main()
