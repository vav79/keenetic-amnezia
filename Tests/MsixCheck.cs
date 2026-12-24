using System;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography.X509Certificates;
using DomSet;

class MsixCheck
{
    static void Reject(Action check)
    {
        try { check(); } catch (InvalidDataException) { return; }
        throw new Exception("Unsafe input accepted");
    }

    static void Main(string[] args)
    {
        using (var c = new X509Certificate2(args[1])) {
            var id=PackageCheck.Pin(c);
            PackageCheck.Authorize(c,id,DateTime.UtcNow);
            Reject(()=>PackageCheck.Authorize(c,new string('0',64),DateTime.UtcNow));
            Reject(()=>PackageCheck.Authorize(c,id,c.NotBefore.ToUniversalTime().AddSeconds(-1)));
            Reject(()=>PackageCheck.Authorize(c,id,c.NotAfter.ToUniversalTime()));
        }
        var previous=new Version(1,0,0,51);
        using (var input=File.OpenRead(args[0])) {
            if (PackageCheck.CheckContent(input,previous)!=new Version(1,0,0,52)) throw new Exception("Wrong version");
            Reject(()=>PackageCheck.CheckContent(input,new Version(1,0,0,52)));
            Reject(()=>PackageCheck.CheckContent(input,new Version(1,0,0,53)));
        }
        foreach (var target in new[]{"DomSet.exe","DomSetEngine.exe","AppxManifest.xml","Assets/StoreLogo.png","extra"}) {
            using (var copy = new MemoryStream()) {
                using (var input=File.OpenRead(args[0])) input.CopyTo(copy);
                copy.Position=0;
                using (var zip=new ZipArchive(copy,ZipArchiveMode.Update,true)) {
                    var part=zip.GetEntry(target)??zip.CreateEntry(target);
                    using (var file=part.Open()) {
                        int old=file.ReadByte();
                        file.Position=0;
                        file.WriteByte((byte)(old^1));
                    }
                }
                Reject(()=>PackageCheck.CheckContent(copy,previous));
            }
        }
        Console.WriteLine("OK · signer, validity, 51 → 52, duplicate, downgrade, changed payload, extra file");
    }
}
