using System;
using System.IO;
using System.IO.Compression;
using System.Collections.Generic;
using System.Xml;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Runtime.InteropServices;

namespace DomSet
{
    // Only Windows verifies trust. The additional checks narrow the allowed
    // publisher, product, version and payload. No shell, download or elevation.
    static class PackageCheck
    {
        internal const string Publisher = "CN=DomSet Windows Release";
        const string Schema = "http://schemas.microsoft.com/appx/manifest/foundation/windows10";
        const string Blocks = "http://schemas.microsoft.com/appx/2010/blockmap";
        const long Limit = 128L * 1024 * 1024;

        internal static string Pin(X509Certificate2 certificate)
        {
            using (var hash = SHA256.Create())
                return BitConverter.ToString(hash.ComputeHash(certificate.RawData)).Replace("-", "");
        }

        internal static void Authorize(X509Certificate2 cert, string expected, DateTime now)
        {
            if (String.IsNullOrEmpty(expected) || Pin(cert) != expected || cert.Subject != Publisher)
                throw new InvalidDataException("Сертификат отличается от сертификата этой сборки.");
            if (now < cert.NotBefore.ToUniversalTime() || now >= cert.NotAfter.ToUniversalTime())
                throw new InvalidDataException("Проверьте срок действия сертификата и дату на компьютере.");
        }

        static XmlElement Read(ZipArchive zip, string name, string root, string ns)
        {
            var entry = zip.GetEntry(name);
            if (entry == null || entry.Length > 1024*1024) throw new InvalidDataException();
            var doc = new XmlDocument { XmlResolver=null };
            var settings = new XmlReaderSettings { XmlResolver=null, DtdProcessing=DtdProcessing.Prohibit,
                                                   MaxCharactersInDocument=1024*1024 };
            using (var stream = entry.Open())
            using (var reader = XmlReader.Create(stream, settings)) doc.Load(reader);
            var el = doc.DocumentElement;
            if (el == null || el.NamespaceURI != ns || el.LocalName != root) throw new InvalidDataException();
            return el;
        }

        internal static Version CheckContent(Stream file, Version current)
        {
            if (file.Length > Limit || file.Length == 0) throw new InvalidDataException();
            file.Position = 0;
            using (var zip = new ZipArchive(file,ZipArchiveMode.Read,true))
            using (var sha = SHA256.Create()) {
                var entries = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                long remaining = Limit;
                foreach (var e in zip.Entries) {
                    if (e.Length < 0 || e.Length > remaining || !entries.Add(e.FullName) ||
                        entries.Count > 128 || e.FullName.StartsWith("/") || e.FullName.Contains("..") ||
                        e.FullName.Contains("\\") || e.FullName.Contains(":")) throw new InvalidDataException();
                    remaining -= e.Length;
                }
                foreach (var part in new[]{"[Content_Types].xml","AppxSignature.p7x","AppxBlockMap.xml"})
                    if (!entries.Remove(part)) throw new InvalidDataException();
                var map = Read(zip, "AppxBlockMap.xml", "BlockMap", Blocks);
                if (map.GetAttribute("HashMethod") != "http://www.w3.org/2001/04/xmlenc#sha256")
                    throw new InvalidDataException();
                var buffer = new byte[65536];
                foreach (XmlElement part in map.GetElementsByTagName("File", Blocks)) {
                    string name = part.GetAttribute("Name").Replace('\\','/');
                    var entry = zip.GetEntry(name);
                    if (entry == null || !entries.Remove(name) ||
                        part.GetAttribute("Size") != entry.Length.ToString(System.Globalization.CultureInfo.InvariantCulture))
                        throw new InvalidDataException();
                    using (var data = entry.Open()) {
                        long left = entry.Length;
                        foreach (XmlElement block in part.GetElementsByTagName("Block", Blocks)) {
                            int count = (int)Math.Min(left, buffer.Length);
                            if (count == 0) throw new InvalidDataException();
                            for (int offset=0; offset<count;) {
                                int got=data.Read(buffer,offset,count-offset);
                                if (got==0) throw new InvalidDataException();
                                offset+=got;
                            }
                            if (Convert.ToBase64String(sha.ComputeHash(buffer,0,count)) != block.GetAttribute("Hash"))
                                throw new InvalidDataException("Содержимое пакета изменено.");
                            left-=count;
                        }
                        if (left!=0 || data.ReadByte()!=-1) throw new InvalidDataException();
                    }
                }
                if (entries.Count!=0 || zip.GetEntry("DomSet.exe")==null || zip.GetEntry("DomSetEngine.exe")==null)
                    throw new InvalidDataException();
                var root = Read(zip, "AppxManifest.xml", "Package", Schema);
                var ids=root.GetElementsByTagName("Identity",Schema);
                if (ids.Count!=1 || ids[0].ParentNode!=root) throw new InvalidDataException();
                var id=(XmlElement)ids[0];
                Version next;
                if (id.GetAttribute("Publisher") != Publisher || id.GetAttribute("Name")!="DomSet.Windows" ||
                    id.GetAttribute("ProcessorArchitecture")!="x64" ||
                    !Version.TryParse(id.GetAttribute("Version"),out next) || next.Revision < 0)
                    throw new InvalidDataException("Выбран другой продукт или архитектура.");
                if (next <= current)
                    throw new InvalidDataException("Уже установлена эта или более новая версия.");
                return next;
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        struct FileInfo { internal uint size; internal IntPtr path, handle, subject; }
        [StructLayout(LayoutKind.Sequential)]
        struct Trust {
            internal uint size;
            internal IntPtr callback, client;
            internal uint ui, revocation, choice;
            internal IntPtr file;
            internal uint action;
            internal IntPtr state, url;
            internal uint flags, context;
            internal IntPtr settings;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct SignerHead {
            internal uint size, timeLow, timeHigh, count;
            internal IntPtr chain;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct CertificateHead { internal uint size; internal IntPtr certificate; }
        [DllImport("wintrust.dll",ExactSpelling=true)]
        static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref Trust data);
        [DllImport("wintrust.dll",ExactSpelling=true)]
        static extern IntPtr WTHelperProvDataFromStateData(IntPtr state);
        [DllImport("wintrust.dll",ExactSpelling=true)]
        static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr provider, uint index, int counter, uint which);

        internal static Version Verify(string path, Version current, string pin)
        {
            if (!String.Equals(Path.GetExtension(path),".msix",StringComparison.OrdinalIgnoreCase) ||
                !Path.IsPathRooted(path) || path.StartsWith(@"\\"))
                throw new InvalidDataException("Выберите локальный файл .msix.");
            using (var stream = new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read)) {
                if (stream.Length>Limit || stream.Length==0) throw new InvalidDataException();
                var guid = new Guid("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");
                var f = new FileInfo { size=(uint)Marshal.SizeOf(typeof(FileInfo)),
                    handle=stream.SafeFileHandle.DangerousGetHandle(), path=Marshal.StringToCoTaskMemUni(path) };
                // WTD_UI_NONE, WTD_CHOICE_FILE, WTD_STATEACTION_VERIFY, cache only.
                var t = new Trust { size=(uint)Marshal.SizeOf(typeof(Trust)), ui=2,choice=1,action=1,flags=0x1000 };
                var silent = new IntPtr(-1);
                try {
                    t.file=Marshal.AllocCoTaskMem((int)f.size);
                    Marshal.StructureToPtr(f,t.file,false);
                    int status=WinVerifyTrust(silent,ref guid,ref t);
                    if (status!=0 || t.state==IntPtr.Zero)
                        throw new InvalidDataException("Windows не подтвердила подпись пакета (0x"+status.ToString("X8")+").");
                    var provider=WTHelperProvDataFromStateData(t.state);
                    if (provider==IntPtr.Zero) throw new InvalidDataException();
                    var s=WTHelperGetProvSignerFromChain(provider,0,0,0);
                    if (s==IntPtr.Zero) throw new InvalidDataException();
                    var signer=Marshal.PtrToStructure<SignerHead>(s);
                    if (signer.count==0 || signer.chain==IntPtr.Zero) throw new InvalidDataException();
                    var leaf=Marshal.PtrToStructure<CertificateHead>(signer.chain);
                    if (leaf.certificate==IntPtr.Zero) throw new InvalidDataException();
                    using (var cert=new X509Certificate2(leaf.certificate)) Authorize(cert,pin,DateTime.UtcNow);
                } finally {
                    if (t.state!=IntPtr.Zero) { t.action=2; WinVerifyTrust(silent,ref guid,ref t); }
                    Marshal.FreeCoTaskMem(t.file);
                    Marshal.FreeCoTaskMem(f.path);
                }
                return CheckContent(stream,current);
            }
        }
    }
}
