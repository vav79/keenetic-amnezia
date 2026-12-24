// Compare profile and lock models across two actual source revisions, in memory.
// Uses synthetic values, portable serialization and no real Windows DPAPI data.
using System;
using System.Linq;
using System.Text.Json;
using DomSet;

class MsixProfiles
{
    static void Main(string[] args)
    {
        var options = new JsonSerializerOptions { IncludeFields=true };
        if (args[0]=="write") {
            var sites = new [] {
                new Site {Model="UnitA",Management="vpn-a",Router="10.0.0.1",Pin="tls-a",User="a",
                    Realm="r",Digest="test-only",ExplicitNDW2=true},
                new Site {Model="UnitB",Management="vpn-b",Router="10.1.0.1",Pin="tls-b",User="b",
                    V4Key="fixture-b",Amnezia="awg",AmneziaRouter="10.2.0.1",UseAmnezia=true},
                new Site {Model="UnitC",Management="vpn-c",Router="10.3.0.1",Pin="tls-c",User="c",
                    V4Key="fixture-c",HubClient="hub",HubAddress="10.4.0.1",PreferHub=true},
                new Site {Model="Offline",Manual=true,Token="must-disappear",Digest="must-disappear"}
            };
            Console.WriteLine(JsonSerializer.Serialize(Guard.New("41972"),options));
            Console.WriteLine(JsonSerializer.Serialize(sites.Select(x=>x.Stored()).ToArray(),options));
            return;
        }
        var guard=JsonSerializer.Deserialize<Guard>(Console.ReadLine(),options);
        var json=Console.ReadLine();
        var rows=JsonSerializer.Deserialize<Site[]>(json,options);
        if (!guard.Verify("41972") || rows.Length!=4 || !rows.Take(3).All(x=>x.Managed && x.Enrolled)
            || rows[0].ActiveConfig!="vpn-a" || rows[0].Digest!="test-only" || !rows[0].ExplicitNDW2
            || rows[1].ActiveConfig!="awg" || rows[1].V4Key!="fixture-b" || rows[1].Management!="vpn-b"
            || rows[2].ActiveConfig!="hub" || rows[2].BaseConfig!="vpn-c" || rows[2].ReadOptions(false)==null
            || rows[2].V4Key!="fixture-c" || rows[3].Enrolled || json.Contains("must-disappear")
            || JsonSerializer.Serialize(rows.Select(x=>x.Stored()).ToArray(),options)!=json)
            throw new Exception("Profile contract changed");
        Console.WriteLine("OK · PIN, NDW2, NDW4, manual mode, management VPN, AmneziaWG, Hub and fallback");
    }
}
