using System;
using System.IO;
using DomSet;

class ClientCheck
{
    static void Check(bool ok)
    {
        if (!ok)
            throw new Exception();
    }
    static void LoginChecks()
    {
        var opt=new System.Text.Json.JsonSerializerOptions{IncludeFields=true};
        // A build-42 record has neither alternate field nor selector.
        var before = new {Name="Офис",Host="test.example.org",Router="10.77.1.2",LocalIP="192.168.1.1",
            Management="vpn-old",Pin="pin",Model="Lab",User="demo",Digest="test",Realm="lab",ExplicitNDW2=true};
        var json=System.Text.Json.JsonSerializer.Serialize(before);
        var original=System.Text.Json.JsonSerializer.Deserialize<Site>(json,opt);
        Check(original.Enrolled && original.Route==1 && original.Managed && original.ActiveConfig=="vpn-old");
        Check(original.Destination==before.Router && original.ExplicitNDW2 && original.TryRoute(2)==null);
        Check(original.TryRoute(3)==null);
        original.Amnezia="awg";original.AmneziaRouter="10.77.9.2";
        var trial=original.TryRoute(2);
        Check(trial.Route==2 && trial.ActiveConfig=="awg" && trial.Destination=="10.77.9.2" && trial.Management=="vpn-old");
        Check(!trial.Accepts("wrong","Lab")&&!trial.Accepts("pin","Other")&&!trial.Accepts("pin",""));
        Availability.Record(trial,new Answer{Check=new Availability{VPN=true},Error="temporary"});
        Check(original.Checks.Count==0 && original.Route==1 && original.ActiveConfig=="vpn-old");
        Check(trial.Accepts("pin","Lab"));
        var actual=System.Text.Json.JsonSerializer.Deserialize<Site>(System.Text.Json.JsonSerializer.Serialize(trial.Stored(),opt),opt);
        Check(actual.Route==2 && actual.Enrolled && actual.ExplicitNDW2 && actual.Digest=="test" && actual.Management=="vpn-old");
        var local=actual.TryRoute(0);
        Check(!local.Managed && local.Destination==before.LocalIP && local.ActiveConfig=="" && local.Amnezia=="awg");
        Check(local.TryRoute(1).ActiveConfig=="vpn-old" && local.TryRoute(1).Destination==before.Router);
        local.LocalIP="1.1.1.1";
        Check(local.TryRoute(0)==null);
        local.Manual=true;
        Check(!local.Stored().Enrolled && local.Stored().Management=="vpn-old" && local.Stored().Amnezia=="awg");
        Check(local.Stored().EditorRoute==1 && local.Stored().Route==0 && actual.EditorRoute==2);
        var setup=new ManagementSetup{Router="10.77.9.2",Client="10.77.9.7",Server="8.8.8.8",Port="51234"};
        Site target;
        Check(setup.Bind(new[]{original},original,out target,true)!="");
        setup.Amnezia=true;
        Check(setup.Bind(new[]{original},original,out target,true)=="");
        Check(setup.Bind(new[]{original},original,out target)!="");
        Console.WriteLine("OK · Windows 42 → 43, VPN / LAN / AWG, snapshot isolation, rejected pin & model, explicit NDW2, manual mode");
    }
    static void SetupChecks()
    {
        var setup = new ManagementSetup { Name="Дача", Host="house.example.org", Client="10.77.1.11",
            Router="10.77.1.2",Server="8.8.8.8",Port="51000",Recognized=true,Upstream=true };
        Site target;
        var empty = new Site[0];
        Check(setup.Bind(empty,null,out target)=="" && target==null);
        Check(setup.DisplayName(null)=="Дача" && setup.DisplayHost(null)=="house.example.org");
        Check(setup.Matches("HOUSE.EXAMPLE.ORG","10.77.1.2"));
        Check(!setup.Matches("elsewhere.example.org","10.77.1.2"));
        var draft = new Site {Draft=true,Name="Коттедж",Host="HOUSE.EXAMPLE.ORG",Router=""};
        var list = new []{draft};
        Check(setup.Bind(list,null,out target)=="" && target==draft && setup.DisplayName(target)=="Коттедж");
        Check(setup.Bind(list,draft,out target)=="" && target==draft);
        Check(setup.Bind(new []{draft,draft},null,out target)!="");
        draft.Router="10.77.1.4";
        Check(setup.Bind(list,draft,out target)!="" && setup.Bind(list,null,out target)!="");
        draft.Router=setup.Router;
        draft.Draft=false;
        Check(setup.Bind(list,null,out target)!="" && setup.Bind(list,draft,out target)=="");
        draft.Host="other.example.org";
        Check(setup.Bind(list,draft,out target)!="");
        setup.Recognized=false;
        Check(setup.DisplayHost(null)=="" && setup.DisplayName(null)=="");
        setup.Port="70000";
        Check(setup.Bind(empty,null,out target)!="");
        Console.WriteLine("OK · Windows file setup, existing site and imported plan, wrong address, duplicate and unrecognized file");
    }
    static void MapChecks()
    {
        var location = new Site { Name="Объект на юге", Model="Home-1000",Place=new Place {Label="Город"} };
        Check(SiteMap.Matches(location,false,false,"Юге") && SiteMap.Matches(location,true,true,"город"));
        Check(!SiteMap.Matches(location,false,true,"юге") && SiteMap.Matches(location,true,false,"  1000 "));
        Check(!SiteMap.Matches(location,true,false,"другой") && SiteMap.Matches(new Site(),false,false,null));
        Check(SiteMap.Internet("Интернет · на связи")=="На связи" &&
              SiteMap.Internet("Интернет · проверка не пройдена")=="Проверка не пройдена" &&
              SiteMap.Internet(null)=="Нет данных" && SiteMap.Internet("Интернет · ")=="Нет данных");
        Check(SiteMap.UptimeText(0)=="—" && SiteMap.UptimeText(86400+3600)=="1 д 1 ч" &&
              SiteMap.UptimeText(7199)=="1 ч 59 мин" && SiteMap.UptimeText(60)=="1 мин");
        Check(SiteMap.CardColumns(647)==1 && SiteMap.CardColumns(648)==2 && SiteMap.CardColumns(972)==3);
        Check(SiteMap.MetricColumns(659)==2 && SiteMap.MetricColumns(660)==4);
        for (int width=324; width<=3200; width++) {
            int n=SiteMap.CardColumns(width);
            Check(width/n>=324 && n>0);
            int k=SiteMap.MetricColumns(width);
            Check((k==1 || k==2 || k==4) && width/k>=165);
        }
        Console.WriteLine("OK · Windows map sizing, filters, incomplete status, uptime and Internet result");
        var sample = new Site();
        Availability.Record(sample, new Answer{Error="test", Check=new Availability{VPN=true, Attempts=2}});
        Availability.Record(sample, new Answer{Error="", Check=new Availability{VPN=true, OK=true, Attempts=1}, CounterState="base"});
        Check(sample.Latest.Restored && sample.Latest.Title=="Связь восстановлена");
        Availability.Record(sample, new Answer{Error="bad", Check=new Availability{VPN=true, Attempts=1}});
        Check(sample.CounterState=="base");
        Availability.Record(sample, new Answer{Error="", Check=new Availability{VPN=false, OK=true, Attempts=2}});
        Check(!sample.Latest.Restored && sample.Latest.Title.Contains("после повтора"));
        var alert = new Answer{Error="", Overview=new SiteOverview(),Check=new Availability{OK=true,Notice="test"}};
        Availability.Record(sample,alert);
        Check(alert.Overview.Attention);
        for(int i=1;i<=55;i++) Availability.Record(sample, new Answer{Error="",Check=new Availability{OK=true,Attempts=1,Millis=i}});
        Check(sample.Checks.Count==50 && sample.Checks[49].Millis==6 && !sample.Latest.Restored);
        Console.WriteLine("OK · Windows history, counter state, restoration and retention");
        var five = new[] { "slow", "error", "third", "fourth", "last" };
        var jobs = new ReadQueue<string>(five, name => name);
        Check(jobs.Total == 5 && jobs.Take() == "slow" && jobs.Take() == "error" &&
              jobs.Take() == "third" && jobs.Take() == null && jobs.Pending("last"));
        Check(jobs.Finish("error") && !jobs.Finish("error") && jobs.Take() == "fourth");
        Check(jobs.Finish("fourth") && jobs.Take() == "last" && jobs.Pending("slow"));
        Check(jobs.Finish("third") && jobs.Finish("last") && jobs.Finish("slow") &&
              jobs.Completed == 5 && !jobs.Pending("slow") && jobs.Take() == null);
        Check(SiteMap.Progress(jobs.Completed, jobs.Total) == "Проверено 5 из 5");
        jobs = new ReadQueue<string>(five, name => name == "error" ? "slow" : name);
        Check(jobs.Take() == "slow" && jobs.Take() == "third" && jobs.Take() == "fourth");
        Check(jobs.Finish("slow") && jobs.Take() == "error");
        jobs.Stop();
        Check(jobs.Take() == null && !jobs.Finish("error") && !jobs.Pending("last") && jobs.Completed == 1);
        var map = new SiteMap();
        var online = new Site { Token = "test", CheckedAt = "12:04:01",
            Reading = new Answer { Overview = new SiteOverview { VPNUp = 2, VPNTotal = 3, ClientsUp = 5, ClientsTotal = 7 } } };
        var warning = new Site { Token = "test", CheckedAt = "12:04:02",
            Reading = new Answer { Overview = new SiteOverview { Attention = true, VPNUp = 1, VPNTotal = 2, ClientsUp = 1, ClientsTotal = 4 } } };
        Check(!map.Add(online, false) && map.Add(warning, false));
        Check(map.Add(new Site { Token = "test", CheckedAt = "12:05:11", Last = "old" }, false));
        Check(map.Add(new Site { Manual = true }, false) && !map.Add(new Site { Draft = true }, false));
        Check(map.Checked == 3 && map.Online == 2 && map.Attention == 3 && map.Logins == 1 &&
              map.Drafts == 1 && map.Total == 5 && map.VPNUp == 3 && map.VPNTotal == 5 &&
              map.DevicesUp == 6 && map.DevicesTotal == 11);
        Check(map.Summary() == "На связи 2 из 3  ·  Требуют внимания 3  ·  Планы 1\n" +
              "VPN на связи 3 из 5  ·  Устройства в сети 6 из 11");
        Check(!map.Add(warning, true) && map.Checked == 3 && map.VPNUp == 3 &&
              map.DevicesUp == 6 && map.Attention == 3);
        var saved = System.Text.Json.JsonSerializer.Serialize(online.Stored(),
            new System.Text.Json.JsonSerializerOptions { IncludeFields = true });
        Check(!saved.Contains("CheckedAt") && !saved.Contains("Reading") && !saved.Contains("Overview"));
        var previous=new Site {Router="10.77.1.2",Management="vpn",Amnezia="awg",AmneziaRouter="10.78.1.2",
            UseAmnezia=true,Pin="pin",Model="Lab",V4Key="ndw4",User="demo"};
        var hub=previous.WithHub("hub-client","10.176.201.2",true);
        var options=System.Text.Json.JsonSerializer.Serialize(hub.ReadOptions(false));
        Check(options.Contains("10.78.1.2") && options.Contains("awg") && !options.Contains("ndw4") && !options.Contains("hub-client"));
        var reopened=System.Text.Json.JsonSerializer.Deserialize<Site>(
            System.Text.Json.JsonSerializer.Serialize(hub.Stored(),new System.Text.Json.JsonSerializerOptions{IncludeFields=true}),
            new System.Text.Json.JsonSerializerOptions{IncludeFields=true});
        Check(reopened.HubActive && reopened.V4Key=="ndw4" && reopened.BaseConfig=="awg" && reopened.Management=="vpn");
        var reset=reopened.WithHub(null,null,false);
        Check(reset.HubClient==null && reset.ActiveConfig=="awg" && reset.Management=="vpn" && reset.V4Key=="ndw4");
        Console.WriteLine("OK · C# map, five targets, bounded reads, shared path, cancellation and stale data");
    }
    public static void Main()
    {
        LoginChecks();
        if (Environment.GetEnvironmentVariable("DOMSET_TEST_SETUP") == "1")
        {
            var a = System.Text.Json.JsonSerializer.Deserialize<Answer>(Console.In.ReadToEnd(),
                new System.Text.Json.JsonSerializerOptions { IncludeFields = true });
            Site target;
            Check(a.Error=="" && a.Setup!=null && a.Setup.Recognized);
            Check(a.Setup.Bind(new Site[0],null,out target)=="" && target==null);
            Check(a.Setup.Client=="10.77.1.11" && a.Setup.Router=="10.77.1.2" &&
                a.Setup.Port=="51180" && a.Setup.Server=="8.8.8.8" && a.Setup.Upstream);
            Check(a.Setup.DisplayName(null)=="Приёмка" && a.Setup.DisplayHost(null)=="lab.example.org");
            Console.WriteLine("OK · offline helper → C# form model and setup field values");
        }
        SetupChecks();
        MapChecks();
        var internet = new Site {Manual=true,Token="temporary"};
        internet.AccessRecords["02:03:04:05:06:07"]="mock-policy";
        Check(internet.Stored().Token==null && internet.Stored().AccessRecords["02:03:04:05:06:07"]=="mock-policy");
        Check(new Site().AccessRecords.Count==0);
        Check(ClientTools.FileLabel("private\\path\\test\u202e.conf\n") == "test.conf");
        Check(ClientTools.ProfileIssue(false, " ", "10.0.0.1") != "");
        Check(ClientTools.ProfileIssue(false, "profile", "") == "");
        Check(ClientTools.ProfileIssue(true, "", "1.1.1.1") != "");
        Check(ClientTools.ProfileIssue(true, "", "10.0.0.1") == "");
        foreach (var ip in new[] { "", "127.0.0.1", "169.254.1.1", "203.0.113.1", "0.1.2.3", "224.2.3.4",
                                   "192.168.10.2", "100.64.0.1", "9.9.9.9?x", "server.example.org",
                                   "8.08.8.8", "::1" })
            Check(!ClientTools.PublicIP(ip));
        Check(ClientTools.PrivateIP("172.31.0.1") && !ClientTools.PrivateIP("172.32.0.1"));
        const string address = "9.9.9.9";
        Check(ClientTools.Region(address, address, true, "Город", "Город", "Страна") == "Город, Страна");
        foreach (var row in new[] { new[] { "8.8.8.8", "OK" }, new[] { address, "x\nfake" },
                                    new[] { address, "\u202eabc" } })
        {
            try
            {
                ClientTools.Region(address, row[0], true, row[1], "", "Test");
                throw new Exception();
            }
            catch (InvalidDataException)
            {
            }
        }
        Check(ClientTools.RouteLine("Demo", 3, 2) == "Demo · соединений 3, с ответом 2");
        Check(ClientTools.PlanValid("lab.example.org", "10.3.0.1", "10.3.0.2", "test.example.org", "52123"));
        Check(!ClientTools.PlanValid("", "10.3.0.1", "10.3.0.1", "", ""));
        Check(!ClientTools.PlanValid("", "", "", "server/path", "70000"));
        Check(ClientTools.Matches("тест", false, false, "ТЕСТ") &&
              !ClientTools.Matches("тест", true, false, "ТЕСТ"));
        Check(ClientTools.AccountDigest("test", "local", "example") == "cf372de0adf6162e2bbf487c08e5035a");
        var v4 = new Site { Manual = true, V4Key = "test" };
        Check(v4.Enrolled && !v4.Stored().Enrolled && v4.Stored().V4Key == null);
        v4.Manual=false; Check(v4.Stored().V4Key == "test" && !v4.Stored().ExplicitNDW2);
        var ndw2 = new Site { User = "test", Realm = "office", Digest = "test", ExplicitNDW2 = true };
        Check(ndw2.Stored().ExplicitNDW2 && ndw2.Stored().Enrolled && ndw2.Stored().Realm == "office");
        ndw2.Manual = true;
        Check(ndw2.Stored().ExplicitNDW2 && !ndw2.Stored().Enrolled &&
              ndw2.Stored().Digest == null && ndw2.Stored().Realm == null);
        Check(!new Site().Stored().ExplicitNDW2);
        var site = new Site { Manual = true,   Token = "fake",           Realm = "local",
                              Digest = "test", Management = "dedicated", Pin = "pin" };
        var stored = site.Stored();
        Check(site.Enrolled && !stored.Enrolled && stored.Token == null && stored.Realm == null &&
              stored.Digest == null);
        Check(stored.Managed && stored.Management == "dedicated" && stored.Pin == "pin");
        site.Manual = false;
        Check(site.Stored().Enrolled);
        site.LocalMode = true;
        Check(!site.Managed);
        site.Draft = true;
        Check(!site.Enrolled);
        var old = new Site { Router="10.77.1.2",Management="saved",Amnezia="old-awg",Pin="pin",Model="Lab",Digest="demo",ExplicitNDW2=true };
        var pilot=old.WithHub("hub-client","10.176.201.2",true);
        Check(pilot!=null && pilot.ActiveConfig=="hub-client" && pilot.Destination=="10.176.201.2");
        Check(pilot.ReadOptions(false).ContainsKey("Standby") && old.ReadOptions(false)==null);
        var reserve=pilot.TryRoute(pilot.Route);
        Check(reserve.Managed && reserve.ActiveConfig=="saved" && !reserve.HubActive && pilot.HubActive);
        Check(pilot.Stored().ExplicitNDW2 && pilot.Stored().Amnezia=="old-awg" && pilot.Stored().Digest==old.Digest);
        Check(old.HubClient==null && old.Management=="saved" && !pilot.TryRoute(1).PreferHub);
        old.Manual=true;
        Check(old.WithHub("example","10.176.201.2",true)==null);
        Console.WriteLine("OK · C# address checks, route, region, plans, filter, login and session cleanup");
    }
}
