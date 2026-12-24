package local.domset.monitor;

import java.io.IOException;
import java.util.*;

public final class ClientCheck {
    static void check(boolean value) {
        if (!value)
            throw new AssertionError();
    }
    static void mapChecks() {
        // Five paths, the first is slow. An error on path 2 must free a slot immediately.
        check(SiteMap.columns(384,1f)==2 && SiteMap.columns(384,1.4f)==1);
        check(SiteMap.columns(320,1.25f)==1 && SiteMap.columns(780,1.0f)==4);
        for(int width=320;width<=1024;width++) for(float scale:new float[]{1f,1.2f,1.5f,2f}) {
            int n=SiteMap.columns(width,scale);
            check(n==1 || (width-32)/scale/n>=140);
        }
        check(SiteMap.ratio(3,3).equals("3 из 3") && SiteMap.internet(null).equals("Нет данных"));
        check(SiteMap.internet("Интернет · проверка не пройдена").equals("Проверка не пройдена"));
        check(SiteMap.uptime(0).equals("—") && SiteMap.uptime(90000).equals("1 д 1 ч"));
        System.out.println("OK · Android 41 card widths, large fonts, connection results and uptime");
        check(SiteMap.HISTORY_LIMIT==50);
        check(SiteMap.outcome(true, 2, false).contains("после повтора"));
        check(!SiteMap.outcome(false, 2, true).contains("восстановлена"));
        check(SiteMap.recovered(true,true,false,true));
        check(!SiteMap.recovered(true,false,false,true));
        check(!SiteMap.recovered(true,true,true,true));
        check(!SiteMap.recovered(false,true,false,true));
        System.out.println("OK · Android availability and same-path recovery");
        List<String> five = Arrays.asList("slow", "error", "third", "fourth", "last");
        ReadQueue<String> jobs = new ReadQueue<>(five, name -> name);
        check(jobs.total == 5 && jobs.take().equals("slow") && jobs.take().equals("error")
            && jobs.take().equals("third") && jobs.take() == null && jobs.pending("last"));
        check(jobs.finish("error") && !jobs.finish("error") && jobs.take().equals("fourth"));
        check(jobs.finish("fourth") && jobs.take().equals("last") && jobs.pending("slow"));
        check(jobs.finish("third") && jobs.finish("last") && jobs.finish("slow")
            && jobs.completed == 5 && !jobs.pending("slow") && jobs.take() == null);
        check(SiteMap.progress(jobs.completed, jobs.total).equals("Проверено 5 из 5"));
        jobs = new ReadQueue<>(five, name -> name.equals("error") ? "slow" : name);
        check(jobs.take().equals("slow") && jobs.take().equals("third") && jobs.take().equals("fourth"));
        check(jobs.finish("slow") && jobs.take().equals("error"));
        jobs.stop();
        check(jobs.take() == null && !jobs.finish("error") && !jobs.pending("last") && jobs.completed == 1);

        SiteMap map = new SiteMap();
        check(!map.add(SiteMap.state(false, true, true, true, false), 2, 3, 5, 7));
        check(map.add(SiteMap.state(false, true, true, true, true), 1, 2, 1, 4));
        check(map.add(SiteMap.state(false, true, true, false, false), 100, 100, 100, 100));
        check(map.add(SiteMap.state(false, false, false, false, false), 0, 0, 0, 0));
        check(!map.add(SiteMap.state(true, false, false, false, false), 0, 0, 0, 0));
        check(map.checked == 3 && map.online == 2 && map.attention == 3 && map.logins == 1
            && map.drafts == 1 && map.total == 5 && map.vpnUp == 3 && map.vpnTotal == 5
            && map.devicesUp == 6 && map.devicesTotal == 11);
        check(map.summary().equals("На связи 2 из 3  ·  Требуют внимания 3  ·  Планы 1\n"
            + "VPN на связи 3 из 5  ·  Устройства в сети 6 из 11"));
        check(!map.add(SiteMap.state(false, true, false, true, true), 9, 9, 9, 9)
            && map.checked == 3 && map.vpnUp == 3 && map.devicesUp == 6 && map.attention == 3);
        System.out.println("OK · Java map, five targets, bounded reads, shared path, cancellation and stale data");
    }
    static void loginChecks() {
        ProfileDraft d = new ProfileDraft(false,false,"192.168.1.1","vpn-old","10.77.1.2","","","pin");
        check(d.route==1 && d.issue().isEmpty() && d.config[d.route].equals("vpn-old"));
        check(!d.confirm(d.generation,"other",10));
        check(d.confirm(d.generation,"pin",10)&&d.valid(300009)&&!d.valid(300010));
        int pending=d.generation;
        d.select(2);
        check(!d.confirm(pending,"pin",12)&&!d.valid(13)&&!d.issue().isEmpty());
        check(!d.stage(2,"wrong","lab","10.77.9.2",false));
        check(!d.stage(1,"wrong","lab","10.77.9.2",true));
        check(d.stage(2,"awg","lab","10.77.9.2",true)&&d.issue().isEmpty());
        check(d.config[1].equals("vpn-old") && d.address[1].equals("10.77.1.2"));
        d.preferManagementIfMissing(true);check(d.route==2);
        d.preferManagementIfMissing(false);check(d.route==1 && d.config[2].equals("awg"));
        d.select(2);
        check(d.confirm(d.generation,"pin",121));
        d.select(0);
        check(!d.valid(122)&&d.issue().isEmpty()&&d.config[d.route].isEmpty());
        d.address[0]="8.8.8.8"; check(!d.issue().isEmpty());
        d.select(1); check(d.config[d.route].equals("vpn-old") && d.config[2].equals("awg"));
        check(!ClientTools.accepts("pin","lab","other","lab"));
        check(!ClientTools.accepts("pin","lab","pin","other"));
        check(ClientTools.accepts("pin","lab","pin","lab"));
        check(ClientTools.canReuse("u","u",true,true,"","digest","realm"));
        check(!ClientTools.canReuse("u","u",false,true,"","digest","realm"));
        check(!ClientTools.canReuse("u","u",true,true,"v4","",""));
        check(ClientTools.canReuse("u","u",false,false,"v4","",""));
        check(!ClientTools.canReuse("u","u2",false,false,"v4","",""));
        check(ClientTools.configKey(ClientTools.AWG).equals("Amnezia"));
        check(ClientTools.addressKey(ClientTools.AWG).equals("AmneziaRouter"));
        System.out.println("OK · Android 42 → 43, separate VPN / AWG, LAN, expired and cancelled probe, changed protocol, pin and model");
    }
    public static void main(String[] args) throws Exception {
        loginChecks();
        mapChecks();
        check(ClientTools.fileLabel("private/path/test\u202e.conf\n").equals("test.conf"));
        check(!ClientTools.profileIssue(false, " ", "10.0.0.1").isEmpty());
        check(ClientTools.profileIssue(false, "profile", "").isEmpty());
        check(!ClientTools.profileIssue(true, "", "1.1.1.1").isEmpty());
        check(ClientTools.profileIssue(true, "", "10.0.0.1").isEmpty());
        for (String invalid :
            new String[] {"", "127.0.0.1", "169.254.1.1", "203.0.113.1", "0.1.2.3", "224.2.3.4",
                "192.168.10.2", "100.64.0.1", "9.9.9.9?x", "server.example.org", "8.08.8.8", "::1"})
            check(!ClientTools.publicIP(invalid));
        check(ClientTools.privateIP("172.31.0.1") && !ClientTools.privateIP("172.32.0.1"));
        String ip = "9.9.9.9";
        check("Город, Страна".equals(ClientTools.region(ip, ip, true, "Город", "Город", "Страна")));
        for (String[] row : new String[][] {{"8.8.8.8", "OK"}, {ip, "x\nfake"}, {ip, "\u202eabc"}}) {
            try {
                ClientTools.region(ip, row[0], true, row[1], "", "Test");
                throw new AssertionError();
            } catch (IOException expected) {
            }
        }
        check(ClientTools.routeLine("Demo", 3, 2).equals("Demo · соединений 3, с ответом 2"));
        check(
            ClientTools.planValid("lab.example.org", "10.3.0.1", "10.3.0.2", "test.example.org", "52123"));
        check(!ClientTools.planValid("", "10.3.0.1", "10.3.0.1", "", ""));
        check(!ClientTools.planValid("", "", "", "server/path", "70000"));
        check(ClientTools.matches("тест", false, false, "ТЕСТ")
            && !ClientTools.matches("тест", true, false, "ТЕСТ"));
        check(ClientTools.accountDigest("test", "local", "example")
                .equals("cf372de0adf6162e2bbf487c08e5035a"));
        Set<String> s = new HashSet<>(Arrays.asList("Digest", "Realm", "Token", "V4Key", "Management", "Pin"));
        ClientTools.clearLogin(s::remove);
        check(s.size() == 2 && s.contains("Management") && s.contains("Pin"));
        check(ClientTools.backupSlot(ClientTools.VPN,true,false,true)==ClientTools.VPN);
        check(ClientTools.backupSlot(ClientTools.AWG,true,false,true)==ClientTools.AWG);
        check(ClientTools.backupSlot(ClientTools.VPN,false,true,true)==ClientTools.AWG);
        check(ClientTools.backupSlot(ClientTools.LAN,true,true,true)==-1);
        check(ClientTools.backupSlot(ClientTools.VPN,true,true,false)==-1);
        check(ClientTools.backupSlot(ClientTools.VPN,false,false,true)==-1);
        System.out.println(
            "OK · Java address checks, route, region, plans, filter, login and session cleanup");
    }
}
