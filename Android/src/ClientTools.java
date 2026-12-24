package local.domset.monitor;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.*;

final class ClientTools {
    static String fileLabel(String value) {
        if (value == null)
            return "Профиль VPN";
        String label = value.substring(1 + Math.max(value.lastIndexOf('/'), value.lastIndexOf('\\')))
            .replaceAll("[\\p{Cc}\\p{Cf}\\p{Zl}\\p{Zp}]", "").trim();
        if (label.isEmpty())
            return "Профиль VPN";
        return label.length() <= 80 ? label : label.substring(0, 60) + "…" + label.substring(label.length()-16);
    }
    static final int LAN=0, VPN=1, AWG=2;
    static final String[] ROUTES={"Локально","VPN управления","AmneziaWG"};
    static int route(boolean local,boolean awg) { return local ? LAN : awg ? AWG : VPN; }
    static int backupSlot(int path,boolean preferHub,boolean legacy,boolean auto) {
        if(!auto || path==LAN) return -1;
        if(preferHub)return path;
        return legacy ? (path==VPN?AWG:VPN) : -1;
    }
    static String configKey(int route) {return route==AWG ? "Amnezia" : "Management";}
    static String addressKey(int route) {return route==LAN ? "LocalIP" : route==AWG ? "AmneziaRouter" : "Router";}
    static boolean accepts(String pin,String model,String nextPin,String nextModel) {
        return !pin.isEmpty() && pin.equals(nextPin) && !nextModel.trim().isEmpty() && (model.isEmpty() || model.equals(nextModel));
    }
    static boolean canReuse(String username,String previous,boolean explicit,boolean priorChoice,
                            String v4,String digest,String realm) {
        return !username.isEmpty() && username.equals(previous) && explicit==priorChoice &&
            (v4.isEmpty() ? !digest.isEmpty() && !realm.isEmpty() : !explicit);
    }
    static String profileIssue(boolean local, String config, String lan) {
        if (!local && config.trim().isEmpty())
            return "Сначала выберите служебный файл .conf для VPN управления.";
        if (local && !privateIP(lan))
            return "Укажите локальный IPv4 панели для просмотра.";
        return "";
    }
    static void clearLogin(java.util.function.Consumer<String> remove) {
        for (String key : new String[] {"Token", "Realm", "Digest", "V4Key"}) remove.accept(key);
    }
    static boolean planValid(String host, String router, String client, String endpoint, String port) {
        return (host.isEmpty()
                   || host.length() <= 253 && host.matches("[a-z0-9-]+(?:\\.[a-z0-9-]+)*\\.[a-z]{2,63}"))
            && (router.isEmpty() || privateIP(router))
            && (client.isEmpty() || privateIP(client) && !client.equals(router))
            && (endpoint.isEmpty() || publicIP(endpoint)
                || endpoint.length() <= 253
                    && endpoint.matches("[a-z0-9-]+(?:\\.[a-z0-9-]+)*\\.[a-z]{2,63}"))
            && (port.isEmpty() || port.matches("[1-9][0-9]{0,4}") && Integer.parseInt(port) <= 65535);
    }
    static boolean matches(String query, boolean onlyOnline, boolean active, String text) {
        return (!onlyOnline || active)
            && text.toLowerCase(Locale.ROOT).contains(query.trim().toLowerCase(Locale.ROOT));
    }
    static boolean privateIP(String value) {
        int[] a = parse(value);
        return a != null
            && (a[0] == 10 || (a[0] == 192 && a[1] == 168) || (a[0] == 172 && a[1] >= 16 && a[1] <= 31));
    }
    private static int[] parse(String value) {
        if (value == null || !value.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}"))
            return null;
        int[] out = new int[4];
        int n = 0;
        for (String s : value.split("\\.")) {
            int v = Integer.parseInt(s);
            if (v > 255 || !Integer.toString(v).equals(s))
                return null;
            out[n++] = v;
        }
        return out;
    }
    static boolean publicIP(String value) {
        int[] o = parse(value);
        if (o == null || privateIP(value))
            return false;
        int a = o[0], b = o[1], c = o[2];
        if (a == 0 || a >= 224 || a == 127 || (a == 169 && b == 254))
            return false;
        if (a == 192 && ((b == 0 && (c == 0 || c == 2)) || (b == 88 && c == 99)))
            return false;
        if (a == 100 && b >= 64 && b <= 127)
            return false;
        if (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
            return false;
        return !(a == 203 && b == 0 && c == 113);
    }
    // Required by the router's legacy challenge protocol. Stored as a credential.
    static String accountDigest(String user, String realm, String password)
        throws GeneralSecurityException {
        MessageDigest md = MessageDigest.getInstance("MD5");
        md.update((user + ":" + realm + ":").getBytes(StandardCharsets.UTF_8));
        byte[] raw = password.getBytes(StandardCharsets.UTF_8);
        try {
            StringBuilder hex = new StringBuilder();
            for (byte b : md.digest(raw)) hex.append(String.format(Locale.ROOT, "%02x", b & 255));
            return hex.toString();
        } finally {
            Arrays.fill(raw, (byte) 0);
        }
    }
    static String region(String ip, String reply, boolean ok, String city, String area, String country)
        throws IOException {
        if (!ok || !publicIP(ip) || !ip.equals(reply) || country.trim().isEmpty())
            throw new IOException();
        Set<String> names = new LinkedHashSet<>();
        for (String item : new String[] {city, area, country}) {
            if (item.length() > 100 || item.matches("(?s).*[\\p{Cc}\\p{Cf}].*"))
                throw new IOException();
            if (!item.isEmpty())
                names.add(item);
        }
        return String.join(", ", names);
    }
    static String routeLine(String title, int count, int replies) {
        return title + " · соединений " + count + ", с ответом " + replies;
    }
}
