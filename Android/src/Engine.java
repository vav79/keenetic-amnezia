package local.domset.monitor;

import java.io.*;
import java.util.concurrent.*;
import java.nio.*;
import java.nio.charset.*;
import java.util.Arrays;
import android.content.Context;
import android.net.Uri;
import android.os.CancellationSignal;
import android.util.Base64;
import org.json.*;

final class Engine {
    static String region(String ip) throws Exception {
        if (!ClientTools.publicIP(ip))
            throw new IOException();
        java.net.URL url =
            new java.net.URL("https://ipwho.is/" + ip + "?lang=ru&fields=ip,success,country,region,city");
        javax.net.ssl.HttpsURLConnection c = (javax.net.ssl.HttpsURLConnection) url.openConnection();
        c.setInstanceFollowRedirects(false);
        c.setUseCaches(false);
        c.setConnectTimeout(6000);
        c.setReadTimeout(6000);
        try {
            if (c.getResponseCode() != 200 || c.getContentLengthLong() > 16384)
                throw new IOException();
            try (InputStream input = c.getInputStream()) {
                JSONObject r = new JSONObject(new String(limited(input, 16384), StandardCharsets.UTF_8));
                return ClientTools.region(ip, r.getString("ip"), r.getBoolean("success"),
                    r.optString("city"), r.optString("region"), r.getString("country"));
            }
        } finally {
            c.disconnect();
        }
    }
    static JSONObject fields(Object... fields) {
        JSONObject q = new JSONObject();
        try {
            for (int i = 0; i < fields.length; i += 2) q.put((String) fields[i], fields[i + 1]);
        } catch (JSONException e) {
            throw new IllegalArgumentException();
        }
        return q;
    }
    static String fileLabel(Context context, Uri uri) {
        String column = android.provider.OpenableColumns.DISPLAY_NAME;
        try (android.database.Cursor result = context.getContentResolver().query(
                 uri, new String[]{column}, null, null, null)) {
            if (result != null && result.moveToFirst())
                return ClientTools.fileLabel(result.getString(result.getColumnIndexOrThrow(column)));
        } catch (RuntimeException ignored) {
            // Some document providers do not supply a display name.
        }
        return "Профиль VPN";
    }
    static String file(Context context, Uri uri) throws Exception {
        if (!"content".equals(uri.getScheme()))
            throw new IOException();
        try (InputStream in = context.getContentResolver().openInputStream(uri)) {
            byte[] data = limited(in, 524288);
            try {
                return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(data)).toString();
            } catch (CharacterCodingException e) {
                return "vpn://"
                    + Base64.encodeToString(data, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
            }
        }
    }
    static byte[] limited(InputStream in, int max) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] part = new byte[8192];
        int n;
        while ((n = in.read(part)) != -1) {
            if (out.size() + n > max)
                throw new IOException();
            out.write(part, 0, n);
        }
        return out.toByteArray();
    }
    static JSONObject call(Context ctx, JSONObject site, String op, JSONObject fields) {
        return call(ctx, site, op, fields, null);
    }
    private static final String[] SITE_FIELDS = {"Host", "Router", "Token", "Pin", "Model",
        "Management", "User", "Realm", "Digest", "V4Key"};
    static int route(JSONObject s) {
        return ClientTools.route(s.optBoolean("LocalMode"),s.optBoolean("UseAmnezia"));
    }
    static boolean hub(JSONObject s) {return s.optBoolean("PreferHub") && !s.optBoolean("LocalMode");}
    static String baseConfig(JSONObject s) {
        return route(s)==ClientTools.LAN ? "" : s.optString(ClientTools.configKey(route(s)));
    }
    static String path(JSONObject s) {return hub(s)?"DomSet Hub":ClientTools.ROUTES[route(s)];}
    static String config(JSONObject s) {
        if(hub(s))return s.optString("HubClient");
        int route=route(s);
        return route==ClientTools.LAN ? "" : s.optString(ClientTools.configKey(route));
    }
    static String address(JSONObject s) {return hub(s)?s.optString("HubAddress"):s.optString(ClientTools.addressKey(route(s)));}
    // Only the fields used for the read cross threads. Cache and UI state stay with the Activity.
    static JSONObject readInput(JSONObject site) {
        try {
            return new JSONObject(site, SITE_FIELDS)
                .put("Management",config(site)).put("Router",address(site))
                .put("ExplicitNDW2", site.optBoolean("ExplicitNDW2")).put("Pulse",site.optJSONObject("Pulse")).put("CounterState",site.optString("CounterState")).put("LocalMode", site.optBoolean("LocalMode"))
                .put("LocalIP", site.optString("LocalIP"));
        } catch (JSONException e) {
            throw new IllegalArgumentException(e);
        }
    }
    static JSONObject call(Context ctx, JSONObject site, String op, JSONObject fields, CancellationSignal cancel) {
        Process process = null;
        long started = android.os.SystemClock.elapsedRealtime();
        try {
            if (cancel != null) {
                if (!"read".equals(op))
                    throw new IllegalArgumentException();
                cancel.throwIfCanceled();
            }
            JSONObject q = new JSONObject(fields.toString()).put("Op", op);
            if (site != null) {
                for (String k : SITE_FIELDS)
                    q.put(k, site.optString(k, ""));
                q.put("Management",config(site)).put("Router",address(site));
                if (site.optBoolean("ExplicitNDW2")) q.put("ExplicitNDW2",true);
                if ("read".equals(op) || "control".equals(op))
                    q.put("PreviousCounters", site.optString("CounterState"));
                if (("read".equals(op)||"control".equals(op)) && site.optJSONObject("Pulse")!=null)
                    q.put("PreviousPulse",site.optJSONObject("Pulse").optString("Memory"));
                if (!site.optBoolean("LocalMode") && !"probePanel".equals(op) && !"trafficSummary".equals(op) && !"read".equals(op) && !"probeAccount".equals(op)
                    && !"route".equals(op) && !"securityAudit".equals(op) && !"applySecurity".equals(op)) {
                    q.put("AccessRecords", site.optJSONObject("AccessRecords"));
                    JSONArray ips = new JSONArray();
                    try {
                        java.util.Enumeration<java.net.NetworkInterface> all = java.net.NetworkInterface.getNetworkInterfaces();
                        while (all != null && all.hasMoreElements()) {
                            java.util.Enumeration<java.net.InetAddress> addresses = all.nextElement().getInetAddresses();
                            while (addresses.hasMoreElements()) {
                                java.net.InetAddress ip = addresses.nextElement();
                                if (ip instanceof java.net.Inet4Address && !ip.isLoopbackAddress())
                                    ips.put(ip.getHostAddress());
                            }
                        }
                    } catch (java.net.SocketException | SecurityException ignored) {
                        ips = new JSONArray();
                    }
                    q.put("DeviceIPs", ips);
                }
                if (site.optBoolean("LocalMode")) {
                    if (!op.equals("read") && !op.equals("control") && !op.equals("probeAccount") && !op.equals("probePanel") && !op.equals("securityAudit"))
                        return fields("Error", "Через локальную сеть доступен только просмотр.");
                    q.put("Router", site.optString("LocalIP")).put("Management", "").put("PrivateRead", true);
                }
            }
            File helper = new File(ctx.getApplicationInfo().nativeLibraryDir, "libdomset.so");
            ProcessBuilder pb = new ProcessBuilder(helper.getAbsolutePath(), "--control");
            pb.redirectError(ProcessBuilder.Redirect.to(new File("/dev/null")));
            pb.environment().put("GOTRACEBACK", "none");
            process = pb.start();
            if (cancel != null) {
                cancel.setOnCancelListener(process::destroy);
                cancel.throwIfCanceled();
            }
            byte[] buf = q.toString().getBytes(StandardCharsets.UTF_8);
            try (OutputStream out = process.getOutputStream()) {
                out.write(buf);
            } finally {
                Arrays.fill(buf, (byte) 0);
            }
            byte[] reply = limited(process.getInputStream(), 8000000);
            if (!process.waitFor(4, TimeUnit.SECONDS) || process.exitValue() != 0)
                throw new IOException();
            JSONObject r = new JSONObject(new String(reply, StandardCharsets.UTF_8));
            r.getString("Error");
            return r;
        } catch (Exception e) {
            if("exportPlans".equals(op)||"importPlans".equals(op))return fields("Error","Не удалось обработать файл переноса. Проверьте его размер и доступную память.");
            if("recoverVPN".equals(op)||"schedule".equals(op)||"clearSchedule".equals(op)||"assignGroup".equals(op))return fields("Error","Результат неизвестен. Перечитайте состояния. Повторных команд не было.");
            if ("applySecurity".equals(op))
                return fields("Error", "Ответ не получен. Проверьте безопасность заново перед следующей попыткой.");
            if ("blockInternet".equals(op) || "restoreInternet".equals(op))
                return fields("Error", "Результат неизвестен. Обновите устройства и сверьте правило доступа.");
            JSONObject failure=fields("Error", "Не удалось получить ответ модуля VPN. Обновите состояние объекта.");
            if (site != null && ("read".equals(op) || "control".equals(op))) {
                try {
                    failure.put("Check",fields("OK",false,"VPN",!site.optBoolean("LocalMode"),
                        "Path","Модуль опроса не ответил. Состояние соединения неизвестно.",
                        "Attempts",1,"Millis",android.os.SystemClock.elapsedRealtime()-started));
                } catch (JSONException ignored) {}
            }
            return failure;
        } finally {
            if (cancel != null)
                cancel.setOnCancelListener(null);
            if (process != null)
                process.destroy();
        }
    }
}
