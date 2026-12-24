package local.domset.monitor;

import android.content.*;
import android.security.keystore.*;
import android.util.Base64;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.Arrays;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import org.json.*;

final class Vault {
    final SharedPreferences store;
    static final String LOCAL = "domset.device.v1", BIO = "domset.biometry.v1";
    Vault(Context context) {
        store = context.getSharedPreferences("private", Context.MODE_PRIVATE);
    }
    static String encode(byte[] bytes) {
        return Base64.encodeToString(bytes, Base64.NO_WRAP);
    }
    static byte[] decode(String text) {
        return Base64.decode(text, Base64.NO_WRAP);
    }
    static byte[] random() {
        byte[] x = new byte[32];
        new SecureRandom().nextBytes(x);
        return x;
    }
    static KeyStore keys() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        return ks;
    }
    SecretKey key(String alias, boolean create) throws Exception {
        KeyStore ks = keys();
        if (ks.containsAlias(alias))
            return (SecretKey) ks.getKey(alias, null);
        if (!create)
            throw new GeneralSecurityException();
        KeyGenerator kg = KeyGenerator.getInstance("AES", "AndroidKeyStore");
        KeyGenParameterSpec.Builder spec =
            new KeyGenParameterSpec
                .Builder(alias, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setKeySize(256)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE);
        if (alias.equals(BIO))
            spec.setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                .setInvalidatedByBiometricEnrollment(true);
        kg.init(spec.build());
        return kg.generateKey();
    }
    static Cipher cipher() {
        try {
            return Cipher.getInstance("AES/GCM/NoPadding");
        } catch (Exception e) {
            throw new IllegalStateException();
        }
    }
    void put(String name, String text) throws Exception {
        Cipher c = cipher();
        c.init(Cipher.ENCRYPT_MODE, key(LOCAL, true));
        c.updateAAD(name.getBytes(StandardCharsets.UTF_8));
        String data = encode(c.getIV()) + "." + encode(c.doFinal(text.getBytes(StandardCharsets.UTF_8)));
        if (!store.edit().putString(name, data).commit())
            throw new GeneralSecurityException();
    }
    String get(String name) throws Exception {
        String[] parts = store.getString(name, "").split("\\.");
        Cipher c = cipher();
        c.init(Cipher.DECRYPT_MODE, key(LOCAL, false), new GCMParameterSpec(128, decode(parts[0])));
        c.updateAAD(name.getBytes(StandardCharsets.UTF_8));
        return new String(c.doFinal(decode(parts[1])), StandardCharsets.UTF_8);
    }
    boolean first() {
        return !store.contains("gate") && !store.contains("sites");
    }
    boolean enabled() {
        return store.contains("bio");
    }
    JSONArray sites() throws Exception {
        return store.contains("sites") ? new JSONArray(get("sites")) : new JSONArray();
    }
    void disable() throws Exception {
        if (!store.edit().remove("bio").commit())
            throw new GeneralSecurityException();
        KeyStore ks = keys();
        if (ks.containsAlias(BIO)) ks.deleteEntry(BIO);
    }
    synchronized String unlock(String old, String value, boolean change) throws Exception {
        if (!first()) {
            JSONObject g = new JSONObject(get("gate"));
            long time = System.currentTimeMillis(), until = g.getLong("until");
            if (time < until)
                return "Повторите через " + ((until - time + 999) / 1000) + " с.";
            boolean ok =
                Pin.verify(change ? old : value, decode(g.getString("salt")), decode(g.getString("proof")));
            int n = ok ? 0 : Math.min(20, g.getInt("fails") + 1);
            g.put("fails", n).put("until", ok ? 0 : time + Pin.delay(n));
            put("gate", g.toString());
            if (!ok)
                return n >= 5 ? "Слишком много попыток. Подождите." : "Неверный PIN.";
            if (!change)
                return "";
        }
        byte[] salt = random();
        if (enabled())
            disable();
        put("gate",
            new JSONObject()
                .put("salt", encode(salt))
                .put("proof", encode(Pin.derive(value, salt)))
                .put("marker", encode(random()))
                .put("fails", 0)
                .put("until", 0)
                .toString());
        return "";
    }
    Cipher begin(boolean enroll) throws Exception {
        Cipher c = cipher();
        if (enroll) {
            disable();
            c.init(Cipher.ENCRYPT_MODE, key(BIO, true));
        } else
            c.init(Cipher.DECRYPT_MODE, key(BIO, false),
                new GCMParameterSpec(128, decode(new JSONObject(get("bio")).getString("iv"))));
        return c;
    }
    void complete(boolean enroll, Cipher c) throws Exception {
        byte[] marker = decode(new JSONObject(get("gate")).getString("marker"));
        if (enroll) {
            put("bio",
                new JSONObject()
                    .put("iv", encode(c.getIV()))
                    .put("data", encode(c.doFinal(marker)))
                    .toString());
        } else if (!MessageDigest.isEqual(
                       marker, c.doFinal(decode(new JSONObject(get("bio")).getString("data"))))) {
            throw new GeneralSecurityException();
        }
    }
}
