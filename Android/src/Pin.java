package local.domset.monitor;

import java.security.*;
import java.util.Arrays;
import javax.crypto.*;
import javax.crypto.spec.*;

final class Pin {
    static boolean valid(String pin) {
        return pin != null && pin.matches("[0-9]{5}");
    }
    static byte[] derive(String value, byte[] salt) throws GeneralSecurityException {
        if (!valid(value) || salt.length != 32)
            throw new GeneralSecurityException();
        PBEKeySpec p = new PBEKeySpec(value.toCharArray(), salt, 300000, 256);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(p).getEncoded();
        } finally {
            p.clearPassword();
        }
    }
    static boolean verify(String value, byte[] salt, byte[] proof) throws GeneralSecurityException {
        byte[] bytes = derive(value, salt);
        try {
            return MessageDigest.isEqual(bytes, proof);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }
    static long delay(int fails) {
        return fails < 5 ? 0 : Math.min(3600L, 30L << Math.min(15, fails - 5)) * 1000;
    }
}
