package local.domset.monitor;
public final class PinCheck {
    public static void main(String[] args) throws Exception {
        if (!Pin.valid("01234") || Pin.valid("1234") || Pin.valid("123456") || Pin.valid("x1234")
            || Pin.valid("１2345"))
            throw new AssertionError();
        byte[] salt = new byte[32];
        new java.security.SecureRandom().nextBytes(salt);
        byte[] proof = Pin.derive("01234", salt);
        if (!Pin.verify("01234", salt, proof) || Pin.verify("12345", salt, proof))
            throw new AssertionError();
        if (Pin.delay(4) > 0 || Pin.delay(5) != 30000 || Pin.delay(6) != 60000 || Pin.delay(20) != 3600000)
            throw new AssertionError();
        System.out.println("OK · Java PIN / retries");
    }
}
