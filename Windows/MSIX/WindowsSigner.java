import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.cert.X509Certificate;
import java.security.cert.CertificateFactory;
import java.util.Arrays;
import net.jsign.*;
import net.jsign.bouncycastle.cms.jcajce.JcaSignerInfoVerifierBuilder;
import net.jsign.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;

// Jsign 7.7. No key material or passwords in argv, the environment or the output.
public final class WindowsSigner {
    public static void main(String[] args) throws Exception {
        if (args.length != 2 && args.length != 3) throw new IllegalArgumentException();
        File file = new File(args[0]);
        X509Certificate expected;
        try (InputStream input = Files.newInputStream(Path.of(args[1]))) {
            expected = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(input);
        }
        expected.checkValidity();
        expected.verify(expected.getPublicKey());
        if (!expected.getSubjectX500Principal().getName().equals("CN=DomSet Windows Release") ||
            expected.getBasicConstraints() != -1 || !expected.getKeyUsage()[0] ||
            !expected.getExtendedKeyUsage().equals(java.util.List.of("1.3.6.1.5.5.7.3.3")))
            throw new SignatureException("Invalid publisher");
        if (args.length == 3) {
            var ks = KeyStore.getInstance("PKCS12");
            var password = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.US_ASCII))
                .readLine().toCharArray();
            try (InputStream pfx = Files.newInputStream(Path.of(args[2])); Signable src = Signable.of(file)) {
                ks.load(pfx, password);
                if (!expected.equals(ks.getCertificate("domset")) || !src.getSignatures().isEmpty())
                    throw new SignatureException("Unexpected key or pre-signed input");
                var key = (PrivateKey)ks.getKey("domset", password);
                new AuthenticodeSigner(ks.getCertificateChain("domset"), key)
                    .withTimestamping(false).withDigestAlgorithm(DigestAlgorithm.SHA256).sign(src);
            } finally { Arrays.fill(password,'\0'); }
        }
        try (Signable src = Signable.of(file)) {
            var list = src.getSignatures();
            if (list.size()!=1) throw new SignatureException("Expected one signature");
            var sig = list.get(0);
            var signers = sig.getSignerInfos().getSigners();
            if (signers.size()!=1) throw new SignatureException("Expected one signer");
            var signer = signers.iterator().next();
            var certs = sig.getCertificates().getMatches(signer.getSID());
            var verifier = new JcaSignerInfoVerifierBuilder(new JcaDigestCalculatorProviderBuilder().build())
                .build(expected.getPublicKey());
            if (certs.size()!=1 || !new net.jsign.bouncycastle.cert.X509CertificateHolder(
                expected.getEncoded()).equals(certs.iterator().next())
                || !signer.verify(verifier)) throw new SignatureException("Untrusted signature");
            var content = sig.getSignedContent().getContent();
            var indirect = src.createIndirectData(DigestAlgorithm.SHA256);
            if (!indirect.toASN1Primitive().equals(content))
                throw new SignatureException("Signed content did not match file");
            System.out.println("Verified SHA256 + signer: "+file.getName());
        }
    }
}
