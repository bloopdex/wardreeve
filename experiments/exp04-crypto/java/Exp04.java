// EXP-04 (research only): JDK signature cost, and whether the JDK ships Argon2.
import java.security.*;
import java.security.spec.*;
import java.util.*;

public class Exp04 {
    interface Op { void run() throws Exception; }
    static void bench(String name, Op f) throws Exception {
        for (int i = 0; i < 5000; i++) f.run();
        double[] d = new double[1000];
        for (int i = 0; i < d.length; i++) { long t = System.nanoTime(); f.run(); d[i] = (System.nanoTime() - t) / 1000.0; }
        Arrays.sort(d);
        System.out.printf(Locale.ROOT, "%-34s p50 %9.1f us  p95 %9.1f us%n", name, d[500], d[950]);
    }
    static void alg(String label, String sig, KeyPair kp) throws Exception {
        byte[] m = "header.payload".getBytes();
        Signature s = Signature.getInstance(sig), v = Signature.getInstance(sig);
        s.initSign(kp.getPrivate()); s.update(m); byte[] out = s.sign();
        bench(label + " sign", () -> { s.initSign(kp.getPrivate()); s.update(m); s.sign(); });
        bench(label + " verify", () -> { v.initVerify(kp.getPublic()); v.update(m); if (!v.verify(out)) throw new Error(); });
    }
    public static void main(String[] a) throws Exception {
        boolean argon = Arrays.stream(Security.getProviders()).flatMap(p -> p.getServices().stream()).anyMatch(s -> s.getAlgorithm().toLowerCase(Locale.ROOT).contains("argon2"));
        System.out.println("Argon2 in JDK providers: " + argon);
        KeyPairGenerator r = KeyPairGenerator.getInstance("RSA"); r.initialize(2048);
        alg("RS256", "SHA256withRSA", r.generateKeyPair());
        KeyPairGenerator e = KeyPairGenerator.getInstance("EC"); e.initialize(new ECGenParameterSpec("secp256r1"));
        alg("ES256", "SHA256withECDSA", e.generateKeyPair());
        alg("EdDSA", "Ed25519", KeyPairGenerator.getInstance("Ed25519").generateKeyPair());
    }
}
