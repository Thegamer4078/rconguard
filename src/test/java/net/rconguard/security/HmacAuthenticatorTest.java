package net.rconguard.security;

import org.junit.jupiter.api.Test;

import java.util.HexFormat;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HmacAuthenticatorTest {

    private static final String SECRET = "super-secret-key-at-least-32-chars!!";
    private static final String BODY = "{\"command\": \"save-all\"}";
    private static final long NOW = 1_800_000_000_000L / 1000; // epoch seconds

    private static String sign(String secret, String ts, String nonce, String body) {
        return HexFormat.of().formatHex(
                HmacAuthenticator.hmac(secret.getBytes(), HmacAuthenticator.canonical(
                        Long.parseLong(ts), nonce, body)));
    }

    @Test
    void validSignaturePasses() {
        var auth = new HmacAuthenticator(Map.of("default", SECRET.getBytes()), 30, 10_000);
        String ts = String.valueOf(NOW);
        var r = auth.authenticate(null, ts, "nonce-1111", sign(SECRET, ts, "nonce-1111", BODY), BODY, NOW);
        assertTrue(r.ok());
        assertEquals("default", r.actor());
    }

    @Test
    void sha256PrefixAccepted() {
        var auth = new HmacAuthenticator(Map.of("default", SECRET.getBytes()), 30, 10_000);
        String ts = String.valueOf(NOW);
        var r = auth.authenticate(null, ts, "nonce-2222",
                "sha256=" + sign(SECRET, ts, "nonce-2222", BODY), BODY, NOW);
        assertTrue(r.ok());
    }

    @Test
    void tamperedBodyFails() {
        var auth = new HmacAuthenticator(Map.of("default", SECRET.getBytes()), 30, 10_000);
        String ts = String.valueOf(NOW);
        var r = auth.authenticate(null, ts, "nonce-3333", sign(SECRET, ts, "nonce-3333", BODY),
                BODY + " ", NOW);
        assertFalse(r.ok());
    }

    @Test
    void staleTimestampFails() {
        var auth = new HmacAuthenticator(Map.of("default", SECRET.getBytes()), 30, 10_000);
        String ts = String.valueOf(NOW - 120);
        var r = auth.authenticate(null, ts, "nonce-4444", sign(SECRET, ts, "nonce-4444", BODY), BODY, NOW);
        assertFalse(r.ok());
        assertTrue(r.error().contains("tolerance"));
    }

    @Test
    void replayedNonceFails() {
        var auth = new HmacAuthenticator(Map.of("default", SECRET.getBytes()), 30, 10_000);
        String ts = String.valueOf(NOW);
        String sig = sign(SECRET, ts, "nonce-5555", BODY);
        assertTrue(auth.authenticate(null, ts, "nonce-5555", sig, BODY, NOW).ok());
        var replay = auth.authenticate(null, ts, "nonce-5555", sig, BODY, NOW);
        assertFalse(replay.ok());
        assertTrue(replay.error().contains("replay"));
    }

    @Test
    void invalidSignatureDoesNotConsumeNonce() {
        var auth = new HmacAuthenticator(Map.of("default", SECRET.getBytes()), 30, 10_000);
        String ts = String.valueOf(NOW);
        // a forged signature must not burn the nonce into the replay cache...
        var forged = auth.authenticate(null, ts, "nonce-8888", "a".repeat(64), BODY, NOW);
        assertFalse(forged.ok());
        // ...otherwise an attacker could block the legitimate request as a fake replay
        var legit = auth.authenticate(null, ts, "nonce-8888",
                sign(SECRET, ts, "nonce-8888", BODY), BODY, NOW);
        assertTrue(legit.ok());
    }

    @Test
    void wrongSecretFails() {
        var auth = new HmacAuthenticator(Map.of("default", SECRET.getBytes()), 30, 10_000);
        String ts = String.valueOf(NOW);
        var r = auth.authenticate(null, ts, "nonce-6666",
                sign("another-secret-key-also-32-characters!", ts, "nonce-6666", BODY), BODY, NOW);
        assertFalse(r.ok());
    }

    @Test
    void unknownKeyIdFails() {
        var auth = new HmacAuthenticator(Map.of("default", SECRET.getBytes()), 30, 10_000);
        var r = auth.authenticate("other", String.valueOf(NOW), "nonce-7777",
                "0".repeat(64), BODY, NOW);
        assertFalse(r.ok());
        assertTrue(r.error().contains("unknown key"));
    }

    @Test
    void shortSecretRejectedAtConstruction() {
        var ex = assertThrowsBy(() -> new HmacAuthenticator(Map.of("default", "short".getBytes()), 30, 100));
        assertTrue(ex.getMessage().contains("32"));
    }

    interface ThrowingRunnable {
        void run() throws Exception;
    }

    private static IllegalArgumentException assertThrowsBy(ThrowingRunnable r) {
        try {
            r.run();
        } catch (IllegalArgumentException e) {
            return e;
        } catch (Exception e) {
            throw new AssertionError("unexpected exception", e);
        }
        throw new AssertionError("expected IllegalArgumentException");
    }
}
