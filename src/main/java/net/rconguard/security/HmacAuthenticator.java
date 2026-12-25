package net.rconguard.security;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * HMAC-SHA256 request authentication with timestamp window and nonce
 * replay cache.
 *
 * <p>Canonical signing string: {@code v1:<timestamp>:<nonce>:<sha256hex(body)>}.
 * The signature header carries hex of HMAC-SHA256(secret, canonical),
 * optionally prefixed with {@code sha256=}.</p>
 */
public final class HmacAuthenticator {

    public record Result(boolean ok, String actor, String error) {
        public static Result pass(String actor) {
            return new Result(true, actor, null);
        }

        public static Result fail(String error) {
            return new Result(false, null, error);
        }
    }

    private final Map<String, byte[]> secrets; // key id -> secret bytes
    private final long toleranceSeconds;
    private final int nonceCacheSize;
    private final ConcurrentHashMap<String, Long> seenNonces = new ConcurrentHashMap<>();
    private final AtomicLong lastSweep = new AtomicLong(0);

    public HmacAuthenticator(Map<String, byte[]> secrets, long toleranceSeconds, int nonceCacheSize) {
        if (secrets == null || secrets.isEmpty()) {
            throw new IllegalArgumentException("at least one HMAC key must be configured");
        }
        for (Map.Entry<String, byte[]> e : secrets.entrySet()) {
            if (e.getValue() == null || e.getValue().length < 32) {
                throw new IllegalArgumentException(
                        "HMAC secret for key '" + e.getKey() + "' is missing or shorter than 32 chars");
            }
        }
        this.secrets = Map.copyOf(secrets);
        this.toleranceSeconds = toleranceSeconds;
        this.nonceCacheSize = Math.max(1024, nonceCacheSize);
    }

    /**
     * @param keyId     X-Key-Id header (defaults to "default")
     * @param timestamp X-Timestamp header (unix epoch seconds)
     * @param nonce     X-Nonce header (unique per request)
     * @param signature X-Signature-256 header (hex, "sha256=" prefix optional)
     * @param body      raw request body
     * @param now       current epoch seconds
     */
    public Result authenticate(String keyId, String timestamp, String nonce,
                               String signature, String body, long now) {
        String actor = (keyId == null || keyId.isBlank()) ? "default" : keyId.trim();
        byte[] secret = secrets.get(actor);
        if (secret == null) {
            return Result.fail("unknown key id");
        }
        if (timestamp == null || nonce == null || signature == null || body == null) {
            return Result.fail("missing auth headers");
        }
        long ts;
        try {
            ts = Long.parseLong(timestamp.trim());
        } catch (NumberFormatException e) {
            return Result.fail("malformed timestamp");
        }
        if (Math.abs(now - ts) > toleranceSeconds) {
            return Result.fail("timestamp outside tolerance window");
        }
        if (nonce.length() < 8 || nonce.length() > 128) {
            return Result.fail("malformed nonce");
        }
        String sig = signature.trim().toLowerCase(Locale.ROOT);
        if (sig.startsWith("sha256=")) {
            sig = sig.substring(7);
        }
        if (!sig.matches("^[0-9a-f]{64}$")) {
            return Result.fail("malformed signature");
        }
        byte[] expected = hmac(secret, canonical(ts, nonce, body));
        byte[] provided = HexFormat.of().parseHex(sig);
        if (!MessageDigest.isEqual(expected, provided)) {
            return Result.fail("signature mismatch");
        }
        // The nonce is registered only after the signature has been verified:
        // an unauthenticated request must never consume a nonce, otherwise an
        // attacker could poison the replay cache and make a legitimate
        // in-flight request fail as a "replay".
        if (seenNonces.putIfAbsent(nonce, now) != null) {
            return Result.fail("replay detected (nonce already used)");
        }
        sweepIfNeeded(now);
        return Result.pass(actor);
    }

    /** Canonical string: v1:ts:nonce:sha256hex(body). */
    public static String canonical(long ts, String nonce, String body) {
        String bodyHash = HexFormat.of().formatHex(sha256(body.getBytes(StandardCharsets.UTF_8)));
        return "v1:" + ts + ":" + nonce + ":" + bodyHash;
    }

    public static byte[] hmac(byte[] secret, String message) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret, "HmacSHA256"));
            return mac.doFinal(message.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new IllegalStateException("HMAC unavailable", e);
        }
    }

    private static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private void sweepIfNeeded(long now) {
        long last = lastSweep.get();
        if (now - last < 60 || !lastSweep.compareAndSet(last, now)) {
            return;
        }
        seenNonces.values().removeIf(t -> now - t > Math.max(300, toleranceSeconds * 4));
        if (seenNonces.size() > nonceCacheSize) {
            long cutoff = now - toleranceSeconds;
            seenNonces.values().removeIf(t -> t < cutoff);
        }
    }
}
