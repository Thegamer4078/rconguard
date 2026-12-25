package net.rconguard.webhook;

import net.rconguard.audit.AuditLogger;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Outbound webhook notifications (Discord/Slack/generic JSON) for critical
 * audit events, with per-subject cooldown, per-minute cap and exponential
 * backoff on delivery failures. Best-effort: never blocks request handling.
 */
public final class OutboundNotifier {

    private final boolean enabled;
    private final String url;
    private final String format;
    private final int cooldownSeconds;
    private final int maxPerMinute;
    private final int deniedAuthThreshold;
    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .build();
    private final ScheduledExecutorService scheduler =
            Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "RconGuard-Notifier");
                t.setDaemon(true);
                return t;
            });

    private final Map<String, Long> lastSent = new ConcurrentHashMap<>();
    private final AtomicInteger sentThisMinute = new AtomicInteger();
    private final AtomicLong minuteWindowStart = new AtomicLong(System.currentTimeMillis());
    private final AtomicInteger deniedAuthRecent = new AtomicInteger();
    private final AtomicLong deniedAuthWindowStart = new AtomicLong(System.currentTimeMillis());
    private final AtomicInteger backoffAttempts = new AtomicInteger();

    public OutboundNotifier(boolean enabled, String url, String format,
                            int cooldownSeconds, int maxPerMinute, int deniedAuthThreshold) {
        this.enabled = enabled && url != null && !url.isBlank();
        this.url = url == null ? "" : url;
        this.format = format == null ? "generic" : format;
        this.cooldownSeconds = Math.max(1, cooldownSeconds);
        this.maxPerMinute = Math.max(1, maxPerMinute);
        this.deniedAuthThreshold = Math.max(1, deniedAuthThreshold);
    }

    /**
     * Called for every DENIED_* / ERROR audit event. Decides internally
     * whether the event is worth a notification.
     *
     * @param decision audit decision (AuditLogger constants)
     * @param subject  actor/source involved (ip or key id)
     * @param detail   short human-readable description (already redacted)
     */
    public void onAuditEvent(String decision, String subject, String detail) {
        if (!enabled) {
            return;
        }
        long now = System.currentTimeMillis();

        // rolling minute window for the global cap
        if (now - minuteWindowStart.get() > 60_000) {
            minuteWindowStart.set(now);
            sentThisMinute.set(0);
        }
        if (sentThisMinute.get() >= maxPerMinute) {
            return;
        }

        boolean notify;
        if (AuditLogger.DENIED_AUTH.equals(decision)) {
            // brute-force signal: only after N auth denials in the window
            if (now - deniedAuthWindowStart.get() > 60_000) {
                deniedAuthWindowStart.set(now);
                deniedAuthRecent.set(0);
            }
            notify = deniedAuthRecent.incrementAndGet() >= deniedAuthThreshold;
        } else {
            notify = isCritical(decision);
        }
        if (!notify) {
            return;
        }

        String key = decision + "|" + subject;
        Long last = lastSent.get(key);
        if (last != null && now - last < cooldownSeconds * 1000L) {
            return; // anti-spam cooldown
        }
        lastSent.put(key, now);
        if (lastSent.size() > 1024) {
            lastSent.values().removeIf(t -> now - t > cooldownSeconds * 1000L * 4);
        }

        int attempt = backoffAttempts.get();
        long delayMs = Math.min(30_000, (1L << attempt) * 500L);
        scheduler.schedule(() -> send(decision, subject, detail), delayMs, TimeUnit.MILLISECONDS);
    }

    private void send(String decision, String subject, String detail) {
        String text = "[RconGuard] " + decision + " — " + detail + " (" + subject + ")";
        String body = switch (format.toLowerCase()) {
            case "discord" -> "{\"content\": " + jsonQuote(text) + "}";
            case "slack" -> "{\"text\": " + jsonQuote(text) + "}";
            default -> "{\"decision\": " + jsonQuote(decision)
                    + ", \"subject\": " + jsonQuote(subject)
                    + ", \"detail\": " + jsonQuote(detail) + "}";
        };
        HttpRequest request = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(5))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();
        http.sendAsync(request, HttpResponse.BodyHandlers.discarding())
                .whenComplete((resp, err) -> {
                    if (err != null || resp.statusCode() >= 300) {
                        backoffAttempts.updateAndGet(v -> Math.min(v + 1, 6));
                    } else {
                        backoffAttempts.set(0);
                        sentThisMinute.incrementAndGet();
                    }
                });
    }

    private static String jsonQuote(String s) {
        return "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"")
                .replace("\n", "\\n").replace("\r", "") + "\"";
    }

    public void close() {
        scheduler.shutdown();
    }

    /** Decisions worth a notification (brute-force signals handled separately). */
    private static boolean isCritical(String decision) {
        return AuditLogger.DENIED_POLICY.equals(decision)
                || AuditLogger.DENIED_IP.equals(decision)
                || AuditLogger.ERROR.equals(decision);
    }
}
