package net.rconguard.audit;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.HexFormat;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/**
 * Asynchronous, append-only JSONL audit log with daily rotation and an
 * optional SHA-256 hash chain (prev_hash/entry_hash) for tamper detection.
 *
 * <p>Every write is serialized on a single daemon thread; the chain state
 * survives restarts via the last hash of the newest log file.</p>
 */
public final class AuditLogger implements AutoCloseable {

    public static final String DENIED_AUTH = "DENIED_AUTH";
    public static final String DENIED_IP = "DENIED_IP";
    public static final String DENIED_RATE_LIMIT = "DENIED_RATE_LIMIT";
    public static final String DENIED_POLICY = "DENIED_POLICY";
    public static final String ALLOWED = "ALLOWED";
    public static final String ERROR = "ERROR";
    public static final String INFO = "INFO";

    private static final DateTimeFormatter DAY =
            DateTimeFormatter.ofPattern("yyyy-MM-dd").withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter ISO =
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);
    private static final Gson GSON = new GsonBuilder().disableHtmlEscaping().create();

    private final Path logsDir;
    private final Redactor redactor;
    private final boolean hashChain;
    private final ExecutorService writer = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "RconGuard-Audit");
        t.setDaemon(true);
        return t;
    });

    private volatile String prevHash = "";
    private Path currentFile;
    private String currentDay = "";

    public AuditLogger(Path logsDir, Redactor redactor, boolean hashChain) throws IOException {
        this.logsDir = logsDir;
        this.redactor = redactor;
        this.hashChain = hashChain;
        Files.createDirectories(logsDir);
        this.prevHash = hashChain ? findLastHash(logsDir) : "";
    }

    /** Submits an audit entry; never blocks the caller. */
    public void log(String sourceIp, String endpoint, String actor, String command,
                    String decision, String reason, Map<String, Object> extra) {
        String redactedCommand = command == null ? "" : redactor.redact(command);
        String redactedReason = reason == null ? "" : redactor.redact(reason);
        String ip = sourceIp == null ? "" : sourceIp;
        writer.execute(() -> writeEntry(ip, endpoint == null ? "" : endpoint,
                actor == null ? "" : actor, redactedCommand, decision, redactedReason, extra));
    }

    private synchronized void writeEntry(String sourceIp, String endpoint, String actor,
                                         String commandRedacted, String decision, String reason,
                                         Map<String, Object> extra) {
        try {
            String day = DAY.format(Instant.now());
            if (!day.equals(currentDay)) {
                currentDay = day;
                currentFile = logsDir.resolve("audit-" + day + ".jsonl");
            }
            JsonObject o = new JsonObject();
            o.addProperty("timestamp_utc", ISO.format(Instant.now()));
            o.addProperty("event_id", UUID.randomUUID().toString());
            o.addProperty("source_ip", sourceIp);
            o.addProperty("endpoint", endpoint);
            o.addProperty("auth_actor", actor);
            o.addProperty("command_redacted", commandRedacted);
            o.addProperty("decision", decision);
            o.addProperty("reason", reason);
            if (extra != null) {
                for (Map.Entry<String, Object> e : extra.entrySet()) {
                    o.addProperty(e.getKey(), String.valueOf(e.getValue()));
                }
            }
            String entryHash = null;
            if (hashChain) {
                o.addProperty("prev_hash", prevHash);
                entryHash = computeHash(prevHash, sourceIp, endpoint, actor,
                        commandRedacted, decision, reason);
                o.addProperty("entry_hash", entryHash);
            }
            Files.writeString(currentFile, GSON.toJson(o) + "\n",
                    StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            // Advance the chain head only after a successful write, so a
            // failed write never breaks continuity for the next entries or
            // for the chain restored after a restart.
            if (entryHash != null) {
                prevHash = entryHash;
            }
        } catch (Exception e) {
            // Last-resort stderr reporting: auditing must never fail silently.
            System.err.println("[RconGuard] audit write failed: " + e.getMessage());
        }
    }

    private static String computeHash(String prev, String ip, String endpoint, String actor,
                                      String command, String decision, String reason) {
        String canonical = prev + "|" + ip + "|" + endpoint + "|" + actor + "|"
                + command + "|" + decision + "|" + reason;
        try {
            return HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(canonical.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** Reads the newest audit file to restore the chain head after restart. */
    private static String findLastHash(Path logsDir) {
        try (var stream = Files.list(logsDir)) {
            Path newest = stream
                    .filter(p -> p.getFileName().toString().matches("audit-\\d{4}-\\d{2}-\\d{2}\\.jsonl"))
                    .max(Path::compareTo)
                    .orElse(null);
            if (newest == null) {
                return "";
            }
            var lines = Files.readAllLines(newest, StandardCharsets.UTF_8);
            for (int i = lines.size() - 1; i >= 0; i--) {
                String line = lines.get(i).trim();
                if (line.isEmpty()) {
                    continue;
                }
                JsonObject o = JsonParser.parseString(line).getAsJsonObject();
                if (o.has("entry_hash")) {
                    return o.get("entry_hash").getAsString();
                }
            }
        } catch (Exception ignored) {
            // missing/corrupt chain head: start a fresh chain
        }
        return "";
    }

    /** Path of today's audit file (for /rconguard tail). */
    public Path todayFile() {
        return logsDir.resolve("audit-" + DAY.format(Instant.now()) + ".jsonl");
    }

    @Override
    public void close() {
        writer.shutdown();
        try {
            writer.awaitTermination(5, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
