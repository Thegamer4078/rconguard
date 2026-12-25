package net.rconguard.webhook;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import net.rconguard.audit.AuditLogger;
import net.rconguard.firewall.CommandPolicy;
import net.rconguard.security.CidrAllowlist;
import net.rconguard.security.HmacAuthenticator;
import net.rconguard.security.RateLimiter;
import org.bukkit.Bukkit;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.Semaphore;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Optional, lightweight internal HTTP server (com.sun.net.httpserver) that
 * exposes ONLY the configured endpoints, each protected by:
 * IP allowlist -> rate limit -> HMAC authentication -> command policy.
 *
 * <p>Bodies are size-capped; handlers run on a bounded executor with a hard
 * timeout enforced by a watchdog that closes hung exchanges; command
 * execution is scheduled on the Bukkit main thread with a bounded
 * pending-dispatch semaphore.</p>
 */
public final class WebhookServer {

    private final org.bukkit.plugin.Plugin plugin;
    private final String bindAddress;
    private final int port;
    private final Set<String> exposedEndpoints;
    private final int maxBodyBytes;
    private final long requestTimeoutMs;
    private final int workerThreads;
    private final int maxPendingDispatches;
    private final CidrAllowlist ipAllowlist;
    private final HmacAuthenticator auth;
    private final RateLimiter rateLimiter;
    private final CommandPolicy policy;
    private final AuditLogger audit;
    private final OutboundNotifier notifier;
    private final Map<String, List<String>> webhookActions;
    private final Map<String, AtomicLong> counters = new ConcurrentHashMap<>();

    private HttpServer server;
    private java.util.concurrent.ExecutorService workers;
    private ScheduledExecutorService watchdog;
    private Semaphore pendingDispatches;

    public WebhookServer(org.bukkit.plugin.Plugin plugin, String bindAddress, int port,
                         List<String> exposedEndpoints, int maxBodyBytes, long requestTimeoutMs,
                         int workerThreads, int maxPendingDispatches, CidrAllowlist ipAllowlist,
                         HmacAuthenticator auth, RateLimiter rateLimiter, CommandPolicy policy,
                         AuditLogger audit, OutboundNotifier notifier,
                         Map<String, List<String>> webhookActions) {
        this.plugin = plugin;
        this.bindAddress = bindAddress;
        this.port = port;
        this.exposedEndpoints = Set.copyOf(exposedEndpoints);
        this.maxBodyBytes = maxBodyBytes;
        this.requestTimeoutMs = requestTimeoutMs;
        this.workerThreads = workerThreads;
        this.maxPendingDispatches = maxPendingDispatches;
        this.ipAllowlist = ipAllowlist;
        this.auth = auth;
        this.rateLimiter = rateLimiter;
        this.policy = policy;
        this.audit = audit;
        this.notifier = notifier;
        this.webhookActions = Map.copyOf(webhookActions);
    }

    public synchronized void start() throws IOException {
        stop();
        pendingDispatches = new Semaphore(maxPendingDispatches);
        workers = java.util.concurrent.Executors.newFixedThreadPool(workerThreads, namedThreads());
        watchdog = java.util.concurrent.Executors.newSingleThreadScheduledExecutor(watchdogThread());
        server = HttpServer.create(new InetSocketAddress(bindAddress, port), 16);
        server.createContext("/", this::dispatch);
        server.setExecutor(workers);
        server.start();
        plugin.getLogger().info("Webhook server listening on " + bindAddress + ":" + port
                + " with endpoints " + exposedEndpoints + " (request timeout "
                + requestTimeoutMs + " ms)");
    }

    public synchronized void stop() {
        if (server != null) {
            server.stop(0);
            server = null;
        }
        if (workers != null) {
            workers.shutdown();
            try {
                workers.awaitTermination(3, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            workers = null;
        }
        if (watchdog != null) {
            watchdog.shutdownNow();
            watchdog = null;
        }
    }

    public boolean isRunning() {
        return server != null;
    }

    public Map<String, Long> counters() {
        Map<String, Long> out = new java.util.LinkedHashMap<>();
        counters.forEach((k, v) -> out.put(k, v.get()));
        return Map.copyOf(out);
    }

    private static ThreadFactory namedThreads() {
        AtomicInteger n = new AtomicInteger();
        return r -> {
            Thread t = new Thread(r, "RconGuard-Http-" + n.incrementAndGet());
            t.setDaemon(true);
            return t;
        };
    }

    private static ThreadFactory watchdogThread() {
        return r -> {
            Thread t = new Thread(r, "RconGuard-HttpWatchdog");
            t.setDaemon(true);
            return t;
        };
    }

    private void inc(String name) {
        counters.computeIfAbsent(name, k -> new AtomicLong()).incrementAndGet();
    }

    /**
     * Single completion claim for one exchange: exactly one of the response
     * path, the watchdog and the dispatch finally-block may finish the
     * request. The loser of the race must not touch the exchange again.
     */
    static boolean claimCompletion(AtomicBoolean completed) {
        return completed.compareAndSet(false, true);
    }

    /**
     * Arms the watchdog for one request: if the exchange has not been
     * completed within {@code requestTimeoutMs}, claim completion, audit the
     * timeout and close the exchange so a hung client or handler cannot pin
     * a worker thread or a connection. Best-effort and never blocking.
     */
    private ScheduledFuture<?> scheduleWatchdog(HttpExchange exchange, String ip, String path,
                                                AtomicBoolean completed) {
        ScheduledExecutorService wd = this.watchdog;
        if (wd == null) {
            return null; // server is shutting down
        }
        return wd.schedule(() -> {
            if (!claimCompletion(completed)) {
                return; // the response path won the race
            }
            inc("timeouts");
            audit.log(ip, path, "-", null, AuditLogger.ERROR,
                    "request timeout after " + requestTimeoutMs + " ms", null);
            exchange.close();
        }, requestTimeoutMs, TimeUnit.MILLISECONDS);
    }

    // ------------------------------------------------------------------ main
    // request pipeline. Every branch audits.

    private void dispatch(HttpExchange exchange) {
        String path = exchange.getRequestURI().getPath();
        String ip = exchange.getRemoteAddress().getAddress().getHostAddress();
        AtomicBoolean completed = new AtomicBoolean();
        ScheduledFuture<?> watchdogTask = scheduleWatchdog(exchange, ip, path, completed);
        try {
            if (!exposedEndpoints.contains(path)) {
                respond(exchange, completed, 404, "{\"error\": \"not found\"}");
                audit.log(ip, path, "-", null, AuditLogger.INFO, "unknown endpoint", null);
                return;
            }
            if (!"POST".equalsIgnoreCase(exchange.getRequestMethod())) {
                respond(exchange, completed, 405, "{\"error\": \"method not allowed\"}");
                audit.log(ip, path, "-", null, AuditLogger.INFO, "method not allowed", null);
                return;
            }
            if (!ipAllowlist.matches(ip)) {
                inc("denied_ip");
                audit.log(ip, path, "-", null, AuditLogger.DENIED_IP, "source ip not in allowlist", null);
                notifier.onAuditEvent(AuditLogger.DENIED_IP, ip, "IP outside allowlist");
                respond(exchange, completed, 403, "{\"error\": \"forbidden\"}");
                return;
            }
            if (!rateLimiter.allow("ip:" + ip, System.currentTimeMillis())) {
                inc("denied_rate_limit");
                audit.log(ip, path, "-", null, AuditLogger.DENIED_RATE_LIMIT, "rate limit exceeded", null);
                notifier.onAuditEvent(AuditLogger.DENIED_RATE_LIMIT, ip, "rate limit exceeded");
                respond(exchange, completed, 429, "{\"error\": \"rate limit exceeded\"}");
                return;
            }

            String body = readBody(exchange);
            if (body == null) {
                inc("denied_body");
                audit.log(ip, path, "-", null, AuditLogger.ERROR, "body too large or unreadable", null);
                respond(exchange, completed, 413, "{\"error\": \"body too large\"}");
                return;
            }

            String keyId = header(exchange, "X-Key-Id");
            String actor = keyId == null || keyId.isBlank() ? "default" : keyId.trim();
            if (!rateLimiter.allow("key:" + actor, System.currentTimeMillis())) {
                inc("denied_rate_limit");
                audit.log(ip, path, actor, null, AuditLogger.DENIED_RATE_LIMIT,
                        "key rate limit exceeded", null);
                respond(exchange, completed, 429, "{\"error\": \"rate limit exceeded\"}");
                return;
            }

            HmacAuthenticator.Result authResult = auth.authenticate(
                    keyId,
                    header(exchange, "X-Timestamp"),
                    header(exchange, "X-Nonce"),
                    header(exchange, "X-Signature-256"),
                    body,
                    System.currentTimeMillis() / 1000L);
            if (!authResult.ok()) {
                inc("denied_auth");
                audit.log(ip, path, actor, null, AuditLogger.DENIED_AUTH, authResult.error(), null);
                notifier.onAuditEvent(AuditLogger.DENIED_AUTH, actor + "@" + ip, authResult.error());
                respond(exchange, completed, 401,
                        "{\"error\": \"unauthorized: " + jsonEscape(authResult.error()) + "\"}");
                return;
            }

            JsonObject payload;
            try {
                payload = JsonParser.parseString(body).getAsJsonObject();
            } catch (Exception e) {
                inc("error");
                audit.log(ip, path, authResult.actor(), null, AuditLogger.ERROR, "malformed JSON body", null);
                respond(exchange, completed, 400, "{\"error\": \"malformed JSON\"}");
                return;
            }

            if ("/v1/command".equals(path)) {
                handleCommand(exchange, ip, authResult.actor(), payload, completed);
            } else {
                handleDispatch(exchange, ip, authResult.actor(), payload, completed);
            }
        } catch (Exception e) {
            inc("error");
            audit.log(ip, path, "-", null, AuditLogger.ERROR, "handler exception: " + e.getMessage(), null);
            try {
                respond(exchange, completed, 500, "{\"error\": \"internal error\"}");
            } catch (Exception ignored) {
                // exchange already closed
            }
        } finally {
            claimCompletion(completed);
            if (watchdogTask != null) {
                watchdogTask.cancel(false);
            }
            exchange.close();
        }
    }

    private void handleCommand(HttpExchange exchange, String ip, String actor, JsonObject payload,
                               AtomicBoolean completed) throws IOException {
        String command = payload.has("command") && !payload.get("command").isJsonNull()
                ? payload.get("command").getAsString() : null;
        boolean dryRun = payload.has("dry-run") && payload.get("dry-run").getAsBoolean();

        CommandPolicy.Decision decision = policy.evaluate(command == null ? "" : command);
        Map<String, Object> extra = Map.of("dry_run", String.valueOf(dryRun));
        if (!decision.allowed()) {
            inc("denied_policy");
            audit.log(ip, "/v1/command", actor, decision.command(),
                    AuditLogger.DENIED_POLICY, decision.reason(), extra);
            notifier.onAuditEvent(AuditLogger.DENIED_POLICY, actor + "@" + ip,
                    "blocked remote command: " + decision.command());
            respond(exchange, completed, 403, "{\"decision\": \"DENIED_POLICY\", \"reason\": "
                    + quote(decision.reason()) + "}");
            return;
        }
        inc("allowed");
        if (dryRun) {
            audit.log(ip, "/v1/command", actor, decision.command(),
                    AuditLogger.ALLOWED, "dry-run: policy passed, nothing executed", extra);
            respond(exchange, completed, 200, "{\"decision\": \"ALLOWED\", \"dry-run\": true}");
            return;
        }
        if (policy.requireOnlinePlayer() && Bukkit.getOnlinePlayers().isEmpty()) {
            audit.log(ip, "/v1/command", actor, decision.command(),
                    AuditLogger.DENIED_POLICY, "require-online-player: no players online", extra);
            respond(exchange, completed, 403,
                    "{\"decision\": \"DENIED_POLICY\", \"reason\": \"no players online\"}");
            return;
        }
        if (!pendingDispatches.tryAcquire()) {
            inc("error");
            audit.log(ip, "/v1/command", actor, decision.command(),
                    AuditLogger.ERROR, "dispatch queue full", extra);
            respond(exchange, completed, 503, "{\"error\": \"too many pending dispatches\"}");
            return;
        }
        String cmd = decision.command();
        Bukkit.getScheduler().runTask(plugin, () -> {
            try {
                Bukkit.dispatchCommand(Bukkit.getConsoleSender(), cmd);
            } finally {
                pendingDispatches.release();
            }
        });
        audit.log(ip, "/v1/command", actor, cmd, AuditLogger.ALLOWED,
                "dispatched to main thread", null);
        respond(exchange, completed, 200, "{\"decision\": \"ALLOWED\", \"dispatched\": true}");
    }

    private void handleDispatch(HttpExchange exchange, String ip, String actor, JsonObject payload,
                                AtomicBoolean completed) throws IOException {
        String action = payload.has("action") && !payload.get("action").isJsonNull()
                ? payload.get("action").getAsString().trim() : null;
        List<String> commands = action == null ? null : webhookActions.get(action.toLowerCase());
        if (commands == null) {
            inc("denied_policy");
            audit.log(ip, "/v1/webhook/dispatch", actor, "action=" + action,
                    AuditLogger.DENIED_POLICY, "unknown webhook action", null);
            respond(exchange, completed, 404, "{\"error\": \"unknown action\"}");
            return;
        }
        var results = new StringBuilder("[");
        boolean first = true;
        boolean allAllowed = true;
        List<CommandPolicy.Decision> decisions = new ArrayList<>(commands.size());
        for (String command : commands) {
            CommandPolicy.Decision d = policy.evaluate(command);
            decisions.add(d);
            if (!first) {
                results.append(",");
            }
            first = false;
            results.append("{\"command\": ").append(quote(d.command()))
                    .append(", \"decision\": \"").append(d.outcome()).append("\"}");
            if (!d.allowed()) {
                allAllowed = false;
                inc("denied_policy");
                audit.log(ip, "/v1/webhook/dispatch", actor, d.command(),
                        AuditLogger.DENIED_POLICY, d.reason(), Map.of("action", action));
                notifier.onAuditEvent(AuditLogger.DENIED_POLICY, actor + "@" + ip,
                        "blocked webhook action '" + action + "'");
            }
        }
        results.append("]");
        if (allAllowed && !commands.isEmpty()) {
            inc("allowed");
            for (CommandPolicy.Decision d : decisions) {
                String cmd = d.command();
                if (pendingDispatches.tryAcquire()) {
                    Bukkit.getScheduler().runTask(plugin, () -> {
                        try {
                            Bukkit.dispatchCommand(Bukkit.getConsoleSender(), cmd);
                        } finally {
                            pendingDispatches.release();
                        }
                    });
                }
            }
            audit.log(ip, "/v1/webhook/dispatch", actor, "action=" + action,
                    AuditLogger.ALLOWED, "dispatched " + commands.size() + " command(s)", null);
        }
        respond(exchange, completed, allAllowed ? 200 : 403,
                "{\"action\": " + quote(action) + ", \"results\": " + results + "}");
    }

    // ------------------------------------------------------------------ util

    private String header(HttpExchange exchange, String name) {
        return exchange.getRequestHeaders().getFirst(name);
    }

    private String readBody(HttpExchange exchange) throws IOException {
        try (InputStream in = exchange.getRequestBody()) {
            byte[] data = in.readNBytes(maxBodyBytes + 1);
            if (data.length > maxBodyBytes) {
                return null;
            }
            return new String(data, StandardCharsets.UTF_8);
        }
    }

    /** Sends the response unless the watchdog already claimed and closed the exchange. */
    private void respond(HttpExchange exchange, AtomicBoolean completed, int status, String body)
            throws IOException {
        if (!claimCompletion(completed)) {
            return; // request timed out and the exchange is already closed
        }
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }

    private static String quote(String s) {
        return "\"" + (s == null ? "" : s.replace("\\", "\\\\").replace("\"", "\\\"")
                .replace("\n", "\\n").replace("\r", "")) + "\"";
    }

    private static String jsonEscape(String s) {
        return quote(s).substring(1, quote(s).length() - 1);
    }
}
