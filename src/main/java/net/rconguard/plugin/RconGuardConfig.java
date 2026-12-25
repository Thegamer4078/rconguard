package net.rconguard.plugin;

import net.rconguard.firewall.CommandPolicy;
import net.rconguard.security.CidrAllowlist;
import org.bukkit.configuration.file.FileConfiguration;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** Typed, validated view of config.yml + policies.yml. */
public record RconGuardConfig(
        boolean hardeningEnabled,
        boolean webhookEnabled,
        String bindAddress,
        int port,
        List<String> exposedEndpoints,
        int maxBodyBytes,
        long requestTimeoutMs,
        int workerThreads,
        int maxPendingDispatches,
        Map<String, byte[]> hmacKeys,          // key id -> secret bytes
        long timestampToleranceSeconds,
        int nonceCacheSize,
        CidrAllowlist ipAllowlist,
        int rateLimitPerSecond,
        int rateLimitPerMinute,
        boolean outboundEnabled,
        String outboundUrl,
        String outboundFormat,
        int outboundCooldownSeconds,
        int outboundMaxPerMinute,
        int outboundDeniedAuthThreshold,
        boolean auditJsonl,                    // false = text format
        boolean auditHashChain,
        net.rconguard.audit.Redactor redactor,
        CommandPolicy policy,
        Map<String, List<String>> webhookActions) {

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new IllegalArgumentException(message);
        }
    }

    public static RconGuardConfig load(FileConfiguration config, FileConfiguration policies,
                                       Path dataFolder) throws IOException {
        boolean hardening = config.getBoolean("hardening.enabled", true);

        var serverCfg = config.getConfigurationSection("webhook-server");
        require(serverCfg != null, "missing webhook-server section");
        boolean webhookEnabled = config.getBoolean("webhook-server.enabled", false);
        String bindAddress = config.getString("webhook-server.bind-address", "127.0.0.1");
        require(bindAddress != null && !bindAddress.isBlank(), "webhook-server.bind-address is blank");
        int port = config.getInt("webhook-server.port", 8765);
        require(port > 0 && port <= 65535, "webhook-server.port out of range");
        List<String> endpoints = config.getStringList("webhook-server.exposed-endpoints");
        require(endpoints != null && !endpoints.isEmpty(), "no exposed endpoints");
        for (String e : endpoints) {
            require(e.startsWith("/"), "endpoint must start with /: " + e);
        }
        int maxBody = config.getInt("webhook-server.max-body-size-bytes", 8192);
        require(maxBody >= 64 && maxBody <= 1024 * 1024, "max-body-size-bytes out of range");
        long timeoutMs = config.getLong("webhook-server.request-timeout-ms", 5000);
        require(timeoutMs >= 100, "request-timeout-ms too small");
        int workers = config.getInt("webhook-server.worker-threads", 4);
        require(workers >= 1 && workers <= 64, "worker-threads out of range");
        int pending = config.getInt("webhook-server.max-pending-dispatches", 8);
        require(pending >= 1 && pending <= 1024, "max-pending-dispatches out of range");

        // HMAC keys: map keyId -> secret file (relative to data folder).
        // Validated and loaded only when the webhook server is enabled, so a
        // fresh install boots cleanly with the endpoint disabled.
        Map<String, byte[]> keys = new LinkedHashMap<>();
        var keysSection = config.getConfigurationSection("webhook-server.auth.keys");
        if (webhookEnabled) {
            require(keysSection != null && keysSection.getKeys(false).size() > 0,
                    "webhook-server.auth.keys must define at least one key when the server is enabled");
            for (String keyId : keysSection.getKeys(false)) {
                String file = keysSection.getString(keyId, "");
                require(file != null && !file.isBlank(), "empty secret file for key '" + keyId + "'");
                Path secretPath = Path.of(file);
                if (!secretPath.isAbsolute()) {
                    secretPath = dataFolder.resolve(secretPath);
                }
                require(Files.isRegularFile(secretPath),
                        "secret file not found for key '" + keyId + "': " + secretPath);
                String secret = Files.readString(secretPath, StandardCharsets.UTF_8).trim();
                require(secret.length() >= 32,
                        "secret for key '" + keyId + "' must be at least 32 characters");
                keys.put(keyId, secret.getBytes(StandardCharsets.UTF_8));
            }
        }
        long tolerance = config.getLong("webhook-server.auth.timestamp-tolerance-seconds", 30);
        require(tolerance >= 5 && tolerance <= 600, "timestamp tolerance out of range");
        int nonceCache = config.getInt("webhook-server.auth.nonce-cache-size", 10000);

        CidrAllowlist allowlist = CidrAllowlist.parse(
                config.getStringList("webhook-server.ip-allowlist"));
        int perSecond = config.getInt("webhook-server.rate-limit.per-second", 5);
        int perMinute = config.getInt("webhook-server.rate-limit.per-minute", 60);
        require(perSecond >= 1 && perMinute >= 1, "rate limit values must be >= 1");

        boolean outboundEnabled = config.getBoolean("outbound-webhook.enabled", false);
        String outboundUrl = config.getString("outbound-webhook.url", "");
        require(!outboundEnabled || (outboundUrl != null && outboundUrl.startsWith("https://")),
                "outbound-webhook.url must be an https:// URL when enabled");
        String outboundFormat = config.getString("outbound-webhook.format", "generic")
                .toLowerCase(Locale.ROOT);
        require(List.of("discord", "slack", "generic").contains(outboundFormat),
                "outbound-webhook.format must be discord|slack|generic");

        boolean jsonl = "jsonl".equalsIgnoreCase(config.getString("audit.format", "jsonl"));
        boolean hashChain = config.getBoolean("audit.hash-chain", true);
        boolean maskCred = config.getBoolean("audit.redaction.mask-credentials", true);
        boolean maskEmails = config.getBoolean("audit.redaction.mask-emails", true);
        boolean maskIps = config.getBoolean("audit.redaction.mask-ips", false);
        var redactor = net.rconguard.audit.Redactor.of(maskCred, maskEmails, maskIps,
                config.getStringList("audit.redaction.custom-patterns"));

        String mode = policies.getString("firewall.mode", "ALLOWLIST").toUpperCase(Locale.ROOT);
        require(mode.equals("ALLOWLIST") || mode.equals("DENYLIST"), "firewall.mode must be ALLOWLIST or DENYLIST");
        CommandPolicy policy = CommandPolicy.of(
                CommandPolicy.Mode.valueOf(mode),
                policies.getInt("firewall.max-command-length", 256),
                policies.getBoolean("firewall.allow-chaining", false),
                policies.getStringList("firewall.always-deny"),
                policies.getStringList("firewall.allow"),
                policies.getStringList("firewall.deny"),
                policies.getBoolean("firewall.require-online-player", false));

        Map<String, List<String>> actions = new HashMap<>();
        var actionsSection = policies.getConfigurationSection("webhook-actions");
        if (actionsSection != null) {
            for (String action : actionsSection.getKeys(false)) {
                List<String> cmds = actionsSection.getStringList(action);
                require(cmds != null && !cmds.isEmpty(), "webhook action '" + action + "' is empty");
                actions.put(action.toLowerCase(Locale.ROOT), cmds);
            }
        }

        return new RconGuardConfig(hardening, webhookEnabled, bindAddress, port, endpoints,
                maxBody, timeoutMs, workers, pending, keys, tolerance, nonceCache,
                allowlist, perSecond, perMinute, outboundEnabled, outboundUrl, outboundFormat,
                config.getInt("outbound-webhook.cooldown-seconds", 60),
                config.getInt("outbound-webhook.max-per-minute", 10),
                config.getInt("outbound-webhook.denied-auth-threshold", 5),
                jsonl, hashChain, redactor, policy, actions);
    }
}
