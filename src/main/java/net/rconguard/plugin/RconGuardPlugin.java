package net.rconguard.plugin;

import net.rconguard.audit.AuditLogger;
import net.rconguard.security.HmacAuthenticator;
import net.rconguard.security.RateLimiter;
import net.rconguard.webhook.OutboundNotifier;
import net.rconguard.webhook.WebhookServer;
import org.bukkit.command.PluginCommand;
import org.bukkit.plugin.java.JavaPlugin;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/**
 * RconGuard — firewall and audit logger for RCON and webhooks.
 *
 * <p>Runtime ingress protection: startup hardening check for native RCON,
 * optional HMAC-signed HTTP endpoints with IP allowlist + rate limiting +
 * application-level command firewall, tamper-evident audit log.</p>
 */
public final class RconGuardPlugin extends JavaPlugin {

    private RconGuardConfig config;
    private AuditLogger audit;
    private OutboundNotifier notifier;
    private WebhookServer webhookServer;
    private List<String> hardeningWarnings = List.of();

    @Override
    public void onEnable() {
        if (!applyConfiguration()) {
            getServer().getPluginManager().disablePlugin(this);
            return;
        }
        RconGuardCommand executor = new RconGuardCommand(this);
        PluginCommand command = getCommand("rconguard");
        if (command != null) {
            command.setExecutor(executor);
            command.setTabCompleter(executor);
        }
        getLogger().info("RconGuard enabled — /rconguard status for details");
    }

    @Override
    public void onDisable() {
        if (webhookServer != null) {
            webhookServer.stop();
        }
        if (audit != null) {
            audit.log("", "lifecycle", "-", null, AuditLogger.INFO, "plugin disabled", null);
            audit.close();
        }
        if (notifier != null) {
            notifier.close();
        }
    }

    /** Loads config + policies, validates, (re)builds runtime pieces. Returns false on fatal error. */
    public boolean applyConfiguration() {
        try {
            saveDefaultConfig();
            var policies = loadResource("policies.yml");
            RconGuardConfig loaded = RconGuardConfig.load(getConfig(), policies, getDataFolder().toPath());

            if (audit != null) {
                audit.close();
            }
            if (notifier != null) {
                notifier.close();
            }
            audit = new AuditLogger(getDataFolder().toPath().resolve("logs"),
                    loaded.redactor(), loaded.auditHashChain());
            notifier = new OutboundNotifier(loaded.outboundEnabled(), loaded.outboundUrl(),
                    loaded.outboundFormat(), loaded.outboundCooldownSeconds(),
                    loaded.outboundMaxPerMinute(), loaded.outboundDeniedAuthThreshold());

            hardeningWarnings = loaded.hardeningEnabled()
                    ? HardeningCheck.check(findServerRoot(), loaded.webhookEnabled())
                    : List.of("hardening check disabled (hardening.enabled: false)");
            hardeningWarnings.forEach(w -> getLogger().warning(w));

            if (loaded.webhookEnabled()) {
                if (webhookServer != null) {
                    webhookServer.stop(); // release bind address/port before rebinding
                }
                webhookServer = new WebhookServer(this, loaded.bindAddress(), loaded.port(),
                        loaded.exposedEndpoints(), loaded.maxBodyBytes(), loaded.requestTimeoutMs(),
                        loaded.workerThreads(), loaded.maxPendingDispatches(),
                        loaded.ipAllowlist(),
                        new HmacAuthenticator(loaded.hmacKeys(), loaded.timestampToleranceSeconds(),
                                loaded.nonceCacheSize()),
                        new RateLimiter(loaded.rateLimitPerSecond(), loaded.rateLimitPerMinute()),
                        loaded.policy(), audit, notifier, loaded.webhookActions());
                webhookServer.start();
            } else if (webhookServer != null) {
                webhookServer.stop();
                webhookServer = null;
            }
            // Only now the new configuration is fully active; on a failure
            // below this point the previous one stays in charge.
            this.config = loaded;
            audit.log("", "lifecycle", "-", null, AuditLogger.INFO, "configuration applied", null);
            return true;
        } catch (IllegalArgumentException | IOException | IllegalStateException
                 | org.bukkit.configuration.InvalidConfigurationException e) {
            getLogger().severe("Configuration invalid, keeping previous state: " + e.getMessage());
            return config != null; // true if a previous valid configuration is still active
        }
    }

    private org.bukkit.configuration.file.YamlConfiguration loadResource(String name)
            throws IOException, org.bukkit.configuration.InvalidConfigurationException {
        var yaml = new org.bukkit.configuration.file.YamlConfiguration();
        Path file = getDataFolder().toPath().resolve(name);
        if (!Files.isRegularFile(file)) {
            try (var in = getResource(name)) {
                if (in != null) {
                    Files.copy(in, file);
                }
            }
        }
        yaml.load(file.toFile());
        return yaml;
    }

    /** plugins/ -> server root (absolute: relative data folders are common). */
    private Path findServerRoot() {
        return getDataFolder().toPath().toAbsolutePath().getParent().getParent();
    }

    public RconGuardConfig config() {
        return config;
    }

    public AuditLogger audit() {
        return audit;
    }

    public WebhookServer webhookServer() {
        return webhookServer;
    }

    public List<String> hardeningWarnings() {
        return hardeningWarnings;
    }
}
