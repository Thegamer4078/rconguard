package net.rconguard.plugin;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Startup hardening check for the NATIVE RCON of server.properties.
 * RconGuard never modifies native RCON: it inspects, warns and advises.
 */
public final class HardeningCheck {

    private HardeningCheck() {
    }

    /** Reads server.properties (if reachable) and returns human-readable warnings. */
    public static List<String> check(Path serverRoot, boolean webhookServerEnabled) {
        List<String> warnings = new ArrayList<>();
        Path props = serverRoot.resolve("server.properties");
        if (!Files.isRegularFile(props)) {
            warnings.add("server.properties not found at " + props + " — RCON state unknown");
            return warnings;
        }
        String rconEnabled = null;
        String rconPort = null;
        String serverIp = null;
        boolean hasPassword = false;
        try {
            for (String line : Files.readAllLines(props, StandardCharsets.UTF_8)) {
                String l = line.trim();
                if (l.isEmpty() || l.startsWith("#")) {
                    continue;
                }
                int eq = l.indexOf('=');
                if (eq <= 0) {
                    continue;
                }
                String key = l.substring(0, eq).trim().toLowerCase(Locale.ROOT);
                String value = l.substring(eq + 1).trim();
                switch (key) {
                    case "enable-rcon" -> rconEnabled = value;
                    case "rcon.port" -> rconPort = value;
                    case "server-ip" -> serverIp = value;
                    case "rcon.password" -> hasPassword = !value.isBlank();
                    default -> {
                    }
                }
            }
        } catch (IOException e) {
            warnings.add("cannot read server.properties: " + e.getMessage());
            return warnings;
        }

        boolean enabled = Boolean.parseBoolean(rconEnabled);
        if (!enabled) {
            warnings.add("native RCON is disabled (good: remote control happens only "
                    + "through RconGuard's authenticated endpoint, if enabled)");
            return warnings;
        }

        String bind = (serverIp == null || serverIp.isBlank()) ? "0.0.0.0 (all interfaces)" : serverIp;
        if (serverIp == null || serverIp.isBlank() || "0.0.0.0".equals(serverIp)) {
            warnings.add("native RCON is ENABLED and bound to " + bind
                    + " — set server-ip=127.0.0.1 or isolate port " + rconPort
                    + " with an OS firewall (see docs/HARDENING.md)");
        }
        if (!hasPassword) {
            warnings.add("native RCON has NO password set — anyone who can reach port "
                    + rconPort + " has full console access");
        } else {
            warnings.add("native RCON password travels UNENCRYPTED over the network "
                    + "(Source RCON has no TLS) — prefer the RconGuard HMAC endpoint "
                    + "behind a TLS reverse proxy, or an SSH tunnel");
        }
        if (!webhookServerEnabled) {
            warnings.add("RCON is enabled but RconGuard's authenticated webhook endpoint is "
                    + "disabled (webhook-server.enabled: false) — consider using it instead");
        }
        return warnings;
    }
}
