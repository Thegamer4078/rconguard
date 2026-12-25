package net.rconguard.plugin;

import net.rconguard.audit.AuditLogger;
import org.bukkit.Bukkit;
import org.bukkit.command.Command;
import org.bukkit.command.CommandSender;
import org.bukkit.command.TabExecutor;
import org.jetbrains.annotations.NotNull;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** /rconguard <status|reload|test|tail> */
public final class RconGuardCommand implements TabExecutor {

    private final RconGuardPlugin plugin;

    public RconGuardCommand(RconGuardPlugin plugin) {
        this.plugin = plugin;
    }

    @Override
    public boolean onCommand(@NotNull CommandSender sender, @NotNull Command command,
                             @NotNull String label, String @NotNull [] args) {
        if (args.length == 0) {
            sender.sendMessage("§b[RconGuard] §fusage: /" + label + " <status|reload|test|tail>");
            return true;
        }
        switch (args[0].toLowerCase(Locale.ROOT)) {
            case "status" -> status(sender);
            case "reload" -> reload(sender);
            case "test" -> test(sender, args);
            case "tail" -> tail(sender, args);
            default -> sender.sendMessage("§c[RconGuard] unknown subcommand — /" + label
                    + " <status|reload|test|tail>");
        }
        return true;
    }

    private void status(CommandSender sender) {
        var cfg = plugin.config();
        sender.sendMessage("§b[RconGuard] §f=== status ===");
        sender.sendMessage("§7hardening check: §f" + (cfg.hardeningEnabled() ? "enabled" : "disabled"));
        sender.sendMessage("§7policy mode: §f" + cfg.policy().mode()
                + " §7| chaining: §f" + (cfg.policy().allowChaining() ? "allowed" : "blocked")
                + " §7| require-online: §f" + cfg.policy().requireOnlinePlayer());
        boolean httpUp = plugin.webhookServer() != null && plugin.webhookServer().isRunning();
        sender.sendMessage("§7webhook endpoint: "
                + (httpUp ? "§aON " + cfg.bindAddress() + ":" + cfg.port()
                : "§7OFF (disabled by default)"));
        if (httpUp) {
            sender.sendMessage("§7endpoints: §f" + cfg.exposedEndpoints());
            var counters = plugin.webhookServer().counters();
            counters.forEach((k, v) -> sender.sendMessage("  §8- " + k + ": §f" + v));
        }
        sender.sendMessage("§7audit hash-chain: §f" + cfg.auditHashChain());
        for (String w : plugin.hardeningWarnings()) {
            sender.sendMessage("§e[RconGuard] " + w);
        }
    }

    private void reload(CommandSender sender) {
        boolean ok = plugin.applyConfiguration();
        if (ok) {
            plugin.audit().log("", "command", sender.getName(), "/rconguard reload",
                    AuditLogger.INFO, "configuration reloaded", null);
            sender.sendMessage("§a[RconGuard] configuration reloaded and validated");
        } else {
            sender.sendMessage("§c[RconGuard] reload failed — previous configuration kept (see console)");
        }
    }

    private void test(CommandSender sender, String[] args) {
        if (args.length < 2) {
            sender.sendMessage("§c[RconGuard] usage: /rconguard test <command...>");
            return;
        }
        String raw = String.join(" ", java.util.Arrays.copyOfRange(args, 1, args.length));
        var decision = plugin.config().policy().evaluate(raw);
        plugin.audit().log("", "command", sender.getName(), raw,
                AuditLogger.INFO, "dry-run test: " + decision.outcome() + " (" + decision.reason() + ")",
                Map.of("dry_run", "true"));
        if (decision.allowed()) {
            sender.sendMessage("§a[RconGuard] ALLOWED — " + decision.reason()
                    + " §7(nothing executed)");
        } else {
            sender.sendMessage("§c[RconGuard] DENIED_POLICY — " + decision.reason());
        }
    }

    private void tail(CommandSender sender, String[] args) {
        int n = 10;
        if (args.length >= 2) {
            try {
                n = Math.max(1, Math.min(50, Integer.parseInt(args[1])));
            } catch (NumberFormatException e) {
                sender.sendMessage("§c[RconGuard] tail: invalid count");
                return;
            }
        }
        try {
            var file = plugin.audit().todayFile();
            if (!Files.isRegularFile(file)) {
                sender.sendMessage("§7[RconGuard] no audit entries yet today");
                return;
            }
            var lines = Files.readAllLines(file, StandardCharsets.UTF_8);
            int from = Math.max(0, lines.size() - n);
            sender.sendMessage("§b[RconGuard] §flast " + Math.min(n, lines.size())
                    + " of " + lines.size() + " entries:");
            for (int i = from; i < lines.size(); i++) {
                String line = lines.get(i);
                String color = line.contains("\"DENIED") ? "§c" : "§a";
                if (line.contains("\"INFO\"")) {
                    color = "§7";
                }
                sender.sendMessage(color + line);
            }
        } catch (Exception e) {
            sender.sendMessage("§c[RconGuard] tail failed: " + e.getMessage());
        }
    }

    @Override
    public List<String> onTabComplete(@NotNull CommandSender sender, @NotNull Command command,
                                      @NotNull String alias, String @NotNull [] args) {
        if (args.length == 1) {
            List<String> subs = List.of("status", "reload", "test", "tail");
            List<String> out = new ArrayList<>();
            for (String s : subs) {
                if (s.startsWith(args[0].toLowerCase(Locale.ROOT))) {
                    out.add(s);
                }
            }
            return out;
        }
        if (args.length == 2 && args[0].equalsIgnoreCase("tail")) {
            return List.of("5", "10", "25", "50");
        }
        return List.of();
    }
}
