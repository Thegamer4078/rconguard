package net.rconguard.firewall;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Application-level command firewall: sanitization + ALLOWLIST/DENYLIST +
 * always-deny critical patterns + chaining detection.
 *
 * <p>Only REMOTE commands pass through here. Local console and in-game
 * typed commands are never filtered.</p>
 */
public final class CommandPolicy {

    public enum Mode {ALLOWLIST, DENYLIST}

    public enum Outcome {ALLOWED, DENIED_POLICY}

    public record Decision(Outcome outcome, String command, String reason) {
        public boolean allowed() {
            return outcome == Outcome.ALLOWED;
        }
    }

    private static final int MAX_LENGTH_HARD = 1024;
    private static final Pattern CHAINING =
            Pattern.compile("[;`]|&&|\\|\\||\\$\\(|\\r|\\n|\\||\u0000");
    private static final Pattern CONTROL_CHARS = Pattern.compile("[\\p{Cntrl}&&[^\r\n]]");

    /** A compiled pattern together with its original, human-readable form. */
    private record Compiled(Pattern pattern, String raw) {
    }

    private final Mode mode;
    private final int maxLength;
    private final boolean allowChaining;
    private final List<Compiled> alwaysDeny;
    private final List<Compiled> allow;
    private final List<Compiled> deny;
    private final boolean requireOnlinePlayer;

    private CommandPolicy(Mode mode, int maxLength, boolean allowChaining,
                          List<String> alwaysDeny, List<String> allow, List<String> deny,
                          boolean requireOnlinePlayer) {
        this.mode = mode;
        this.maxLength = Math.min(Math.max(8, maxLength), MAX_LENGTH_HARD);
        this.allowChaining = allowChaining;
        this.alwaysDeny = compile(alwaysDeny);
        this.allow = compile(allow);
        this.deny = compile(deny);
        this.requireOnlinePlayer = requireOnlinePlayer;
    }

    public static CommandPolicy of(Mode mode, int maxLength, boolean allowChaining,
                                   List<String> alwaysDeny, List<String> allow,
                                   List<String> deny, boolean requireOnlinePlayer) {
        return new CommandPolicy(mode, maxLength, allowChaining, alwaysDeny, allow, deny,
                requireOnlinePlayer);
    }

    private static List<Compiled> compile(List<String> raw) {
        List<Compiled> out = new ArrayList<>();
        for (String p : raw) {
            out.add(new Compiled(
                    Pattern.compile("^" + wildcardToRegex(p) + "$",
                            Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE),
                    p.trim()));
        }
        return out;
    }

    /** fnmatch-style: '*' matches anything (spaces and dots included). */
    private static String wildcardToRegex(String pattern) {
        StringBuilder sb = new StringBuilder();
        for (char c : pattern.trim().toLowerCase(Locale.ROOT).toCharArray()) {
            if (c == '*') {
                sb.append(".*");
            } else {
                sb.append(Pattern.quote(String.valueOf(c)));
            }
        }
        return sb.toString();
    }

    /** Evaluates a raw remote command. Never executes anything. */
    public Decision evaluate(String rawCommand) {
        String command = sanitize(rawCommand);
        if (command == null) {
            return new Decision(Outcome.DENIED_POLICY, "", "empty command");
        }
        if (command.startsWith("/")) {
            command = command.substring(1);
        }
        if (command.length() > maxLength) {
            return new Decision(Outcome.DENIED_POLICY, truncate(command),
                    "command exceeds max length (" + maxLength + ")");
        }
        String normalized = normalize(command);
        if (!allowChaining && CHAINING.matcher(normalized).find()) {
            return new Decision(Outcome.DENIED_POLICY, command,
                    "command chaining is not allowed");
        }
        for (Compiled p : alwaysDeny) {
            if (p.pattern().matcher(normalized).matches()) {
                return new Decision(Outcome.DENIED_POLICY, command,
                        "matches critical always-deny pattern: " + p.raw());
            }
        }
        switch (mode) {
            case ALLOWLIST -> {
                for (Compiled p : allow) {
                    if (p.pattern().matcher(normalized).matches()) {
                        return new Decision(Outcome.ALLOWED, command, "allowlist match");
                    }
                }
                return new Decision(Outcome.DENIED_POLICY, command, "not in allowlist");
            }
            case DENYLIST -> {
                for (Compiled p : deny) {
                    if (p.pattern().matcher(normalized).matches()) {
                        return new Decision(Outcome.DENIED_POLICY, command,
                                "matches deny pattern: " + p.raw());
                    }
                }
                return new Decision(Outcome.ALLOWED, command, "denylist: no match");
            }
        }
        return new Decision(Outcome.DENIED_POLICY, command, "unreachable");
    }

    /** Strips control characters, trims, rejects empty. Returns null when empty. */
    public static String sanitize(String raw) {
        if (raw == null) {
            return null;
        }
        String cleaned = CONTROL_CHARS.matcher(raw).replaceAll("");
        cleaned = cleaned.trim();
        return cleaned.isEmpty() ? null : cleaned;
    }

    private static String normalize(String command) {
        String c = command.trim();
        if (c.startsWith("/")) {
            c = c.substring(1);
        }
        return c.toLowerCase(Locale.ROOT);
    }

    private static String truncate(String s) {
        return s.length() <= 120 ? s : s.substring(0, 117) + "...";
    }

    public Mode mode() {
        return mode;
    }

    public boolean requireOnlinePlayer() {
        return requireOnlinePlayer;
    }

    public boolean allowChaining() {
        return allowChaining;
    }

    public int maxLength() {
        return maxLength;
    }
}
