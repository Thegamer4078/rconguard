package net.rconguard.audit;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Automatic redaction of sensitive data before anything reaches the audit
 * log: credentials in key=value shapes, emails, (optionally) IP addresses,
 * plus operator-defined custom regexes.
 */
public final class Redactor {

    private static final String MASK = "***REDACTED***";

    private static final Pattern CREDENTIALS = Pattern.compile(
            "(?i)((password|passwd|pwd|token|secret|api[_-]?key|access[_-]?key"
                    + "|authorization|rcon\\.password|secret[_-]?key)\\s*[=:])\\s*\"?[^\"]*?\"?(?=\\s|$)");

    private static final Pattern EMAIL =
            Pattern.compile("(?i)[A-Z0-9._%+-]+@[A-Z0-9.-]+\\.[A-Z]{2,}");

    private static final Pattern IPV4 =
            Pattern.compile("(?<!\\d)((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)(\\."
                    + "(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)){3})(?!\\d)");

    private final boolean maskCredentials;
    private final boolean maskEmails;
    private final boolean maskIps;
    private final List<Pattern> custom;

    private Redactor(boolean maskCredentials, boolean maskEmails, boolean maskIps,
                     List<String> customPatterns) {
        this.maskCredentials = maskCredentials;
        this.maskEmails = maskEmails;
        this.maskIps = maskIps;
        this.custom = new ArrayList<>();
        for (String p : customPatterns) {
            try {
                this.custom.add(Pattern.compile(p));
            } catch (IllegalArgumentException ignored) {
                // invalid operator regex: skip, never break auditing
            }
        }
    }

    public static Redactor of(boolean maskCredentials, boolean maskEmails, boolean maskIps,
                              List<String> customPatterns) {
        return new Redactor(maskCredentials, maskEmails, maskIps, customPatterns);
    }

    public String redact(String input) {
        if (input == null || input.isEmpty()) {
            return input;
        }
        String out = input;
        if (maskCredentials) {
            out = CREDENTIALS.matcher(out).replaceAll("$1 " + MASK);
        }
        if (maskEmails) {
            out = EMAIL.matcher(out).replaceAll(MASK);
        }
        if (maskIps) {
            out = IPV4.matcher(out).replaceAll(MASK);
        }
        for (Pattern p : custom) {
            out = p.matcher(out).replaceAll(MASK);
        }
        return out;
    }
}
