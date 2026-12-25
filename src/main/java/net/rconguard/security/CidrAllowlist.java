package net.rconguard.security;

import java.net.InetAddress;
import java.util.Collection;
import java.util.List;
import java.util.Locale;

/**
 * IPv4/IPv6 IP/CIDR allowlist. Entries are exact IPs ("127.0.0.1") or
 * CIDR networks ("192.168.8.0/24", "2001:db8::/32"). Evaluation is cheap
 * (byte masking, no DNS: literals only).
 */
public final class CidrAllowlist {

    private record Entry(byte[] network, int prefixLen, boolean v6) {
    }

    private static final String IPV4_PATTERN =
            "^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$";

    private final List<Entry> entries;
    private final boolean open; // empty allowlist => allow everyone? NO: empty = deny all.

    private CidrAllowlist(List<Entry> entries) {
        this.entries = entries;
        this.open = false;
    }

    private CidrAllowlist(boolean open) {
        this.entries = List.of();
        this.open = open;
    }

    /** An allowlist that accepts everything (used when explicitly configured as ["*"]). */
    public static CidrAllowlist allowAll() {
        return new CidrAllowlist(true);
    }

    /** Parses entries; throws IllegalArgumentException on malformed input. */
    public static CidrAllowlist parse(Collection<String> raw) {
        if (raw == null || raw.isEmpty()) {
            throw new IllegalArgumentException("ip allowlist is empty (use [\"*\"] to allow all)");
        }
        if (raw.size() == 1 && "*".equals(raw.iterator().next().trim())) {
            return allowAll();
        }
        var entries = new java.util.ArrayList<Entry>();
        for (String item : raw) {
            entries.add(parseEntry(item));
        }
        return new CidrAllowlist(List.copyOf(entries));
    }

    private static Entry parseEntry(String raw) {
        String s = raw.trim();
        if (s.isEmpty()) {
            throw new IllegalArgumentException("empty ip-allowlist entry");
        }
        int slash = s.indexOf('/');
        String ipPart = slash < 0 ? s : s.substring(0, slash);
        InetAddress addr = resolveLiteral(ipPart);
        byte[] bytes = addr.getAddress();
        boolean v6 = bytes.length == 16;
        int full = bytes.length * 8;
        int prefix = slash < 0 ? full : Integer.parseInt(s.substring(slash + 1));
        if (prefix < 0 || prefix > full) {
            throw new IllegalArgumentException("invalid prefix length in allowlist entry: " + raw);
        }
        byte[] network = bytes.clone();
        zeroHostBits(network, prefix);
        return new Entry(network, prefix, v6);
    }

    private static InetAddress resolveLiteral(String ip) {
        boolean looksV4 = ip.matches(IPV4_PATTERN);
        boolean looksV6 = ip.contains(":");
        if (!looksV4 && !looksV6) {
            throw new IllegalArgumentException("not an IP literal: " + ip);
        }
        try {
            return InetAddress.getByName(ip); // safe: literal, no DNS lookup
        } catch (Exception e) {
            throw new IllegalArgumentException("invalid IP literal: " + ip);
        }
    }

    private static void zeroHostBits(byte[] bytes, int prefix) {
        int fullBits = bytes.length * 8;
        for (int i = prefix; i < fullBits; i++) {
            int byteIndex = i / 8;
            int bit = 7 - (i % 8);
            bytes[byteIndex] = (byte) (bytes[byteIndex] & ~(1 << bit));
        }
    }

    /** True when {@code ip} (a literal, not a hostname) matches the allowlist. */
    public boolean matches(String ip) {
        if (open) {
            return true;
        }
        if (ip == null || ip.isBlank()) {
            return false;
        }
        String normalized = normalize(ip.trim().toLowerCase(Locale.ROOT));
        InetAddress addr;
        try {
            addr = resolveLiteral(normalized);
        } catch (IllegalArgumentException e) {
            return false;
        }
        byte[] ab = addr.getAddress();
        boolean v6 = ab.length == 16;
        for (Entry e : entries) {
            if (e.v6() != v6) {
                continue; // v4-mapped addresses normalize to v4 already
            }
            byte[] masked = ab.clone();
            zeroHostBits(masked, e.prefixLen());
            if (java.util.Arrays.equals(masked, e.network())) {
                return true;
            }
        }
        return false;
    }

    /** Normalizes IPv4-mapped IPv6 (::ffff:a.b.c.d) to plain dotted quad. */
    private static String normalize(String ip) {
        if (ip.startsWith("::ffff:") && ip.substring(7).matches(IPV4_PATTERN)) {
            return ip.substring(7);
        }
        return ip;
    }
}
