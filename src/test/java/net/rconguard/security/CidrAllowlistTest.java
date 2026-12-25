package net.rconguard.security;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CidrAllowlistTest {

    @Test
    void exactIp() {
        var a = CidrAllowlist.parse(List.of("127.0.0.1", "::1"));
        assertTrue(a.matches("127.0.0.1"));
        assertTrue(a.matches("::1"));
        assertFalse(a.matches("127.0.0.2"));
        assertFalse(a.matches("fe80::1"));
    }

    @Test
    void ipv4Cidr() {
        var a = CidrAllowlist.parse(List.of("192.168.8.0/24"));
        assertTrue(a.matches("192.168.8.151"));
        assertTrue(a.matches("192.168.8.1"));
        assertFalse(a.matches("192.168.9.1"));
        assertFalse(a.matches("10.0.0.1"));
    }

    @Test
    void ipv6Cidr() {
        var a = CidrAllowlist.parse(List.of("2001:db8::/32"));
        assertTrue(a.matches("2001:db8::1234"));
        assertTrue(a.matches("2001:db8:abcd::1"));
        assertFalse(a.matches("2001:db9::1"));
    }

    @Test
    void ipv4MappedV6Normalizes() {
        var a = CidrAllowlist.parse(List.of("127.0.0.1"));
        assertTrue(a.matches("::ffff:127.0.0.1"));
    }

    @Test
    void allowAllWildcard() {
        var a = CidrAllowlist.parse(List.of("*"));
        assertTrue(a.matches("8.8.8.8"));
        assertTrue(a.matches("2001:db8::99"));
    }

    @Test
    void malformedEntriesThrow() {
        assertThrows(IllegalArgumentException.class, () -> CidrAllowlist.parse(List.of("not-an-ip")));
        assertThrows(IllegalArgumentException.class, () -> CidrAllowlist.parse(List.of("1.2.3.4/40")));
        assertThrows(IllegalArgumentException.class, () -> CidrAllowlist.parse(List.of(" ")));
        assertThrows(IllegalArgumentException.class, () -> CidrAllowlist.parse(List.of("example.com")));
    }

    @Test
    void malformedIncomingIpIsDenied() {
        var a = CidrAllowlist.parse(List.of("127.0.0.1"));
        assertFalse(a.matches("not-an-ip"));
        assertFalse(a.matches(""));
        assertFalse(a.matches(null));
    }
}
