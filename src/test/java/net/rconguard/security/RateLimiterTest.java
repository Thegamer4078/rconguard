package net.rconguard.security;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RateLimiterTest {

    @Test
    void allowsWithinLimit() {
        var rl = new RateLimiter(3, 100);
        long now = 1_000_000L;
        assertTrue(rl.allow("ip1", now));
        assertTrue(rl.allow("ip1", now + 100));
        assertTrue(rl.allow("ip1", now + 200));
    }

    @Test
    void deniesOverPerSecondLimit() {
        var rl = new RateLimiter(3, 100);
        long now = 1_000_000L;
        assertTrue(rl.allow("ip1", now));
        assertTrue(rl.allow("ip1", now + 10));
        assertTrue(rl.allow("ip1", now + 20));
        assertFalse(rl.allow("ip1", now + 30));
    }

    @Test
    void perSecondWindowSlides() {
        var rl = new RateLimiter(2, 100);
        long now = 2_000_000L;
        assertTrue(rl.allow("ip1", now));
        assertTrue(rl.allow("ip1", now + 50));
        assertFalse(rl.allow("ip1", now + 100));
        assertTrue(rl.allow("ip1", now + 1_100)); // first two aged out of the 1s window
    }

    @Test
    void keysAreIndependent() {
        var rl = new RateLimiter(2, 100);
        long now = 3_000_000L;
        assertTrue(rl.allow("ip1", now));
        assertTrue(rl.allow("ip1", now + 10));
        assertFalse(rl.allow("ip1", now + 20)); // ip1 exhausted its per-second budget
        assertTrue(rl.allow("ip2", now + 30));  // ip2 unaffected by ip1
    }

    @Test
    void perMinuteCapEnforced() {
        var rl = new RateLimiter(100, 3);
        long now = 4_000_000L;
        assertTrue(rl.allow("ip1", now));
        assertTrue(rl.allow("ip1", now + 1_100));
        assertTrue(rl.allow("ip1", now + 2_200));
        assertFalse(rl.allow("ip1", now + 3_300)); // 3 in the last minute
        assertTrue(rl.allow("ip1", now + 61_100)); // window expired
    }
}
