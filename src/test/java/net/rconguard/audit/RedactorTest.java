package net.rconguard.audit;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RedactorTest {

    @Test
    void credentialsAreMasked() {
        var r = Redactor.of(true, true, false, List.of());
        assertEquals("login with rcon.password= ***REDACTED*** failed",
                r.redact("login with rcon.password=hunter2 failed"));
        assertTrue(r.redact("token=abcdef123456").contains("***REDACTED***"));
        assertFalse(r.redact("token=abcdef123456").contains("abcdef123456"));
        assertTrue(r.redact("Authorization: Bearer xyz.abc.def").contains("***REDACTED***"));
    }

    @Test
    void emailsAreMasked() {
        var r = Redactor.of(true, true, false, List.of());
        String out = r.redact("contact admin@example.com please");
        assertFalse(out.contains("admin@example.com"));
        assertTrue(out.contains("***REDACTED***"));
    }

    @Test
    void ipsMaskedOnlyWhenConfigured() {
        var rKeep = Redactor.of(true, true, false, List.of());
        var rMask = Redactor.of(true, true, true, List.of());
        assertTrue(rKeep.redact("from 192.168.8.151").contains("192.168.8.151"));
        assertFalse(rMask.redact("from 192.168.8.151").contains("192.168.8.151"));
    }

    @Test
    void customPatternsApplied() {
        var r = Redactor.of(true, true, false, List.of("(?i)notch"));
        assertFalse(r.redact("player Notch joined").contains("Notch"));
    }

    @Test
    void invalidCustomRegexIsIgnored() {
        var r = Redactor.of(false, false, false, List.of("[invalid(regex"));
        assertEquals("unchanged", r.redact("unchanged"));
    }

    @Test
    void normalTextUnchanged() {
        var r = Redactor.of(true, true, false, List.of());
        assertEquals("say hello world", r.redact("say hello world"));
    }
}
