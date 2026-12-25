package net.rconguard.firewall;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CommandPolicyTest {

    private static CommandPolicy allowlistPolicy() {
        return CommandPolicy.of(CommandPolicy.Mode.ALLOWLIST, 256, false,
                List.of("op *", "deop *", "stop", "reload", "lp *"),
                List.of("list", "save-all", "time set *", "say *", "whitelist *"),
                List.of("kill *"), false);
    }

    private static CommandPolicy denylistPolicy() {
        return CommandPolicy.of(CommandPolicy.Mode.DENYLIST, 256, false,
                List.of("op *", "stop"),
                List.of(), List.of("kill *", "summon *"), false);
    }

    @Test
    void allowlistAllowsListedCommands() {
        var p = allowlistPolicy();
        assertTrue(p.evaluate("list").allowed());
        assertTrue(p.evaluate("save-all").allowed());
        assertTrue(p.evaluate("time set day").allowed());
        assertTrue(p.evaluate("say hello world").allowed());
    }

    @Test
    void allowlistDeniesUnlistedCommands() {
        assertFalse(allowlistPolicy().evaluate("kill Notch").allowed());
        assertFalse(allowlistPolicy().evaluate("summon zombie").allowed());
    }

    @Test
    void leadingSlashIsNormalized() {
        assertTrue(allowlistPolicy().evaluate("/save-all").allowed());
    }

    @Test
    void caseInsensitiveMatching() {
        assertTrue(allowlistPolicy().evaluate("SAVE-ALL").allowed());
    }

    @Test
    void alwaysDenyBeatsAllowlist() {
        assertFalse(allowlistPolicy().evaluate("lp user x permission set *").allowed());
        assertFalse(allowlistPolicy().evaluate("op SomePlayer").allowed());
        assertFalse(allowlistPolicy().evaluate("STOP").allowed());
        var d = allowlistPolicy().evaluate("op Steve");
        assertTrue(d.reason().contains("always-deny"));
    }

    @Test
    void denylistBlocksOnlyListed() {
        assertTrue(denylistPolicy().evaluate("list").allowed());
        assertFalse(denylistPolicy().evaluate("kill all").allowed());
        assertFalse(denylistPolicy().evaluate("stop").allowed()); // always-deny too
    }

    @Test
    void chainingIsDeniedByDefault() {
        assertFalse(allowlistPolicy().evaluate("save-all; stop").allowed());
        assertFalse(allowlistPolicy().evaluate("say hi && op me").allowed());
        assertFalse(allowlistPolicy().evaluate("say $(secret)").allowed());
        assertTrue(allowlistPolicy().evaluate("say pipe-in-text | ok").allowed() == false);
    }

    @Test
    void chainingCanBeExplicitlyAllowed() {
        var p = CommandPolicy.of(CommandPolicy.Mode.ALLOWLIST, 256, true,
                List.of("op *"), List.of("list"), List.of(), false);
        assertTrue(p.evaluate("list").allowed());
    }

    @Test
    void emptyAndOversizedCommandsDenied() {
        assertFalse(allowlistPolicy().evaluate("").allowed());
        assertFalse(allowlistPolicy().evaluate("   ").allowed());
        assertFalse(allowlistPolicy().evaluate("say " + "x".repeat(400)).allowed());
    }

    @Test
    void controlCharactersStripped() {
        var d = allowlistPolicy().evaluate("save-all\u0000extra");
        assertEquals("save-allextra", d.command());
    }

    @Test
    void decisionCarriesSanitizedCommand() {
        var d = allowlistPolicy().evaluate("  /say hello  ");
        assertTrue(d.allowed());
        assertEquals("say hello", d.command());
        assertFalse(d.command().contains("/"));
    }
}
