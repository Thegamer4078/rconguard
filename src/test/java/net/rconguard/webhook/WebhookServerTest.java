package net.rconguard.webhook;

import org.junit.jupiter.api.Test;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Completion-claim semantics shared by the response path and the HTTP
 * watchdog: exactly one side may finish/close an exchange. Pure logic, no
 * server involved.
 */
class WebhookServerTest {

    @Test
    void completionClaimWinsExactlyOnce() {
        var completed = new AtomicBoolean();
        assertTrue(WebhookServer.claimCompletion(completed));  // first claimant (respond/watchdog)
        assertFalse(WebhookServer.claimCompletion(completed)); // the other side loses
        assertFalse(WebhookServer.claimCompletion(completed)); // dispatch finally loses too
    }

    @Test
    void concurrentClaimHasExactlyOneWinner() throws Exception {
        var completed = new AtomicBoolean();
        int racers = 8;
        var start = new CountDownLatch(1);
        var done = new CountDownLatch(racers);
        var wins = new AtomicInteger();
        ExecutorService pool = Executors.newFixedThreadPool(racers);
        try {
            for (int i = 0; i < racers; i++) {
                pool.submit(() -> {
                    try {
                        start.await();
                        if (WebhookServer.claimCompletion(completed)) {
                            wins.incrementAndGet();
                        }
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    } finally {
                        done.countDown();
                    }
                });
            }
            start.countDown();
            assertTrue(done.await(5, TimeUnit.SECONDS));
            assertEquals(1, wins.get());
        } finally {
            pool.shutdownNow();
        }
    }
}
