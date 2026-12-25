package net.rconguard.security;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Sliding-window rate limiter per key (per source IP and per key id). */
public final class RateLimiter {

    private final int perSecond;
    private final int perMinute;
    private final Map<String, Deque<Long>> buckets = new ConcurrentHashMap<>();
    private volatile long lastSweep = 0L;

    public RateLimiter(int perSecond, int perMinute) {
        this.perSecond = Math.max(1, perSecond);
        this.perMinute = Math.max(1, perMinute);
    }

    /** @param nowMillis current time (injectable for tests). */
    public boolean allow(String key, long nowMillis) {
        Deque<Long> dq = buckets.computeIfAbsent(key, k -> new ArrayDeque<>());
        synchronized (dq) {
            while (!dq.isEmpty() && nowMillis - dq.peekFirst() > 60_000L) {
                dq.pollFirst();
            }
            int inLastSecond = 0;
            for (long t : dq) {
                if (nowMillis - t <= 1_000L) {
                    inLastSecond++;
                } else {
                    break;
                }
            }
            if (inLastSecond >= perSecond || dq.size() >= perMinute) {
                return false;
            }
            dq.addLast(nowMillis);
        }
        sweep(nowMillis);
        return true;
    }

    private void sweep(long nowMillis) {
        if (nowMillis - lastSweep < 120_000L) {
            return;
        }
        lastSweep = nowMillis;
        Iterator<Map.Entry<String, Deque<Long>>> it = buckets.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<String, Deque<Long>> e = it.next();
            Deque<Long> dq = e.getValue();
            synchronized (dq) {
                while (!dq.isEmpty() && nowMillis - dq.peekFirst() > 60_000L) {
                    dq.pollFirst();
                }
                if (dq.isEmpty()) {
                    it.remove();
                }
            }
        }
    }
}
