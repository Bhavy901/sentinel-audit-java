package com.bhavygol.sentinelaudit.limiter;

import java.util.ArrayDeque;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Thread-safe Sliding Window Log rate limiter with exact boundary enforcement.
 *
 * <p>Retains timestamps of accepted requests inside the rolling half-open window
 * {@code (now - windowMillis, now]}. Memory per active client is O(maxRequests),
 * trading higher memory footprint for strict immunity against window-boundary bursts.</p>
 */
public final class SlidingWindowLogRateLimiter implements RateLimiter {

    private static final String ALGORITHM = "SlidingWindowLog";

    private final int maxRequests;
    private final long windowMillis;
    private final TimeSource timeSource;
    private final ConcurrentHashMap<String, ArrayDeque<Long>> requestLogs = new ConcurrentHashMap<>();

    public SlidingWindowLogRateLimiter(int maxRequests, long windowMillis) {
        this(maxRequests, windowMillis, TimeSource.monotonic());
    }

    public SlidingWindowLogRateLimiter(int maxRequests, long windowMillis, TimeSource timeSource) {
        if (maxRequests <= 0) {
            throw new IllegalArgumentException("maxRequests must be > 0");
        }
        if (windowMillis <= 0) {
            throw new IllegalArgumentException("windowMillis must be > 0");
        }
        this.maxRequests = maxRequests;
        this.windowMillis = windowMillis;
        this.timeSource = Objects.requireNonNull(timeSource, "timeSource must not be null");
    }

    @Override
    public RateLimitDecision tryAcquire(String clientId, int permits) {
        validateClientId(clientId);
        if (permits <= 0) {
            throw new IllegalArgumentException("permits must be > 0");
        }

        final long now = timeSource.nowMillis();
        if (permits > maxRequests) {
            return RateLimitDecision.reject(clientId, ALGORITHM, windowMillis, maxRequests, now);
        }

        final ArrayDeque<Long> timestamps = requestLogs.computeIfAbsent(clientId, ignored -> new ArrayDeque<>());
        synchronized (timestamps) {
            evictExpired(timestamps, now);
            if (timestamps.size() + permits <= maxRequests) {
                for (int i = 0; i < permits; i++) {
                    timestamps.addLast(now);
                }
                final long remaining = maxRequests - timestamps.size();
                return RateLimitDecision.allow(clientId, ALGORITHM, remaining, maxRequests, now);
            }

            // Compute exact wait time until enough oldest entries expire to fit `permits`.
            final int neededEvictions = (timestamps.size() + permits) - maxRequests;
            long unlockTimestamp = now;
            int seen = 0;
            for (Long ts : timestamps) {
                seen++;
                if (seen == neededEvictions) {
                    unlockTimestamp = ts + windowMillis;
                    break;
                }
            }
            final long retryAfterMillis = Math.max(1L, unlockTimestamp - now);
            return RateLimitDecision.reject(clientId, ALGORITHM, retryAfterMillis, maxRequests, now);
        }
    }

    private void evictExpired(ArrayDeque<Long> timestamps, long now) {
        final long cutoff = now - windowMillis;
        while (!timestamps.isEmpty() && timestamps.peekFirst() <= cutoff) {
            timestamps.pollFirst();
        }
    }

    @Override
    public String algorithmName() {
        return ALGORITHM;
    }

    @Override
    public void reset(String clientId) {
        validateClientId(clientId);
        requestLogs.remove(clientId);
    }

    @Override
    public int trackedClientCount() {
        return requestLogs.size();
    }

    public int maxRequests() {
        return maxRequests;
    }

    public long windowMillis() {
        return windowMillis;
    }

    private static void validateClientId(String clientId) {
        if (clientId == null || clientId.isBlank()) {
            throw new IllegalArgumentException("clientId must not be null or blank");
        }
    }
}
