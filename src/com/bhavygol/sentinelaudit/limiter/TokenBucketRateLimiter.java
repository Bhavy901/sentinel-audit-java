package com.bhavygol.sentinelaudit.limiter;

import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Thread-safe Token Bucket rate limiter with O(1) memory per active client.
 *
 * <p>Each client maintains a dedicated bucket guarded by a fine-grained lock
 * so unrelated clients never contend on the same monitor. Tokens refill
 * continuously based on elapsed time from the injected {@link TimeSource}.</p>
 */
public final class TokenBucketRateLimiter implements RateLimiter {

    private static final String ALGORITHM = "TokenBucket";

    private final long capacity;
    private final double refillTokensPerSecond;
    private final double refillTokensPerMillis;
    private final TimeSource timeSource;
    private final ConcurrentHashMap<String, BucketState> buckets = new ConcurrentHashMap<>();

    public TokenBucketRateLimiter(long capacity, double refillTokensPerSecond) {
        this(capacity, refillTokensPerSecond, TimeSource.monotonic());
    }

    public TokenBucketRateLimiter(long capacity, double refillTokensPerSecond, TimeSource timeSource) {
        if (capacity <= 0) {
            throw new IllegalArgumentException("capacity must be > 0");
        }
        if (!Double.isFinite(refillTokensPerSecond) || refillTokensPerSecond <= 0.0) {
            throw new IllegalArgumentException("refillTokensPerSecond must be finite and > 0");
        }
        this.capacity = capacity;
        this.refillTokensPerSecond = refillTokensPerSecond;
        this.refillTokensPerMillis = refillTokensPerSecond / 1_000.0;
        this.timeSource = Objects.requireNonNull(timeSource, "timeSource must not be null");
    }

    @Override
    public RateLimitDecision tryAcquire(String clientId, int permits) {
        validateClientId(clientId);
        if (permits <= 0) {
            throw new IllegalArgumentException("permits must be > 0");
        }

        final long now = timeSource.nowMillis();
        if (permits > capacity) {
            return RateLimitDecision.reject(clientId, ALGORITHM, Long.MAX_VALUE / 4, capacity, now);
        }

        final BucketState state = buckets.computeIfAbsent(clientId, ignored -> new BucketState(capacity, now));
        synchronized (state) {
            refill(state, now);
            if (state.tokens + 1e-9 >= permits) {
                state.tokens = Math.max(0.0, state.tokens - permits);
                final long remaining = (long) Math.floor(state.tokens + 1e-9);
                return RateLimitDecision.allow(clientId, ALGORITHM, remaining, capacity, now);
            }
            final double deficit = permits - state.tokens;
            final long retryAfterMillis = Math.max(1L, (long) Math.ceil((deficit / refillTokensPerMillis) - 1e-9));
            return RateLimitDecision.reject(clientId, ALGORITHM, retryAfterMillis, capacity, now);
        }
    }

    private void refill(BucketState state, long now) {
        // Guard against backward wall-clock jumps: only refill on forward progress.
        if (now <= state.lastRefillMillis) {
            return;
        }
        final long elapsedMillis = now - state.lastRefillMillis;
        state.tokens = Math.min(capacity, state.tokens + (elapsedMillis * refillTokensPerMillis));
        state.lastRefillMillis = now;
    }

    @Override
    public String algorithmName() {
        return ALGORITHM;
    }

    @Override
    public void reset(String clientId) {
        validateClientId(clientId);
        buckets.remove(clientId);
    }

    @Override
    public int trackedClientCount() {
        return buckets.size();
    }

    public long capacity() {
        return capacity;
    }

    public double refillTokensPerSecond() {
        return refillTokensPerSecond;
    }

    private static void validateClientId(String clientId) {
        if (clientId == null || clientId.isBlank()) {
            throw new IllegalArgumentException("clientId must not be null or blank");
        }
    }

    private static final class BucketState {
        double tokens;
        long lastRefillMillis;

        BucketState(double initialTokens, long createdAtMillis) {
            this.tokens = initialTokens;
            this.lastRefillMillis = createdAtMillis;
        }
    }
}
