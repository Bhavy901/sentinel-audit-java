package com.bhavygol.sentinelaudit.limiter;

/**
 * Thread-safe API rate limiter contract keyed by client identifier.
 */
public interface RateLimiter {

    /**
     * Attempts to consume a single permit for {@code clientId}.
     */
    default RateLimitDecision tryAcquire(String clientId) {
        return tryAcquire(clientId, 1);
    }

    /**
     * Attempts to atomically consume {@code permits} tokens for {@code clientId}.
     * On rejection, no permits are consumed.
     */
    RateLimitDecision tryAcquire(String clientId, int permits);

    /**
     * Human-readable name of the rate-limiting algorithm.
     */
    String algorithmName();

    /**
     * Clears tracked rate-limit state for the given client.
     */
    void reset(String clientId);

    /**
     * Returns the number of distinct clients currently tracked in memory.
     */
    int trackedClientCount();
}
