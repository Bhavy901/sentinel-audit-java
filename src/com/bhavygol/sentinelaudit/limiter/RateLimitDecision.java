package com.bhavygol.sentinelaudit.limiter;

/**
 * Immutable result returned by a {@link RateLimiter} evaluation.
 */
public record RateLimitDecision(
        boolean allowed,
        long remaining,
        long retryAfterMillis,
        long limit,
        String algorithm,
        String clientId,
        long evaluatedAtMillis
) {
    public static RateLimitDecision allow(
            String clientId,
            String algorithm,
            long remaining,
            long limit,
            long evaluatedAtMillis
    ) {
        return new RateLimitDecision(true, Math.max(0L, remaining), 0L, limit, algorithm, clientId, evaluatedAtMillis);
    }

    public static RateLimitDecision reject(
            String clientId,
            String algorithm,
            long retryAfterMillis,
            long limit,
            long evaluatedAtMillis
    ) {
        return new RateLimitDecision(false, 0L, Math.max(1L, retryAfterMillis), limit, algorithm, clientId, evaluatedAtMillis);
    }
}
