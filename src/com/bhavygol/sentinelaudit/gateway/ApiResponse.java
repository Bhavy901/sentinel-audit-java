package com.bhavygol.sentinelaudit.gateway;

/**
 * Immutable response emitted by {@link SentinelGateway}, bound to its audit ledger anchor.
 */
public record ApiResponse(
        int statusCode,
        String body,
        boolean allowed,
        long remainingQuota,
        long retryAfterMillis,
        String auditHash,
        long auditIndex
) {
}
