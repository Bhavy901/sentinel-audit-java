package com.bhavygol.sentinelaudit.gateway;

/**
 * Immutable incoming API request evaluated by {@link SentinelGateway}.
 */
public record ApiRequest(
        String requestId,
        String clientId,
        String method,
        String path,
        String payloadSummary
) {
    public ApiRequest {
        if (requestId == null) {
            requestId = "";
        }
        if (method == null) {
            method = "";
        }
        if (path == null) {
            path = "";
        }
        if (payloadSummary == null) {
            payloadSummary = "";
        }
    }
}
