package com.bhavygol.sentinelaudit.gateway;

import com.bhavygol.sentinelaudit.audit.AuditEvent;
import com.bhavygol.sentinelaudit.audit.AuditLedger;
import com.bhavygol.sentinelaudit.audit.LedgerVerificationResult;
import com.bhavygol.sentinelaudit.limiter.RateLimitDecision;
import com.bhavygol.sentinelaudit.limiter.RateLimiter;

import java.util.Objects;
import java.util.function.Function;

/**
 * Zero-trust API gateway facade combining per-client rate limiting with
 * mandatory tamper-evident audit logging for every request outcome.
 */
public final class SentinelGateway {

    private final RateLimiter rateLimiter;
    private final AuditLedger auditLedger;
    private final Function<ApiRequest, String> upstreamHandler;

    public SentinelGateway(RateLimiter rateLimiter, AuditLedger auditLedger) {
        this(
                rateLimiter,
                auditLedger,
                req -> "OK " + req.method() + " " + req.path() + " [reqId=" + req.requestId() + "]"
        );
    }

    public SentinelGateway(
            RateLimiter rateLimiter,
            AuditLedger auditLedger,
            Function<ApiRequest, String> upstreamHandler
    ) {
        this.rateLimiter = Objects.requireNonNull(rateLimiter, "rateLimiter must not be null");
        this.auditLedger = Objects.requireNonNull(auditLedger, "auditLedger must not be null");
        this.upstreamHandler = Objects.requireNonNull(upstreamHandler, "upstreamHandler must not be null");
    }

    /**
     * Evaluates an incoming request under fail-closed validation, rate limiting,
     * and synchronous audit-ledger append before returning the response.
     */
    public ApiResponse handle(ApiRequest request) {
        if (request == null || isBlank(request.clientId()) || isBlank(request.method()) || isBlank(request.path())) {
            final String clientId = (request == null || isBlank(request.clientId())) ? "anonymous" : request.clientId();
            final String action = (request == null) ? "INVALID_REQUEST" : (request.method() + " " + request.path()).trim();
            final String reqId = (request == null) ? "none" : request.requestId();
            final AuditEvent event = auditLedger.append(
                    clientId,
                    action.isEmpty() ? "INVALID_REQUEST" : action,
                    "DENY_INVALID_REQUEST",
                    "reqId=" + reqId + ";reason=missing_required_fields"
            );
            return new ApiResponse(
                    400,
                    "Bad Request: clientId, method, and path are required",
                    false,
                    0L,
                    0L,
                    event.entryHash(),
                    event.index()
            );
        }

        final String action = request.method() + " " + request.path();
        final RateLimitDecision decision = rateLimiter.tryAcquire(request.clientId());

        if (!decision.allowed()) {
            final String meta = "reqId=" + request.requestId()
                    + ";alg=" + decision.algorithm()
                    + ";retryAfterMs=" + decision.retryAfterMillis()
                    + ";limit=" + decision.limit();
            final AuditEvent event = auditLedger.append(request.clientId(), action, "DENY_RATE_LIMIT", meta);
            return new ApiResponse(
                    429,
                    "Too Many Requests: retry after " + decision.retryAfterMillis() + " ms",
                    false,
                    0L,
                    decision.retryAfterMillis(),
                    event.entryHash(),
                    event.index()
            );
        }

        final String responseBody = upstreamHandler.apply(request);
        final String meta = "reqId=" + request.requestId()
                + ";alg=" + decision.algorithm()
                + ";remaining=" + decision.remaining()
                + ";summary=" + request.payloadSummary();
        final AuditEvent event = auditLedger.append(request.clientId(), action, "ALLOW", meta);
        return new ApiResponse(
                200,
                responseBody,
                true,
                decision.remaining(),
                0L,
                event.entryHash(),
                event.index()
        );
    }

    public LedgerVerificationResult verifyIntegrity() {
        return auditLedger.verify();
    }

    public RateLimiter rateLimiter() {
        return rateLimiter;
    }

    public AuditLedger auditLedger() {
        return auditLedger;
    }

    private static boolean isBlank(String value) {
        return value == null || value.isBlank();
    }
}
