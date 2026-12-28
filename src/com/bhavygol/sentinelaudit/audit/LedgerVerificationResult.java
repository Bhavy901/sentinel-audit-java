package com.bhavygol.sentinelaudit.audit;

/**
 * Result of verifying cryptographic continuity and payload digests across an {@link AuditLedger}.
 * When {@code valid} is {@code true}, {@code compromisedIndex} is {@code -1}.
 */
public record LedgerVerificationResult(
        boolean valid,
        int entriesChecked,
        long compromisedIndex,
        String failureReason,
        String headHash,
        long verifiedAtMillis
) {
    public static LedgerVerificationResult ok(int entriesChecked, String headHash, long verifiedAtMillis) {
        return new LedgerVerificationResult(true, entriesChecked, -1L, "OK", headHash, verifiedAtMillis);
    }

    public static LedgerVerificationResult compromised(
            int entriesChecked,
            long compromisedIndex,
            String failureReason,
            String lastValidHash,
            long verifiedAtMillis
    ) {
        return new LedgerVerificationResult(false, entriesChecked, compromisedIndex, failureReason, lastValidHash, verifiedAtMillis);
    }
}
