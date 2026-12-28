package com.bhavygol.sentinelaudit.audit;

import com.bhavygol.sentinelaudit.limiter.TimeSource;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;

/**
 * Thread-safe, append-only, SHA-256 hash-chained audit ledger.
 *
 * <p>Every appended entry commits to its own fields and the previous entry's
 * digest, starting from a deterministic 64-zero genesis hash. Any post-hoc
 * modification, deletion, duplication, or reordering breaks chain verification
 * at the earliest affected index.</p>
 */
public final class AuditLedger {

    public static final String GENESIS_HASH = "0".repeat(64);
    private static final HexFormat HEX = HexFormat.of();

    private final TimeSource timeSource;
    private final List<AuditEvent> entries = new ArrayList<>();
    private String headHash = GENESIS_HASH;

    public AuditLedger() {
        this(TimeSource.monotonic());
    }

    public AuditLedger(TimeSource timeSource) {
        this.timeSource = Objects.requireNonNull(timeSource, "timeSource must not be null");
    }

    /**
     * Atomically assigns the next sequence index, links {@code prevHash},
     * computes the SHA-256 digest, and appends the immutable {@link AuditEvent}.
     */
    public synchronized AuditEvent append(String clientId, String action, String outcome, String metadata) {
        final String safeClientId = requireNonBlank(clientId, "clientId");
        final String safeAction = requireNonBlank(action, "action");
        final String safeOutcome = requireNonBlank(outcome, "outcome");
        final String safeMetadata = metadata == null ? "" : metadata;

        final long index = entries.size();
        final long timestampMillis = timeSource.nowMillis();
        final String prevHash = headHash;
        final String entryHash = computeHash(
                index, timestampMillis, safeClientId, safeAction, safeOutcome, safeMetadata, prevHash
        );

        final AuditEvent event = new AuditEvent(
                index, timestampMillis, safeClientId, safeAction, safeOutcome, safeMetadata, prevHash, entryHash
        );
        entries.add(event);
        headHash = entryHash;
        return event;
    }

    /**
     * Returns an immutable snapshot of all events currently recorded.
     */
    public synchronized List<AuditEvent> snapshot() {
        return List.copyOf(entries);
    }

    public synchronized int size() {
        return entries.size();
    }

    public synchronized String headHash() {
        return headHash;
    }

    /**
     * Verifies the full hash chain stored in this ledger.
     */
    public synchronized LedgerVerificationResult verify() {
        return verifyChain(entries, timeSource.nowMillis());
    }

    /**
     * Verifies an external or cloned event sequence against the deterministic genesis hash.
     */
    public static LedgerVerificationResult verifyChain(List<AuditEvent> chain) {
        return verifyChain(chain, System.currentTimeMillis());
    }

    private static LedgerVerificationResult verifyChain(List<AuditEvent> chain, long verifiedAtMillis) {
        Objects.requireNonNull(chain, "chain must not be null");
        String expectedPrevHash = GENESIS_HASH;
        int checked = 0;

        for (int i = 0; i < chain.size(); i++) {
            final AuditEvent event = chain.get(i);
            if (event == null) {
                return LedgerVerificationResult.compromised(
                        checked, i, "Null entry encountered in chain", expectedPrevHash, verifiedAtMillis
                );
            }
            if (event.index() != i) {
                return LedgerVerificationResult.compromised(
                        checked,
                        i,
                        "Sequence discontinuity: expected index " + i + " but found " + event.index()
                                + " (possible deletion, insertion, or reordering)",
                        expectedPrevHash,
                        verifiedAtMillis
                );
            }
            if (!expectedPrevHash.equals(event.prevHash())) {
                return LedgerVerificationResult.compromised(
                        checked,
                        event.index(),
                        "Previous hash mismatch at index " + event.index()
                                + ": expected " + abbreviate(expectedPrevHash)
                                + " but found " + abbreviate(event.prevHash()),
                        expectedPrevHash,
                        verifiedAtMillis
                );
            }
            final String recomputedHash = computeHash(
                    event.index(),
                    event.timestampMillis(),
                    event.clientId(),
                    event.action(),
                    event.outcome(),
                    event.metadata(),
                    event.prevHash()
            );
            if (!recomputedHash.equals(event.entryHash())) {
                return LedgerVerificationResult.compromised(
                        checked,
                        event.index(),
                        "Digest mismatch at index " + event.index()
                                + ": expected " + abbreviate(recomputedHash)
                                + " but found " + abbreviate(event.entryHash())
                                + " (payload or hash tampered)",
                        expectedPrevHash,
                        verifiedAtMillis
                );
            }
            expectedPrevHash = event.entryHash();
            checked++;
        }

        return LedgerVerificationResult.ok(checked, expectedPrevHash, verifiedAtMillis);
    }

    /**
     * Exports the ledger as newline-delimited JSON (JSONL).
     */
    public synchronized String exportJsonl() {
        final StringBuilder sb = new StringBuilder(entries.size() * 256);
        for (AuditEvent event : entries) {
            sb.append(event.toJson()).append('\n');
        }
        return sb.toString();
    }

    /**
     * Writes the JSONL export to disk using UTF-8 encoding.
     */
    public synchronized void writeJsonlTo(Path path) throws IOException {
        Objects.requireNonNull(path, "path must not be null");
        Files.writeString(path, exportJsonl(), StandardCharsets.UTF_8);
    }

    /**
     * Computes lowercase hex SHA-256 over the canonical pipe-delimited payload:
     * {@code index + "|" + timestampMillis + "|" + clientId + "|" + action + "|" + outcome + "|" + metadata + "|" + prevHash}.
     */
    public static String computeHash(
            long index,
            long timestampMillis,
            String clientId,
            String action,
            String outcome,
            String metadata,
            String prevHash
    ) {
        final String canonical = index + "|" + timestampMillis + "|" + clientId + "|" + action + "|"
                + outcome + "|" + metadata + "|" + prevHash;
        return sha256Hex(canonical);
    }

    public static String sha256Hex(String input) {
        try {
            final MessageDigest digest = MessageDigest.getInstance("SHA-256");
            final byte[] hashBytes = digest.digest(input.getBytes(StandardCharsets.UTF_8));
            return HEX.formatHex(hashBytes);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm unavailable in JVM", e);
        }
    }

    private static String abbreviate(String hash) {
        return hash.length() <= 12 ? hash : hash.substring(0, 12) + "...";
    }

    private static String requireNonBlank(String value, String field) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(field + " must not be null or blank");
        }
        return value;
    }
}
