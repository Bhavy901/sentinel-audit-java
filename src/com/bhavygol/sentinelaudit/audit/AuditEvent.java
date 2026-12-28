package com.bhavygol.sentinelaudit.audit;

import java.time.Instant;
import java.util.Objects;

/**
 * Immutable entry stored in the tamper-evident {@link AuditLedger}.
 *
 * <p>Canonical SHA-256 input formula:
 * {@code index + "|" + timestampMillis + "|" + clientId + "|" + action + "|" + outcome + "|" + metadata + "|" + prevHash}</p>
 */
public record AuditEvent(
        long index,
        long timestampMillis,
        String clientId,
        String action,
        String outcome,
        String metadata,
        String prevHash,
        String entryHash
) {
    public AuditEvent {
        if (index < 0) {
            throw new IllegalArgumentException("index must be >= 0");
        }
        Objects.requireNonNull(clientId, "clientId must not be null");
        Objects.requireNonNull(action, "action must not be null");
        Objects.requireNonNull(outcome, "outcome must not be null");
        Objects.requireNonNull(metadata, "metadata must not be null");
        Objects.requireNonNull(prevHash, "prevHash must not be null");
        Objects.requireNonNull(entryHash, "entryHash must not be null");
    }

    /**
     * Produces the canonical pipe-delimited string hashed into {@link #entryHash()}.
     */
    public String canonicalPayload() {
        return index + "|" + timestampMillis + "|" + clientId + "|" + action + "|"
                + outcome + "|" + metadata + "|" + prevHash;
    }

    /**
     * Serializes this event as a single-line JSON object suitable for JSONL export.
     */
    public String toJson() {
        return "{"
                + "\"index\":" + index + ","
                + "\"timestampMillis\":" + timestampMillis + ","
                + "\"timestampIso\":\"" + escapeJson(Instant.ofEpochMilli(timestampMillis).toString()) + "\","
                + "\"clientId\":\"" + escapeJson(clientId) + "\","
                + "\"action\":\"" + escapeJson(action) + "\","
                + "\"outcome\":\"" + escapeJson(outcome) + "\","
                + "\"metadata\":\"" + escapeJson(metadata) + "\","
                + "\"prevHash\":\"" + escapeJson(prevHash) + "\","
                + "\"entryHash\":\"" + escapeJson(entryHash) + "\""
                + "}";
    }

    static String escapeJson(String value) {
        final StringBuilder sb = new StringBuilder(value.length() + 16);
        for (int i = 0; i < value.length(); i++) {
            final char c = value.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.toString();
    }
}
