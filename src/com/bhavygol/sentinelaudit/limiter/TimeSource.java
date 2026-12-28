package com.bhavygol.sentinelaudit.limiter;

/**
 * Abstraction over wall-clock or monotonic time in milliseconds.
 * Injecting a controllable implementation makes rate-limiter and ledger tests
 * deterministic without relying on {@code Thread.sleep}.
 */
@FunctionalInterface
public interface TimeSource {

    /**
     * Returns the current timestamp in milliseconds.
     */
    long nowMillis();

    /**
     * Wall-clock time source backed by {@link System#currentTimeMillis()}.
     */
    static TimeSource system() {
        return System::currentTimeMillis;
    }

    /**
     * Monotonic time source anchored to the wall clock at creation time.
     * Immune to NTP backward jumps while still producing epoch-aligned timestamps.
     */
    static TimeSource monotonic() {
        final long startWallMillis = System.currentTimeMillis();
        final long startNano = System.nanoTime();
        return () -> startWallMillis + ((System.nanoTime() - startNano) / 1_000_000L);
    }
}
