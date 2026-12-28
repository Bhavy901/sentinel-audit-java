package com.bhavygol.sentinelaudit;

import com.bhavygol.sentinelaudit.audit.AuditEvent;
import com.bhavygol.sentinelaudit.audit.AuditLedger;
import com.bhavygol.sentinelaudit.audit.LedgerVerificationResult;
import com.bhavygol.sentinelaudit.gateway.ApiRequest;
import com.bhavygol.sentinelaudit.gateway.ApiResponse;
import com.bhavygol.sentinelaudit.gateway.SentinelGateway;
import com.bhavygol.sentinelaudit.limiter.RateLimitDecision;
import com.bhavygol.sentinelaudit.limiter.SlidingWindowLogRateLimiter;
import com.bhavygol.sentinelaudit.limiter.TokenBucketRateLimiter;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Self-contained assertion test suite for {@code sentinel-audit-java}.
 * Zero external test framework dependencies; exits non-zero on any failure.
 */
public final class SentinelAuditTest {

    private static int passed = 0;
    private static int failed = 0;

    private SentinelAuditTest() {
    }

    public static void main(String[] args) {
        System.out.println("Running sentinel-audit-java test suite...");
        System.out.println("--------------------------------------------------------------------------");

        run("TokenBucket deterministic burst, refill, cap, and retryAfter", SentinelAuditTest::testTokenBucketDeterministicBurstAndRefill);
        run("TokenBucket backward clock-skew safety", SentinelAuditTest::testTokenBucketClockSkewSafety);
        run("SlidingWindowLog half-open boundary eviction", SentinelAuditTest::testSlidingWindowBoundaryEviction);
        run("Per-client isolation and reset semantics", SentinelAuditTest::testPerClientIsolation);
        run("Atomic multi-permit acquisition (all-or-nothing)", SentinelAuditTest::testMultiPermitAcquisition);
        run("Input validation guards on limiters and ledger", SentinelAuditTest::testInputValidationGuards);
        run("TokenBucket 16-thread exact concurrency safety", SentinelAuditTest::testTokenBucketConcurrency16Threads);
        run("SlidingWindowLog 16-thread exact concurrency safety", SentinelAuditTest::testSlidingWindowConcurrency16Threads);
        run("AuditLedger SHA-256 chain integrity and canonical formula", SentinelAuditTest::testAuditLedgerHashChainIntegrity);
        run("AuditLedger payload, timestamp, prevHash, and entryHash tamper detection", SentinelAuditTest::testAuditLedgerPayloadTamperDetection);
        run("AuditLedger deleted, duplicated, and reordered block detection", SentinelAuditTest::testAuditLedgerDeletedAndReorderedBlockDetection);
        run("AuditLedger 16-thread concurrent append ordering and continuity", SentinelAuditTest::testAuditLedgerConcurrentAppends16Threads);
        run("AuditLedger JSONL export escaping", SentinelAuditTest::testAuditLedgerJsonlExportEscaping);
        run("SentinelGateway allow/deny/invalid-request auditing", SentinelAuditTest::testGatewayAllowDenyAndInvalidRequestAuditing);
        run("SentinelGateway 16-thread concurrent stress and full verification", SentinelAuditTest::testGatewayConcurrentStressAndVerify);

        System.out.println("--------------------------------------------------------------------------");
        System.out.printf("Results: %d passed, %d failed (total %d)%n", passed, failed, passed + failed);
        if (failed > 0) {
            System.exit(1);
        }
    }

    private static void testTokenBucketDeterministicBurstAndRefill() {
        final TestClock clock = new TestClock(10_000L);
        final TokenBucketRateLimiter limiter = new TokenBucketRateLimiter(3, 2.0, clock::now);

        assertTrue(limiter.tryAcquire("c1").allowed(), "1st burst request allowed");
        assertTrue(limiter.tryAcquire("c1").allowed(), "2nd burst request allowed");
        final RateLimitDecision third = limiter.tryAcquire("c1");
        assertTrue(third.allowed(), "3rd burst request allowed");
        assertEquals(0L, third.remaining(), "remaining should be 0 after full burst");

        final RateLimitDecision denied = limiter.tryAcquire("c1");
        assertFalse(denied.allowed(), "4th burst request rejected");
        assertEquals(500L, denied.retryAfterMillis(), "retryAfter should be 500ms at 2 tokens/sec");

        clock.advance(250L);
        final RateLimitDecision stillDenied = limiter.tryAcquire("c1");
        assertFalse(stillDenied.allowed(), "0.5 token is insufficient");
        assertEquals(250L, stillDenied.retryAfterMillis(), "remaining wait should be 250ms");

        clock.advance(250L);
        assertTrue(limiter.tryAcquire("c1").allowed(), "1.0 full token after 500ms should allow");

        clock.advance(10_000L);
        final RateLimitDecision capped = limiter.tryAcquire("c1");
        assertTrue(capped.allowed(), "request allowed after long idle");
        assertEquals(2L, capped.remaining(), "bucket must cap at capacity (3 - 1 = 2)");
    }

    private static void testTokenBucketClockSkewSafety() {
        final TestClock clock = new TestClock(50_000L);
        final TokenBucketRateLimiter limiter = new TokenBucketRateLimiter(2, 1.0, clock::now);
        assertTrue(limiter.tryAcquire("skew").allowed(), "initial acquire allowed");
        clock.set(40_000L);
        final RateLimitDecision second = limiter.tryAcquire("skew");
        assertTrue(second.allowed(), "backward clock jump must not break token balance");
        assertEquals(0L, second.remaining(), "tokens must remain accurate without negative refill");
        assertFalse(limiter.tryAcquire("skew").allowed(), "bucket still empty after backward clock");
    }

    private static void testSlidingWindowBoundaryEviction() {
        final TestClock clock = new TestClock(1_000L);
        final SlidingWindowLogRateLimiter limiter = new SlidingWindowLogRateLimiter(3, 1_000L, clock::now);

        assertTrue(limiter.tryAcquire("w1").allowed(), "t=1000 allowed");
        clock.set(1_200L);
        assertTrue(limiter.tryAcquire("w1").allowed(), "t=1200 allowed");
        clock.set(1_999L);
        assertTrue(limiter.tryAcquire("w1").allowed(), "t=1999 allowed");

        final RateLimitDecision blocked = limiter.tryAcquire("w1");
        assertFalse(blocked.allowed(), "4th request inside [1000,1999] must be rejected");
        assertEquals(1L, blocked.retryAfterMillis(), "oldest timestamp at 1000 expires at 2000 (1ms away)");

        // Exactly at t=2000, timestamp 1000 leaves the half-open window (1000, 2000].
        clock.set(2_000L);
        final RateLimitDecision admitted = limiter.tryAcquire("w1");
        assertTrue(admitted.allowed(), "t=2000 should evict t=1000 and allow 1 request");
        assertEquals(0L, admitted.remaining(), "window now holds 1200, 1999, 2000");

        clock.set(2_100L);
        final RateLimitDecision boundaryBlocked = limiter.tryAcquire("w1");
        assertFalse(boundaryBlocked.allowed(), "t=2100 must still reject because t=1200 is active");
        assertEquals(100L, boundaryBlocked.retryAfterMillis(), "t=1200 expires at t=2200 (100ms away)");

        clock.set(2_200L);
        assertTrue(limiter.tryAcquire("w1").allowed(), "t=2200 should evict t=1200");
    }

    private static void testPerClientIsolation() {
        final TestClock clock = new TestClock(1_000L);
        final TokenBucketRateLimiter tb = new TokenBucketRateLimiter(1, 1.0, clock::now);
        assertTrue(tb.tryAcquire("alice").allowed(), "alice 1st allowed");
        assertFalse(tb.tryAcquire("alice").allowed(), "alice 2nd blocked");
        assertTrue(tb.tryAcquire("bob").allowed(), "bob unaffected by alice");
        assertEquals(2, tb.trackedClientCount(), "2 tracked clients");
        tb.reset("alice");
        assertEquals(1, tb.trackedClientCount(), "1 tracked client after resetting alice");
        assertTrue(tb.tryAcquire("alice").allowed(), "alice allowed immediately after reset");

        final SlidingWindowLogRateLimiter sw = new SlidingWindowLogRateLimiter(1, 1_000L, clock::now);
        assertTrue(sw.tryAcquire("alice").allowed(), "sw alice 1st allowed");
        assertFalse(sw.tryAcquire("alice").allowed(), "sw alice 2nd blocked");
        assertTrue(sw.tryAcquire("bob").allowed(), "sw bob unaffected");
    }

    private static void testMultiPermitAcquisition() {
        final TestClock clock = new TestClock(0L);
        final TokenBucketRateLimiter tb = new TokenBucketRateLimiter(5, 1.0, clock::now);
        assertTrue(tb.tryAcquire("batch", 3).allowed(), "3 permits from 5 allowed");
        assertFalse(tb.tryAcquire("batch", 3).allowed(), "3 permits from remaining 2 rejected");
        final RateLimitDecision twoLeft = tb.tryAcquire("batch", 2);
        assertTrue(twoLeft.allowed(), "failed 3-permit acquire must not consume the remaining 2");
        assertEquals(0L, twoLeft.remaining(), "0 remaining after consuming 2");
        assertFalse(tb.tryAcquire("batch", 6).allowed(), "request exceeding capacity must be rejected");

        final SlidingWindowLogRateLimiter sw = new SlidingWindowLogRateLimiter(4, 1_000L, clock::now);
        assertTrue(sw.tryAcquire("batch", 3).allowed(), "sw 3 permits allowed");
        assertFalse(sw.tryAcquire("batch", 2).allowed(), "sw 2 permits rejected atomically");
        assertTrue(sw.tryAcquire("batch", 1).allowed(), "sw remaining 1 permit still intact");
    }

    private static void testInputValidationGuards() {
        assertThrows(IllegalArgumentException.class, () -> new TokenBucketRateLimiter(0, 1.0), "capacity=0");
        assertThrows(IllegalArgumentException.class, () -> new TokenBucketRateLimiter(1, 0.0), "rate=0");
        assertThrows(IllegalArgumentException.class, () -> new TokenBucketRateLimiter(1, Double.NaN), "rate=NaN");
        assertThrows(IllegalArgumentException.class, () -> new SlidingWindowLogRateLimiter(0, 100), "maxRequests=0");
        assertThrows(IllegalArgumentException.class, () -> new SlidingWindowLogRateLimiter(1, 0), "window=0");
        final TokenBucketRateLimiter tb = new TokenBucketRateLimiter(1, 1.0);
        assertThrows(IllegalArgumentException.class, () -> tb.tryAcquire("  "), "blank clientId");
        assertThrows(IllegalArgumentException.class, () -> tb.tryAcquire("ok", 0), "permits=0");
        final AuditLedger ledger = new AuditLedger();
        assertThrows(IllegalArgumentException.class, () -> ledger.append("", "GET /a", "ALLOW", ""), "blank ledger clientId");
    }

    private static void testTokenBucketConcurrency16Threads() throws InterruptedException {
        final int threads = 16;
        final int capacity = 250;
        final int attemptsPerThread = 200;
        final TestClock frozenClock = new TestClock(100_000L);
        final TokenBucketRateLimiter limiter = new TokenBucketRateLimiter(capacity, 1.0, frozenClock::now);

        final int allowed = runConcurrentRace(threads, attemptsPerThread, () -> limiter.tryAcquire("hot-key").allowed());
        assertEquals(capacity, allowed, "exactly `capacity` requests must succeed under 16-thread contention");
    }

    private static void testSlidingWindowConcurrency16Threads() throws InterruptedException {
        final int threads = 16;
        final int maxRequests = 250;
        final int attemptsPerThread = 200;
        final TestClock frozenClock = new TestClock(100_000L);
        final SlidingWindowLogRateLimiter limiter = new SlidingWindowLogRateLimiter(maxRequests, 60_000L, frozenClock::now);

        final int allowed = runConcurrentRace(threads, attemptsPerThread, () -> limiter.tryAcquire("hot-key").allowed());
        assertEquals(maxRequests, allowed, "exactly `maxRequests` requests must succeed under 16-thread contention");
    }

    private static void testAuditLedgerHashChainIntegrity() {
        final TestClock clock = new TestClock(1_700_000_000_000L);
        final AuditLedger ledger = new AuditLedger(clock::now);

        assertTrue(ledger.verify().valid(), "empty ledger is valid");
        assertEquals(AuditLedger.GENESIS_HASH, ledger.headHash(), "empty head is genesis hash");

        final AuditEvent e0 = ledger.append("svc-a", "POST /login", "ALLOW", "ip=10.0.0.1");
        final String expectedHash0 = AuditLedger.sha256Hex(
                "0|1700000000000|svc-a|POST /login|ALLOW|ip=10.0.0.1|" + AuditLedger.GENESIS_HASH
        );
        assertEquals(0L, e0.index(), "genesis entry index is 0");
        assertEquals(AuditLedger.GENESIS_HASH, e0.prevHash(), "genesis prevHash matches constant");
        assertEquals(expectedHash0, e0.entryHash(), "SHA-256 digest matches documented canonical formula");

        clock.advance(42L);
        final AuditEvent e1 = ledger.append("svc-b", "GET /secrets", "DENY_RATE_LIMIT", "retryAfterMs=100");
        assertEquals(1L, e1.index(), "second entry index is 1");
        assertEquals(e0.entryHash(), e1.prevHash(), "second entry chains to first entry hash");

        final LedgerVerificationResult result = ledger.verify();
        assertTrue(result.valid(), "populated ledger passes verification");
        assertEquals(2, result.entriesChecked(), "2 entries verified");
        assertEquals(-1L, result.compromisedIndex(), "compromisedIndex is -1 when valid");
        assertEquals(e1.entryHash(), result.headHash(), "headHash equals last entry hash");
    }

    private static void testAuditLedgerPayloadTamperDetection() {
        final TestClock clock = new TestClock(5_000L);
        final AuditLedger ledger = new AuditLedger(clock::now);
        ledger.append("u0", "ACT0", "ALLOW", "m0");
        clock.advance(10);
        ledger.append("u1", "ACT1", "ALLOW", "m1");
        clock.advance(10);
        ledger.append("u2", "ACT2", "DENY", "m2");
        clock.advance(10);
        ledger.append("u3", "ACT3", "ALLOW", "m3");

        final List<AuditEvent> base = ledger.snapshot();

        // Tamper metadata at index 2
        final List<AuditEvent> badMeta = new ArrayList<>(base);
        final AuditEvent e2 = badMeta.get(2);
        badMeta.set(2, new AuditEvent(e2.index(), e2.timestampMillis(), e2.clientId(), e2.action(), e2.outcome(), "TAMPERED", e2.prevHash(), e2.entryHash()));
        final LedgerVerificationResult rMeta = AuditLedger.verifyChain(badMeta);
        assertFalse(rMeta.valid(), "metadata tamper must fail");
        assertEquals(2L, rMeta.compromisedIndex(), "must pinpoint index 2");

        // Tamper timestamp at index 1
        final List<AuditEvent> badTime = new ArrayList<>(base);
        final AuditEvent e1 = badTime.get(1);
        badTime.set(1, new AuditEvent(e1.index(), e1.timestampMillis() + 1, e1.clientId(), e1.action(), e1.outcome(), e1.metadata(), e1.prevHash(), e1.entryHash()));
        final LedgerVerificationResult rTime = AuditLedger.verifyChain(badTime);
        assertFalse(rTime.valid(), "timestamp tamper must fail");
        assertEquals(1L, rTime.compromisedIndex(), "must pinpoint index 1");

        // Recompute entryHash of index 1 to try hiding payload edit without updating index 2's prevHash
        final List<AuditEvent> rehashedOne = new ArrayList<>(base);
        final String forgedHash = AuditLedger.computeHash(
                e1.index(), e1.timestampMillis(), e1.clientId(), e1.action(), "FORGED", e1.metadata(), e1.prevHash()
        );
        rehashedOne.set(1, new AuditEvent(e1.index(), e1.timestampMillis(), e1.clientId(), e1.action(), "FORGED", e1.metadata(), e1.prevHash(), forgedHash));
        final LedgerVerificationResult rChainBreak = AuditLedger.verifyChain(rehashedOne);
        assertFalse(rChainBreak.valid(), "forging single block hash must break downstream link");
        assertEquals(2L, rChainBreak.compromisedIndex(), "downstream prevHash mismatch caught at index 2");
    }

    private static void testAuditLedgerDeletedAndReorderedBlockDetection() {
        final TestClock clock = new TestClock(9_000L);
        final AuditLedger ledger = new AuditLedger(clock::now);
        for (int i = 0; i < 4; i++) {
            ledger.append("u" + i, "OP_" + i, "ALLOW", "k=" + i);
            clock.advance(5);
        }
        final List<AuditEvent> base = ledger.snapshot();

        final List<AuditEvent> deleteGenesis = new ArrayList<>(base);
        deleteGenesis.remove(0);
        final LedgerVerificationResult rGenesis = AuditLedger.verifyChain(deleteGenesis);
        assertFalse(rGenesis.valid(), "deleting genesis must fail");
        assertEquals(0L, rGenesis.compromisedIndex(), "genesis deletion caught at position 0");

        final List<AuditEvent> deleteMiddle = new ArrayList<>(base);
        deleteMiddle.remove(2);
        final LedgerVerificationResult rMiddle = AuditLedger.verifyChain(deleteMiddle);
        assertFalse(rMiddle.valid(), "deleting middle block must fail");
        assertEquals(2L, rMiddle.compromisedIndex(), "middle deletion caught at position 2");

        final List<AuditEvent> dup = new ArrayList<>(base);
        dup.add(1, base.get(1));
        final LedgerVerificationResult rDup = AuditLedger.verifyChain(dup);
        assertFalse(rDup.valid(), "duplicating block must fail");
        assertEquals(2L, rDup.compromisedIndex(), "duplicate caught at position 2");

        final List<AuditEvent> swap = new ArrayList<>(base);
        swap.set(1, base.get(2));
        swap.set(2, base.get(1));
        final LedgerVerificationResult rSwap = AuditLedger.verifyChain(swap);
        assertFalse(rSwap.valid(), "swapping blocks must fail");
        assertEquals(1L, rSwap.compromisedIndex(), "swap caught at position 1");
    }

    private static void testAuditLedgerConcurrentAppends16Threads() throws InterruptedException {
        final int threads = 16;
        final int perThread = 250;
        final int expected = threads * perThread;
        final AuditLedger ledger = new AuditLedger();

        final CountDownLatch start = new CountDownLatch(1);
        final CountDownLatch done = new CountDownLatch(threads);
        final ExecutorService pool = Executors.newFixedThreadPool(threads);
        for (int t = 0; t < threads; t++) {
            final int id = t;
            pool.execute(() -> {
                try {
                    start.await();
                    for (int i = 0; i < perThread; i++) {
                        ledger.append("worker-" + id, "WRITE", "ALLOW", "seq=" + i);
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } finally {
                    done.countDown();
                }
            });
        }
        start.countDown();
        done.await();
        pool.shutdown();
        pool.awaitTermination(5, TimeUnit.SECONDS);

        assertEquals(expected, ledger.size(), "all concurrent appends must be recorded");
        final LedgerVerificationResult verification = ledger.verify();
        assertTrue(verification.valid(), "concurrently appended hash chain must be strictly valid");
        assertEquals(expected, verification.entriesChecked(), "all entries verified");
    }

    private static void testAuditLedgerJsonlExportEscaping() {
        final TestClock clock = new TestClock(1_700_000_000_000L);
        final AuditLedger ledger = new AuditLedger(clock::now);
        ledger.append("c1", "POST /note", "ALLOW", "msg=\"hello\\world\"\nline2\tend\u0007");
        ledger.append("c2", "GET /note", "ALLOW", "clean");

        final String jsonl = ledger.exportJsonl();
        final String[] lines = jsonl.stripTrailing().split("\n");
        assertEquals(2, lines.length, "JSONL must contain exactly one line per event");
        assertTrue(lines[0].contains("\\\"hello\\\\world\\\"\\nline2\\tend\\u0007"), "special chars must be JSON-escaped");
    }

    private static void testGatewayAllowDenyAndInvalidRequestAuditing() {
        final TestClock clock = new TestClock(2_000L);
        final AtomicInteger handlerCalls = new AtomicInteger();
        final SentinelGateway gateway = new SentinelGateway(
                new TokenBucketRateLimiter(1, 1.0, clock::now),
                new AuditLedger(clock::now),
                req -> {
                    handlerCalls.incrementAndGet();
                    return "handled:" + req.requestId();
                }
        );

        final ApiResponse bad = gateway.handle(new ApiRequest("r0", " ", "GET", "/v1/data", ""));
        assertEquals(400, bad.statusCode(), "blank clientId returns 400");
        assertFalse(bad.allowed(), "invalid request not allowed");
        assertEquals(0, handlerCalls.get(), "upstream handler must not run on invalid request");

        final ApiResponse ok = gateway.handle(new ApiRequest("r1", "tenant-x", "GET", "/v1/data", "p=1"));
        assertEquals(200, ok.statusCode(), "1st valid request returns 200");
        assertEquals("handled:r1", ok.body(), "custom upstream handler body returned");
        assertEquals(1, handlerCalls.get(), "upstream handler ran once");

        final ApiResponse throttled = gateway.handle(new ApiRequest("r2", "tenant-x", "GET", "/v1/data", "p=2"));
        assertEquals(429, throttled.statusCode(), "2nd immediate request returns 429");
        assertFalse(throttled.allowed(), "throttled request not allowed");
        assertEquals(1_000L, throttled.retryAfterMillis(), "retryAfter forwarded to response");
        assertEquals(1, handlerCalls.get(), "upstream handler must not run when rate-limited");

        assertEquals(3, gateway.auditLedger().size(), "all 3 outcomes (400, 200, 429) audited");
        assertTrue(gateway.verifyIntegrity().valid(), "gateway audit ledger remains valid");
    }

    private static void testGatewayConcurrentStressAndVerify() throws InterruptedException {
        final int threads = 16;
        final int perThread = 500;
        final int total = threads * perThread;
        final SentinelGateway gateway = new SentinelGateway(
                new TokenBucketRateLimiter(200, 2_000.0),
                new AuditLedger()
        );

        final AtomicInteger allowed = new AtomicInteger();
        final AtomicInteger denied = new AtomicInteger();
        final CountDownLatch start = new CountDownLatch(1);
        final CountDownLatch done = new CountDownLatch(threads);
        final ExecutorService pool = Executors.newFixedThreadPool(threads);

        for (int t = 0; t < threads; t++) {
            final int id = t;
            pool.execute(() -> {
                try {
                    start.await();
                    for (int i = 0; i < perThread; i++) {
                        final ApiResponse res = gateway.handle(new ApiRequest(
                                "g-" + id + "-" + i, "client-" + (id % 4), "GET", "/v1/ping", "i=" + i
                        ));
                        if (res.allowed()) {
                            allowed.incrementAndGet();
                        } else {
                            denied.incrementAndGet();
                        }
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } finally {
                    done.countDown();
                }
            });
        }
        start.countDown();
        done.await();
        pool.shutdown();
        pool.awaitTermination(5, TimeUnit.SECONDS);

        assertEquals(total, allowed.get() + denied.get(), "every request accounted for");
        assertEquals(total, gateway.auditLedger().size(), "every request recorded in audit ledger");
        final LedgerVerificationResult verify = gateway.verifyIntegrity();
        assertTrue(verify.valid(), "gateway ledger intact after 8000 concurrent requests");
        assertEquals(total, verify.entriesChecked(), "all 8000 blocks verified");
    }

    private static int runConcurrentRace(int threads, int attemptsPerThread, BoolSupplier action)
            throws InterruptedException {
        final AtomicInteger allowed = new AtomicInteger();
        final CountDownLatch start = new CountDownLatch(1);
        final CountDownLatch done = new CountDownLatch(threads);
        final ExecutorService pool = Executors.newFixedThreadPool(threads);

        for (int t = 0; t < threads; t++) {
            pool.execute(() -> {
                try {
                    start.await();
                    for (int i = 0; i < attemptsPerThread; i++) {
                        if (action.getAsBoolean()) {
                            allowed.incrementAndGet();
                        }
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } finally {
                    done.countDown();
                }
            });
        }
        start.countDown();
        done.await();
        pool.shutdown();
        pool.awaitTermination(5, TimeUnit.SECONDS);
        return allowed.get();
    }

    private static void run(String name, ThrowingRunnable test) {
        try {
            test.run();
            passed++;
            System.out.println("[PASS] " + name);
        } catch (Throwable t) {
            failed++;
            System.out.println("[FAIL] " + name + " -> " + t.getMessage());
        }
    }

    @FunctionalInterface
    private interface ThrowingRunnable {
        void run() throws Exception;
    }

    private static void assertTrue(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError("Expected true: " + message);
        }
    }

    private static void assertFalse(boolean condition, String message) {
        if (condition) {
            throw new AssertionError("Expected false: " + message);
        }
    }

    private static void assertEquals(long expected, long actual, String message) {
        if (expected != actual) {
            throw new AssertionError(message + " (expected=" + expected + ", actual=" + actual + ")");
        }
    }

    private static void assertEquals(String expected, String actual, String message) {
        if (!expected.equals(actual)) {
            throw new AssertionError(message + " (expected=" + expected + ", actual=" + actual + ")");
        }
    }

    private static void assertThrows(Class<? extends Throwable> expectedType, Runnable action, String label) {
        try {
            action.run();
        } catch (Throwable t) {
            if (expectedType.isInstance(t)) {
                return;
            }
            throw new AssertionError(label + ": expected " + expectedType.getSimpleName()
                    + " but got " + t.getClass().getSimpleName());
        }
        throw new AssertionError(label + ": expected " + expectedType.getSimpleName() + " to be thrown");
    }

    @FunctionalInterface
    private interface BoolSupplier {
        boolean getAsBoolean();
    }

    private static final class TestClock {
        private long nowMillis;

        TestClock(long initialMillis) {
            this.nowMillis = initialMillis;
        }

        long now() {
            return nowMillis;
        }

        void set(long value) {
            this.nowMillis = value;
        }

        void advance(long delta) {
            this.nowMillis += delta;
        }
    }
}
