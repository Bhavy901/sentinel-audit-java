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
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Interactive CLI demonstration and optional zero-dependency HTTP gateway mode
 * for {@code sentinel-audit-java}.
 */
public final class Main {

    private static final long DEMO_EPOCH_MS = Instant.parse("2026-12-28T09:00:00Z").toEpochMilli();

    private Main() {
    }

    public static void main(String[] args) throws Exception {
        if (args.length > 0 && "--serve".equals(args[0])) {
            final int port = args.length > 1 ? Integer.parseInt(args[1]) : 8080;
            startHttpServer(port);
            return;
        }

        printBanner();
        runBurstTrafficDemo();
        runAlgorithmComparisonDemo();
        runTamperDetectionDemo();
        runConcurrencyStressTest();
        System.out.println("Tip: run with `--serve 8080` to start the live zero-dependency HTTP gateway.");
    }

    private static void printBanner() {
        System.out.println("==========================================================================");
        System.out.println(" sentinel-audit-java :: Zero-Trust Rate Limiter & SHA-256 Audit Ledger");
        System.out.println(" Author: Bhavy Gol (25CS016, CSPIT, CHARUSAT University) | Date: 2026-12-28");
        System.out.println("==========================================================================");
        System.out.println();
    }

    private static void runBurstTrafficDemo() {
        System.out.println("[1] Burst Traffic Simulation (TokenBucket: capacity=5, refill=2/sec)");
        System.out.println("--------------------------------------------------------------------------");
        final MutableClock clock = new MutableClock(DEMO_EPOCH_MS);
        final SentinelGateway gateway = new SentinelGateway(
                new TokenBucketRateLimiter(5, 2.0, clock::nowMillis),
                new AuditLedger(clock::nowMillis)
        );

        final long[] offsetsMs = {0, 0, 0, 0, 0, 0, 300, 500, 1000};
        System.out.printf("%-8s %-8s %-6s %-10s %-12s %-18s%n",
                "t(ms)", "ReqID", "HTTP", "Remaining", "RetryAfter", "AuditHash(prefix)");
        for (int i = 0; i < offsetsMs.length; i++) {
            clock.set(DEMO_EPOCH_MS + offsetsMs[i]);
            final ApiRequest req = new ApiRequest("req-" + (i + 1), "svc-billing", "POST", "/v1/invoices", "amount=120");
            final ApiResponse res = gateway.handle(req);
            System.out.printf("%-8d %-8s %-6d %-10d %-12s %-18s%n",
                    offsetsMs[i],
                    req.requestId(),
                    res.statusCode(),
                    res.remainingQuota(),
                    res.retryAfterMillis() == 0 ? "-" : res.retryAfterMillis() + " ms",
                    res.auditHash().substring(0, 16) + "...");
        }
        final LedgerVerificationResult verification = gateway.verifyIntegrity();
        System.out.printf("Ledger status: valid=%s, entries=%d, head=%s...%n%n",
                verification.valid(), verification.entriesChecked(), verification.headHash().substring(0, 16));
    }

    private static void runAlgorithmComparisonDemo() {
        System.out.println("[2] Side-by-Side Comparison: Token Bucket vs Sliding Window Log");
        System.out.println("    Config: limit=4 requests per 1000 ms (refill=4/sec vs rolling log)");
        System.out.println("--------------------------------------------------------------------------");
        final MutableClock tbClock = new MutableClock(DEMO_EPOCH_MS);
        final MutableClock swClock = new MutableClock(DEMO_EPOCH_MS);
        final TokenBucketRateLimiter tokenBucket = new TokenBucketRateLimiter(4, 4.0, tbClock::nowMillis);
        final SlidingWindowLogRateLimiter slidingWindow = new SlidingWindowLogRateLimiter(4, 1_000L, swClock::nowMillis);

        final long[] arrivalMs = {0, 0, 900, 900, 1000, 1000, 1100, 1900};
        System.out.printf("%-8s %-20s %-20s%n", "t(ms)", "TokenBucket", "SlidingWindowLog");
        for (long offset : arrivalMs) {
            tbClock.set(DEMO_EPOCH_MS + offset);
            swClock.set(DEMO_EPOCH_MS + offset);
            final RateLimitDecision tb = tokenBucket.tryAcquire("edge-client");
            final RateLimitDecision sw = slidingWindow.tryAcquire("edge-client");
            System.out.printf("%-8d %-20s %-20s%n", offset, formatDecision(tb), formatDecision(sw));
        }
        System.out.println("Observation: TokenBucket grants continuous refill credits after 900 ms;");
        System.out.println("SlidingWindowLog strictly caps requests inside every rolling 1000 ms span.");
        System.out.println();
    }

    private static void runTamperDetectionDemo() {
        System.out.println("[3] Tamper-Evident SHA-256 Audit Ledger Demonstration");
        System.out.println("--------------------------------------------------------------------------");
        final MutableClock clock = new MutableClock(DEMO_EPOCH_MS);
        final AuditLedger ledger = new AuditLedger(clock::nowMillis);

        ledger.append("alice", "GET /v1/records", "ALLOW", "reqId=a1;remaining=4");
        clock.advance(50);
        ledger.append("bob", "POST /v1/keys/rotate", "ALLOW", "reqId=b1;keyVersion=7");
        clock.advance(50);
        ledger.append("carol", "DELETE /v1/secrets/db", "DENY_RATE_LIMIT", "reqId=c1;retryAfterMs=250");
        clock.advance(50);
        ledger.append("dave", "GET /v1/audit/export", "ALLOW", "reqId=d1;scope=compliance");

        final LedgerVerificationResult intact = ledger.verify();
        System.out.printf("Intact chain       -> valid=%s, entries=%d, compromisedIndex=%d%n",
                intact.valid(), intact.entriesChecked(), intact.compromisedIndex());

        // Attack 1: Silent payload edit on entry #2 (DENY_RATE_LIMIT -> ALLOW)
        final List<AuditEvent> mutated = new ArrayList<>(ledger.snapshot());
        final AuditEvent target = mutated.get(2);
        mutated.set(2, new AuditEvent(
                target.index(), target.timestampMillis(), target.clientId(), target.action(),
                "ALLOW", target.metadata(), target.prevHash(), target.entryHash()
        ));
        final LedgerVerificationResult afterEdit = AuditLedger.verifyChain(mutated);
        System.out.printf("Payload edit (#2)  -> valid=%s, compromisedIndex=%d, reason=%s%n",
                afterEdit.valid(), afterEdit.compromisedIndex(), afterEdit.failureReason());

        // Attack 2: Delete entry #1 to hide a key rotation event
        final List<AuditEvent> deleted = new ArrayList<>(ledger.snapshot());
        deleted.remove(1);
        final LedgerVerificationResult afterDelete = AuditLedger.verifyChain(deleted);
        System.out.printf("Deleted block (#1) -> valid=%s, compromisedIndex=%d, reason=%s%n",
                afterDelete.valid(), afterDelete.compromisedIndex(), afterDelete.failureReason());

        // Attack 3: Swap entry #1 and entry #2
        final List<AuditEvent> reordered = new ArrayList<>(ledger.snapshot());
        final AuditEvent e1 = reordered.get(1);
        reordered.set(1, reordered.get(2));
        reordered.set(2, e1);
        final LedgerVerificationResult afterSwap = AuditLedger.verifyChain(reordered);
        System.out.printf("Swapped (#1 <-> #2)-> valid=%s, compromisedIndex=%d, reason=%s%n",
                afterSwap.valid(), afterSwap.compromisedIndex(), afterSwap.failureReason());

        System.out.println("Sample JSONL entry (index 0):");
        System.out.println("  " + ledger.snapshot().get(0).toJson());
        System.out.println();
    }

    private static void runConcurrencyStressTest() throws InterruptedException {
        final int threads = 16;
        final int requestsPerThread = 2_000;
        final int totalRequests = threads * requestsPerThread;

        System.out.printf("[4] Multi-Threaded Stress Test (%d threads x %d req = %d total)%n",
                threads, requestsPerThread, totalRequests);
        System.out.println("--------------------------------------------------------------------------");

        final SentinelGateway gateway = new SentinelGateway(
                new TokenBucketRateLimiter(1_000, 10_000.0),
                new AuditLedger()
        );

        final AtomicLong allowed = new AtomicLong();
        final AtomicLong denied = new AtomicLong();
        final CountDownLatch startGate = new CountDownLatch(1);
        final CountDownLatch doneGate = new CountDownLatch(threads);
        final ExecutorService pool = Executors.newFixedThreadPool(threads);

        final long startNano = System.nanoTime();
        for (int t = 0; t < threads; t++) {
            final int workerId = t;
            pool.execute(() -> {
                try {
                    startGate.await();
                    final String clientId = "tenant-" + (workerId % 4);
                    for (int i = 0; i < requestsPerThread; i++) {
                        final ApiResponse res = gateway.handle(new ApiRequest(
                                "w" + workerId + "-" + i,
                                clientId,
                                "GET",
                                "/v1/telemetry",
                                "batch=" + i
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
                    doneGate.countDown();
                }
            });
        }

        startGate.countDown();
        doneGate.await();
        final long elapsedNanos = System.nanoTime() - startNano;
        pool.shutdown();
        pool.awaitTermination(5, TimeUnit.SECONDS);

        final double elapsedMs = elapsedNanos / 1_000_000.0;
        final double throughput = totalRequests / (elapsedNanos / 1_000_000_000.0);
        final LedgerVerificationResult verify = gateway.verifyIntegrity();

        System.out.printf("Elapsed time       : %.2f ms%n", elapsedMs);
        System.out.printf("Throughput         : %.0f req/sec%n", throughput);
        System.out.printf("Allowed / Denied   : %d / %d (sum=%d)%n",
                allowed.get(), denied.get(), allowed.get() + denied.get());
        System.out.printf("Audit chain check  : valid=%s, verifiedBlocks=%d, head=%s...%n%n",
                verify.valid(), verify.entriesChecked(), verify.headHash().substring(0, 16));
    }

    private static void startHttpServer(int port) throws IOException {
        final SentinelGateway gateway = new SentinelGateway(
                new TokenBucketRateLimiter(10, 2.0),
                new AuditLedger()
        );
        final HttpServer server = HttpServer.create(new InetSocketAddress(port), 0);
        server.setExecutor(Executors.newFixedThreadPool(8));

        server.createContext("/health", exchange -> {
            final String body = "{\"status\":\"ok\",\"ledgerSize\":" + gateway.auditLedger().size() + "}\n";
            send(exchange, 200, "application/json", body);
        });

        server.createContext("/api/resource", exchange -> {
            final String clientHeader = exchange.getRequestHeaders().getFirst("X-Client-Id");
            final String clientId = (clientHeader == null || clientHeader.isBlank()) ? "anonymous" : clientHeader.trim();
            final String reqId = "http-" + System.nanoTime();
            final ApiResponse res = gateway.handle(new ApiRequest(
                    reqId,
                    clientId,
                    exchange.getRequestMethod(),
                    exchange.getRequestURI().getPath(),
                    "remote=" + exchange.getRemoteAddress().getAddress().getHostAddress()
            ));
            exchange.getResponseHeaders().set("X-RateLimit-Remaining", String.valueOf(res.remainingQuota()));
            exchange.getResponseHeaders().set("X-Audit-Index", String.valueOf(res.auditIndex()));
            exchange.getResponseHeaders().set("X-Audit-Hash", res.auditHash());
            if (!res.allowed() && res.retryAfterMillis() > 0) {
                exchange.getResponseHeaders().set("Retry-After", String.valueOf((res.retryAfterMillis() + 999L) / 1_000L));
            }
            final String json = "{\"allowed\":" + res.allowed()
                    + ",\"status\":" + res.statusCode()
                    + ",\"message\":\"" + res.body() + "\""
                    + ",\"auditIndex\":" + res.auditIndex()
                    + ",\"auditHash\":\"" + res.auditHash() + "\"}\n";
            send(exchange, res.statusCode(), "application/json", json);
        });

        server.createContext("/audit/verify", exchange -> {
            final LedgerVerificationResult result = gateway.verifyIntegrity();
            final String json = "{\"valid\":" + result.valid()
                    + ",\"entriesChecked\":" + result.entriesChecked()
                    + ",\"compromisedIndex\":" + result.compromisedIndex()
                    + ",\"reason\":\"" + result.failureReason() + "\""
                    + ",\"headHash\":\"" + result.headHash() + "\"}\n";
            send(exchange, result.valid() ? 200 : 409, "application/json", json);
        });

        server.createContext("/audit/export", exchange ->
                send(exchange, 200, "application/x-ndjson", gateway.auditLedger().exportJsonl())
        );

        Runtime.getRuntime().addShutdownHook(new Thread(() -> server.stop(1)));
        server.start();
        System.out.printf("SentinelGateway HTTP server listening on http://localhost:%d%n", port);
        System.out.println("Endpoints: /health | /api/resource (header X-Client-Id) | /audit/verify | /audit/export");
    }

    private static void send(HttpExchange exchange, int status, String contentType, String body) throws IOException {
        final byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", contentType + "; charset=utf-8");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }

    private static String formatDecision(RateLimitDecision d) {
        return d.allowed()
                ? "ALLOW (rem=" + d.remaining() + ")"
                : "DENY  (retry=" + d.retryAfterMillis() + "ms)";
    }

    private static final class MutableClock {
        private long currentMillis;

        MutableClock(long initialMillis) {
            this.currentMillis = initialMillis;
        }

        long nowMillis() {
            return currentMillis;
        }

        void set(long newMillis) {
            this.currentMillis = newMillis;
        }

        void advance(long deltaMillis) {
            this.currentMillis += deltaMillis;
        }
    }
}
