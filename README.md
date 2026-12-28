# sentinel-audit-java

**Zero-Trust API Rate Limiter & Tamper-Evident SHA-256 Audit Ledger (Pure Java, Zero External Dependencies)**

![Java 17+](https://img.shields.io/badge/Java-17%2B-orange)
![Dependencies](https://img.shields.io/badge/Dependencies-Zero-brightgreen)
![Crypto](https://img.shields.io/badge/Integrity-SHA--256%20Hash%20Chain-blue)
![Tests](https://img.shields.io/badge/Tests-15%2F15%20Passing-success)
![License](https://img.shields.io/badge/License-MIT-lightgrey)

> **Prototype Notice:** *Inspired by Enterprise API Security & Compliance Hackathon Problem Statements — Independent Research & Engineering Prototype.* This project is an independent engineering implementation built for learning, research, and technical demonstration; it does not represent official hackathon participation.

---

## Problem Statement

Modern API gateways face two tightly coupled security requirements:

1. **Resilient Abuse Protection:** Enforcing strict per-client request quotas under bursty, multi-threaded traffic without allowing window-boundary bypasses, race-condition leaks, or coarse global lock contention.
2. **Verifiable Compliance Auditing:** Recording every `ALLOW`, `DENY_RATE_LIMIT`, and `DENY_INVALID_REQUEST` decision so that post-hoc edits, silent deletions, block duplications, or log reordering are immediately detectable.

Plain rotating text logs fail the second requirement because anyone with write access can alter or delete lines without leaving cryptographic evidence. `sentinel-audit-java` combines fine-grained, deterministic Java rate limiters with an append-only, SHA-256 hash-chained audit ledger behind a fail-closed gateway facade — using **zero third-party JARs**.

---

## Research Background

### Rate-Limiting Algorithm Trade-Offs

| Algorithm | Memory per Client | Time per Request | Burst Handling | Boundary-Burst Accuracy | Implemented Here |
| :--- | :---: | :---: | :--- | :--- | :---: |
| **Token Bucket** | `O(1)` | `O(1)` | Allows controlled bursts up to `capacity`; smooth continuous refill | Very good (small continuous refill credit; no fixed-window reset spike) | Yes (`TokenBucketRateLimiter`) |
| **Sliding Window Log** | `O(maxRequests)` | Amortized `O(1)` | Admits bursts up to `maxRequests` within any rolling span | Exact across rolling `(now - window, now]` | Yes (`SlidingWindowLogRateLimiter`) |
| **Leaky Bucket (Queue / Meter)** | `O(1)` meter / `O(B)` queue | `O(1)` | Shapes egress to a strictly constant drain rate; drops or queues spikes | Exact output pacing, higher latency when queuing | Comparison only |

- **Why Token Bucket + Sliding Window Log?** Implementing both behind a shared [`RateLimiter`](src/com/bhavygol/sentinelaudit/limiter/RateLimiter.java) interface lets services pick constant-memory throughput (`TokenBucketRateLimiter`) or exact rolling-window compliance (`SlidingWindowLogRateLimiter`) without changing gateway code.
- **Why Per-Client Locks?** Both limiters store per-client state inside a `ConcurrentHashMap` and synchronize only on the individual client's bucket/deque. Unrelated tenants never block each other under contention.
- **Why Injectable `TimeSource`?** Hard-coded `System.currentTimeMillis()` makes rate-limiter tests flaky and vulnerable to NTP backward jumps. Injecting [`TimeSource`](src/com/bhavygol/sentinelaudit/limiter/TimeSource.java) enables 100% deterministic unit tests with zero `Thread.sleep` calls, while production defaults use a monotonic `System.nanoTime()`-anchored clock.

### Why Hash-Chained Audit Logs Beat Plain Log Files

In a standard append-only file (`app.log`), an attacker who deletes a denied request or flips `DENY` to `ALLOW` leaves no mathematical trace. In a **hash-chained ledger**, entry `i` commits to both its own fields and `entryHash[i - 1]`:

- Editing a single byte in entry `k` invalidates entry `k`'s recomputed SHA-256 digest.
- Recomputing entry `k`'s hash alone still breaks `prevHash` continuity at entry `k + 1`.
- Deleting, duplicating, or swapping any entry triggers an immediate sequence/link discontinuity at the earliest affected index.

---

## Architecture

```mermaid
flowchart LR
    Client["API Client / Worker Thread"] --> Gateway["SentinelGateway"]
    Gateway --> Validate{"Valid clientId,\nmethod, path?"}
    Validate -- "No" --> AuditInvalid["AuditLedger.append\n(DENY_INVALID_REQUEST)"]
    AuditInvalid --> Resp400["400 Bad Request\n+ auditIndex / auditHash"]

    Validate -- "Yes" --> Limiter{"RateLimiter.tryAcquire\n(per-client lock)"}
    Limiter -- "Denied" --> AuditDeny["AuditLedger.append\n(DENY_RATE_LIMIT)"]
    AuditDeny --> Resp429["429 Too Many Requests\n+ Retry-After + auditHash"]

    Limiter -- "Allowed" --> Handler["Upstream Handler"]
    Handler --> AuditAllow["AuditLedger.append\n(ALLOW)"]
    AuditAllow --> Resp200["200 OK\n+ X-RateLimit-Remaining + auditHash"]

    subgraph Audit["Tamper-Evident Storage"]
        AuditInvalid --> Chain["SHA-256 Hash Chain\n(Genesis -> Entry 0 -> ... -> Entry N)"]
        AuditDeny --> Chain
        AuditAllow --> Chain
        Chain --> Verify["AuditLedger.verify()"]
        Chain --> Export["exportJsonl() / writeJsonlTo()"]
    end
```

---

## How the Hash Chain Works

Each [`AuditEvent`](src/com/bhavygol/sentinelaudit/audit/AuditEvent.java) links back to the previous digest starting from the deterministic 64-zero genesis hash (`"0".repeat(64)`):

```text
entryHash = SHA-256(index + "|" + timestampMillis + "|" + clientId + "|" + action + "|" + outcome + "|" + metadata + "|" + prevHash)
```

```text
+-----------------------+      +-----------------------+      +-----------------------+
| Entry #0 (Genesis)    |      | Entry #1              |      | Entry #2              |
| prevHash: 0000...0000 | <--- | prevHash: H0          | <--- | prevHash: H1          |
| outcome:  ALLOW       |      | outcome:  ALLOW       |      | outcome:  DENY_RATE   |
| entryHash: H0         |      | entryHash: H1         |      | entryHash: H2         |
+-----------------------+      +-----------------------+      +-----------------------+
                                                                    ^ Tamper here breaks
                                                                      digest & H3.prevHash
```

Calling `AuditLedger.verify()` (or static `AuditLedger.verifyChain(List<AuditEvent>)` on an exported snapshot) validates every entry for:
1. Non-null record integrity
2. Strictly sequential index (`event.index() == expectedPosition`)
3. Exact `prevHash` linkage to the prior entry's `entryHash`
4. Recomputed lowercase hex SHA-256 digest equality

---

## Project Structure

```text
sentinel-audit-java/
├── src/com/bhavygol/sentinelaudit/
│   ├── limiter/
│   │   ├── TimeSource.java                   # Injectable clock interface (system + monotonic)
│   │   ├── RateLimitDecision.java            # Immutable decision record (allowed, remaining, retryAfter)
│   │   ├── RateLimiter.java                  # Common rate-limiter interface
│   │   ├── TokenBucketRateLimiter.java       # O(1) memory, continuous refill, per-client lock
│   │   └── SlidingWindowLogRateLimiter.java  # Exact rolling-window log, per-client lock
│   ├── audit/
│   │   ├── AuditEvent.java                   # Immutable chained event + canonical payload + JSON escaping
│   │   ├── AuditLedger.java                  # Thread-safe append-only SHA-256 ledger + JSONL export
│   │   └── LedgerVerificationResult.java     # Diagnostic result (valid, compromisedIndex, reason)
│   ├── gateway/
│   │   ├── ApiRequest.java                   # Immutable incoming request record
│   │   ├── ApiResponse.java                  # Immutable response anchored to auditIndex & auditHash
│   │   └── SentinelGateway.java              # Fail-closed rate-limit + mandatory audit facade
│   └── Main.java                             # CLI demo, stress test, and optional --serve HTTP server
├── test/com/bhavygol/sentinelaudit/
│   └── SentinelAuditTest.java                # 15 zero-dependency unit & concurrency tests
├── Makefile                                  # Convenience targets (compile, test, run, serve, clean)
├── LICENSE                                   # MIT License (Copyright 2026 Bhavy Gol)
├── .gitignore
└── README.md
```

---

## Compile, Test, and Run (JDK 17+, Zero Dependencies)

### Direct `javac` / `java` Commands

```bash
# 1. Compile main sources (strict JDK 17 compatibility, all warnings as errors)
mkdir -p out/main out/test
javac --release 17 -Xlint:all -Werror -d out/main $(find src -name '*.java')

# 2. Compile and run the 15-test verification suite
javac --release 17 -Xlint:all -Werror -cp out/main -d out/test $(find test -name '*.java')
java -cp out/main:out/test com.bhavygol.sentinelaudit.SentinelAuditTest

# 3. Run the CLI simulation, tamper-detection demo, and 16-thread stress test
java -cp out/main com.bhavygol.sentinelaudit.Main

# 4. Optional: launch the built-in zero-dependency HTTP gateway on port 8080
java -cp out/main com.bhavygol.sentinelaudit.Main --serve 8080
```

### Using `make`

```bash
make test
make run
make serve PORT=8080
make clean
```

### Optional `--serve` HTTP Endpoints

| Method & Path | Description |
| :--- | :--- |
| `GET /health` | Returns gateway health and current `ledgerSize` |
| `GET /api/resource` | Rate-limited by `X-Client-Id` header; returns `X-RateLimit-Remaining`, `X-Audit-Index`, `X-Audit-Hash`, and `Retry-After` (on `429`) |
| `GET /audit/verify` | Runs full SHA-256 chain verification (`200` when intact, `409` if compromised) |
| `GET /audit/export` | Streams the entire ledger as `application/x-ndjson` (JSONL) |

---

## Verified Output

Executed on `2026-12-28` with OpenJDK `26.0.1` (`javac --release 17 -Xlint:all -Werror`): **zero warnings, zero errors**.

### Test Suite Output (`SentinelAuditTest`)

```text
Running sentinel-audit-java test suite...
--------------------------------------------------------------------------
[PASS] TokenBucket deterministic burst, refill, cap, and retryAfter
[PASS] TokenBucket backward clock-skew safety
[PASS] SlidingWindowLog half-open boundary eviction
[PASS] Per-client isolation and reset semantics
[PASS] Atomic multi-permit acquisition (all-or-nothing)
[PASS] Input validation guards on limiters and ledger
[PASS] TokenBucket 16-thread exact concurrency safety
[PASS] SlidingWindowLog 16-thread exact concurrency safety
[PASS] AuditLedger SHA-256 chain integrity and canonical formula
[PASS] AuditLedger payload, timestamp, prevHash, and entryHash tamper detection
[PASS] AuditLedger deleted, duplicated, and reordered block detection
[PASS] AuditLedger 16-thread concurrent append ordering and continuity
[PASS] AuditLedger JSONL export escaping
[PASS] SentinelGateway allow/deny/invalid-request auditing
[PASS] SentinelGateway 16-thread concurrent stress and full verification
--------------------------------------------------------------------------
Results: 15 passed, 0 failed (total 15)
```

### CLI Demo & 16-Thread Stress Test Output (`Main`)

```text
==========================================================================
 sentinel-audit-java :: Zero-Trust Rate Limiter & SHA-256 Audit Ledger
 Author: Bhavy Gol (25CS016, CSPIT, CHARUSAT University) | Date: 2026-12-28
==========================================================================

[1] Burst Traffic Simulation (TokenBucket: capacity=5, refill=2/sec)
--------------------------------------------------------------------------
t(ms)    ReqID    HTTP   Remaining  RetryAfter   AuditHash(prefix) 
0        req-1    200    4          -            8dc824b1c54e7f76...
0        req-2    200    3          -            fc2cc3ec15efa9eb...
0        req-3    200    2          -            30e8fad7ad7b084e...
0        req-4    200    1          -            a0d12197ca50be6b...
0        req-5    200    0          -            bf3bb7b33835c4c5...
0        req-6    429    0          500 ms       b747b039c93ba3ff...
300      req-7    429    0          200 ms       3fafee86a580fd22...
500      req-8    200    0          -            10fdcc53c2c07d52...
1000     req-9    200    0          -            194f03d67e9650e5...
Ledger status: valid=true, entries=9, head=194f03d67e9650e5...

[2] Side-by-Side Comparison: Token Bucket vs Sliding Window Log
    Config: limit=4 requests per 1000 ms (refill=4/sec vs rolling log)
--------------------------------------------------------------------------
t(ms)    TokenBucket          SlidingWindowLog    
0        ALLOW (rem=3)        ALLOW (rem=3)       
0        ALLOW (rem=2)        ALLOW (rem=2)       
900      ALLOW (rem=3)        ALLOW (rem=1)       
900      ALLOW (rem=2)        ALLOW (rem=0)       
1000     ALLOW (rem=1)        ALLOW (rem=1)       
1000     ALLOW (rem=0)        ALLOW (rem=0)       
1100     DENY  (retry=50ms)   DENY  (retry=800ms) 
1900     ALLOW (rem=3)        ALLOW (rem=1)       
Observation: TokenBucket grants continuous refill credits after 900 ms;
SlidingWindowLog strictly caps requests inside every rolling 1000 ms span.

[3] Tamper-Evident SHA-256 Audit Ledger Demonstration
--------------------------------------------------------------------------
Intact chain       -> valid=true, entries=4, compromisedIndex=-1
Payload edit (#2)  -> valid=false, compromisedIndex=2, reason=Digest mismatch at index 2: expected 9155f53822cc... but found de68699f8276... (payload or hash tampered)
Deleted block (#1) -> valid=false, compromisedIndex=1, reason=Sequence discontinuity: expected index 1 but found 2 (possible deletion, insertion, or reordering)
Swapped (#1 <-> #2)-> valid=false, compromisedIndex=1, reason=Sequence discontinuity: expected index 1 but found 2 (possible deletion, insertion, or reordering)
Sample JSONL entry (index 0):
  {"index":0,"timestampMillis":1798448400000,"timestampIso":"2026-12-28T09:00:00Z","clientId":"alice","action":"GET /v1/records","outcome":"ALLOW","metadata":"reqId=a1;remaining=4","prevHash":"0000000000000000000000000000000000000000000000000000000000000000","entryHash":"8961809f49e850a362ca85fed6fd1bd786c2bcde4f6e0aecb8a2b7315ad952a0"}

[4] Multi-Threaded Stress Test (16 threads x 2000 req = 32000 total)
--------------------------------------------------------------------------
Elapsed time       : 125.37 ms
Throughput         : 255254 req/sec
Allowed / Denied   : 8539 / 23461 (sum=32000)
Audit chain check  : valid=true, verifiedBlocks=32000, head=ca166154d4e92b5f...
```

---

## Limitations & Future Scope

- **Single-node, in-memory state:** Rate-limiter buckets and the audit ledger live inside a single JVM process. Multi-instance deployments require **Redis Lua atomic scripts** (or a Raft-backed state store) for global quota enforcement and a durable write-ahead log (WAL) for crash recovery.
- **Canonical delimiter encoding:** This prototype uses pipe-delimited canonical serialization to match the readable formula `index|timestamp|clientId|action|outcome|metadata|prevHash`. Production systems should use length-prefixed framing or **RFC 8785 JSON Canonicalization Scheme (JCS)** to eliminate delimiter ambiguity if untrusted metadata contains `|`.
- **Full-rewrite resistance:** A hash chain alone detects silent edits to *past* entries, but an attacker with full memory/disk control could rewrite the entire chain from genesis. Future work includes periodic **Merkle tree checkpoints** signed with Ed25519 keys and **external RFC 3161 Time-Stamping Authority (TSA) / transparency-log anchoring**.
- **Client map eviction:** Inactive client buckets stay in memory until `reset(clientId)` is called. Adding bounded LRU/TTL eviction prevents unbounded heap growth under high-cardinality IP scans.
- **Global ledger lock:** `AuditLedger.append` uses a single `synchronized` monitor to guarantee strict total ordering. For ultra-high throughput, batching appends via a lock-free ring buffer (e.g., LMAX Disruptor pattern) with group hashing would reduce tail latency.

---

## Author

- **Name:** Bhavy Gol
- **Student ID:** `25CS016`
- **Institution:** CSPIT, CHARUSAT University
- **GitHub:** [Bhavy901](https://github.com/Bhavy901)
- **Date:** `2026-12-28`
- **License:** [MIT](LICENSE)
