# Changelog

All notable changes to **IdemSeal** are documented in this file.

## [2.0.0] - 2026-12-28

### Added — Enterprise Agent-Safety Platform Milestone
- **GitHub Action AI Tool-Schema Gate (`action.yml`):** Added `tool-schema` and `tool-schema-sarif` inputs wiring `idemseal audit-tools --sarif` into hardened `--no-env-file` CI workflows for native GitHub Code Scanning.
- **Interactive AI Tool-Schema Side-Effect & Bounds Auditor in Live Playground:** Runs real red-team-hardened `auditToolSchemaSafety()` directly in the browser comparing unsafe `DBDelete` (`readOnlyHint` spoof, `disable_idempotency`, `Infinity` cap, `pattern: ".*"`) against clean required-`idempotencyKey` bounded tools.

## [1.9.0] - 2026-12-28

### Security Hardening (4th Independent Red-Team Audit — 5/5 P0s + P1 Closed)
- **Tool-Schema Auditor Hardening (`tool-schema-audit.ts`, `P0-IS-1..5`, `P1-IS-1`):** Rejected untrusted `readOnlyHint: true` overrides on mutating/destructive tools, required string `idempotencyKey` to appear in `inputSchema.required` while blocking `disable_idempotency`/`skip_dedup`, added acronym-aware `splitCamel` (`DBDelete`), rejected `Infinity`/`NaN`/negative bounds & match-all `pattern: ".*"`/`enum: ["*"]`, added recursive schema traversal (`properties`/`items`/`anyOf`/`oneOf`/`allOf`), and achieved 0% FPR on `list_payments`, `get_execution_logs`, `exclusiveMinimum`, and `price_id`.

## [1.8.0] - 2026-12-28

### Added
- **AI Agent Tool-Schema Side-Effect & Bounds Auditor (`auditToolSchemaSafety` + `buildToolSchemaSarif` + `idemseal audit-tools --sarif`):** Audits OpenAI/Anthropic/MCP JSON tool schemas before exposure to autonomous agents — blocking mutating tools missing `idempotencyKey`, unbounded financial amounts (`minimum`/`maximum`), unconstrained destructive target strings (`enum`/`pattern`), and unbounded batch arrays (`maxItems`) at 0% FPR.

## [1.7.0] - 2026-12-28

### Added
- **Stateful SQLite WAL Concurrency & FSM Invariant Fuzzer (`tests/fuzz/v170_property_fuzz.test.ts` — 913 assertions):** Drives 600 randomized multi-key operations (200/204/400/503 + payload drift mutations) over real on-disk `SqliteGuardStore`, proving `settledExecCount[key] <= 1` and zero budget cap breaches across every run.

## [1.6.0] - 2026-12-28

### Added
- **Reproducible Empirical Latency & Throughput Benchmark Suite (`benchmarks/bench.ts` + `bun run bench`):** Measures p50/p95/p99 and ops/s across in-memory `createIdemSealGuard` replay (41.9k ops/s, p50 17.2 µs), on-disk `SqliteGuardStore` WAL `BEGIN IMMEDIATE` commits (1,984 commits/s, p50 0.37 ms) & durable replay hits (35.6k ops/s), `BudgetVelocityGuard + RetryCircuitBreaker` (216.7k ops/s), and Stripe HMAC-SHA256 webhook verification (65.7k ops/s), with `--json` output and results documented in `README.md`.

## [1.5.0] - 2026-12-28

### Added
- **Interactive Drop-In SDK Middleware Guard in Live Playground:** Runs real `createIdemSealGuard()` in-browser demonstrating at-most-once execution replay, permanent pre-dispatch `PAYLOAD_DRIFT_CONFLICT` rejection, and HTTP 204 No-Content replay.

## [1.4.0] — 2026-12-28

### Red-Team Hardening of Durable WAL Guard Store & Runnable Quickstart (Claude Opus Audit — P0-IS-A..C, P1s)
- **Atomic `settleAndRelease` & Post-Lease Re-Checks (`P0-IS-A`, `P0-IS-B`):** Commits `guard_settled` and deletes `guard_in_flight` inside ONE `BEGIN IMMEDIATE` transaction, re-checks `getSettled` and authoritative `bindPayload` hash after acquiring the lease, and sets `PRAGMA busy_timeout` before WAL.
- **204 No Content & Unserializable Tombstone (`P0-IS-C`):** Wraps cached data as `{ v: data }` so HTTP 204 (`undefined`) replays cleanly, and writes an atomic settled tombstone on `BigInt`/circular responses so retries never double-charge.
- **Runnable SDK Quickstart:** Added `examples/quickstart.ts` + `tests/e2e/v140_guard_store_audit.test.ts` (`66/66` tests passing).

## [1.3.0] — 2026-12-28

### Crash-Durable Persistent SQLite WAL Guard Store (P1-IS4)
- **Pluggable `IdemSealGuardStore` & `SqliteGuardStore`:** Added `IdemSealGuardStore` / `InMemoryGuardStore` in `@idemseal/core` and crash-durable SQLite WAL `SqliteGuardStore` in `@idemseal/daemon` preserving settled idempotency replays, atomic cross-process in-flight leases, and permanent pre-dispatch payload-drift bindings across restarts.
- **Tests:** Added `tests/e2e/v130_sqlite_guard_store.test.ts` (`65/65` tests passing).

## [1.2.0] — 2026-12-28

### Red-Team Hardening of `createIdemSealGuard` (Claude Opus Audit — P0-IS1, P1-IS2..IS5)
- **Post-Failure Payload-Drift Binding (`P0-IS1`):** Permanently binds `effectKey -> payloadSha256` BEFORE `execute()` (never cleared on failure) and mixes `payloadSha256` into `idempotencyKey`, stopping mutated retries after 504/ECONNRESET.
- **Clock Skew, Strict 2xx & Bounded Maps (`P1-IS2..IS5`):** Rejects caller `timestampMs` skew beyond `maxClockSkewMs`, fails closed on non-integer/non-2xx `statusCode`, bounds cache maps via `maxEntries`, and safely formats non-Error throws (`throw null`).
- **Regression Suite:** Added `tests/e2e/v120_middleware_audit.test.ts` (`64/64` tests passing).

## [1.1.0] — 2026-12-28

### Drop-In Side-Effect SDK Middleware (`createIdemSealGuard`)
- **In-Process Composite Side-Effect Guard (`sdk-middleware.ts`):** Composes RFC 8785 business-tuple deduplication, concurrent in-flight lease conflict detection (`IN_FLIGHT_CONFLICT`), payload-drift 409 rejection, hardened `BudgetVelocityGuard` financial caps, and `RetryCircuitBreaker` poison-pill 4xx/504 quarantine into a 3-line wrapper for Stripe/Shopify/Resend/Slack/GitHub SDK calls.
- **Tests:** Added `tests/e2e/v110_sdk_middleware.test.ts` (`63/63` tests passing).

## [1.0.0] — 2026-12-28

### General Availability (`v1.0.0` GA — 5-Plane Autonomous Agent Safety Quintet)
- **Stable SemVer v1.0.0 Public API:** Locked `@idemseal/core` public API contract (`tests/e2e/v100_ga_contract.test.ts`, `62/62` tests passing) and added `idemseal --version` (`1.0.0`) with updated CLI help & demo banners.
- **Complete Feature Set:** RFC 8785 JCS business-tuple identity, 13-state write-ahead SQLite WAL CAS ledger, live loopback HTTP reverse proxy, Stripe/GitHub/Linear HMAC-SHA256 webhook reconciliation + RFC 9110 `Retry-After` cooldown shielding, Deferred Escrow Outbox, LIFO saga compensation, hardened DLQ & financial spend-velocity circuit breakers with OASIS SARIF 2.1.0, Quartet verifier, SLSA Build Provenance releases, and live Vercel playground.

## [0.9.0] — 2026-12-28

### Unified OASIS SARIF 2.1.0 & GitHub PR Code Scanning
- **Budget & DLQ SARIF 2.1.0 (`buildBudgetGuardSarif`, `buildDlqQuarantineSarif`):** Emits OASIS SARIF 2.1.0 (`IDEMSEAL.BUDGET_*`, `IDEMSEAL.QUARANTINE_DLQ`) via `idemseal budget-eval --sarif <out>` and `idemseal dlq-eval --sarif <out>`.
- **GitHub Action (`action.yml`):** Added `budget-events`, `budget-sarif`, and `dlq-sarif` inputs running isolated via `--no-env-file`.
- **Tests:** Added `tests/e2e/v090_sarif_audit.test.ts` (`61/61` tests passing).

## [0.8.0] — 2026-12-28

### Security Hardening (Claude Opus Red-Team Audit — P0-17 through P0-19 + P1s)
- **DLQ & Retry Circuit Breaker (`dlq-quarantine.ts`):** Enforced strict policy validation throwing on `NaN`/`<=0` while preserving defaults on `undefined`, safely handled `NaN` `retryAfterMs`, enforced HTTP 504 attempt ceilings, and exposed pre-execution `canExecute()` gating.
- **Budget & Velocity Circuit Breaker (`budget-guard.ts`):** Enforced strict policy validation, checked `frozen` BEFORE idempotent replay, denied `BUDGET_KEY_REUSE_MISMATCH` on payload/amount mutation under a reused key, enforced monotonic non-negative finite timestamps, blocked Cyrillic/non-ASCII provider homoglyphs (`str\u0456pe`), enforced currency matching, and pruned expired sliding windows.
- **Quartet Verifier (`quartet.ts`):** Case-insensitive 64-hex `keyFingerprint` comparison.
- **Regression Suite:** Added `tests/e2e/v080_audit_hardening.test.ts` (`60/60` tests passing).

## [0.7.0] - 2026-12-28

### Added
- **Deterministic Financial Budget & Spend-Velocity Circuit Breaker (`BudgetVelocityGuard` + `idemseal budget-eval`)**: enforces single-effect, sliding-window spend & call-count velocity, per-provider, and per-session integer-cent caps with automatic spike freeze & operator override.
- **Native SPKI-PEM Quartet Interop**: verifies real exported `ShroudKey` and `AlibiLock` receipts directly inside 4-plane Quartet bundles.
- **Interactive Poison-Pill DLQ Circuit Breaker Playground**, `idemseal dlq-eval` CLI, SLSA Build Provenance (`release.yml`), and hardened `--no-env-file` Composite Action (`action.yml`).

## [0.6.0] — 2026-12-28

### Added
- **Deterministic Poison-Pill DLQ Quarantine & Runaway-Retry Circuit Breaker (`packages/core/src/dlq-quarantine.ts`):** Classifies failure codes (`TRANSIENT_429_5XX`, `AUTH_401_403_HARD`, `SCHEMA_400_POISON`, `CONFLICT_409_DRIFT`, `AMBIGUOUS_504_LOCK`), enforces per-effect & per-session retry ceilings, quarantines non-retryable poison pills on attempt #1, and gates DLQ replays on explicit operator approval.

## [0.5.0] — 2026-12-28

### Added
- **Live Browser OTLP Trace & Signed Escalation Alert Exporter (`Export OTLP & Signed Alert (v0.5)`):** Executes `buildIdemSealOtlpTracePayload`, `signEscalationWebhook`, and `verifyEscalationWebhook` live via Web Crypto inside the Receipts & Auditor playground tab.
- **SHA-256 Verified 1-Command Installer (`install.sh`) & Standalone Release Assets.**

## [0.4.0] — 2026-12-27

### Added
- **Unified OpenTelemetry OTLP/HTTP JSON Journal Exporter (`packages/core/src/otlp-alerts.ts`):** Converts 13-state side-effect journals into deterministic OTLP spans with `ERROR` status on `504 UNKNOWN_AMBIGUOUS`, drift, and escalation events.
- **Constant-Time HMAC-SHA256 Signed Escalation Alerts & Slack Block Kit Formatter:** Signs and verifies outbound escalation alerts with replay protection.
- **Real Headless Chrome Playwright Playground E2E CI (`tests/browser/`):** Verifies Webhooks & 429 (`HMAC_VERIFIED`), WYSIWYS Tamper Lab, Receipts & Auditor, strict CSP, and zero HTTP `4xx/5xx` in GitHub Actions CI.

## [0.3.0] — 2026-12-27

### Added
- **Cryptographic HMAC-SHA256 Webhook Reconciliation (`Stripe`, `GitHub`, `Linear`) & RFC 9110 `Retry-After` 429 Cooldown Shielding.**
- **Interactive Webhooks & 429 (v0.3) Browser Playground Tab:** Live Web Crypto HMAC-SHA256 verification, tamper/replay simulation, and `Retry-After` parser.

## [0.2.0] — 2026-12-27

### Added
- **Live Loopback HTTP Side-Effect Reverse Proxy, 4-Quadrant Quartet Ed25519 Verifier (`ShroudKey` + `AlibiLock` + `RowLatch` + `IdemSeal`) & Historical Policy Replay.**

## [0.1.0] — 2026-12-27

### Added
- Initial release: 13-state write-ahead FSM, atomic SQLite WAL CAS fencing, 504 read-back reconciliation, Deferred Escrow Outbox, LIFO saga compensation, Ed25519 WYSIWYS approvals, MCP airlock, Local Studio, and Vercel Browser Playground.
