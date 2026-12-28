# IdemSeal — Deterministic External Side-Effect Airlock & Saga Compensator for AI Agents

[![CI](https://github.com/krishna-bairagi/idemseal/actions/workflows/ci.yml/badge.svg)](https://github.com/krishna-bairagi/idemseal/actions/workflows/ci.yml)
[![Release & SLSA](https://github.com/krishna-bairagi/idemseal/actions/workflows/release.yml/badge.svg)](https://github.com/krishna-bairagi/idemseal/actions/workflows/release.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-emerald.svg)](LICENSE)

> **Your AI agent retried a Stripe refund after a 504 timeout. Without IdemSeal, it charged/refunded twice and emailed the customer about an order that failed to ship. With IdemSeal, it settles at most once, holds irreversible comms in Escrow until commit, and unwinds half-failed sagas LIFO.**

**Live Browser Playground (`v0.7.0` — Zero-Mock `@idemseal/core` + Web Crypto Ed25519 + OTLP & HMAC Webhooks):**
[https://idemseal-playground-krishna-bairagis-projects-3d510404.vercel.app](https://idemseal-playground-krishna-bairagis-projects-3d510404.vercel.app)

### 3-Second SHA-256 Verified Install (`v0.7.0`)

```bash
curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/idemseal/main/install.sh | sh
idemseal demo
```

### New in `v0.7.0`: Poison-Pill DLQ Quarantine & Runaway-Retry Circuit Breaker

Stops infinite agent retry storms (`RetryCircuitBreaker` + `classifyRetryOutcome`): quarantines non-retryable HTTP 400/401/403/409 failures on attempt #1 (0 wasted retries), locks HTTP 504 for read-back reconciliation, enforces bounded exponential backoff + session retry ceilings, and gates operator DLQ replays.

```bash
idemseal dlq-eval provider-failures.json --max-attempts 4 --json
```


---

## Why IdemSeal Exists

Modern AI agents invoke real-money and irreversible SaaS APIs (Stripe, Shopify, Resend, Slack, Twilio, GitHub) across LLM retries, crashed subagents, and HTTP `504` timeouts. Every existing retry library breaks on **four agent-specific failure modes**:

1. **Paraphrased LLM Retries Bypass Native `Idempotency-Key`:** When an agent retries a timed-out tool call, it invents a brand-new `tool_use_id` and rewords the description (`"order checkout"` → `"checkout retry"`). Stripe sees two distinct keys and charges twice.
2. **504-After-Commit Ambiguity:** The provider committed the charge, then dropped the socket. Blind retry = double charge; blind abort = lost state.
3. **Ghost Emails & Irreversible Comms Before Saga Commit:** Step 3 sends a Resend confirmation email, then Step 4 shipping fails `502`. You cannot unsend an email.
4. **Prompt-Injected Payload Drift & Bait-and-Switch Approvals:** A retry arrives with the same `order_id` but `amount_cents` mutated from `$49` to `$4,900`, or reuses a human approval signed for `$400` on a `$4,000` payout.

---

## Part of the 5-Layer Autonomous Agent Safety Quintet (`v0.7.0`)

| Plane | Flagship | Live Browser Playground | Exact Non-Overlapping Responsibility |
| :--- | :--- | :--- | :--- |
| **1. Secrets & Egress** | **[ShroudKey](https://github.com/krishna-bairagi/shroudkey)** | [Live Playground](https://shroudkey-playground-krishna-bairagis-projects-3d510404.vercel.app) | Decides whether a request may leave (ghost tokens, SigV4, Tier-2 TLS, MCP rug-pull, Dual-Lattice). |
| **2. Code Causality** | **[AlibiLock](https://github.com/krishna-bairagi/alibilock)** | [Live Playground](https://alibilock-playground-krishna-bairagis-projects-3d510404.vercel.app) | Proves whether coding-agent test & diff claims are true (anti-test-gaming & PR dossiers). |
| **3. Internal SQL** | **[RowLatch](https://github.com/krishna-bairagi/rowlatch)** | [Live Playground](https://rowlatch-playground-krishna-bairagis-projects-3d510404.vercel.app) | Guards Postgres/MySQL/SQLite mutations (FK cascades, DDL locks, SQL grain & CAS UNDO). |
| **4. External APIs** | **`IdemSeal`** | [Live Playground](https://idemseal-playground-krishna-bairagis-projects-3d510404.vercel.app) | **Proves whether an external API/money/email effect already happened, verifies webhooks, holds irreversible comms in Escrow, and unwinds half-failed sagas LIFO.** |
| **5. Browser / DOM** | **[DomClamp](https://github.com/krishna-bairagi/domclamp)** | [Live Playground](https://domclamp-playground-krishna-bairagis-projects-3d510404.vercel.app) | Browser-agent DOM TOCTOU witness, hidden-AXTree WCAG firewall & Live 5-Plane Quintet Proof Studio. |
| **6. IaC / Terraform** | **[PlanLatch](https://github.com/krishna-bairagi/planlatch)** | [Live Playground](https://planlatch-playground-krishna-bairagis-projects-3d510404.vercel.app) | Terraform & OpenTofu state-lineage, backup-cut & Ed25519 apply airlock |
| **7. Release / Artifacts** | **[RefLatch](https://github.com/krishna-bairagi/reflatch)** | [Live Playground](https://reflatch-playground-krishna-bairagis-projects-3d510404.vercel.app) | npm / PyPI / Git outbound release airlock (`.tgz`/`.whl`/`.tar.gz` + `git-receive-pack`) |

> Track all 5 Flagships, live playgrounds & CI status on the **[AI Lab Radar Dashboard](https://ai-lab-radar-krishna-bairagis-projects-3d510404.vercel.app)**.

---

## Honest Distributed-Systems Guarantees (Zero Magic Promises)

IdemSeal is designed around strict distributed-systems honesty:

| Guarantee | Exact Engineering Contract |
| :--- | :--- |
| **Deterministic Identity (Zero Fuzzy Dedup)** | `effectKey = SHA256(RFC-8785-JCS({tenant, scopeId, provider, operation, businessTuple, intentNonce}))`. Legitimate repeat purchases simply supply an explicit `intentNonce`. |
| **Monotonic Fencing Scope** | `leaseEpoch` CAS (`BEGIN IMMEDIATE` in SQLite WAL) strictly protects the **local ledger commit boundary** against zombie worker clobber; upstream dedup uses provider-native `Idempotency-Key` + `readBack()`. |
| **At-Most-Once or Explicit `UNKNOWN_AMBIGUOUS`** | After a `504`/timeout, blind retries are **fail-closed locked**. `reconcile()` probes provider read-back (`FOUND_COMMITTED` → `RECONCILED_COMMITTED`, `CONFIRMED_ABSENT` → `FAILED_RETRYABLE`, `UNSUPPORTED` → explicit `ESCALATED` for human ops — never guesses). |
| **Deferred Irreversible Escrow Outbox** | Irreversible comms (`resend.emails.send`, `twilio.messages.create`) inside a saga stay in `ESCROWED` (`0` upstream sends) until `commitSaga()`. On `rollbackSaga()`, they transition to `DROPPED` with **0 sends**. (Once released on commit, external delivery is irreversible.) |
| **Idempotent LIFO Compensation** | Every compensating action gets its own deterministic `compensationEffectKey`. Double-rollback is a no-op; transient `503` failures enter `COMPENSATION_FAILED` and cleanly resume on retry. |
| **WYSIWYS Ed25519 Approvals** | High-value effects require an offline-verifiable Ed25519 signature over `(effectKey, canonicalPayloadSha256, preconditionEtag, single-use nonce, expiresAt)`. |

---

## Quick Start

```bash
git clone https://github.com/krishna-bairagi/idemseal.git
cd idemseal
bun install

# 1. Run the 10-second split-screen chaos demo (Unprotected Agent vs IdemSeal Airlock)
bun run demo

# 2. Run all unit, dual-precision corpus (0% FPR), and daemon/MCP/Studio E2E tests
bun test

# 3. Audit an MCP / tool manifest JSON for unsafe retries & unescrowed comms (SARIF 2.1.0)
bun run packages/cli/src/index.ts check ./tools.json --sarif > idemseal.sarif

# 4. Build both browser apps and launch Local Live Web Studio (127.0.0.1:7661)
bun run build:ui
bun run packages/cli/src/index.ts studio

# 5. Start the JSON-RPC 2.0 MCP Side-Effect Airlock server over stdio
bun run packages/cli/src/index.ts mcp
```

---

## Browser apps

For the Playground, run `bun run build:playground` and serve `apps/playground/public` on localhost or HTTPS. The Vercel project `idemseal-playground` uses this directory as its static site. Keep both generated assets, `main.js` and `main.css`, alongside `index.html` and `styles.css`.

The Playground runs the core engine and simulated providers in the page. It opens with a checkout that combines a post-commit 504 and a shipping 502. Switch tabs without losing the current saga. Starting a new saga creates a fresh provider world. A reload clears the browser ledger and signing keys. The tamper lab sets a local $400 refund approval threshold. The standard Stripe refund policy remains $500.

For Studio, run `bun run build:studio`, start the CLI as shown above, then open `http://127.0.0.1:7661/` and paste the terminal's Bearer token. An operator link may also use `#token=…`. Studio removes the token from the displayed URL and uses the Authorization header for every API request, including the live stream. Query tokens are accepted for compatibility and reach the server in the first page request. Locking Studio or reloading clears the in-memory token.

Studio uses the project's SQLite ledger. Its CLI provider simulator lives for the lifetime of the process. The chaos runner uses separate temporary worlds. The KPI totals and pending work cover the ledger, while the history tables show the latest 100 effects and receipts. Issuing a Studio receipt signs the latest 100 effects.

---

## Monorepo Architecture

```text
idemseal/
├── packages/
│   ├── core/          # @idemseal/core — ZERO runtime deps, pure TS + Web Crypto (Browser + Bun + Node)
│   │   ├── canonical.ts   # RFC 8785 JCS + deterministic Business-Tuple + driftHash + compensationKey
│   │   ├── manifests.ts   # 6 provider capability packs (Stripe, Shopify, Resend, Slack, Twilio, GitHub) + SARIF linter
│   │   ├── engine.ts      # 13-state write-ahead FSM, fencing CAS, 504 read-back, Escrow Outbox, LIFO compensator
│   │   ├── wysiwys.ts     # Web Crypto Ed25519 WYSIWYS approval signing & single-use verification
│   │   ├── receipts.ts    # Hash-chained Ed25519 Settlement Receipts (with Quartet proof links)
│   │   ├── sarif.ts       # SARIF 2.1.0 exporter for GitHub Code Scanning
│   │   └── chaos-world.ts # Stateful Stripe/Shopify/Resend/Slack simulator + 6 scenarios
│   ├── daemon/        # @idemseal/daemon — Isolated SQLite WAL (~/.idemseal/projects/<hash>/), MCP server, Studio SSE API
│   └── cli/           # @idemseal/cli — 11 commands (demo, chaos, status, reconcile, saga, check, mcp, receipt, studio, doctor)
├── apps/
│   ├── playground/    # Public Hosted Vercel Playground (real bundled @idemseal/core + ChaosProviderWorld)
│   └── studio/        # Authenticated Local Live Web Studio (SSE + Bearer token + zero innerHTML)
├── tests/             # Unit, Dual Precision Corpus (10 traps + 8 controls, 0% FPR), Daemon/MCP/Studio E2E
└── action.yml         # Composite GitHub Action for PR tool-manifest SARIF gating
```

---

## License

Apache License 2.0 — see [LICENSE](LICENSE).

---

## 5-Plane Autonomous Agent Safety Quintet (`v1.0.0` GA)

All five planes interoperate natively via pinned Ed25519 cryptographic receipts, unified W3C OpenTelemetry OTLP traces, OASIS SARIF 2.1.0 GitHub Code Scanning, SLSA Build Provenance releases, and an offline EU AI Act Art. 12/14/15 + EU CRA + SOC 2 Compliance Evidence Pack:

| Plane | Repository | Runtime Boundary Protected | Live Browser Playground | One-Line Install (`v1.0.0` SLSA) |
| :--- | :--- | :--- | :--- | :--- |
| **1 · Egress & Secrets** | [**ShroudKey**](https://github.com/krishna-bairagi/shroudkey) | Ghost-token secret broker, 3-tier egress proxy, AWS SigV4, MCP rug-pull & config airlock | [Live Playground](https://shroudkey-playground-krishna-bairagis-projects-3d510404.vercel.app) | `curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/shroudkey/main/install.sh \| sh` |
| **2 · Code & CI Truth** | [**AlibiLock**](https://github.com/krishna-bairagi/alibilock) | Coding-agent claim causality, anti-test-gaming, postcondition & CI sabotage verifier | [Live Playground](https://alibilock-playground-krishna-bairagis-projects-3d510404.vercel.app) | `curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/alibilock/main/install.sh \| sh` |
| **3 · SQL & Migrations** | [**RowLatch**](https://github.com/krishna-bairagi/rowlatch) | Snapshot FK-cascade blast-radius prover, PG 15-18 DDL locks, Expand-Contract, RLS & CAS UNDO | [Live Playground](https://rowlatch-playground-krishna-bairagis-projects-3d510404.vercel.app) | `curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/rowlatch/main/install.sh \| sh` |
| **4 · External APIs & Spend** | [**IdemSeal**](https://github.com/krishna-bairagi/idemseal) | RFC 8785 idempotency, 504 webhook reconciliation, Escrow Outbox, DLQ & financial velocity breaker | [Live Playground](https://idemseal-playground-krishna-bairagis-projects-3d510404.vercel.app) | `curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/idemseal/main/install.sh \| sh` |
| **5 · Browser & WebMCP** | [**DomClamp**](https://github.com/krishna-bairagi/domclamp) | Two-phase T0/T1 DOM Witness, clickjack/WCAG/WebMCP firewall & 5-Plane Quintet Compliance Pack | [Live Playground](https://domclamp-playground-krishna-bairagis-projects-3d510404.vercel.app) | `curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/domclamp/main/install.sh \| sh` |
| **6 · IaC & Terraform** | [**PlanLatch**](https://github.com/krishna-bairagi/planlatch) | State-lineage `.planlatch/lineage.lock`, backup-independence cut, KMS crypto-shred & Ed25519 apply airlock | [Live Playground](https://planlatch-playground-krishna-bairagis-projects-3d510404.vercel.app) | `curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/planlatch/main/install.sh \| sh` |
| **7 · Release & Artifacts** | [**RefLatch**](https://github.com/krishna-bairagi/reflatch) | Outbound `.tgz`/`.whl`/`.tar.gz` & `git-receive-pack` airlock, POSIX `PreToolUse` hook & Ed25519 manifest slots | [Live Playground](https://reflatch-playground-krishna-bairagis-projects-3d510404.vercel.app) | `curl -fsSL https://raw.githubusercontent.com/krishna-bairagi/reflatch/main/install.sh \| sh` |

## Empirical Performance (`bun run bench`)

Measured locally on **Bun 1.5.0 (`darwin/arm64`)** — reproduce anytime with `bun run bench` or `bun run bench -- --json`:

| Hot-Path Operation | p50 | p95 | p99 | Throughput |
| :--- | ---: | ---: | ---: | ---: |
| `createIdemSealGuard` (InMemory settled replay) | 17.17 µs | 40.08 µs | 65.37 µs | **41,898 ops/s** |
| `SqliteGuardStore` WAL (`BEGIN IMMEDIATE` durable commit) | 0.37 ms | 0.73 ms | 5.51 ms | **1,984 commits/s** |
| `SqliteGuardStore` WAL (durable replay hit) | 23.96 µs | 32.33 µs | 53.75 µs | **35,607 ops/s** |
| `BudgetVelocityGuard + RetryCircuitBreaker` | 4.42 µs | 6.96 µs | 9.92 µs | **216,672 ops/s** |
| `verifyProviderWebhookSignature` (Stripe HMAC-SHA256) | 12.79 µs | 21.75 µs | 33.83 µs | **65,663 ops/s** |
