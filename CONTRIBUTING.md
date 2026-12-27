# Contributing to IdemSeal

Thank you for contributing to **IdemSeal** — the external side-effect idempotency ledger, 504-after-commit reconciler, Deferred Escrow Outbox, LIFO saga compensator, and Ed25519 WYSIWYS approval airlock for AI agents.

## Development Setup

```bash
bun install
bun run typecheck
bun test
bun run test:ui   # Real Headless Chrome Playwright playground verification
```

## Non-Negotiable Engineering Invariants

1. **Honest Distributed-Systems Guarantees:** Never claim "exactly-once" without fencing + provider idempotency/read-back, and never claim an already-delivered email/SMS can be undone — defer irreversible comms in the Escrow Outbox until commit.
2. **Fail-Closed Validation:** Unknown operations, unconfigured production executors, missing business keys, or ambiguous financial amounts must always fail closed.
3. **Zero-Violation CSP UI:** Both `apps/playground` and `apps/studio` must pass `bun run test:ui` in real Headless Chrome with zero console errors, zero CSP violations, and zero HTTP `4xx/5xx`.
