# Security Policy — IdemSeal

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.4.x` | Yes |
| `< 0.4.0` | Upgrade to `0.4.x` |

## Threat Model & Security Boundaries

IdemSeal provides deterministic at-most-once external side-effect execution, 504-after-commit reconciliation, HMAC-SHA256 webhook verification, Deferred Escrow Outbox, LIFO saga compensation, and Ed25519 WYSIWYS approval receipts:

1. **RFC 8785 JCS Canonical Identity:** Business-tuple identity keys are canonicalized strictly; malformed, stringified, negative, or `NaN` financial amounts fail closed.
2. **Constant-Time Webhook & Escalation HMAC-SHA256:** Verifies Stripe (`Stripe-Signature` with 300s replay window), GitHub (`X-Hub-Signature-256`), and Linear/generic webhooks using constant-time byte comparison.
3. **Key Separation & Isolated Ledger:** Receipt signing keys and human approver keys are strictly separated (`0600`) outside the agent workspace (`~/.idemseal/projects/<hash>`), with fork-free hash-chained SQLite WAL persistence.
4. **Fail-Closed Escrow & Saga Invariants:** Escrowed irreversible actions (emails, webhooks, Slack notifications) cannot flush while any step is `BLOCKED_APPROVAL_REQUIRED`, `UNKNOWN_AMBIGUOUS`, or drifted.

## Reporting a Vulnerability

Please report vulnerabilities privately via GitHub Security Advisories on `krishna-bairagi/idemseal`.
