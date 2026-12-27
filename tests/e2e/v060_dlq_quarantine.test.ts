import { describe, expect, test } from "bun:test";
import { classifyRetryOutcome, RetryCircuitBreaker } from "@idemseal/core";

describe("IdemSeal v0.6.0 — Poison-Pill DLQ Quarantine & Runaway-Retry Circuit Breaker", () => {
  test("quarantines non-retryable 400/401/403/409 on attempt #1, locks 504 for read-back, and caps transient 429/503 retries", () => {
    expect(classifyRetryOutcome(504)).toBe("AMBIGUOUS_504_LOCK");
    expect(classifyRetryOutcome(401)).toBe("AUTH_401_403_HARD");
    expect(classifyRetryOutcome(400)).toBe("SCHEMA_400_POISON");
    expect(classifyRetryOutcome(409)).toBe("CONFLICT_409_DRIFT");
    expect(classifyRetryOutcome(429)).toBe("TRANSIENT_429_5XX");

    const cb = new RetryCircuitBreaker({ maxAttemptsPerEffect: 3, maxSessionRetryBudget: 4, baseBackoffMs: 200, maxBackoffMs: 2000 });

    // 1. 400 poison pill quarantines immediately with 0 wasted retries
    const bad = cb.recordFailure({ effectKey: "eff-400", provider: "stripe", operation: "charges.create", statusCode: 400 });
    expect(bad.action).toBe("QUARANTINE_DLQ");
    expect(bad.sessionRetriesUsed).toBe(0);

    // 2. 504 locks for reconciliation
    const amb = cb.recordFailure({ effectKey: "eff-504", provider: "stripe", operation: "charges.create", statusCode: 504 });
    expect(amb.action).toBe("LOCK_AMBIGUOUS_RECONCILE");

    // 3. Transient 503 retries twice with exponential backoff, then quarantines on attempt #3
    const r1 = cb.recordFailure({ effectKey: "eff-503", provider: "github", operation: "issues.create", statusCode: 503 });
    expect(r1.action).toBe("RETRY_AFTER_BACKOFF");
    expect(r1.backoffMs).toBe(200);
    const r2 = cb.recordFailure({ effectKey: "eff-503", provider: "github", operation: "issues.create", statusCode: 429, retryAfterMs: 1500 });
    expect(r2.action).toBe("RETRY_AFTER_BACKOFF");
    expect(r2.backoffMs).toBe(1500);
    const r3 = cb.recordFailure({ effectKey: "eff-503", provider: "github", operation: "issues.create", statusCode: 503 });
    expect(r3.action).toBe("QUARANTINE_DLQ");
    expect(cb.listDlq().length).toBe(2);

    // 4. Operator approves replay -> resets attempt counter cleanly
    const resolved = cb.resolveDlq("eff-503", "REPLAY_APPROVED", "GitHub status recovered");
    expect(resolved.status).toBe("REPLAY_APPROVED");
    const afterReplay = cb.recordFailure({ effectKey: "eff-503", provider: "github", operation: "issues.create", statusCode: 503 });
    expect(afterReplay.action).toBe("RETRY_AFTER_BACKOFF");
    expect(afterReplay.attemptNumber).toBe(1);
  });
});
