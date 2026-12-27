import { describe, expect, test } from "bun:test";
import {
  BudgetVelocityGuard,
  DEFAULT_RETRY_POLICY,
  RetryCircuitBreaker,
  computeDeterministicBackoffMs,
} from "../../packages/core/src/index.ts";

describe("IdemSeal v0.8.0 — Claude Opus Red-Team Audit Hardening (P0-17, P0-18, P0-19 & P1s)", () => {
  test("P0-17: undefined / NaN / <=0 policy values fail closed instead of disabling breakers", () => {
    // undefined ignores and preserves safe defaults; NaN or 0 throws!
    const safeDlq = new RetryCircuitBreaker({ maxAttemptsPerEffect: undefined });
    for (let i = 0; i < 3; i++) {
      expect(safeDlq.recordFailure({ effectKey: "k", provider: "stripe", operation: "c", statusCode: 429 }).action).toBe("RETRY_AFTER_BACKOFF");
    }
    expect(safeDlq.recordFailure({ effectKey: "k", provider: "stripe", operation: "c", statusCode: 429 }).action).toBe("QUARANTINE_DLQ");
    expect(safeDlq.canExecute("k")).toBe(false);
    expect(() => new RetryCircuitBreaker({ maxAttemptsPerEffect: Number.NaN })).toThrow();
    expect(() => new BudgetVelocityGuard({ maxSessionSpendCents: Number.NaN })).toThrow();
    expect(() => new BudgetVelocityGuard({ windowMs: 0 })).toThrow();
  });

  test("P0-18 & P0-19 & P1s: key-reuse mutation, backdated/negative timestamps, homoglyph provider, currency mismatch, NaN Retry-After & 504 ceiling", () => {
    const guard = new BudgetVelocityGuard({ maxSingleEffectCents: 25_000, maxSessionSpendCents: 50_000, perProviderCapsCents: { stripe: 30_000 } });
    expect(guard.evaluate({ effectKey: "k1", provider: "stripe", amountCents: 100, timestampMs: 10_000 }).allowed).toBe(true);

    // P0-18: reusing effectKey with different provider/amount MUST be blocked!
    const reuse = guard.evaluate({ effectKey: "k1", provider: "wise", amountCents: 25_000, timestampMs: 10_001 });
    expect(reuse.allowed).toBe(false);
    expect(reuse.code).toBe("BUDGET_KEY_REUSE_MISMATCH");

    // P0-19: negative or backdated timestampMs rejected
    expect(guard.evaluate({ effectKey: "k2", provider: "stripe", amountCents: 100, timestampMs: -1e12 }).code).toBe("BUDGET_INVALID_TIMESTAMP");
    expect(guard.evaluate({ effectKey: "k2", provider: "stripe", amountCents: 100, timestampMs: 5_000 }).code).toBe("BUDGET_INVALID_TIMESTAMP");

    // P1: Cyrillic homoglyph provider `"str\u0456pe"` & currency mismatch blocked
    expect(guard.evaluate({ effectKey: "k3", provider: "str\u0456pe", amountCents: 100, timestampMs: 11_000 }).code).toBe("BUDGET_INVALID_PROVIDER");
    expect(guard.evaluate({ effectKey: "k4", provider: "stripe", amountCents: 100, currency: "eur", timestampMs: 11_000 }).code).toBe("BUDGET_CURRENCY_MISMATCH");

    // P1: NaN retryAfterMs never returns NaN backoff; repeated 504s hit ceiling and quarantine!
    expect(Number.isFinite(computeDeterministicBackoffMs(1, DEFAULT_RETRY_POLICY, Number.NaN))).toBe(true);
    const dlq = new RetryCircuitBreaker({ maxAttemptsPerEffect: 3 });
    expect(dlq.recordFailure({ effectKey: "t504", provider: "stripe", operation: "c", statusCode: 504 }).action).toBe("LOCK_AMBIGUOUS_RECONCILE");
    expect(dlq.recordFailure({ effectKey: "t504", provider: "stripe", operation: "c", statusCode: 504 }).action).toBe("LOCK_AMBIGUOUS_RECONCILE");
    expect(dlq.recordFailure({ effectKey: "t504", provider: "stripe", operation: "c", statusCode: 504 }).action).toBe("QUARANTINE_DLQ");
  });
});
