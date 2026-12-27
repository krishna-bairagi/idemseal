import { describe, expect, test } from "bun:test";
import { BudgetVelocityGuard } from "../../packages/core/src/index.ts";

describe("IdemSeal v0.7.0 — Deterministic Financial Budget & Spend-Velocity Circuit Breaker", () => {
  test("enforces single-effect, sliding-window velocity, provider cap, session cap & freezes on spike", () => {
    const guard = new BudgetVelocityGuard({
      maxSingleEffectCents: 20_000,
      maxSessionSpendCents: 50_000,
      windowMs: 60_000,
      maxWindowSpendCents: 30_000,
      maxWindowEffectsCount: 3,
      perProviderCapsCents: { twilio: 5_000 },
    });

    // Oversized single charge blocked immediately without freezing
    const rBig = guard.evaluate({ effectKey: "e_big", provider: "stripe", amountCents: 25_000, timestampMs: 1000 });
    expect(rBig.allowed).toBe(false);
    expect(rBig.code).toBe("BUDGET_SINGLE_EFFECT_EXCEEDED");

    // Provider cap blocked
    const rTwilio = guard.evaluate({ effectKey: "e_sms", provider: "twilio", amountCents: 6_000, timestampMs: 1000 });
    expect(rTwilio.allowed).toBe(false);
    expect(rTwilio.code).toBe("BUDGET_PROVIDER_CAP_EXCEEDED");

    // Two clean $150 Stripe charges allowed; idempotent replay of e1 does NOT double-count!
    expect(guard.evaluate({ effectKey: "e1", provider: "stripe", amountCents: 15_000, timestampMs: 2000 }).allowed).toBe(true);
    expect(guard.evaluate({ effectKey: "e1", provider: "stripe", amountCents: 15_000, timestampMs: 2500 }).sessionSpendCents).toBe(15_000);
    expect(guard.evaluate({ effectKey: "e2", provider: "stripe", amountCents: 15_000, timestampMs: 3000 }).allowed).toBe(true);

    // 3rd $150 charge inside 60s window breaches 30,000c velocity cap & freezes session!
    const rVel = guard.evaluate({ effectKey: "e3", provider: "stripe", amountCents: 15_000, timestampMs: 4000 });
    expect(rVel.allowed).toBe(false);
    expect(rVel.code).toBe("BUDGET_VELOCITY_SPEND_EXCEEDED");
    expect(rVel.frozen).toBe(true);

    // Subsequent even tiny charge stays frozen until operator unfreezes
    const rFrozen = guard.evaluate({ effectKey: "e4", provider: "stripe", amountCents: 100, timestampMs: 70_000 });
    expect(rFrozen.allowed).toBe(false);
    expect(rFrozen.code).toBe("BUDGET_FROZEN_BY_SPIKE");

    // Operator unfreezes; after 60s window expires, $100 charge succeeds cleanly
    guard.unfreeze("Reviewed Stripe spike with finance lead");
    const rOk = guard.evaluate({ effectKey: "e4", provider: "stripe", amountCents: 10_000, timestampMs: 70_000 });
    expect(rOk.allowed).toBe(true);
    expect(rOk.sessionSpendCents).toBe(40_000);
  });
});
