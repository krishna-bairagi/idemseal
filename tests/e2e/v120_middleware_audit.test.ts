import { describe, expect, test } from "bun:test";
import { createIdemSealGuard, IdemSealBlockedError } from "@idemseal/core";

describe("IdemSeal v1.2.0 — Claude Opus Red-Team Audit Regressions on SDK Middleware (P0-IS1, P1-IS2..IS5)", () => {
  test("P0-IS1: catches payload drift AFTER ambiguous ECONNRESET; P1-IS2/IS3/IS5: rejects future timestamp skew, undefined statusCode & non-Error throws", async () => {
    const baseClock = 2_000_000;
    const guard = createIdemSealGuard({
      budgetPolicy: { maxSingleEffectCents: 10_000, maxSessionSpendCents: 50_000 },
      clock: () => baseClock,
    });

    // P0-IS1: First attempt throws ECONNRESET after potential upstream commit
    await expect(
      guard.execute({
        effectKey: "k_ambig",
        provider: "slack",
        operation: "postMessage",
        payload: { to: "alice", msg: "A" },
        amountCents: 0,
        execute: async () => {
          throw new Error("ECONNRESET");
        },
      })
    ).rejects.toBeInstanceOf(IdemSealBlockedError);

    // Retrying same effectKey with MUTATED payload MUST throw PAYLOAD_DRIFT_CONFLICT!
    let reachedMutated = false;
    await expect(
      guard.execute({
        effectKey: "k_ambig",
        provider: "slack",
        operation: "postMessage",
        payload: { to: "mallory", msg: "B" },
        amountCents: 0,
        execute: async () => {
          reachedMutated = true;
          return { statusCode: 200, data: {} };
        },
      })
    ).rejects.toThrow("PAYLOAD_DRIFT_CONFLICT");
    expect(reachedMutated).toBe(false);

    // P1-IS2: Future timestampMs attempting to dodge velocity window MUST be rejected
    await expect(
      guard.execute({
        effectKey: "k_skew",
        provider: "stripe",
        operation: "charge",
        payload: { x: 1 },
        amountCents: 100,
        timestampMs: baseClock + 999_999_999,
        execute: async () => ({ statusCode: 200, data: {} }),
      })
    ).rejects.toThrow("CLOCK_SKEW_REJECTED");

    // P1-IS3: Non-numeric / undefined statusCode MUST NOT be cached as settled success
    await expect(
      guard.execute({
        effectKey: "k_undef_status",
        provider: "stripe",
        operation: "charge",
        payload: { x: 2 },
        amountCents: 100,
        execute: async () => ({ statusCode: undefined as never, data: {} }),
      })
    ).rejects.toBeInstanceOf(IdemSealBlockedError);

    // P1-IS5: Throwing null must still produce clean IdemSealBlockedError (not TypeError)
    await expect(
      guard.execute({
        effectKey: "k_null_throw",
        provider: "stripe",
        operation: "charge",
        payload: { x: 3 },
        amountCents: 100,
        execute: async () => {
          throw null;
        },
      })
    ).rejects.toBeInstanceOf(IdemSealBlockedError);
  });
});
