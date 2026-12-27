import { describe, expect, test } from "bun:test";
import { createIdemSealGuard, IdemSealBlockedError } from "@idemseal/core";

describe("IdemSeal v1.1.0 — Drop-In SDK Side-Effect Middleware (`createIdemSealGuard`)", () => {
  test("deduplicates retries at most once, rejects payload drift, enforces financial caps, and quarantines poison-pill 400s", async () => {
    let clockMs = 1_000_000;
    const guard = createIdemSealGuard({
      budgetPolicy: { maxSingleEffectCents: 10_000, maxSessionSpendCents: 15_000 },
      clock: () => clockMs,
    });

    let stripeCalls = 0;
    const first = await guard.execute({
      effectKey: "stripe:refund:ord_99",
      provider: "stripe",
      operation: "refunds.create",
      payload: { orderId: "ord_99", amountCents: 5_000 },
      amountCents: 5_000,
      execute: async (idemKey) => {
        stripeCalls++;
        return { statusCode: 200, data: { refundId: "re_1", idemKey } };
      },
    });
    expect(first.replayed).toBe(false);
    expect(stripeCalls).toBe(1);

    // 1. Retrying same key + same payload replays cached outcome WITHOUT hitting Stripe again!
    clockMs += 500;
    const replay = await guard.execute({
      effectKey: "stripe:refund:ord_99",
      provider: "stripe",
      operation: "refunds.create",
      payload: { orderId: "ord_99", amountCents: 5_000 },
      amountCents: 5_000,
      execute: async () => {
        stripeCalls++;
        return { statusCode: 200, data: { refundId: "re_should_not_happen", idemKey: "" } };
      },
    });
    expect(replay.replayed).toBe(true);
    expect(replay.data.refundId).toBe("re_1");
    expect(stripeCalls).toBe(1);

    // 2. Reusing key with mutated payload throws PAYLOAD_DRIFT_CONFLICT
    await expect(
      guard.execute({
        effectKey: "stripe:refund:ord_99",
        provider: "stripe",
        operation: "refunds.create",
        payload: { orderId: "ord_99", amountCents: 9_999 },
        amountCents: 9_999,
        execute: async () => ({ statusCode: 200, data: {} }),
      })
    ).rejects.toBeInstanceOf(IdemSealBlockedError);

    // 3. Exceeding single-effect cap blocked BEFORE calling provider
    await expect(
      guard.execute({
        effectKey: "stripe:refund:ord_big",
        provider: "stripe",
        operation: "refunds.create",
        payload: { orderId: "ord_big" },
        amountCents: 50_000,
        execute: async () => {
          stripeCalls++;
          return { statusCode: 200, data: {} };
        },
      })
    ).rejects.toBeInstanceOf(IdemSealBlockedError);
    expect(stripeCalls).toBe(1);

    // 4. Poison-pill HTTP 400 quarantines immediately & blocks subsequent retries
    clockMs += 500;
    await expect(
      guard.execute({
        effectKey: "stripe:charge:bad_schema",
        provider: "stripe",
        operation: "charges.create",
        payload: { bad: true },
        amountCents: 1_000,
        execute: async () => ({ statusCode: 400, data: { error: "invalid_request" } }),
      })
    ).rejects.toBeInstanceOf(IdemSealBlockedError);

    // Next attempt on quarantined key is blocked immediately by DLQ gate!
    await expect(
      guard.execute({
        effectKey: "stripe:charge:bad_schema",
        provider: "stripe",
        operation: "charges.create",
        payload: { bad: true },
        amountCents: 1_000,
        execute: async () => {
          stripeCalls++;
          return { statusCode: 200, data: {} };
        },
      })
    ).rejects.toBeInstanceOf(IdemSealBlockedError);
    expect(stripeCalls).toBe(1);
  });
});
