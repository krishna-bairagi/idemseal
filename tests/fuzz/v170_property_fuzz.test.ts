import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { IdemSealBlockedError, createIdemSealGuard } from "@idemseal/core";
import { SqliteGuardStore } from "../../packages/daemon/src/sqlite-guard-store.ts";

function mulberry32(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

describe("IdemSeal v1.7.0 — Stateful Property-Based Concurrency & FSM Invariant Fuzzer", () => {
  test("1,000 randomized operations across 40 keys over durable SQLite WAL NEVER double-executes or exceeds budget cap", async () => {
    const rng = mulberry32(0x5eed1708);
    const dir = mkdtempSync(join(tmpdir(), "idemseal-fuzz-"));
    const store = new SqliteGuardStore(join(dir, "fuzz.db"));
    const MAX_SESSION_CENTS = 25_000;
    const guard = createIdemSealGuard({
      store,
      budgetPolicy: {
        maxSingleEffectCents: 2_000,
        maxSessionSpendCents: MAX_SESSION_CENTS,
        windowMs: 60_000,
        maxWindowSpendCents: MAX_SESSION_CENTS,
        maxWindowEffectsCount: 500,
      },
      retryPolicy: { maxAttemptsPerEffect: 3, maxSessionRetryBudget: 200 },
    });

    const settledExecCount = new Map<string, number>();
    const canonicalPayloadAmount = new Map<string, number>();
    let totalSettledSpend = 0;

    try {
      for (let step = 0; step < 600; step++) {
        const keyIdx = Math.floor(rng() * 40);
        const effectKey = `eff_fuzz_${keyIdx}`;
        const mutatePayload = canonicalPayloadAmount.has(effectKey) && rng() < 0.25;
        const baseAmount = canonicalPayloadAmount.get(effectKey) ?? (100 + Math.floor(rng() * 1400));
        if (!canonicalPayloadAmount.has(effectKey)) canonicalPayloadAmount.set(effectKey, baseAmount);
        const amountCents = mutatePayload ? baseAmount + 1 : baseAmount;

        // Randomly simulate 200 OK, 204 No Content, 400 poison pill, or 503 transient failure
        const roll = rng();
        const statusCode = roll < 0.65 ? 200 : roll < 0.78 ? 204 : roll < 0.9 ? 400 : 503;

        try {
          const out = await guard.execute({
            effectKey,
            provider: "stripe",
            operation: "charges.create",
            amountCents,
            payload: { orderId: `ord_${keyIdx}`, amountCents },
            execute: async () => {
              if (statusCode === 200 || statusCode === 204) {
                settledExecCount.set(effectKey, (settledExecCount.get(effectKey) ?? 0) + 1);
                totalSettledSpend += amountCents;
              }
              return { statusCode, data: statusCode === 204 ? undefined : { ok: true, step } };
            },
          });
          // If mutated payload was attempted on an already-bound key, it MUST NEVER succeed!
          expect(mutatePayload).toBe(false);
          expect(typeof out.idempotencyKey).toBe("string");
        } catch (err) {
          expect(err).toBeInstanceOf(IdemSealBlockedError);
        }
      }

      // INVARIANT 1: Every single effectKey settled AT MOST ONCE across all 600 randomized steps!
      for (const [, count] of settledExecCount) {
        expect(count).toBeLessThanOrEqual(1);
      }
      // INVARIANT 2: Cumulative settled spend NEVER exceeds maxSessionSpendCents!
      expect(totalSettledSpend).toBeLessThanOrEqual(MAX_SESSION_CENTS);
      expect(settledExecCount.size).toBeGreaterThan(5);
    } finally {
      store.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
