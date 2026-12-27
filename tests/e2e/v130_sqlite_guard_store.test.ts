import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createIdemSealGuard, IdemSealBlockedError } from "@idemseal/core";
import { SqliteGuardStore } from "@idemseal/daemon";

describe("IdemSeal v1.3.0 — Crash-Durable Persistent `SqliteGuardStore` (P1-IS4)", () => {
  test("preserves settled idempotency replays AND post-failure payload-drift bindings across process restart / DB reopen", async () => {
    const dir = mkdtempSync(join(tmpdir(), "idemseal-sqlite-guard-"));
    const dbPath = join(dir, "guard.db");
    try {
      let stripeHits = 0;

      // Process #1: settles order_1 AND fails ambiguously on order_2
      const store1 = new SqliteGuardStore(dbPath);
      const guard1 = createIdemSealGuard({ store: store1, clock: () => 5_000_000 });

      const first = await guard1.execute({
        effectKey: "stripe:charge:ord_1",
        provider: "stripe",
        operation: "charges.create",
        payload: { orderId: "ord_1", amount: 2500 },
        amountCents: 2500,
        execute: async (key) => {
          stripeHits++;
          return { statusCode: 200, data: { chargeId: "ch_durable_1", key } };
        },
      });
      expect(first.replayed).toBe(false);
      expect(stripeHits).toBe(1);

      await expect(
        guard1.execute({
          effectKey: "stripe:charge:ord_2",
          provider: "stripe",
          operation: "charges.create",
          payload: { orderId: "ord_2", to: "alice" },
          amountCents: 1000,
          execute: async () => {
            throw new Error("ECONNRESET");
          },
        })
      ).rejects.toBeInstanceOf(IdemSealBlockedError);
      store1.close();

      // Process #2 (fresh restart reopening same SQLite WAL DB!):
      const store2 = new SqliteGuardStore(dbPath);
      const guard2 = createIdemSealGuard({ store: store2, clock: () => 5_001_000 });

      // 1. Retrying ord_1 replays cached durable outcome with ZERO duplicate Stripe charge!
      const replay = await guard2.execute({
        effectKey: "stripe:charge:ord_1",
        provider: "stripe",
        operation: "charges.create",
        payload: { orderId: "ord_1", amount: 2500 },
        amountCents: 2500,
        execute: async () => {
          stripeHits++;
          return { statusCode: 200, data: { chargeId: "ch_DUPLICATE_BAD", key: "" } };
        },
      });
      expect(replay.replayed).toBe(true);
      expect(replay.data.chargeId).toBe("ch_durable_1");
      expect(stripeHits).toBe(1);

      // 2. Retrying ord_2 with mutated payload after restart STILL throws PAYLOAD_DRIFT_CONFLICT!
      await expect(
        guard2.execute({
          effectKey: "stripe:charge:ord_2",
          provider: "stripe",
          operation: "charges.create",
          payload: { orderId: "ord_2", to: "mallory" },
          amountCents: 1000,
          execute: async () => ({ statusCode: 200, data: {} }),
        })
      ).rejects.toThrow("PAYLOAD_DRIFT_CONFLICT");

      store2.close();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
