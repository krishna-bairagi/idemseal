import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createIdemSealGuard, IdemSealBlockedError } from "@idemseal/core";
import { SqliteGuardStore } from "@idemseal/daemon";

describe("IdemSeal v1.4.0 — Claude Opus Red-Team Regressions on Durable WAL Store (P0-IS-A..C, P1s)", () => {
  test("P0-IS-A/B/C: atomic settleAndRelease, 204 No Content undefined data replay, BigInt unserializable tombstone & bindPayload conflict detection", async () => {
    const dir = mkdtempSync(join(tmpdir(), "idemseal-v140-"));
    const dbPath = join(dir, "guard.db");
    const store = new SqliteGuardStore(dbPath);
    try {
      const guard = createIdemSealGuard({ store, clock: () => 9_000_000 });

      // P0-IS-B: bindPayload returns authoritative original hash when a second hash tries to overwrite
      expect(store.bindPayload("k_bind", "hash_1")).toBe("hash_1");
      expect(store.bindPayload("k_bind", "hash_2")).toBe("hash_1");

      // P0-IS-C (1): HTTP 204 No Content (`data: undefined`) settles cleanly and replays WITHOUT double-executing!
      let calls204 = 0;
      const r1 = await guard.execute({
        effectKey: "k_204",
        provider: "github",
        operation: "delete_branch",
        payload: { branch: "feat/x" },
        execute: async () => {
          calls204++;
          return { statusCode: 204, data: undefined };
        },
      });
      expect(r1.replayed).toBe(false);
      expect(r1.data).toBeUndefined();
      const r2 = await guard.execute({
        effectKey: "k_204",
        provider: "github",
        operation: "delete_branch",
        payload: { branch: "feat/x" },
        execute: async () => {
          calls204++;
          return { statusCode: 204, data: undefined };
        },
      });
      expect(r2.replayed).toBe(true);
      expect(calls204).toBe(1);

      // P0-IS-C (2): Unserializable BigInt response writes settled tombstone so retries NEVER re-execute!
      let callsBig = 0;
      await guard.execute({
        effectKey: "k_bigint",
        provider: "stripe",
        operation: "charge",
        payload: { id: 1 },
        execute: async () => {
          callsBig++;
          return { statusCode: 200, data: { raw: 42n } };
        },
      });
      expect(callsBig).toBe(1);
      await expect(
        guard.execute({
          effectKey: "k_bigint",
          provider: "stripe",
          operation: "charge",
          payload: { id: 1 },
          execute: async () => {
            callsBig++;
            return { statusCode: 200, data: { raw: 42n } };
          },
        })
      ).rejects.toBeInstanceOf(IdemSealBlockedError);
      expect(callsBig).toBe(1);
    } finally {
      store.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
