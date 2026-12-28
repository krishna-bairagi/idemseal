/**
 * IdemSeal v1.4.0 — Runnable 30-Second SDK Quickstart (`bun run examples/quickstart.ts`).
 *
 * Demonstrates:
 *  1. Crash-durable SQLite WAL persistence via `SqliteGuardStore` + `createIdemSealGuard`
 *  2. At-most-once deduplicated Stripe refund replay + financial velocity caps + payload-drift rejection.
 */

import { createIdemSealGuard, IdemSealBlockedError } from "../packages/core/src/index.ts";
import { SqliteGuardStore } from "../packages/daemon/src/index.ts";

const store = new SqliteGuardStore(":memory:");
const guard = createIdemSealGuard({
  store,
  budgetPolicy: { maxSingleEffectCents: 25_000, maxSessionSpendCents: 100_000 },
});

let providerCalls = 0;
const req = {
  effectKey: "stripe:refund:ord_42",
  provider: "stripe",
  operation: "refunds.create",
  payload: { orderId: "ord_42", amountCents: 4900 },
  amountCents: 4900,
  execute: async (idempotencyKey: string) => {
    providerCalls++;
    return { statusCode: 200, data: { refundId: "re_42", idempotencyKey } };
  },
};

const first = await guard.execute(req);
const retry = await guard.execute(req);
console.log("First call replayed:", first.replayed, "| Retry replayed:", retry.replayed, "| Real provider calls:", providerCalls);

try {
  await guard.execute({ ...req, payload: { orderId: "ord_42", amountCents: 9999 }, amountCents: 9999 });
} catch (err) {
  if (err instanceof IdemSealBlockedError) {
    console.log("Blocked payload drift:", err.code);
  }
}
store.close();
