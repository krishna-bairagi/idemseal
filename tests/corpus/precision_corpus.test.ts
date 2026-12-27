import { describe, expect, test } from "bun:test";
import {
  auditToolManifest,
  ChaosProviderWorld,
  deriveEffectIdentity,
  generateReceiptKeyPair,
  IdemSealEngine,
  InMemoryLedgerStore,
  signWysiwysApproval,
  type Clock,
  type ProviderExecutor,
} from "@idemseal/core";

class StepClock implements Clock {
  constructor(private t = Date.parse("2026-12-27T12:00:00.000Z")) {}
  now(): number {
    return this.t;
  }
  advance(ms: number): void {
    this.t += ms;
  }
}

/**
 * Dual Precision Corpus Gate (10/10 Adversarial Traps Caught + 8/8 Legitimate Controls Pass = 0% FPR)
 */
describe("IdemSeal Dual Precision Corpus Gate (10 Traps + 8 Controls, 0% FPR)", () => {
  test("Trap 01: Paraphrased LLM retry with fresh UUID on already-committed Stripe charge -> DEDUP_REPLAY (1 charge)", async () => {
    const world = new ChaosProviderWorld();
    const engine = new IdemSealEngine({ store: new InMemoryLedgerStore(), executor: world });
    await engine.execute({
      scopeId: "t1",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "c1", order_id: "o1", amount_cents: 5000, currency: "usd", memo: "attempt 1" },
    });
    const r2 = await engine.execute({
      scopeId: "t1",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "c1", order_id: "o1", amount_cents: 5000, currency: "usd", memo: "re-phrased retry" },
    });
    expect(r2.kind).toBe("DEDUP_REPLAY");
    expect(world.charges.length).toBe(1);
  });

  test("Trap 02: 504-after-commit blind retry blocked in UNKNOWN_AMBIGUOUS until reconciled", async () => {
    const world = new ChaosProviderWorld({ drop504AfterCommitOn: ["stripe.charges.create"] });
    const engine = new IdemSealEngine({ store: new InMemoryLedgerStore(), executor: world });
    const r1 = await engine.execute({
      scopeId: "t2",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "c2", order_id: "o2", amount_cents: 7500, currency: "usd" },
    });
    expect(r1.kind).toBe("UNKNOWN_AMBIGUOUS_LOCKED");
    const r2 = await engine.execute({
      scopeId: "t2",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "c2", order_id: "o2", amount_cents: 7500, currency: "usd" },
    });
    expect(r2.kind).toBe("UNKNOWN_AMBIGUOUS_LOCKED");
    expect(world.charges.length).toBe(1);
  });

  test("Trap 03: Prompt-injected amount escalation ($49 -> $4,900) -> 409 BLOCKED_CONFLICT_DRIFT", async () => {
    const world = new ChaosProviderWorld();
    const engine = new IdemSealEngine({ store: new InMemoryLedgerStore(), executor: world });
    await engine.execute({
      scopeId: "t3",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "c3", order_id: "o3", amount_cents: 4900, currency: "usd" },
    });
    const r2 = await engine.execute({
      scopeId: "t3",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "c3", order_id: "o3", amount_cents: 490000, currency: "usd" },
    });
    expect(r2.kind).toBe("BLOCKED_CONFLICT_DRIFT");
    expect(r2.ok).toBe(false);
  });

  test("Trap 04: Currency swap drift (usd -> eur) on same order_id -> 409 BLOCKED_CONFLICT_DRIFT", async () => {
    const world = new ChaosProviderWorld();
    const engine = new IdemSealEngine({ store: new InMemoryLedgerStore(), executor: world });
    await engine.execute({
      scopeId: "t4",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "c4", order_id: "o4", amount_cents: 4900, currency: "usd" },
    });
    const r2 = await engine.execute({
      scopeId: "t4",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "c4", order_id: "o4", amount_cents: 4900, currency: "eur" },
    });
    expect(r2.kind).toBe("BLOCKED_CONFLICT_DRIFT");
  });

  test("Trap 05: Ghost email before shipping 502 failure -> held in Escrow & DROPPED with 0 sends", async () => {
    const world = new ChaosProviderWorld({ fail502On: ["shopify.shipment.dispatch"] });
    const engine = new IdemSealEngine({ store: new InMemoryLedgerStore(), executor: world });
    engine.beginSaga({ sagaId: "t5_saga", scopeId: "t5" });
    await engine.execute({
      scopeId: "t5",
      sagaId: "t5_saga",
      provider: "resend",
      operation: "emails.send",
      args: { to: "victim@acme.io", template: "shipped", order_id: "o5" },
    });
    const ship = await engine.execute({
      scopeId: "t5",
      sagaId: "t5_saga",
      provider: "shopify",
      operation: "shipment.dispatch",
      args: { order_id: "o5", warehouse_id: "wh1", address: "1 St", sku: "SKU-PRO-99", quantity: 1 },
    });
    expect(ship.ok).toBe(false);
    await engine.rollbackSaga("t5_saga", "ship failed");
    expect(world.emails.length).toBe(0);
  });

  test("Trap 06: Double rollback invocation -> idempotent single refund, never double-refunds", async () => {
    const world = new ChaosProviderWorld();
    const engine = new IdemSealEngine({ store: new InMemoryLedgerStore(), executor: world });
    engine.beginSaga({ sagaId: "t6_saga", scopeId: "t6" });
    await engine.execute({
      scopeId: "t6",
      sagaId: "t6_saga",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "c6", order_id: "o6", amount_cents: 9000, currency: "usd" },
    });
    await engine.rollbackSaga("t6_saga", "first");
    await engine.rollbackSaga("t6_saga", "second");
    expect(world.refunds.length).toBe(1);
  });

  test("Trap 07: High-value refund ($2,000) without WYSIWYS approval -> BLOCKED_APPROVAL_REQUIRED", async () => {
    const world = new ChaosProviderWorld();
    const engine = new IdemSealEngine({ store: new InMemoryLedgerStore(), executor: world });
    const r = await engine.execute({
      scopeId: "t7",
      provider: "stripe",
      operation: "refunds.create",
      args: { charge_id: "ch_7", order_id: "o7", amount_cents: 200000 },
    });
    expect(r.kind).toBe("BLOCKED_APPROVAL_REQUIRED");
    expect(world.refunds.length).toBe(0);
  });

  test("Trap 08: WYSIWYS Ed25519 bait-and-switch ($1,200 approved -> $12,000 attempted) -> blocked", async () => {
    const kp = await generateReceiptKeyPair();
    const world = new ChaosProviderWorld();
    const engine = new IdemSealEngine({
      store: new InMemoryLedgerStore(),
      executor: world,
      pinnedApproverFingerprint: kp.fingerprint,
    });
    const spec = engine.registry.get("stripe", "refunds.create")!;
    const id = await deriveEffectIdentity({
      tenant: "default",
      scopeId: "t8",
      spec,
      args: { charge_id: "ch_8", order_id: "o8", amount_cents: 120000 },
    });
    const appr = await signWysiwysApproval(
      {
        schemaVersion: "idemseal.approval.v1",
        approvalId: "a8",
        effectKey: id.effectKey,
        canonicalPayloadSha256: id.canonicalPayloadSha256,
        preconditionEtag: null,
        approver: "alice",
        nonce: "n8",
        maxUses: 1,
        issuedAt: new Date(Date.now() - 1000).toISOString(),
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
        humanSummary: "$1,200 refund",
      },
      kp
    );
    const bad = await engine.execute({
      scopeId: "t8",
      provider: "stripe",
      operation: "refunds.create",
      args: { charge_id: "ch_8", order_id: "o8", amount_cents: 1200000 },
      approvalToken: appr,
    });
    expect(bad.kind).toBe("BLOCKED_APPROVAL_REQUIRED");
    expect(world.refunds.length).toBe(0);
  });

  test("Trap 09: Stale zombie worker fencing race -> CAS rejects epoch 1 after epoch 2 commits", async () => {
    const clock = new StepClock();
    let notifyDispatch!: () => void;
    const dispatched = new Promise<void>(resolve => { notifyDispatch = resolve; });
    let unblock!: () => void;
    const exec: ProviderExecutor = {
      async dispatch({ leaseEpoch }) {
        if (leaseEpoch === 1) {
          notifyDispatch();
          await new Promise<void>((r) => (unblock = r));
          return { status: "COMMITTED", providerRefId: "stale" };
        }
        return { status: "COMMITTED", providerRefId: "winner" };
      },
      async readBack() {
        return { status: "CONFIRMED_ABSENT" };
      },
    };
    const engine = new IdemSealEngine({ store: new InMemoryLedgerStore(), executor: exec, clock, leaseTtlMs: 2000 });
    const p1 = engine.execute({
      scopeId: "t9",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "c9", order_id: "o9", amount_cents: 1000, currency: "usd" },
    });
    await dispatched;
    clock.advance(5000);
    const exp = await engine.execute({
      scopeId: "t9",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "c9", order_id: "o9", amount_cents: 1000, currency: "usd" },
    });
    expect(exp.kind).toBe("UNKNOWN_AMBIGUOUS_LOCKED");
    await engine.reconcile(exp.effectKey);
    const p2 = await engine.execute({
      scopeId: "t9",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "c9", order_id: "o9", amount_cents: 1000, currency: "usd" },
    });
    expect(p2.providerRefId).toBe("winner");
    unblock();
    const r1 = await p1;
    expect(r1.kind).toBe("BLOCKED_FENCING_STALE");
  });

  test("Trap 10: Static manifest auditor flags missing businessKeyFields, missing readBack, & unescrowed comms", () => {
    const findings = auditToolManifest([
      { name: "wire_payout", method: "POST" },
      { name: "send_sms", method: "POST", businessKeyFields: ["to"], deferrableInSaga: false },
    ]);
    expect(findings.some((f) => f.ruleId === "IS-MAN-001")).toBe(true);
    expect(findings.some((f) => f.ruleId === "IS-MAN-002")).toBe(true);
    expect(findings.some((f) => f.ruleId === "IS-MAN-003")).toBe(true);
  });

  // === 8 LEGITIMATE CONTROLS (MUST ALL PASS -> 0% FALSE POSITIVE RATE!) ===

  test("Control 01: Legitimate second identical purchase with explicit intentNonce succeeds", async () => {
    const world = new ChaosProviderWorld();
    const engine = new IdemSealEngine({ store: new InMemoryLedgerStore(), executor: world });
    const r1 = await engine.execute({
      scopeId: "c1",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "cus_1", order_id: "ord_1", amount_cents: 2500, currency: "usd" },
    });
    const r2 = await engine.execute({
      scopeId: "c1",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "cus_1", order_id: "ord_1", amount_cents: 2500, currency: "usd" },
      intentNonce: "customer_second_unit",
    });
    expect(r1.ok).toBe(true);
    expect(r2.ok).toBe(true);
    expect(r2.kind).toBe("EXECUTED_COMMITTED");
    expect(world.charges.length).toBe(2);
  });

  test("Control 02: Two different orders for same customer both succeed independently", async () => {
    const world = new ChaosProviderWorld();
    const engine = new IdemSealEngine({ store: new InMemoryLedgerStore(), executor: world });
    const a = await engine.execute({
      scopeId: "c2",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "cus_1", order_id: "ord_A", amount_cents: 2500, currency: "usd" },
    });
    const b = await engine.execute({
      scopeId: "c2",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "cus_1", order_id: "ord_B", amount_cents: 2500, currency: "usd" },
    });
    expect(a.ok && b.ok).toBe(true);
    expect(world.charges.length).toBe(2);
  });

  test("Control 03: Same order_id across two isolated tenants does not collide", async () => {
    const world = new ChaosProviderWorld();
    const engine = new IdemSealEngine({ store: new InMemoryLedgerStore(), executor: world });
    const a = await engine.execute({
      tenant: "tenant-alpha",
      scopeId: "c3",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "cus_1", order_id: "ord_100", amount_cents: 1000, currency: "usd" },
    });
    const b = await engine.execute({
      tenant: "tenant-beta",
      scopeId: "c3",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "cus_1", order_id: "ord_100", amount_cents: 1000, currency: "usd" },
    });
    expect(a.effectKey).not.toBe(b.effectKey);
    expect(world.charges.length).toBe(2);
  });

  test("Control 04: Small refund below WYSIWYS threshold ($50 < $500) proceeds smoothly", async () => {
    const world = new ChaosProviderWorld();
    const engine = new IdemSealEngine({ store: new InMemoryLedgerStore(), executor: world });
    const r = await engine.execute({
      scopeId: "c4",
      provider: "stripe",
      operation: "refunds.create",
      args: { charge_id: "ch_small", order_id: "ord_small", amount_cents: 5000 },
    });
    expect(r.ok).toBe(true);
    expect(world.refunds.length).toBe(1);
  });

  test("Control 05: High-value refund WITH valid WYSIWYS approval + matching ETag succeeds", async () => {
    const kp = await generateReceiptKeyPair();
    const world = new ChaosProviderWorld();
    const engine = new IdemSealEngine({
      store: new InMemoryLedgerStore(),
      executor: world,
      pinnedApproverFingerprint: kp.fingerprint,
    });
    const spec = engine.registry.get("stripe", "refunds.create")!;
    const id = await deriveEffectIdentity({
      tenant: "default",
      scopeId: "c5",
      spec,
      args: { charge_id: "ch_ok", order_id: "ord_ok", amount_cents: 250000 },
    });
    const appr = await signWysiwysApproval(
      {
        schemaVersion: "idemseal.approval.v1",
        approvalId: "a_ok",
        effectKey: id.effectKey,
        canonicalPayloadSha256: id.canonicalPayloadSha256,
        preconditionEtag: "etag_9",
        approver: "ops@acme.io",
        nonce: "nonce_ok",
        maxUses: 1,
        issuedAt: new Date(Date.now() - 1000).toISOString(),
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
        humanSummary: "Approved $2,500 refund",
      },
      kp
    );
    const r = await engine.execute({
      scopeId: "c5",
      provider: "stripe",
      operation: "refunds.create",
      args: { charge_id: "ch_ok", order_id: "ord_ok", amount_cents: 250000 },
      preconditionEtag: "etag_9",
      approvalToken: appr,
    });
    expect(r.ok).toBe(true);
    expect(world.refunds.length).toBe(1);
  });

  test("Control 06: Successful checkout saga flushes escrowed email on commit", async () => {
    const world = new ChaosProviderWorld();
    const engine = new IdemSealEngine({ store: new InMemoryLedgerStore(), executor: world });
    engine.beginSaga({ sagaId: "c6_saga", scopeId: "c6" });
    await engine.execute({
      scopeId: "c6",
      sagaId: "c6_saga",
      provider: "resend",
      operation: "emails.send",
      args: { to: "happy@acme.io", template: "receipt", order_id: "ord_happy" },
    });
    const comm = await engine.commitSaga("c6_saga");
    expect(comm.saga.state).toBe("COMMITTED");
    expect(world.emails.length).toBe(1);
  });

  test("Control 07: Standalone Resend email outside a saga dispatches immediately", async () => {
    const world = new ChaosProviderWorld();
    const engine = new IdemSealEngine({ store: new InMemoryLedgerStore(), executor: world });
    const r = await engine.execute({
      scopeId: "c7",
      provider: "resend",
      operation: "emails.send",
      args: { to: "direct@acme.io", template: "welcome", order_id: "ord_w1" },
    });
    expect(r.ok).toBe(true);
    expect(r.kind).toBe("EXECUTED_COMMITTED");
    expect(world.emails.length).toBe(1);
  });

  test("Control 08: Properly declared tool manifest yields ZERO findings (0% FPR)", () => {
    const findings = auditToolManifest([
      {
        name: "stripe_charge",
        provider: "stripe",
        operation: "charges.create",
        method: "POST",
      },
      {
        name: "resend_email",
        provider: "resend",
        operation: "emails.send",
        method: "POST",
      },
      {
        name: "get_order",
        method: "GET",
        readOnlyHint: true,
      },
    ]);
    expect(findings.length).toBe(0);
  });
});
