import { describe, expect, test } from "bun:test";
import {
  auditToolManifest,
  buildSarifReport,
  ChaosProviderWorld,
  canonicalJson,
  deriveEffectIdentity,
  generateReceiptKeyPair,
  IdemSealEngine,
  InMemoryLedgerStore,
  ManifestRegistry,
  runSplitScreenChaosDemo,
  signSettlementReceipt,
  signWysiwysApproval,
  verifySettlementReceipt,
  verifyWysiwysApproval,
  type Clock,
  type ProviderDispatchResponse,
  type ProviderExecutor,
  type ReadBackProbeResult,
} from "@idemseal/core";

class ManualClock implements Clock {
  constructor(private current = Date.parse("2026-12-27T12:00:00.000Z")) {}
  now(): number {
    return this.current;
  }
  advanceMs(ms: number): void {
    this.current += ms;
  }
}

describe("@idemseal/core — RFC 8785 JCS & Deterministic Business-Tuple Identity", () => {
  test("canonicalJson sorts keys recursively and normalizes -0", () => {
    const a = canonicalJson({ z: 1, a: { c: true, b: -0 }, arr: [2, 1] });
    const b = canonicalJson({ a: { b: 0, c: true }, arr: [2, 1], z: 1 });
    expect(a).toBe(b);
    expect(a).toBe('{"a":{"b":0,"c":true},"arr":[2,1],"z":1}');
  });

  test("paraphrased free-text retry maps to identical effectKey while explicit intentNonce creates distinct key", async () => {
    const registry = new ManifestRegistry();
    const spec = registry.get("stripe", "charges.create")!;

    const id1 = await deriveEffectIdentity({
      tenant: "acme",
      scopeId: "checkout_1",
      spec,
      args: { customer_id: "cus_1", order_id: "ord_9", amount_cents: 4900, currency: "usd", reason: "first attempt" },
    });

    const id2 = await deriveEffectIdentity({
      tenant: "acme",
      scopeId: "checkout_1",
      spec,
      args: { currency: "usd", amount_cents: 4900, order_id: "ord_9", customer_id: "cus_1", reason: "retrying after timeout!" },
    });

    const id3 = await deriveEffectIdentity({
      tenant: "acme",
      scopeId: "checkout_1",
      spec,
      args: { customer_id: "cus_1", order_id: "ord_9", amount_cents: 4900, currency: "usd" },
      intentNonce: "second_intentional_purchase",
    });

    expect(id1.effectKey).toBe(id2.effectKey);
    expect(id1.driftHash).toBe(id2.driftHash);
    expect(id1.effectKey).not.toBe(id3.effectKey);
  });

  test("payload drift on critical amount field keeps same business effectKey but alters driftHash", async () => {
    const registry = new ManifestRegistry();
    const spec = registry.get("stripe", "charges.create")!;
    const base = await deriveEffectIdentity({
      tenant: "default",
      scopeId: "s1",
      spec,
      args: { customer_id: "cus_1", order_id: "ord_1", amount_cents: 4900, currency: "usd" },
    });
    const mutated = await deriveEffectIdentity({
      tenant: "default",
      scopeId: "s1",
      spec,
      args: { customer_id: "cus_1", order_id: "ord_1", amount_cents: 49000, currency: "usd" },
    });
    expect(base.effectKey).toBe(mutated.effectKey);
    expect(base.driftHash).not.toBe(mutated.driftHash);
  });
});

describe("@idemseal/core — 13-State FSM, 504 Read-Back, Fencing, Escrow & LIFO Saga", () => {
  test("504-after-commit locks UNKNOWN_AMBIGUOUS, blocks blind paraphrased retry, and reconciles to RECONCILED_COMMITTED", async () => {
    const world = new ChaosProviderWorld({ drop504AfterCommitOn: ["stripe.charges.create"] });
    const store = new InMemoryLedgerStore();
    const engine = new IdemSealEngine({ store, executor: world });

    const first = await engine.execute({
      scopeId: "ord_504",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "cus_1", order_id: "ord_504", amount_cents: 25000, currency: "usd", note: "initial" },
    });
    expect(first.kind).toBe("UNKNOWN_AMBIGUOUS_LOCKED");
    expect(first.ok).toBe(false);
    expect(first.state).toBe("UNKNOWN_AMBIGUOUS");
    expect(world.charges.length).toBe(1);

    // Paraphrased blind retry MUST be blocked while UNKNOWN_AMBIGUOUS!
    const blindRetry = await engine.execute({
      scopeId: "ord_504",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "cus_1", order_id: "ord_504", amount_cents: 25000, currency: "usd", note: "blind LLM retry" },
    });
    expect(blindRetry.kind).toBe("UNKNOWN_AMBIGUOUS_LOCKED");
    expect(world.charges.length).toBe(1);

    // Deterministic read-back discovers the committed charge
    const rec = await engine.reconcile(first.effectKey);
    expect(rec.state).toBe("RECONCILED_COMMITTED");
    expect(rec.record.providerRefId).toBe("ch_live_1000");

    // Subsequent retry now returns DEDUP_REPLAY with ZERO additional upstream calls!
    const callsBefore = world.totalUpstreamCalls;
    const replay = await engine.execute({
      scopeId: "ord_504",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "cus_1", order_id: "ord_504", amount_cents: 25000, currency: "usd", note: "third retry" },
    });
    expect(replay.kind).toBe("DEDUP_REPLAY");
    expect(replay.ok).toBe(true);
    expect(replay.deduplicated).toBe(true);
    expect(replay.providerRefId).toBe("ch_live_1000");
    expect(world.totalUpstreamCalls).toBe(callsBefore);
    expect(world.charges.length).toBe(1);
  });

  test("timeout BEFORE commit reconciles to FAILED_RETRYABLE and unlocks safe single execution", async () => {
    const world = new ChaosProviderWorld({ timeoutBeforeCommitOn: ["stripe.charges.create"] });
    const store = new InMemoryLedgerStore();
    const engine = new IdemSealEngine({ store, executor: world });

    const first = await engine.execute({
      scopeId: "ord_before",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "cus_2", order_id: "ord_before", amount_cents: 12000, currency: "usd" },
    });
    expect(first.kind).toBe("UNKNOWN_AMBIGUOUS_LOCKED");
    expect(world.charges.length).toBe(0);

    const rec = await engine.reconcile(first.effectKey);
    expect(rec.state).toBe("FAILED_RETRYABLE");

    const retry = await engine.execute({
      scopeId: "ord_before",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "cus_2", order_id: "ord_before", amount_cents: 12000, currency: "usd" },
    });
    expect(retry.kind).toBe("EXECUTED_COMMITTED");
    expect(retry.ok).toBe(true);
    expect(retry.leaseEpoch).toBe(2);
    expect(world.charges.length).toBe(1);
  });

  test("UNSUPPORTED read-back escalates explicitly to ESCALATED instead of guessing", async () => {
    const customExec: ProviderExecutor = {
      async dispatch(): Promise<ProviderDispatchResponse> {
        return { status: "AMBIGUOUS_TIMEOUT", errorMessage: "Gateway 504" };
      },
      async readBack(): Promise<ReadBackProbeResult> {
        return { status: "UNSUPPORTED" };
      },
    };
    const store = new InMemoryLedgerStore();
    const engine = new IdemSealEngine({ store, executor: customExec });

    const r = await engine.execute({
      scopeId: "esc_1",
      provider: "twilio",
      operation: "messages.create",
      args: { to: "+15551234567", template: "otp", order_id: "corr_1" },
    });
    expect(r.state).toBe("UNKNOWN_AMBIGUOUS");

    const rec = await engine.reconcile(r.effectKey);
    expect(rec.state).toBe("ESCALATED");
  });

  test("prompt-injected payload drift returns 409 BLOCKED_CONFLICT_DRIFT", async () => {
    const world = new ChaosProviderWorld();
    const store = new InMemoryLedgerStore();
    const engine = new IdemSealEngine({ store, executor: world });

    const ok = await engine.execute({
      scopeId: "s_drift",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "cus_1", order_id: "ord_77", amount_cents: 4900, currency: "usd" },
    });
    expect(ok.ok).toBe(true);

    const drift = await engine.execute({
      scopeId: "s_drift",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "cus_1", order_id: "ord_77", amount_cents: 490000, currency: "usd" },
    });
    expect(drift.ok).toBe(false);
    expect(drift.kind).toBe("BLOCKED_CONFLICT_DRIFT");
    expect(world.charges.length).toBe(1);
  });

  test("monotonic leaseEpoch CAS rejects stale zombie worker commit after lease takeover", async () => {
    const clock = new ManualClock();
    const store = new InMemoryLedgerStore();
    let notifyDispatch!: () => void;
    const dispatched = new Promise<void>(resolve => { notifyDispatch = resolve; });
    let releaseSlowWorker!: () => void;
    let calls = 0;

    const slowExec: ProviderExecutor = {
      async dispatch({ leaseEpoch }) {
        calls++;
        if (leaseEpoch === 1) {
          notifyDispatch();
          await new Promise<void>((res) => {
            releaseSlowWorker = res;
          });
          return { status: "COMMITTED", providerRefId: "ch_zombie_1", result: { stale: true } };
        }
        return { status: "COMMITTED", providerRefId: "ch_fresh_2", result: { fresh: true } };
      },
      async readBack() {
        return { status: "CONFIRMED_ABSENT" };
      },
    };

    const engine = new IdemSealEngine({ store, executor: slowExec, clock, leaseTtlMs: 5_000 });

    const p1 = engine.execute({
      scopeId: "fence_1",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "cus_f", order_id: "ord_f", amount_cents: 5000, currency: "usd" },
      workerId: "zombie-worker",
    });

    await dispatched;
    const mid = await engine.execute({
      scopeId: "fence_1",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "cus_f", order_id: "ord_f", amount_cents: 5000, currency: "usd" },
      workerId: "eager-worker",
    });
    expect(mid.kind).toBe("BLOCKED_IN_FLIGHT");

    // Advance clock past leaseTtlMs -> Worker 2 detects expired DISPATCHED lease and locks UNKNOWN_AMBIGUOUS!
    clock.advanceMs(10_000);
    const expiredCheck = await engine.execute({
      scopeId: "fence_1",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "cus_f", order_id: "ord_f", amount_cents: 5000, currency: "usd" },
      workerId: "new-worker",
    });
    expect(expiredCheck.kind).toBe("UNKNOWN_AMBIGUOUS_LOCKED");

    // Reconcile confirms CONFIRMED_ABSENT -> unlocks safe takeover with leaseEpoch = 2!
    const rec = await engine.reconcile(expiredCheck.effectKey);
    expect(rec.state).toBe("FAILED_RETRYABLE");

    const p2 = await engine.execute({
      scopeId: "fence_1",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "cus_f", order_id: "ord_f", amount_cents: 5000, currency: "usd" },
      workerId: "new-worker",
    });
    expect(p2.ok).toBe(true);
    expect(p2.leaseEpoch).toBe(3);
    expect(p2.providerRefId).toBe("ch_fresh_2");

    // Now zombie worker 1 wakes up and tries to commit stale epoch 1 -> CAS MUST reject it!
    releaseSlowWorker();
    const zombieOutcome = await p1;
    expect(zombieOutcome.ok).toBe(false);
    expect(zombieOutcome.kind).toBe("BLOCKED_FENCING_STALE");
    expect(calls).toBe(2);
    expect(store.getEffect(p2.effectKey)?.providerRefId).toBe("ch_fresh_2");
  });

  test("Deferred Escrow Outbox drops irreversible email with 0 sends on rollback, flushes on commit, and LIFO rollback is idempotent across 503 retries", async () => {
    const worldA = new ChaosProviderWorld({
      fail502On: ["shopify.shipment.dispatch"],
      failFirstCompensation503: true,
    });
    const storeA = new InMemoryLedgerStore();
    const engineA = new IdemSealEngine({ store: storeA, executor: worldA });

    engineA.beginSaga({ sagaId: "saga_rb", scopeId: "ord_rb" });
    await engineA.execute({
      scopeId: "ord_rb",
      sagaId: "saga_rb",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "cus_rb", order_id: "ord_rb", amount_cents: 30000, currency: "usd" },
    });
    await engineA.execute({
      scopeId: "ord_rb",
      sagaId: "saga_rb",
      provider: "shopify",
      operation: "inventory.reserve",
      args: { order_id: "ord_rb", sku: "SKU-PRO-99", quantity: 3 },
    });
    const escrowedEmail = await engineA.execute({
      scopeId: "ord_rb",
      sagaId: "saga_rb",
      provider: "resend",
      operation: "emails.send",
      args: { to: "a@b.io", template: "order_confirmed", order_id: "ord_rb" },
    });
    expect(escrowedEmail.kind).toBe("ESCROWED_PENDING_COMMIT");
    expect(worldA.emails.length).toBe(0);

    const failShip = await engineA.execute({
      scopeId: "ord_rb",
      sagaId: "saga_rb",
      provider: "shopify",
      operation: "shipment.dispatch",
      args: { order_id: "ord_rb", warehouse_id: "w1", address: "1 Main", sku: "SKU-PRO-99", quantity: 3 },
    });
    expect(failShip.ok).toBe(false);

    // First rollback hits 503 on compensation -> enters COMPENSATION_FAILED
    const rb1 = await engineA.rollbackSaga("saga_rb", "shipping 502");
    expect(rb1.saga.state).toBe("COMPENSATION_FAILED");
    expect(rb1.droppedEscrowCount).toBe(1);
    expect(worldA.emails.length).toBe(0);

    // Retrying rollback recovers cleanly and finishes LIFO compensation!
    const rb2 = await engineA.rollbackSaga("saga_rb", "retry rollback");
    expect(rb2.saga.state).toBe("ROLLED_BACK");
    expect(worldA.refunds.length).toBe(1);
    expect(worldA.inventory["SKU-PRO-99"]).toBe(10);
    expect(worldA.emails.length).toBe(0);

    // Calling rollback a THIRD time is an idempotent no-op (zero double refunds!)
    const rb3 = await engineA.rollbackSaga("saga_rb", "duplicate rollback");
    expect(rb3.saga.state).toBe("ROLLED_BACK");
    expect(worldA.refunds.length).toBe(1);
    expect(worldA.inventory["SKU-PRO-99"]).toBe(10);

    // Part B: Commit path flushes escrowed email ONCE!
    const worldB = new ChaosProviderWorld();
    const storeB = new InMemoryLedgerStore();
    const engineB = new IdemSealEngine({ store: storeB, executor: worldB });
    engineB.beginSaga({ sagaId: "saga_ok", scopeId: "ord_ok" });
    await engineB.execute({
      scopeId: "ord_ok",
      sagaId: "saga_ok",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "cus_ok", order_id: "ord_ok", amount_cents: 15000, currency: "usd" },
    });
    await engineB.execute({
      scopeId: "ord_ok",
      sagaId: "saga_ok",
      provider: "resend",
      operation: "emails.send",
      args: { to: "buyer@ok.io", template: "order_confirmed", order_id: "ord_ok" },
    });
    expect(worldB.emails.length).toBe(0);
    const comm = await engineB.commitSaga("saga_ok");
    expect(comm.saga.state).toBe("COMMITTED");
    expect(comm.flushedCount).toBe(1);
    expect(worldB.emails.length).toBe(1);
  });

  test("WYSIWYS Ed25519 approval blocks bait-and-switch ($1,500 -> $15,000), stale/omitted ETag, and nonce replay", async () => {
    const kp = await generateReceiptKeyPair();
    const world = new ChaosProviderWorld();
    const store = new InMemoryLedgerStore();
    const engine = new IdemSealEngine({
      store,
      executor: world,
      pinnedApproverFingerprint: kp.fingerprint,
    });

    const blocked = await engine.execute({
      scopeId: "ref_high",
      provider: "stripe",
      operation: "refunds.create",
      args: { charge_id: "ch_1", order_id: "ord_high", amount_cents: 150000 },
      preconditionEtag: "etag_v1",
    });
    expect(blocked.kind).toBe("BLOCKED_APPROVAL_REQUIRED");
    expect(world.refunds.length).toBe(0);

    const spec = engine.registry.get("stripe", "refunds.create")!;
    const id = await deriveEffectIdentity({
      tenant: "default",
      scopeId: "ref_high",
      spec,
      args: { charge_id: "ch_1", order_id: "ord_high", amount_cents: 150000 },
    });

    const approval = await signWysiwysApproval(
      {
        schemaVersion: "idemseal.approval.v1",
        approvalId: "appr_1",
        effectKey: id.effectKey,
        canonicalPayloadSha256: id.canonicalPayloadSha256,
        preconditionEtag: "etag_v1",
        approver: "ops@acme.io",
        nonce: "nonce_single_use_1",
        maxUses: 1,
        issuedAt: new Date(Date.now() - 1000).toISOString(),
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
        humanSummary: "Approve $1,500 refund for ord_high",
      },
      kp
    );

    const bait = await engine.execute({
      scopeId: "ref_high",
      provider: "stripe",
      operation: "refunds.create",
      args: { charge_id: "ch_1", order_id: "ord_high", amount_cents: 1500000 },
      preconditionEtag: "etag_v1",
      approvalToken: approval,
    });
    expect(bait.ok).toBe(false);
    expect(bait.kind).toBe("BLOCKED_APPROVAL_REQUIRED");

    const stale = await engine.execute({
      scopeId: "ref_high",
      provider: "stripe",
      operation: "refunds.create",
      args: { charge_id: "ch_1", order_id: "ord_high", amount_cents: 150000 },
      preconditionEtag: "etag_v2",
      approvalToken: approval,
    });
    expect(stale.ok).toBe(false);
    expect(stale.kind).toBe("BLOCKED_APPROVAL_REQUIRED");

    const omitted = await verifyWysiwysApproval(approval, {
      expectedEffectKey: id.effectKey,
      expectedCanonicalPayloadSha256: id.canonicalPayloadSha256,
      pinnedApproverFingerprint: kp.fingerprint,
    });
    expect(omitted.valid).toBe(false);

    const ok = await engine.execute({
      scopeId: "ref_high",
      provider: "stripe",
      operation: "refunds.create",
      args: { charge_id: "ch_1", order_id: "ord_high", amount_cents: 150000 },
      preconditionEtag: "etag_v1",
      approvalToken: approval,
    });
    expect(ok.ok).toBe(true);
    expect(world.refunds.length).toBe(1);
    expect(store.hasUsedApprovalNonce("nonce_single_use_1")).toBe(true);
  });

  test("Ed25519 Settlement Receipt detects 1-byte tamper & SARIF 2.1.0 audit finds unsafe external tools", async () => {
    const kp = await generateReceiptKeyPair();
    const receipt = await signSettlementReceipt(
      {
        schemaVersion: "idemseal.receipt.v1",
        receiptId: "rcpt_test_1",
        createdAt: "2026-12-27T12:00:00.000Z",
        projectHash: "abc123",
        tenant: "default",
        scopeId: "s1",
        sagaId: "saga_1",
        sagaState: "ROLLED_BACK",
        effectsCount: 3,
        dedupReplaysCount: 1,
        escrowedDroppedCount: 1,
        compensatedCount: 1,
        unknownEscalatedCount: 0,
        effectDigests: [],
        prevReceiptHash: "0".repeat(64),
      },
      kp
    );

    const v1 = await verifySettlementReceipt(receipt, { pinnedFingerprint: kp.fingerprint });
    expect(v1.valid).toBe(true);

    const tampered = structuredClone(receipt);
    tampered.payload.compensatedCount = 99;
    const v2 = await verifySettlementReceipt(tampered);
    expect(v2.valid).toBe(false);

    const findings = auditToolManifest([
      { name: "custom_wire_transfer", method: "POST" },
      { name: "send_customer_email", method: "POST", businessKeyFields: ["to", "order_id"], deferrableInSaga: false },
    ]);
    expect(findings.length).toBeGreaterThanOrEqual(3);
    const sarif = buildSarifReport("tools.json", findings);
    expect(sarif.version).toBe("2.1.0");
    const runs = sarif.runs as Array<{ results: unknown[] }>;
    expect(runs[0]?.results.length).toBe(findings.length);
  });

  test("split-screen chaos demo proves deterministic superiority across scenarios", async () => {
    const r1 = await runSplitScreenChaosDemo("504-paraphrased-retry");
    expect(r1.naiveWorld.stripeCharges.length).toBe(2);
    expect(r1.sealedWorld.stripeCharges.length).toBe(1);

    const r2 = await runSplitScreenChaosDemo("half-saga-escrow-rollback");
    expect(r2.naiveWorld.sentEmails.length).toBe(1);
    expect(r2.sealedWorld.sentEmails.length).toBe(0);
    expect(r2.sealedWorld.netChargedCents - r2.sealedWorld.netRefundedCents).toBe(0);
    expect(r2.sealedWorld.inventoryStock["SKU-PRO-99"]).toBe(10);
  });
});
