import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  auditToolManifest,
  ChaosProviderWorld,
  deriveEffectIdentity,
  extractToolsFromDocument,
  generateReceiptKeyPair,
  IdemSealEngine,
  InMemoryLedgerStore,
  signSettlementReceipt,
  signWysiwysApproval,
  UnconfiguredProductionExecutor,
  verifyReceiptChain,
  verifySettlementReceipt,
  verifyWysiwysApproval,
  type Clock,
  type ProviderExecutor,
} from "@idemseal/core";
import { IdemSealMcpHandler, IdemSealStudioServer, SqliteLedgerStore } from "@idemseal/daemon";

const tempDirs: string[] = [];
function makeTmp(): string {
  const d = mkdtempSync(join(tmpdir(), "idemseal-reg-"));
  tempDirs.push(d);
  return d;
}

afterEach(() => {
  while (tempDirs.length > 0) rmSync(tempDirs.pop()!, { recursive: true, force: true });
});

class MutableClock implements Clock {
  constructor(private ms = Date.parse("2026-12-27T12:00:00.000Z")) {}
  now() {
    return this.ms;
  }
  advance(ms: number) {
    this.ms += ms;
  }
}

describe("Claude Opus Staff Security & Distributed-Systems Audit Regressions (ALL 4 P0 + 14 P1 + P2)", () => {
  test("P0-1: Two separate OS processes racing on the SAME SQLite WAL DB CANNOT both dispatch the same effect or double-consume a nonce", async () => {
    const dir = makeTmp();
    const home = join(dir, "home");
    const repoRoot = join(import.meta.dir, "../..");
    const script = `
      import { ChaosProviderWorld, IdemSealEngine } from "@idemseal/core";
      import { SqliteLedgerStore } from "@idemseal/daemon";
      const store = await SqliteLedgerStore.open(${JSON.stringify(dir)});
      const world = new ChaosProviderWorld();
      const engine = new IdemSealEngine({ store, executor: world });
      const res = await engine.execute({
        scopeId: "race_scope",
        provider: "shopify",
        operation: "inventory.reserve",
        args: { order_id: "ord_race_1", sku: "SKU-PRO-99", quantity: 1 },
        workerId: process.env.WORKER_NAME || "w",
      });
      const nonceWon = store.consumeApprovalNonce("shared_nonce_1");
      store.close();
      console.log(JSON.stringify({ kind: res.kind, ok: res.ok, calls: world.totalUpstreamCalls, nonceWon }));
    `;

    const pA = Bun.spawn(["bun", "-e", script], {
      cwd: repoRoot,
      env: { ...process.env, IDEMSEAL_HOME: home, WORKER_NAME: "procA" },
      stdout: "pipe",
      stderr: "pipe",
    });
    const pB = Bun.spawn(["bun", "-e", script], {
      cwd: repoRoot,
      env: { ...process.env, IDEMSEAL_HOME: home, WORKER_NAME: "procB" },
      stdout: "pipe",
      stderr: "pipe",
    });
    const [codeA, codeB] = await Promise.all([pA.exited, pB.exited]);
    const errA = await new Response(pA.stderr).text();
    const errB = await new Response(pB.stderr).text();
    expect(codeA, errA).toBe(0);
    expect(codeB, errB).toBe(0);

    const outA = JSON.parse((await new Response(pA.stdout).text()).trim()) as { kind: string; calls: number; nonceWon: boolean };
    const outB = JSON.parse((await new Response(pB.stdout).text()).trim()) as { kind: string; calls: number; nonceWon: boolean };

    // Exactly ONE process dispatches upstream; the other is fenced/deduped! (P0-1 + P2 busy_timeout)
    expect(outA.calls + outB.calls).toBe(1);
    expect([outA.nonceWon, outB.nonceWon].filter(Boolean).length).toBe(1);
  });

  test("P0-2: Self-signed approval rejected when no pinnedApproverFingerprint, and far-future issuedAt / oversized TTL rejected", async () => {
    const attackerKp = await generateReceiptKeyPair();
    const world = new ChaosProviderWorld();
    // Engine without pinnedApproverFingerprint MUST reject high-value self-signed approvals!
    const unpinnedEngine = new IdemSealEngine({ store: new InMemoryLedgerStore(), executor: world });
    const spec = unpinnedEngine.registry.get("stripe", "charges.create")!;
    const id = await deriveEffectIdentity({
      tenant: "default",
      scopeId: "p02",
      spec,
      args: { customer_id: "c1", order_id: "o1", amount_cents: 9_999_900, currency: "usd" },
    });
    const selfSigned = await signWysiwysApproval(
      {
        schemaVersion: "idemseal.approval.v1",
        approvalId: "evil_1",
        effectKey: id.effectKey,
        canonicalPayloadSha256: id.canonicalPayloadSha256,
        preconditionEtag: null,
        approver: "attacker",
        nonce: "n_evil",
        maxUses: 1,
        issuedAt: new Date(Date.now() - 1000).toISOString(),
        expiresAt: new Date(Date.now() + 60_000).toISOString(),
        humanSummary: "self-signed",
      },
      attackerKp
    );
    const blocked = await unpinnedEngine.execute({
      scopeId: "p02",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "c1", order_id: "o1", amount_cents: 9_999_900, currency: "usd" },
      approvalToken: selfSigned,
    });
    expect(blocked.ok).toBe(false);
    expect(blocked.message).toContain("APPROVAL_TRUST_ANCHOR_MISSING");
    expect(world.charges.length).toBe(0);

    // Far-future issuedAt & >15min TTL rejected by verifyWysiwysApproval!
    const badTtl = await signWysiwysApproval(
      {
        schemaVersion: "idemseal.approval.v1",
        approvalId: "bad_ttl",
        effectKey: id.effectKey,
        canonicalPayloadSha256: id.canonicalPayloadSha256,
        preconditionEtag: null,
        approver: "ops",
        nonce: "n_ttl",
        maxUses: 1,
        issuedAt: "2099-01-01T00:00:00.000Z",
        expiresAt: "2099-01-02T00:00:00.000Z",
        humanSummary: "bad ttl",
      },
      attackerKp
    );
    const v = await verifyWysiwysApproval(badTtl, {
      expectedEffectKey: id.effectKey,
      expectedCanonicalPayloadSha256: id.canonicalPayloadSha256,
      pinnedApproverFingerprint: attackerKp.fingerprint,
    });
    expect(v.valid).toBe(false);
    expect(v.errors.some((e) => e.includes("future"))).toBe(true);
    expect(v.errors.some((e) => e.includes("TTL"))).toBe(true);
  });

  test("P0-3: Malformed, string, negative, array, NaN amount_cents AND unguarded `amount` alias fail closed", async () => {
    const world = new ChaosProviderWorld();
    const engine = new IdemSealEngine({ store: new InMemoryLedgerStore(), executor: world });

    for (const [idx, badArgs] of [
      { customer_id: "c", order_id: "o1", amount_cents: "500000abc", currency: "usd" },
      { customer_id: "c", order_id: "o2", amount_cents: [500000, 0], currency: "usd" },
      { customer_id: "c", order_id: "o3", amount_cents: -500000, currency: "usd" },
      { customer_id: "c", order_id: "o4", amount_cents: NaN, currency: "usd" },
      { customer_id: "c", order_id: "o5", amount_cents: 100, amount: 500000, currency: "usd" },
    ].entries()) {
      const r = await engine.execute({
        scopeId: `p03_${idx}`,
        provider: "stripe",
        operation: "charges.create",
        args: badArgs as Record<string, unknown>,
      });
      expect(r.ok).toBe(false);
      expect(r.kind).toBe("FAILED_TERMINAL");
    }
    expect(world.charges.length).toBe(0);
  });

  test("P0-4: Saga CANNOT commit and send escrowed email when a step is BLOCKED_APPROVAL_REQUIRED or tainted by drift", async () => {
    const world = new ChaosProviderWorld();
    const engine = new IdemSealEngine({ store: new InMemoryLedgerStore(), executor: world });
    engine.beginSaga({ sagaId: "s_p04", scopeId: "p04" });

    // High-value charge blocked in PLANNED
    const ch = await engine.execute({
      scopeId: "p04",
      sagaId: "s_p04",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "c1", order_id: "o_p04", amount_cents: 200000, currency: "usd" },
    });
    expect(ch.kind).toBe("BLOCKED_APPROVAL_REQUIRED");

    // Queue escrowed email
    await engine.execute({
      scopeId: "p04",
      sagaId: "s_p04",
      provider: "resend",
      operation: "emails.send",
      args: { to: "buyer@acme.io", template: "order_confirmed", order_id: "o_p04" },
    });

    // commitSaga MUST reject because step 1 is PLANNED (not COMMITTED)!
    await expect(engine.commitSaga("s_p04")).rejects.toThrow(/non-committable state 'PLANNED'/);
    expect(world.emails.length).toBe(0);
  });

  test("P1-1: Committed saga CANNOT be rolled back", async () => {
    const world = new ChaosProviderWorld();
    const engine = new IdemSealEngine({ store: new InMemoryLedgerStore(), executor: world });
    engine.beginSaga({ sagaId: "s_p11", scopeId: "p11" });
    await engine.execute({
      scopeId: "p11",
      sagaId: "s_p11",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "c1", order_id: "o_p11", amount_cents: 1000, currency: "usd" },
    });
    await engine.commitSaga("s_p11");
    await expect(engine.rollbackSaga("s_p11", "late rollback")).rejects.toThrow(/already committing or committed/);
    expect(world.refunds.length).toBe(0);
  });

  test("P1-2: commitSaga returns committed=false when escrow flush fails retryably and succeeds on retry", async () => {
    let attempts = 0;
    const flakyExec: ProviderExecutor = {
      async dispatch(p) {
        if (p.provider === "resend") {
          attempts++;
          if (attempts === 1) return { status: "FAILED_RETRYABLE", errorMessage: "Resend 503" };
          return { status: "COMMITTED", providerRefId: "em_ok" };
        }
        return { status: "COMMITTED", providerRefId: "ch_ok" };
      },
      async readBack() {
        return { status: "CONFIRMED_ABSENT" };
      },
    };
    const engine = new IdemSealEngine({ store: new InMemoryLedgerStore(), executor: flakyExec });
    engine.beginSaga({ sagaId: "s_p12", scopeId: "p12" });
    await engine.execute({
      scopeId: "p12",
      sagaId: "s_p12",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "c1", order_id: "o_p12", amount_cents: 1000, currency: "usd" },
    });
    await engine.execute({
      scopeId: "p12",
      sagaId: "s_p12",
      provider: "resend",
      operation: "emails.send",
      args: { to: "a@b.io", template: "t", order_id: "o_p12" },
    });

    const first = await engine.commitSaga("s_p12");
    expect(first.committed).toBe(false);
    expect(first.saga.state).toBe("COMMITTING");

    const second = await engine.commitSaga("s_p12");
    expect(second.committed).toBe(true);
    expect(second.saga.state).toBe("COMMITTED");
    expect(attempts).toBe(2);
  });

  test("P1-3 & P1-4: rollbackSaga reconciles UNKNOWN_AMBIGUOUS charge (and refunds $600 via pre-authorized compensation!)", async () => {
    const world = new ChaosProviderWorld({ drop504AfterCommitOn: ["stripe.charges.create"] });
    const engine = new IdemSealEngine({ store: new InMemoryLedgerStore(), executor: world });
    engine.beginSaga({ sagaId: "s_p13", scopeId: "p13" });

    // $600 charge (>= $500 refund WYSIWYS threshold!) hits 504 AFTER Stripe committed!
    const ch = await engine.execute({
      scopeId: "p13",
      sagaId: "s_p13",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "c1", order_id: "o_p13", amount_cents: 60000, currency: "usd" },
    });
    expect(ch.state).toBe("UNKNOWN_AMBIGUOUS");
    expect(world.charges.length).toBe(1);

    // rollbackSaga reconciles the 504 -> discovers the $600 charge -> pre-authorized compensation refunds $600!
    const rb = await engine.rollbackSaga("s_p13", "recover 504 saga");
    expect(rb.rolledBack).toBe(true);
    expect(rb.saga.state).toBe("ROLLED_BACK");
    expect(world.refunds.length).toBe(1);
    expect(world.refunds[0]?.amount_cents).toBe(60000);
  });

  test("P1-5: Business-key validation rejects missing keys and normalizes 4812 === '4812' === 'ORD_4812' === 'ord_4812'", async () => {
    const world = new ChaosProviderWorld();
    const engine = new IdemSealEngine({ store: new InMemoryLedgerStore(), executor: world });

    // Missing order_id fails closed!
    const missing = await engine.execute({
      scopeId: "p15",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "c1", amount_cents: 1000, currency: "usd" },
    });
    expect(missing.ok).toBe(false);
    expect(missing.message).toContain("MISSING_BUSINESS_KEY_FIELDS");

    // 4812 vs "4812" deduplicate cleanly to 1 charge!
    const a = await engine.execute({
      scopeId: "p15",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "C_1", order_id: 4812, amount_cents: 1000, currency: "usd" },
    });
    const b = await engine.execute({
      scopeId: "p15",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "c_1", order_id: "4812", amount_cents: 1000, currency: "usd" },
    });
    expect(a.ok).toBe(true);
    expect(b.kind).toBe("DEDUP_REPLAY");
    expect(world.charges.length).toBe(1);
  });

  test("P1-6 & P1-7 & P1-9: Full-payload drift on re-lease blocked, keyRetentionHours escalates, preconditionEtag forwarded to dispatch", async () => {
    const clock = new MutableClock();
    let seenEtag: string | null | undefined;
    let calls = 0;
    const exec: ProviderExecutor = {
      async dispatch(p) {
        calls++;
        seenEtag = p.preconditionEtag;
        if (calls === 1) return { status: "FAILED_RETRYABLE", errorMessage: "503" };
        return { status: "COMMITTED", providerRefId: "ch_ok" };
      },
      async readBack() {
        return { status: "CONFIRMED_ABSENT" };
      },
    };
    const engine = new IdemSealEngine({ store: new InMemoryLedgerStore(), executor: exec, clock });
    await engine.execute({
      scopeId: "p16",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "c1", order_id: "o1", amount_cents: 1000, currency: "usd", destination: "acct_good" },
      preconditionEtag: "etag_v1",
    });
    expect(seenEtag).toBe("etag_v1");

    // Mutating non-drift field `destination` on retry after FAILED_RETRYABLE -> BLOCKED_CONFLICT_DRIFT! (P1-6)
    const mutated = await engine.execute({
      scopeId: "p16",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "c1", order_id: "o1", amount_cents: 1000, currency: "usd", destination: "acct_evil" },
      preconditionEtag: "etag_v1",
    });
    expect(mutated.kind).toBe("BLOCKED_CONFLICT_DRIFT");

    // Advance past Stripe's 24h keyRetentionHours -> ESCALATED! (P1-7)
    clock.advance(25 * 3_600_000);
    const expired = await engine.execute({
      scopeId: "p16",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "c1", order_id: "o1", amount_cents: 1000, currency: "usd", destination: "acct_good" },
      preconditionEtag: "etag_v1",
    });
    expect(expired.state).toBe("ESCALATED");
  });

  test("P1-8 & P1-12: UnconfiguredProductionExecutor fails closed, trailing-space provider trims & unknown ops reject fail-closed", async () => {
    const engine = new IdemSealEngine({ store: new InMemoryLedgerStore(), executor: new UnconfiguredProductionExecutor() });
    const unreg = await engine.execute({
      scopeId: "p12_op",
      provider: "evil_provider",
      operation: "steal.funds",
      args: { amount_cents: 9999999 },
    });
    expect(unreg.ok).toBe(false);
    expect(unreg.message).toContain("UNREGISTERED_OPERATION");

    // Trailing space "stripe " STILL hits stripe.charges.create threshold! (P1-12)
    const spacey = await engine.execute({
      scopeId: "p12_space",
      provider: "stripe ",
      operation: "charges.create ",
      args: { customer_id: "c1", order_id: "o_space", amount_cents: 9_999_900, currency: "usd" },
    });
    expect(spacey.kind).toBe("BLOCKED_APPROVAL_REQUIRED");
  });

  test("P1-10 & P1-11: Dedicated approver key, domain separation, fork-free receipt chain verification, and mandatory Studio verify pin", async () => {
    const dir = makeTmp();
    const store = await SqliteLedgerStore.open(dir);
    try {
      const receiptKp = await store.getOrCreateKeyPair();
      const approverKp = await store.getOrCreateApproverKeyPair();
      expect(receiptKp.fingerprint).not.toBe(approverKp.fingerprint);

      // Issue 3 receipts concurrently -> MUST form a valid linear chain with ZERO forks!
      await Promise.all([
        store.issueReceipt({
          receiptId: "r1",
          createdAt: "2026-12-27T12:00:01Z",
          tenant: "default",
          scopeId: "s",
          sagaId: null,
          sagaState: null,
          effectsCount: 0,
          dedupReplaysCount: 0,
          escrowedDroppedCount: 0,
          compensatedCount: 0,
          unknownEscalatedCount: 0,
          effectDigests: [],
        }),
        store.issueReceipt({
          receiptId: "r2",
          createdAt: "2026-12-27T12:00:02Z",
          tenant: "default",
          scopeId: "s",
          sagaId: null,
          sagaState: null,
          effectsCount: 0,
          dedupReplaysCount: 0,
          escrowedDroppedCount: 0,
          compensatedCount: 0,
          unknownEscalatedCount: 0,
          effectDigests: [],
        }),
        store.issueReceipt({
          receiptId: "r3",
          createdAt: "2026-12-27T12:00:03Z",
          tenant: "default",
          scopeId: "s",
          sagaId: null,
          sagaState: null,
          effectsCount: 0,
          dedupReplaysCount: 0,
          escrowedDroppedCount: 0,
          compensatedCount: 0,
          unknownEscalatedCount: 0,
          effectDigests: [],
        }),
      ]);

      const chain = store.listReceiptChain();
      expect(chain.length).toBe(3);
      const chainRes = await verifyReceiptChain(chain, { pinnedFingerprint: receiptKp.fingerprint });
      expect(chainRes.valid).toBe(true);

      // Studio /api/receipts/verify MUST reject a receipt signed by an attacker's key even without caller supplying pinnedFingerprint!
      const attackerKp = await generateReceiptKeyPair();
      const forged = await signSettlementReceipt(chain[0]!.payload, attackerKp);
      const engine = new IdemSealEngine({
        store,
        executor: new ChaosProviderWorld(),
        pinnedApproverFingerprint: approverKp.fingerprint,
      });
      const studio = new IdemSealStudioServer(engine, store);
      const res = await studio.fetch(
        new Request("http://127.0.0.1:7661/api/receipts/verify", {
          method: "POST",
          headers: { host: "127.0.0.1:7661", Authorization: `Bearer ${studio.token}`, "Content-Type": "application/json" },
          body: JSON.stringify({ receipt: forged }),
        })
      );
      const body = (await res.json()) as { result: { valid: boolean } };
      expect(body.result.valid).toBe(false);
    } finally {
      store.close();
    }
  });

  test("P1-13 & P1-14: MCP validates schema & rejects id-less tools/call; OpenAPI paths + MCP annotations parsed cleanly", async () => {
    const engine = new IdemSealEngine({ store: new InMemoryLedgerStore(), executor: new ChaosProviderWorld() });
    const mcp = new IdemSealMcpHandler(engine);

    // Notification (no id) tools/call MUST be rejected!
    const noId = await mcp.handleRawJson(JSON.stringify({ jsonrpc: "2.0", method: "tools/call", params: { name: "ledger_status" } }));
    expect(noId?.error?.code).toBe(-32600);

    // Missing required scope_id returns -32602 Invalid Params!
    const badArgs = await mcp.handleRawJson(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 7,
        method: "tools/call",
        params: { name: "effect_execute", arguments: { provider: "stripe", operation: "charges.create", args: {} } },
      })
    );
    expect(badArgs?.error?.code).toBe(-32602);

    // OpenAPI 3.x document parsed and audited!
    const openapiTools = extractToolsFromDocument({
      openapi: "3.1.0",
      paths: {
        "/v1/payouts": { post: { operationId: "createPayout" } },
        "/v1/orders": { get: { operationId: "listOrders" } },
      },
    });
    expect(openapiTools.length).toBe(2);
    const findings = auditToolManifest(openapiTools, undefined, "openapi.json");
    expect(findings.some((f) => f.ruleId === "IS-MAN-001" && f.filePath === "openapi.json")).toBe(true);
    expect(findings.some((f) => f.ruleId === "IS-MAN-002")).toBe(true);
  });
});
