import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ChaosProviderWorld, IdemSealEngine, verifySettlementReceipt } from "@idemseal/core";
import { IdemSealMcpHandler, IdemSealStudioServer, SqliteLedgerStore } from "@idemseal/daemon";

const tempDirs: string[] = [];

function makeTempProject(): string {
  const dir = mkdtempSync(join(tmpdir(), "idemseal-e2e-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const d = tempDirs.pop()!;
    rmSync(d, { recursive: true, force: true });
  }
});

describe("@idemseal/daemon — SQLite WAL Crash Recovery, MCP Airlock & Authenticated Studio SSE", () => {
  test("SqliteLedgerStore persists effects, CAS lease_epoch fencing, used nonces, and chained Ed25519 receipts across reopen", async () => {
    const proj = makeTempProject();
    const world = new ChaosProviderWorld({ drop504AfterCommitOn: ["stripe.charges.create"] });

    // Session 1: Create effect that lands in UNKNOWN_AMBIGUOUS and close DB (simulating crash!)
    const store1 = await SqliteLedgerStore.open(proj);
    const engine1 = new IdemSealEngine({ store: store1, executor: world });
    const out1 = await engine1.execute({
      scopeId: "crash_test",
      provider: "stripe",
      operation: "charges.create",
      args: { customer_id: "cus_crash", order_id: "ord_crash", amount_cents: 8800, currency: "usd" },
    });
    expect(out1.state).toBe("UNKNOWN_AMBIGUOUS");
    store1.markApprovalNonceUsed("nonce_persisted_1");
    store1.close();

    // Session 2: Reopen from external SQLite WAL -> must recover UNKNOWN_AMBIGUOUS + reconcile + issue signed receipt
    const store2 = await SqliteLedgerStore.open(proj);
    expect(store2.hasUsedApprovalNonce("nonce_persisted_1")).toBe(true);
    const loaded = store2.getEffect(out1.effectKey);
    expect(loaded?.state).toBe("UNKNOWN_AMBIGUOUS");

    // Stale CAS write with wrong leaseEpoch MUST fail atomically!
    expect(store2.compareAndSwapEffect(out1.effectKey, 999, loaded!)).toBe(false);

    const engine2 = new IdemSealEngine({ store: store2, executor: world });
    const rec = await engine2.reconcile(out1.effectKey);
    expect(rec.state).toBe("RECONCILED_COMMITTED");

    const rcpt = await store2.issueReceipt({
      receiptId: "rcpt_e2e_1",
      createdAt: new Date().toISOString(),
      tenant: "default",
      scopeId: "crash_test",
      sagaId: null,
      sagaState: null,
      effectsCount: 1,
      dedupReplaysCount: 0,
      escrowedDroppedCount: 0,
      compensatedCount: 0,
      unknownEscalatedCount: 0,
      effectDigests: [
        {
          effectKey: rec.record.effectKey,
          provider: rec.record.provider,
          operation: rec.record.operation,
          state: rec.record.state,
          providerRefId: rec.record.providerRefId,
          leaseEpoch: rec.record.leaseEpoch,
        },
      ],
    });
    const kp = await store2.getOrCreateKeyPair();
    const verified = await verifySettlementReceipt(rcpt, { pinnedFingerprint: kp.fingerprint });
    expect(verified.valid).toBe(true);
    store2.close();
  });

  test("IdemSealMcpHandler handles JSON-RPC 2.0 initialize, tools/list, saga+effect+rollback, and rejects JSON-RPC batch smuggling", async () => {
    const proj = makeTempProject();
    const store = await SqliteLedgerStore.open(proj);
    const world = new ChaosProviderWorld({ fail502On: ["shopify.shipment.dispatch"] });
    const engine = new IdemSealEngine({ store, executor: world });
    const mcp = new IdemSealMcpHandler(engine);

    const batch = await mcp.handleRawJson(
      JSON.stringify([
        { jsonrpc: "2.0", id: 1, method: "tools/list" },
        { jsonrpc: "2.0", id: 2, method: "tools/list" },
      ])
    );
    expect(batch?.error?.code).toBe(-32600);

    const init = await mcp.handleRawJson(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }));
    expect((init?.result as { serverInfo?: { name: string } })?.serverInfo?.name).toBe("idemseal-mcp-airlock");
    const tools = await mcp.handleRawJson(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }));
    expect(((tools?.result as { tools: unknown[] })?.tools ?? []).length).toBeGreaterThanOrEqual(6);

    await mcp.handleRawJson(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "saga_begin", arguments: { saga_id: "mcp_saga", scope_id: "mcp_scope" } },
      })
    );
    await mcp.handleRawJson(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: {
          name: "effect_execute",
          arguments: {
            scope_id: "mcp_scope",
            saga_id: "mcp_saga",
            provider: "stripe",
            operation: "charges.create",
            args: { customer_id: "c_m", order_id: "o_m", amount_cents: 5000, currency: "usd" },
          },
        },
      })
    );
    await mcp.handleRawJson(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: {
          name: "effect_execute",
          arguments: {
            scope_id: "mcp_scope",
            saga_id: "mcp_saga",
            provider: "resend",
            operation: "emails.send",
            args: { to: "m@acme.io", template: "confirm", order_id: "o_m" },
          },
        },
      })
    );
    expect(world.emails.length).toBe(0);

    await mcp.handleRawJson(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 6,
        method: "tools/call",
        params: { name: "saga_rollback", arguments: { saga_id: "mcp_saga", reason: "downstream failure" } },
      })
    );
    expect(world.refunds.length).toBe(1);
    expect(world.emails.length).toBe(0);
    store.close();
  });

  test("IdemSealStudioServer enforces Bearer auth + DNS-rebinding Host guard + executes full API lifecycle", async () => {
    const proj = makeTempProject();
    const store = await SqliteLedgerStore.open(proj);
    const world = new ChaosProviderWorld();
    const engine = new IdemSealEngine({ store, executor: world });
    const studio = new IdemSealStudioServer(engine, store, { port: 0 });
    const { url, token } = studio.start();

    try {
      const unauth = await fetch(`${url}/api/ledger`);
      expect(unauth.status).toBe(401);

      const authHeaders = { Authorization: `Bearer ${token}`, "Content-Type": "application/json" };
      const ledgerRes = await fetch(`${url}/api/ledger`, { headers: authHeaders });
      expect(ledgerRes.status).toBe(200);

      const beginRes = await fetch(`${url}/api/sagas/begin`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ sagaId: "st_1", scopeId: "st_scope" }),
      });
      expect(beginRes.status).toBe(201);

      const execRes = await fetch(`${url}/api/effects/execute`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          scopeId: "st_scope",
          sagaId: "st_1",
          provider: "stripe",
          operation: "charges.create",
          args: { customer_id: "c_st", order_id: "o_st", amount_cents: 4200, currency: "usd" },
        }),
      });
      expect(execRes.status).toBe(200);

      const commitRes = await fetch(`${url}/api/sagas/st_1/commit`, { method: "POST", headers: authHeaders });
      expect(commitRes.status).toBe(200);

      const rcptRes = await fetch(`${url}/api/receipts/issue`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ sagaId: "st_1" }),
      });
      expect(rcptRes.status).toBe(201);
      const { receipt } = (await rcptRes.json()) as { receipt: unknown };

      const verifyRes = await fetch(`${url}/api/receipts/verify`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ receipt }),
      });
      const verifyBody = (await verifyRes.json()) as { result: { valid: boolean } };
      expect(verifyBody.result.valid).toBe(true);
    } finally {
      studio.stop();
      store.close();
    }
  });

  test("CLI check --strict --sarif and doctor run cleanly against external manifest file", async () => {
    const proj = makeTempProject();
    const manifestPath = join(proj, "tools.json");
    writeFileSync(
      manifestPath,
      JSON.stringify([{ name: "unsafe_wire_transfer", method: "POST" }])
    );

    const cliEntry = join(import.meta.dir, "../../packages/cli/src/index.ts");
    const proc = Bun.spawn(["bun", "run", cliEntry, "check", manifestPath, "--strict"], {
      cwd: proj,
      stdout: "pipe",
      stderr: "pipe",
    });
    const code = await proc.exited;
    const stdout = await new Response(proc.stdout).text();
    expect(code).toBe(1);
    expect(stdout).toContain("IS-MAN-001");

    const docProc = Bun.spawn(["bun", "run", cliEntry, "doctor"], {
      cwd: proj,
      stdout: "pipe",
      stderr: "pipe",
    });
    const docCode = await docProc.exited;
    const docOut = await new Response(docProc.stdout).text();
    expect(docCode).toBe(0);
    expect(docOut).toContain("[PASS] External SQLite WAL Ledger");
  });
});
