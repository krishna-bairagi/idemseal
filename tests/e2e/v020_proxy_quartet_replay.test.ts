import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  bytesToHex,
  canonicalJson,
  generateReceiptKeyPair,
  IdemSealEngine,
  replayLedgerPolicy,
  sha256Hex,
  signSettlementReceipt,
  verifyQuartetProofBundle,
  type ExternalSignedArtifact,
  type QuartetProofBundle,
} from "@idemseal/core";
import {
  IdemSealHttpProxy,
  IdemSealStudioServer,
  LiveHttpProviderExecutor,
  SqliteLedgerStore,
} from "@idemseal/daemon";

const dirs: string[] = [];
function makeTmp(): string {
  const d = mkdtempSync(join(tmpdir(), "idemseal-v020-"));
  dirs.push(d);
  return d;
}

afterEach(() => {
  while (dirs.length > 0) rmSync(dirs.pop()!, { recursive: true, force: true });
});

async function signExternalArtifact(
  payload: Record<string, unknown>,
  kp: Awaited<ReturnType<typeof generateReceiptKeyPair>>
): Promise<ExternalSignedArtifact> {
  const bytes = new TextEncoder().encode(canonicalJson(payload));
  const payloadSha256 = await sha256Hex(bytes);
  const privBytes = Buffer.from(kp.privateKeyPkcs8Hex, "hex");
  const privKey = await crypto.subtle.importKey("pkcs8", privBytes, { name: "Ed25519" }, false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, privKey, bytes));
  return {
    payload,
    payloadSha256,
    publicKeyHex: kp.publicKeyHex,
    keyFingerprint: kp.fingerprint,
    signatureHex: bytesToHex(sig),
  };
}

describe("IdemSeal v0.2.0 — Real Loopback HTTP Proxy, 4-Quadrant Quartet Verifier & Policy Replay", () => {
  test("Real Loopback HTTP Side-Effect Reverse Proxy handles 504-after-commit, GET read-back reconciliation, 409 drift & Escrow Outbox over live TCP", async () => {
    const dir = makeTmp();
    const store = await SqliteLedgerStore.open(dir);

    // Real stateful upstream HTTP server simulating Stripe + Resend over live loopback TCP!
    const upstreamCharges: Array<{ charge_id: string; order_id: string; amount_cents: number; idemseal_key: string; idempotency_key: string; ifMatch: string | null }> = [];
    const upstreamRefunds: Array<{ refund_id: string; charge_id: string; amount_cents: number }> = [];
    const upstreamEmails: Array<{ email_id: string; to: string; order_id: string }> = [];
    let dropped504Once = false;

    const upstream = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(req) {
        const u = new URL(req.url);
        if (u.pathname === "/v1/charges" && req.method === "GET") {
          const key = u.searchParams.get("idemseal_key");
          const found = upstreamCharges.find((c) => c.idemseal_key === key);
          return found
            ? Response.json({ found: true, ...found }, { status: 200 })
            : Response.json({ found: false }, { status: 404 });
        }
        if (u.pathname === "/v1/charges" && req.method === "POST") {
          const body = (await req.json()) as { order_id: string; amount_cents: number };
          const id = `ch_http_${100 + upstreamCharges.length}`;
          upstreamCharges.push({
            charge_id: id,
            order_id: body.order_id,
            amount_cents: body.amount_cents,
            idemseal_key: req.headers.get("x-idemseal-key") ?? "",
            idempotency_key: req.headers.get("idempotency-key") ?? "",
            ifMatch: req.headers.get("if-match"),
          });
          // First charge commits upstream then drops with HTTP 504!
          if (!dropped504Once) {
            dropped504Once = true;
            return new Response("Gateway Timeout after commit", { status: 504 });
          }
          return Response.json({ charge_id: id, amount_cents: body.amount_cents, status: "succeeded" });
        }
        if (u.pathname === "/v1/refunds" && req.method === "POST") {
          const body = (await req.json()) as { charge_id: string; amount_cents: number };
          const id = `re_http_${200 + upstreamRefunds.length}`;
          upstreamRefunds.push({ refund_id: id, charge_id: body.charge_id, amount_cents: body.amount_cents });
          return Response.json({ refund_id: id, amount_cents: body.amount_cents });
        }
        if (u.pathname === "/emails" && req.method === "POST") {
          const body = (await req.json()) as { to: string; order_id: string };
          const id = `em_http_${300 + upstreamEmails.length}`;
          upstreamEmails.push({ email_id: id, to: body.to, order_id: body.order_id });
          return Response.json({ email_id: id, status: "sent" });
        }
        return new Response("Not Found", { status: 404 });
      },
    });

    const upstreamUrl = `http://127.0.0.1:${upstream.port}`;
    const executor = new LiveHttpProviderExecutor(upstreamUrl);
    const engine = new IdemSealEngine({ store, executor });
    const proxy = new IdemSealHttpProxy(engine, { port: 0 });
    const { url: proxyUrl } = proxy.start();

    try {
      // 1. Real HTTP charge hits 504-after-commit -> proxy returns 504 UNKNOWN_AMBIGUOUS_LOCKED
      const r1 = await fetch(`${proxyUrl}/v1/charges`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-IdemSeal-Scope": "http_order_1",
          "If-Match": "etag_http_1",
        },
        body: JSON.stringify({ customer_id: "cus_http", order_id: "ord_http_1", amount_cents: 4500, currency: "usd", note: "try 1" }),
      });
      expect(r1.status).toBe(504);
      expect(r1.headers.get("x-idemseal-status")).toBe("UNKNOWN_AMBIGUOUS_LOCKED");
      const effKey = r1.headers.get("x-idemseal-effect-key")!;
      expect(upstreamCharges.length).toBe(1);
      expect(upstreamCharges[0]?.ifMatch).toBe("etag_http_1");

      // 2. Blind paraphrased HTTP retry while UNKNOWN -> blocked with 504 (still 1 charge!)
      const r2 = await fetch(`${proxyUrl}/v1/charges`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-IdemSeal-Scope": "http_order_1" },
        body: JSON.stringify({ customer_id: "cus_http", order_id: "ord_http_1", amount_cents: 4500, currency: "usd", note: "paraphrased retry" }),
      });
      expect(r2.status).toBe(504);
      expect(upstreamCharges.length).toBe(1);

      // 3. Reconcile via real HTTP GET /v1/charges?idemseal_key=... -> RECONCILED_COMMITTED!
      const rec = await engine.reconcile(effKey);
      expect(rec.state).toBe("RECONCILED_COMMITTED");

      // 4. Subsequent paraphrased HTTP retry -> 200 OK DEDUP_REPLAY with ZERO upstream hits!
      const r3 = await fetch(`${proxyUrl}/v1/charges`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-IdemSeal-Scope": "http_order_1" },
        body: JSON.stringify({ customer_id: "cus_http", order_id: "ord_http_1", amount_cents: 4500, currency: "usd", note: "retry 3" }),
      });
      expect(r3.status).toBe(200);
      expect(r3.headers.get("x-idemseal-status")).toBe("DEDUP_REPLAY");
      expect(upstreamCharges.length).toBe(1);

      // 5. Prompt-injected amount drift over HTTP -> 409 Conflict!
      const r4 = await fetch(`${proxyUrl}/v1/charges`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-IdemSeal-Scope": "http_order_1" },
        body: JSON.stringify({ customer_id: "cus_http", order_id: "ord_http_1", amount_cents: 450000, currency: "usd" }),
      });
      expect(r4.status).toBe(409);
      expect(r4.headers.get("x-idemseal-status")).toBe("BLOCKED_CONFLICT_DRIFT");

      // 6. Saga over real HTTP: Charge + Escrowed Email (202 Accepted, 0 sends) -> Rollback drops email + refunds via real HTTP POST /v1/refunds!
      const sCharge = await fetch(`${proxyUrl}/v1/charges`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-IdemSeal-Scope": "http_saga", "X-IdemSeal-Saga": "saga_http_1" },
        body: JSON.stringify({ customer_id: "cus_s", order_id: "ord_saga_1", amount_cents: 65000, currency: "usd" }),
      });
      expect(sCharge.status).toBe(200);

      const sEmail = await fetch(`${proxyUrl}/emails`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-IdemSeal-Scope": "http_saga", "X-IdemSeal-Saga": "saga_http_1" },
        body: JSON.stringify({ to: "buyer@http.io", template: "order_confirmed", order_id: "ord_saga_1" }),
      });
      expect(sEmail.status).toBe(202);
      expect(upstreamEmails.length).toBe(0);

      const rb = await engine.rollbackSaga("saga_http_1", "shipping failed");
      expect(rb.rolledBack).toBe(true);
      expect(upstreamEmails.length).toBe(0);
      expect(upstreamRefunds.length).toBe(1);
      expect(upstreamRefunds[0]?.amount_cents).toBe(65000);
    } finally {
      proxy.stop();
      upstream.stop(true);
      store.close();
    }
  });

  test("4-Quadrant Quartet Ed25519 Proof Verifier verifies all 4 planes and detects 1-byte cross-plane tamper", async () => {
    const skKp = await generateReceiptKeyPair();
    const alKp = await generateReceiptKeyPair();
    const rlKp = await generateReceiptKeyPair();
    const isKp = await generateReceiptKeyPair();

    const shroudkey = await signExternalArtifact({ plane: "shroudkey", leakedBytes: 0, receiptId: "sk_1" }, skKp);
    const alibilock = await signExternalArtifact({ plane: "alibilock", verdict: "SUPPORTED", dossierId: "al_1" }, alKp);
    const rowlatch = await signExternalArtifact({ plane: "rowlatch", cascadeRows: 0, receiptId: "rl_1" }, rlKp);

    const idemseal = await signSettlementReceipt(
      {
        schemaVersion: "idemseal.receipt.v1",
        receiptId: "is_quartet_1",
        createdAt: "2026-12-27T12:30:00.000Z",
        projectHash: "abcd1234",
        tenant: "default",
        scopeId: "quartet_run",
        sagaId: null,
        sagaState: null,
        effectsCount: 2,
        dedupReplaysCount: 1,
        escrowedDroppedCount: 1,
        compensatedCount: 1,
        unknownEscalatedCount: 0,
        effectDigests: [],
        prevReceiptHash: "GENESIS",
        quartetLinks: {
          shroudkeyReceiptHash: shroudkey.payloadSha256,
          alibilockDossierHash: alibilock.payloadSha256,
          rowlatchReceiptHash: rowlatch.payloadSha256,
        },
      },
      isKp
    );

    const bundle: QuartetProofBundle = {
      schemaVersion: "quartet.proof.v1",
      shroudkey,
      alibilock,
      rowlatch,
      idemseal,
    };

    const pins = {
      shroudkeyFingerprint: skKp.fingerprint,
      alibilockFingerprint: alKp.fingerprint,
      rowlatchFingerprint: rlKp.fingerprint,
      idemsealFingerprint: isKp.fingerprint,
    };

    const ok = await verifyQuartetProofBundle(bundle, pins);
    expect(ok.valid).toBe(true);
    expect(ok.verifiedPlanesCount).toBe(4);
    expect(ok.planes.every((p) => p.valid && p.linkedInIdemSeal)).toBe(true);

    // 1-byte tamper in RowLatch artifact -> FAILS CLOSED!
    const tampered = structuredClone(bundle);
    tampered.rowlatch!.payload.cascadeRows = 9999;
    const bad = await verifyQuartetProofBundle(tampered, pins);
    expect(bad.valid).toBe(false);
    expect(bad.errors.some((e) => e.includes("rowlatch"))).toBe(true);

    // CLI `quartet verify` E2E
    const dir = makeTmp();
    const bundlePath = join(dir, "quartet.json");
    writeFileSync(bundlePath, JSON.stringify(bundle, null, 2));
    const cli = join(import.meta.dir, "../../packages/cli/src/index.ts");
    const proc = Bun.spawn(
      [
        "bun",
        "run",
        cli,
        "quartet",
        "verify",
        bundlePath,
        "--idemseal-fp",
        isKp.fingerprint,
        "--shroudkey-fp",
        skKp.fingerprint,
        "--alibilock-fp",
        alKp.fingerprint,
        "--rowlatch-fp",
        rlKp.fingerprint,
      ],
      { stdout: "pipe", stderr: "pipe" }
    );
    expect(await proc.exited).toBe(0);
    expect(await new Response(proc.stdout).text()).toContain("VERIFIED (4 plane(s))");
  });

  test("Historical Policy Replay (core + Studio POST /api/replay) quantifies impact of stricter approval thresholds", async () => {
    const dir = makeTmp();
    const store = await SqliteLedgerStore.open(dir);
    try {
      const world = new LiveHttpProviderExecutor("http://127.0.0.1:1");
      const engine = new IdemSealEngine({ store, executor: world });

      // Seed 2 historical charges ($200 and $80) in SQLite WAL
      store.claimNewEffect({
        effectKey: "eff_hist_1",
        tenant: "default",
        scopeId: "s1",
        sagaId: "sg1",
        provider: "stripe",
        operation: "charges.create",
        businessTuple: { customer_id: "c1", order_id: "o1" },
        businessTupleHash: "h1",
        driftHash: "d1",
        canonicalPayloadSha256: "p1",
        intentNonce: null,
        preconditionEtag: null,
        args: { customer_id: "c1", order_id: "o1", amount_cents: 20000, currency: "usd" },
        state: "COMMITTED",
        reversibility: "COMPENSABLE",
        leaseEpoch: 1,
        leaseExpiresAt: null,
        workerId: "w1",
        providerIdempotencyKey: "is_1",
        providerRefId: "ch_1",
        result: {},
        errorMessage: null,
        compensationEffectKey: null,
        createdAt: "2026-12-27T11:00:00Z",
        updatedAt: "2026-12-27T11:00:01Z",
        attemptCount: 1,
        dedupReplayCount: 0,
        journal: [],
      });

      const report = replayLedgerPolicy(store.listEffects(100), [
        { provider: "stripe", operation: "charges.create", approvalThresholdCents: 10000, deferrableInSaga: true },
      ]);
      expect(report.totalEvaluated).toBe(1);
      expect(report.newlyApprovalGated).toBe(1);
      expect(report.newlyEscrowed).toBe(1);

      const studio = new IdemSealStudioServer(engine, store);
      const res = await studio.fetch(
        new Request("http://127.0.0.1:7661/api/replay", {
          method: "POST",
          headers: { host: "127.0.0.1:7661", Authorization: `Bearer ${studio.token}`, "Content-Type": "application/json" },
          body: JSON.stringify({
            overrides: [{ provider: "stripe", operation: "charges.create", approvalThresholdCents: 10000 }],
          }),
        })
      );
      expect(res.status).toBe(200);
      const body = (await res.json()) as { report: { newlyApprovalGated: number } };
      expect(body.report.newlyApprovalGated).toBe(1);
    } finally {
      store.close();
    }
  });
});
