import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync, realpathSync, statSync } from "node:fs";
import { basename, extname, resolve, sep } from "node:path";
import {
  auditToolManifest,
  replayLedgerPolicy,
  runSplitScreenChaosDemo,
  signWysiwysApproval,
  verifyQuartetProofBundle,
  verifyReceiptChain,
  verifySettlementReceipt,
  type ExternalToolDefinition,
  type IdemSealEngine,
  type PolicyReplayOverride,
  type QuartetProofBundle,
  type QuartetVerifyPins,
  type SignedSettlementReceipt,
  type SignedWysiwysApproval,
} from "@idemseal/core";
import type { SqliteLedgerStore } from "./store.ts";

export interface StudioServerOptions {
  port?: number;
  host?: string;
  token?: string;
  staticDir?: string;
}

const MIME: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
};

const SECURITY_HEADERS: Record<string, string> = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Content-Security-Policy":
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
};

function safeTokenEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a);
  const bb = Buffer.from(b);
  if (ab.length !== bb.length) return false;
  return timingSafeEqual(ab, bb);
}

function isAllowedHost(hostHeader: string | null, expectedPort: number): boolean {
  if (!hostHeader) return false;
  const h = hostHeader.trim().toLowerCase();
  return (
    h === `127.0.0.1:${expectedPort}` ||
    h === `localhost:${expectedPort}` ||
    h === `[::1]:${expectedPort}` ||
    h === "127.0.0.1" ||
    h === "localhost"
  );
}

export class IdemSealStudioServer {
  readonly token: string;
  private readonly staticDir: string | null;
  private server: ReturnType<typeof Bun.serve> | null = null;
  private sseClients = new Set<ReadableStreamDefaultController<Uint8Array>>();
  private boundPort = 0;

  constructor(
    private readonly engine: IdemSealEngine,
    private readonly store: SqliteLedgerStore,
    private readonly opts: StudioServerOptions = {}
  ) {
    this.token = opts.token ?? randomBytes(24).toString("hex");
    const root = basename(import.meta.dir) === "dist" ? ".." : "../../..";
    const ui = resolve(import.meta.dir, root, "apps/studio/public");
    const chosen = opts.staticDir ? resolve(opts.staticDir) : existsSync(resolve(ui, "main.js")) ? ui : null;
    this.staticDir = chosen && existsSync(chosen) ? realpathSync(chosen) : null;
  }

  get port(): number {
    return this.boundPort;
  }

  get url(): string {
    return `http://127.0.0.1:${this.boundPort}`;
  }

  broadcast(event: string, payload: unknown): void {
    const chunk = new TextEncoder().encode(`event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`);
    for (const ctrl of Array.from(this.sseClients)) {
      try {
        ctrl.enqueue(chunk);
      } catch {
        this.sseClients.delete(ctrl);
      }
    }
  }

  start(): { url: string; port: number; token: string } {
    const requestedPort = this.opts.port ?? 7661;
    const host = this.opts.host ?? "127.0.0.1";
    this.server = Bun.serve({
      hostname: host,
      port: requestedPort,
      fetch: async (req, server) => {
        const res = await this.fetch(req);
        if (res.headers.get("Content-Type") === "text/event-stream") server.timeout(req, 0);
        return res;
      },
    });

    this.boundPort = this.server.port ?? requestedPort;
    return { url: this.url, port: this.boundPort, token: this.token };
  }

  stop(): void {
    for (const ctrl of Array.from(this.sseClients)) {
      try {
        ctrl.close();
      } catch {
        // ignore
      }
    }
    this.sseClients.clear();
    this.server?.stop(true);
    this.server = null;
  }

  private json(data: unknown, status = 200): Response {
    return new Response(JSON.stringify(data, null, 2), {
      status,
      headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...SECURITY_HEADERS },
    });
  }

  private isAuthorized(req: Request): boolean {
    const auth = req.headers.get("authorization");
    if (auth?.startsWith("Bearer ")) {
      return safeTokenEqual(auth.slice(7).trim(), this.token);
    }
    return false;
  }

  async fetch(req: Request): Promise<Response> {
    const url = new URL(req.url);

    if (!isAllowedHost(req.headers.get("host"), this.boundPort || (this.opts.port ?? 7661))) {
      return this.json({ error: "Forbidden host header (DNS-rebinding protection)." }, 403);
    }

    if (!url.pathname.startsWith("/api/")) {
      const staticDir = this.staticDir;
      if (!staticDir) {
        return new Response("IdemSeal Studio API running.", { status: 200, headers: SECURITY_HEADERS });
      }
      const reqPath = url.pathname === "/" ? "/index.html" : url.pathname;
      const candidate = resolve(staticDir, "." + reqPath);
      if (!candidate.startsWith(staticDir + sep) || !MIME[extname(candidate)] || !existsSync(candidate)) {
        return new Response("Not Found", { status: 404, headers: SECURITY_HEADERS });
      }
      const realTarget = realpathSync(candidate);
      if (!realTarget.startsWith(staticDir + sep) || !statSync(realTarget).isFile()) {
        return new Response("Not Found", { status: 404, headers: SECURITY_HEADERS });
      }
      return new Response(readFileSync(realTarget), {
        status: 200,
        headers: { "Content-Type": MIME[extname(realTarget)]!, "Cache-Control": "no-store", ...SECURITY_HEADERS },
      });
    }

    if (url.pathname === "/api/health" && req.method === "GET") {
      return this.json({ ok: true, service: "idemseal-studio", version: "0.2.0" });
    }

    if (!this.isAuthorized(req)) {
      return this.json({ error: "Unauthorized: valid Bearer token required." }, 401);
    }

    if (url.pathname === "/api/events" && req.method === "GET") {
      const clients = this.sseClients;
      let client: ReadableStreamDefaultController<Uint8Array>;
      const stream = new ReadableStream<Uint8Array>({
        start(ctrl) {
          client = ctrl;
          clients.add(ctrl);
          ctrl.enqueue(new TextEncoder().encode(`event: connected\ndata: {"ok":true}\n\n`));
        },
        cancel() {
          clients.delete(client);
        },
      });
      return new Response(stream, {
        status: 200,
        headers: {
          "Content-Type": "text/event-stream",
          "Cache-Control": "no-store",
          Connection: "keep-alive",
          ...SECURITY_HEADERS,
        },
      });
    }

    try {
      if (url.pathname === "/api/ledger" && req.method === "GET") {
        const kp = await this.store.getOrCreateKeyPair();
        const approverKp = await this.store.getOrCreateApproverKeyPair();
        return this.json({
          effects: this.store.listEffects(100),
          sagas: this.store.listSagas(50),
          summary: this.store.studioSummary(),
          manifests: this.engine.registry.list(),
          publicKeyHex: kp.publicKeyHex,
          keyFingerprint: kp.fingerprint,
          approverKeyFingerprint: approverKp.fingerprint,
        });
      }

      if (url.pathname === "/api/effects/execute" && req.method === "POST") {
        const body = (await req.json()) as {
          scopeId: string;
          sagaId?: string;
          provider: string;
          operation: string;
          args: Record<string, unknown>;
          intentNonce?: string;
          preconditionEtag?: string;
          approvalToken?: SignedWysiwysApproval;
        };
        const outcome = await this.engine.execute({ ...body, workerId: "studio-user" });
        this.broadcast("effect_updated", outcome);
        return this.json({ outcome }, outcome.ok ? 200 : 409);
      }

      const recMatch = /^\/api\/effects\/([^/]+)\/reconcile$/.exec(url.pathname);
      if (recMatch && req.method === "POST") {
        const effectKey = decodeURIComponent(recMatch[1]!);
        const res = await this.engine.reconcile(effectKey);
        this.broadcast("effect_reconciled", res);
        return this.json({ result: res });
      }

      const approveMatch = /^\/api\/effects\/([^/]+)\/approve$/.exec(url.pathname);
      if (approveMatch && req.method === "POST") {
        const effectKey = decodeURIComponent(approveMatch[1]!);
        const body = (await req.json().catch(() => ({}))) as { preconditionEtag?: string };
        const eff = this.store.getEffect(effectKey);
        if (!eff) return this.json({ error: "Effect not found." }, 404);
        const spec = this.engine.registry.get(eff.provider, eff.operation);
        if (!spec || spec.approvalThresholdCents === undefined) {
          return this.json({ error: "Effect does not require WYSIWYS approval." }, 409);
        }
        if (eff.state !== "PLANNED" || (body.preconditionEtag ?? null) !== (eff.preconditionEtag ?? null)) {
          return this.json({ error: "Approval requires the planned effect and its original ETag." }, 409);
        }
        // Dedicated Approver Keypair (isolated from receipt keypair!) & server-derived approver identity (P1-10)
        const approverKp = await this.store.getOrCreateApproverKeyPair();
        const now = Date.now();
        const approval = await signWysiwysApproval(
          {
            schemaVersion: "idemseal.approval.v1",
            approvalId: `appr_${randomUUID().slice(0, 12)}`,
            effectKey: eff.effectKey,
            canonicalPayloadSha256: eff.canonicalPayloadSha256,
            preconditionEtag: eff.preconditionEtag ?? null,
            approver: "studio-operator",
            nonce: randomUUID(),
            maxUses: 1,
            issuedAt: new Date(now).toISOString(),
            expiresAt: new Date(now + 10 * 60_000).toISOString(),
            humanSummary: `Approve ${eff.provider}.${eff.operation} amount_cents=${String(eff.args.amount_cents ?? "n/a")} args=${JSON.stringify(eff.args)}`,
          },
          approverKp
        );
        this.broadcast("approval_signed", { effectKey });
        return this.json({ approval });
      }

      if (url.pathname === "/api/sagas/begin" && req.method === "POST") {
        const body = (await req.json()) as { sagaId: string; scopeId: string; tenant?: string };
        const saga = this.engine.beginSaga(body);
        this.broadcast("saga_updated", saga);
        return this.json({ saga }, 201);
      }

      const commitMatch = /^\/api\/sagas\/([^/]+)\/commit$/.exec(url.pathname);
      if (commitMatch && req.method === "POST") {
        const sagaId = decodeURIComponent(commitMatch[1]!);
        const res = await this.engine.commitSaga(sagaId);
        this.broadcast("saga_committed", res);
        return this.json(res, res.committed ? 200 : 409);
      }

      const rbMatch = /^\/api\/sagas\/([^/]+)\/rollback$/.exec(url.pathname);
      if (rbMatch && req.method === "POST") {
        const sagaId = decodeURIComponent(rbMatch[1]!);
        const body = (await req.json().catch(() => ({}))) as { reason?: string };
        const res = await this.engine.rollbackSaga(sagaId, body.reason ?? "Operator rollback via Studio");
        this.broadcast("saga_rolled_back", res);
        return this.json(res, res.rolledBack ? 200 : 409);
      }

      if (url.pathname === "/api/chaos/run" && req.method === "POST") {
        const body = (await req.json().catch(() => ({}))) as { scenarioId?: string };
        const result = await runSplitScreenChaosDemo(body.scenarioId ?? "half-saga-escrow-rollback");
        return this.json({ result });
      }

      if (url.pathname === "/api/audit-manifest" && req.method === "POST") {
        const body = (await req.json()) as { tools?: ExternalToolDefinition[] };
        const findings = auditToolManifest(body.tools ?? [], this.engine.registry);
        return this.json({ findings });
      }

      if (url.pathname === "/api/receipts" && req.method === "GET") {
        return this.json({ receipts: this.store.listReceipts(100) });
      }

      if (url.pathname === "/api/receipts/chain/verify" && req.method === "POST") {
        const kp = await this.store.getOrCreateKeyPair();
        const chain = this.store.listReceiptChain();
        const result = await verifyReceiptChain(chain, { pinnedFingerprint: kp.fingerprint });
        return this.json({ result });
      }

      if (url.pathname === "/api/receipts/issue" && req.method === "POST") {
        const body = (await req.json().catch(() => ({}))) as { sagaId?: string; scopeId?: string };
        const saga = body.sagaId ? this.store.getSaga(body.sagaId) : null;
        // Complete unbounded saga effects including linked compensations (P1-11)
        const effects = saga ? this.store.listEffectsBySaga(saga.sagaId) : this.store.listEffects(10_000);
        const receipt = await this.store.issueReceipt({
          receiptId: `rcpt_${randomUUID().slice(0, 12)}`,
          createdAt: new Date().toISOString(),
          tenant: saga?.tenant ?? "default",
          scopeId: body.scopeId ?? saga?.scopeId ?? "studio-session",
          sagaId: saga?.sagaId ?? null,
          sagaState: saga?.state ?? null,
          effectsCount: effects.length,
          dedupReplaysCount: effects.reduce((s, e) => s + e.dedupReplayCount, 0),
          escrowedDroppedCount: effects.filter((e) => e.state === "DROPPED").length,
          compensatedCount: effects.filter((e) => e.state === "COMPENSATED").length,
          unknownEscalatedCount: effects.filter((e) => e.state === "UNKNOWN_AMBIGUOUS" || e.state === "ESCALATED").length,
          effectDigests: effects.map((e) => ({
            effectKey: e.effectKey,
            provider: e.provider,
            operation: e.operation,
            state: e.state,
            providerRefId: e.providerRefId,
            leaseEpoch: e.leaseEpoch,
            driftHash: e.driftHash,
            canonicalPayloadSha256: e.canonicalPayloadSha256,
          })),
        });
        this.broadcast("receipt_issued", receipt);
        return this.json({ receipt }, 201);
      }

      if (url.pathname === "/api/replay" && req.method === "POST") {
        const body = (await req.json().catch(() => ({}))) as { overrides?: PolicyReplayOverride[] };
        const effects = this.store.listEffects(10_000);
        const report = replayLedgerPolicy(effects, body.overrides ?? [], this.engine.registry);
        return this.json({ report });
      }

      if (url.pathname === "/api/quartet/verify" && req.method === "POST") {
        const body = (await req.json()) as { bundle: QuartetProofBundle; pins?: Partial<QuartetVerifyPins> };
        const storeKp = await this.store.getOrCreateKeyPair();
        const report = await verifyQuartetProofBundle(body.bundle, {
          ...body.pins,
          idemsealFingerprint: body.pins?.idemsealFingerprint ?? storeKp.fingerprint,
        });
        return this.json({ report }, report.valid ? 200 : 409);
      }

      if (url.pathname === "/api/receipts/verify" && req.method === "POST") {
        const body = (await req.json()) as { receipt: SignedSettlementReceipt; pinnedFingerprint?: string };
        // Fail-closed: always verify against an explicit pin or this Studio store's receipt key fingerprint (P1-11)!
        const storeKp = await this.store.getOrCreateKeyPair();
        const pinnedFingerprint = body.pinnedFingerprint ?? storeKp.fingerprint;
        const result = await verifySettlementReceipt(body.receipt, { pinnedFingerprint });
        return this.json({ result });
      }

      return this.json({ error: "Not Found" }, 404);
    } catch (err) {
      return this.json({ error: (err as Error).message }, 500);
    }
  }
}
