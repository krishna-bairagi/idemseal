import type {
  IdemSealEngine,
  ProviderDispatchResponse,
  ProviderExecutor,
  ReadBackProbeResult,
  SignedWysiwysApproval,
} from "@idemseal/core";

export interface HttpRouteMapping {
  method: "POST" | "PUT" | "PATCH" | "DELETE";
  pathPrefix: string;
  provider: string;
  operation: string;
  readBackPath?: string;
}

export const DEFAULT_HTTP_ROUTES: HttpRouteMapping[] = [
  { method: "POST", pathPrefix: "/v1/charges", provider: "stripe", operation: "charges.create", readBackPath: "/v1/charges" },
  { method: "POST", pathPrefix: "/v1/refunds", provider: "stripe", operation: "refunds.create", readBackPath: "/v1/refunds" },
  { method: "POST", pathPrefix: "/v1/inventory/reserve", provider: "shopify", operation: "inventory.reserve", readBackPath: "/v1/inventory/reserve" },
  { method: "POST", pathPrefix: "/v1/inventory/release", provider: "shopify", operation: "inventory.release" },
  { method: "POST", pathPrefix: "/v1/shipments", provider: "shopify", operation: "shipment.dispatch", readBackPath: "/v1/shipments" },
  { method: "POST", pathPrefix: "/v1/shipments/cancel", provider: "shopify", operation: "shipment.cancel" },
  { method: "POST", pathPrefix: "/emails", provider: "resend", operation: "emails.send", readBackPath: "/emails" },
  { method: "POST", pathPrefix: "/api/chat.postMessage", provider: "slack", operation: "chat.postMessage" },
];

/**
 * Real HTTP ProviderExecutor forwarding approved/leased writes to a real upstream HTTP server
 * with `Idempotency-Key`, `X-IdemSeal-Key`, and conditional `If-Match` precondition headers,
 * plus live GET `?idemseal_key=<effectKey>` read-back reconciliation!
 */
export class LiveHttpProviderExecutor implements ProviderExecutor {
  private readonly routeByOp = new Map<string, HttpRouteMapping>();

  constructor(
    private readonly upstreamBaseUrl: string,
    private readonly routes: HttpRouteMapping[] = DEFAULT_HTTP_ROUTES,
    private readonly extraHeaders: Record<string, string> = {}
  ) {
    for (const r of routes) {
      this.routeByOp.set(`${r.provider.toLowerCase()}:${r.operation.toLowerCase()}`, r);
    }
  }

  async dispatch(params: {
    provider: string;
    operation: string;
    args: Record<string, unknown>;
    idempotencyKey: string;
    effectKey: string;
    leaseEpoch: number;
    preconditionEtag?: string | null;
    signal?: AbortSignal;
  }): Promise<ProviderDispatchResponse> {
    const route = this.routeByOp.get(`${params.provider.toLowerCase()}:${params.operation.toLowerCase()}`);
    if (!route) {
      return { status: "FAILED_TERMINAL", errorMessage: `No HTTP route mapped for ${params.provider}.${params.operation}.` };
    }
    const url = `${this.upstreamBaseUrl.replace(/\/$/, "")}${route.pathPrefix}`;
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      "Idempotency-Key": params.idempotencyKey,
      "X-IdemSeal-Key": params.effectKey,
      "X-IdemSeal-Lease-Epoch": String(params.leaseEpoch),
      ...this.extraHeaders,
    };
    if (params.preconditionEtag) {
      headers["If-Match"] = params.preconditionEtag;
    }

    try {
      const resp = await fetch(url, {
        method: route.method,
        headers,
        body: JSON.stringify(params.args),
        signal: params.signal,
      });

      if (resp.status === 504 || resp.status === 408) {
        return { status: "AMBIGUOUS_TIMEOUT", errorMessage: `Upstream returned HTTP ${resp.status} (outcome ambiguous).` };
      }
      if (resp.status === 429 || resp.status === 503) {
        return { status: "FAILED_RETRYABLE", errorMessage: `Upstream returned retryable HTTP ${resp.status}.` };
      }
      if (resp.status >= 400) {
        const text = await resp.text().catch(() => "");
        return { status: "FAILED_TERMINAL", errorMessage: `Upstream HTTP ${resp.status}: ${text.slice(0, 200)}` };
      }

      const data = (await resp.json().catch(() => ({}))) as Record<string, unknown>;
      const providerRefId = String(
        data.charge_id ?? data.refund_id ?? data.email_id ?? data.shipment_id ?? data.reservation_id ?? data.id ?? data.ts ?? `http_${Date.now()}`
      );
      return { status: "COMMITTED", providerRefId, result: data };
    } catch (err) {
      return { status: "AMBIGUOUS_TIMEOUT", errorMessage: `Upstream network error/timeout: ${(err as Error).message}` };
    }
  }

  async readBack(params: {
    provider: string;
    operation: string;
    effectKey: string;
    idempotencyKey: string;
    businessTuple: Record<string, unknown>;
  }): Promise<ReadBackProbeResult> {
    const route = this.routeByOp.get(`${params.provider.toLowerCase()}:${params.operation.toLowerCase()}`);
    if (!route?.readBackPath) return { status: "UNSUPPORTED" };
    const url = `${this.upstreamBaseUrl.replace(/\/$/, "")}${route.readBackPath}?idemseal_key=${encodeURIComponent(params.effectKey)}`;
    try {
      const resp = await fetch(url, { method: "GET", headers: this.extraHeaders });
      if (resp.status === 404) return { status: "CONFIRMED_ABSENT" };
      if (resp.status === 200) {
        const data = (await resp.json().catch(() => ({}))) as Record<string, unknown>;
        if (data.found === false) return { status: "CONFIRMED_ABSENT" };
        const providerRefId = String(
          data.charge_id ?? data.refund_id ?? data.email_id ?? data.shipment_id ?? data.reservation_id ?? data.id ?? "reconciled"
        );
        return { status: "FOUND_COMMITTED", providerRefId, result: data };
      }
      return { status: "UNSUPPORTED" };
    } catch {
      return { status: "UNSUPPORTED" };
    }
  }
}

export interface HttpProxyOptions {
  port?: number;
  host?: string;
  routes?: HttpRouteMapping[];
}

/**
 * Local Loopback HTTP Side-Effect Reverse Proxy (`127.0.0.1:7662`):
 * Sits in front of Stripe/Shopify/Resend/Slack API calls from any agent framework (LangGraph, CrewAI,
 * OpenAI Agents SDK, Claude Code curl) and enforces deterministic business-tuple dedup, 409 drift blocks,
 * 504 UNKNOWN_AMBIGUOUS locking, Deferred Escrow Outbox (HTTP 202), and WYSIWYS approvals!
 */
export class IdemSealHttpProxy {
  private server: ReturnType<typeof Bun.serve> | null = null;
  private boundPort = 0;
  private readonly routes: HttpRouteMapping[];

  constructor(
    private readonly engine: IdemSealEngine,
    private readonly opts: HttpProxyOptions = {}
  ) {
    this.routes = opts.routes ?? DEFAULT_HTTP_ROUTES;
  }

  get port(): number {
    return this.boundPort;
  }

  get url(): string {
    return `http://127.0.0.1:${this.boundPort}`;
  }

  start(): { url: string; port: number } {
    const requestedPort = this.opts.port ?? 7662;
    const host = this.opts.host ?? "127.0.0.1";
    this.server = Bun.serve({
      hostname: host,
      port: requestedPort,
      fetch: async (req) => this.handle(req),
    });
    this.boundPort = this.server.port ?? requestedPort;
    return { url: this.url, port: this.boundPort };
  }

  stop(): void {
    this.server?.stop(true);
    this.server = null;
  }

  private json(body: unknown, status: number, extraHeaders: Record<string, string> = {}): Response {
    return new Response(JSON.stringify(body, null, 2), {
      status,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "X-IdemSeal-Proxy": "v0.2.0",
        ...extraHeaders,
      },
    });
  }

  async handle(req: Request): Promise<Response> {
    const url = new URL(req.url);
    if (url.pathname === "/_idemseal/health" && req.method === "GET") {
      return this.json({ ok: true, service: "idemseal-http-proxy", version: "0.2.0" }, 200);
    }

    const matched = this.routes.find(
      (r) => r.method === req.method.toUpperCase() && (url.pathname === r.pathPrefix || url.pathname.startsWith(r.pathPrefix + "/"))
    );
    if (!matched) {
      return this.json({ error: `Unmapped route ${req.method} ${url.pathname} (fail-closed).` }, 404);
    }

    let args: Record<string, unknown>;
    try {
      const parsed = await req.json();
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return this.json({ error: "Request body must be a JSON object." }, 400);
      }
      args = parsed as Record<string, unknown>;
    } catch {
      return this.json({ error: "Invalid JSON request body." }, 400);
    }

    const scopeId = req.headers.get("x-idemseal-scope")?.trim() || "http-default";
    const sagaId = req.headers.get("x-idemseal-saga")?.trim() || undefined;
    const tenant = req.headers.get("x-idemseal-tenant")?.trim() || "default";
    const intentNonce = req.headers.get("x-idemseal-intent-nonce")?.trim() || undefined;
    const preconditionEtag = req.headers.get("if-match")?.trim() || undefined;

    let approvalToken: SignedWysiwysApproval | undefined;
    const rawAppr = req.headers.get("x-idemseal-approval");
    if (rawAppr) {
      try {
        approvalToken = JSON.parse(Buffer.from(rawAppr, "base64").toString("utf8")) as SignedWysiwysApproval;
      } catch {
        return this.json({ error: "Malformed X-IdemSeal-Approval base64 JSON header." }, 400);
      }
    }

    const outcome = await this.engine.execute({
      tenant,
      scopeId,
      sagaId,
      provider: matched.provider,
      operation: matched.operation,
      args,
      intentNonce,
      preconditionEtag,
      approvalToken,
      workerId: "http-proxy",
    });

    const headers: Record<string, string> = {
      "X-IdemSeal-Status": outcome.kind,
      "X-IdemSeal-Effect-Key": outcome.effectKey,
      "X-IdemSeal-State": outcome.state,
      "X-IdemSeal-Lease-Epoch": String(outcome.leaseEpoch),
    };

    if (outcome.kind === "EXECUTED_COMMITTED" || outcome.kind === "DEDUP_REPLAY") {
      return this.json(
        { ok: true, idemseal: outcome.kind, effectKey: outcome.effectKey, providerRefId: outcome.providerRefId, result: outcome.result },
        200,
        headers
      );
    }
    if (outcome.kind === "ESCROWED_PENDING_COMMIT") {
      return this.json(
        { ok: true, idemseal: outcome.kind, escrowed: true, effectKey: outcome.effectKey, message: outcome.message },
        202,
        headers
      );
    }
    if (outcome.kind === "BLOCKED_CONFLICT_DRIFT" || outcome.kind === "BLOCKED_IN_FLIGHT" || outcome.kind === "BLOCKED_FENCING_STALE") {
      return this.json({ ok: false, idemseal: outcome.kind, effectKey: outcome.effectKey, error: outcome.message }, 409, headers);
    }
    if (outcome.kind === "BLOCKED_APPROVAL_REQUIRED") {
      return this.json({ ok: false, idemseal: outcome.kind, effectKey: outcome.effectKey, error: outcome.message }, 403, headers);
    }
    if (outcome.kind === "UNKNOWN_AMBIGUOUS_LOCKED") {
      return this.json({ ok: false, idemseal: outcome.kind, effectKey: outcome.effectKey, error: outcome.message }, 504, headers);
    }
    return this.json({ ok: false, idemseal: outcome.kind, effectKey: outcome.effectKey, error: outcome.message }, 422, headers);
  }
}
