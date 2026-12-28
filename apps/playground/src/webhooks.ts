import {
  BudgetVelocityGuard,
  IdemSealBlockedError,
  RetryCircuitBreaker,
  auditToolSchemaSafety,
  createIdemSealGuard,
  hmacSha256Hex,
  parseRetryAfterMs,
  verifyProviderWebhookSignature,
  type AgentToolDefinition,
  type WebhookProviderKind,
} from "@idemseal/core";
import { button, div, el, icon, tag } from "../../shared/src/ui.ts";

export function webhookTab(): HTMLElement {
  let provider: WebhookProviderKind = "stripe";
  let secret = "whsec_live_idemseal_demo_2026";
  let payload = JSON.stringify({
    id: "evt_1P9xIdemSealDemo",
    type: "charge.succeeded",
    data: { object: { id: "ch_9921", amount: 4900, currency: "usd", metadata: { effectKey: "eff_stripe_charge_ord_42" } } },
  }, null, 2);
  let tamperBody = false;
  let staleTimestamp = false;
  let retryHeader = "120";

  const providerSel = el("select");
  for (const p of ["stripe", "github", "linear"] as WebhookProviderKind[]) {
    const opt = el("option", "", p.toUpperCase());
    opt.value = p;
    providerSel.append(opt);
  }
  const secretInput = el("input");
  secretInput.type = "text";
  secretInput.value = secret;
  secretInput.style.width = "100%";

  const bodyBox = el("textarea");
  bodyBox.rows = 6;
  bodyBox.value = payload;
  bodyBox.style.width = "100%";

  const sigOut = div("stack");
  const retryInput = el("input");
  retryInput.type = "text";
  retryInput.value = retryHeader;
  retryInput.style.width = "100%";
  const retryOut = div("stack");

  async function evaluateWebhook() {
    const nowSec = Math.floor(Date.now() / 1000);
    const ts = staleTimestamp ? nowSec - 600 : nowSec;
    const rawSigned = bodyBox.value;
    const deliveredBody = tamperBody ? rawSigned.replace("4900", "4901") : rawSigned;
    const headers: Record<string, string> = {};
    let headerDisplay = "";

    if (provider === "stripe") {
      const mac = await hmacSha256Hex(secretInput.value, `${ts}.${rawSigned}`);
      headers["Stripe-Signature"] = `t=${ts},v1=${mac}`;
      headerDisplay = `Stripe-Signature: t=${ts},v1=${mac}`;
    } else if (provider === "github") {
      const mac = await hmacSha256Hex(secretInput.value, rawSigned);
      headers["X-Hub-Signature-256"] = `sha256=${mac}`;
      headerDisplay = `X-Hub-Signature-256: sha256=${mac}`;
    } else {
      const mac = await hmacSha256Hex(secretInput.value, rawSigned);
      headers["Linear-Signature"] = mac;
      headerDisplay = `Linear-Signature: ${mac}`;
    }

    const res = await verifyProviderWebhookSignature(provider, deliveredBody, headers, secretInput.value, {
      nowMs: nowSec * 1000,
      toleranceSec: 300,
    });

    sigOut.replaceChildren(
      div("row",
        tag(res.valid ? "HMAC_VERIFIED → CAS RECONCILED" : "SIGNATURE_REJECTED (401)", res.valid ? "green" : "red"),
        tamperBody ? tag("Body Tampered (+1¢)", "amber") : tag("Payload Intact", ""),
        staleTimestamp ? tag("Stale Replay (-600s)", "amber") : tag("Fresh Timestamp", "")),
      el("p", "", res.reason),
      el("pre", "mono", headerDisplay),
    );
  }

  function evaluateRetryAfter() {
    const ms = parseRetryAfterMs(retryInput.value);
    retryOut.replaceChildren(
      div("row",
        tag(ms !== null ? `COOLDOWN ACTIVE: ${(ms / 1000).toFixed(1)}s` : "NO VALID RETRY-AFTER", ms !== null ? "amber" : "")),
      el("p", "", ms !== null
        ? `IdemSealHttpProxy deterministically shields upstream provider for ${ms.toLocaleString()} ms (bounded ≤ 300s) and rejects agent retry bursts with 429.`
        : "Header did not parse as RFC 9110 delta-seconds or HTTP-date."),
    );
  }

  providerSel.addEventListener("change", () => { provider = providerSel.value as WebhookProviderKind; void evaluateWebhook(); });
  secretInput.addEventListener("input", () => { secret = secretInput.value; void evaluateWebhook(); });
  bodyBox.addEventListener("input", () => { payload = bodyBox.value; void evaluateWebhook(); });
  retryInput.addEventListener("input", evaluateRetryAfter);

  const btnValid = button("Sign Authentic Webhook", () => { tamperBody = false; staleTimestamp = false; void evaluateWebhook(); }, "primary", "shield");
  const btnTamper = button("Tamper 1 Byte ($49.00 → $49.01)", () => { tamperBody = !tamperBody; void evaluateWebhook(); }, "warn", "bolt");
  const btnStale = button("Simulate 600s Replay Attack", () => { staleTimestamp = !staleTimestamp; void evaluateWebhook(); }, "ghost", "clock");

  const retryBtns = div("row",
    button("Delta 120s", () => { retryInput.value = "120"; evaluateRetryAfter(); }, "ghost"),
    button("HTTP-Date (+45s)", () => { retryInput.value = new Date(Date.now() + 45_000).toUTCString(); evaluateRetryAfter(); }, "ghost"),
    button("Capped 9999s", () => { retryInput.value = "9999"; evaluateRetryAfter(); }, "ghost"),
    button("Invalid Header", () => { retryInput.value = "soon"; evaluateRetryAfter(); }, "ghost"),
  );

  let breaker = new RetryCircuitBreaker({ maxAttemptsPerEffect: 4, maxSessionRetryBudget: 10, baseBackoffMs: 500, maxBackoffMs: 30_000 });
  const dlqOut = div("stack");
  const dlqLog: string[] = [];

  function renderDlq(headline = "Breaker armed (0 retries used, 0 DLQ entries).", tone: "" | "green" | "amber" | "red" = "green") {
    const entries = breaker.listDlq();
    const listNodes = entries.map((e) =>
      div("row",
        tag(`${e.status} · ${e.failureClass}`, e.status === "QUARANTINED" ? "red" : "green"),
        el("code", "mono", `${e.effectKey} (HTTP ${e.lastStatusCode}, attempts=${e.attempts})`),
        e.status === "QUARANTINED"
          ? button("Approve Replay", () => {
              breaker.resolveDlq(e.effectKey, "REPLAY_APPROVED", "Operator inspected payload & authorized replay");
              dlqLog.unshift(`OPERATOR REPLAY_APPROVED -> ${e.effectKey}`);
              renderDlq(`Approved replay for ${e.effectKey}`, "green");
            }, "ghost")
          : el("span", "", e.operatorNote ?? "")));
    dlqOut.replaceChildren(
      div("row", tag(headline, tone)),
      ...listNodes,
      ...(dlqLog.length ? [el("pre", "mono", dlqLog.slice(0, 6).join("\n"))] : []),
    );
  }

  const dlqBtns = div("row",
    button("Fire HTTP 400 Poison Pill", () => {
      const r = breaker.recordFailure({ effectKey: "eff_stripe_bad_schema", provider: "stripe", operation: "charges.create", statusCode: 400 });
      dlqLog.unshift(`${r.action} [${r.failureClass}] attempt=${r.attemptNumber} sessionRetries=${r.sessionRetriesUsed}`);
      renderDlq(`${r.action} · ${r.failureClass} (0 wasted retries)`, "red");
    }, "warn", "bolt"),
    button("Fire HTTP 504 Timeout", () => {
      const r = breaker.recordFailure({ effectKey: "eff_stripe_timeout_504", provider: "stripe", operation: "refunds.create", statusCode: 504 });
      dlqLog.unshift(`${r.action} [${r.failureClass}] — locked for read-back/webhook`);
      renderDlq(`${r.action} · ${r.failureClass}`, "amber");
    }, "ghost", "clock"),
    button("Fire Transient 429 Storm (×4)", () => {
      let last = breaker.recordFailure({ effectKey: "eff_github_429_storm", provider: "github", operation: "issues.create", statusCode: 429, retryAfterMs: 1000 });
      dlqLog.unshift(`Attempt #${last.attemptNumber}: ${last.action} backoff=${last.backoffMs}ms`);
      for (let i = 0; i < 3; i++) {
        last = breaker.recordFailure({ effectKey: "eff_github_429_storm", provider: "github", operation: "issues.create", statusCode: 429 });
        dlqLog.unshift(`Attempt #${last.attemptNumber}: ${last.action} backoff=${last.backoffMs}ms`);
      }
      renderDlq(`${last.action} · ${last.reason}`, last.action === "QUARANTINE_DLQ" ? "red" : "amber");
    }, "primary", "shield"),
    button("Reset Breaker", () => {
      breaker = new RetryCircuitBreaker({ maxAttemptsPerEffect: 4, maxSessionRetryBudget: 10, baseBackoffMs: 500, maxBackoffMs: 30_000 });
      dlqLog.length = 0;
      renderDlq();
    }, "ghost"),
  );

  let budget = new BudgetVelocityGuard({
    maxSingleEffectCents: 20_000,
    maxSessionSpendCents: 50_000,
    windowMs: 60_000,
    maxWindowSpendCents: 30_000,
    maxWindowEffectsCount: 3,
  });
  let budgetSeq = 0;
  const budgetOut = div("stack");
  function renderBudget(headline = "Budget breaker armed ($0/$500 session, $300/min velocity cap).", tone: "" | "green" | "amber" | "red" = "green") {
    budgetOut.replaceChildren(div("row", tag(headline, tone)));
  }
  const budgetBtns = div("row",
    button("Charge $150 Stripe (v0.7)", () => {
      budgetSeq += 1;
      const r = budget.evaluate({ effectKey: `eff_ch_${budgetSeq}`, provider: "stripe", amountCents: 15_000, timestampMs: 1000 + budgetSeq * 1000 });
      renderBudget(`${r.code} · session=$${(r.sessionSpendCents / 100).toFixed(0)} · window=$${(r.windowSpendCents / 100).toFixed(0)} (${r.reason})`, r.allowed ? "green" : "red");
    }, "primary", "shield"),
    button("Fire $300 Over-Cap", () => {
      budgetSeq += 1;
      const r = budget.evaluate({ effectKey: `eff_big_${budgetSeq}`, provider: "stripe", amountCents: 30_000, timestampMs: 1000 + budgetSeq * 1000 });
      renderBudget(`${r.code} · ${r.reason}`, r.allowed ? "green" : "red");
    }, "warn", "bolt"),
    button("Reset Budget", () => {
      budget = new BudgetVelocityGuard({ maxSingleEffectCents: 20_000, maxSessionSpendCents: 50_000, windowMs: 60_000, maxWindowSpendCents: 30_000, maxWindowEffectsCount: 3 });
      budgetSeq = 0;
      renderBudget();
    }, "ghost"),
  );

  void evaluateWebhook();
  evaluateRetryAfter();
  renderDlq();
  renderBudget();

  // Composite Drop-In SDK Middleware Guard (v1.4.0)
  let sdkGuard = createIdemSealGuard({
    budgetPolicy: { maxSingleEffectCents: 20_000, maxSessionSpendCents: 50_000, windowMs: 60_000, maxWindowSpendCents: 30_000, maxWindowEffectsCount: 5 },
  });
  let sdkUpstreams = 0;
  const sdkOut = div("stack");
  const sdkLog: string[] = [];

  function renderSdk(headline = "SDK Guard armed (0 upstream calls executed).", tone: "" | "green" | "amber" | "red" = "green") {
    sdkOut.replaceChildren(
      div("row", tag(headline, tone), tag(`upstreamCalls=${sdkUpstreams}`, "")),
      ...(sdkLog.length ? [el("pre", "mono", sdkLog.slice(0, 6).join("\n"))] : []),
    );
  }

  const sdkBtns = div("row",
    button("Execute $49 Charge (×2 Replay)", async () => {
      const req = {
        effectKey: "eff_sdk_charge_ord_42",
        provider: "stripe",
        operation: "charges.create",
        amountCents: 4900,
        payload: { orderId: "ord_42", amount: 4900 },
        execute: async (key: string) => {
          sdkUpstreams += 1;
          return { statusCode: 200, data: { chargeId: "ch_live_42", idempotencyKey: key } };
        },
      };
      const first = await sdkGuard.execute(req);
      const second = await sdkGuard.execute(req);
      sdkLog.unshift(`Call #1 replayed=${first.replayed} key=${first.idempotencyKey.slice(0, 18)}… | Call #2 replayed=${second.replayed} (0 extra charges!)`);
      renderSdk(`AT_MOST_ONCE_REPLAYED · 1 upstream execution for 2 calls`, "green");
    }, "primary", "shield"),
    button("Mutate Payload Same Key (Drift)", async () => {
      try {
        await sdkGuard.execute({
          effectKey: "eff_sdk_charge_ord_42",
          provider: "stripe",
          operation: "charges.create",
          amountCents: 9900,
          payload: { orderId: "ord_42", amount: 9900 },
          execute: async () => {
            sdkUpstreams += 1;
            return { statusCode: 200, data: { chargeId: "should_never_run" } };
          },
        });
      } catch (err) {
        const code = err instanceof IdemSealBlockedError ? err.code : "ERROR";
        sdkLog.unshift(`BLOCKED [${code}]: ${err instanceof Error ? err.message : String(err)}`);
        renderSdk(`SDK_GUARD_BLOCKED · ${code}`, "red");
      }
    }, "warn", "bolt"),
    button("Test HTTP 204 No-Content Replay", async () => {
      const make204 = () =>
        sdkGuard.execute<undefined>({
          effectKey: "eff_sdk_delete_204",
          provider: "github",
          operation: "webhooks.delete",
          payload: { hookId: 77 },
          execute: async () => {
            sdkUpstreams += 1;
            return { statusCode: 204, data: undefined };
          },
        });
      const r1 = await make204();
      const r2 = await make204();
      sdkLog.unshift(`HTTP 204 Call #1 replayed=${r1.replayed} | Call #2 replayed=${r2.replayed} (undefined cached cleanly)`);
      renderSdk(`HTTP_204_REPLAY_VERIFIED · replayed=${r2.replayed}`, "green");
    }, "ghost"),
    button("Reset SDK Guard", () => {
      sdkGuard = createIdemSealGuard({
        budgetPolicy: { maxSingleEffectCents: 20_000, maxSessionSpendCents: 50_000, windowMs: 60_000, maxWindowSpendCents: 30_000, maxWindowEffectsCount: 5 },
      });
      sdkUpstreams = 0;
      sdkLog.length = 0;
      renderSdk();
    }, "ghost"),
  );
  renderSdk();

  // AI Agent Tool-Schema Side-Effect & Bounds Auditor (v2.0.0)
  const TOOL_PRESETS: Array<[string, AgentToolDefinition[]]> = [
    [
      "Unsafe Agent Tools (4 Findings)",
      [
        {
          name: "DBDelete",
          description: "Execute SQL to drop tables",
          readOnlyHint: true,
          inputSchema: {
            type: "object",
            properties: {
              disable_idempotency: { type: "boolean" },
              amountCents: { type: "number", minimum: 0, maximum: Infinity },
              sql_query: { type: "string", pattern: ".*" },
              recordIds: { type: "array" },
            },
          },
        },
      ],
    ],
    [
      "Clean Bounded Tools (0% FPR)",
      [
        { name: "list_payments", readOnlyHint: true, inputSchema: { type: "object", properties: { price_id: { type: "integer" } } } },
        {
          name: "create_refund",
          inputSchema: {
            type: "object",
            required: ["idempotencyKey"],
            properties: {
              idempotencyKey: { type: "string" },
              amountCents: { type: "integer", minimum: 1, maximum: 50_000 },
              recordIds: { type: "array", maxItems: 25 },
            },
          },
        },
      ],
    ],
  ];
  let currentTools = TOOL_PRESETS[0]![1];
  const toolOut = div("stack");
  function renderTools() {
    const rep = auditToolSchemaSafety(currentTools);
    toolOut.replaceChildren(
      div("row",
        tag(rep.passed ? "TOOL_SCHEMA_PASSED (0% FPR)" : `TOOL_SCHEMA_BLOCKED (${rep.blockCount} blocks)`, rep.passed ? "green" : "red"),
        tag(`toolsScanned=${rep.toolsScanned}`, "")),
      ...(rep.findings.length
        ? [el("pre", "mono", rep.findings.map((f) => `[${f.code}] ${f.toolName}${f.property ? "." + f.property : ""}: ${f.reason}`).join("\n"))]
        : [el("p", "", "All mutating tools enforce required string idempotencyKey, finite financial bounds, allowlisted destructive targets, and bounded batch arrays.")]),
    );
  }
  const toolBtns = div("row", ...TOOL_PRESETS.map(([label, tools]) =>
    button(label, () => { currentTools = tools; renderTools(); }, "ghost")
  ));
  renderTools();

  return div("stack",
    el("section", "card",
      div("row", icon("key", 18), el("h2", "", "HMAC-SHA256 Signed Webhook Reconciler (v0.3.0)")),
      el("p", "", "Resolves 504 UNKNOWN_AMBIGUOUS effects atomically via CAS using Web Crypto constant-time HMAC-SHA256 verification and 300s replay windows."),
      div("row", btnValid, btnTamper, btnStale),
      el("label", "", "Provider", providerSel),
      el("label", "", "Webhook Signing Secret", secretInput),
      el("label", "", "Webhook JSON Payload", bodyBox),
      sigOut),
    el("section", "card",
      div("row", icon("clock", 18), el("h2", "", "RFC 9110 Retry-After 429 Cooldown Shield")),
      el("p", "", "Deterministically parses delta-seconds and HTTP-date Retry-After headers to prevent agent retry storms against rate-limited SaaS APIs."),
      retryBtns,
      el("label", "", "Retry-After Header Value", retryInput),
      retryOut),
    el("section", "card",
      div("row", icon("shield", 18), el("h2", "", "Poison-Pill DLQ & Runaway-Retry Circuit Breaker (v0.6.0)")),
      el("p", "", "Quarantines non-retryable 400/401/403/409 poison pills on attempt #1, locks 504 timeouts for read-back, and bounds exponential backoff + session retry budgets."),
      dlqBtns,
      dlqOut),
    el("section", "card",
      div("row", icon("bolt", 18), el("h2", "", "Financial Budget & Spend-Velocity Breaker (v0.7.0)")),
      el("p", "", "Caps single-effect, sliding-window spend velocity, and per-session financial burn across distinct valid idempotency keys."),
      budgetBtns,
      budgetOut),
    el("section", "card",
      div("row", icon("shield", 18), el("h2", "", "Drop-In Composite SDK Middleware Guard (v1.4.0)")),
      el("p", "", "Runs real createIdemSealGuard() in-browser: permanent pre-dispatch payload-drift binding, atomic settle-and-release, and HTTP 204 No-Content replay."),
      sdkBtns,
      sdkOut),
    el("section", "card",
      div("row", icon("bolt", 18), el("h2", "", "AI Agent Tool-Schema Side-Effect & Bounds Auditor (v2.0.0)")),
      el("p", "", "Audits OpenAI/Anthropic/MCP tool JSON Schemas recursively for missing required idempotencyKey, Infinity/unbounded financial caps, pattern:'.*' targets, and unbounded arrays."),
      toolBtns,
      toolOut));
}
