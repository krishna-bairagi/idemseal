import { describe, expect, test } from "bun:test";
import {
  hmacSha256Hex,
  IdemSealEngine,
  InMemoryLedgerStore,
  parseRetryAfterMs,
  verifyProviderWebhookSignature,
} from "@idemseal/core";
import { IdemSealHttpProxy, LiveHttpProviderExecutor } from "@idemseal/daemon";

describe("IdemSeal v0.3.0 — Cryptographic Webhook Reconciliation & RFC 9110 Retry-After Cooldown", () => {
  test("verifies authentic Stripe, GitHub & Linear HMAC-SHA256 webhooks and rejects forged or stale timestamps", async () => {
    const secret = "whsec_test_idemseal_v030_secret";
    const body = JSON.stringify({ id: "evt_101", type: "charge.succeeded", data: { object: { id: "ch_99" } } });
    const nowSec = Math.floor(Date.now() / 1000);
    const sig = await hmacSha256Hex(secret, `${nowSec}.${body}`);

    const okStripe = await verifyProviderWebhookSignature(
      "stripe",
      body,
      { "Stripe-Signature": `t=${nowSec},v1=${sig}` },
      secret
    );
    expect(okStripe.valid).toBe(true);

    // Forged signature MUST fail
    const badStripe = await verifyProviderWebhookSignature(
      "stripe",
      body,
      { "Stripe-Signature": `t=${nowSec},v1=${"0".repeat(64)}` },
      secret
    );
    expect(badStripe.valid).toBe(false);

    // Stale timestamp (> 300s) MUST fail replay window
    const oldTs = nowSec - 600;
    const oldSig = await hmacSha256Hex(secret, `${oldTs}.${body}`);
    const staleStripe = await verifyProviderWebhookSignature(
      "stripe",
      body,
      { "Stripe-Signature": `t=${oldTs},v1=${oldSig}` },
      secret
    );
    expect(staleStripe.valid).toBe(false);

    // GitHub X-Hub-Signature-256
    const ghSig = await hmacSha256Hex(secret, body);
    const okGh = await verifyProviderWebhookSignature(
      "github",
      body,
      { "X-Hub-Signature-256": `sha256=${ghSig}` },
      secret
    );
    expect(okGh.valid).toBe(true);

    // Linear-Signature
    const okLin = await verifyProviderWebhookSignature("linear", body, { "Linear-Signature": ghSig }, secret);
    expect(okLin.valid).toBe(true);

    // RFC 9110 Retry-After parser (delta-seconds & HTTP-date)
    expect(parseRetryAfterMs("12")).toBe(12_000);
    const futureDate = new Date(Date.now() + 15_000).toUTCString();
    const parsedDateMs = parseRetryAfterMs(futureDate);
    expect(parsedDateMs).not.toBeNull();
    expect(parsedDateMs!).toBeGreaterThanOrEqual(12_000);
    expect(parsedDateMs!).toBeLessThanOrEqual(16_000);
  });

  test("End-to-End Live TCP: 504 UNKNOWN_AMBIGUOUS charge reconciled by authentic signed Stripe webhook + 429 Retry-After cooldown shielding", async () => {
    let upstreamChargeCalls = 0;
    let upstreamMode: "504" | "429" | "200" = "504";

    const upstream = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(req) {
        const url = new URL(req.url);
        if (url.pathname === "/v1/charges" && req.method === "POST") {
          upstreamChargeCalls += 1;
          if (upstreamMode === "504") {
            return new Response("gateway timeout", { status: 504 });
          }
          if (upstreamMode === "429") {
            return new Response("rate limited", { status: 429, headers: { "Retry-After": "2" } });
          }
          return Response.json({ charge_id: "ch_live_ok", status: "succeeded" });
        }
        return new Response("not found", { status: 404 });
      },
    });

    const store = new InMemoryLedgerStore();
    const executor = new LiveHttpProviderExecutor(`http://127.0.0.1:${upstream.port}`);
    const engine = new IdemSealEngine({ store, executor });
    const stripeSecret = "whsec_live_e2e_secret";
    const proxy = new IdemSealHttpProxy(engine, {
      port: 0,
      store,
      webhookSecrets: { stripe: stripeSecret },
    });
    const { url: proxyUrl } = proxy.start();

    try {
      // 1. Charge hits 504 -> locked in UNKNOWN_AMBIGUOUS
      const r1 = await fetch(`${proxyUrl}/v1/charges`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-IdemSeal-Scope": "wh-scope" },
        body: JSON.stringify({ order_id: "ORD-WH-900", customer_id: "cus_1", amount_cents: 4500, currency: "usd" }),
      });
      expect(r1.status).toBe(504);
      const effectKey = r1.headers.get("x-idemseal-effect-key")!;
      expect(effectKey).toBeTruthy();
      expect(store.getEffect(effectKey)?.state).toBe("UNKNOWN_AMBIGUOUS");

      // 2. Forged webhook -> 401 rejected, state remains UNKNOWN_AMBIGUOUS
      const whPayload = JSON.stringify({
        id: "evt_stripe_900",
        type: "charge.succeeded",
        data: { object: { id: "ch_settled_900", metadata: { idemseal_effect_key: effectKey } } },
      });
      const forgedResp = await fetch(`${proxyUrl}/_idemseal/webhooks/stripe`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "Stripe-Signature": `t=${Math.floor(Date.now() / 1000)},v1=${"a".repeat(64)}` },
        body: whPayload,
      });
      expect(forgedResp.status).toBe(401);
      expect(store.getEffect(effectKey)?.state).toBe("UNKNOWN_AMBIGUOUS");

      // 3. Authentic signed Stripe webhook reconciles UNKNOWN_AMBIGUOUS -> RECONCILED_COMMITTED!
      const ts = Math.floor(Date.now() / 1000);
      const validSig = await hmacSha256Hex(stripeSecret, `${ts}.${whPayload}`);
      const okWh = await fetch(`${proxyUrl}/_idemseal/webhooks/stripe`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "Stripe-Signature": `t=${ts},v1=${validSig}` },
        body: whPayload,
      });
      expect(okWh.status).toBe(200);
      const okWhBody = (await okWh.json()) as { status: string };
      expect(okWhBody.status).toBe("RECONCILED_COMMITTED");
      expect(store.getEffect(effectKey)?.state).toBe("RECONCILED_COMMITTED");
      expect(store.getEffect(effectKey)?.providerRefId).toBe("ch_settled_900");

      // 4. Duplicate webhook delivery -> DEDUPLICATED_WEBHOOK (idempotent no-op)
      const dupWh = await fetch(`${proxyUrl}/_idemseal/webhooks/stripe`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "Stripe-Signature": `t=${ts},v1=${validSig}` },
        body: whPayload,
      });
      expect(dupWh.status).toBe(200);
      expect(((await dupWh.json()) as { status: string }).status).toBe("DEDUPLICATED_WEBHOOK");

      // 5. Retrying the original charge now replays RECONCILED_COMMITTED with ZERO upstream calls!
      const callsBeforeRetry = upstreamChargeCalls;
      const rRetry = await fetch(`${proxyUrl}/v1/charges`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-IdemSeal-Scope": "wh-scope" },
        body: JSON.stringify({ order_id: "ORD-WH-900", customer_id: "cus_1", amount_cents: 4500, currency: "usd" }),
      });
      expect(rRetry.status).toBe(200);
      expect(rRetry.headers.get("x-idemseal-status")).toBe("DEDUP_REPLAY");
      expect(upstreamChargeCalls).toBe(callsBeforeRetry);

      // 6. Upstream 429 with Retry-After activates proxy cooldown shield (blocks storming retries!)
      upstreamMode = "429";
      const r429 = await fetch(`${proxyUrl}/v1/charges`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-IdemSeal-Scope": "wh-scope" },
        body: JSON.stringify({ order_id: "ORD-RL-1", customer_id: "cus_2", amount_cents: 1200, currency: "usd" }),
      });
      expect(r429.status).toBe(429);
      const callsAfter429 = upstreamChargeCalls;

      // Immediate second call is shielded locally by COOLDOWN_ACTIVE without hitting upstream!
      const rShield = await fetch(`${proxyUrl}/v1/charges`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-IdemSeal-Scope": "wh-scope" },
        body: JSON.stringify({ order_id: "ORD-RL-2", customer_id: "cus_3", amount_cents: 1500, currency: "usd" }),
      });
      expect(rShield.status).toBe(429);
      expect(rShield.headers.get("x-idemseal-status")).toBe("COOLDOWN_ACTIVE");
      expect(upstreamChargeCalls).toBe(callsAfter429);
    } finally {
      proxy.stop();
      upstream.stop(true);
    }
  });
});
