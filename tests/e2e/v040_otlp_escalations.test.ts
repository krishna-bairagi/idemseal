import { describe, expect, test } from "bun:test";
import {
  ChaosProviderWorld,
  IdemSealEngine,
  InMemoryLedgerStore,
  buildIdemSealOtlpTracePayload,
  formatEscalationSlackPayload,
  signEscalationWebhook,
  verifyEscalationWebhook,
} from "@idemseal/core";

describe("IdemSeal v0.4.0 — OpenTelemetry OTLP Journal Exporter & Signed Escalation Alerts", () => {
  test("exports 13-state side-effect journals to OTLP/HTTP JSON spans with ERROR status on 504 UNKNOWN_AMBIGUOUS", async () => {
    const store = new InMemoryLedgerStore();
    const world = new ChaosProviderWorld({ drop504AfterCommitOn: ["stripe.charges.create"] });
    const engine = new IdemSealEngine({ store, executor: world });

    const res = await engine.execute({
      scopeId: "agent-run-otlp",
      provider: "stripe",
      operation: "charges.create",
      args: { order_id: "ord_771", amount_cents: 4900, currency: "usd", customer_id: "cus_1" },
    });
    expect(res.state).toBe("UNKNOWN_AMBIGUOUS");
    const rec = store.getEffect(res.effectKey)!;

    const otlp = await buildIdemSealOtlpTracePayload([rec], {
      serviceName: "idemseal-prod",
      environment: "production",
    });
    const spans = otlp.resourceSpans[0]!.scopeSpans[0]!.spans;
    expect(spans.length).toBeGreaterThanOrEqual(2);
    expect(spans[0]!.name).toBe("idemseal.effect.stripe.charges.create");
    expect(spans[0]!.status.code).toBe(2);
    expect(spans[0]!.traceId).toMatch(/^[0-9a-f]{32}$/);
    expect(spans.some((s) => s.name === "idemseal.transition.UNKNOWN_AMBIGUOUS" && s.status.code === 2)).toBe(true);

    // Slack Block Kit & HMAC-SHA256 escalation webhook signing
    const slack = formatEscalationSlackPayload(rec, { studioUrl: "http://127.0.0.1:7551" });
    expect(String(slack.text)).toContain("504 AMBIGUOUS LOCK");
    const raw = JSON.stringify(slack);
    const nowSec = 1_766_880_000;
    const signed = await signEscalationWebhook(raw, "idem_alert_secret_99", nowSec);
    const ok = await verifyEscalationWebhook(
      raw,
      { "x-idemseal-timestamp": signed.timestamp, "x-idemseal-signature-256": signed.signatureHeader },
      "idem_alert_secret_99",
      { nowSec }
    );
    expect(ok.valid).toBe(true);

    const bad = await verifyEscalationWebhook(
      raw.replace("stripe.charges.create", "stripe.charges.creatX"),
      { "x-idemseal-timestamp": signed.timestamp, "x-idemseal-signature-256": signed.signatureHeader },
      "idem_alert_secret_99",
      { nowSec }
    );
    expect(bad.valid).toBe(false);
  });
});
