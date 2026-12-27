/**
 * IdemSeal v0.4.0 — OpenTelemetry OTLP/HTTP JSON Side-Effect Journal Exporter
 * & Signed Slack/Webhook WYSIWYS Approval / 504 Escalation Formatter.
 *
 * Pure zero-dependency TypeScript (Web Crypto) — runs identically in Bun, Node, and Browser!
 */

import type { EffectRecord } from "./types.ts";
import { hmacSha256Hex, timingSafeEqualStr } from "./webhook-reconciler.ts";

export interface IdemOtlpKeyValue {
  key: string;
  value: { stringValue?: string; intValue?: string; boolValue?: boolean };
}

export interface IdemOtlpSpan {
  traceId: string;
  spanId: string;
  parentSpanId?: string;
  name: string;
  kind: number;
  startTimeUnixNano: string;
  endTimeUnixNano: string;
  attributes: IdemOtlpKeyValue[];
  status: { code: 0 | 1 | 2; message?: string };
}

export interface IdemOtlpExportRequest {
  resourceSpans: Array<{
    resource: { attributes: IdemOtlpKeyValue[] };
    scopeSpans: Array<{
      scope: { name: string; version: string };
      spans: IdemOtlpSpan[];
    }>;
  }>;
}

const enc = new TextEncoder();

async function sha256Hex(input: string): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-256", enc.encode(input));
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

const kvStr = (key: string, v: string): IdemOtlpKeyValue => ({ key, value: { stringValue: v } });
const kvInt = (key: string, v: number): IdemOtlpKeyValue => ({ key, value: { intValue: String(Math.trunc(v)) } });

const ERROR_STATES = new Set(["UNKNOWN_AMBIGUOUS", "FAILED_TERMINAL", "ESCALATED"]);

/**
 * Convert IdemSeal side-effect records & their 13-state journals into an
 * OpenTelemetry OTLP/HTTP JSON `ExportTraceServiceRequest`.
 */
export async function buildIdemSealOtlpTracePayload(
  effects: EffectRecord[],
  opts: { serviceName?: string; environment?: string } = {}
): Promise<IdemOtlpExportRequest> {
  const spans: IdemOtlpSpan[] = [];
  for (const eff of effects) {
    const traceSeed = eff.sagaId ? `idemseal.saga:${eff.sagaId}` : `idemseal.effect:${eff.effectKey}`;
    const traceId = (await sha256Hex(traceSeed)).slice(0, 32);
    const rootSpanId = (await sha256Hex(`idemseal.root:${eff.effectKey}`)).slice(0, 16);
    const startMs = Number.isFinite(Date.parse(eff.createdAt)) ? Date.parse(eff.createdAt) : Date.now();
    const endMs = Math.max(startMs + 1, Number.isFinite(Date.parse(eff.updatedAt)) ? Date.parse(eff.updatedAt) : startMs + 1);

    spans.push({
      traceId,
      spanId: rootSpanId,
      name: `idemseal.effect.${eff.provider}.${eff.operation}`,
      kind: 3, // CLIENT
      startTimeUnixNano: (BigInt(startMs) * 1_000_000n).toString(),
      endTimeUnixNano: (BigInt(endMs) * 1_000_000n).toString(),
      attributes: [
        kvStr("idemseal.effect.key", eff.effectKey),
        kvStr("idemseal.effect.state", eff.state),
        kvStr("idemseal.provider", eff.provider),
        kvStr("idemseal.operation", eff.operation),
        kvStr("idemseal.tenant", eff.tenant),
        kvStr("idemseal.scope_id", eff.scopeId),
        kvInt("idemseal.lease_epoch", eff.leaseEpoch),
        kvStr("idemseal.drift_hash", eff.driftHash),
        ...(eff.sagaId ? [kvStr("idemseal.saga.id", eff.sagaId)] : []),
        ...(eff.providerRefId ? [kvStr("idemseal.provider_ref_id", eff.providerRefId)] : []),
      ],
      status: ERROR_STATES.has(eff.state)
        ? { code: 2, message: eff.errorMessage ?? `Effect in ${eff.state}` }
        : { code: 1 },
    });

    for (const ev of eff.journal) {
      const evSpanId = (await sha256Hex(`idemseal.j:${eff.effectKey}:${ev.seq}`)).slice(0, 16);
      const evMs = Number.isFinite(Date.parse(ev.timestamp)) ? Date.parse(ev.timestamp) : startMs;
      spans.push({
        traceId,
        spanId: evSpanId,
        parentSpanId: rootSpanId,
        name: `idemseal.transition.${ev.toState}`,
        kind: 1,
        startTimeUnixNano: (BigInt(evMs) * 1_000_000n).toString(),
        endTimeUnixNano: (BigInt(evMs + 1) * 1_000_000n).toString(),
        attributes: [
          kvStr("idemseal.effect.key", eff.effectKey),
          kvInt("idemseal.journal.seq", ev.seq),
          kvStr("idemseal.transition.from", ev.fromState ?? "INIT"),
          kvStr("idemseal.transition.to", ev.toState),
          kvInt("idemseal.lease_epoch", ev.leaseEpoch),
          kvStr("idemseal.detail", ev.detail),
        ],
        status: ERROR_STATES.has(ev.toState) ? { code: 2, message: ev.detail } : { code: 1 },
      });
    }
  }

  return {
    resourceSpans: [
      {
        resource: {
          attributes: [
            kvStr("service.name", opts.serviceName ?? "idemseal-proxy"),
            kvStr("service.version", "0.4.0"),
            kvStr("telemetry.sdk.name", "idemseal"),
            ...(opts.environment ? [kvStr("deployment.environment", opts.environment)] : []),
          ],
        },
        scopeSpans: [
          {
            scope: { name: "@idemseal/core", version: "0.4.0" },
            spans,
          },
        ],
      },
    ],
  };
}

/** Format an IdemSeal 504 escalation or WYSIWYS approval hold into Slack Block Kit JSON. */
export function formatEscalationSlackPayload(
  effect: EffectRecord,
  opts: { studioUrl?: string; reason?: string } = {}
): Record<string, unknown> {
  const headline =
    effect.state === "UNKNOWN_AMBIGUOUS"
      ? "504 AMBIGUOUS LOCK — RECONCILIATION REQUIRED"
      : effect.state === "ESCALATED"
        ? "ESCALATED SIDE-EFFECT — OPERATOR ACTION REQUIRED"
        : `IDEMSEAL EFFECT ${effect.state}`;
  return {
    text: `[IdemSeal] ${headline}: ${effect.provider}.${effect.operation} (${effect.effectKey})`,
    blocks: [
      {
        type: "header",
        text: { type: "plain_text", text: `IdemSeal · ${headline}`, emoji: false },
      },
      {
        type: "section",
        fields: [
          { type: "mrkdwn", text: `*Provider / Op:*\n\`${effect.provider}.${effect.operation}\`` },
          { type: "mrkdwn", text: `*State:*\n\`${effect.state}\` (epoch ${effect.leaseEpoch})` },
          { type: "mrkdwn", text: `*Effect Key:*\n\`${effect.effectKey}\`` },
          { type: "mrkdwn", text: `*Scope / Tenant:*\n\`${effect.tenant}/${effect.scopeId}\`` },
        ],
      },
      ...(opts.reason || effect.errorMessage
        ? [{ type: "section", text: { type: "mrkdwn", text: `*Detail:*\n${opts.reason ?? effect.errorMessage}` } }]
        : []),
      {
        type: "context",
        elements: [
          {
            type: "mrkdwn",
            text: `Drift Hash \`${effect.driftHash.slice(0, 16)}…\`${opts.studioUrl ? ` · Studio: ${opts.studioUrl}` : ""}`,
          },
        ],
      },
    ],
  };
}

export async function signEscalationWebhook(
  rawBody: string,
  secret: string,
  timestampSec = Math.floor(Date.now() / 1000)
): Promise<{ timestamp: string; signatureHeader: string }> {
  const mac = await hmacSha256Hex(secret, `${timestampSec}.${rawBody}`);
  return { timestamp: String(timestampSec), signatureHeader: `sha256=${mac}` };
}

export async function verifyEscalationWebhook(
  rawBody: string,
  headers: Record<string, string | undefined>,
  secret: string,
  opts: { nowSec?: number; toleranceSec?: number } = {}
): Promise<{ valid: boolean; reason: string }> {
  if (!secret.trim()) return { valid: false, reason: "Missing signing secret." };
  const tsRaw = headers["x-idemseal-timestamp"] ?? headers["X-IdemSeal-Timestamp"];
  const sigRaw = headers["x-idemseal-signature-256"] ?? headers["X-IdemSeal-Signature-256"];
  if (!tsRaw || !/^\d+$/.test(tsRaw.trim())) return { valid: false, reason: "Missing or invalid timestamp header." };
  if (!sigRaw || !/^sha256=[0-9a-f]{64}$/i.test(sigRaw.trim())) return { valid: false, reason: "Malformed signature header." };
  const ts = Number(tsRaw.trim());
  const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);
  const tol = opts.toleranceSec ?? 300;
  if (Math.abs(nowSec - ts) > tol) return { valid: false, reason: "Webhook timestamp outside replay window." };
  const expected = await signEscalationWebhook(rawBody, secret, ts);
  return timingSafeEqualStr(sigRaw.trim().toLowerCase(), expected.signatureHeader.toLowerCase())
    ? { valid: true, reason: "Verified IdemSeal escalation webhook." }
    : { valid: false, reason: "Invalid HMAC-SHA256 digest." };
}
