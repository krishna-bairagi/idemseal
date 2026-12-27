/**
 * Cryptographic Webhook Reconciliation & RFC 9110 Retry-After Cooldown Engine.
 *
 * Pure Web Crypto (zero runtime dependencies) — runs identically in Bun, Node 22/24, and Browser!
 *   - Verifies Stripe (`Stripe-Signature: t=...,v1=...`), GitHub (`X-Hub-Signature-256`),
 *     and Linear / Generic (`Linear-Signature` / `X-IdemSeal-Webhook-Signature`) HMAC-SHA256 webhooks
 *     with constant-time comparison and strict timestamp replay windows.
 *   - Reconciles `UNKNOWN_AMBIGUOUS` (504-after-commit) ledger effects atomically via `compareAndSwapEffect`
 *     so asynchronous provider settlement webhooks resolve ambiguous states without blind retries.
 *   - Deduplicates repeated webhook deliveries by `(provider, eventId)`.
 */

import type { EffectRecord, LedgerStore } from "./types.ts";

export type WebhookProviderKind = "stripe" | "github" | "linear" | "generic";

export interface WebhookSignatureResult {
  valid: boolean;
  provider: WebhookProviderKind;
  timestampSec?: number;
  reason: string;
}

export interface WebhookReconcileInput {
  provider: WebhookProviderKind;
  eventId: string;
  effectKey: string;
  outcome: "COMMITTED" | "FAILED_RETRYABLE";
  providerRefId?: string;
  result?: Record<string, unknown>;
}

export interface WebhookReconcileResult {
  status:
    | "RECONCILED_COMMITTED"
    | "RECONCILED_FAILED_RETRYABLE"
    | "DEDUPLICATED_WEBHOOK"
    | "EFFECT_NOT_FOUND"
    | "ALREADY_TERMINAL"
    | "CAS_CONFLICT";
  effectKey: string;
  eventId: string;
  effect?: EffectRecord;
  message: string;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/** Constant-time ASCII/hex equality check to prevent HMAC timing side channels. */
export function timingSafeEqualStr(a: string, b: string): boolean {
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  if (ab.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ab.length; i++) {
    diff |= ab[i]! ^ bb[i]!;
  }
  return diff === 0;
}

export async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(message));
  return bytesToHex(new Uint8Array(sig));
}

function getHeaderCaseInsensitive(headers: Record<string, string | undefined>, name: string): string | undefined {
  const want = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === want && typeof v === "string" && v.trim().length > 0) {
      return v.trim();
    }
  }
  return undefined;
}

/**
 * Verify authentic provider HMAC-SHA256 webhook signatures with replay-window enforcement.
 */
export async function verifyProviderWebhookSignature(
  provider: WebhookProviderKind,
  rawBody: string,
  headers: Record<string, string | undefined>,
  secret: string,
  options?: { nowMs?: number; toleranceSec?: number }
): Promise<WebhookSignatureResult> {
  if (!secret || !secret.trim()) {
    return { valid: false, provider, reason: "Missing webhook signing secret (fail-closed)." };
  }
  const nowSec = Math.floor((options?.nowMs ?? Date.now()) / 1000);
  const toleranceSec = options?.toleranceSec ?? 300;

  if (provider === "stripe") {
    const sigHeader = getHeaderCaseInsensitive(headers, "stripe-signature");
    if (!sigHeader) {
      return { valid: false, provider, reason: "Missing Stripe-Signature header." };
    }
    let timestampSec: number | undefined;
    const v1Sigs: string[] = [];
    for (const part of sigHeader.split(",")) {
      const [k, ...rest] = part.trim().split("=");
      const val = rest.join("=").trim();
      if (k === "t" && /^\d+$/.test(val)) {
        timestampSec = Number(val);
      } else if (k === "v1" && /^[0-9a-f]{64}$/i.test(val)) {
        v1Sigs.push(val.toLowerCase());
      }
    }
    if (timestampSec === undefined || v1Sigs.length === 0) {
      return { valid: false, provider, reason: "Malformed Stripe-Signature header (requires numeric t and 64-hex v1)." };
    }
    const skew = Math.abs(nowSec - timestampSec);
    if (skew > toleranceSec) {
      return {
        valid: false,
        provider,
        timestampSec,
        reason: `Stripe webhook timestamp outside replay window (skew=${skew}s > tolerance=${toleranceSec}s).`,
      };
    }
    const expected = await hmacSha256Hex(secret, `${timestampSec}.${rawBody}`);
    const matched = v1Sigs.some((cand) => timingSafeEqualStr(cand, expected));
    return matched
      ? { valid: true, provider, timestampSec, reason: "Verified authentic Stripe HMAC-SHA256 v1 signature." }
      : { valid: false, provider, timestampSec, reason: "Invalid Stripe-Signature v1 HMAC digest." };
  }

  if (provider === "github") {
    const sigHeader = getHeaderCaseInsensitive(headers, "x-hub-signature-256");
    if (!sigHeader || !/^sha256=[0-9a-f]{64}$/i.test(sigHeader)) {
      return { valid: false, provider, reason: "Missing or malformed X-Hub-Signature-256 header." };
    }
    const got = sigHeader.slice(7).toLowerCase();
    const expected = await hmacSha256Hex(secret, rawBody);
    return timingSafeEqualStr(got, expected)
      ? { valid: true, provider, reason: "Verified authentic GitHub X-Hub-Signature-256 signature." }
      : { valid: false, provider, reason: "Invalid GitHub X-Hub-Signature-256 HMAC digest." };
  }

  // linear or generic HMAC-SHA256
  const sigHeader =
    getHeaderCaseInsensitive(headers, "linear-signature") ??
    getHeaderCaseInsensitive(headers, "x-idemseal-webhook-signature");
  if (!sigHeader) {
    return { valid: false, provider, reason: "Missing webhook HMAC signature header." };
  }
  const normalized = sigHeader.toLowerCase().startsWith("sha256=") ? sigHeader.slice(7).toLowerCase() : sigHeader.toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(normalized)) {
    return { valid: false, provider, reason: "Malformed 64-hex HMAC-SHA256 webhook signature." };
  }
  const expected = await hmacSha256Hex(secret, rawBody);
  return timingSafeEqualStr(normalized, expected)
    ? { valid: true, provider, reason: `Verified authentic ${provider} HMAC-SHA256 signature.` }
    : { valid: false, provider, reason: `Invalid ${provider} HMAC-SHA256 webhook signature.` };
}

/**
 * Parse RFC 9110 `Retry-After` header (delta-seconds or HTTP-date) into bounded milliseconds.
 */
export function parseRetryAfterMs(
  headerValue: string | null | undefined,
  options?: { nowMs?: number; maxCooldownMs?: number }
): number | null {
  if (!headerValue) return null;
  const trimmed = headerValue.trim();
  if (!trimmed) return null;
  const maxMs = options?.maxCooldownMs ?? 300_000;
  if (/^\d+$/.test(trimmed)) {
    return Math.min(maxMs, Math.max(0, Number(trimmed) * 1000));
  }
  const parsedDate = Date.parse(trimmed);
  if (!Number.isNaN(parsedDate)) {
    const nowMs = options?.nowMs ?? Date.now();
    return Math.min(maxMs, Math.max(0, parsedDate - nowMs));
  }
  return null;
}

/**
 * Deterministic Webhook-to-Effect Reconciler with replay deduplication and CAS fencing.
 */
export class WebhookReconciler {
  private readonly seenWebhookIds = new Set<string>();

  constructor(private readonly store: LedgerStore) {}

  reconcile(input: WebhookReconcileInput): WebhookReconcileResult {
    const dedupKey = `${input.provider}:${input.eventId}`;
    if (this.seenWebhookIds.has(dedupKey)) {
      return {
        status: "DEDUPLICATED_WEBHOOK",
        effectKey: input.effectKey,
        eventId: input.eventId,
        effect: this.store.getEffect(input.effectKey) ?? undefined,
        message: `Webhook event ${dedupKey} already processed (idempotent no-op).`,
      };
    }

    const cur = this.store.getEffect(input.effectKey);
    if (!cur) {
      return {
        status: "EFFECT_NOT_FOUND",
        effectKey: input.effectKey,
        eventId: input.eventId,
        message: `No ledger effect found for effectKey=${input.effectKey}.`,
      };
    }

    if (cur.state !== "UNKNOWN_AMBIGUOUS") {
      this.seenWebhookIds.add(dedupKey);
      return {
        status: "ALREADY_TERMINAL",
        effectKey: input.effectKey,
        eventId: input.eventId,
        effect: cur,
        message: `Effect ${input.effectKey} is already in state ${cur.state} (webhook recorded without mutation).`,
      };
    }

    const nowIso = new Date().toISOString();
    const nextState = input.outcome === "COMMITTED" ? "RECONCILED_COMMITTED" : "FAILED_RETRYABLE";
    const next: EffectRecord = {
      ...cur,
      state: nextState,
      leaseEpoch: cur.leaseEpoch + 1,
      providerRefId: input.providerRefId ?? cur.providerRefId,
      result: input.result ?? cur.result,
      errorMessage:
        input.outcome === "COMMITTED"
          ? null
          : `Provider webhook ${dedupKey} confirmed failure (retryable).`,
      updatedAt: nowIso,
      journal: [
        ...cur.journal,
        {
          seq: cur.journal.length + 1,
          timestamp: nowIso,
          fromState: cur.state,
          toState: nextState,
          leaseEpoch: cur.leaseEpoch + 1,
          detail: `Authenticated ${input.provider} webhook ${input.eventId} reconciled effect -> ${nextState}`,
        },
      ],
    };

    const swapped = this.store.compareAndSwapEffect(cur.effectKey, cur.leaseEpoch, next);
    if (!swapped) {
      return {
        status: "CAS_CONFLICT",
        effectKey: input.effectKey,
        eventId: input.eventId,
        message: `CAS lease_epoch conflict reconciling ${input.effectKey} via webhook ${dedupKey}.`,
      };
    }

    this.seenWebhookIds.add(dedupKey);
    return {
      status: input.outcome === "COMMITTED" ? "RECONCILED_COMMITTED" : "RECONCILED_FAILED_RETRYABLE",
      effectKey: input.effectKey,
      eventId: input.eventId,
      effect: next,
      message: `Webhook ${dedupKey} reconciled ${input.effectKey} from UNKNOWN_AMBIGUOUS -> ${nextState}.`,
    };
  }
}
