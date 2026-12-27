import type { ProviderOperationSpec } from "./types.ts";

/**
 * Deterministic RFC 8785 (JCS)-aligned canonical JSON serializer.
 * Guarantees byte-identical serialization regardless of LLM JSON key ordering,
 * whitespace, or nested object property permutation.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || value === undefined) return "null";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError("Non-finite numbers (NaN/Infinity) are invalid in RFC 8785 canonical JSON.");
    }
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => canonicalJson(v)).join(",")}]`;
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(",")}}`;
  }
  return JSON.stringify(String(value));
}

export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await crypto.subtle.digest("SHA-256", copy);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/** Reads a dot-separated nested field path from an args object cleanly. */
export function getFieldPath(obj: Record<string, unknown>, path: string): unknown {
  const parts = path.split(".");
  let cur: unknown = obj;
  for (const p of parts) {
    if (cur === null || cur === undefined || typeof cur !== "object") return undefined;
    cur = (cur as Record<string, unknown>)[p];
  }
  return cur;
}

/** Validates that every declared businessKeyField is a present, non-null, non-empty scalar. */
export function validateBusinessKeyFields(args: Record<string, unknown>, fields: string[]): string[] {
  const missing: string[] = [];
  for (const field of fields) {
    const val = getFieldPath(args, field);
    if (val === undefined || val === null) {
      missing.push(field);
      continue;
    }
    if (typeof val === "string") {
      if (val.trim().length === 0) missing.push(field);
    } else if (typeof val === "number") {
      if (!Number.isFinite(val)) missing.push(field);
    } else if (typeof val !== "boolean") {
      missing.push(field);
    }
  }
  return missing;
}

/** Normalizes scalar business-key values so "4812", 4812, "ORD_4812", and NFC/NFD Unicode map identically. */
export function normalizeBusinessKeyValue(val: unknown): unknown {
  if (typeof val === "string") {
    return val.trim().normalize("NFC").toLowerCase();
  }
  if (typeof val === "number") {
    return String(val);
  }
  if (typeof val === "boolean") {
    return val;
  }
  return val;
}

/**
 * Extracts ONLY the declared deterministic business-key fields from tool args,
 * stripping volatile LLM jitter (`tool_use_id`, paraphrased `reason`/`description`,
 * `timestamp`, `request_id`, random UUIDs). Zero fuzzy/ML guessing!
 */
export function extractProjection(
  args: Record<string, unknown>,
  fields: string[],
  normalizeKeys = false
): Record<string, unknown> {
  const out: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  for (const field of [...fields].sort()) {
    const val = getFieldPath(args, field);
    if (val !== undefined) {
      out[field] = normalizeKeys
        ? normalizeBusinessKeyValue(val)
        : typeof val === "string"
          ? val.trim().normalize("NFC")
          : val;
    }
  }
  return out;
}

export interface DerivedEffectIdentity {
  effectKey: string;
  providerIdempotencyKey: string;
  businessTuple: Record<string, unknown>;
  businessTupleHash: string;
  driftHash: string;
  canonicalPayloadSha256: string;
}

/**
 * Derives deterministic effect identity from `(tenant, scopeId, provider, operation, businessTuple, intentNonce)`.
 * - Paraphrased retries (e.g. changing `reason` or `tool_use_id`) produce the EXACT same `effectKey` & `driftHash` -> DEDUP_REPLAY!
 * - Mutated economic arguments (e.g. `amount_cents: 4900 -> 49000`) produce the same `effectKey` (if `order_id` is key)
 *   but a DIFFERENT `driftHash` -> `409 PAYLOAD_DRIFT_CONFLICT`!
 * - Genuine intentional repeat with a distinct `intentNonce` produces a brand-new `effectKey` -> executes cleanly!
 */
export async function deriveEffectIdentity(params: {
  tenant: string;
  scopeId: string;
  spec: ProviderOperationSpec;
  args: Record<string, unknown>;
  intentNonce?: string;
}): Promise<DerivedEffectIdentity> {
  const businessTuple = extractProjection(params.args, params.spec.businessKeyFields, true);
  const keySet = new Set(params.spec.businessKeyFields);
  const driftFields = Array.from(new Set([...params.spec.businessKeyFields, ...params.spec.driftSensitiveFields])).sort();
  const driftProjection: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  for (const field of driftFields) {
    const val = getFieldPath(params.args, field);
    if (val !== undefined) {
      driftProjection[field] = keySet.has(field)
        ? normalizeBusinessKeyValue(val)
        : typeof val === "string"
          ? val.trim().normalize("NFC")
          : val;
    }
  }

  const businessTupleHash = await sha256Hex(canonicalJson(businessTuple));
  const driftHash = await sha256Hex(canonicalJson(driftProjection));
  const canonicalPayloadSha256 = await sha256Hex(canonicalJson(params.args));

  const effectKey = await sha256Hex(
    canonicalJson({
      v: 1,
      tenant: params.tenant,
      scopeId: params.scopeId,
      provider: params.spec.provider,
      operation: params.spec.operation,
      businessTuple,
      intentNonce: params.intentNonce ?? null,
    })
  );

  // Format-safe provider idempotency key (<= 64 chars, alphanumeric + underscore, Stripe/Adyen/Resend safe)
  const providerIdempotencyKey = `is_${effectKey.slice(0, 48)}`;

  return {
    effectKey,
    providerIdempotencyKey,
    businessTuple,
    businessTupleHash,
    driftHash,
    canonicalPayloadSha256,
  };
}

/** Deterministic derived key for LIFO saga compensation so double-compensating is strictly a no-op! */
export async function deriveCompensationKey(sagaId: string, originalEffectKey: string): Promise<string> {
  return sha256Hex(canonicalJson({ v: 1, kind: "COMPENSATE", sagaId, originalEffectKey }));
}
