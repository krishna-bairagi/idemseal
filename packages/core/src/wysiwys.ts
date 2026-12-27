import { canonicalJson, sha256Hex } from "./canonical.ts";
import type { SignedWysiwysApproval, WysiwysApprovalPayload } from "./types.ts";
import { bytesToHex, hexToBytes, type Ed25519KeyPairHex } from "./receipts.ts";

const APPROVAL_DOMAIN_PREFIX = "idemseal.approval.v1:";
const MAX_CLOCK_SKEW_MS = 60_000;
const MAX_APPROVAL_TTL_MS = 15 * 60_000;

function domainTaggedApprovalBytes(payload: WysiwysApprovalPayload): Uint8Array {
  return new TextEncoder().encode(APPROVAL_DOMAIN_PREFIX + canonicalJson(payload));
}

/**
 * Cryptographic WYSIWYS ("What You See Is What Runs") Approval Binding:
 * Signs domain-separated `idemseal.approval.v1:<JCS(payload)>` with Web Crypto Ed25519
 * so an agent/prompt-injection CANNOT mutate arguments ($40 -> $4,000),
 * cross-replay receipt signatures, reuse a one-time approval, forge far-future TTLs,
 * or execute against a drifted/omitted precondition ETag!
 */
export async function signWysiwysApproval(
  payload: WysiwysApprovalPayload,
  keyPair: Ed25519KeyPairHex
): Promise<SignedWysiwysApproval> {
  const payloadBytes = new TextEncoder().encode(canonicalJson(payload));
  const payloadSha256 = await sha256Hex(payloadBytes);
  const sigInput = domainTaggedApprovalBytes(payload);

  const privBytes = hexToBytes(keyPair.privateKeyPkcs8Hex);
  const privCopy = new Uint8Array(privBytes.byteLength);
  privCopy.set(privBytes);
  const privKey = await crypto.subtle.importKey("pkcs8", privCopy, { name: "Ed25519" }, false, ["sign"]);

  const dataCopy = new Uint8Array(sigInput.byteLength);
  dataCopy.set(sigInput);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, privKey, dataCopy));

  return {
    payload,
    payloadSha256,
    publicKeyHex: keyPair.publicKeyHex,
    keyFingerprint: keyPair.fingerprint,
    signatureHex: bytesToHex(sig),
  };
}

export interface VerifyApprovalOptions {
  expectedEffectKey: string;
  expectedCanonicalPayloadSha256: string;
  currentPreconditionEtag?: string | null;
  pinnedApproverFingerprint?: string;
  nowMs?: number;
}

export async function verifyWysiwysApproval(
  approval: SignedWysiwysApproval,
  opts: VerifyApprovalOptions
): Promise<{ valid: boolean; errors: string[] }> {
  const errors: string[] = [];
  const payloadBytes = new TextEncoder().encode(canonicalJson(approval.payload));
  const computedSha = await sha256Hex(payloadBytes);

  if (computedSha !== approval.payloadSha256) {
    errors.push("Approval payload SHA-256 mismatch (tampered).");
  }
  if (approval.payload.effectKey !== opts.expectedEffectKey) {
    errors.push(
      `Effect key mismatch: approval bound to ${approval.payload.effectKey.slice(0, 12)}, attempted ${opts.expectedEffectKey.slice(0, 12)}.`
    );
  }
  if (approval.payload.canonicalPayloadSha256 !== opts.expectedCanonicalPayloadSha256) {
    errors.push(
      `WYSIWYS_BAIT_AND_SWITCH: Attempted arguments differ from approved payload digest (${approval.payload.canonicalPayloadSha256.slice(0, 12)} != ${opts.expectedCanonicalPayloadSha256.slice(0, 12)}).`
    );
  }
  if (
    approval.payload.preconditionEtag &&
    approval.payload.preconditionEtag !== opts.currentPreconditionEtag
  ) {
    errors.push(
      `PRECONDITION_ETAG_DRIFT: Resource changed or precondition ETag omitted since approval (${approval.payload.preconditionEtag} -> ${opts.currentPreconditionEtag ?? "missing"}).`
    );
  }

  const now = opts.nowMs ?? Date.now();
  const issuedMs = Date.parse(approval.payload.issuedAt);
  const expiresMs = Date.parse(approval.payload.expiresAt);
  if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs)) {
    errors.push("Approval issuedAt/expiresAt must be valid ISO-8601 timestamps.");
  } else {
    if (issuedMs > now + MAX_CLOCK_SKEW_MS) {
      errors.push(`Approval issuedAt (${approval.payload.issuedAt}) is in the future beyond clock skew.`);
    }
    if (expiresMs <= issuedMs) {
      errors.push("Approval expiresAt must be after issuedAt.");
    }
    if (expiresMs - issuedMs > MAX_APPROVAL_TTL_MS) {
      errors.push(`Approval TTL exceeds maximum allowed window (${MAX_APPROVAL_TTL_MS / 60_000} minutes).`);
    }
    if (now > expiresMs) {
      errors.push(`Approval token expired at ${approval.payload.expiresAt}.`);
    }
  }

  try {
    const pubBytes = hexToBytes(approval.publicKeyHex);
    const computedFp = await sha256Hex(pubBytes);
    if (computedFp !== approval.keyFingerprint) {
      errors.push("Approver key fingerprint mismatch.");
    }
    if (opts.pinnedApproverFingerprint) {
      if (!/^[0-9a-f]{64}$/i.test(opts.pinnedApproverFingerprint)) {
        errors.push("Pinned approver fingerprint must be an exact 64-hex SHA-256 digest.");
      } else if (opts.pinnedApproverFingerprint.toLowerCase() !== computedFp.toLowerCase()) {
        errors.push("Untrusted approver key: does not match pinned approver fingerprint.");
      }
    }

    const pubCopy = new Uint8Array(pubBytes.byteLength);
    pubCopy.set(pubBytes);
    const key = await crypto.subtle.importKey("raw", pubCopy, { name: "Ed25519" }, false, ["verify"]);
    const sigBytes = hexToBytes(approval.signatureHex);
    const sigCopy = new Uint8Array(sigBytes.byteLength);
    sigCopy.set(sigBytes);
    const sigInput = domainTaggedApprovalBytes(approval.payload);
    const dataCopy = new Uint8Array(sigInput.byteLength);
    dataCopy.set(sigInput);
    const sigOk = await crypto.subtle.verify({ name: "Ed25519" }, key, sigCopy, dataCopy);
    if (!sigOk) {
      errors.push("Ed25519 approval signature verification failed.");
    }
  } catch (err) {
    errors.push(`Approval crypto verification failed: ${(err as Error).message}`);
  }

  return { valid: errors.length === 0, errors };
}
