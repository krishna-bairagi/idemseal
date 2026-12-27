import { canonicalJson, sha256Hex } from "./canonical.ts";
import type { SettlementReceiptPayload, SignedSettlementReceipt } from "./types.ts";

const RECEIPT_DOMAIN_PREFIX = "idemseal.receipt.v1:";

export interface Ed25519KeyPairHex {
  publicKeyHex: string;
  privateKeyPkcs8Hex: string;
  fingerprint: string;
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function hexToBytes(hex: string): Uint8Array {
  if (!/^[0-9a-fA-F]*$/.test(hex) || hex.length % 2 !== 0) {
    throw new Error("Invalid hex string.");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function domainTaggedReceiptBytes(payload: SettlementReceiptPayload): Uint8Array {
  return new TextEncoder().encode(RECEIPT_DOMAIN_PREFIX + canonicalJson(payload));
}

export async function generateReceiptKeyPair(): Promise<Ed25519KeyPairHex> {
  const kp = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
  const rawPub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
  const pkcs8Priv = new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey));
  return {
    publicKeyHex: bytesToHex(rawPub),
    privateKeyPkcs8Hex: bytesToHex(pkcs8Priv),
    fingerprint: await sha256Hex(rawPub),
  };
}

export async function signSettlementReceipt(
  payload: SettlementReceiptPayload,
  keyPair: Ed25519KeyPairHex
): Promise<SignedSettlementReceipt> {
  const payloadBytes = new TextEncoder().encode(canonicalJson(payload));
  const payloadSha256 = await sha256Hex(payloadBytes);
  const sigInput = domainTaggedReceiptBytes(payload);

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

export async function verifySettlementReceipt(
  receipt: SignedSettlementReceipt,
  opts: { pinnedPublicKeyHex?: string; pinnedFingerprint?: string; expectedPrevReceiptHash?: string } = {}
): Promise<{ valid: boolean; errors: string[]; computedPayloadSha256: string; computedFingerprint: string }> {
  const errors: string[] = [];
  const payloadBytes = new TextEncoder().encode(canonicalJson(receipt.payload));
  const computedPayloadSha256 = await sha256Hex(payloadBytes);
  let computedFingerprint = "";

  if (computedPayloadSha256 !== receipt.payloadSha256) {
    errors.push(`Payload SHA-256 mismatch (expected ${receipt.payloadSha256}, computed ${computedPayloadSha256}).`);
  }

  try {
    const pubBytes = hexToBytes(receipt.publicKeyHex);
    if (pubBytes.length !== 32) {
      errors.push(`Invalid Ed25519 public key length (${pubBytes.length}).`);
    } else {
      computedFingerprint = await sha256Hex(pubBytes);
      if (computedFingerprint !== receipt.keyFingerprint) {
        errors.push("Public key fingerprint mismatch.");
      }
      if (opts.pinnedPublicKeyHex && opts.pinnedPublicKeyHex.toLowerCase() !== receipt.publicKeyHex.toLowerCase()) {
        errors.push("Pinned public key mismatch.");
      }
      if (opts.pinnedFingerprint) {
        if (!/^[0-9a-f]{64}$/i.test(opts.pinnedFingerprint)) {
          errors.push("Pinned fingerprint must be an exact 64-character SHA-256 hex digest.");
        } else if (opts.pinnedFingerprint.toLowerCase() !== computedFingerprint.toLowerCase()) {
          errors.push("Pinned fingerprint mismatch.");
        }
      }

      const pubCopy = new Uint8Array(pubBytes.byteLength);
      pubCopy.set(pubBytes);
      const pubKey = await crypto.subtle.importKey("raw", pubCopy, { name: "Ed25519" }, false, ["verify"]);
      const sigBytes = hexToBytes(receipt.signatureHex);
      const sigCopy = new Uint8Array(sigBytes.byteLength);
      sigCopy.set(sigBytes);
      const sigInput = domainTaggedReceiptBytes(receipt.payload);
      const dataCopy = new Uint8Array(sigInput.byteLength);
      dataCopy.set(sigInput);
      const ok = await crypto.subtle.verify({ name: "Ed25519" }, pubKey, sigCopy, dataCopy);
      if (!ok) errors.push("Ed25519 signature verification failed.");
    }
  } catch (err) {
    errors.push(`Cryptographic verification error: ${(err as Error).message}`);
  }

  if (opts.expectedPrevReceiptHash && receipt.payload.prevReceiptHash !== opts.expectedPrevReceiptHash) {
    errors.push(`Hash-chain broken (expected prev=${opts.expectedPrevReceiptHash}, got ${receipt.payload.prevReceiptHash}).`);
  }

  return { valid: errors.length === 0, errors, computedPayloadSha256, computedFingerprint };
}

/**
 * Verifies an ordered receipt chain (oldest -> newest) for unbroken hash linkage
 * starting from `expectedGenesis` (default `"GENESIS"`) AND cryptographic signature integrity.
 */
export async function verifyReceiptChain(
  receipts: SignedSettlementReceipt[],
  opts: { pinnedPublicKeyHex?: string; pinnedFingerprint?: string; expectedGenesis?: string } = {}
): Promise<{ valid: boolean; checkedCount: number; errors: string[] }> {
  const errors: string[] = [];
  let expectedPrev = opts.expectedGenesis ?? "GENESIS";
  for (let i = 0; i < receipts.length; i++) {
    const r = receipts[i]!;
    const res = await verifySettlementReceipt(r, {
      pinnedPublicKeyHex: opts.pinnedPublicKeyHex,
      pinnedFingerprint: opts.pinnedFingerprint,
      expectedPrevReceiptHash: expectedPrev,
    });
    if (!res.valid) {
      errors.push(`Receipt[${i}] (${r.payload.receiptId}): ${res.errors.join("; ")}`);
    }
    expectedPrev = res.computedPayloadSha256;
  }
  return { valid: errors.length === 0, checkedCount: receipts.length, errors };
}
