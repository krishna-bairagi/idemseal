import { canonicalJson, sha256Hex } from "./canonical.ts";
import { hexToBytes, verifySettlementReceipt } from "./receipts.ts";
import type { SignedSettlementReceipt } from "./types.ts";

export interface ExternalSignedArtifact {
  payload: Record<string, unknown>;
  payloadSha256: string;
  publicKeyHex: string;
  keyFingerprint: string;
  signatureHex: string;
}

export interface QuartetProofBundle {
  schemaVersion: "quartet.proof.v1";
  shroudkey?: ExternalSignedArtifact;
  alibilock?: ExternalSignedArtifact;
  rowlatch?: ExternalSignedArtifact;
  idemseal: SignedSettlementReceipt;
}

export interface QuartetVerifyPins {
  shroudkeyFingerprint?: string;
  alibilockFingerprint?: string;
  rowlatchFingerprint?: string;
  idemsealFingerprint: string;
}

export interface QuartetPlaneResult {
  plane: "shroudkey" | "alibilock" | "rowlatch" | "idemseal";
  present: boolean;
  valid: boolean;
  payloadSha256: string | null;
  fingerprint: string | null;
  linkedInIdemSeal: boolean;
  errors: string[];
}

export interface QuartetVerificationReport {
  valid: boolean;
  verifiedPlanesCount: number;
  planes: QuartetPlaneResult[];
  errors: string[];
}

async function verifyGenericEd25519Artifact(
  artifact: ExternalSignedArtifact,
  pinnedFingerprint: string | undefined,
  domainPrefix?: string
): Promise<{ valid: boolean; payloadSha256: string; fingerprint: string; errors: string[] }> {
  const errors: string[] = [];
  const payloadBytes = new TextEncoder().encode(canonicalJson(artifact.payload));
  const computedSha = await sha256Hex(payloadBytes);
  let computedFp = "";

  if (computedSha !== artifact.payloadSha256) {
    errors.push(`Payload SHA-256 mismatch (${artifact.payloadSha256} != ${computedSha}).`);
  }
  if (!pinnedFingerprint || !/^[0-9a-f]{64}$/i.test(pinnedFingerprint)) {
    errors.push("Missing or invalid 64-hex pinned fingerprint (fail-closed).");
  }

  try {
    const pubBytes = hexToBytes(artifact.publicKeyHex);
    if (pubBytes.length !== 32) {
      errors.push(`Invalid Ed25519 public key length (${pubBytes.length}).`);
    } else {
      computedFp = await sha256Hex(pubBytes);
      if (computedFp !== artifact.keyFingerprint) {
        errors.push("Key fingerprint mismatch.");
      }
      if (pinnedFingerprint && computedFp.toLowerCase() !== pinnedFingerprint.toLowerCase()) {
        errors.push("Pinned fingerprint mismatch.");
      }
      const pubCopy = new Uint8Array(pubBytes.byteLength);
      pubCopy.set(pubBytes);
      const key = await crypto.subtle.importKey("raw", pubCopy, { name: "Ed25519" }, false, ["verify"]);
      const sigBytes = hexToBytes(artifact.signatureHex);
      const sigCopy = new Uint8Array(sigBytes.byteLength);
      sigCopy.set(sigBytes);
      const sigInput = domainPrefix ? new TextEncoder().encode(domainPrefix + canonicalJson(artifact.payload)) : payloadBytes;
      const dataCopy = new Uint8Array(sigInput.byteLength);
      dataCopy.set(sigInput);
      const ok = await crypto.subtle.verify({ name: "Ed25519" }, key, sigCopy, dataCopy);
      if (!ok) {
        errors.push("Ed25519 signature verification failed.");
      }
    }
  } catch (err) {
    errors.push(`Crypto verification error: ${(err as Error).message}`);
  }

  return { valid: errors.length === 0, payloadSha256: computedSha, fingerprint: computedFp, errors };
}

/**
 * 4-Quadrant Autonomous Agent Safety Quartet Cryptographic Proof Verifier:
 * Offline verifies Ed25519 proofs across ALL FOUR planes and ensures `IdemSeal`'s signed
 * `quartetLinks` cryptographically commit to the exact SHA-256 digests of ShroudKey, AlibiLock & RowLatch!
 */
export async function verifyQuartetProofBundle(
  bundle: QuartetProofBundle,
  pins: QuartetVerifyPins
): Promise<QuartetVerificationReport> {
  const errors: string[] = [];
  const planes: QuartetPlaneResult[] = [];

  // 1. Verify IdemSeal Settlement Receipt (required anchor)
  const isRes = await verifySettlementReceipt(bundle.idemseal, { pinnedFingerprint: pins.idemsealFingerprint });
  planes.push({
    plane: "idemseal",
    present: true,
    valid: isRes.valid,
    payloadSha256: isRes.computedPayloadSha256,
    fingerprint: isRes.computedFingerprint,
    linkedInIdemSeal: true,
    errors: isRes.errors,
  });
  if (!isRes.valid) errors.push(...isRes.errors.map((e) => `idemseal: ${e}`));

  const links = bundle.idemseal.payload.quartetLinks ?? {};

  const checkLinkedPlane = async (
    plane: "shroudkey" | "alibilock" | "rowlatch",
    artifact: ExternalSignedArtifact | undefined,
    pin: string | undefined,
    expectedLinkHash: string | undefined
  ): Promise<void> => {
    if (!artifact && !expectedLinkHash) {
      planes.push({
        plane,
        present: false,
        valid: true,
        payloadSha256: null,
        fingerprint: null,
        linkedInIdemSeal: false,
        errors: [],
      });
      return;
    }
    if (!artifact && expectedLinkHash) {
      const msg = `IdemSeal receipt commits to ${plane} hash ${expectedLinkHash.slice(0, 12)}..., but ${plane} artifact is missing from bundle.`;
      planes.push({ plane, present: false, valid: false, payloadSha256: null, fingerprint: null, linkedInIdemSeal: false, errors: [msg] });
      errors.push(`${plane}: ${msg}`);
      return;
    }
    const res = await verifyGenericEd25519Artifact(artifact!, pin);
    const planeErrors = [...res.errors];
    const linked = Boolean(expectedLinkHash && expectedLinkHash.toLowerCase() === res.payloadSha256.toLowerCase());
    if (!expectedLinkHash) {
      planeErrors.push(`IdemSeal receipt quartetLinks does not commit to ${plane} digest (unlinked artifact).`);
    } else if (!linked) {
      planeErrors.push(
        `Cross-plane hash mismatch: IdemSeal quartetLinks commits to ${expectedLinkHash.slice(0, 12)}..., got ${res.payloadSha256.slice(0, 12)}...`
      );
    }
    const ok = planeErrors.length === 0;
    planes.push({
      plane,
      present: true,
      valid: ok,
      payloadSha256: res.payloadSha256,
      fingerprint: res.fingerprint,
      linkedInIdemSeal: linked,
      errors: planeErrors,
    });
    if (!ok) errors.push(...planeErrors.map((e) => `${plane}: ${e}`));
  };

  await checkLinkedPlane("shroudkey", bundle.shroudkey, pins.shroudkeyFingerprint, links.shroudkeyReceiptHash);
  await checkLinkedPlane("alibilock", bundle.alibilock, pins.alibilockFingerprint, links.alibilockDossierHash);
  await checkLinkedPlane("rowlatch", bundle.rowlatch, pins.rowlatchFingerprint, links.rowlatchReceiptHash);

  const verifiedPlanesCount = planes.filter((p) => p.present && p.valid).length;
  return {
    valid: errors.length === 0 && verifiedPlanesCount >= 1,
    verifiedPlanesCount,
    planes,
    errors,
  };
}
