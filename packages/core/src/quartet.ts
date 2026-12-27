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

export interface NativeShroudKeyReceipt {
  schema: "shroudkey.receipt.v1";
  sessionId: string;
  generatedAt: string;
  agent: string;
  mode: "enforce" | "learn";
  eventCount: number;
  headHash: string;
  stats: Record<string, unknown>;
  publicKeyPem: string;
  signatureBase64: string;
  events?: unknown[];
}

export interface NativeAlibiLockDossier {
  schema: "alibilock.dossier.v1";
  generatedAt: string;
  repoName?: string;
  commitSha?: string;
  report: Record<string, unknown>;
  reportSha256: string;
  publicKeyPem: string;
  signatureBase64: string;
}

export type QuartetExternalInput = ExternalSignedArtifact | NativeShroudKeyReceipt | NativeAlibiLockDossier;

export interface QuartetProofBundle {
  schemaVersion: "quartet.proof.v1";
  shroudkey?: ExternalSignedArtifact | NativeShroudKeyReceipt;
  alibilock?: ExternalSignedArtifact | NativeAlibiLockDossier;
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

function base64ToBytes(b64: string): Uint8Array {
  const clean = b64.replace(/\s+/g, "");
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function pemToDer(pem: string): Uint8Array {
  const b64 = pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
  return base64ToBytes(b64);
}

async function verifyGenericEd25519Artifact(
  plane: "shroudkey" | "alibilock" | "rowlatch",
  artifact: QuartetExternalInput,
  pinnedFingerprint: string | undefined,
  domainPrefix?: string
): Promise<{ valid: boolean; payloadSha256: string; fingerprint: string; errors: string[] }> {
  const errors: string[] = [];
  const enc = new TextEncoder();

  if (plane === "shroudkey" && "schema" in artifact && artifact.schema === "shroudkey.receipt.v1") {
    const signingPayload = canonicalJson({
      schema: artifact.schema,
      sessionId: artifact.sessionId,
      generatedAt: artifact.generatedAt,
      agent: artifact.agent,
      mode: artifact.mode,
      eventCount: artifact.eventCount,
      headHash: artifact.headHash,
      stats: artifact.stats,
      publicKeyPem: artifact.publicKeyPem,
    });
    const payloadSha256 = await sha256Hex(enc.encode(signingPayload));
    const fingerprint = artifact.publicKeyPem ? await sha256Hex(enc.encode(artifact.publicKeyPem.trim())) : "";
    if (!pinnedFingerprint || !/^[0-9a-f]{64}$/i.test(pinnedFingerprint)) {
      errors.push("Missing or invalid 64-hex pinned fingerprint (fail-closed).");
    } else if (fingerprint.toLowerCase() !== pinnedFingerprint.toLowerCase()) {
      errors.push("Pinned fingerprint mismatch.");
    }
    try {
      const spkiDer = pemToDer(artifact.publicKeyPem);
      const spkiCopy = new Uint8Array(spkiDer.byteLength);
      spkiCopy.set(spkiDer);
      const key = await crypto.subtle.importKey("spki", spkiCopy, { name: "Ed25519" }, false, ["verify"]);
      const sig = base64ToBytes(artifact.signatureBase64);
      const sigCopy = new Uint8Array(sig.byteLength);
      sigCopy.set(sig);
      const msg = enc.encode(signingPayload);
      const msgCopy = new Uint8Array(msg.byteLength);
      msgCopy.set(msg);
      if (!(await crypto.subtle.verify({ name: "Ed25519" }, key, sigCopy, msgCopy))) {
        errors.push("Native ShroudKey Ed25519 signature verification failed.");
      }
    } catch (err) {
      errors.push(`Native ShroudKey crypto error: ${(err as Error).message}`);
    }
    return { valid: errors.length === 0, payloadSha256, fingerprint, errors };
  }

  if (plane === "alibilock" && "schema" in artifact && artifact.schema === "alibilock.dossier.v1") {
    const computedReportSha = await sha256Hex(enc.encode(canonicalJson(artifact.report)));
    if (computedReportSha !== artifact.reportSha256) {
      errors.push(`Native AlibiLock report SHA-256 mismatch (${artifact.reportSha256} != ${computedReportSha}).`);
    }
    let fingerprint = "";
    try {
      const spkiDer = pemToDer(artifact.publicKeyPem);
      fingerprint = await sha256Hex(spkiDer);
      if (!pinnedFingerprint || !/^[0-9a-f]{64}$/i.test(pinnedFingerprint)) {
        errors.push("Missing or invalid 64-hex pinned fingerprint (fail-closed).");
      } else if (fingerprint.toLowerCase() !== pinnedFingerprint.toLowerCase()) {
        errors.push("Pinned fingerprint mismatch.");
      }
      const signedPayload = canonicalJson({
        schema: "alibilock.dossier.v1",
        repoName: artifact.repoName ?? null,
        commitSha: artifact.commitSha ?? null,
        reportSha256: artifact.reportSha256,
      });
      const spkiCopy = new Uint8Array(spkiDer.byteLength);
      spkiCopy.set(spkiDer);
      const key = await crypto.subtle.importKey("spki", spkiCopy, { name: "Ed25519" }, false, ["verify"]);
      const sig = base64ToBytes(artifact.signatureBase64);
      const sigCopy = new Uint8Array(sig.byteLength);
      sigCopy.set(sig);
      const msg = enc.encode(signedPayload);
      const msgCopy = new Uint8Array(msg.byteLength);
      msgCopy.set(msg);
      if (!(await crypto.subtle.verify({ name: "Ed25519" }, key, sigCopy, msgCopy))) {
        errors.push("Native AlibiLock Ed25519 signature verification failed.");
      }
    } catch (err) {
      errors.push(`Native AlibiLock crypto error: ${(err as Error).message}`);
    }
    return { valid: errors.length === 0, payloadSha256: computedReportSha, fingerprint, errors };
  }

  const ext = artifact as ExternalSignedArtifact;
  const payloadBytes = enc.encode(canonicalJson(ext.payload));
  const computedSha = await sha256Hex(payloadBytes);
  let computedFp = "";

  if (computedSha !== ext.payloadSha256) {
    errors.push(`Payload SHA-256 mismatch (${ext.payloadSha256} != ${computedSha}).`);
  }
  if (!pinnedFingerprint || !/^[0-9a-f]{64}$/i.test(pinnedFingerprint)) {
    errors.push("Missing or invalid 64-hex pinned fingerprint (fail-closed).");
  }

  try {
    const pubBytes = hexToBytes(ext.publicKeyHex);
    if (pubBytes.length !== 32) {
      errors.push(`Invalid Ed25519 public key length (${pubBytes.length}).`);
    } else {
      computedFp = await sha256Hex(pubBytes);
      if (computedFp.toLowerCase() !== ext.keyFingerprint.toLowerCase()) {
        errors.push("Key fingerprint mismatch.");
      }
      if (pinnedFingerprint && computedFp.toLowerCase() !== pinnedFingerprint.toLowerCase()) {
        errors.push("Pinned fingerprint mismatch.");
      }
      const pubCopy = new Uint8Array(pubBytes.byteLength);
      pubCopy.set(pubBytes);
      const key = await crypto.subtle.importKey("raw", pubCopy, { name: "Ed25519" }, false, ["verify"]);
      const sigBytes = hexToBytes(ext.signatureHex);
      const sigCopy = new Uint8Array(sigBytes.byteLength);
      sigCopy.set(sigBytes);
      const sigInput = domainPrefix ? enc.encode(domainPrefix + canonicalJson(ext.payload)) : payloadBytes;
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
    artifact: QuartetExternalInput | undefined,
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
    const res = await verifyGenericEd25519Artifact(plane, artifact!, pin);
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
