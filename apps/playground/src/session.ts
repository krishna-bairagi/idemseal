import {
  generateEd25519KeyPair, sha256Hex, signSettlementReceipt, verifySettlementReceipt,
  type Ed25519KeyPairHex, type EffectRecord, type SagaRecord, type SignedSettlementReceipt,
} from "@idemseal/core";

export interface Snapshot {
  source: string;
  effects: EffectRecord[];
  saga?: SagaRecord;
}

export class BrowserLedger {
  private snapshot?: Snapshot;
  private latest?: SignedSettlementReceipt;
  private key?: Promise<Ed25519KeyPairHex>;
  private chain = Promise.resolve();
  onChange?: () => void;

  get active(): Snapshot | undefined { return this.snapshot; }
  set active(snapshot: Snapshot) {
    this.snapshot = snapshot;
    this.onChange?.();
  }

  issue(snapshot: Snapshot) {
    // Signing is asynchronous. Keep one chain even if the operator switches tabs.
    const pending = this.chain.then(() => this.sign(snapshot));
    this.chain = pending.then(() => {}, () => {});
    return pending;
  }

  private async sign(snapshot: Snapshot) {
    const { effects, saga } = snapshot;
    const key = await (this.key ??= generateEd25519KeyPair());
    const receipt = await signSettlementReceipt({
      schemaVersion: "idemseal.receipt.v1",
      receiptId: "rcpt_" + crypto.randomUUID(),
      projectHash: await sha256Hex("idemseal-playground"),
      createdAt: new Date().toISOString(),
      prevReceiptHash: this.latest?.payloadSha256 ?? "GENESIS",
      tenant: saga?.tenant ?? "default",
      scopeId: saga?.scopeId ?? effects[0]?.scopeId ?? "browser",
      sagaId: saga?.sagaId ?? null,
      sagaState: saga?.state ?? null,
      effectsCount: effects.length,
      dedupReplaysCount: effects.reduce((sum, e) => sum + e.dedupReplayCount, 0),
      escrowedDroppedCount: effects.filter(e => e.state === "DROPPED").length,
      compensatedCount: effects.filter(e => e.state === "COMPENSATED").length,
      unknownEscalatedCount: effects.filter(e => ["UNKNOWN_AMBIGUOUS", "ESCALATED"].includes(e.state)).length,
      effectDigests: effects.map(({ effectKey, provider, operation, state, providerRefId, leaseEpoch }) =>
        ({ effectKey, provider, operation, state, providerRefId, leaseEpoch })),
    }, key);
    this.latest = receipt;
    return receipt;
  }

  async verify(receipt: SignedSettlementReceipt) {
    if (!this.key) throw new Error("Issue a receipt first.");
    return verifySettlementReceipt(receipt, { pinnedFingerprint: (await this.key).fingerprint });
  }
}
