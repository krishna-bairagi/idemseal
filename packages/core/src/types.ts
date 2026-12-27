export type EffectState =
  | "PLANNED"
  | "LEASED"
  | "DISPATCHED"
  | "COMMITTED"
  | "RECONCILED_COMMITTED"
  | "FAILED_RETRYABLE"
  | "FAILED_TERMINAL"
  | "UNKNOWN_AMBIGUOUS"
  | "ESCROWED"
  | "COMPENSATING"
  | "COMPENSATED"
  | "DROPPED"
  | "ESCALATED";

export type SagaState =
  | "OPEN"
  | "COMMITTING"
  | "COMMITTED"
  | "ROLLING_BACK"
  | "ROLLED_BACK"
  | "COMPENSATION_FAILED";

export type EffectReversibility = "REVERSIBLE" | "COMPENSABLE" | "IRREVERSIBLE";

export interface ProviderOperationSpec {
  provider: string;
  operation: string;
  reversibility: EffectReversibility;
  /** Whether provider natively honors Idempotency-Key HTTP header */
  nativeIdempotencyKey: boolean;
  /** How long provider retains native idempotency keys (hours); 0 if none */
  keyRetentionHours: number;
  /** Whether provider supports deterministic metadata read-back probe after a 504/timeout */
  supportsReadBack: boolean;
  /** Whether operation should be held in Escrow Outbox until enclosing saga commits */
  deferrableInSaga: boolean;
  /** Canonical business-key fields used to derive deterministic effect identity (zero fuzzy dedup!) */
  businessKeyFields: string[];
  /** Economic/critical fields checked for 409 PAYLOAD_DRIFT_CONFLICT on repeat key */
  driftSensitiveFields: string[];
  /** Inverse operation used during LIFO saga compensation, if compensable */
  compensationOp?: {
    provider: string;
    operation: string;
    buildArgs: (origArgs: Record<string, unknown>, origResult: Record<string, unknown>) => Record<string, unknown>;
  };
  /** Optional threshold above which WYSIWYS Ed25519 human approval is required (in minor units / cents) */
  approvalThresholdCents?: number;
}

export interface EffectIntentInput {
  tenant?: string;
  scopeId: string;
  sagaId?: string;
  provider: string;
  operation: string;
  args: Record<string, unknown>;
  /** Explicit nonce required ONLY when a user genuinely intends a repeat of the same business tuple */
  intentNonce?: string;
  /** Optional upstream entity ETag / version for WYSIWYS precondition binding */
  preconditionEtag?: string;
  /** Optional signed WYSIWYS approval token */
  approvalToken?: SignedWysiwysApproval;
  /** Optional caller worker ID for observability */
  workerId?: string;
  /** Internal: pre-authorized binding to an already-committed effect being compensated by rollbackSaga() */
  compensationOfEffectKey?: string;
}

export interface EffectJournalEvent {
  seq: number;
  timestamp: string;
  fromState: EffectState | null;
  toState: EffectState;
  leaseEpoch: number;
  detail: string;
}

export interface EffectRecord {
  effectKey: string;
  tenant: string;
  scopeId: string;
  sagaId: string | null;
  provider: string;
  operation: string;
  businessTuple: Record<string, unknown>;
  businessTupleHash: string;
  driftHash: string;
  canonicalPayloadSha256: string;
  intentNonce: string | null;
  preconditionEtag?: string | null;
  args: Record<string, unknown>;
  state: EffectState;
  reversibility: EffectReversibility;
  leaseEpoch: number;
  leaseExpiresAt: string | null;
  workerId: string;
  providerIdempotencyKey: string;
  providerRefId: string | null;
  result: Record<string, unknown> | null;
  errorMessage: string | null;
  compensationEffectKey: string | null;
  createdAt: string;
  updatedAt: string;
  attemptCount: number;
  dedupReplayCount: number;
  journal: EffectJournalEvent[];
}

export interface SagaRecord {
  sagaId: string;
  tenant: string;
  scopeId: string;
  state: SagaState;
  version: number;
  tainted: boolean;
  effectKeys: string[];
  escrowedKeys: string[];
  compensatedKeys: string[];
  droppedKeys: string[];
  createdAt: string;
  updatedAt: string;
  error: string | null;
}

export type ExecutionOutcomeKind =
  | "EXECUTED_COMMITTED"
  | "DEDUP_REPLAY"
  | "ESCROWED_PENDING_COMMIT"
  | "UNKNOWN_AMBIGUOUS_LOCKED"
  | "BLOCKED_CONFLICT_DRIFT"
  | "BLOCKED_IN_FLIGHT"
  | "BLOCKED_APPROVAL_REQUIRED"
  | "BLOCKED_FENCING_STALE"
  | "FAILED_RETRYABLE"
  | "FAILED_TERMINAL";

export interface ExecutionOutcome {
  kind: ExecutionOutcomeKind;
  ok: boolean;
  effectKey: string;
  state: EffectState;
  leaseEpoch: number;
  providerRefId: string | null;
  result: Record<string, unknown> | null;
  deduplicated: boolean;
  escrowed: boolean;
  message: string;
  record: EffectRecord;
}

export type ReadBackProbeResult =
  | { status: "FOUND_COMMITTED"; providerRefId: string; result: Record<string, unknown> }
  | { status: "CONFIRMED_ABSENT" }
  | { status: "UNSUPPORTED" };

export interface ProviderDispatchResponse {
  status: "COMMITTED" | "FAILED_RETRYABLE" | "FAILED_TERMINAL" | "AMBIGUOUS_TIMEOUT";
  providerRefId?: string;
  result?: Record<string, unknown>;
  errorMessage?: string;
}

export interface ProviderExecutor {
  dispatch(params: {
    provider: string;
    operation: string;
    args: Record<string, unknown>;
    idempotencyKey: string;
    effectKey: string;
    leaseEpoch: number;
    preconditionEtag?: string | null;
    signal?: AbortSignal;
  }): Promise<ProviderDispatchResponse>;
  readBack(params: {
    provider: string;
    operation: string;
    effectKey: string;
    idempotencyKey: string;
    businessTuple: Record<string, unknown>;
  }): Promise<ReadBackProbeResult>;
}

export interface Clock {
  now(): number;
}

export interface LedgerStore {
  getEffect(effectKey: string): EffectRecord | null;
  listEffects(limit?: number): EffectRecord[];
  listEffectsBySaga?(sagaId: string): EffectRecord[];
  /** Atomically inserts a brand-new effect (INSERT OR IGNORE / ON CONFLICT DO NOTHING). Returns false if already exists! */
  claimNewEffect(record: EffectRecord): boolean;
  /** Legacy upsert for test fixtures only; runtime state transitions MUST use claimNewEffect / compareAndSwapEffect. */
  saveEffect(record: EffectRecord): void;
  /** Atomic CAS check-and-commit guarded by expectedLeaseEpoch (prevents cross-process & zombie worker clobber!). */
  compareAndSwapEffect(effectKey: string, expectedLeaseEpoch: number, next: EffectRecord): boolean;
  getSaga(sagaId: string): SagaRecord | null;
  listSagas(limit?: number): SagaRecord[];
  claimNewSaga(saga: SagaRecord): boolean;
  compareAndSwapSaga(sagaId: string, expectedVersion: number, next: SagaRecord): boolean;
  saveSaga(saga: SagaRecord): void;
  hasUsedApprovalNonce(nonce: string): boolean;
  /** Atomic single-use nonce consumption: returns true ONLY on first use, false on replay/race! */
  consumeApprovalNonce(nonce: string): boolean;
  markApprovalNonceUsed(nonce: string): void;
}

export interface WysiwysApprovalPayload {
  schemaVersion: "idemseal.approval.v1";
  approvalId: string;
  effectKey: string;
  canonicalPayloadSha256: string;
  preconditionEtag: string | null;
  approver: string;
  nonce: string;
  maxUses: 1;
  issuedAt: string;
  expiresAt: string;
  humanSummary: string;
}

export interface SignedWysiwysApproval {
  payload: WysiwysApprovalPayload;
  payloadSha256: string;
  publicKeyHex: string;
  keyFingerprint: string;
  signatureHex: string;
}

export interface QuartetLinks {
  shroudkeyReceiptHash?: string;
  alibilockDossierHash?: string;
  rowlatchReceiptHash?: string;
}

export interface SettlementReceiptPayload {
  schemaVersion: "idemseal.receipt.v1";
  receiptId: string;
  createdAt: string;
  projectHash: string;
  tenant: string;
  scopeId: string;
  sagaId: string | null;
  sagaState: SagaState | null;
  effectsCount: number;
  dedupReplaysCount: number;
  escrowedDroppedCount: number;
  compensatedCount: number;
  unknownEscalatedCount: number;
  effectDigests: Array<{
    effectKey: string;
    provider: string;
    operation: string;
    state: EffectState;
    providerRefId: string | null;
    leaseEpoch: number;
    driftHash?: string;
    canonicalPayloadSha256?: string;
  }>;
  prevReceiptHash: string;
  quartetLinks?: QuartetLinks;
}

export interface SignedSettlementReceipt {
  payload: SettlementReceiptPayload;
  payloadSha256: string;
  publicKeyHex: string;
  keyFingerprint: string;
  signatureHex: string;
}

export interface ManifestAuditFinding {
  ruleId: string;
  code: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
  toolName: string;
  filePath?: string;
  message: string;
  remediation: string;
}
