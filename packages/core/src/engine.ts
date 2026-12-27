import { deriveCompensationKey, deriveEffectIdentity, validateBusinessKeyFields } from "./canonical.ts";
import { ManifestRegistry } from "./manifests.ts";
import type {
  Clock,
  EffectIntentInput,
  EffectRecord,
  EffectState,
  ExecutionOutcome,
  LedgerStore,
  ProviderDispatchResponse,
  ProviderExecutor,
  ProviderOperationSpec,
  ReadBackProbeResult,
  SagaRecord,
} from "./types.ts";
import { verifyWysiwysApproval } from "./wysiwys.ts";

export class SystemClock implements Clock {
  now(): number {
    return Date.now();
  }
}

/** Fail-closed default executor used when production commands run without a configured live provider adapter or --demo. */
export class UnconfiguredProductionExecutor implements ProviderExecutor {
  async dispatch(params: { provider: string; operation: string }): Promise<ProviderDispatchResponse> {
    return {
      status: "FAILED_TERMINAL",
      errorMessage: `UNCONFIGURED_EXECUTOR: No live provider adapter configured for ${params.provider}.${params.operation}. Wire a real ProviderExecutor or pass --demo for local ChaosProviderWorld simulation.`,
    };
  }
  async readBack(): Promise<ReadBackProbeResult> {
    return { status: "UNSUPPORTED" };
  }
}

/** Pure in-memory LedgerStore implementing atomic CAS fencing & single-use nonce semantics. */
export class InMemoryLedgerStore implements LedgerStore {
  private readonly effects = new Map<string, EffectRecord>();
  private readonly sagas = new Map<string, SagaRecord>();
  private readonly usedNonces = new Set<string>();

  getEffect(effectKey: string): EffectRecord | null {
    const r = this.effects.get(effectKey);
    return r ? structuredClone(r) : null;
  }

  listEffects(limit = 200): EffectRecord[] {
    return Array.from(this.effects.values())
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .slice(0, limit)
      .map((r) => structuredClone(r));
  }

  listEffectsBySaga(sagaId: string): EffectRecord[] {
    const primary = Array.from(this.effects.values()).filter((e) => e.sagaId === sagaId);
    const compKeys = new Set(primary.map((e) => e.compensationEffectKey).filter((k): k is string => Boolean(k)));
    const extras = Array.from(this.effects.values()).filter(
      (e) => e.sagaId !== sagaId && (e.intentNonce ? compKeys.has(e.intentNonce) : false)
    );
    return [...primary, ...extras].map((r) => structuredClone(r));
  }

  claimNewEffect(record: EffectRecord): boolean {
    if (this.effects.has(record.effectKey)) return false;
    this.effects.set(record.effectKey, structuredClone(record));
    return true;
  }

  saveEffect(record: EffectRecord): void {
    this.effects.set(record.effectKey, structuredClone(record));
  }

  compareAndSwapEffect(effectKey: string, expectedLeaseEpoch: number, next: EffectRecord): boolean {
    const cur = this.effects.get(effectKey);
    if (!cur || cur.leaseEpoch !== expectedLeaseEpoch) {
      return false;
    }
    this.effects.set(effectKey, structuredClone(next));
    return true;
  }

  getSaga(sagaId: string): SagaRecord | null {
    const s = this.sagas.get(sagaId);
    return s ? structuredClone(s) : null;
  }

  listSagas(limit = 100): SagaRecord[] {
    return Array.from(this.sagas.values())
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
      .slice(0, limit)
      .map((s) => structuredClone(s));
  }

  claimNewSaga(saga: SagaRecord): boolean {
    if (this.sagas.has(saga.sagaId)) return false;
    this.sagas.set(saga.sagaId, structuredClone(saga));
    return true;
  }

  compareAndSwapSaga(sagaId: string, expectedVersion: number, next: SagaRecord): boolean {
    const cur = this.sagas.get(sagaId);
    if (!cur || cur.version !== expectedVersion) return false;
    this.sagas.set(sagaId, structuredClone(next));
    return true;
  }

  saveSaga(saga: SagaRecord): void {
    this.sagas.set(saga.sagaId, structuredClone(saga));
  }

  hasUsedApprovalNonce(nonce: string): boolean {
    return this.usedNonces.has(nonce);
  }

  consumeApprovalNonce(nonce: string): boolean {
    if (this.usedNonces.has(nonce)) return false;
    this.usedNonces.add(nonce);
    return true;
  }

  markApprovalNonceUsed(nonce: string): void {
    this.usedNonces.add(nonce);
  }
}

export interface IdemSealEngineOptions {
  store?: LedgerStore;
  registry?: ManifestRegistry;
  clock?: Clock;
  executor: ProviderExecutor;
  leaseTtlMs?: number;
  pinnedApproverFingerprint?: string;
  /** Default false (fail-closed): unregistered provider.operation calls are rejected unless explicitly opted in. */
  allowUnregisteredOperations?: boolean;
}

function pushJournal(record: EffectRecord, toState: EffectState, detail: string, nowIso: string): void {
  const fromState = record.journal.length === 0 ? null : record.state;
  record.journal.push({
    seq: record.journal.length + 1,
    timestamp: nowIso,
    fromState,
    toState,
    leaseEpoch: record.leaseEpoch,
    detail,
  });
  record.state = toState;
  record.updatedAt = nowIso;
}

const SAGA_COMMITTABLE_STATES = new Set<EffectState>(["COMMITTED", "RECONCILED_COMMITTED", "ESCROWED"]);
const SAGA_ROLLBACK_ALLOWED_STATES = new Set<SagaRecord["state"]>(["OPEN", "ROLLING_BACK", "COMPENSATION_FAILED"]);

/**
 * Core IdemSeal Write-Ahead Idempotency, Atomic Fencing CAS, 504 Reconciliation,
 * Deferred Escrow Outbox, and Idempotent LIFO Saga Compensator Engine.
 * Zero Node/OS dependencies — runs identically in Bun, Node, Linux CI, and Browser Playground!
 */
export class IdemSealEngine {
  readonly store: LedgerStore;
  readonly registry: ManifestRegistry;
  readonly clock: Clock;
  readonly executor: ProviderExecutor;
  readonly leaseTtlMs: number;
  readonly pinnedApproverFingerprint?: string;
  readonly allowUnregisteredOperations: boolean;

  constructor(opts: IdemSealEngineOptions) {
    this.store = opts.store ?? new InMemoryLedgerStore();
    this.registry = opts.registry ?? new ManifestRegistry();
    this.clock = opts.clock ?? new SystemClock();
    this.executor = opts.executor;
    this.leaseTtlMs = opts.leaseTtlMs ?? 30_000;
    this.pinnedApproverFingerprint = opts.pinnedApproverFingerprint;
    this.allowUnregisteredOperations = opts.allowUnregisteredOperations ?? false;
  }

  beginSaga(params: { sagaId: string; tenant?: string; scopeId: string }): SagaRecord {
    const tenant = params.tenant ?? "default";
    const existing = this.store.getSaga(params.sagaId);
    if (existing) {
      if (existing.tenant !== tenant || existing.scopeId !== params.scopeId) {
        throw new Error(
          `SAGA_SCOPE_CONFLICT: Saga '${params.sagaId}' belongs to tenant='${existing.tenant}', scope='${existing.scopeId}', not tenant='${tenant}', scope='${params.scopeId}'.`
        );
      }
      return existing;
    }
    const nowIso = new Date(this.clock.now()).toISOString();
    const saga: SagaRecord = {
      sagaId: params.sagaId,
      tenant,
      scopeId: params.scopeId,
      state: "OPEN",
      version: 1,
      tainted: false,
      effectKeys: [],
      escrowedKeys: [],
      compensatedKeys: [],
      droppedKeys: [],
      createdAt: nowIso,
      updatedAt: nowIso,
      error: null,
    };
    if (!this.store.claimNewSaga(saga)) {
      const concurrent = this.store.getSaga(params.sagaId);
      if (concurrent) {
        if (concurrent.tenant !== tenant || concurrent.scopeId !== params.scopeId) {
          throw new Error(`SAGA_SCOPE_CONFLICT: Saga '${params.sagaId}' belongs to another scope.`);
        }
        return concurrent;
      }
    }
    return saga;
  }

  private mutateSagaAtomic(sagaId: string, mutator: (s: SagaRecord) => void): SagaRecord {
    for (let attempt = 0; attempt < 16; attempt++) {
      const cur = this.store.getSaga(sagaId);
      if (!cur) throw new Error(`Saga '${sagaId}' not found.`);
      const next = structuredClone(cur);
      mutator(next);
      next.version = cur.version + 1;
      next.updatedAt = new Date(this.clock.now()).toISOString();
      if (this.store.compareAndSwapSaga(sagaId, cur.version, next)) {
        return next;
      }
    }
    throw new Error(`SAGA_CAS_CONTENTION: Could not atomically update saga '${sagaId}'.`);
  }

  private resolveSpec(provider: string, operation: string): ProviderOperationSpec | null {
    const found = this.registry.get(provider, operation);
    if (found) return found;
    if (!this.allowUnregisteredOperations) return null;
    return {
      provider: provider.trim().normalize("NFKC").toLowerCase(),
      operation: operation.trim().normalize("NFKC").toLowerCase(),
      reversibility: "IRREVERSIBLE",
      nativeIdempotencyKey: false,
      keyRetentionHours: 0,
      supportsReadBack: false,
      deferrableInSaga: false,
      businessKeyFields: [],
      driftSensitiveFields: [],
    };
  }

  /** Strict fail-closed validation of monetary amount_cents (rejects NaN, negatives, strings, arrays, and `amount` alias). */
  private validateAmountIfThresholded(spec: ProviderOperationSpec, args: Record<string, unknown>): string | null {
    if (spec.approvalThresholdCents === undefined) return null;
    if ("amount" in args) {
      return "INVALID_AMOUNT_ALIAS: Supply integer 'amount_cents' instead of unguarded 'amount' field.";
    }
    const raw = args.amount_cents;
    if (typeof raw !== "number" || !Number.isSafeInteger(raw) || raw < 0) {
      return `INVALID_AMOUNT_CENTS: Expected non-negative safe integer amount_cents, got ${JSON.stringify(raw)}.`;
    }
    return null;
  }

  private requiresApproval(spec: ProviderOperationSpec, args: Record<string, unknown>): boolean {
    if (spec.approvalThresholdCents === undefined) return false;
    const amt = args.amount_cents as number;
    return amt >= spec.approvalThresholdCents;
  }

  /** Verifies that an internal compensation call is strictly bound to an already-committed ledger effect (P1-4). */
  private isPreAuthorizedCompensation(input: EffectIntentInput, spec: ProviderOperationSpec): boolean {
    if (!input.compensationOfEffectKey || !input.intentNonce) return false;
    const orig = this.store.getEffect(input.compensationOfEffectKey);
    if (!orig) return false;
    if (orig.tenant !== (input.tenant ?? "default")) return false;
    if (orig.state !== "COMPENSATING") return false;
    if (orig.compensationEffectKey !== input.intentNonce) return false;
    const origSpec = this.resolveSpec(orig.provider, orig.operation);
    if (!origSpec?.compensationOp) return false;
    if (
      origSpec.compensationOp.provider.toLowerCase() !== spec.provider.toLowerCase() ||
      origSpec.compensationOp.operation.toLowerCase() !== spec.operation.toLowerCase()
    ) {
      return false;
    }
    if (spec.approvalThresholdCents !== undefined) {
      const origAmt = typeof orig.args.amount_cents === "number" ? orig.args.amount_cents : -1;
      const compAmt = typeof input.args.amount_cents === "number" ? input.args.amount_cents : Infinity;
      if (!Number.isSafeInteger(origAmt) || !Number.isSafeInteger(compAmt) || compAmt < 0 || compAmt > origAmt) {
        return false;
      }
    }
    return true;
  }

  private taintSaga(sagaId: string | undefined, reason: string): void {
    if (!sagaId) return;
    try {
      this.mutateSagaAtomic(sagaId, (s) => {
        s.tainted = true;
        s.error = s.error ?? reason;
      });
    } catch {
      // ignore if saga does not exist
    }
  }

  private attachEffectToSaga(sagaId: string, effectKey: string, escrowed = false): void {
    this.mutateSagaAtomic(sagaId, (s) => {
      if (!s.effectKeys.includes(effectKey)) s.effectKeys.push(effectKey);
      if (escrowed && !s.escrowedKeys.includes(effectKey)) s.escrowedKeys.push(effectKey);
    });
  }

  /**
   * Executes a side-effect intent through the full Write-Ahead IdemSeal protocol.
   * Safe against cross-process races, LLM paraphrased retries, fresh `tool_use_id`s,
   * payload-drift mutations, malformed amounts, zombie worker lease expiry, 504-after-commit, and half-failed sagas!
   */
  async execute(input: EffectIntentInput): Promise<ExecutionOutcome> {
    const tenant = input.tenant ?? "default";
    const workerId = input.workerId ?? "worker-main";
    const nowMs = this.clock.now();
    const nowIso = new Date(nowMs).toISOString();

    const spec = this.resolveSpec(input.provider, input.operation);
    if (!spec) {
      this.taintSaga(input.sagaId, `UNREGISTERED_OPERATION:${input.provider}.${input.operation}`);
      const dummy = this.buildDummyFailedRecord(tenant, input, nowIso, `UNREGISTERED_OPERATION: '${input.provider}.${input.operation}' is not registered in ManifestRegistry.`);
      return {
        kind: "FAILED_TERMINAL",
        ok: false,
        effectKey: dummy.effectKey,
        state: "FAILED_TERMINAL",
        leaseEpoch: 0,
        providerRefId: null,
        result: null,
        deduplicated: false,
        escrowed: false,
        message: dummy.errorMessage!,
        record: dummy,
      };
    }

    // Strict Saga membership & OPEN-state check before any mutation
    if (input.sagaId) {
      const saga = this.beginSaga({ sagaId: input.sagaId, tenant, scopeId: input.scopeId });
      if (saga.state !== "OPEN") {
        const dummy = this.buildDummyFailedRecord(tenant, input, nowIso, `Saga '${input.sagaId}' is in state '${saga.state}' and cannot accept new effects.`);
        return {
          kind: "FAILED_TERMINAL",
          ok: false,
          effectKey: dummy.effectKey,
          state: "FAILED_TERMINAL",
          leaseEpoch: 0,
          providerRefId: null,
          result: null,
          deduplicated: false,
          escrowed: false,
          message: dummy.errorMessage!,
          record: dummy,
        };
      }
    }

    // Strict fail-closed validation of required business key fields (P1-5)
    if (spec.businessKeyFields.length > 0) {
      const missingKeys = validateBusinessKeyFields(input.args, spec.businessKeyFields);
      if (missingKeys.length > 0) {
        const msg = `MISSING_BUSINESS_KEY_FIELDS: ${spec.provider}.${spec.operation} requires non-empty scalar fields [${missingKeys.join(", ")}].`;
        this.taintSaga(input.sagaId, msg);
        const dummy = this.buildDummyFailedRecord(tenant, input, nowIso, msg);
        return {
          kind: "FAILED_TERMINAL",
          ok: false,
          effectKey: dummy.effectKey,
          state: "FAILED_TERMINAL",
          leaseEpoch: 0,
          providerRefId: null,
          result: null,
          deduplicated: false,
          escrowed: false,
          message: msg,
          record: dummy,
        };
      }
    }

    // Strict fail-closed amount validation (P0-3)
    const amtErr = this.validateAmountIfThresholded(spec, input.args);
    if (amtErr) {
      this.taintSaga(input.sagaId, amtErr);
      const dummy = this.buildDummyFailedRecord(tenant, input, nowIso, amtErr);
      return {
        kind: "FAILED_TERMINAL",
        ok: false,
        effectKey: dummy.effectKey,
        state: "FAILED_TERMINAL",
        leaseEpoch: 0,
        providerRefId: null,
        result: null,
        deduplicated: false,
        escrowed: false,
        message: amtErr,
        record: dummy,
      };
    }

    let identity: Awaited<ReturnType<typeof deriveEffectIdentity>>;
    try {
      identity = await deriveEffectIdentity({
        tenant,
        scopeId: input.scopeId,
        spec,
        args: input.args,
        intentNonce: input.intentNonce,
      });
    } catch (err) {
      const msg = `CANONICAL_PAYLOAD_INVALID: ${(err as Error).message}`;
      this.taintSaga(input.sagaId, msg);
      const dummy = this.buildDummyFailedRecord(tenant, input, nowIso, msg);
      return {
        kind: "FAILED_TERMINAL",
        ok: false,
        effectKey: dummy.effectKey,
        state: "FAILED_TERMINAL",
        leaseEpoch: 0,
        providerRefId: null,
        result: null,
        deduplicated: false,
        escrowed: false,
        message: msg,
        record: dummy,
      };
    }

    const effectiveKey =
      spec.businessKeyFields.length > 0
        ? identity.effectKey
        : await deriveEffectIdentity({
            tenant,
            scopeId: input.scopeId,
            spec: { ...spec, businessKeyFields: Object.keys(input.args) },
            args: input.args,
            intentNonce: input.intentNonce,
          }).then((d) => d.effectKey);

    // Verify supplied WYSIWYS approval (even if effect already exists, never replay consumed nonce!)
    const approval = input.approvalToken;
    const preAuthComp = this.isPreAuthorizedCompensation(input, spec);
    const needsApproval = this.requiresApproval(spec, input.args) && !preAuthComp;

    if (approval) {
      // Fail closed if caller tries to use an approval without a trust anchor on a thresholded op (P0-2)
      if (needsApproval && !this.pinnedApproverFingerprint) {
        const existing = this.store.getEffect(effectiveKey);
        const record = existing ?? this.buildRecord(null, effectiveKey, tenant, input, spec, identity, workerId, nowMs, nowIso);
        return {
          kind: "BLOCKED_APPROVAL_REQUIRED",
          ok: false,
          effectKey: effectiveKey,
          state: record.state,
          leaseEpoch: record.leaseEpoch,
          providerRefId: null,
          result: null,
          deduplicated: false,
          escrowed: false,
          message: "APPROVAL_TRUST_ANCHOR_MISSING: Configure pinnedApproverFingerprint on IdemSealEngine before accepting WYSIWYS approvals.",
          record,
        };
      }
      const check = await verifyWysiwysApproval(approval, {
        expectedEffectKey: effectiveKey,
        expectedCanonicalPayloadSha256: identity.canonicalPayloadSha256,
        currentPreconditionEtag: input.preconditionEtag,
        pinnedApproverFingerprint: this.pinnedApproverFingerprint,
        nowMs,
      });
      const existing = this.store.getEffect(effectiveKey);
      const replay = this.store.hasUsedApprovalNonce(approval.payload.nonce);
      if (!check.valid || replay) {
        const record = existing ?? this.buildRecord(null, effectiveKey, tenant, input, spec, identity, workerId, nowMs, nowIso);
        return {
          kind: "BLOCKED_APPROVAL_REQUIRED",
          ok: false,
          effectKey: effectiveKey,
          state: record.state,
          leaseEpoch: record.leaseEpoch,
          providerRefId: null,
          result: null,
          deduplicated: false,
          escrowed: false,
          message: replay
            ? "APPROVAL_REPLAY_BLOCKED: One-time approval nonce was already consumed."
            : `WYSIWYS_APPROVAL_INVALID: ${check.errors.join("; ")}`,
          record,
        };
      }
    }

    const existing = this.store.getEffect(effectiveKey);
    if (existing) {
      // 1. Check Payload-Drift Conflict + exact WYSIWYS immutability on PLANNED effects (P1-6)
      const plannedPayloadChanged =
        existing.state === "PLANNED" &&
        (existing.canonicalPayloadSha256 !== identity.canonicalPayloadSha256 ||
          (existing.preconditionEtag ?? null) !== (input.preconditionEtag ?? null));

      if (existing.driftHash !== identity.driftHash || plannedPayloadChanged) {
        if (existing.state !== "COMMITTED" && existing.state !== "RECONCILED_COMMITTED") {
          this.taintSaga(input.sagaId, `409 PAYLOAD_DRIFT_CONFLICT on ${spec.provider}.${spec.operation}`);
        }
        return {
          kind: "BLOCKED_CONFLICT_DRIFT",
          ok: false,
          effectKey: effectiveKey,
          state: existing.state,
          leaseEpoch: existing.leaseEpoch,
          providerRefId: existing.providerRefId,
          result: null,
          deduplicated: false,
          escrowed: false,
          message: `409 PAYLOAD_DRIFT_CONFLICT: Business key matches existing effect ${effectiveKey.slice(0, 12)}, but payload/critical fields mutated. Refusing silent overwrite.`,
          record: existing,
        };
      }

      // 2. Already committed or reconciled -> deterministic DEDUP_REPLAY!
      if (existing.state === "COMMITTED" || existing.state === "RECONCILED_COMMITTED") {
        const next = structuredClone(existing);
        next.dedupReplayCount++;
        next.updatedAt = nowIso;
        this.store.compareAndSwapEffect(effectiveKey, existing.leaseEpoch, next);
        return {
          kind: "DEDUP_REPLAY",
          ok: true,
          effectKey: effectiveKey,
          state: next.state,
          leaseEpoch: next.leaseEpoch,
          providerRefId: next.providerRefId,
          result: next.result,
          deduplicated: true,
          escrowed: false,
          message: `DEDUP_REPLAY (#${next.dedupReplayCount}): Business tuple already ${next.state} (ref=${next.providerRefId ?? "none"}). Returning cached receipt with 0 upstream calls.`,
          record: next,
        };
      }

      // 3. Already escrowed inside saga -> replay escrow receipt!
      if (existing.state === "ESCROWED") {
        const next = structuredClone(existing);
        next.dedupReplayCount++;
        next.updatedAt = nowIso;
        this.store.compareAndSwapEffect(effectiveKey, existing.leaseEpoch, next);
        return {
          kind: "ESCROWED_PENDING_COMMIT",
          ok: true,
          effectKey: effectiveKey,
          state: next.state,
          leaseEpoch: next.leaseEpoch,
          providerRefId: null,
          result: { escrowed: true, effectKey: effectiveKey, sagaId: next.sagaId },
          deduplicated: true,
          escrowed: true,
          message: `ESCROWED_DEDUP: Irreversible ${spec.provider}.${spec.operation} is already held in Escrow Outbox pending saga commit.`,
          record: next,
        };
      }

      // 4. UNKNOWN_AMBIGUOUS or ESCALATED -> NEVER silently retry!
      if (existing.state === "UNKNOWN_AMBIGUOUS" || existing.state === "ESCALATED") {
        return {
          kind: "UNKNOWN_AMBIGUOUS_LOCKED",
          ok: false,
          effectKey: effectiveKey,
          state: existing.state,
          leaseEpoch: existing.leaseEpoch,
          providerRefId: existing.providerRefId,
          result: null,
          deduplicated: false,
          escrowed: false,
          message: `LOCKED (${existing.state}): Previous dispatch outcome is ambiguous (504/timeout). Blind retries are forbidden — run reconcile() first.`,
          record: existing,
        };
      }

      // 5. Already compensated, dropped, or terminally failed -> refuse silent resurrection!
      if (
        existing.state === "COMPENSATED" ||
        existing.state === "COMPENSATING" ||
        existing.state === "DROPPED" ||
        existing.state === "FAILED_TERMINAL"
      ) {
        return {
          kind: "FAILED_TERMINAL",
          ok: false,
          effectKey: effectiveKey,
          state: existing.state,
          leaseEpoch: existing.leaseEpoch,
          providerRefId: existing.providerRefId,
          result: existing.result,
          deduplicated: false,
          escrowed: false,
          message: `Effect ${effectiveKey.slice(0, 12)} is in terminal state '${existing.state}'. Supply an explicit new intentNonce for a fresh operation.`,
          record: existing,
        };
      }

      // 6. Active unexpired lease in-flight -> single-flight coalescing block!
      if (existing.state === "LEASED" || existing.state === "DISPATCHED") {
        const expMs = existing.leaseExpiresAt ? Date.parse(existing.leaseExpiresAt) : 0;
        if (expMs > nowMs) {
          return {
            kind: "BLOCKED_IN_FLIGHT",
            ok: false,
            effectKey: effectiveKey,
            state: existing.state,
            leaseEpoch: existing.leaseEpoch,
            providerRefId: null,
            result: null,
            deduplicated: false,
            escrowed: false,
            message: `SINGLE_FLIGHT_BLOCK: Effect ${effectiveKey.slice(0, 12)} is currently ${existing.state} under worker '${existing.workerId}' (epoch ${existing.leaseEpoch}, expires ${existing.leaseExpiresAt}).`,
            record: existing,
          };
        }
        // Lease expired after DISPATCHED -> atomically bump leaseEpoch & transition to UNKNOWN_AMBIGUOUS (fences zombie worker!)
        if (existing.state === "DISPATCHED") {
          const bumped = structuredClone(existing);
          bumped.leaseEpoch = existing.leaseEpoch + 1;
          bumped.leaseExpiresAt = null;
          pushJournal(
            bumped,
            "UNKNOWN_AMBIGUOUS",
            `Lease epoch ${existing.leaseEpoch} expired while DISPATCHED — fenced to epoch ${bumped.leaseEpoch} and locked pending reconciliation.`,
            nowIso
          );
          this.store.compareAndSwapEffect(effectiveKey, existing.leaseEpoch, bumped);
          const latest = this.store.getEffect(effectiveKey) ?? bumped;
          return {
            kind: "UNKNOWN_AMBIGUOUS_LOCKED",
            ok: false,
            effectKey: effectiveKey,
            state: latest.state,
            leaseEpoch: latest.leaseEpoch,
            providerRefId: null,
            result: null,
            deduplicated: false,
            escrowed: false,
            message: `Lease expired while DISPATCHED — transitioned to UNKNOWN_AMBIGUOUS. Run reconcile() before retrying.`,
            record: latest,
          };
        }
      }

      // 7. Provider keyRetentionHours window check on re-lease (P1-7)
      if (
        existing.state === "FAILED_RETRYABLE" &&
        spec.nativeIdempotencyKey &&
        spec.keyRetentionHours > 0 &&
        nowMs - Date.parse(existing.createdAt) > spec.keyRetentionHours * 3_600_000
      ) {
        const esc = structuredClone(existing);
        esc.leaseEpoch = existing.leaseEpoch + 1;
        pushJournal(
          esc,
          "ESCALATED",
          `Provider native Idempotency-Key retention window (${spec.keyRetentionHours}h) elapsed — escalating instead of unsafe blind retry.`,
          nowIso
        );
        this.store.compareAndSwapEffect(effectiveKey, existing.leaseEpoch, esc);
        return {
          kind: "UNKNOWN_AMBIGUOUS_LOCKED",
          ok: false,
          effectKey: effectiveKey,
          state: "ESCALATED",
          leaseEpoch: esc.leaseEpoch,
          providerRefId: null,
          result: null,
          deduplicated: false,
          escrowed: false,
          message: `KEY_RETENTION_EXPIRED: Provider key retention window (${spec.keyRetentionHours}h) elapsed. Escalated for manual review.`,
          record: esc,
        };
      }
    }

    // Check WYSIWYS Ed25519 approval requirement for high-value operations (P0-2)
    if (needsApproval && !approval) {
      const planned = this.buildRecord(existing, effectiveKey, tenant, input, spec, identity, workerId, nowMs, nowIso);
      if (!existing) {
        planned.leaseEpoch = 1;
        pushJournal(
          planned,
          "PLANNED",
          `Blocked: amount >= threshold (${spec.approvalThresholdCents}¢) requires signed WYSIWYS Ed25519 approval.`,
          nowIso
        );
        this.store.claimNewEffect(planned);
      }
      // Attach to saga BEFORE early return so commitSaga cannot commit an unapproved step! (P0-4)
      if (input.sagaId) {
        this.attachEffectToSaga(input.sagaId, effectiveKey, false);
      }
      const persisted = this.store.getEffect(effectiveKey) ?? planned;
      return {
        kind: "BLOCKED_APPROVAL_REQUIRED",
        ok: false,
        effectKey: effectiveKey,
        state: persisted.state,
        leaseEpoch: persisted.leaseEpoch,
        providerRefId: null,
        result: null,
        deduplicated: false,
        escrowed: false,
        message: `WYSIWYS_APPROVAL_REQUIRED: ${spec.provider}.${spec.operation} exceeds threshold (${spec.approvalThresholdCents}¢). Bind a signed Ed25519 approval to effectKey ${effectiveKey.slice(0, 12)}.`,
        record: persisted,
      };
    }

    // Atomically consume single-use approval nonce BEFORE acquiring lease / dispatching (P0-1)!
    if (approval) {
      if (!this.store.consumeApprovalNonce(approval.payload.nonce)) {
        const cur = this.store.getEffect(effectiveKey) ?? this.buildRecord(existing, effectiveKey, tenant, input, spec, identity, workerId, nowMs, nowIso);
        return {
          kind: "BLOCKED_APPROVAL_REQUIRED",
          ok: false,
          effectKey: effectiveKey,
          state: cur.state,
          leaseEpoch: cur.leaseEpoch,
          providerRefId: null,
          result: null,
          deduplicated: false,
          escrowed: false,
          message: "APPROVAL_REPLAY_BLOCKED: One-time approval nonce was concurrently consumed.",
          record: cur,
        };
      }
    }

    // Deferred Irreversible Escrow Outbox inside an OPEN saga
    if (input.sagaId && spec.deferrableInSaga) {
      const record = this.buildRecord(existing, effectiveKey, tenant, input, spec, identity, workerId, nowMs, nowIso);
      pushJournal(record, "ESCROWED", `Held in Deferred Escrow Outbox until saga '${input.sagaId}' commits (0 network calls).`, nowIso);
      const claimed = existing
        ? this.store.compareAndSwapEffect(effectiveKey, existing.leaseEpoch, record)
        : this.store.claimNewEffect(record);
      if (!claimed) {
        const latest = this.store.getEffect(effectiveKey) ?? record;
        return {
          kind: latest.state === "ESCROWED" ? "ESCROWED_PENDING_COMMIT" : "BLOCKED_IN_FLIGHT",
          ok: latest.state === "ESCROWED",
          effectKey: effectiveKey,
          state: latest.state,
          leaseEpoch: latest.leaseEpoch,
          providerRefId: latest.providerRefId,
          result: latest.state === "ESCROWED" ? { escrowed: true, effectKey: effectiveKey, sagaId: latest.sagaId } : null,
          deduplicated: latest.state === "ESCROWED",
          escrowed: latest.state === "ESCROWED",
          message: `Concurrent worker already claimed ${effectiveKey.slice(0, 12)} (state=${latest.state}).`,
          record: latest,
        };
      }
      this.attachEffectToSaga(input.sagaId, effectiveKey, true);
      return {
        kind: "ESCROWED_PENDING_COMMIT",
        ok: true,
        effectKey: effectiveKey,
        state: "ESCROWED",
        leaseEpoch: record.leaseEpoch,
        providerRefId: null,
        result: { escrowed: true, effectKey: effectiveKey, sagaId: input.sagaId },
        deduplicated: false,
        escrowed: true,
        message: `ESCROWED: ${spec.provider}.${spec.operation} held in transactional Escrow Outbox until saga '${input.sagaId}' commits.`,
        record,
      };
    }

    // Atomic Write-Ahead Lease Claim (P0-1): INSERT ON CONFLICT DO NOTHING for new rows, CAS for re-lease!
    const record = this.buildRecord(existing, effectiveKey, tenant, input, spec, identity, workerId, nowMs, nowIso);
    const claimedEpoch = record.leaseEpoch;
    pushJournal(record, "LEASED", `Acquired lease epoch ${claimedEpoch} by worker '${workerId}'.`, nowIso);
    pushJournal(record, "DISPATCHED", `Dispatching ${spec.provider}.${spec.operation} with Idempotency-Key=${record.providerIdempotencyKey}.`, nowIso);

    const wonClaim = existing
      ? this.store.compareAndSwapEffect(effectiveKey, existing.leaseEpoch, record)
      : this.store.claimNewEffect(record);

    if (!wonClaim) {
      const latest = this.store.getEffect(effectiveKey) ?? record;
      if (latest.state === "COMMITTED" || latest.state === "RECONCILED_COMMITTED") {
        return {
          kind: "DEDUP_REPLAY",
          ok: true,
          effectKey: effectiveKey,
          state: latest.state,
          leaseEpoch: latest.leaseEpoch,
          providerRefId: latest.providerRefId,
          result: latest.result,
          deduplicated: true,
          escrowed: false,
          message: `DEDUP_REPLAY (cross-process race resolved): Effect already ${latest.state} by another process.`,
          record: latest,
        };
      }
      return {
        kind: "BLOCKED_IN_FLIGHT",
        ok: false,
        effectKey: effectiveKey,
        state: latest.state,
        leaseEpoch: latest.leaseEpoch,
        providerRefId: null,
        result: null,
        deduplicated: false,
        escrowed: false,
        message: `CROSS_PROCESS_FENCE_BLOCK: Another worker/process atomically claimed effect ${effectiveKey.slice(0, 12)} (epoch ${latest.leaseEpoch}, state=${latest.state}).`,
        record: latest,
      };
    }

    if (input.sagaId) {
      this.attachEffectToSaga(input.sagaId, effectiveKey, false);
    }

    return this.dispatchAndRecord(record, claimedEpoch);
  }

  private buildDummyFailedRecord(tenant: string, input: EffectIntentInput, nowIso: string, errorMessage: string): EffectRecord {
    return {
      effectKey: `invalid_${input.scopeId}_${input.provider}_${input.operation}`,
      tenant,
      scopeId: input.scopeId,
      sagaId: input.sagaId ?? null,
      provider: input.provider,
      operation: input.operation,
      businessTuple: {},
      businessTupleHash: "",
      driftHash: "",
      canonicalPayloadSha256: "",
      intentNonce: input.intentNonce ?? null,
      preconditionEtag: input.preconditionEtag ?? null,
      args: structuredClone(input.args ?? {}),
      state: "FAILED_TERMINAL",
      reversibility: "IRREVERSIBLE",
      leaseEpoch: 0,
      leaseExpiresAt: null,
      workerId: input.workerId ?? "worker-main",
      providerIdempotencyKey: "",
      providerRefId: null,
      result: null,
      errorMessage,
      compensationEffectKey: null,
      createdAt: nowIso,
      updatedAt: nowIso,
      attemptCount: 0,
      dedupReplayCount: 0,
      journal: [{ seq: 1, timestamp: nowIso, fromState: null, toState: "FAILED_TERMINAL", leaseEpoch: 0, detail: errorMessage }],
    };
  }

  private buildRecord(
    existing: EffectRecord | null,
    effectKey: string,
    tenant: string,
    input: EffectIntentInput,
    spec: ProviderOperationSpec,
    identity: Awaited<ReturnType<typeof deriveEffectIdentity>>,
    workerId: string,
    nowMs: number,
    nowIso: string
  ): EffectRecord {
    const nextEpoch = (existing?.leaseEpoch ?? 0) + 1;
    const leaseExpiresAt = new Date(nowMs + this.leaseTtlMs).toISOString();
    if (existing) {
      return {
        ...structuredClone(existing),
        args: structuredClone(input.args),
        driftHash: identity.driftHash,
        canonicalPayloadSha256: identity.canonicalPayloadSha256,
        preconditionEtag: input.preconditionEtag ?? existing.preconditionEtag ?? null,
        leaseEpoch: nextEpoch,
        leaseExpiresAt,
        workerId,
        attemptCount: existing.attemptCount + 1,
        updatedAt: nowIso,
      };
    }
    return {
      effectKey,
      tenant,
      scopeId: input.scopeId,
      sagaId: input.sagaId ?? null,
      provider: spec.provider,
      operation: spec.operation,
      businessTuple: identity.businessTuple,
      businessTupleHash: identity.businessTupleHash,
      driftHash: identity.driftHash,
      canonicalPayloadSha256: identity.canonicalPayloadSha256,
      intentNonce: input.intentNonce ?? null,
      preconditionEtag: input.preconditionEtag ?? null,
      args: structuredClone(input.args),
      state: "PLANNED",
      reversibility: spec.reversibility,
      leaseEpoch: nextEpoch,
      leaseExpiresAt,
      workerId,
      providerIdempotencyKey: identity.providerIdempotencyKey,
      providerRefId: null,
      result: null,
      errorMessage: null,
      compensationEffectKey: null,
      createdAt: nowIso,
      updatedAt: nowIso,
      attemptCount: 1,
      dedupReplayCount: 0,
      journal: [
        {
          seq: 1,
          timestamp: nowIso,
          fromState: null,
          toState: "PLANNED",
          leaseEpoch: nextEpoch,
          detail: `Write-ahead intent registered for ${spec.provider}.${spec.operation}.`,
        },
      ],
    };
  }

  private async dispatchAndRecord(record: EffectRecord, claimedEpoch: number): Promise<ExecutionOutcome> {
    let resp: ProviderDispatchResponse;
    const signal = typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
      ? AbortSignal.timeout(Math.max(1000, this.leaseTtlMs - 250))
      : undefined;
    try {
      resp = await this.executor.dispatch({
        provider: record.provider,
        operation: record.operation,
        args: record.args,
        idempotencyKey: record.providerIdempotencyKey,
        effectKey: record.effectKey,
        leaseEpoch: claimedEpoch,
        preconditionEtag: record.preconditionEtag ?? null,
        signal,
      });
    } catch (err) {
      resp = {
        status: "AMBIGUOUS_TIMEOUT",
        errorMessage: (err as Error).message,
      };
    }

    const afterIso = new Date(this.clock.now()).toISOString();
    record.leaseExpiresAt = null;

    if (resp.status === "COMMITTED") {
      record.providerRefId = resp.providerRefId ?? null;
      record.result = resp.result ?? {};
      record.errorMessage = null;
      pushJournal(record, "COMMITTED", `Provider confirmed commit (ref=${record.providerRefId ?? "ok"}).`, afterIso);
      if (!this.store.compareAndSwapEffect(record.effectKey, claimedEpoch, record)) {
        return this.fencingStaleOutcome(record.effectKey, claimedEpoch, record);
      }
      return {
        kind: "EXECUTED_COMMITTED",
        ok: true,
        effectKey: record.effectKey,
        state: "COMMITTED",
        leaseEpoch: claimedEpoch,
        providerRefId: record.providerRefId,
        result: record.result,
        deduplicated: false,
        escrowed: false,
        message: `COMMITTED ${record.provider}.${record.operation} (ref=${record.providerRefId ?? "ok"}, epoch=${claimedEpoch}).`,
        record,
      };
    }

    if (resp.status === "AMBIGUOUS_TIMEOUT") {
      record.errorMessage = resp.errorMessage ?? "Upstream timeout/504 after dispatch — outcome unknown.";
      pushJournal(record, "UNKNOWN_AMBIGUOUS", `Ambiguous outcome (${record.errorMessage}). Locked against blind retry.`, afterIso);
      if (!this.store.compareAndSwapEffect(record.effectKey, claimedEpoch, record)) {
        return this.fencingStaleOutcome(record.effectKey, claimedEpoch, record);
      }
      return {
        kind: "UNKNOWN_AMBIGUOUS_LOCKED",
        ok: false,
        effectKey: record.effectKey,
        state: "UNKNOWN_AMBIGUOUS",
        leaseEpoch: claimedEpoch,
        providerRefId: null,
        result: null,
        deduplicated: false,
        escrowed: false,
        message: `UNKNOWN_AMBIGUOUS: ${record.errorMessage} Run reconcile('${record.effectKey.slice(0, 12)}...') to probe provider state.`,
        record,
      };
    }

    const nextState: EffectState = resp.status === "FAILED_RETRYABLE" ? "FAILED_RETRYABLE" : "FAILED_TERMINAL";
    record.errorMessage = resp.errorMessage ?? resp.status;
    pushJournal(record, nextState, `Provider returned ${resp.status}: ${record.errorMessage}`, afterIso);
    if (!this.store.compareAndSwapEffect(record.effectKey, claimedEpoch, record)) {
      return this.fencingStaleOutcome(record.effectKey, claimedEpoch, record);
    }
    return {
      kind: resp.status === "FAILED_RETRYABLE" ? "FAILED_RETRYABLE" : "FAILED_TERMINAL",
      ok: false,
      effectKey: record.effectKey,
      state: nextState,
      leaseEpoch: claimedEpoch,
      providerRefId: null,
      result: null,
      deduplicated: false,
      escrowed: false,
      message: `${nextState}: ${record.errorMessage}`,
      record,
    };
  }

  private fencingStaleOutcome(effectKey: string, staleEpoch: number, fallback: EffectRecord): ExecutionOutcome {
    const latest = this.store.getEffect(effectKey) ?? fallback;
    return {
      kind: "BLOCKED_FENCING_STALE",
      ok: false,
      effectKey,
      state: latest.state,
      leaseEpoch: latest.leaseEpoch,
      providerRefId: latest.providerRefId,
      result: latest.result,
      deduplicated: false,
      escrowed: false,
      message: `FENCING_TOKEN_REJECTED: Stale worker epoch ${staleEpoch} fenced out by newer ledger epoch ${latest.leaseEpoch}.`,
      record: latest,
    };
  }

  /**
   * Reconciles an `UNKNOWN_AMBIGUOUS` effect via provider `readBack()` using atomic CAS!
   */
  async reconcile(effectKey: string): Promise<{
    resolved: boolean;
    state: EffectState;
    message: string;
    record: EffectRecord;
  }> {
    const record = this.store.getEffect(effectKey);
    if (!record) {
      throw new Error(`Effect '${effectKey}' not found in ledger.`);
    }
    if (record.state !== "UNKNOWN_AMBIGUOUS") {
      return {
        resolved: record.state === "COMMITTED" || record.state === "RECONCILED_COMMITTED",
        state: record.state,
        message: `Effect is already in state '${record.state}'.`,
        record,
      };
    }

    const expectedEpoch = record.leaseEpoch;
    const spec = this.resolveSpec(record.provider, record.operation);
    const nowIso = new Date(this.clock.now()).toISOString();

    if (!spec || !spec.supportsReadBack) {
      const next = structuredClone(record);
      pushJournal(next, "ESCALATED", `Provider ${record.provider}.${record.operation} does not support read-back reconciliation — escalated to human operator.`, nowIso);
      this.store.compareAndSwapEffect(effectKey, expectedEpoch, next);
      const latest = this.store.getEffect(effectKey) ?? next;
      return {
        resolved: false,
        state: latest.state,
        message: "Provider lacks read-back support — escalated to human operator queue.",
        record: latest,
      };
    }

    const probe = await this.executor.readBack({
      provider: record.provider,
      operation: record.operation,
      effectKey: record.effectKey,
      idempotencyKey: record.providerIdempotencyKey,
      businessTuple: record.businessTuple,
    });

    const next = structuredClone(record);
    if (probe.status === "FOUND_COMMITTED") {
      next.providerRefId = probe.providerRefId;
      next.result = probe.result;
      next.errorMessage = null;
      pushJournal(next, "RECONCILED_COMMITTED", `Read-back probe confirmed upstream commit (ref=${probe.providerRefId}). Future retries will replay cleanly.`, nowIso);
      this.store.compareAndSwapEffect(effectKey, expectedEpoch, next);
      const latest = this.store.getEffect(effectKey) ?? next;
      return {
        resolved: true,
        state: latest.state,
        message: `RECONCILED_COMMITTED: Provider read-back found committed ref=${probe.providerRefId}. Zero duplicate actions.`,
        record: latest,
      };
    }

    if (probe.status === "CONFIRMED_ABSENT") {
      next.errorMessage = "Read-back confirmed provider never committed effect; safe to retry.";
      pushJournal(next, "FAILED_RETRYABLE", "Read-back probe confirmed upstream absence — unlocked for safe retry.", nowIso);
      this.store.compareAndSwapEffect(effectKey, expectedEpoch, next);
      const latest = this.store.getEffect(effectKey) ?? next;
      return {
        resolved: true,
        state: latest.state,
        message: "CONFIRMED_ABSENT: Provider has no record of this effect. Safe to re-lease & retry.",
        record: latest,
      };
    }

    pushJournal(next, "ESCALATED", "Read-back probe returned UNSUPPORTED — escalated to human operator.", nowIso);
    this.store.compareAndSwapEffect(effectKey, expectedEpoch, next);
    const latest = this.store.getEffect(effectKey) ?? next;
    return {
      resolved: false,
      state: latest.state,
      message: "Read-back unsupported — escalated to human operator.",
      record: latest,
    };
  }

  /**
   * Commits an open Saga and atomically flushes Deferred Escrow Outbox items ONLY when:
   * 1. Saga is not tainted, AND
   * 2. EVERY effect in `saga.effectKeys` is in `{COMMITTED, RECONCILED_COMMITTED, ESCROWED}` (P0-4), AND
   * 3. Every escrowed flush succeeds (otherwise stays in COMMITTING and returns `committed: false` for safe retry — P1-2)!
   */
  async commitSaga(sagaId: string): Promise<{
    committed: boolean;
    flushedCount: number;
    flushedOutcomes: ExecutionOutcome[];
    saga: SagaRecord;
  }> {
    const saga = this.store.getSaga(sagaId);
    if (!saga) throw new Error(`Saga '${sagaId}' not found.`);
    if (saga.state === "COMMITTED") {
      return { committed: true, flushedCount: 0, flushedOutcomes: [], saga };
    }
    if (saga.state !== "OPEN" && saga.state !== "COMMITTING") {
      throw new Error(`Cannot commit saga '${sagaId}' in state '${saga.state}'.`);
    }
    if (saga.tainted) {
      throw new Error(`Cannot commit tainted saga '${sagaId}': ${saga.error ?? "a step failed or drifted"}. Rollback instead.`);
    }

    // Strict allowlist check on every effect attached to this saga (P0-4)
    for (const k of saga.effectKeys) {
      const eff = this.store.getEffect(k);
      if (!eff) {
        throw new Error(`Cannot commit saga '${sagaId}': missing effect '${k}'.`);
      }
      const allowedInRetryCommit = saga.state === "COMMITTING" && saga.escrowedKeys.includes(k) && eff.state === "FAILED_RETRYABLE";
      if (!SAGA_COMMITTABLE_STATES.has(eff.state) && !allowedInRetryCommit) {
        throw new Error(
          `Cannot commit saga '${sagaId}': step ${eff.provider}.${eff.operation} is in non-committable state '${eff.state}'. Complete, reconcile, or rollback first.`
        );
      }
    }

    if (saga.state === "OPEN") {
      this.mutateSagaAtomic(sagaId, (s) => {
        if (s.state !== "OPEN" && s.state !== "COMMITTING") {
          throw new Error(`Saga '${sagaId}' transitioned concurrently to '${s.state}'.`);
        }
        s.state = "COMMITTING";
      });
    }

    const latestSaga = this.store.getSaga(sagaId)!;
    const flushedOutcomes: ExecutionOutcome[] = [];
    for (const k of latestSaga.escrowedKeys) {
      const eff = this.store.getEffect(k);
      if (!eff) continue;
      if (eff.state === "COMMITTED" || eff.state === "RECONCILED_COMMITTED") continue;
      if (eff.state !== "ESCROWED" && eff.state !== "FAILED_RETRYABLE") continue;

      const expectedEpoch = eff.leaseEpoch;
      const nowIso = new Date(this.clock.now()).toISOString();
      const next = structuredClone(eff);
      const nextEpoch = expectedEpoch + 1;
      next.leaseEpoch = nextEpoch;
      next.leaseExpiresAt = new Date(this.clock.now() + this.leaseTtlMs).toISOString();
      pushJournal(next, "LEASED", `Saga '${sagaId}' committing — flushing escrowed effect (epoch ${nextEpoch}).`, nowIso);
      pushJournal(next, "DISPATCHED", `Flushing escrowed ${next.provider}.${next.operation} to upstream provider.`, nowIso);

      // Atomic CAS check prevents concurrent commitSaga() from double-sending the same email/SMS! (P0-1)
      if (!this.store.compareAndSwapEffect(next.effectKey, expectedEpoch, next)) {
        continue;
      }
      const outcome = await this.dispatchAndRecord(next, nextEpoch);
      flushedOutcomes.push(outcome);
    }

    // Verify EVERY escrowed item actually settled before marking saga COMMITTED (P1-2)
    const afterSaga = this.store.getSaga(sagaId)!;
    const allEscrowSettled = afterSaga.escrowedKeys.every((k) => {
      const e = this.store.getEffect(k);
      return e && (e.state === "COMMITTED" || e.state === "RECONCILED_COMMITTED");
    });

    const finalSaga = allEscrowSettled
      ? this.mutateSagaAtomic(sagaId, (s) => {
          s.state = "COMMITTED";
        })
      : this.store.getSaga(sagaId)!;

    return {
      committed: allEscrowSettled,
      flushedCount: flushedOutcomes.filter((o) => o.ok).length,
      flushedOutcomes,
      saga: finalSaga,
    };
  }

  /**
   * Rolls back a failed Saga in strict LIFO order:
   * - Refuses rolling back COMMITTED or COMMITTING sagas (P1-1)!
   * - Reconciles any UNKNOWN_AMBIGUOUS step before deciding whether it needs compensation; fails closed if unresolved (P1-3)!
   * - Pre-authorizes exact compensation refunds <= original committed charge (P1-4)!
   * - Drops all ESCROWED irreversible comms (`DROPPED` -> 0 ghost emails/SMS/Slack sent!).
   */
  async rollbackSaga(sagaId: string, reason = "Downstream step failed"): Promise<{
    rolledBack: boolean;
    droppedEscrowCount: number;
    compensatedCount: number;
    failedCompensations: string[];
    saga: SagaRecord;
  }> {
    const saga = this.store.getSaga(sagaId);
    if (!saga) throw new Error(`Saga '${sagaId}' not found.`);
    if (saga.state === "ROLLED_BACK") {
      return {
        rolledBack: true,
        droppedEscrowCount: 0,
        compensatedCount: 0,
        failedCompensations: [],
        saga,
      };
    }
    if (!SAGA_ROLLBACK_ALLOWED_STATES.has(saga.state)) {
      throw new Error(`Cannot rollback saga '${sagaId}' in state '${saga.state}' (already committing or committed).`);
    }

    const nowIso = new Date(this.clock.now()).toISOString();
    this.mutateSagaAtomic(sagaId, (s) => {
      if (!SAGA_ROLLBACK_ALLOWED_STATES.has(s.state)) {
        throw new Error(`Saga '${sagaId}' transitioned concurrently to '${s.state}'.`);
      }
      s.state = "ROLLING_BACK";
      s.error = reason;
    });

    // Phase 1: Drop all escrowed irreversible communications via atomic CAS (ZERO sends!)
    let droppedEscrowCount = 0;
    const currentSaga = this.store.getSaga(sagaId)!;
    for (const k of currentSaga.escrowedKeys) {
      const eff = this.store.getEffect(k);
      if (!eff || eff.state !== "ESCROWED") continue;
      const next = structuredClone(eff);
      next.leaseEpoch = eff.leaseEpoch + 1;
      pushJournal(next, "DROPPED", `Saga '${sagaId}' rolled back (${reason}) — escrowed effect dropped with 0 upstream dispatches.`, nowIso);
      if (this.store.compareAndSwapEffect(eff.effectKey, eff.leaseEpoch, next)) {
        this.mutateSagaAtomic(sagaId, (s) => {
          if (!s.droppedKeys.includes(k)) s.droppedKeys.push(k);
        });
        droppedEscrowCount++;
      }
    }

    // Phase 2: LIFO compensation across committed steps — NEVER silently skip UNKNOWN_AMBIGUOUS or in-flight steps! (P1-3)
    let compensatedCount = 0;
    const failedCompensations: string[] = [];
    const reversedKeys = [...currentSaga.effectKeys].reverse();

    for (const k of reversedKeys) {
      let eff = this.store.getEffect(k);
      if (!eff) continue;

      if (eff.state === "UNKNOWN_AMBIGUOUS") {
        const rec = await this.reconcile(k);
        eff = rec.record;
      }

      if (eff.state === "UNKNOWN_AMBIGUOUS" || eff.state === "ESCALATED" || eff.state === "DISPATCHED" || eff.state === "LEASED") {
        failedCompensations.push(`${eff.provider}.${eff.operation}: unresolved state '${eff.state}' blocks clean rollback.`);
        continue;
      }

      if (eff.state !== "COMMITTED" && eff.state !== "RECONCILED_COMMITTED" && eff.state !== "COMPENSATING") {
        continue;
      }

      const spec = this.resolveSpec(eff.provider, eff.operation);
      if (!spec?.compensationOp) continue;

      const compKey = await deriveCompensationKey(sagaId, eff.effectKey);
      const compNext = structuredClone(eff);
      compNext.compensationEffectKey = compKey;
      compNext.leaseEpoch = eff.leaseEpoch + 1;
      pushJournal(
        compNext,
        "COMPENSATING",
        `Executing idempotent LIFO compensation ${spec.compensationOp.provider}.${spec.compensationOp.operation} (key=${compKey.slice(0, 12)}).`,
        nowIso
      );
      if (!this.store.compareAndSwapEffect(eff.effectKey, eff.leaseEpoch, compNext)) {
        failedCompensations.push(`${eff.provider}.${eff.operation}: concurrent state update blocked compensation.`);
        continue;
      }

      const compArgs = spec.compensationOp.buildArgs(compNext.args, compNext.result ?? {});
      const compRes = await this.execute({
        tenant: compNext.tenant,
        scopeId: `${compNext.scopeId}:comp:${sagaId}`,
        provider: spec.compensationOp.provider,
        operation: spec.compensationOp.operation,
        args: compArgs,
        intentNonce: compKey,
        workerId: "idemseal-compensator",
        compensationOfEffectKey: compNext.effectKey,
      });

      if (compRes.ok) {
        const afterIso = new Date(this.clock.now()).toISOString();
        const doneNext = structuredClone(compNext);
        doneNext.leaseEpoch = compNext.leaseEpoch + 1;
        pushJournal(
          doneNext,
          "COMPENSATED",
          `Compensated cleanly via ${spec.compensationOp.provider}.${spec.compensationOp.operation} (ref=${compRes.providerRefId ?? "ok"}).`,
          afterIso
        );
        this.store.compareAndSwapEffect(doneNext.effectKey, compNext.leaseEpoch, doneNext);
        this.mutateSagaAtomic(sagaId, (s) => {
          if (!s.compensatedKeys.includes(k)) s.compensatedKeys.push(k);
        });
        compensatedCount++;
      } else {
        failedCompensations.push(`${eff.provider}.${eff.operation}: ${compRes.message}`);
      }
    }

    const finalSaga = this.mutateSagaAtomic(sagaId, (s) => {
      s.state = failedCompensations.length === 0 ? "ROLLED_BACK" : "COMPENSATION_FAILED";
    });

    return {
      rolledBack: failedCompensations.length === 0,
      droppedEscrowCount,
      compensatedCount,
      failedCompensations,
      saga: finalSaga,
    };
  }
}
