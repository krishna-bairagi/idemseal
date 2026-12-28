/**
 * IdemSeal v1.4.0 — Red-Team Hardened Drop-In External Side-Effect SDK Middleware (`createIdemSealGuard`).
 *
 * Hardened against ALL Claude Opus v1.1.0 + v1.3.0 audit findings (P0-IS1, P0-IS-A..C, P1-IS2..IS5):
 *   - P0-IS-A: Atomic `settleAndRelease` prevents release-before-settle double charges across replicas/async stores!
 *   - P0-IS-B: Re-checks `getSettled` + verifies authoritative `bindPayload` return hash AFTER acquiring lease!
 *   - P0-IS-C: Handles `204 No Content` (`undefined` data) cleanly and tombstones unserializable (BigInt) settled responses!
 *   - P0-IS1: Permanently binds `effectKey -> payloadSha256` BEFORE dispatch + mixes `payloadSha256` into `idempotencyKey`!
 *   - P1-IS2..IS5: Clock-skew rejection, strict integer 2xx check, bounded maps, safe non-Error throw formatting.
 */

import { BudgetVelocityGuard, type BudgetEvaluationResult, type BudgetVelocityPolicy } from "./budget-guard.ts";
import { canonicalJson, sha256Hex } from "./canonical.ts";
import { RetryCircuitBreaker, type RetryEvaluationResult, type RetryPolicyConfig } from "./dlq-quarantine.ts";

export class IdemSealBlockedError extends Error {
  readonly code: string;
  readonly details: Record<string, unknown>;

  constructor(code: string, message: string, details: Record<string, unknown> = {}) {
    super(`[IdemSeal:${code}] ${message}`);
    this.name = "IdemSealBlockedError";
    this.code = code;
    this.details = details;
  }
}

export interface GuardedEffectRequest<TResult> {
  effectKey: string;
  provider: string;
  operation: string;
  payload: Record<string, unknown>;
  amountCents?: number;
  currency?: string;
  timestampMs?: number;
  execute: (idempotencyKey: string) => Promise<{ statusCode: number; data: TResult; retryAfterMs?: number }>;
}

export interface GuardedEffectOutcome<TResult> {
  replayed: boolean;
  idempotencyKey: string;
  data: TResult;
  budget: BudgetEvaluationResult;
}

export interface GuardSettledRecord {
  payloadSha256: string;
  idempotencyKey: string;
  data: unknown;
  budget: BudgetEvaluationResult;
  unserializable?: boolean;
}

export interface IdemSealGuardStore {
  getBoundPayload(effectKey: string): string | undefined | Promise<string | undefined>;
  /** Atomically binds effectKey -> payloadSha256 if absent and returns the authoritative stored hash. */
  bindPayload(effectKey: string, payloadSha256: string): string | Promise<string>;
  acquireInFlight(effectKey: string, payloadSha256: string, ownerId?: string): boolean | Promise<boolean>;
  releaseInFlight(effectKey: string, ownerId?: string): void | Promise<void>;
  getSettled(effectKey: string): GuardSettledRecord | undefined | Promise<GuardSettledRecord | undefined>;
  /** Atomically persists settled record (or unserializable tombstone) AND releases in-flight lease! */
  settleAndRelease(effectKey: string, record: GuardSettledRecord, ownerId?: string): void | Promise<void>;
}

function setBounded<K, V>(map: Map<K, V>, key: K, val: V, maxEntries: number): void {
  if (!map.has(key) && map.size >= maxEntries) {
    const oldest = map.keys().next().value;
    if (oldest !== undefined) map.delete(oldest);
  }
  map.set(key, val);
}

export class InMemoryGuardStore implements IdemSealGuardStore {
  private readonly boundPayloads = new Map<string, string>();
  private readonly settled = new Map<string, GuardSettledRecord>();
  private readonly inFlight = new Map<string, { payloadSha256: string; ownerId: string }>();
  private readonly maxEntries: number;

  constructor(maxEntries = 10_000) {
    this.maxEntries = maxEntries;
  }

  getBoundPayload(effectKey: string): string | undefined {
    return this.boundPayloads.get(effectKey);
  }
  bindPayload(effectKey: string, payloadSha256: string): string {
    const existing = this.boundPayloads.get(effectKey);
    if (existing !== undefined) return existing;
    setBounded(this.boundPayloads, effectKey, payloadSha256, this.maxEntries);
    return payloadSha256;
  }
  acquireInFlight(effectKey: string, payloadSha256: string, ownerId = "default"): boolean {
    if (this.inFlight.has(effectKey)) return false;
    this.inFlight.set(effectKey, { payloadSha256, ownerId });
    return true;
  }
  releaseInFlight(effectKey: string, ownerId?: string): void {
    const cur = this.inFlight.get(effectKey);
    if (!cur) return;
    if (!ownerId || cur.ownerId === ownerId) this.inFlight.delete(effectKey);
  }
  getSettled(effectKey: string): GuardSettledRecord | undefined {
    return this.settled.get(effectKey);
  }
  settleAndRelease(effectKey: string, record: GuardSettledRecord, ownerId?: string): void {
    if (!this.settled.has(effectKey)) {
      setBounded(this.settled, effectKey, record, this.maxEntries);
    }
    this.releaseInFlight(effectKey, ownerId);
  }
}

export interface IdemSealGuardOptions {
  budgetPolicy?: Partial<BudgetVelocityPolicy>;
  retryPolicy?: Partial<RetryPolicyConfig>;
  clock?: () => number;
  maxClockSkewMs?: number;
  maxEntries?: number;
  store?: IdemSealGuardStore;
}

export interface IdemSealGuard {
  execute<TResult>(req: GuardedEffectRequest<TResult>): Promise<GuardedEffectOutcome<TResult>>;
  readonly budgetGuard: BudgetVelocityGuard;
  readonly retryBreaker: RetryCircuitBreaker;
}

let leaseSeq = 0;

export function createIdemSealGuard(opts: IdemSealGuardOptions = {}): IdemSealGuard {
  const budgetGuard = new BudgetVelocityGuard(opts.budgetPolicy);
  const retryBreaker = new RetryCircuitBreaker(opts.retryPolicy);
  const clock = opts.clock ?? (() => Date.now());
  const maxClockSkewMs =
    typeof opts.maxClockSkewMs === "number" && Number.isFinite(opts.maxClockSkewMs) && opts.maxClockSkewMs >= 0
      ? opts.maxClockSkewMs
      : 5_000;
  const maxEntries = Number.isInteger(opts.maxEntries) && (opts.maxEntries ?? 0) > 0 ? opts.maxEntries! : 10_000;
  const store: IdemSealGuardStore = opts.store ?? new InMemoryGuardStore(maxEntries);

  const checkReplay = <TResult>(existing: GuardSettledRecord, effectKey: string, payloadSha256: string): GuardedEffectOutcome<TResult> => {
    if (existing.payloadSha256 !== payloadSha256) {
      throw new IdemSealBlockedError(
        "PAYLOAD_DRIFT_CONFLICT",
        `Reused effectKey '${effectKey}' with mutated payload (409 drift conflict).`,
        { effectKey }
      );
    }
    if (existing.unserializable) {
      throw new IdemSealBlockedError(
        "UNSERIALIZABLE_SETTLED_REPLAY",
        `Effect '${effectKey}' already settled with an unserializable response payload; refusing re-execution (operator inspection required).`,
        { effectKey }
      );
    }
    return {
      replayed: true,
      idempotencyKey: existing.idempotencyKey,
      data: existing.data as TResult,
      budget: existing.budget,
    };
  };

  return {
    budgetGuard,
    retryBreaker,

    async execute<TResult>(req: GuardedEffectRequest<TResult>): Promise<GuardedEffectOutcome<TResult>> {
      if (!retryBreaker.canExecute(req.effectKey)) {
        throw new IdemSealBlockedError(
          "DLQ_QUARANTINED",
          `Effect '${req.effectKey}' is quarantined in DLQ and cannot execute without operator replay approval.`,
          { effectKey: req.effectKey }
        );
      }

      const payloadCanon = canonicalJson(req.payload);
      const payloadSha256 = await sha256Hex(payloadCanon);
      const idempotencyKey = `is_${(await sha256Hex(`${req.provider}:${req.operation}:${req.effectKey}:${payloadSha256}`)).slice(0, 32)}`;

      // Fast-path pre-lease checks
      const preBound = await store.getBoundPayload(req.effectKey);
      if (preBound !== undefined && preBound !== payloadSha256) {
        throw new IdemSealBlockedError(
          "PAYLOAD_DRIFT_CONFLICT",
          `Reused effectKey '${req.effectKey}' with mutated payload (409 drift conflict).`,
          { effectKey: req.effectKey }
        );
      }
      const preSettled = await store.getSettled(req.effectKey);
      if (preSettled) return checkReplay<TResult>(preSettled, req.effectKey, payloadSha256);

      const trustedNowMs = clock();
      let nowMs = trustedNowMs;
      if (req.timestampMs !== undefined) {
        if (
          typeof req.timestampMs !== "number" ||
          !Number.isFinite(req.timestampMs) ||
          Math.abs(req.timestampMs - trustedNowMs) > maxClockSkewMs
        ) {
          throw new IdemSealBlockedError(
            "CLOCK_SKEW_REJECTED",
            `Caller timestampMs (${String(req.timestampMs)}) exceeds maxClockSkewMs (${maxClockSkewMs}ms) from trusted clock (${trustedNowMs}).`,
            { effectKey: req.effectKey }
          );
        }
        nowMs = req.timestampMs;
      }

      const ownerId = `lease_${Date.now()}_${++leaseSeq}`;
      const acquired = await store.acquireInFlight(req.effectKey, payloadSha256, ownerId);
      if (!acquired) {
        throw new IdemSealBlockedError(
          "IN_FLIGHT_CONFLICT",
          `Effect '${req.effectKey}' is already executing concurrently (fail-closed duplicate lease rejected).`,
          { effectKey: req.effectKey }
        );
      }

      let settledAtomically = false;
      try {
        // P0-IS-B: Re-check settled AND atomically bind payload AFTER acquiring the lease!
        const postSettled = await store.getSettled(req.effectKey);
        if (postSettled) return checkReplay<TResult>(postSettled, req.effectKey, payloadSha256);

        const authoritativeHash = await store.bindPayload(req.effectKey, payloadSha256);
        if (authoritativeHash !== payloadSha256) {
          throw new IdemSealBlockedError(
            "PAYLOAD_DRIFT_CONFLICT",
            `Reused effectKey '${req.effectKey}' with mutated payload (409 drift conflict).`,
            { effectKey: req.effectKey }
          );
        }

        const amountCents = req.amountCents ?? 0;
        const budget = budgetGuard.evaluate({
          effectKey: req.effectKey,
          provider: req.provider,
          amountCents,
          currency: req.currency,
          timestampMs: nowMs,
        });
        if (!budget.allowed) {
          throw new IdemSealBlockedError(budget.code, budget.reason, { budget });
        }

        let res: { statusCode: number; data: TResult; retryAfterMs?: number };
        try {
          res = await req.execute(idempotencyKey);
        } catch (err) {
          const msg = String((err as { message?: unknown } | null)?.message ?? err);
          const dlqDecision = retryBreaker.recordFailure({
            effectKey: req.effectKey,
            provider: req.provider,
            operation: req.operation,
            statusCode: 504,
          });
          throw new IdemSealBlockedError(
            dlqDecision.action,
            `Ambiguous transport failure (${msg}): ${dlqDecision.reason}`,
            { dlqDecision }
          );
        }

        const status = res?.statusCode;
        if (typeof status !== "number" || !Number.isInteger(status) || status < 200 || status >= 300) {
          const effectiveStatus = typeof status === "number" && Number.isInteger(status) && status >= 400 ? status : 502;
          const dlqDecision: RetryEvaluationResult = retryBreaker.recordFailure({
            effectKey: req.effectKey,
            provider: req.provider,
            operation: req.operation,
            statusCode: effectiveStatus,
            retryAfterMs: res?.retryAfterMs,
          });
          throw new IdemSealBlockedError(
            dlqDecision.action,
            `Non-2xx or invalid provider status (${String(status)}): ${dlqDecision.reason}`,
            { dlqDecision, rawStatusCode: status }
          );
        }

        // P0-IS-A + P0-IS-C: Atomically settle AND release lease in ONE store transaction!
        await store.settleAndRelease(
          req.effectKey,
          {
            payloadSha256,
            idempotencyKey,
            data: res.data,
            budget,
          },
          ownerId
        );
        settledAtomically = true;

        return {
          replayed: false,
          idempotencyKey,
          data: res.data,
          budget,
        };
      } finally {
        if (!settledAtomically) {
          await store.releaseInFlight(req.effectKey, ownerId);
        }
      }
    },
  };
}
