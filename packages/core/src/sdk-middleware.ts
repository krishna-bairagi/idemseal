/**
 * IdemSeal v1.2.0 — Red-Team Hardened Drop-In External Side-Effect SDK Middleware (`createIdemSealGuard`).
 *
 * Hardened against ALL Claude Opus v1.1.0 audit findings (P0-IS1, P1-IS2..IS5):
 *   - P0-IS1: Binds `effectKey -> payloadSha256` BEFORE execute() and NEVER clears on failure (catching post-504/ECONNRESET payload drift!), AND mixes `payloadSha256` into `idempotencyKey`
 *   - P1-IS2: Rejects untrusted future/past `timestampMs` skew beyond `maxClockSkewMs` (default 5s) relative to trusted `clock()`
 *   - P1-IS3: Fails closed on non-integer or non-2xx `statusCode` (never caches `undefined`/`"500"`/`302` as settled success)
 *   - P1-IS4: Bounded memory maps (`maxEntries`, default 10,000) preventing unbounded memory DoS
 *   - P1-IS5: Safe formatting of non-Error thrown values (`throw null` / strings).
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
  /** Monetary impact in integer minor units (e.g. cents); 0 for non-monetary effects. */
  amountCents?: number;
  currency?: string;
  /** Optional timestamp validated strictly within `maxClockSkewMs` of trusted `clock()`. */
  timestampMs?: number;
  /** Execute the real provider SDK call; receives deterministic payload-bound Idempotency-Key. */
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
}

/**
 * Pluggable persistence backend for `createIdemSealGuard` (in-memory default or
 * crash-durable SQLite WAL `SqliteGuardStore` / Redis `SET NX` in production).
 */
export interface IdemSealGuardStore {
  getBoundPayload(effectKey: string): string | undefined | Promise<string | undefined>;
  bindPayload(effectKey: string, payloadSha256: string): void | Promise<void>;
  acquireInFlight(effectKey: string, payloadSha256: string): boolean | Promise<boolean>;
  releaseInFlight(effectKey: string): void | Promise<void>;
  getSettled(effectKey: string): GuardSettledRecord | undefined | Promise<GuardSettledRecord | undefined>;
  setSettled(effectKey: string, record: GuardSettledRecord): void | Promise<void>;
}

export class InMemoryGuardStore implements IdemSealGuardStore {
  private readonly boundPayloads = new Map<string, string>();
  private readonly settled = new Map<string, GuardSettledRecord>();
  private readonly inFlight = new Map<string, string>();
  private readonly maxEntries: number;

  constructor(maxEntries = 10_000) {
    this.maxEntries = maxEntries;
  }

  getBoundPayload(effectKey: string): string | undefined {
    return this.boundPayloads.get(effectKey);
  }
  bindPayload(effectKey: string, payloadSha256: string): void {
    setBounded(this.boundPayloads, effectKey, payloadSha256, this.maxEntries);
  }
  acquireInFlight(effectKey: string, payloadSha256: string): boolean {
    if (this.inFlight.has(effectKey)) return false;
    this.inFlight.set(effectKey, payloadSha256);
    return true;
  }
  releaseInFlight(effectKey: string): void {
    this.inFlight.delete(effectKey);
  }
  getSettled(effectKey: string): GuardSettledRecord | undefined {
    return this.settled.get(effectKey);
  }
  setSettled(effectKey: string, record: GuardSettledRecord): void {
    setBounded(this.settled, effectKey, record, this.maxEntries);
  }
}

export interface IdemSealGuardOptions {
  budgetPolicy?: Partial<BudgetVelocityPolicy>;
  retryPolicy?: Partial<RetryPolicyConfig>;
  clock?: () => number;
  /** Maximum allowed deviation between caller `timestampMs` and `clock()` (default: 5,000 ms). */
  maxClockSkewMs?: number;
  /** Maximum cached settled/bound keys retained in memory (default: 10,000). */
  maxEntries?: number;
  /** Optional pluggable persistent store (e.g. `SqliteGuardStore` from `@idemseal/daemon`). */
  store?: IdemSealGuardStore;
}

export interface IdemSealGuard {
  execute<TResult>(req: GuardedEffectRequest<TResult>): Promise<GuardedEffectOutcome<TResult>>;
  readonly budgetGuard: BudgetVelocityGuard;
  readonly retryBreaker: RetryCircuitBreaker;
}

function setBounded<K, V>(map: Map<K, V>, key: K, val: V, maxEntries: number): void {
  if (!map.has(key) && map.size >= maxEntries) {
    const oldest = map.keys().next().value;
    if (oldest !== undefined) map.delete(oldest);
  }
  map.set(key, val);
}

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
      // P0-IS1: Mix payloadSha256 into Idempotency-Key so upstream providers also reject mutated retries!
      const idempotencyKey = `is_${(await sha256Hex(`${req.provider}:${req.operation}:${req.effectKey}:${payloadSha256}`)).slice(0, 32)}`;

      // P0-IS1: Check payload drift against persistent boundPayloads BEFORE in-flight/settled checks!
      const previouslyBound = await store.getBoundPayload(req.effectKey);
      if (previouslyBound !== undefined && previouslyBound !== payloadSha256) {
        throw new IdemSealBlockedError(
          "PAYLOAD_DRIFT_CONFLICT",
          `Reused effectKey '${req.effectKey}' with mutated payload (409 drift conflict).`,
          { effectKey: req.effectKey }
        );
      }

      const existing = await store.getSettled(req.effectKey);
      if (existing) {
        return {
          replayed: true,
          idempotencyKey: existing.idempotencyKey,
          data: existing.data as TResult,
          budget: existing.budget,
        };
      }

      // P1-IS2: Validate caller-supplied timestampMs against trusted clock() so velocity caps cannot be dodged or locked!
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

      const acquired = await store.acquireInFlight(req.effectKey, payloadSha256);
      if (!acquired) {
        throw new IdemSealBlockedError(
          "IN_FLIGHT_CONFLICT",
          `Effect '${req.effectKey}' is already executing concurrently (fail-closed duplicate lease rejected).`,
          { effectKey: req.effectKey }
        );
      }

      let budget: BudgetEvaluationResult;
      let res: { statusCode: number; data: TResult; retryAfterMs?: number };
      try {
        const amountCents = req.amountCents ?? 0;
        budget = budgetGuard.evaluate({
          effectKey: req.effectKey,
          provider: req.provider,
          amountCents,
          currency: req.currency,
          timestampMs: nowMs,
        });
        if (!budget.allowed) {
          throw new IdemSealBlockedError(budget.code, budget.reason, { budget });
        }

        // Bind payload permanently BEFORE dispatch!
        await store.bindPayload(req.effectKey, payloadSha256);
        try {
          res = await req.execute(idempotencyKey);
        } catch (err) {
          // P1-IS5: Safe formatting even on non-Error throws (`throw null`)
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
      } finally {
        await store.releaseInFlight(req.effectKey);
      }

      // P1-IS3: Strict integer 2xx check — non-numeric/undefined/3xx/4xx/5xx NEVER cached as settled success!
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

      await store.setSettled(req.effectKey, {
        payloadSha256,
        idempotencyKey,
        data: res.data,
        budget,
      });

      return {
        replayed: false,
        idempotencyKey,
        data: res.data,
        budget,
      };
    },
  };
}
