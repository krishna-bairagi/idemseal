/**
 * IdemSeal v1.1.0 — Drop-In External Side-Effect SDK Middleware (`createIdemSealGuard`).
 *
 * Composes RFC 8785 JCS business-tuple idempotency deduplication, hardened `BudgetVelocityGuard`
 * financial caps, and `RetryCircuitBreaker` poison-pill DLQ quarantine into a 3-line wrapper
 * for Stripe, Shopify, Resend, Slack, Twilio, GitHub, and custom SaaS tool calls.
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
  timestampMs?: number;
  /** Execute the real provider SDK call; receives deterministic Idempotency-Key. */
  execute: (idempotencyKey: string) => Promise<{ statusCode: number; data: TResult; retryAfterMs?: number }>;
}

export interface GuardedEffectOutcome<TResult> {
  replayed: boolean;
  idempotencyKey: string;
  data: TResult;
  budget: BudgetEvaluationResult;
}

export interface IdemSealGuardOptions {
  budgetPolicy?: Partial<BudgetVelocityPolicy>;
  retryPolicy?: Partial<RetryPolicyConfig>;
  clock?: () => number;
}

export interface IdemSealGuard {
  execute<TResult>(req: GuardedEffectRequest<TResult>): Promise<GuardedEffectOutcome<TResult>>;
  readonly budgetGuard: BudgetVelocityGuard;
  readonly retryBreaker: RetryCircuitBreaker;
}

/**
 * Creates an in-process composite guard enforcing:
 *   1. DLQ pre-execution gate (`RetryCircuitBreaker.canExecute`)
 *   2. Payload-drift protection on reused `effectKey` (`IDEMSEAL_PAYLOAD_DRIFT`)
 *   3. At-most-once deduplicated replay for already-settled effects
 *   4. Financial budget & velocity caps (`BudgetVelocityGuard.evaluate`)
 *   5. Automatic poison-pill 4xx/504 quarantine on provider failures
 */
export function createIdemSealGuard(opts: IdemSealGuardOptions = {}): IdemSealGuard {
  const budgetGuard = new BudgetVelocityGuard(opts.budgetPolicy);
  const retryBreaker = new RetryCircuitBreaker(opts.retryPolicy);
  const clock = opts.clock ?? (() => Date.now());

  const settled = new Map<
    string,
    { payloadSha256: string; idempotencyKey: string; data: unknown; budget: BudgetEvaluationResult }
  >();
  const inFlight = new Map<string, string>();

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
      const idempotencyKey = `is_${(await sha256Hex(`${req.provider}:${req.operation}:${req.effectKey}`)).slice(0, 32)}`;

      if (inFlight.has(req.effectKey)) {
        throw new IdemSealBlockedError(
          "IN_FLIGHT_CONFLICT",
          `Effect '${req.effectKey}' is already executing concurrently (fail-closed duplicate lease rejected).`,
          { effectKey: req.effectKey }
        );
      }

      const existing = settled.get(req.effectKey);
      if (existing) {
        if (existing.payloadSha256 !== payloadSha256) {
          throw new IdemSealBlockedError(
            "PAYLOAD_DRIFT_CONFLICT",
            `Reused effectKey '${req.effectKey}' with mutated payload (409 drift conflict).`,
            { effectKey: req.effectKey }
          );
        }
        return {
          replayed: true,
          idempotencyKey: existing.idempotencyKey,
          data: existing.data as TResult,
          budget: existing.budget,
        };
      }

      const amountCents = req.amountCents ?? 0;
      const nowMs = req.timestampMs ?? clock();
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

      inFlight.set(req.effectKey, payloadSha256);
      let res: { statusCode: number; data: TResult; retryAfterMs?: number };
      try {
        res = await req.execute(idempotencyKey);
      } catch (err) {
        const dlqDecision = retryBreaker.recordFailure({
          effectKey: req.effectKey,
          provider: req.provider,
          operation: req.operation,
          statusCode: 504,
        });
        throw new IdemSealBlockedError(
          dlqDecision.action,
          `Ambiguous transport failure (${(err as Error).message}): ${dlqDecision.reason}`,
          { dlqDecision }
        );
      } finally {
        inFlight.delete(req.effectKey);
      }

      if (res.statusCode >= 400) {
        const dlqDecision: RetryEvaluationResult = retryBreaker.recordFailure({
          effectKey: req.effectKey,
          provider: req.provider,
          operation: req.operation,
          statusCode: res.statusCode,
          retryAfterMs: res.retryAfterMs,
        });
        throw new IdemSealBlockedError(dlqDecision.action, dlqDecision.reason, { dlqDecision });
      }

      settled.set(req.effectKey, {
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
