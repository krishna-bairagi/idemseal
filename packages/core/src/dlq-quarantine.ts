/**
 * IdemSeal v0.6.0 — Deterministic Poison-Pill DLQ Quarantine & Runaway-Retry Circuit Breaker.
 *
 * Defeats runaway agent retry storms (e.g. Dec 2026 $78k thread-explosion / infinite-retry loops)
 * by deterministically classifying failure classes, enforcing hard per-effect and per-session
 * retry ceilings, and quarantining poison-pill effects into an inspectable Dead-Letter Queue (DLQ)
 * with explicit operator replay/discard gates.
 *
 * 100% deterministic, zero-LLM-judge — runs identically in Bun, Node, and Browser.
 */

export type RetryFailureClass =
  | "TRANSIENT_429_5XX"
  | "AUTH_401_403_HARD"
  | "SCHEMA_400_POISON"
  | "CONFLICT_409_DRIFT"
  | "AMBIGUOUS_504_LOCK";

export type RetryDecisionAction = "RETRY_AFTER_BACKOFF" | "QUARANTINE_DLQ" | "LOCK_AMBIGUOUS_RECONCILE";

export interface RetryPolicyConfig {
  maxAttemptsPerEffect: number;
  maxSessionRetryBudget: number;
  baseBackoffMs: number;
  maxBackoffMs: number;
}

export interface DlqEntry {
  effectKey: string;
  provider: string;
  operation: string;
  failureClass: RetryFailureClass;
  attempts: number;
  lastStatusCode: number;
  reason: string;
  quarantinedAt: string;
  status: "QUARANTINED" | "REPLAY_APPROVED" | "DISCARDED";
  operatorNote?: string;
}

export interface RetryEvaluationResult {
  action: RetryDecisionAction;
  failureClass: RetryFailureClass;
  attemptNumber: number;
  backoffMs: number;
  sessionRetriesUsed: number;
  dlqEntry?: DlqEntry;
  reason: string;
}

export const DEFAULT_RETRY_POLICY: RetryPolicyConfig = {
  maxAttemptsPerEffect: 4,
  maxSessionRetryBudget: 25,
  baseBackoffMs: 500,
  maxBackoffMs: 30_000,
};

/** Deterministically classify an HTTP/provider failure code into a retry taxonomy class. */
export function classifyRetryOutcome(statusCode: number): RetryFailureClass {
  if (statusCode === 504) return "AMBIGUOUS_504_LOCK";
  if (statusCode === 409) return "CONFLICT_409_DRIFT";
  if (statusCode === 401 || statusCode === 403) return "AUTH_401_403_HARD";
  if (statusCode === 429 || statusCode === 408 || (statusCode >= 500 && statusCode <= 599)) {
    return "TRANSIENT_429_5XX";
  }
  return "SCHEMA_400_POISON";
}

/** Deterministic bounded exponential backoff (optional Retry-After floor). */
export function computeDeterministicBackoffMs(
  attemptNumber: number,
  policy: RetryPolicyConfig,
  retryAfterMs = 0
): number {
  const exp = policy.baseBackoffMs * Math.pow(2, Math.max(0, attemptNumber - 1));
  const bounded = Math.min(policy.maxBackoffMs, exp);
  return Math.max(bounded, Math.min(policy.maxBackoffMs, Math.max(0, retryAfterMs)));
}

/**
 * Stateful per-session Runaway-Retry Circuit Breaker & Dead-Letter Queue (DLQ).
 */
export class RetryCircuitBreaker {
  private readonly policy: RetryPolicyConfig;
  private readonly attemptsByKey = new Map<string, number>();
  private readonly dlq = new Map<string, DlqEntry>();
  private sessionRetries = 0;

  constructor(policy: Partial<RetryPolicyConfig> = {}) {
    this.policy = { ...DEFAULT_RETRY_POLICY, ...policy };
  }

  recordFailure(input: {
    effectKey: string;
    provider: string;
    operation: string;
    statusCode: number;
    retryAfterMs?: number;
    nowIso?: string;
  }): RetryEvaluationResult {
    const nowIso = input.nowIso ?? new Date().toISOString();
    const existingDlq = this.dlq.get(input.effectKey);
    if (existingDlq && existingDlq.status === "QUARANTINED") {
      return {
        action: "QUARANTINE_DLQ",
        failureClass: existingDlq.failureClass,
        attemptNumber: existingDlq.attempts,
        backoffMs: 0,
        sessionRetriesUsed: this.sessionRetries,
        dlqEntry: existingDlq,
        reason: `Effect '${input.effectKey}' is already quarantined in DLQ (${existingDlq.failureClass}).`,
      };
    }

    const attempts = (this.attemptsByKey.get(input.effectKey) ?? 0) + 1;
    this.attemptsByKey.set(input.effectKey, attempts);
    const failureClass = classifyRetryOutcome(input.statusCode);

    // 504 timeout MUST lock for read-back reconciliation — never blind-retry!
    if (failureClass === "AMBIGUOUS_504_LOCK") {
      return {
        action: "LOCK_AMBIGUOUS_RECONCILE",
        failureClass,
        attemptNumber: attempts,
        backoffMs: 0,
        sessionRetriesUsed: this.sessionRetries,
        reason: "HTTP 504 timeout locked for provider read-back / webhook reconciliation (never blind-retried).",
      };
    }

    // Hard non-retryable poison pills quarantine on attempt #1 (0 wasted retries!)
    if (failureClass === "AUTH_401_403_HARD" || failureClass === "SCHEMA_400_POISON" || failureClass === "CONFLICT_409_DRIFT") {
      const entry = this.quarantine(input, failureClass, attempts, `Non-retryable ${failureClass} (HTTP ${input.statusCode})`, nowIso);
      return {
        action: "QUARANTINE_DLQ",
        failureClass,
        attemptNumber: attempts,
        backoffMs: 0,
        sessionRetriesUsed: this.sessionRetries,
        dlqEntry: entry,
        reason: entry.reason,
      };
    }

    // Transient 429/5xx: enforce per-effect AND per-session retry ceilings
    if (attempts >= this.policy.maxAttemptsPerEffect || this.sessionRetries >= this.policy.maxSessionRetryBudget) {
      const limitMsg =
        this.sessionRetries >= this.policy.maxSessionRetryBudget
          ? `Session retry budget exhausted (${this.sessionRetries}/${this.policy.maxSessionRetryBudget})`
          : `Per-effect max attempts reached (${attempts}/${this.policy.maxAttemptsPerEffect})`;
      const entry = this.quarantine(input, failureClass, attempts, limitMsg, nowIso);
      return {
        action: "QUARANTINE_DLQ",
        failureClass,
        attemptNumber: attempts,
        backoffMs: 0,
        sessionRetriesUsed: this.sessionRetries,
        dlqEntry: entry,
        reason: entry.reason,
      };
    }

    this.sessionRetries += 1;
    const backoffMs = computeDeterministicBackoffMs(attempts, this.policy, input.retryAfterMs ?? 0);
    return {
      action: "RETRY_AFTER_BACKOFF",
      failureClass,
      attemptNumber: attempts,
      backoffMs,
      sessionRetriesUsed: this.sessionRetries,
      reason: `Transient HTTP ${input.statusCode}: retry #${attempts} scheduled after ${backoffMs}ms.`,
    };
  }

  private quarantine(
    input: { effectKey: string; provider: string; operation: string; statusCode: number },
    failureClass: RetryFailureClass,
    attempts: number,
    reason: string,
    nowIso: string
  ): DlqEntry {
    const entry: DlqEntry = {
      effectKey: input.effectKey,
      provider: input.provider,
      operation: input.operation,
      failureClass,
      attempts,
      lastStatusCode: input.statusCode,
      reason,
      quarantinedAt: nowIso,
      status: "QUARANTINED",
    };
    this.dlq.set(input.effectKey, entry);
    return entry;
  }

  listDlq(): DlqEntry[] {
    return Array.from(this.dlq.values());
  }

  resolveDlq(effectKey: string, decision: "REPLAY_APPROVED" | "DISCARDED", operatorNote: string): DlqEntry {
    const entry = this.dlq.get(effectKey);
    if (!entry) throw new Error(`DLQ entry '${effectKey}' not found.`);
    const updated: DlqEntry = { ...entry, status: decision, operatorNote };
    this.dlq.set(effectKey, updated);
    if (decision === "REPLAY_APPROVED") {
      this.attemptsByKey.set(effectKey, 0);
    }
    return updated;
  }
}
