/**
 * IdemSeal v0.7.0 — Deterministic Financial Budget & Spend-Velocity Circuit Breaker.
 *
 * Defends against runaway autonomous agents burning tens of thousands of dollars via
 * distinct valid idempotency keys (e.g. 40 separate Stripe charges, refunds, or SMS blasts
 * in 60 seconds). All amounts are strict safe integer minor units (cents).
 *
 * 100% deterministic, zero-dependency, runs identically in Bun, Node, and Browser.
 */

export type BudgetDenialCode =
  | "BUDGET_INVALID_AMOUNT"
  | "BUDGET_FROZEN_BY_SPIKE"
  | "BUDGET_SINGLE_EFFECT_EXCEEDED"
  | "BUDGET_SESSION_CAP_EXCEEDED"
  | "BUDGET_VELOCITY_SPEND_EXCEEDED"
  | "BUDGET_VELOCITY_COUNT_EXCEEDED"
  | "BUDGET_PROVIDER_CAP_EXCEEDED";

export interface BudgetVelocityPolicy {
  maxSingleEffectCents: number;
  maxSessionSpendCents: number;
  windowMs: number;
  maxWindowSpendCents: number;
  maxWindowEffectsCount: number;
  perProviderCapsCents?: Record<string, number>;
}

export interface SpendEventInput {
  effectKey: string;
  provider: string;
  amountCents: number;
  currency?: string;
  timestampMs: number;
}

export interface BudgetEvaluationResult {
  allowed: boolean;
  code: "BUDGET_ALLOW" | BudgetDenialCode;
  sessionSpendCents: number;
  windowSpendCents: number;
  windowCount: number;
  providerSpendCents: number;
  frozen: boolean;
  reason: string;
}

export const DEFAULT_BUDGET_POLICY: BudgetVelocityPolicy = {
  maxSingleEffectCents: 25_000, // $250
  maxSessionSpendCents: 100_000, // $1,000
  windowMs: 60_000, // 1 minute sliding window
  maxWindowSpendCents: 50_000, // $500/min
  maxWindowEffectsCount: 10, // 10 financial calls/min
};

/**
 * Stateful deterministic per-session Financial Budget & Spend-Velocity Circuit Breaker.
 */
export class BudgetVelocityGuard {
  private readonly policy: BudgetVelocityPolicy;
  private readonly history: SpendEventInput[] = [];
  private readonly seenKeys = new Set<string>();
  private readonly spendByProvider = new Map<string, number>();
  private sessionSpendCents = 0;
  private frozen = false;
  private freezeReason = "";

  constructor(policy: Partial<BudgetVelocityPolicy> = {}) {
    this.policy = { ...DEFAULT_BUDGET_POLICY, ...policy };
  }

  evaluate(event: SpendEventInput): BudgetEvaluationResult {
    const provider = event.provider.trim().toLowerCase();
    const providerSpend = this.spendByProvider.get(provider) ?? 0;

    if (!Number.isSafeInteger(event.amountCents) || event.amountCents < 0) {
      return this.deny("BUDGET_INVALID_AMOUNT", providerSpend, 0, 0, `Invalid non-safe-integer amountCents: ${String(event.amountCents)}`);
    }

    // Idempotent duplicate key does not double-charge budget!
    if (this.seenKeys.has(event.effectKey)) {
      const win = this.windowStats(event.timestampMs);
      return {
        allowed: true,
        code: "BUDGET_ALLOW",
        sessionSpendCents: this.sessionSpendCents,
        windowSpendCents: win.spend,
        windowCount: win.count,
        providerSpendCents: providerSpend,
        frozen: this.frozen,
        reason: `Idempotent replay of already-budgeted effect '${event.effectKey}' ($0 incremental spend).`,
      };
    }

    const win = this.windowStats(event.timestampMs);
    if (this.frozen) {
      return this.deny("BUDGET_FROZEN_BY_SPIKE", providerSpend, win.spend, win.count, `Session budget frozen: ${this.freezeReason}`);
    }
    if (event.amountCents > this.policy.maxSingleEffectCents) {
      return this.deny(
        "BUDGET_SINGLE_EFFECT_EXCEEDED",
        providerSpend,
        win.spend,
        win.count,
        `Effect '${event.effectKey}' (${event.amountCents}¢) exceeds maxSingleEffectCents (${this.policy.maxSingleEffectCents}¢).`
      );
    }
    if (this.sessionSpendCents + event.amountCents > this.policy.maxSessionSpendCents) {
      this.freeze(`Session spend cap ${this.policy.maxSessionSpendCents}¢ exceeded`);
      return this.deny(
        "BUDGET_SESSION_CAP_EXCEEDED",
        providerSpend,
        win.spend,
        win.count,
        `Projected session spend ${this.sessionSpendCents + event.amountCents}¢ exceeds cap ${this.policy.maxSessionSpendCents}¢.`
      );
    }
    if (win.spend + event.amountCents > this.policy.maxWindowSpendCents) {
      this.freeze(`Sliding-window spend cap ${this.policy.maxWindowSpendCents}¢/${this.policy.windowMs}ms exceeded`);
      return this.deny(
        "BUDGET_VELOCITY_SPEND_EXCEEDED",
        providerSpend,
        win.spend,
        win.count,
        `Sliding-window spend ${win.spend + event.amountCents}¢ exceeds velocity limit ${this.policy.maxWindowSpendCents}¢.`
      );
    }
    if (win.count + 1 > this.policy.maxWindowEffectsCount) {
      this.freeze(`Sliding-window effect count cap ${this.policy.maxWindowEffectsCount}/${this.policy.windowMs}ms exceeded`);
      return this.deny(
        "BUDGET_VELOCITY_COUNT_EXCEEDED",
        providerSpend,
        win.spend,
        win.count,
        `Sliding-window effect count ${win.count + 1} exceeds velocity limit ${this.policy.maxWindowEffectsCount}.`
      );
    }
    const providerCap = this.policy.perProviderCapsCents?.[provider];
    if (typeof providerCap === "number" && providerSpend + event.amountCents > providerCap) {
      return this.deny(
        "BUDGET_PROVIDER_CAP_EXCEEDED",
        providerSpend,
        win.spend,
        win.count,
        `Provider '${provider}' spend ${providerSpend + event.amountCents}¢ exceeds cap ${providerCap}¢.`
      );
    }

    // Commit spend
    this.seenKeys.add(event.effectKey);
    this.history.push({ ...event, provider });
    this.sessionSpendCents += event.amountCents;
    const nextProviderSpend = providerSpend + event.amountCents;
    this.spendByProvider.set(provider, nextProviderSpend);

    return {
      allowed: true,
      code: "BUDGET_ALLOW",
      sessionSpendCents: this.sessionSpendCents,
      windowSpendCents: win.spend + event.amountCents,
      windowCount: win.count + 1,
      providerSpendCents: nextProviderSpend,
      frozen: false,
      reason: `Allowed ${event.amountCents}¢ on '${provider}' (session=${this.sessionSpendCents}/${this.policy.maxSessionSpendCents}¢).`,
    };
  }

  unfreeze(operatorNote: string): void {
    if (!operatorNote.trim()) throw new Error("Operator note required to unfreeze budget breaker.");
    this.frozen = false;
    this.freezeReason = "";
  }

  private freeze(reason: string): void {
    this.frozen = true;
    this.freezeReason = reason;
  }

  private windowStats(nowMs: number): { spend: number; count: number } {
    const floor = nowMs - this.policy.windowMs;
    let spend = 0;
    let count = 0;
    for (const h of this.history) {
      if (h.timestampMs >= floor && h.timestampMs <= nowMs) {
        spend += h.amountCents;
        count += 1;
      }
    }
    return { spend, count };
  }

  private deny(
    code: BudgetDenialCode,
    providerSpendCents: number,
    windowSpendCents: number,
    windowCount: number,
    reason: string
  ): BudgetEvaluationResult {
    return {
      allowed: false,
      code,
      sessionSpendCents: this.sessionSpendCents,
      windowSpendCents,
      windowCount,
      providerSpendCents,
      frozen: this.frozen,
      reason,
    };
  }
}
