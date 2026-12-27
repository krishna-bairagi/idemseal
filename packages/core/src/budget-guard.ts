/**
 * IdemSeal v0.7.0 / hardened v0.8.0 — Deterministic Financial Budget & Spend-Velocity Circuit Breaker.
 *
 * Hardened against ALL Claude Opus audit findings (P0-17, P0-18, P0-19 & P1s):
 *   - Strict policy validation (undefined / NaN / <=0 throws instead of silently disabling caps!)
 *   - Binds every seen `effectKey` to `(provider, amountCents, currency)` -> key-reuse mutation denied (`BUDGET_KEY_REUSE_MISMATCH`)
 *   - Checks `frozen` BEFORE idempotent replay!
 *   - Enforces monotonic, finite, non-negative `timestampMs` (`BUDGET_INVALID_TIMESTAMP`) & prunes expired sliding-window entries
 *   - Rejects non-ASCII / homoglyph / invisible-char provider spoofing (`"str\u0456pe"` -> `BUDGET_INVALID_PROVIDER`)
 *   - Enforces single-currency consistency (`BUDGET_CURRENCY_MISMATCH`).
 */

export type BudgetDenialCode =
  | "BUDGET_INVALID_AMOUNT"
  | "BUDGET_INVALID_TIMESTAMP"
  | "BUDGET_INVALID_PROVIDER"
  | "BUDGET_CURRENCY_MISMATCH"
  | "BUDGET_KEY_REUSE_MISMATCH"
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
  currency?: string;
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
  maxSingleEffectCents: 25_000,
  maxSessionSpendCents: 100_000,
  windowMs: 60_000,
  maxWindowSpendCents: 50_000,
  maxWindowEffectsCount: 10,
  currency: "usd",
};

const ASCII_PROVIDER_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;

function sanitizeBudgetPolicy(partial: Partial<BudgetVelocityPolicy>): BudgetVelocityPolicy {
  const merged: BudgetVelocityPolicy = { ...DEFAULT_BUDGET_POLICY };
  for (const k of [
    "maxSingleEffectCents",
    "maxSessionSpendCents",
    "windowMs",
    "maxWindowSpendCents",
    "maxWindowEffectsCount",
  ] as const) {
    if (k in partial && partial[k] !== undefined) {
      const v = partial[k]!;
      if (!Number.isSafeInteger(v) || v <= 0) {
        throw new Error(`Invalid BudgetVelocityPolicy.${k}: expected positive safe integer, got ${String(v)}`);
      }
      merged[k] = v;
    }
  }
  if (partial.currency !== undefined) {
    merged.currency = partial.currency.trim().toLowerCase();
  }
  if (partial.perProviderCapsCents !== undefined) {
    const cleanCaps: Record<string, number> = {};
    for (const [prov, cap] of Object.entries(partial.perProviderCapsCents)) {
      if (!Number.isSafeInteger(cap) || cap < 0) {
        throw new Error(`Invalid perProviderCapsCents['${prov}']: expected non-negative safe integer.`);
      }
      cleanCaps[prov.trim().toLowerCase()] = cap;
    }
    merged.perProviderCapsCents = cleanCaps;
  }
  return merged;
}

/**
 * Stateful deterministic per-session Financial Budget & Spend-Velocity Circuit Breaker.
 */
export class BudgetVelocityGuard {
  private readonly policy: BudgetVelocityPolicy;
  private readonly history: SpendEventInput[] = [];
  private readonly seenEffectTuple = new Map<string, string>();
  private readonly spendByProvider = new Map<string, number>();
  private sessionSpendCents = 0;
  private lastTimestampMs: number | null = null;
  private frozen = false;
  private freezeReason = "";

  constructor(policy: Partial<BudgetVelocityPolicy> = {}) {
    this.policy = sanitizeBudgetPolicy(policy);
  }

  evaluate(event: SpendEventInput): BudgetEvaluationResult {
    const rawProvider = typeof event.provider === "string" ? event.provider : "";
    const provider = rawProvider.trim().toLowerCase();
    const providerSpend = this.spendByProvider.get(provider) ?? 0;

    if (!ASCII_PROVIDER_RE.test(provider) || /[\p{Cf}]/u.test(rawProvider)) {
      return this.deny(
        "BUDGET_INVALID_PROVIDER",
        providerSpend,
        0,
        0,
        `Rejected non-ASCII or malformed provider identifier '${rawProvider}' (prevents homoglyph cap bypass).`
      );
    }

    if (!Number.isSafeInteger(event.amountCents) || event.amountCents < 0) {
      return this.deny("BUDGET_INVALID_AMOUNT", providerSpend, 0, 0, `Invalid non-safe-integer amountCents: ${String(event.amountCents)}`);
    }

    if (!Number.isFinite(event.timestampMs) || event.timestampMs < 0) {
      return this.deny("BUDGET_INVALID_TIMESTAMP", providerSpend, 0, 0, `Invalid negative or non-finite timestampMs: ${String(event.timestampMs)}`);
    }
    if (this.lastTimestampMs !== null && event.timestampMs < this.lastTimestampMs) {
      return this.deny(
        "BUDGET_INVALID_TIMESTAMP",
        providerSpend,
        0,
        0,
        `Backdated timestampMs (${event.timestampMs} < ${this.lastTimestampMs}) rejected to prevent velocity window evasion.`
      );
    }

    const currency = (event.currency ?? this.policy.currency ?? "usd").trim().toLowerCase();
    if (this.policy.currency && currency !== this.policy.currency) {
      return this.deny(
        "BUDGET_CURRENCY_MISMATCH",
        providerSpend,
        0,
        0,
        `Currency '${currency}' does not match policy currency '${this.policy.currency}'.`
      );
    }

    const win = this.windowStats(event.timestampMs);

    // P0-18: Check frozen BEFORE idempotent replay!
    if (this.frozen) {
      return this.deny("BUDGET_FROZEN_BY_SPIKE", providerSpend, win.spend, win.count, `Session budget frozen: ${this.freezeReason}`);
    }

    // P0-18: Verify exact (provider, amountCents, currency) tuple on key reuse!
    const tupleSig = `${provider}|${event.amountCents}|${currency}`;
    const priorTuple = this.seenEffectTuple.get(event.effectKey);
    if (priorTuple !== undefined) {
      if (priorTuple !== tupleSig) {
        return this.deny(
          "BUDGET_KEY_REUSE_MISMATCH",
          providerSpend,
          win.spend,
          win.count,
          `Effect key '${event.effectKey}' reused with mutated (provider/amount/currency) tuple (${tupleSig} != ${priorTuple}).`
        );
      }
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

    // Commit spend & advance monotonic watermark
    this.lastTimestampMs = event.timestampMs;
    this.seenEffectTuple.set(event.effectKey, tupleSig);
    this.history.push({ ...event, provider, currency });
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
    // Prune expired events to maintain O(active window) memory & time
    while (this.history.length > 0 && this.history[0]!.timestampMs < floor) {
      this.history.shift();
    }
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

/**
 * Formats IdemSeal Financial Budget & Spend-Velocity evaluations into OASIS SARIF 2.1.0
 * for GitHub Code Scanning / CI annotations.
 */
export function buildBudgetGuardSarif(
  evaluations: BudgetEvaluationResult[],
  artifactUri = "spend-events.json",
  version = "0.9.0"
): Record<string, unknown> {
  const denied = evaluations.filter((e) => !e.allowed);
  const ruleMap = new Map<string, Record<string, unknown>>();
  for (const e of denied) {
    const id = `IDEMSEAL.${e.code}`;
    if (!ruleMap.has(id)) {
      ruleMap.set(id, {
        id,
        shortDescription: { text: `IdemSeal financial budget guard rule: ${e.code}` },
        defaultConfiguration: { level: "error" },
      });
    }
  }
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "IdemSeal",
            version,
            informationUri: "https://github.com/krishna-bairagi/idemseal",
            rules: Array.from(ruleMap.values()),
          },
        },
        results: denied.map((e) => ({
          ruleId: `IDEMSEAL.${e.code}`,
          level: "error",
          message: { text: e.reason },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: artifactUri },
                region: { startLine: 1 },
              },
            },
          ],
          properties: {
            code: e.code,
            sessionSpendCents: e.sessionSpendCents,
            windowSpendCents: e.windowSpendCents,
            frozen: e.frozen,
          },
        })),
      },
    ],
  };
}
