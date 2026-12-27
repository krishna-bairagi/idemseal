import { ManifestRegistry } from "./manifests.ts";
import type { EffectRecord, ProviderOperationSpec } from "./types.ts";

export interface PolicyReplayOverride {
  provider: string;
  operation: string;
  approvalThresholdCents?: number;
  deferrableInSaga?: boolean;
  supportsReadBack?: boolean;
}

export interface PolicyReplayDiffEntry {
  effectKey: string;
  provider: string;
  operation: string;
  originalState: EffectRecord["state"];
  wouldNowRequireApproval: boolean;
  wouldNowEscrowInSaga: boolean;
  wouldNowEscalateOn504: boolean;
  reasons: string[];
}

export interface PolicyReplayReport {
  totalEvaluated: number;
  newlyApprovalGated: number;
  newlyEscrowed: number;
  newlyEscalatedRisk: number;
  entries: PolicyReplayDiffEntry[];
}

/**
 * Historical Policy What-If Replay Engine (`idemseal replay` / `POST /api/replay`):
 * Evaluates recorded ledger effects against candidate approval thresholds, Escrow Outbox rules,
 * and read-back requirements BEFORE rolling out stricter production policies!
 */
export function replayLedgerPolicy(
  effects: EffectRecord[],
  overrides: PolicyReplayOverride[],
  baseRegistry = new ManifestRegistry()
): PolicyReplayReport {
  const overrideMap = new Map<string, PolicyReplayOverride>();
  for (const ov of overrides) {
    overrideMap.set(`${ov.provider.trim().toLowerCase()}:${ov.operation.trim().toLowerCase()}`, ov);
  }

  const entries: PolicyReplayDiffEntry[] = [];
  let newlyApprovalGated = 0;
  let newlyEscrowed = 0;
  let newlyEscalatedRisk = 0;

  for (const eff of effects) {
    const key = `${eff.provider.toLowerCase()}:${eff.operation.toLowerCase()}`;
    const baseSpec: ProviderOperationSpec | undefined = baseRegistry.get(eff.provider, eff.operation);
    const ov = overrideMap.get(key);

    const oldThreshold = baseSpec?.approvalThresholdCents;
    const newThreshold = ov?.approvalThresholdCents ?? oldThreshold;
    const amt = typeof eff.args.amount_cents === "number" ? eff.args.amount_cents : NaN;

    const oldApproval = oldThreshold !== undefined && Number.isFinite(amt) && amt >= oldThreshold;
    const newApproval = newThreshold !== undefined && Number.isFinite(amt) && amt >= newThreshold;
    const wouldNowRequireApproval = !oldApproval && newApproval;

    const oldEscrow = Boolean(baseSpec?.deferrableInSaga && eff.sagaId);
    const newEscrow = Boolean((ov?.deferrableInSaga ?? baseSpec?.deferrableInSaga) && eff.sagaId);
    const wouldNowEscrowInSaga = !oldEscrow && newEscrow;

    const oldReadBack = baseSpec?.supportsReadBack ?? false;
    const newReadBack = ov?.supportsReadBack ?? oldReadBack;
    const hadAmbiguous = eff.journal.some((j) => j.toState === "UNKNOWN_AMBIGUOUS");
    const wouldNowEscalateOn504 = hadAmbiguous && oldReadBack && !newReadBack;

    const reasons: string[] = [];
    if (wouldNowRequireApproval) {
      newlyApprovalGated++;
      reasons.push(`Amount ${amt}¢ >= new WYSIWYS approval threshold (${newThreshold}¢ vs old ${oldThreshold ?? "none"}¢).`);
    }
    if (wouldNowEscrowInSaga) {
      newlyEscrowed++;
      reasons.push(`Operation inside saga '${eff.sagaId}' would now be held in Deferred Escrow Outbox.`);
    }
    if (wouldNowEscalateOn504) {
      newlyEscalatedRisk++;
      reasons.push(`Historical 504 UNKNOWN_AMBIGUOUS event would now ESCALATE without read-back.`);
    }

    if (reasons.length > 0) {
      entries.push({
        effectKey: eff.effectKey,
        provider: eff.provider,
        operation: eff.operation,
        originalState: eff.state,
        wouldNowRequireApproval,
        wouldNowEscrowInSaga,
        wouldNowEscalateOn504,
        reasons,
      });
    }
  }

  return {
    totalEvaluated: effects.length,
    newlyApprovalGated,
    newlyEscrowed,
    newlyEscalatedRisk,
    entries,
  };
}
