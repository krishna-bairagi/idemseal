import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  BudgetVelocityGuard,
  RetryCircuitBreaker,
  buildBudgetGuardSarif,
  buildDlqQuarantineSarif,
} from "@idemseal/core";
import { main as cliMain } from "../../packages/cli/src/index.ts";

describe("IdemSeal v0.9.0 — SARIF 2.1.0 Code Scanning Output for Budget Guard & DLQ Breaker", () => {
  test("`idemseal budget-eval --sarif` and `idemseal dlq-eval --sarif` emit valid OASIS SARIF 2.1.0", async () => {
    const dir = mkdtempSync(join(tmpdir(), "idemseal-sarif-"));
    try {
      const budgetPath = join(dir, "spend.json");
      const dlqPath = join(dir, "failures.json");
      const budgetSarifPath = join(dir, "out", "budget.sarif");
      const dlqSarifPath = join(dir, "out", "dlq.sarif");

      const spendEvents = [
        { effectKey: "k1", provider: "stripe", amountCents: 90_000, timestampMs: 1_000 },
      ];
      const failureEvents = [
        { effectKey: "f1", provider: "stripe", operation: "charge", statusCode: 400 },
      ];
      writeFileSync(budgetPath, JSON.stringify(spendEvents), "utf8");
      writeFileSync(dlqPath, JSON.stringify(failureEvents), "utf8");

      const guard = new BudgetVelocityGuard({ maxSingleEffectCents: 50_000 });
      const bSarif = buildBudgetGuardSarif(spendEvents.map((e) => guard.evaluate(e)), "spend.json", "0.9.0") as {
        version: string;
        runs: Array<{ tool: { driver: { name: string } }; results: Array<{ ruleId: string }> }>;
      };
      expect(bSarif.version).toBe("2.1.0");
      expect(bSarif.runs[0]!.results[0]!.ruleId).toBe("IDEMSEAL.BUDGET_SINGLE_EFFECT_EXCEEDED");

      const breaker = new RetryCircuitBreaker();
      const dSarif = buildDlqQuarantineSarif(failureEvents.map((e) => breaker.recordFailure(e)), "failures.json", "0.9.0") as typeof bSarif;
      expect(dSarif.version).toBe("2.1.0");
      expect(dSarif.runs[0]!.results[0]!.ruleId).toBe("IDEMSEAL.QUARANTINE_DLQ");

      const c1 = await cliMain(["budget-eval", budgetPath, "--max-session-cents", "50000", "--sarif", budgetSarifPath]);
      const c2 = await cliMain(["dlq-eval", dlqPath, "--sarif", dlqSarifPath]);
      expect(c1).toBe(2);
      expect(c2).toBe(2);

      const w1 = JSON.parse(readFileSync(budgetSarifPath, "utf8")) as typeof bSarif;
      const w2 = JSON.parse(readFileSync(dlqSarifPath, "utf8")) as typeof bSarif;
      expect(w1.runs[0]!.results.length).toBe(1);
      expect(w2.runs[0]!.results.length).toBe(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
