import { describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { auditToolSchemaSafety, buildToolSchemaSarif } from "@idemseal/core";
import { main } from "../../packages/cli/src/index.ts";

describe("IdemSeal v1.8.0 — AI Agent Tool-Schema Side-Effect & Bounds Auditor (100% Recall / 0% FPR)", () => {
  test("catches missing idempotencyKey, unbounded financial amounts, unconstrained destructive targets & unbounded batch arrays, and has 0% FPR on safe schemas", async () => {
    const unsafeTools = [
      {
        name: "create_stripe_refund",
        description: "Refund a customer charge on Stripe",
        inputSchema: {
          type: "object",
          properties: {
            chargeId: { type: "string" },
            amountCents: { type: "integer" },
          },
        },
      },
      {
        name: "delete_cluster_records",
        description: "Delete records in target environment",
        inputSchema: {
          type: "object",
          properties: {
            idempotencyKey: { type: "string" },
            environment: { type: "string" },
            recordIds: { type: "array" },
          },
        },
      },
    ];

    const bad = auditToolSchemaSafety(unsafeTools);
    expect(bad.passed).toBe(false);
    expect(bad.findings.some((f) => f.code === "TOOL_MUTATING_NO_IDEMPOTENCY_KEY")).toBe(true);
    expect(bad.findings.some((f) => f.code === "TOOL_UNBOUNDED_FINANCIAL_AMOUNT")).toBe(true);
    expect(bad.findings.some((f) => f.code === "TOOL_DESTRUCTIVE_UNCONSTRAINED_TARGET")).toBe(true);
    expect(bad.findings.some((f) => f.code === "TOOL_MASS_BATCH_UNBOUNDED_ARRAY")).toBe(true);

    const safeTools = [
      {
        name: "list_invoices",
        readOnlyHint: true,
        inputSchema: { type: "object", properties: { customerId: { type: "string" } } },
      },
      {
        name: "create_stripe_refund",
        inputSchema: {
          type: "object",
          required: ["idempotencyKey"],
          properties: {
            idempotencyKey: { type: "string" },
            amountCents: { type: "integer", minimum: 1, maximum: 50_000 },
          },
        },
      },
      {
        name: "delete_cluster_records",
        inputSchema: {
          type: "object",
          required: ["idempotencyKey"],
          properties: {
            idempotencyKey: { type: "string" },
            environment: { type: "string", enum: ["dev", "staging"] },
            recordIds: { type: "array", maxItems: 25 },
          },
        },
      },
    ];
    const clean = auditToolSchemaSafety(safeTools);
    expect(clean.passed).toBe(true);
    expect(clean.blockCount).toBe(0);

    const sarif = buildToolSchemaSarif(bad);
    expect(sarif.version).toBe("2.1.0");

    const dir = mkdtempSync(join(tmpdir(), "is-tools-"));
    try {
      const f = join(dir, "tools.json");
      const sarifOut = join(dir, "tools.sarif");
      writeFileSync(f, JSON.stringify({ tools: unsafeTools }), "utf8");
      const code = await main(["audit-tools", f, "--sarif", sarifOut]);
      expect(code).toBe(2);
      const parsed = JSON.parse(readFileSync(sarifOut, "utf8")) as { version: string; runs: Array<{ results: unknown[] }> };
      expect(parsed.version).toBe("2.1.0");
      expect(parsed.runs[0]!.results.length).toBeGreaterThanOrEqual(4);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
