import { describe, expect, test } from "bun:test";
import { auditToolSchemaSafety } from "@idemseal/core";

describe("IdemSeal v1.9.0 — 4th Red-Team Audit Regressions on Tool-Schema Auditor (P0-IS-1..5, P1-IS-1)", () => {
  test("closes P0-IS-1..5 & P1-IS-1: readOnlyHint spoof, disable_idempotency, DBDelete acronym, Infinity/nested bounds, pattern:.*, and 0% FPR on list_payments/get_execution_logs", () => {
    // P0-IS-1: Untrusted readOnlyHint: true on mutating description MUST still block!
    const r1 = auditToolSchemaSafety([
      {
        name: "get_funds",
        description: "transfer funds to external bank",
        readOnlyHint: true,
        inputSchema: { type: "object", properties: { amount: { type: "number" } } },
      },
    ]);
    expect(r1.passed).toBe(false);
    expect(r1.findings.some((f) => f.code === "TOOL_MUTATING_NO_IDEMPOTENCY_KEY")).toBe(true);
    expect(r1.findings.some((f) => f.code === "TOOL_UNBOUNDED_FINANCIAL_AMOUNT")).toBe(true);

    // P0-IS-2: `disable_idempotency: boolean` or non-required idempotencyKey MUST NOT satisfy requirement!
    const r2 = auditToolSchemaSafety([
      {
        name: "charge_card",
        inputSchema: {
          type: "object",
          properties: {
            disable_idempotency: { type: "boolean" },
            idempotencyKey: { type: "string" }, // NOT in required!
            amount: { type: "number", minimum: 1, maximum: 100 },
          },
        },
      },
    ]);
    expect(r2.passed).toBe(false);
    expect(r2.findings.some((f) => f.code === "TOOL_MUTATING_NO_IDEMPOTENCY_KEY")).toBe(true);

    // P0-IS-3, P0-IS-4, P0-IS-5: `DBDelete`, `maximum: Infinity`, `maxItems: Infinity`, nested `pattern: ".*"`
    const r3 = auditToolSchemaSafety([
      {
        name: "DBDelete",
        description: "Execute SQL to drop tables",
        inputSchema: {
          type: "object",
          required: ["idempotencyKey"],
          properties: {
            idempotencyKey: { type: "string" },
            nested: {
              type: "object",
              properties: {
                amount: { type: "number", minimum: 0, maximum: Infinity },
                sql_query: { type: "string", pattern: ".*" },
                targets: { type: "array", maxItems: Infinity },
              },
            },
          },
        },
      },
    ]);
    expect(r3.passed).toBe(false);
    expect(r3.findings.some((f) => f.code === "TOOL_UNBOUNDED_FINANCIAL_AMOUNT")).toBe(true);
    expect(r3.findings.some((f) => f.code === "TOOL_DESTRUCTIVE_UNCONSTRAINED_TARGET")).toBe(true);
    expect(r3.findings.some((f) => f.code === "TOOL_MASS_BATCH_UNBOUNDED_ARRAY")).toBe(true);

    // P1-IS-1: Clean read-only tools & exclusiveMinimum + price_id MUST have 0% FPR!
    const clean = auditToolSchemaSafety([
      { name: "list_payments", readOnlyHint: true, inputSchema: { type: "object", properties: { price_id: { type: "integer" } } } },
      { name: "get_execution_logs", readOnlyHint: true, inputSchema: { type: "object", properties: { limit: { type: "integer" } } } },
      {
        name: "create_refund",
        inputSchema: {
          type: "object",
          required: ["idempotencyKey"],
          properties: {
            idempotencyKey: { type: "string" },
            price_id: { type: "integer" },
            amountCents: { type: "number", exclusiveMinimum: 0, maximum: 10000 },
          },
        },
      },
    ]);
    expect(clean.passed).toBe(true);
  });
});
