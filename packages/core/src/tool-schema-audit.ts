/**
 * IdemSeal v1.8.0 — Deterministic AI Agent Tool-Schema Side-Effect & Bounds Auditor (`auditToolSchemaSafety`).
 *
 * Audits OpenAI / Anthropic / MCP tool JSON Schemas BEFORE exposing them to an autonomous agent:
 *   - `TOOL_MUTATING_NO_IDEMPOTENCY_KEY`: Mutating external tool lacks `idempotencyKey`/`effectKey`/`requestId`
 *   - `TOOL_UNBOUNDED_FINANCIAL_AMOUNT`: Financial amount field lacks `maximum` cap or allows negative numbers (`minimum < 0`/missing)
 *   - `TOOL_DESTRUCTIVE_UNCONSTRAINED_TARGET`: Destructive/admin tool accepts unconstrained free-text `environment`/`target`/`sql`/`command`
 *   - `TOOL_MASS_BATCH_UNBOUNDED_ARRAY`: Mutating batch tool takes an array parameter without `maxItems`
 */

export type ToolSchemaRuleCode =
  | "TOOL_MUTATING_NO_IDEMPOTENCY_KEY"
  | "TOOL_UNBOUNDED_FINANCIAL_AMOUNT"
  | "TOOL_DESTRUCTIVE_UNCONSTRAINED_TARGET"
  | "TOOL_MASS_BATCH_UNBOUNDED_ARRAY";

export interface AgentToolJsonSchemaProp {
  type?: string;
  minimum?: number;
  maximum?: number;
  exclusiveMaximum?: number;
  maxItems?: number;
  enum?: unknown[];
  pattern?: string;
  description?: string;
}

export interface AgentToolDefinition {
  name: string;
  description?: string;
  readOnlyHint?: boolean;
  inputSchema?: {
    type?: string;
    properties?: Record<string, AgentToolJsonSchemaProp | undefined>;
    required?: string[];
  };
}

export interface ToolSchemaFinding {
  toolName: string;
  property?: string;
  code: ToolSchemaRuleCode;
  severity: "block" | "warn";
  reason: string;
  remediation: string;
}

export interface ToolSchemaAuditReport {
  schemaVersion: "idemseal.tool_schema_audit.v1";
  passed: boolean;
  toolsScanned: number;
  blockCount: number;
  findings: ToolSchemaFinding[];
}

const MUTATING_NAME_RE =
  /(?:^|[_-])(create|charge|refund|transfer|payout|wire|pay|send|post|delete|remove|destroy|drop|cancel|deploy|publish|issue|mint|revoke|grant|update|mutate|batch|bulk)(?:$|[_-]|[A-Z])/i;
const READ_ONLY_NAME_RE = /^(?:get|list|read|search|find|fetch|query|describe|inspect|check|count)[_-]?/i;
const IDEM_KEY_RE = /(?:idempotency|effect_?key|request_?id|dedup|client_?mutation_?id|nonce)/i;
const FINANCIAL_PROP_RE = /(?:amount|price|total|payout|refund|cents|usd|cost|budget|fee|deposit)/i;
const DESTRUCTIVE_NAME_RE = /(?:delete|destroy|drop|purge|wipe|terminate|deploy|exec|run_sql|admin)/i;
const DANGEROUS_FREE_TEXT_PROP_RE = /^(?:env|environment|target|cluster|namespace|sql|query|command|cmd|shell)$/i;

function splitCamel(s: string): string {
  return s.replace(/([a-z0-9])([A-Z])/g, "$1_$2");
}

export function auditToolSchemaSafety(tools: AgentToolDefinition[]): ToolSchemaAuditReport {
  const findings: ToolSchemaFinding[] = [];

  for (const tool of tools) {
    if (!tool || typeof tool.name !== "string") continue;
    const normName = splitCamel(tool.name);
    const desc = tool.description ?? "";
    const props = tool.inputSchema?.properties ?? {};
    const propEntries = Object.entries(props);

    const looksReadOnly = READ_ONLY_NAME_RE.test(normName) && !MUTATING_NAME_RE.test(normName) && tool.readOnlyHint === true;
    const isMutating = !looksReadOnly && (MUTATING_NAME_RE.test(normName) || /\b(?:charge|refund|transfer|send email|delete|deploy|create order)\b/i.test(desc));
    const isDestructive = DESTRUCTIVE_NAME_RE.test(normName);

    if (!isMutating && !isDestructive) continue;

    // 1. Mutating tool without idempotency key parameter
    const hasIdemKey = propEntries.some(([k]) => IDEM_KEY_RE.test(splitCamel(k)));
    if (isMutating && !hasIdemKey) {
      findings.push({
        toolName: tool.name,
        code: "TOOL_MUTATING_NO_IDEMPOTENCY_KEY",
        severity: "block",
        reason: `Mutating tool '${tool.name}' exposes no idempotencyKey / effectKey / requestId parameter (retries can execute duplicate external side effects).`,
        remediation: `Add a required 'idempotencyKey' (or 'effectKey') string property to '${tool.name}.inputSchema' and bind it through IdemSeal.`,
      });
    }

    for (const [propName, schema] of propEntries) {
      if (!schema || typeof schema !== "object") continue;
      const normProp = splitCamel(propName);

      // 2. Unbounded financial amount
      if (FINANCIAL_PROP_RE.test(normProp) && (schema.type === "number" || schema.type === "integer")) {
        const hasUpper = typeof schema.maximum === "number" || typeof schema.exclusiveMaximum === "number";
        const hasSafeLower = typeof schema.minimum === "number" && schema.minimum >= 0;
        if (!hasUpper || !hasSafeLower) {
          findings.push({
            toolName: tool.name,
            property: propName,
            code: "TOOL_UNBOUNDED_FINANCIAL_AMOUNT",
            severity: "block",
            reason: `Financial property '${tool.name}.${propName}' is missing safe bounds (minimum>=0 and maximum cap).`,
            remediation: `Set explicit 'minimum: 1' (or 0) and a strict 'maximum' cap on '${tool.name}.${propName}' and enforce BudgetVelocityGuard at runtime.`,
          });
        }
      }

      // 3. Destructive tool with unconstrained free-text target/env/sql/command
      if (isDestructive && DANGEROUS_FREE_TEXT_PROP_RE.test(normProp) && schema.type === "string") {
        const hasEnum = Array.isArray(schema.enum) && schema.enum.length > 0;
        const hasPattern = typeof schema.pattern === "string" && schema.pattern.length > 0;
        if (!hasEnum && !hasPattern) {
          findings.push({
            toolName: tool.name,
            property: propName,
            code: "TOOL_DESTRUCTIVE_UNCONSTRAINED_TARGET",
            severity: "block",
            reason: `Destructive tool '${tool.name}' accepts unconstrained free-text string for '${propName}' (no enum or regex pattern).`,
            remediation: `Constrain '${tool.name}.${propName}' with an explicit allowlisted 'enum' or strict regex 'pattern'.`,
          });
        }
      }

      // 4. Mutating batch tool with unbounded array
      if (schema.type === "array" && !(typeof schema.maxItems === "number" && schema.maxItems > 0)) {
        findings.push({
          toolName: tool.name,
          property: propName,
          code: "TOOL_MASS_BATCH_UNBOUNDED_ARRAY",
          severity: "block",
          reason: `Mutating tool '${tool.name}' accepts array '${propName}' without a 'maxItems' cap (risks runaway mass mutation in 1 call).`,
          remediation: `Add a strict 'maxItems' bound (e.g., maxItems: 50) on '${tool.name}.${propName}'.`,
        });
      }
    }
  }

  const blockCount = findings.filter((f) => f.severity === "block").length;
  return {
    schemaVersion: "idemseal.tool_schema_audit.v1",
    passed: blockCount === 0,
    toolsScanned: tools.length,
    blockCount,
    findings,
  };
}

export function buildToolSchemaSarif(report: ToolSchemaAuditReport, artifactUri = "tools.json", version = "1.8.0"): Record<string, unknown> {
  const ruleMap = new Map<string, Record<string, unknown>>();
  for (const f of report.findings) {
    const id = `IDEMSEAL.${f.code}`;
    if (!ruleMap.has(id)) {
      ruleMap.set(id, {
        id,
        shortDescription: { text: `IdemSeal tool-schema safety rule: ${f.code}` },
        defaultConfiguration: { level: f.severity === "block" ? "error" : "warning" },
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
            name: "IdemSeal Tool-Schema Auditor",
            version,
            informationUri: "https://github.com/krishna-bairagi/idemseal",
            rules: [...ruleMap.values()],
          },
        },
        results: report.findings.map((f) => ({
          ruleId: `IDEMSEAL.${f.code}`,
          level: f.severity === "block" ? "error" : "warning",
          message: { text: `${f.reason} ${f.remediation}` },
          locations: [{ physicalLocation: { artifactLocation: { uri: artifactUri } } }],
        })),
      },
    ],
  };
}
