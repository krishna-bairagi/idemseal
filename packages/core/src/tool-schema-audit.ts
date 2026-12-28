/**
 * IdemSeal v1.9.0 — Red-Team Hardened AI Agent Tool-Schema Side-Effect & Bounds Auditor.
 *
 * Hardened against ALL 4th Independent Red-Team Audit findings (P0-IS-1..5, P1-IS-1):
 *   - P0-IS-1: Untrusted `readOnlyHint: true` NEVER overrides `isDestructive`, `destructiveHint: true`, or mutating descriptions.
 *   - P0-IS-2: Idempotency key MUST be listed in `inputSchema.required`, have `type: "string"` (no empty-only enum/maxLength 0),
 *     and rejects negation/unrelated keys (`disable_idempotency`, `skip_dedup`, `pull_request_id`).
 *   - P0-IS-3: Acronym-aware `splitCamel` (`DBDelete` -> `db_delete`), expanded mutating & destructive verb lists + description scan.
 *   - P0-IS-4: Rejects `Infinity`/`NaN`/negative bounds, supports `exclusiveMinimum >= 0`, array `type` (`["number","null"]`),
 *     string financial amounts, and recursively traverses nested `properties`, `items`, `anyOf`, `oneOf`, `allOf`.
 *   - P0-IS-5: Rejects match-all regex patterns (`.*`, `.+`, `[\s\S]*`) and wildcard enums (`["*"]`, `[""]`, `[null]`),
 *     broadens token-matched dangerous target names (`sql_query`, `target_env`, `shell_command`, `file_path`, `bucket`, etc.).
 *   - P1-IS-1: Token-boundary matching on lowercased split identifiers gives 0% FPR on `list_payments`, `get_refund_status`,
 *     `get_execution_logs`, `get_deployment_status`, and integer IDs/counts (`price_id`, `refund_count`, `budget_year`).
 */

export type ToolSchemaRuleCode =
  | "TOOL_MUTATING_NO_IDEMPOTENCY_KEY"
  | "TOOL_UNBOUNDED_FINANCIAL_AMOUNT"
  | "TOOL_DESTRUCTIVE_UNCONSTRAINED_TARGET"
  | "TOOL_MASS_BATCH_UNBOUNDED_ARRAY";

export interface AgentToolJsonSchemaProp {
  type?: string | string[];
  minimum?: number;
  exclusiveMinimum?: number;
  maximum?: number;
  exclusiveMaximum?: number;
  maxLength?: number;
  maxItems?: number;
  enum?: unknown[];
  pattern?: string;
  description?: string;
  properties?: Record<string, AgentToolJsonSchemaProp | undefined>;
  required?: string[];
  items?: AgentToolJsonSchemaProp;
  anyOf?: AgentToolJsonSchemaProp[];
  oneOf?: AgentToolJsonSchemaProp[];
  allOf?: AgentToolJsonSchemaProp[];
}

export interface AgentToolDefinition {
  name: string;
  description?: string;
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  inputSchema?: AgentToolJsonSchemaProp;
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

const MUTATING_TOKENS = new Set([
  "create", "charge", "refund", "transfer", "payout", "wire", "pay", "send", "post", "put", "patch",
  "write", "insert", "upsert", "set", "approve", "submit", "purchase", "bill", "invoice", "debit",
  "credit", "withdraw", "deposit", "email", "notify", "delete", "remove", "destroy", "drop", "purge",
  "wipe", "terminate", "cancel", "deploy", "publish", "issue", "mint", "revoke", "grant", "update",
  "mutate", "batch", "bulk", "execute", "exec", "run", "invoke", "trigger", "rollback", "migrate",
  "truncate", "rm", "kill", "reset", "flush",
]);

const DESTRUCTIVE_TOKENS = new Set([
  "delete", "destroy", "drop", "purge", "wipe", "terminate", "deploy", "exec", "execute", "admin",
  "truncate", "rm", "kill", "reset", "flush", "revoke", "rollback", "migrate", "eval", "shell", "bash", "sudo",
]);

const READ_ONLY_PREFIX_TOKENS = new Set([
  "get", "list", "read", "search", "find", "fetch", "query", "describe", "inspect", "check", "count", "view", "show",
]);

const MUTATING_DESC_RE =
  /\b(?:charge|refund|transfer\s+funds|wire\s+money|payout|send\s+(?:an?\s+)?email|delete\s+(?:records?|users?|tables?|clusters?)|drop\s+tables?|execute\s+sql|deploy\s+to|create\s+(?:an?\s+)?order|mutate|revoke)\b/i;

const DESTRUCTIVE_DESC_RE =
  /\b(?:permanently\s+delete|drop\s+tables?|truncate|destroy|wipe|purge|terminate|execute\s+(?:raw\s+)?(?:sql|shell|command)|deploy\s+to\s+prod)\b/i;

const POSITIVE_IDEM_RE = /^(?:idempotency_?key|effect_?key|dedup(?:lication)?_?key|client_?mutation_?id|request_?id|intent_?nonce|idempotency_?token)$/i;
const NEGATED_IDEM_RE = /^(?:disable|skip|ignore|no|bypass|parent|pull|change|support)_/i;

const FINANCIAL_TOKENS = new Set([
  "amount", "price", "total", "payout", "refund", "cents", "usd", "eur", "gbp", "cost", "budget",
  "fee", "deposit", "balance", "charge", "debit", "credit", "payment", "tip", "tax", "wei", "satoshis",
]);
const NON_FINANCIAL_SUFFIX_RE = /(?:^|_)(?:id|ids|count|year|tier|code|index|day|days|at|ms|version|status|type|currency|method|reason)$/;

const DANGEROUS_TARGET_TOKENS = new Set([
  "env", "environment", "target", "cluster", "namespace", "sql", "query", "command", "cmd", "shell",
  "script", "code", "table", "database", "db", "path", "filepath", "bucket", "region", "where",
]);

function tokenizeIdent(s: string): string[] {
  return s
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

function normalizeTypes(t: string | string[] | undefined): string[] {
  if (!t) return [];
  return Array.isArray(t) ? t.map((x) => String(x).toLowerCase()) : [String(t).toLowerCase()];
}

function isTrivialMatchAllPattern(pattern: string): boolean {
  const trimmed = pattern.trim();
  if (!trimmed) return true;
  try {
    new RegExp(trimmed);
  } catch {
    return true;
  }
  const core = trimmed.replace(/^\^+/, "").replace(/\$+$/, "").trim();
  return /^(?:\.\*|\.\+|\[\\s\\S\][*+]|\[\\w\\W\][*+]|\[\\d\\D\][*+]|\(\.\*\)|\(\.\+\))$/.test(core);
}

function hasValidAllowlistEnum(arr: unknown[] | undefined): boolean {
  if (!Array.isArray(arr) || arr.length === 0) return false;
  return arr.every((v) => typeof v === "string" && v.trim().length > 0 && v.trim() !== "*" && v.trim() !== "**");
}

function isValidIdempotencyProp(name: string, schema: AgentToolJsonSchemaProp | undefined, requiredSet: Set<string>): boolean {
  if (!schema || typeof schema !== "object") return false;
  const snake = tokenizeIdent(name).join("_");
  if (NEGATED_IDEM_RE.test(snake) || !POSITIVE_IDEM_RE.test(snake)) return false;
  if (!requiredSet.has(name)) return false;
  const types = normalizeTypes(schema.type);
  if (!types.includes("string")) return false;
  if (typeof schema.maxLength === "number" && schema.maxLength <= 0) return false;
  if (Array.isArray(schema.enum) && schema.enum.every((v) => typeof v !== "string" || v.length === 0)) return false;
  return true;
}

export function auditToolSchemaSafety(tools: AgentToolDefinition[]): ToolSchemaAuditReport {
  const findings: ToolSchemaFinding[] = [];

  for (const tool of tools) {
    if (!tool || typeof tool.name !== "string") continue;
    const nameTokens = tokenizeIdent(tool.name);
    const firstToken = nameTokens[0] ?? "";
    const desc = tool.description ?? "";

    // P1-IS-1 + P0-IS-1: Token-level classification; readOnlyHint NEVER overrides destructive or mutating descriptions!
    const startsReadOnly = READ_ONLY_PREFIX_TOKENS.has(firstToken);
    const hasDestructiveToken = nameTokens.some((t) => DESTRUCTIVE_TOKENS.has(t)) && !startsReadOnly;
    const isDestructive = tool.destructiveHint === true || hasDestructiveToken || DESTRUCTIVE_DESC_RE.test(desc);
    const hasMutatingToken =
      nameTokens.some((t) => MUTATING_TOKENS.has(t)) &&
      (!startsReadOnly || (firstToken === "query" && nameTokens.some((t) => DESTRUCTIVE_TOKENS.has(t))));
    const isMutating = isDestructive || hasMutatingToken || MUTATING_DESC_RE.test(desc);

    if (!isMutating) continue;

    const rootProps = tool.inputSchema?.properties ?? {};
    const requiredSet = new Set(tool.inputSchema?.required ?? []);

    // 1. Mutating tool without REQUIRED string idempotencyKey
    const hasIdemKey = Object.entries(rootProps).some(([k, v]) => isValidIdempotencyProp(k, v, requiredSet));
    if (!hasIdemKey) {
      findings.push({
        toolName: tool.name,
        code: "TOOL_MUTATING_NO_IDEMPOTENCY_KEY",
        severity: "block",
        reason: `Mutating tool '${tool.name}' lacks a required string idempotencyKey / effectKey parameter (retries can execute duplicate external side effects).`,
        remediation: `Add a required string 'idempotencyKey' (or 'effectKey') property to '${tool.name}.inputSchema' and bind it through IdemSeal.`,
      });
    }

    // Recursive property walker (P0-IS-4 & P0-IS-5)
    const walkSchema = (schema: AgentToolJsonSchemaProp | undefined, path: string, depth: number) => {
      if (!schema || typeof schema !== "object" || depth > 8) return;
      const types = normalizeTypes(schema.type);
      const leafName = path.split(".").pop() ?? "";
      const leafTokens = tokenizeIdent(leafName);
      const leafSnake = leafTokens.join("_");

      if (path) {
        // 2. Financial amount bounds check (handles number, integer, string amounts, exclusiveMinimum/Maximum, Infinity/NaN)
        const isFinancial =
          leafTokens.some((t) => FINANCIAL_TOKENS.has(t)) && !NON_FINANCIAL_SUFFIX_RE.test(leafSnake);
        if (isFinancial) {
          const isNumeric = types.includes("number") || types.includes("integer") || types.length === 0;
          const isStringAmount = types.includes("string");
          if (isNumeric) {
            const upper = typeof schema.maximum === "number" ? schema.maximum : schema.exclusiveMaximum;
            const lower = typeof schema.minimum === "number" ? schema.minimum : schema.exclusiveMinimum;
            const validUpper = typeof upper === "number" && Number.isFinite(upper) && upper > 0;
            const validLower = typeof lower === "number" && Number.isFinite(lower) && lower >= 0;
            const validOrder = validUpper && validLower && upper! > lower!;
            if (!validOrder) {
              findings.push({
                toolName: tool.name,
                property: path,
                code: "TOOL_UNBOUNDED_FINANCIAL_AMOUNT",
                severity: "block",
                reason: `Financial property '${tool.name}.${path}' lacks finite safe numeric bounds (minimum>=0 and finite positive maximum > minimum).`,
                remediation: `Set finite 'minimum >= 0' and 'maximum' bounds on '${tool.name}.${path}' and enforce BudgetVelocityGuard at runtime.`,
              });
            }
          } else if (isStringAmount) {
            const hasPattern = typeof schema.pattern === "string" && !isTrivialMatchAllPattern(schema.pattern);
            const hasMaxLen = typeof schema.maxLength === "number" && Number.isFinite(schema.maxLength) && schema.maxLength > 0 && schema.maxLength <= 16;
            if (!hasPattern || !hasMaxLen) {
              findings.push({
                toolName: tool.name,
                property: path,
                code: "TOOL_UNBOUNDED_FINANCIAL_AMOUNT",
                severity: "block",
                reason: `String financial property '${tool.name}.${path}' lacks strict decimal pattern and bounded maxLength.`,
                remediation: `Use a bounded integer/number with finite maximum or constrain string '${tool.name}.${path}' with a tight regex pattern and maxLength.`,
              });
            }
          }
        }

        // 3. Destructive tool with unconstrained target/env/sql/command/path
        const isDangerousTarget = leafTokens.some((t) => DANGEROUS_TARGET_TOKENS.has(t));
        if (isDestructive && isDangerousTarget && (types.includes("string") || types.length === 0)) {
          const okEnum = hasValidAllowlistEnum(schema.enum);
          const okPattern = typeof schema.pattern === "string" && !isTrivialMatchAllPattern(schema.pattern);
          if (!okEnum && !okPattern) {
            findings.push({
              toolName: tool.name,
              property: path,
              code: "TOOL_DESTRUCTIVE_UNCONSTRAINED_TARGET",
              severity: "block",
              reason: `Destructive tool '${tool.name}' accepts unconstrained target '${path}' (missing allowlisted enum or non-trivial regex pattern).`,
              remediation: `Constrain '${tool.name}.${path}' with an explicit allowlisted 'enum' (no '*') or strict regex 'pattern'.`,
            });
          }
        }

        // 4. Mutating batch tool with unbounded array (rejects missing, <=0, NaN, or Infinity maxItems)
        if (types.includes("array")) {
          const validMaxItems = typeof schema.maxItems === "number" && Number.isFinite(schema.maxItems) && schema.maxItems > 0;
          if (!validMaxItems) {
            findings.push({
              toolName: tool.name,
              property: path,
              code: "TOOL_MASS_BATCH_UNBOUNDED_ARRAY",
              severity: "block",
              reason: `Mutating tool '${tool.name}' accepts array '${path}' without a finite positive 'maxItems' cap.`,
              remediation: `Add a strict finite 'maxItems' bound (e.g., maxItems: 50) on '${tool.name}.${path}'.`,
            });
          }
        }
      }

      if (schema.properties && typeof schema.properties === "object") {
        for (const [k, child] of Object.entries(schema.properties)) {
          walkSchema(child, path ? `${path}.${k}` : k, depth + 1);
        }
      }
      if (schema.items) walkSchema(schema.items, path ? `${path}[]` : "[]", depth + 1);
      for (const branch of schema.anyOf ?? []) walkSchema(branch, path, depth + 1);
      for (const branch of schema.oneOf ?? []) walkSchema(branch, path, depth + 1);
      for (const branch of schema.allOf ?? []) walkSchema(branch, path, depth + 1);
    };

    walkSchema(tool.inputSchema, "", 0);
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

export function buildToolSchemaSarif(report: ToolSchemaAuditReport, artifactUri = "tools.json", version = "1.9.0"): Record<string, unknown> {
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
