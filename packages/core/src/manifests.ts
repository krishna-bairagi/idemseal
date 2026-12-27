import type { ManifestAuditFinding, ProviderOperationSpec } from "./types.ts";

/**
 * 6 Gold-Standard Built-In Capability-Typed Provider Packs:
 * Stripe, Resend, Slack, Twilio, Shopify, GitHub.
 *
 * Every operation explicitly declares:
 * - nativeIdempotencyKey & keyRetentionHours
 * - supportsReadBack (can reconcile after 504/timeout!)
 * - reversibility (REVERSIBLE | COMPENSABLE | IRREVERSIBLE)
 * - deferrableInSaga (holds irreversible comms in Escrow Outbox until saga commits!)
 * - businessKeyFields (deterministic tuple — zero fuzzy dedup)
 * - driftSensitiveFields (economic fields checked for 409 PAYLOAD_DRIFT_CONFLICT)
 * - compensationOp (idempotent LIFO inverse operation)
 */
export const BUILTIN_OPERATION_SPECS: ProviderOperationSpec[] = [
  {
    provider: "stripe",
    operation: "charges.create",
    reversibility: "COMPENSABLE",
    nativeIdempotencyKey: true,
    keyRetentionHours: 24,
    supportsReadBack: true,
    deferrableInSaga: false,
    businessKeyFields: ["customer_id", "order_id"],
    driftSensitiveFields: ["amount_cents", "currency", "customer_id", "payment_method", "destination", "transfer_data", "on_behalf_of"],
    approvalThresholdCents: 100_000, // $1,000+ requires WYSIWYS Ed25519 approval
    compensationOp: {
      provider: "stripe",
      operation: "refunds.create",
      buildArgs: (origArgs, origResult) => ({
        charge_id: origResult.charge_id ?? origResult.id ?? origArgs.order_id,
        order_id: origArgs.order_id,
        customer_id: origArgs.customer_id,
        amount_cents: origArgs.amount_cents,
        currency: origArgs.currency ?? "usd",
        reason: "idemseal_saga_compensation",
      }),
    },
  },
  {
    provider: "stripe",
    operation: "refunds.create",
    reversibility: "IRREVERSIBLE",
    nativeIdempotencyKey: true,
    keyRetentionHours: 24,
    supportsReadBack: true,
    deferrableInSaga: false,
    businessKeyFields: ["charge_id", "order_id"],
    driftSensitiveFields: ["amount_cents", "currency", "charge_id"],
    approvalThresholdCents: 50_000, // $500+ refund requires WYSIWYS approval
  },
  {
    provider: "shopify",
    operation: "inventory.reserve",
    reversibility: "COMPENSABLE",
    nativeIdempotencyKey: false,
    keyRetentionHours: 0,
    supportsReadBack: true,
    deferrableInSaga: false,
    businessKeyFields: ["order_id", "sku"],
    driftSensitiveFields: ["quantity", "sku"],
    compensationOp: {
      provider: "shopify",
      operation: "inventory.release",
      buildArgs: (origArgs, origResult) => ({
        reservation_id: origResult.reservation_id ?? origArgs.order_id,
        order_id: origArgs.order_id,
        sku: origArgs.sku,
        quantity: origArgs.quantity,
      }),
    },
  },
  {
    provider: "shopify",
    operation: "inventory.release",
    reversibility: "REVERSIBLE",
    nativeIdempotencyKey: false,
    keyRetentionHours: 0,
    supportsReadBack: true,
    deferrableInSaga: false,
    businessKeyFields: ["order_id", "sku"],
    driftSensitiveFields: ["quantity", "sku"],
  },
  {
    provider: "shopify",
    operation: "shipment.dispatch",
    reversibility: "COMPENSABLE",
    nativeIdempotencyKey: false,
    keyRetentionHours: 0,
    supportsReadBack: true,
    deferrableInSaga: false,
    businessKeyFields: ["order_id", "warehouse_id"],
    driftSensitiveFields: ["address", "sku", "quantity"],
    compensationOp: {
      provider: "shopify",
      operation: "shipment.cancel",
      buildArgs: (origArgs, origResult) => ({
        shipment_id: origResult.shipment_id ?? origArgs.order_id,
        order_id: origArgs.order_id,
      }),
    },
  },
  {
    provider: "shopify",
    operation: "shipment.cancel",
    reversibility: "REVERSIBLE",
    nativeIdempotencyKey: false,
    keyRetentionHours: 0,
    supportsReadBack: true,
    deferrableInSaga: false,
    businessKeyFields: ["order_id", "shipment_id"],
    driftSensitiveFields: ["shipment_id"],
  },
  {
    provider: "resend",
    operation: "emails.send",
    reversibility: "IRREVERSIBLE",
    nativeIdempotencyKey: true,
    keyRetentionHours: 24,
    supportsReadBack: true,
    deferrableInSaga: true, // Held in Escrow Outbox until saga commits!
    businessKeyFields: ["to", "template", "order_id"],
    driftSensitiveFields: ["to", "template", "subject"],
  },
  {
    provider: "slack",
    operation: "chat.postMessage",
    reversibility: "COMPENSABLE",
    nativeIdempotencyKey: false,
    keyRetentionHours: 0,
    supportsReadBack: true,
    deferrableInSaga: true, // Deferred in saga until commit!
    businessKeyFields: ["channel", "thread_ts", "event_id"],
    driftSensitiveFields: ["channel", "text"],
    compensationOp: {
      provider: "slack",
      operation: "chat.delete",
      buildArgs: (origArgs, origResult) => ({
        channel: origArgs.channel,
        ts: origResult.ts ?? origResult.id,
      }),
    },
  },
  {
    provider: "slack",
    operation: "chat.delete",
    reversibility: "IRREVERSIBLE",
    nativeIdempotencyKey: false,
    keyRetentionHours: 0,
    supportsReadBack: false,
    deferrableInSaga: false,
    businessKeyFields: ["channel", "ts"],
    driftSensitiveFields: ["channel", "ts"],
  },
  {
    provider: "twilio",
    operation: "messages.create",
    reversibility: "IRREVERSIBLE",
    nativeIdempotencyKey: false,
    keyRetentionHours: 0,
    supportsReadBack: true,
    deferrableInSaga: true, // Held in Escrow Outbox until saga commits!
    businessKeyFields: ["to", "order_id", "template"],
    driftSensitiveFields: ["to", "body"],
  },
  {
    provider: "github",
    operation: "issues.create",
    reversibility: "COMPENSABLE",
    nativeIdempotencyKey: false,
    keyRetentionHours: 0,
    supportsReadBack: true,
    deferrableInSaga: false,
    businessKeyFields: ["repo", "external_ref"],
    driftSensitiveFields: ["repo", "title"],
    compensationOp: {
      provider: "github",
      operation: "issues.close",
      buildArgs: (origArgs, origResult) => ({
        repo: origArgs.repo,
        issue_number: origResult.issue_number ?? origResult.number,
      }),
    },
  },
  {
    provider: "github",
    operation: "issues.close",
    reversibility: "REVERSIBLE",
    nativeIdempotencyKey: false,
    keyRetentionHours: 0,
    supportsReadBack: true,
    deferrableInSaga: false,
    businessKeyFields: ["repo", "issue_number"],
    driftSensitiveFields: ["repo", "issue_number"],
  },
];

export class ManifestRegistry {
  private readonly map = new Map<string, ProviderOperationSpec>();

  constructor(specs: ProviderOperationSpec[] = BUILTIN_OPERATION_SPECS) {
    for (const s of specs) this.register(s);
  }

  private key(provider: string, operation: string): string {
    return `${provider.trim().normalize("NFKC").toLowerCase()}:${operation.trim().normalize("NFKC").toLowerCase()}`;
  }

  register(spec: ProviderOperationSpec): void {
    this.map.set(this.key(spec.provider, spec.operation), spec);
  }

  get(provider: string, operation: string): ProviderOperationSpec | undefined {
    return this.map.get(this.key(provider, operation));
  }

  list(): ProviderOperationSpec[] {
    return Array.from(this.map.values());
  }
}

export interface ExternalToolDefinition {
  name: string;
  provider?: string;
  operation?: string;
  method?: string;
  idempotentHint?: boolean;
  destructiveHint?: boolean;
  readOnlyHint?: boolean;
  annotations?: {
    idempotentHint?: boolean;
    destructiveHint?: boolean;
    readOnlyHint?: boolean;
  };
  businessKeyFields?: string[];
  supportsReadBack?: boolean;
  deferrableInSaga?: boolean;
}

/** Extracts normalized ExternalToolDefinitions from MCP tool lists OR OpenAPI 3.x documents. */
export function extractToolsFromDocument(raw: unknown): ExternalToolDefinition[] {
  if (Array.isArray(raw)) {
    return raw.filter((t): t is ExternalToolDefinition => Boolean(t && typeof t === "object" && typeof (t as { name?: unknown }).name === "string"));
  }
  if (!raw || typeof raw !== "object") return [];
  const doc = raw as Record<string, unknown>;
  if (Array.isArray(doc.tools)) {
    return extractToolsFromDocument(doc.tools);
  }
  // OpenAPI 3.x / Swagger 2.0 `paths` extraction
  if (doc.paths && typeof doc.paths === "object" && !Array.isArray(doc.paths)) {
    const out: ExternalToolDefinition[] = [];
    const httpMethods = new Set(["get", "post", "put", "patch", "delete"]);
    for (const [pathKey, pathObj] of Object.entries(doc.paths as Record<string, unknown>)) {
      if (!pathObj || typeof pathObj !== "object") continue;
      for (const [method, opObj] of Object.entries(pathObj as Record<string, unknown>)) {
        if (!httpMethods.has(method.toLowerCase()) || !opObj || typeof opObj !== "object") continue;
        const op = opObj as Record<string, unknown>;
        const name = typeof op.operationId === "string" && op.operationId.trim() ? op.operationId : `${method.toUpperCase()} ${pathKey}`;
        out.push({
          name,
          method: method.toUpperCase(),
          readOnlyHint: method.toLowerCase() === "get",
          businessKeyFields: Array.isArray(op["x-idemseal-business-keys"]) ? (op["x-idemseal-business-keys"] as string[]) : undefined,
          supportsReadBack: typeof op["x-idemseal-readback"] === "boolean" ? (op["x-idemseal-readback"] as boolean) : undefined,
          deferrableInSaga: typeof op["x-idemseal-escrow"] === "boolean" ? (op["x-idemseal-escrow"] as boolean) : undefined,
        });
      }
    }
    return out;
  }
  return [];
}

/**
 * Static CI Auditor for MCP tool lists & OpenAPI write definitions (`idemseal check`).
 * Detects unguarded money/email/mutation tools lacking declared business keys, read-back reconciliation,
 * or escrow deferral — exporting findings to SARIF 2.1.0!
 */
export function auditToolManifest(
  tools: ExternalToolDefinition[],
  registry = new ManifestRegistry(),
  filePath?: string
): ManifestAuditFinding[] {
  const findings: ManifestAuditFinding[] = [];
  const moneyOrCommRx =
    /(charge|refund|pay|transfer|wire|payout|invoice|email|mail|sms|send|notify|delete|cancel|ship|dispatch|post_message|create|update|purchase|withdraw|execute|sql)/i;

  for (const tool of tools) {
    const readOnly = tool.readOnlyHint ?? tool.annotations?.readOnlyHint ?? false;
    if (readOnly) continue;
    const destructive = tool.destructiveHint ?? tool.annotations?.destructiveHint ?? false;
    const isWriteMethod = tool.method && ["POST", "PUT", "PATCH", "DELETE"].includes(tool.method.toUpperCase());
    const looksSideEffect = isWriteMethod || destructive || moneyOrCommRx.test(tool.name);
    if (!looksSideEffect) continue;

    const matched = tool.provider && tool.operation ? registry.get(tool.provider, tool.operation) : undefined;
    const keys = tool.businessKeyFields ?? matched?.businessKeyFields ?? [];

    if (keys.length === 0) {
      findings.push({
        ruleId: "IS-MAN-001",
        code: "MISSING_BUSINESS_KEY_TUPLE",
        severity: "critical",
        toolName: tool.name,
        filePath,
        message: `Side-effect tool '${tool.name}' has no declared deterministic businessKeyFields — LLM retries with fresh tool_use_id will cause duplicate real-world actions.`,
        remediation: "Declare businessKeyFields (e.g. ['customer_id', 'order_id']) in idemseal.toml or register a ProviderOperationSpec.",
      });
    }

    const supportsReadBack = tool.supportsReadBack ?? matched?.supportsReadBack ?? false;
    if (!supportsReadBack && /(charge|refund|pay|transfer|payout|wire|ship|purchase|withdraw)/i.test(tool.name)) {
      findings.push({
        ruleId: "IS-MAN-002",
        code: "NO_READBACK_ON_FINANCIAL_EFFECT",
        severity: "high",
        toolName: tool.name,
        filePath,
        message: `Financial/fulfillment tool '${tool.name}' lacks a read-back reconciler — a 504-after-commit timeout leaves the effect permanently UNKNOWN.`,
        remediation: "Tag upstream requests with metadata.idemseal_key and implement a readBack() probe.",
      });
    }

    const deferrable = tool.deferrableInSaga ?? matched?.deferrableInSaga ?? false;
    if (!deferrable && /(email|mail|sms|notify|webhook|post_message)/i.test(tool.name)) {
      findings.push({
        ruleId: "IS-MAN-003",
        code: "UNESCROWED_IRREVERSIBLE_COMM",
        severity: "high",
        toolName: tool.name,
        filePath,
        message: `Irreversible communication tool '${tool.name}' is not configured with deferrableInSaga=true (Escrow Outbox) — half-failed sagas will send ghost customer notifications.`,
        remediation: "Enable deferrableInSaga: true so communications flush only after enclosing saga commits.",
      });
    }
  }

  return findings;
}
