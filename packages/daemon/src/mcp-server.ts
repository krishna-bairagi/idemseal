import type { IdemSealEngine, SignedWysiwysApproval } from "@idemseal/core";

export interface McpRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface McpResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string };
}

const MAX_LINE_BYTES = 4 * 1024 * 1024;

const TOOLS = [
  {
    name: "saga_begin",
    description:
      "Open a transactional Saga scope so irreversible communications (Resend/Twilio/Slack) enter the Deferred Escrow Outbox and compensable steps unwind LIFO on failure.",
    inputSchema: {
      type: "object",
      properties: {
        saga_id: { type: "string" },
        scope_id: { type: "string" },
        tenant: { type: "string" },
      },
      required: ["saga_id", "scope_id"],
      additionalProperties: false,
    },
  },
  {
    name: "effect_execute",
    description:
      "Execute an external write side effect through IdemSeal's deterministic business-tuple idempotency ledger, fencing leases, 504 lock, and Escrow Outbox.",
    inputSchema: {
      type: "object",
      properties: {
        scope_id: { type: "string" },
        saga_id: { type: "string" },
        provider: { type: "string" },
        operation: { type: "string" },
        args: { type: "object" },
        intent_nonce: { type: "string" },
        precondition_etag: { type: "string" },
        approval_token: { type: "object" },
      },
      required: ["scope_id", "provider", "operation", "args"],
      additionalProperties: false,
    },
  },
  {
    name: "effect_reconcile",
    description:
      "Run deterministic provider read-back probe to resolve an UNKNOWN_AMBIGUOUS (504-after-commit) effect without blind double-dispatching.",
    inputSchema: {
      type: "object",
      properties: { effect_key: { type: "string" } },
      required: ["effect_key"],
      additionalProperties: false,
    },
  },
  {
    name: "saga_commit",
    description: "Commit an open Saga and flush all Deferred Escrow Outbox communications cleanly.",
    inputSchema: {
      type: "object",
      properties: { saga_id: { type: "string" } },
      required: ["saga_id"],
      additionalProperties: false,
    },
  },
  {
    name: "saga_rollback",
    description:
      "Rollback a failed Saga: drop all escrowed emails/SMS/Slack with 0 sends and execute idempotent LIFO compensations for committed steps.",
    inputSchema: {
      type: "object",
      properties: { saga_id: { type: "string" }, reason: { type: "string" } },
      required: ["saga_id"],
      additionalProperties: false,
    },
  },
  {
    name: "ledger_status",
    description: "Inspect recent effects, active sagas, UNKNOWN_AMBIGUOUS locks, and escrowed items.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
];

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return Boolean(v && typeof v === "object" && !Array.isArray(v));
}

function nonEmptyStr(v: unknown): v is string {
  return typeof v === "string" && v.trim().length > 0;
}

/** Production JSON-RPC 2.0 MCP Side-Effect Airlock handler (rejects batches, notification writes & invalid schemas). */
export class IdemSealMcpHandler {
  constructor(private readonly engine: IdemSealEngine) {}

  async handleRawJson(line: string): Promise<McpResponse | null> {
    if (line.length > MAX_LINE_BYTES) {
      return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "JSON-RPC payload exceeds 4 MiB limit." } };
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      return { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Invalid JSON-RPC payload (fail-closed)." } };
    }

    if (Array.isArray(parsed)) {
      return {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "JSON-RPC batch requests are rejected by IdemSeal MCP airlock." },
      };
    }

    if (!isPlainObject(parsed)) {
      return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid JSON-RPC request object." } };
    }

    const req = parsed as unknown as McpRequest;
    if (req.jsonrpc !== "2.0" || typeof req.method !== "string") {
      return { jsonrpc: "2.0", id: req.id ?? null, error: { code: -32600, message: "Invalid JSON-RPC 2.0 envelope." } };
    }

    if (req.id === undefined && req.method.startsWith("notifications/")) {
      return null;
    }

    // Reject id-less requests for tool execution / state-changing methods (P1-13)
    if (req.id === undefined) {
      return { jsonrpc: "2.0", id: null, error: { code: -32600, message: `Method '${req.method}' requires a JSON-RPC request id.` } };
    }

    const id = req.id;

    if (req.method === "initialize") {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2025-03-26",
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: "idemseal-mcp-airlock", version: "0.1.0" },
        },
      };
    }

    if (req.method === "tools/list") {
      return { jsonrpc: "2.0", id, result: { tools: TOOLS } };
    }

    if (req.method === "tools/call") {
      if (!isPlainObject(req.params) || !nonEmptyStr(req.params.name)) {
        return { jsonrpc: "2.0", id, error: { code: -32602, message: "Invalid params: tools/call requires a non-empty tool 'name'." } };
      }
      const args = req.params.arguments === undefined ? {} : req.params.arguments;
      if (!isPlainObject(args)) {
        return { jsonrpc: "2.0", id, error: { code: -32602, message: "Invalid params: 'arguments' must be a JSON object." } };
      }
      return this.callTool(id, req.params.name, args);
    }

    return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${req.method}` } };
  }

  private async callTool(id: string | number | null, name: string, args: Record<string, unknown>): Promise<McpResponse> {
    const invalidParams = (msg: string): McpResponse => ({ jsonrpc: "2.0", id, error: { code: -32602, message: msg } });
    const reply = (payload: unknown, isError = false): McpResponse => ({
      jsonrpc: "2.0",
      id,
      result: {
        isError,
        content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
      },
    });

    try {
      if (name === "saga_begin") {
        if (!nonEmptyStr(args.saga_id) || !nonEmptyStr(args.scope_id)) {
          return invalidParams("saga_begin requires non-empty string 'saga_id' and 'scope_id'.");
        }
        const allowed = new Set(["saga_id", "scope_id", "tenant"]);
        for (const k of Object.keys(args)) {
          if (!allowed.has(k)) return invalidParams(`Unexpected property '${k}' for saga_begin.`);
        }
        const saga = this.engine.beginSaga({
          sagaId: args.saga_id,
          scopeId: args.scope_id,
          tenant: nonEmptyStr(args.tenant) ? args.tenant : "default",
        });
        return reply({ saga });
      }

      if (name === "effect_execute") {
        if (!nonEmptyStr(args.scope_id) || !nonEmptyStr(args.provider) || !nonEmptyStr(args.operation) || !isPlainObject(args.args)) {
          return invalidParams("effect_execute requires non-empty string 'scope_id', 'provider', 'operation', and object 'args'.");
        }
        const allowed = new Set([
          "scope_id",
          "saga_id",
          "provider",
          "operation",
          "args",
          "intent_nonce",
          "precondition_etag",
          "approval_token",
        ]);
        for (const k of Object.keys(args)) {
          if (!allowed.has(k)) return invalidParams(`Unexpected property '${k}' for effect_execute.`);
        }
        const outcome = await this.engine.execute({
          scopeId: args.scope_id,
          sagaId: nonEmptyStr(args.saga_id) ? args.saga_id : undefined,
          provider: args.provider,
          operation: args.operation,
          args: args.args,
          intentNonce: nonEmptyStr(args.intent_nonce) ? args.intent_nonce : undefined,
          preconditionEtag: nonEmptyStr(args.precondition_etag) ? args.precondition_etag : undefined,
          approvalToken: isPlainObject(args.approval_token) ? (args.approval_token as unknown as SignedWysiwysApproval) : undefined,
          workerId: "mcp-agent",
        });
        return reply(outcome, !outcome.ok);
      }

      if (name === "effect_reconcile") {
        if (!nonEmptyStr(args.effect_key)) {
          return invalidParams("effect_reconcile requires non-empty string 'effect_key'.");
        }
        const res = await this.engine.reconcile(args.effect_key);
        return reply(res, !res.resolved);
      }

      if (name === "saga_commit") {
        if (!nonEmptyStr(args.saga_id)) {
          return invalidParams("saga_commit requires non-empty string 'saga_id'.");
        }
        const res = await this.engine.commitSaga(args.saga_id);
        return reply(res, !res.committed);
      }

      if (name === "saga_rollback") {
        if (!nonEmptyStr(args.saga_id)) {
          return invalidParams("saga_rollback requires non-empty string 'saga_id'.");
        }
        const res = await this.engine.rollbackSaga(
          args.saga_id,
          nonEmptyStr(args.reason) ? args.reason : "Agent triggered rollback"
        );
        return reply(res, !res.rolledBack);
      }

      if (name === "ledger_status") {
        const effects = this.engine.store.listEffects(50);
        const sagas = this.engine.store.listSagas(20);
        return reply({
          effectCount: effects.length,
          unknownCount: effects.filter((e) => e.state === "UNKNOWN_AMBIGUOUS" || e.state === "ESCALATED").length,
          escrowedCount: effects.filter((e) => e.state === "ESCROWED").length,
          effects,
          sagas,
        });
      }

      return { jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${name}` } };
    } catch (err) {
      return reply({ error: (err as Error).message }, true);
    }
  }
}

export async function runMcpStdioServer(engine: IdemSealEngine): Promise<void> {
  const handler = new IdemSealMcpHandler(engine);
  const decoder = new TextDecoder();
  let buffer = "";
  const reader = Bun.stdin.stream().getReader();

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    buffer += decoder.decode(value, { stream: true });
    if (buffer.length > MAX_LINE_BYTES) {
      const err = { jsonrpc: "2.0", id: null, error: { code: -32600, message: "MCP input line exceeded 4 MiB limit." } };
      process.stdout.write(JSON.stringify(err) + "\n");
      buffer = "";
      continue;
    }
    let nl: number;
    while ((nl = buffer.indexOf("\n")) !== -1) {
      const line = buffer.slice(0, nl).trim();
      buffer = buffer.slice(nl + 1);
      if (!line) continue;
      const resp = await handler.handleRawJson(line);
      if (resp) process.stdout.write(JSON.stringify(resp) + "\n");
    }
  }
  // Flush final trailing line without newline (P2)
  const tail = buffer.trim();
  if (tail) {
    const resp = await handler.handleRawJson(tail);
    if (resp) process.stdout.write(JSON.stringify(resp) + "\n");
  }
}
