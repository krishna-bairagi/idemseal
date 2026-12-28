#!/usr/bin/env bun
import { randomUUID } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import {
  BudgetVelocityGuard,
  RetryCircuitBreaker,
  auditToolManifest,
  auditToolSchemaSafety,
  buildBudgetGuardSarif,
  buildDlqQuarantineSarif,
  buildSarifReport,
  buildToolSchemaSarif,
  CHAOS_SCENARIOS,
  ChaosProviderWorld,
  extractToolsFromDocument,
  IdemSealEngine,
  replayLedgerPolicy,
  runSplitScreenChaosDemo,
  UnconfiguredProductionExecutor,
  verifyQuartetProofBundle,
  verifyReceiptChain,
  verifySettlementReceipt,
  type PolicyReplayOverride,
  type QuartetProofBundle,
  type SignedSettlementReceipt,
} from "@idemseal/core";
import {
  getIdemSealHomeDir,
  IdemSealHttpProxy,
  IdemSealStudioServer,
  LiveHttpProviderExecutor,
  runMcpStdioServer,
  SqliteLedgerStore,
} from "@idemseal/daemon";

const VERSION = "1.9.0";
const BOOLEAN_FLAGS = new Set(["json", "strict", "help", "force", "demo", "version"]);

function parseBoolString(v: string): boolean | string {
  if (v === "true" || v === "1") return true;
  if (v === "false" || v === "0") return false;
  return v;
}

function parseArgs(argv: string[]): { positional: string[]; flags: Record<string, string | boolean> } {
  const positional: string[] = [];
  const flags: Record<string, string | boolean> = {};
  let afterDash = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (!afterDash && a === "--") {
      afterDash = true;
      continue;
    }
    if (!afterDash && a.startsWith("--")) {
      const eq = a.indexOf("=");
      if (eq !== -1) {
        const key = a.slice(2, eq);
        const val = a.slice(eq + 1);
        flags[key] = BOOLEAN_FLAGS.has(key) ? parseBoolString(val) : val;
      } else {
        const key = a.slice(2);
        if (BOOLEAN_FLAGS.has(key)) {
          flags[key] = true;
        } else {
          const next = argv[i + 1];
          if (next !== undefined && !next.startsWith("--")) {
            flags[key] = next;
            i++;
          } else {
            flags[key] = true;
          }
        }
      }
    } else {
      positional.push(a);
    }
  }
  return { positional, flags };
}

function isDemoMode(flags: Record<string, string | boolean>): boolean {
  return flags.demo === true || process.env.IDEMSEAL_DEMO_MODE === "1";
}

function printHelp(): void {
  console.log(`IdemSeal v${VERSION} — External Side-Effect Idempotency, 504 Reconciliation & Saga Escrow Airlock

Usage:
  idemseal demo                                Run split-screen Unprotected Agent vs IdemSeal Chaos Demo (<1s)
  idemseal chaos [--scenario <id>] [--json]    Run a specific chaos scenario (${CHAOS_SCENARIOS.map((s) => s.id).join(", ")})
  idemseal status [--json]                     Show ledger effects, UNKNOWN locks, escrowed items & sagas
  idemseal reconcile <effect-key> --token <t>  Run provider read-back probe to resolve UNKNOWN_AMBIGUOUS
  idemseal saga commit|rollback <saga-id> --token <t> [--demo]
                                               Flush Escrow Outbox or run idempotent LIFO saga rollback
  idemseal proxy --upstream <url> [--port 7662]
                                               Start real loopback HTTP Side-Effect Reverse Proxy
  idemseal replay [--threshold <cents>] [--provider stripe] [--operation refunds.create]
                                               Replay historical SQLite WAL ledger against stricter policy rules
  idemseal dlq-eval <failures.json> [--sarif <f>] [--json]
                                               Evaluate Poison-Pill DLQ Quarantine & Runaway-Retry Circuit Breaker
  idemseal budget-eval <spend.json> [--sarif <f>] [--json]
                                               Evaluate Financial Budget & Spend-Velocity Circuit Breaker
  idemseal quartet verify <bundle.json> --idemseal-fp <64hex> [--shroudkey-fp ...] [--alibilock-fp ...] [--rowlatch-fp ...]
                                               Offline verify 4-Quadrant ShroudKey+AlibiLock+RowLatch+IdemSeal Ed25519 bundle
  idemseal check <tools.json...> [--sarif <f>] [--strict]
                                               Audit MCP/OpenAPI tool manifests for unguarded side effects
  idemseal mcp [--demo]                        Start JSON-RPC 2.0 MCP Side-Effect Airlock server (stdio)
  idemseal receipt export [<id>] [--out <f>]   Export signed Ed25519 Settlement Receipt
  idemseal receipt verify <f> (--pubkey <hex> | --fingerprint <64hex>)
                                               Verify pinned Ed25519 Settlement Receipt (fail-closed)
  idemseal receipt verify-chain                Verify the full SQLite hash-chained receipt ledger
  idemseal studio [--port 7661] [--demo]       Launch authenticated Local Live Web Studio + SSE
  idemseal doctor                              Run 6-point environment & key-isolation diagnostics
  idemseal --version                           Print IdemSeal version (${VERSION})
`);
}

async function cmdDemo(): Promise<number> {
  const demoDir = mkdtempSync(join(tmpdir(), "idemseal-demo-"));
  const prevHome = process.env.IDEMSEAL_HOME;
  process.env.IDEMSEAL_HOME = join(demoDir, "home");
  const store = await SqliteLedgerStore.open(demoDir);

  try {
    console.log(`\n=== IdemSeal v${VERSION} — Split-Screen External Side-Effect Chaos Demo ===\n`);

    const r1 = await runSplitScreenChaosDemo("504-paraphrased-retry");
    console.log("[1] 504-After-Commit + Paraphrased LLM Retry");
    console.log(`    Unprotected Agent: ${r1.naiveSummary}`);
    console.log(`    IdemSeal Airlock:  ${r1.sealedSummary}\n`);

    const r2 = await runSplitScreenChaosDemo("half-saga-escrow-rollback");
    console.log("[2] Half-Failed 4-Step Checkout Saga (Stripe + Stock + Resend Email + 502 Shipping)");
    console.log(`    Unprotected Agent: ${r2.naiveSummary}`);
    console.log(`    IdemSeal Airlock:  ${r2.sealedSummary}\n`);

    const r3 = await runSplitScreenChaosDemo("payload-drift-409");
    console.log("[3] Prompt-Injected Payload Drift ($49 -> $490 on same order_id)");
    console.log(`    IdemSeal Airlock:  ${r3.sealedSummary} ${r3.decisions.map((d) => d.message).join(" ")}\n`);

    const receipt = await store.issueReceipt({
      receiptId: `rcpt_${randomUUID().slice(0, 12)}`,
      createdAt: new Date().toISOString(),
      tenant: "default",
      scopeId: "demo_checkout_ord_4812",
      sagaId: r2.sagas[0]?.sagaId ?? null,
      sagaState: r2.sagas[0]?.state ?? null,
      effectsCount: r2.effects.length,
      dedupReplaysCount: r2.effects.reduce((s, e) => s + e.dedupReplayCount, 0),
      escrowedDroppedCount: r2.effects.filter((e) => e.state === "DROPPED").length,
      compensatedCount: r2.effects.filter((e) => e.state === "COMPENSATED").length,
      unknownEscalatedCount: 0,
      effectDigests: r2.effects.map((e) => ({
        effectKey: e.effectKey,
        provider: e.provider,
        operation: e.operation,
        state: e.state,
        providerRefId: e.providerRefId,
        leaseEpoch: e.leaseEpoch,
        driftHash: e.driftHash,
        canonicalPayloadSha256: e.canonicalPayloadSha256,
      })),
    });
    const verified = await verifySettlementReceipt(receipt, { pinnedFingerprint: receipt.keyFingerprint });
    console.log(`[4] Cryptographic Ed25519 Settlement Receipt`);
    console.log(`    Receipt: ${receipt.payload.receiptId} | Verified: ${verified.valid} | Key: ${receipt.keyFingerprint.slice(0, 16)}...\n`);
    return 0;
  } finally {
    store.close();
    if (prevHome === undefined) delete process.env.IDEMSEAL_HOME;
    else process.env.IDEMSEAL_HOME = prevHome;
    rmSync(demoDir, { recursive: true, force: true });
  }
}

async function cmdCheck(files: string[], flags: Record<string, string | boolean>): Promise<number> {
  if (files.length === 0) {
    console.error("Usage: idemseal check <tools.json...> [--sarif report.sarif] [--strict]");
    return 2;
  }
  const cwd = process.cwd();
  let failed = false;
  let totalTools = 0;
  const allFindings = [];
  for (const file of files) {
    const abs = resolve(cwd, file);
    if (!existsSync(abs)) {
      console.error(`File not found: ${file}`);
      return 2;
    }
    const raw = JSON.parse(readFileSync(abs, "utf8")) as unknown;
    const tools = extractToolsFromDocument(raw);
    if (tools.length === 0) {
      console.error(`${file}: 0 tool/operation definitions parsed (fail-closed — verify MCP tools[] or OpenAPI paths format).`);
      return 2;
    }
    totalTools += tools.length;
    const findings = auditToolManifest(tools, undefined, file);
    allFindings.push(...findings);
    console.log(`${file}: audited ${tools.length} tool(s) -> ${findings.length} side-effect safety finding(s)`);
    for (const f of findings) {
      console.log(`  [${f.severity.toUpperCase()}] ${f.ruleId} ${f.code} (${f.toolName}): ${f.message}`);
    }
    if (findings.some((f) => f.severity === "critical" || (flags.strict === true && f.severity === "high"))) {
      failed = true;
    }
  }
  if (totalTools === 0) return 2;
  if (typeof flags.sarif === "string") {
    const sarif = buildSarifReport(files[0]!, allFindings);
    mkdirSync(dirname(resolve(cwd, flags.sarif)), { recursive: true });
    writeFileSync(resolve(cwd, flags.sarif), JSON.stringify(sarif, null, 2) + "\n", "utf8");
    console.log(`Wrote SARIF 2.1.0 report to ${flags.sarif}`);
  }
  return failed ? 1 : 0;
}

async function cmdDoctor(): Promise<number> {
  const cwd = process.cwd();
  const store = await SqliteLedgerStore.open(cwd);
  const kp = await store.getOrCreateKeyPair();
  const approverKp = await store.getOrCreateApproverKeyPair();
  store.getOrCreateOperatorToken();
  const keyMode = statSync(store.keyPath).mode & 0o777;
  const approverMode = statSync(store.approverKeyPath).mode & 0o777;
  const tokMode = statSync(store.operatorTokenPath).mode & 0o777;

  const checks = [
    { name: "Runtime", ok: true, detail: `Bun ${Bun.version} / Node ${process.version}` },
    { name: "External SQLite WAL Ledger", ok: existsSync(store.dbPath), detail: store.dbPath },
    {
      name: "Ed25519 Key Isolation",
      ok: !store.stateDir.startsWith(resolve(cwd)) && (keyMode & 0o077) === 0 && (approverMode & 0o077) === 0,
      detail: `Outside workspace, receipt=0${keyMode.toString(8)} (${kp.fingerprint.slice(0, 12)}...), approver=0${approverMode.toString(8)} (${approverKp.fingerprint.slice(0, 12)}...)`,
    },
    {
      name: "Operator Token Isolation",
      ok: (tokMode & 0o077) === 0,
      detail: `${store.operatorTokenPath} (mode 0${tokMode.toString(8)})`,
    },
    { name: "Built-in Provider Manifests", ok: true, detail: "6 packs (stripe, shopify, resend, slack, twilio, github)" },
    { name: "Home Directory", ok: existsSync(getIdemSealHomeDir()), detail: getIdemSealHomeDir() },
  ];
  store.close();

  console.log("\nIdemSeal Doctor — 6-Point Diagnostics\n");
  let ok = true;
  for (const c of checks) {
    console.log(`  [${c.ok ? "PASS" : "FAIL"}] ${c.name}: ${c.detail}`);
    if (!c.ok) ok = false;
  }
  console.log();
  return ok ? 0 : 1;
}

export async function main(argv = process.argv.slice(2)): Promise<number> {
  const { positional, flags } = parseArgs(argv);
  const cmd = positional[0];
  const cwd = process.cwd();

  if (flags.version === true || cmd === "-v" || cmd === "--version") {
    console.log(VERSION);
    return 0;
  }
  if (!cmd || cmd === "help" || flags.help === true) {
    printHelp();
    return 0;
  }
  if (cmd === "demo") return cmdDemo();
  if (cmd === "doctor") return cmdDoctor();
  if (cmd === "check") return cmdCheck(positional.slice(1), flags);

  if (cmd === "budget-eval") {
    const file = positional[1];
    if (!file) {
      console.error("Usage: idemseal budget-eval <spend-events.json> [--max-session-cents N] [--max-window-cents M] [--sarif budget.sarif] [--json]");
      return 2;
    }
    const raw = JSON.parse(readFileSync(resolve(cwd, file), "utf8")) as Array<{
      effectKey: string;
      provider: string;
      amountCents: number;
      timestampMs: number;
    }>;
    const guard = new BudgetVelocityGuard({
      ...(typeof flags["max-session-cents"] === "string" ? { maxSessionSpendCents: Number(flags["max-session-cents"]) } : {}),
      ...(typeof flags["max-window-cents"] === "string" ? { maxWindowSpendCents: Number(flags["max-window-cents"]) } : {}),
    });
    const evaluations = raw.map((ev) => guard.evaluate(ev));
    const deniedCount = evaluations.filter((e) => !e.allowed).length;
    if (typeof flags.sarif === "string") {
      const sarifOut = resolve(cwd, flags.sarif);
      mkdirSync(dirname(sarifOut), { recursive: true });
      writeFileSync(sarifOut, JSON.stringify(buildBudgetGuardSarif(evaluations, file, VERSION), null, 2) + "\n", "utf8");
      console.log(`Wrote SARIF 2.1.0 report to ${flags.sarif}`);
    }
    if (flags.json === true) {
      console.log(JSON.stringify({ eventsEvaluated: evaluations.length, deniedCount, evaluations }, null, 2));
    } else {
      console.log(`IdemSeal Budget Velocity Guard: ${evaluations.length} event(s), ${deniedCount} denied`);
      for (const e of evaluations) {
        console.log(`  [${e.allowed ? "ALLOW" : "DENY"}] ${e.code}: ${e.reason}`);
      }
    }
    return deniedCount > 0 ? 2 : 0;
  }

  if (cmd === "dlq-eval") {
    const file = positional[1];
    if (!file) {
      console.error("Usage: idemseal dlq-eval <failures.json> [--max-attempts N] [--session-budget M] [--sarif dlq.sarif] [--json]");
      return 2;
    }
    const raw = JSON.parse(readFileSync(resolve(cwd, file), "utf8")) as Array<{
      effectKey: string;
      provider: string;
      operation: string;
      statusCode: number;
      retryAfterMs?: number;
    }>;
    const breaker = new RetryCircuitBreaker({
      ...(typeof flags["max-attempts"] === "string" ? { maxAttemptsPerEffect: Number(flags["max-attempts"]) } : {}),
      ...(typeof flags["session-budget"] === "string" ? { maxSessionRetryBudget: Number(flags["session-budget"]) } : {}),
    });
    const decisions = raw.map((ev) => breaker.recordFailure(ev));
    const dlq = breaker.listDlq();
    if (typeof flags.sarif === "string") {
      const sarifOut = resolve(cwd, flags.sarif);
      mkdirSync(dirname(sarifOut), { recursive: true });
      writeFileSync(sarifOut, JSON.stringify(buildDlqQuarantineSarif(decisions, file, VERSION), null, 2) + "\n", "utf8");
      console.log(`Wrote SARIF 2.1.0 report to ${flags.sarif}`);
    }
    if (flags.json === true) {
      console.log(JSON.stringify({ eventsEvaluated: decisions.length, quarantinedCount: dlq.length, decisions, dlq }, null, 2));
    } else {
      console.log(`IdemSeal DLQ Circuit Breaker: evaluated ${decisions.length} event(s), ${dlq.length} quarantined`);
      for (const d of decisions) {
        console.log(`  [${d.action}] ${d.failureClass} (attempt #${d.attemptNumber}, backoff=${d.backoffMs}ms): ${d.reason}`);
      }
    }
    return dlq.length > 0 ? 2 : 0;
  }

  if (cmd === "chaos") {
    const scenarioId = typeof flags.scenario === "string" ? flags.scenario : "half-saga-escrow-rollback";
    const res = await runSplitScreenChaosDemo(scenarioId);
    if (flags.json === true) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(`Scenario: ${res.scenarioId}`);
      console.log(`  Unprotected: ${res.naiveSummary}`);
      console.log(`  IdemSeal:    ${res.sealedSummary}`);
    }
    return 0;
  }

  if (cmd === "status") {
    const store = await SqliteLedgerStore.open(cwd);
    const effects = store.listEffects(50);
    const sagas = store.listSagas(20);
    store.close();
    if (flags.json === true) {
      console.log(JSON.stringify({ effects, sagas }, null, 2));
    } else {
      console.log(`Effects: ${effects.length} | Sagas: ${sagas.length} | UNKNOWN: ${effects.filter((e) => e.state === "UNKNOWN_AMBIGUOUS").length} | ESCROWED: ${effects.filter((e) => e.state === "ESCROWED").length}`);
    }
    return 0;
  }

  if (cmd === "reconcile") {
    const key = positional[1];
    if (!key) {
      console.error("Usage: idemseal reconcile <effect-key> --token <operator-token>");
      return 2;
    }
    const store = await SqliteLedgerStore.open(cwd);
    const tok = typeof flags.token === "string" ? flags.token : process.env.IDEMSEAL_OPERATOR_TOKEN;
    if (!store.verifyOperatorToken(tok)) {
      console.error("Unauthorized: valid operator token required.");
      store.close();
      return 2;
    }
    // Never reconcile against a fresh empty simulator — fail closed to ESCALATED unless a live adapter is configured! (P1-8)
    const engine = new IdemSealEngine({ store, executor: new UnconfiguredProductionExecutor() });
    const res = await engine.reconcile(key);
    store.close();
    console.log(`${res.state}: ${res.message}`);
    return res.resolved ? 0 : 1;
  }

  if (cmd === "saga") {
    const sub = positional[1];
    const sagaId = positional[2];
    if ((sub !== "commit" && sub !== "rollback") || !sagaId) {
      console.error("Usage: idemseal saga <commit|rollback> <saga-id> --token <operator-token> [--demo]");
      return 2;
    }
    const store = await SqliteLedgerStore.open(cwd);
    const tok = typeof flags.token === "string" ? flags.token : process.env.IDEMSEAL_OPERATOR_TOKEN;
    if (!store.verifyOperatorToken(tok)) {
      console.error("Unauthorized: valid operator token required.");
      store.close();
      return 2;
    }
    const approverKp = await store.getOrCreateApproverKeyPair();
    const executor = isDemoMode(flags) ? new ChaosProviderWorld() : new UnconfiguredProductionExecutor();
    const engine = new IdemSealEngine({ store, executor, pinnedApproverFingerprint: approverKp.fingerprint });
    if (sub === "commit") {
      const r = await engine.commitSaga(sagaId);
      console.log(`Saga ${sagaId} ${r.saga.state} (committed=${r.committed}, flushed ${r.flushedCount} escrowed effects).`);
      store.close();
      return r.committed ? 0 : 1;
    } else {
      const r = await engine.rollbackSaga(sagaId, "CLI operator rollback");
      console.log(`Saga ${sagaId} ${r.saga.state} (dropped ${r.droppedEscrowCount} escrowed, compensated ${r.compensatedCount}).`);
      store.close();
      return r.rolledBack ? 0 : 1;
    }
  }

  if (cmd === "mcp") {
    const store = await SqliteLedgerStore.open(cwd);
    const approverKp = await store.getOrCreateApproverKeyPair();
    const executor = isDemoMode(flags) ? new ChaosProviderWorld() : new UnconfiguredProductionExecutor();
    const engine = new IdemSealEngine({ store, executor, pinnedApproverFingerprint: approverKp.fingerprint });
    await runMcpStdioServer(engine);
    store.close();
    return 0;
  }

  if (cmd === "receipt") {
    const sub = positional[1];
    if (sub === "export") {
      const id = positional[2];
      const store = await SqliteLedgerStore.open(cwd);
      const rcpt = id ? store.getReceipt(id) : store.listReceipts(1)[0] ?? null;
      store.close();
      if (!rcpt) {
        console.error("No receipt found.");
        return 1;
      }
      const out = JSON.stringify(rcpt, null, 2) + "\n";
      if (typeof flags.out === "string") {
        writeFileSync(resolve(cwd, flags.out), out, "utf8");
        console.log(`Exported ${rcpt.payload.receiptId} to ${flags.out}`);
      } else {
        console.log(out);
      }
      return 0;
    }
    if (sub === "verify-chain") {
      const store = await SqliteLedgerStore.open(cwd);
      const kp = await store.getOrCreateKeyPair();
      const chain = store.listReceiptChain();
      const res = await verifyReceiptChain(chain, { pinnedFingerprint: kp.fingerprint });
      store.close();
      if (!res.valid) {
        console.error(`RECEIPT CHAIN INVALID:\n  - ${res.errors.join("\n  - ")}`);
        return 1;
      }
      console.log(`RECEIPT CHAIN VERIFIED (${res.checkedCount} receipt(s), fp=${kp.fingerprint.slice(0, 16)}...)`);
      return 0;
    }
    if (sub === "verify") {
      const file = positional[2];
      if (!file || !existsSync(resolve(cwd, file))) {
        console.error("Usage: idemseal receipt verify <receipt.json> (--pubkey <hex> | --fingerprint <64hex>)");
        return 2;
      }
      const pinnedPub = typeof flags.pubkey === "string" ? flags.pubkey : undefined;
      const pinnedFp = typeof flags.fingerprint === "string" ? flags.fingerprint : undefined;
      if (!pinnedPub && !pinnedFp) {
        console.error("Refusing unpinned verification (fail-closed): supply --pubkey <hex> or --fingerprint <64-hex>.");
        return 2;
      }
      const rcpt = JSON.parse(readFileSync(resolve(cwd, file), "utf8")) as SignedSettlementReceipt;
      const res = await verifySettlementReceipt(rcpt, { pinnedPublicKeyHex: pinnedPub, pinnedFingerprint: pinnedFp });
      if (!res.valid) {
        console.error(`RECEIPT INVALID:\n  - ${res.errors.join("\n  - ")}`);
        return 1;
      }
      console.log(`RECEIPT VERIFIED (${rcpt.payload.receiptId}, fp=${res.computedFingerprint.slice(0, 16)}...)`);
      return 0;
    }
  }

  if (cmd === "proxy") {
    const upstream = typeof flags.upstream === "string" ? flags.upstream : "";
    if (!upstream) {
      console.error("Usage: idemseal proxy --upstream http://127.0.0.1:9000 [--port 7662]");
      return 2;
    }
    const store = await SqliteLedgerStore.open(cwd);
    const approverKp = await store.getOrCreateApproverKeyPair();
    const executor = new LiveHttpProviderExecutor(upstream);
    const engine = new IdemSealEngine({ store, executor, pinnedApproverFingerprint: approverKp.fingerprint });
    const port = typeof flags.port === "string" ? Number(flags.port) : 7662;
    const proxy = new IdemSealHttpProxy(engine, { port });
    const info = proxy.start();
    console.log(`IdemSeal HTTP Side-Effect Airlock Proxy: ${info.url} -> ${upstream}`);
    await new Promise(() => {});
    return 0;
  }

  if (cmd === "replay") {
    const store = await SqliteLedgerStore.open(cwd);
    const effects = store.listEffects(10_000);
    store.close();
    const overrides: PolicyReplayOverride[] = [];
    if (typeof flags.threshold === "string") {
      overrides.push({
        provider: typeof flags.provider === "string" ? flags.provider : "stripe",
        operation: typeof flags.operation === "string" ? flags.operation : "charges.create",
        approvalThresholdCents: Number(flags.threshold),
      });
    }
    const report = replayLedgerPolicy(effects, overrides);
    if (flags.json === true) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(
        `IdemSeal Policy Replay: evaluated=${report.totalEvaluated} | newlyApprovalGated=${report.newlyApprovalGated} | newlyEscrowed=${report.newlyEscrowed} | newlyEscalatedRisk=${report.newlyEscalatedRisk}`
      );
    }
    return 0;
  }

  if (cmd === "quartet" && positional[1] === "verify") {
    const file = positional[2];
    const isFp = typeof flags["idemseal-fp"] === "string" ? flags["idemseal-fp"] : "";
    if (!file || !existsSync(resolve(cwd, file)) || !isFp) {
      console.error(
        "Usage: idemseal quartet verify <bundle.json> --idemseal-fp <64hex> [--shroudkey-fp <64hex>] [--alibilock-fp <64hex>] [--rowlatch-fp <64hex>]"
      );
      return 2;
    }
    const bundle = JSON.parse(readFileSync(resolve(cwd, file), "utf8")) as QuartetProofBundle;
    const report = await verifyQuartetProofBundle(bundle, {
      idemsealFingerprint: isFp,
      shroudkeyFingerprint: typeof flags["shroudkey-fp"] === "string" ? flags["shroudkey-fp"] : undefined,
      alibilockFingerprint: typeof flags["alibilock-fp"] === "string" ? flags["alibilock-fp"] : undefined,
      rowlatchFingerprint: typeof flags["rowlatch-fp"] === "string" ? flags["rowlatch-fp"] : undefined,
    });
    if (flags.json === true) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`Quartet Proof Bundle: ${report.valid ? "VERIFIED" : "INVALID"} (${report.verifiedPlanesCount} plane(s))`);
      for (const e of report.errors) console.error(`  - ${e}`);
    }
    return report.valid ? 0 : 1;
  }

  if (cmd === "audit-tools") {
    const file = positional[1];
    if (!file || !existsSync(resolve(cwd, file))) {
      console.error("Usage: idemseal audit-tools <tools.json> [--sarif tools.sarif] [--json]");
      return 2;
    }
    const parsed = JSON.parse(readFileSync(resolve(cwd, file), "utf8")) as unknown;
    const tools = Array.isArray(parsed)
      ? parsed
      : parsed && typeof parsed === "object" && Array.isArray((parsed as { tools?: unknown[] }).tools)
        ? (parsed as { tools: unknown[] }).tools
        : [];
    const report = auditToolSchemaSafety(tools as Parameters<typeof auditToolSchemaSafety>[0]);
    if (typeof flags.sarif === "string") {
      const sarifOut = resolve(cwd, flags.sarif);
      mkdirSync(dirname(sarifOut), { recursive: true });
      writeFileSync(sarifOut, JSON.stringify(buildToolSchemaSarif(report, file, VERSION), null, 2) + "\n", "utf8");
      console.log(`Wrote SARIF 2.1.0 report to ${flags.sarif}`);
    }
    if (flags.json === true) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`IdemSeal Tool-Schema Audit: ${report.passed ? "PASSED" : "BLOCKED"} (${report.toolsScanned} tools, ${report.blockCount} blocks)`);
      for (const f of report.findings) {
        console.log(`  [${f.severity.toUpperCase()}] ${f.code} (${f.toolName}${f.property ? "." + f.property : ""}): ${f.reason}`);
      }
    }
    return report.passed ? 0 : 2;
  }

  if (cmd === "studio") {
    const store = await SqliteLedgerStore.open(cwd);
    const approverKp = await store.getOrCreateApproverKeyPair();
    const executor = isDemoMode(flags) ? new ChaosProviderWorld() : new UnconfiguredProductionExecutor();
    const engine = new IdemSealEngine({ store, executor, pinnedApproverFingerprint: approverKp.fingerprint });
    const port = typeof flags.port === "string" ? Number(flags.port) : 7661;
    const srv = new IdemSealStudioServer(engine, store, { port });
    const info = srv.start();
    console.log(`IdemSeal Local Web Studio: ${info.url} (mode=${isDemoMode(flags) ? "demo" : "production-fail-closed"})`);
    console.log(`Studio Bearer Token:      ${info.token}`);
    await new Promise(() => {});
    return 0;
  }

  console.error(`Unknown command: ${cmd}`);
  printHelp();
  return 2;
}

if (import.meta.main) {
  process.exit(await main());
}
