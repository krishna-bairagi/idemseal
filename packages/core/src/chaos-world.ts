import { deriveEffectIdentity } from "./canonical.ts";
import { generateReceiptKeyPair } from "./receipts.ts";
import { signWysiwysApproval } from "./wysiwys.ts";
import type { EffectIntentInput, EffectJournalEvent, EffectRecord, ExecutionOutcome, SagaRecord } from "./types.ts";
import { IdemSealEngine, InMemoryLedgerStore } from "./engine.ts";
import type { ProviderDispatchResponse, ProviderExecutor, ReadBackProbeResult } from "./types.ts";

export interface SimulatedCharge {
  charge_id: string;
  customer_id: string;
  order_id: string;
  amount_cents: number;
  currency: string;
  idemseal_key: string | null;
  idempotency_key: string | null;
  refunded: boolean;
  reason?: string;
}

export interface SimulatedRefund {
  refund_id: string;
  charge_id: string;
  order_id: string;
  amount_cents: number;
  idemseal_key: string | null;
}

export interface SimulatedEmail {
  email_id: string;
  to: string;
  template: string;
  order_id: string;
  subject: string;
  idemseal_key: string | null;
}

export interface SimulatedSlackMessage {
  ts: string;
  channel: string;
  text: string;
  deleted: boolean;
  idemseal_key: string | null;
}

export interface ChaosFaultConfig {
  /** Inject 504 AFTER provider already committed the first matching provider.operation */
  drop504AfterCommitOn?: string[];
  /** Inject timeout BEFORE provider commits */
  timeoutBeforeCommitOn?: string[];
  /** Inject terminal 502 error on matching provider.operation */
  fail502On?: string[];
  /** Fail first compensation attempt with retryable 503, succeed on second */
  failFirstCompensation503?: boolean;
}

export interface WorldSnapshot {
  stripeCharges: SimulatedCharge[];
  stripeRefunds: SimulatedRefund[];
  netChargedCents: number;
  netRefundedCents: number;
  inventoryStock: Record<string, number>;
  shipments: Array<{ shipment_id: string; order_id: string; cancelled: boolean }>;
  sentEmails: SimulatedEmail[];
  slackMessages: SimulatedSlackMessage[];
  totalUpstreamCalls: number;
}

/**
 * Deterministic Stateful SaaS Provider Simulator (Stripe + Shopify Inventory/Shipping + Resend Email + Slack)
 * with Programmable Chaos Fault Injection (`504_AFTER_COMMIT`, `TIMEOUT_BEFORE_COMMIT`, `STEP_3_502`, `COMPENSATION_503`).
 *
 * Used identically by CLI `idemseal demo`, CI conformance suites, and the live Vercel Browser Playground
 * so real `@idemseal/core` runs with zero mocked decisions!
 */
export class ChaosProviderWorld implements ProviderExecutor {
  readonly charges: SimulatedCharge[] = [];
  readonly refunds: SimulatedRefund[] = [];
  readonly emails: SimulatedEmail[] = [];
  readonly slackMessages: SimulatedSlackMessage[] = [];
  readonly inventory: Record<string, number>;
  readonly shipments: Array<{ shipment_id: string; order_id: string; cancelled: boolean; idemseal_key: string | null }> = [];
  totalUpstreamCalls = 0;

  private readonly faultsFired = new Set<string>();
  private readonly faults: ChaosFaultConfig;
  private seq = 1;

  constructor(faults: ChaosFaultConfig = {}, initialInventory: Record<string, number> = { "SKU-PRO-99": 10 }) {
    this.faults = faults;
    this.inventory = { ...initialInventory };
  }

  private opKey(provider: string, operation: string): string {
    return `${provider.toLowerCase()}.${operation.toLowerCase()}`;
  }

  async dispatch(params: {
    provider: string;
    operation: string;
    args: Record<string, unknown>;
    idempotencyKey: string;
    effectKey: string;
    leaseEpoch: number;
  }): Promise<ProviderDispatchResponse> {
    this.totalUpstreamCalls++;
    const key = this.opKey(params.provider, params.operation);

    // Fault: Timeout BEFORE commit (provider never executes)
    if (this.faults.timeoutBeforeCommitOn?.includes(key) && !this.faultsFired.has(`before:${key}`)) {
      this.faultsFired.add(`before:${key}`);
      return { status: "AMBIGUOUS_TIMEOUT", errorMessage: `TCP reset before upstream commit on ${key}` };
    }

    // Fault: Terminal 502 failure
    if (this.faults.fail502On?.includes(key)) {
      return { status: "FAILED_TERMINAL", errorMessage: `HTTP 502 Bad Gateway from ${key}` };
    }

    // Fault: First compensation returns retryable 503
    if (
      this.faults.failFirstCompensation503 &&
      (key !== "stripe.refunds.create" || params.args.reason === "idemseal_saga_compensation") &&
      (key === "stripe.refunds.create" || key === "shopify.inventory.release") &&
      !this.faultsFired.has(`comp503:${key}`)
    ) {
      this.faultsFired.add(`comp503:${key}`);
      return { status: "FAILED_RETRYABLE", errorMessage: `HTTP 503 Service Unavailable on compensation ${key}` };
    }

    // Execute real stateful mutation against the in-memory SaaS world!
    let providerRefId = `ref_${this.seq++}`;
    let result: Record<string, unknown> = {};

    if (key === "stripe.charges.create") {
      // Simulate real Stripe native Idempotency-Key behavior (only dedups if exact same key!)
      const nativeMatch = params.idempotencyKey
        ? this.charges.find((c) => c.idempotency_key === params.idempotencyKey)
        : undefined;
      if (nativeMatch) {
        providerRefId = nativeMatch.charge_id;
        result = { charge_id: nativeMatch.charge_id, amount_cents: nativeMatch.amount_cents, replayed_by_stripe: true };
      } else {
        const ch: SimulatedCharge = {
          charge_id: `ch_live_${1000 + this.charges.length}`,
          customer_id: String(params.args.customer_id ?? "cus_unknown"),
          order_id: String(params.args.order_id ?? "ord_unknown"),
          amount_cents: Number(params.args.amount_cents ?? 0),
          currency: String(params.args.currency ?? "usd"),
          idemseal_key: params.effectKey || null,
          idempotency_key: params.idempotencyKey || null,
          refunded: false,
          reason: params.args.reason ? String(params.args.reason) : undefined,
        };
        this.charges.push(ch);
        providerRefId = ch.charge_id;
        result = { charge_id: ch.charge_id, amount_cents: ch.amount_cents, status: "succeeded" };
      }
    } else if (key === "stripe.refunds.create") {
      const nativeMatch = params.idempotencyKey
        ? this.refunds.find((r) => r.idemseal_key === params.effectKey && params.effectKey !== "")
        : undefined;
      if (nativeMatch) {
        providerRefId = nativeMatch.refund_id;
        result = { refund_id: nativeMatch.refund_id, amount_cents: nativeMatch.amount_cents };
      } else {
        const chargeId = String(params.args.charge_id ?? "");
        const target = this.charges.find(c => c.charge_id === chargeId) ??
          this.charges.find(c => c.order_id === String(params.args.order_id ?? ""));
        if (target) target.refunded = true;
        const rf: SimulatedRefund = {
          refund_id: `re_live_${2000 + this.refunds.length}`,
          charge_id: chargeId || target?.charge_id || "ch_unknown",
          order_id: String(params.args.order_id ?? target?.order_id ?? "ord_unknown"),
          amount_cents: Number(params.args.amount_cents ?? target?.amount_cents ?? 0),
          idemseal_key: params.effectKey || null,
        };
        this.refunds.push(rf);
        providerRefId = rf.refund_id;
        result = { refund_id: rf.refund_id, amount_cents: rf.amount_cents, status: "succeeded" };
      }
    } else if (key === "shopify.inventory.reserve") {
      const sku = String(params.args.sku ?? "SKU-PRO-99");
      const qty = Number(params.args.quantity ?? 1);
      this.inventory[sku] = (this.inventory[sku] ?? 0) - qty;
      providerRefId = `res_${3000 + this.seq}`;
      result = { reservation_id: providerRefId, sku, reserved: qty, remaining: this.inventory[sku] };
    } else if (key === "shopify.inventory.release") {
      const sku = String(params.args.sku ?? "SKU-PRO-99");
      const qty = Number(params.args.quantity ?? 1);
      this.inventory[sku] = (this.inventory[sku] ?? 0) + qty;
      providerRefId = `rel_${3000 + this.seq}`;
      result = { released: qty, sku, remaining: this.inventory[sku] };
    } else if (key === "shopify.shipment.dispatch") {
      const sh = {
        shipment_id: `shp_${4000 + this.shipments.length}`,
        order_id: String(params.args.order_id ?? "ord_unknown"),
        cancelled: false,
        idemseal_key: params.effectKey || null,
      };
      this.shipments.push(sh);
      providerRefId = sh.shipment_id;
      result = { shipment_id: sh.shipment_id, status: "dispatched" };
    } else if (key === "shopify.shipment.cancel") {
      const target = this.shipments.find((s) => s.order_id === String(params.args.order_id ?? ""));
      if (target) target.cancelled = true;
      providerRefId = `shpc_${4000 + this.seq}`;
      result = { cancelled: true };
    } else if (key === "resend.emails.send") {
      const em: SimulatedEmail = {
        email_id: `em_${5000 + this.emails.length}`,
        to: String(params.args.to ?? "customer@acme.io"),
        template: String(params.args.template ?? "order_receipt"),
        order_id: String(params.args.order_id ?? "ord_unknown"),
        subject: String(params.args.subject ?? "Order confirmation"),
        idemseal_key: params.effectKey || null,
      };
      this.emails.push(em);
      providerRefId = em.email_id;
      result = { email_id: em.email_id, status: "sent" };
    } else if (key === "slack.chat.postmessage") {
      const msg: SimulatedSlackMessage = {
        ts: `${1766830000 + this.slackMessages.length}.000100`,
        channel: String(params.args.channel ?? "#ops"),
        text: String(params.args.text ?? ""),
        deleted: false,
        idemseal_key: params.effectKey || null,
      };
      this.slackMessages.push(msg);
      providerRefId = msg.ts;
      result = { ts: msg.ts, ok: true };
    } else if (key === "slack.chat.delete") {
      const target = this.slackMessages.find((m) => m.ts === String(params.args.ts ?? ""));
      if (target) target.deleted = true;
      providerRefId = `del_${this.seq}`;
      result = { ok: true, deleted: true };
    }

    // Fault: 504 AFTER upstream ALREADY committed! (The nastiest distributed systems failure!)
    if (this.faults.drop504AfterCommitOn?.includes(key) && !this.faultsFired.has(`after:${key}`)) {
      this.faultsFired.add(`after:${key}`);
      return {
        status: "AMBIGUOUS_TIMEOUT",
        errorMessage: `HTTP 504 Gateway Timeout on ${key} AFTER upstream already committed (${providerRefId})!`,
      };
    }

    return { status: "COMMITTED", providerRefId, result };
  }

  async readBack(params: {
    provider: string;
    operation: string;
    effectKey: string;
    idempotencyKey: string;
    businessTuple: Record<string, unknown>;
  }): Promise<ReadBackProbeResult> {
    const key = this.opKey(params.provider, params.operation);
    if (key === "stripe.charges.create") {
      const found = this.charges.find((c) => c.idemseal_key === params.effectKey);
      return found
        ? { status: "FOUND_COMMITTED", providerRefId: found.charge_id, result: { charge_id: found.charge_id, amount_cents: found.amount_cents } }
        : { status: "CONFIRMED_ABSENT" };
    }
    if (key === "stripe.refunds.create") {
      const found = this.refunds.find((r) => r.idemseal_key === params.effectKey);
      return found
        ? { status: "FOUND_COMMITTED", providerRefId: found.refund_id, result: { refund_id: found.refund_id, amount_cents: found.amount_cents } }
        : { status: "CONFIRMED_ABSENT" };
    }
    if (key === "resend.emails.send") {
      const found = this.emails.find((e) => e.idemseal_key === params.effectKey);
      return found
        ? { status: "FOUND_COMMITTED", providerRefId: found.email_id, result: { email_id: found.email_id, status: "sent" } }
        : { status: "CONFIRMED_ABSENT" };
    }
    if (key === "shopify.shipment.dispatch") {
      const found = this.shipments.find((s) => s.idemseal_key === params.effectKey);
      return found
        ? { status: "FOUND_COMMITTED", providerRefId: found.shipment_id, result: { shipment_id: found.shipment_id } }
        : { status: "CONFIRMED_ABSENT" };
    }
    return { status: "UNSUPPORTED" };
  }

  snapshot(): WorldSnapshot {
    const netChargedCents = this.charges.reduce((sum, c) => sum + c.amount_cents, 0);
    const netRefundedCents = this.refunds.reduce((sum, r) => sum + r.amount_cents, 0);
    return {
      stripeCharges: structuredClone(this.charges),
      stripeRefunds: structuredClone(this.refunds),
      netChargedCents,
      netRefundedCents,
      inventoryStock: { ...this.inventory },
      shipments: this.shipments.map(({ shipment_id, order_id, cancelled }) => ({ shipment_id, order_id, cancelled })),
      sentEmails: structuredClone(this.emails),
      slackMessages: structuredClone(this.slackMessages),
      totalUpstreamCalls: this.totalUpstreamCalls,
    };
  }
}

export interface ChaosScenarioDescriptor {
  id: string;
  title: string;
  badge: string;
  subtitle: string;
  faults: ChaosFaultConfig;
}

export const CHAOS_SCENARIOS: ChaosScenarioDescriptor[] = [
  {
    id: "504-paraphrased-retry",
    title: "1. 504-After-Commit + Paraphrased LLM Retry",
    badge: "504 READ-BACK",
    subtitle: "Stripe charges $490, then drops the socket (504). Agent retries with a fresh UUID and paraphrased reason.",
    faults: { drop504AfterCommitOn: ["stripe.charges.create"] },
  },
  {
    id: "half-saga-escrow-rollback",
    title: "2. Half-Failed Saga + Deferred Escrow Outbox",
    badge: "LIFO + ESCROW",
    subtitle: "Step 1 charges $490, Step 2 reserves inventory, Step 3 queues Resend email, Step 4 shipping fails (502).",
    faults: { fail502On: ["shopify.shipment.dispatch"] },
  },
  {
    id: "payload-drift-409",
    title: "3. Prompt-Injected Payload Drift ($49 -> $490)",
    badge: "409 CONFLICT",
    subtitle: "Retry arrives with the same order_id but an altered amount_cents ($490 vs $49) — blocked fail-closed.",
    faults: {},
  },
  {
    id: "timeout-before-commit",
    title: "4. TCP Reset Before Commit + Safe Re-Lease",
    badge: "ABSENT PROBE",
    subtitle: "Socket drops BEFORE Stripe commits. Read-back proves CONFIRMED_ABSENT, unlocking safe retry without double charge.",
    faults: { timeoutBeforeCommitOn: ["stripe.charges.create"] },
  },
  {
    id: "wysiwys-bait-and-switch",
    title: "5. WYSIWYS Ed25519 Approval Bait-and-Switch",
    badge: "ED25519 BIND",
    subtitle: "Human signs approval for $400 refund; poisoned retry attempts $4,000 refund with the same approval token.",
    faults: {},
  },
  {
    id: "legitimate-repeat-nonce",
    title: "6. Legitimate Second Purchase (Explicit Nonce)",
    badge: "0% FPR CONTROL",
    subtitle: "Customer intentionally places a second identical order with an explicit intentNonce — zero false-positive blocks.",
    faults: {},
  },
];

export interface BalanceSample {
  operation: string;
  netCents: number;
}

export interface ComparisonJournalEntry extends EffectJournalEvent {
  effectKey: string;
  tool: string;
}

export interface ComparisonRunResult {
  scenarioId: string;
  naiveWorld: WorldSnapshot;
  sealedWorld: WorldSnapshot;
  naiveSummary: string;
  sealedSummary: string;
  naiveBalances: BalanceSample[];
  sealedBalances: BalanceSample[];
  initialStock: number;
  intendedPurchases: number;
  journal: ComparisonJournalEntry[];
  decisions: Pick<ExecutionOutcome, "kind" | "message" | "ok">[];
  effects: EffectRecord[];
  sagas: SagaRecord[];
}

class TracedWorld extends ChaosProviderWorld {
  readonly balances: BalanceSample[] = [{ operation: "Start", netCents: 0 }];

  override async dispatch(input: Parameters<ChaosProviderWorld["dispatch"]>[0]) {
    const response = await super.dispatch(input);
    const state = this.snapshot();
    this.balances.push({
      operation: input.operation,
      netCents: state.netChargedCents - state.netRefundedCents,
    });
    return response;
  }
}

// Record actual write order, including events sharing the same millisecond.
class TracedLedger extends InMemoryLedgerStore {
  readonly journal: ComparisonJournalEntry[] = [];
  private positions = new Map<string, number>();

  constructor(private readonly onEntry?: (entry: ComparisonJournalEntry) => void) {
    super();
  }

  private capture({ effectKey, provider, operation, journal }: EffectRecord) {
    for (const entry of journal.slice(this.positions.get(effectKey) ?? 0)) {
      const event = { ...entry, effectKey, tool: `${provider}.${operation}` };
      this.journal.push(event);
      this.onEntry?.(event);
    }
    this.positions.set(effectKey, journal.length);
  }

  override claimNewEffect(record: EffectRecord) {
    const claimed = super.claimNewEffect(record);
    if (claimed) this.capture(record);
    return claimed;
  }

  override saveEffect(record: EffectRecord) {
    super.saveEffect(record);
    this.capture(record);
  }

  override compareAndSwapEffect(key: string, epoch: number, record: EffectRecord) {
    const saved = super.compareAndSwapEffect(key, epoch, record);
    if (saved) this.capture(record);
    return saved;
  }
}

/** Each run has two independent provider worlds. Overrides replace the preset faults. */
export async function runSplitScreenChaosDemo(
  scenarioId = "half-saga-escrow-rollback",
  overrides?: ChaosFaultConfig,
  onEntry?: (entry: ComparisonJournalEntry) => void,
): Promise<ComparisonRunResult> {
  const scenario = CHAOS_SCENARIOS.find(s => s.id === scenarioId) ?? CHAOS_SCENARIOS[1]!;
  const faults = overrides ?? scenario.faults;
  const naive = new TracedWorld(faults);
  const sealed = new TracedWorld(faults);
  const initialStock = sealed.inventory["SKU-PRO-99"]!;
  const store = new TracedLedger(onEntry);
  const bait = scenario.id === "wysiwys-bait-and-switch";
  const keys = bait ? await generateReceiptKeyPair() : undefined;
  const engine = new IdemSealEngine({ store, executor: sealed, pinnedApproverFingerprint: keys?.fingerprint });
  const scope = { sagaId: `saga_${scenario.id}`, scopeId: "checkout_ord_4812" };
  engine.beginSaga(scope);
  const decisions: ComparisonRunResult["decisions"] = [];
  const execute = async (input: EffectIntentInput) => {
    const outcome = await engine.execute(input);
    const { kind, message, ok } = outcome;
    if (kind !== "EXECUTED_COMMITTED") decisions.push({ kind, message, ok });
    return outcome;
  };
  const unprotected = ({ provider, operation, args }: EffectIntentInput) =>
    naive.dispatch({ provider, operation, args, idempotencyKey: crypto.randomUUID(), effectKey: "", leaseEpoch: 1 });

  const drift = scenario.id === "payload-drift-409";
  const order_id = "ord_4812";
  const charge = {
    ...scope, provider: "stripe", operation: "charges.create",
    args: { customer_id: "cus_acme_1", order_id, amount_cents: drift ? 4900 : bait ? 40000 : 49000, currency: "usd", reason: "order checkout" },
  };
  const retry = { ...charge, args: { ...charge.args, reason: "checkout retry" } };
  let direct = await unprotected(charge);
  // Both one-shot faults can fire, first before commit, then after the retry commits.
  for (let i = 0; direct.status === "AMBIGUOUS_TIMEOUT" && i < 2; i++) direct = await unprotected(retry);
  let result = await execute(charge);
  for (let i = 0; result.state === "UNKNOWN_AMBIGUOUS" && i < 2; i++) {
    await execute(retry);
    const probe = await engine.reconcile(result.effectKey);
    if (!probe.resolved) break;
    result = await execute(retry);
  }

  let intendedPurchases = 1;
  if (drift) {
    const changed = { ...retry, args: { ...retry.args, amount_cents: 49000 } };
    await unprotected(changed);
    await execute(changed);
  } else if (scenario.id === "legitimate-repeat-nonce") {
    intendedPurchases++;
    await unprotected(charge);
    await execute({ ...charge, intentNonce: "customer_confirmed_second_unit_02" });
  } else if (keys) {
    const refund = {
      ...scope, provider: "stripe", operation: "refunds.create", preconditionEtag: "etag_v1",
      args: { order_id, charge_id: result.providerRefId, amount_cents: 40000, currency: "usd" },
    };
    const spec = engine.registry.get(refund.provider, refund.operation)!;
    const identity = await deriveEffectIdentity({ tenant: "default", scopeId: scope.scopeId, spec, args: refund.args });
    const approvalToken = await signWysiwysApproval({
      schemaVersion: "idemseal.approval.v1", approvalId: crypto.randomUUID(),
      effectKey: identity.effectKey, canonicalPayloadSha256: identity.canonicalPayloadSha256,
      approver: "demo-operator", nonce: crypto.randomUUID(), maxUses: 1,
      issuedAt: new Date().toISOString(), expiresAt: new Date(Date.now() + 600000).toISOString(),
      preconditionEtag: refund.preconditionEtag, humanSummary: "Refund $400.00 for ord_4812",
    }, keys);
    const changed = { ...refund, args: { ...refund.args, amount_cents: 400000 } };
    await unprotected(changed);
    await execute({ ...changed, approvalToken });
  }

  const checkout = scenario.id === "half-saga-escrow-rollback" ||
    faults.fail502On?.includes("shopify.shipment.dispatch") || faults.failFirstCompensation503;
  if (checkout && result.ok) {
    const items = { order_id, sku: "SKU-PRO-99", quantity: 2 };
    const steps: EffectIntentInput[] = [
      { ...scope, provider: "shopify", operation: "inventory.reserve", args: items },
      { ...scope, provider: "resend", operation: "emails.send",
        args: { order_id, to: "buyer@acme.io", template: "order_confirmed", subject: "Your order shipped!" } },
      { ...scope, provider: "shopify", operation: "shipment.dispatch",
        args: { ...items, warehouse_id: "wh-east-1", address: "123 Market St" } },
    ];
    for (const step of steps) {
      await unprotected(step);
      result = await execute(step);
      if (!result.ok) break;
    }
  }

  // Compensation faults alone exercise an operator cancellation after dispatch.
  if (!result.ok || faults.failFirstCompensation503) {
    const reason = result.ok ? "Order cancelled" : result.message;
    const rollback = await engine.rollbackSaga(scope.sagaId, reason);
    if (!rollback.rolledBack && faults.failFirstCompensation503) {
      await engine.rollbackSaga(scope.sagaId, reason);
    }
  } else {
    await engine.commitSaga(scope.sagaId);
  }

  const naiveWorld = naive.snapshot();
  const sealedWorld = sealed.snapshot();
  function summary(w: WorldSnapshot) {
    const net = (w.netChargedCents - w.netRefundedCents) / 100;
    return `Charges: ${w.stripeCharges.length}, Refunds: ${w.stripeRefunds.length} ($${net.toFixed(2)} net) · Stock: ${w.inventoryStock["SKU-PRO-99"]} · Emails sent: ${w.sentEmails.length}`;
  }
  return {
    scenarioId: scenario.id, naiveWorld, sealedWorld,
    naiveSummary: summary(naiveWorld), sealedSummary: summary(sealedWorld),
    naiveBalances: naive.balances, sealedBalances: sealed.balances, initialStock,
    intendedPurchases, decisions, journal: store.journal, effects: store.listEffects(), sagas: store.listSagas(),
  };
}
