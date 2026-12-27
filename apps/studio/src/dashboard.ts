import {
  CHAOS_SCENARIOS, type ComparisonRunResult, type EffectIntentInput, type EffectRecord, type ExecutionOutcome,
  type ProviderOperationSpec, type SagaRecord, type SignedSettlementReceipt, type SignedWysiwysApproval,
} from "@idemseal/core";
import {
  button, details, div, el, errorText, icon, json, ledger, metrics, panel, report, select, span, status, table, tag, tone, type Icon,
} from "../../shared/src/ui.ts";
import type { Connection } from "./connection.ts";

interface LedgerView {
  effects: EffectRecord[];
  sagas: SagaRecord[];
  summary?: {
    counts: { effects: number; replays: number; held: number; compensated: number; receipts: number };
    pending: EffectRecord[];
    active: SagaRecord[];
  };
  keyFingerprint: string;
  manifests: ProviderOperationSpec[];
}
interface Check { valid: boolean; errors: string[] }

const charge = "stripe.charges.create";
const refund = "stripe.refunds.create";
const inventory = "shopify.inventory.reserve";
const email = "resend.emails.send";
const shipment = "shopify.shipment.dispatch";

function templates(order_id: string): Record<string, Record<string, unknown>> {
  const stock = { order_id, sku: "SKU-PRO-99", quantity: 2 };
  return {
    [charge]: { order_id, customer_id: "cus_demo", amount_cents: 4900, currency: "usd" },
    [refund]: { order_id, charge_id: "ch_demo", amount_cents: 150000, currency: "usd" },
    [inventory]: stock,
    [email]: { order_id, to: "buyer@example.com", template: "receipt", subject: "Order confirmed" },
    [shipment]: { ...stock, warehouse_id: "wh-east", address: "123 Market St" },
  };
}

function option(label: string, value: string) {
  const node = el("option", "", label);
  node.value = value;
  return node;
}

function field(label: string, initial = "") {
  const node = el("input");
  node.value = initial;
  node.placeholder = label;
  node.setAttribute("aria-label", label);
  return node;
}

export class Dashboard {
  readonly root = div("stack dashboard");
  private readonly notice = status();
  private readonly counters = div("");
  private readonly queue = div("");
  private readonly approvals = div("");
  private readonly active = div("");
  private readonly history = div("");
  private readonly bills = div("");
  private readonly synced = span("muted mono", "");
  private readonly composer = div("stack pad");
  private readonly scope = field("Scope ID", "checkout_" + crypto.randomUUID().slice(0, 8));
  private readonly saga = select("Target saga", []);
  private readonly operation = select("Operation", []);
  private readonly editor = el("textarea");
  private readonly etag = field("Precondition ETag (optional)");
  private readonly nonce = field("Intent nonce (optional)");
  private readonly checks = new Map<string, Check>();
  private readonly streamWarning = status();
  private timer?: number;
  private pending = false;
  private refreshQueued = false;
  private revision = 0;
  private data!: LedgerView;
  private receipts: SignedSettlementReceipt[] = [];

  constructor(private api: Connection, lock: () => void, private indicator: HTMLElement) {
    const refresh = this.action("Refresh", async () => {
      await this.refresh();
      this.message("Ledger refreshed.");
    }, "small", "reset", false);
    const issue = this.action("Issue receipt", async () => {
      const { receipt } = await api.json<{receipt: SignedSettlementReceipt}>("/receipts/issue", {});
      this.message("Signed " + receipt.payload.receiptId + " · " + receipt.payload.effectsCount + " recent effects.");
    }, "small primary", "file");
    const begin = this.action("Begin Saga", async () => {
      const sagaId = "saga_" + crypto.randomUUID().slice(0, 12);
      const { saga } = await api.json<{saga: SagaRecord}>("/sagas/begin", { sagaId, scopeId: "checkout_" + sagaId.slice(5) });
      await this.refresh();
      this.saga.value = saga.sagaId;
      this.updateScope();
      this.message("Opened " + saga.sagaId + ". The effect editor now targets this saga.");
    }, "small primary", "plus", false);
    this.root.append(
      div("session-actions", this.synced, div("row",refresh,button("Lock",lock,"small lock","lock"))),
      this.counters, this.streamWarning, this.notice,
      div("cols", div("stack",
        panel("Reconciliation queue", "journal", this.queue, tag("UNKNOWN_AMBIGUOUS","amber")),
        panel("Active sagas", "branch", this.active, begin),
        panel("WYSIWYS approvals", "finger", this.approvals)),
        panel("Execute effect", "terminal", this.composer)),
      panel("Effect ledger", "db", this.history, span("muted","Latest 100")),
      panel("Signed settlement receipts", "file", this.bills, issue), this.chaos());
  }

  private message(message: string, color = "green") { report(this.notice, message, color); }

  private action(label: string, perform: () => Promise<void>, cls = "small", glyph?: Icon, sync = true) {
    return button(label, async () => {
      if (this.pending || this.api.closed) return;
      this.pending = true;
      this.root.setAttribute("aria-busy","true");
      this.message(label + "…", "cyan");
      try {
        await perform();
        if (sync && !this.api.closed) await this.refresh();
      } catch (e) {
        this.message(errorText(e) + " Check the ledger before retrying.", "red");
      } finally {
        this.pending = false;
        this.root.removeAttribute("aria-busy");
        if (this.refreshQueued) this.scheduleRefresh();
      }
    }, cls, glyph);
  }

  async start() {
    await this.refresh();
    if (this.api.closed) return;
    this.buildComposer();
    this.indicator.textContent = "Connecting";
    void this.api.listen(() => this.scheduleRefresh(), live => {
      this.indicator.textContent = live ? "Live SSE" : "Reconnecting";
      this.indicator.className = "live " + (live ? "green" : "amber");
      report(this.streamWarning, live ? "" : "Event stream disconnected. Reconnecting automatically…", "amber");
    });
  }
  close() {
    window.clearTimeout(this.timer);
    this.api.close();
  }

  private scheduleRefresh() {
    if (this.api.closed || this.timer !== undefined) return;
    this.timer = window.setTimeout(() => {
      this.timer = undefined;
      if (this.api.closed) return;
      this.refreshQueued = this.pending;
      if (!this.pending) {
        void this.refresh().catch(e => report(this.streamWarning, "Refresh failed. " + errorText(e), "amber"));
      }
    }, 100);
  }

  private async refresh() {
    const revision = ++this.revision;
    const [data, {receipts}] = await Promise.all([
      this.api.json<LedgerView>("/ledger"),
      this.api.json<{receipts: SignedSettlementReceipt[]}>("/receipts"),
    ]);
    if (this.api.closed || revision !== this.revision) return;
    this.data = data;
    this.receipts = receipts;
    this.render();
  }

  private render() {
    const { effects, sagas, keyFingerprint, summary } = this.data;
    const counts = summary?.counts;
    const pending = summary?.pending ?? effects;
    const unknown = pending.filter(e => e.state === "UNKNOWN_AMBIGUOUS");
    const planned = pending.filter(e => e.state === "PLANNED");
    const ongoing = summary?.active ?? sagas.filter(s => !["ROLLED_BACK","COMMITTED"].includes(s.state));
    const open = ongoing.filter(s => s.state === "OPEN");
    const current = this.saga.value;
    this.saga.replaceChildren(option("Standalone effect",""), ...open.map(s => option(s.sagaId,s.sagaId)));
    if (current && !open.some(s => s.sagaId === current)) {
      // Never silently change the target of an edit to a standalone dispatch.
      this.saga.append(option(current + " (closed)",current));
    }
    this.saga.value = current;
    this.synced.textContent = "Synced " + new Date().toLocaleTimeString() + " · Key " + keyFingerprint.slice(0, 12);
    this.synced.title = keyFingerprint;
    this.counters.replaceChildren(metrics([
      ["Effects", counts?.effects ?? effects.length], ["Dedup replays", counts?.replays ?? effects.reduce((n,e) => n + e.dedupReplayCount, 0), "cyan"],
      ["Escrowed held", counts?.held ?? effects.filter(e => e.state === "ESCROWED").length, "amber"],
      ["UNKNOWN queue", unknown.length, unknown.length ? "amber" : ""],
      ["Compensated", counts?.compensated ?? effects.filter(e => e.state === "COMPENSATED").length, "green"],
      ["Receipts", counts?.receipts ?? this.receipts.length,"cyan"],
    ]));
    this.queue.replaceChildren(...unknown.map(e => div("task", div("task-label",
      el("strong", "mono", e.provider + "." + e.operation), span("muted", e.scopeId + " · " + e.effectKey.slice(0, 12))),
      this.action("Reconcile", async () => {
        const response = await this.api.json<{result:{state:string;message:string}}>("/effects/" + encodeURIComponent(e.effectKey) + "/reconcile", {});
        this.message(response.result.message, tone(response.result.state));
      }, "small amber","reset"))));
    if (!unknown.length) this.queue.append(div("empty", icon("check",16)," No ambiguous effects awaiting read-back."));
    this.active.replaceChildren(...ongoing.map(s => this.sagaRow(s)));
    if (!ongoing.length) this.active.append(div("empty", "Begin a saga to hold messages in escrow."));
    this.approvals.replaceChildren(...planned.map(e => this.approvalRow(e)));
    if (!planned.length) this.approvals.append(div("empty","No pending approvals. High-value effects appear here."));
    this.history.replaceChildren(ledger(effects));
    this.bills.replaceChildren(table(["Signed receipt","Issued (UTC)","Scope","Effects","Verification",""],
      this.receipts.map(r => {
        const check = this.checks.get(r.signatureHex);
        const verify = this.action("Verify", async () => {
          const {result} = await this.api.json<{result: Check}>("/receipts/verify", {receipt: r, pinnedFingerprint:keyFingerprint});
          this.checks.set(r.signatureHex, result);
          this.message(result.valid ? "Ed25519 verified · " + r.payload.receiptId : result.errors.join(" "), result.valid ? "green" : "red");
          this.render();
        }, "small", "shield", false);
        return [details(r.payload.receiptId,r),r.payload.createdAt.slice(0,19).replace("T"," "),r.payload.scopeId,
          String(r.payload.effectsCount), check ? tag(check.valid ? "VERIFIED" : "INVALID", check.valid ? "green" : "red") : "—", verify];
      }), "No signed receipts yet. Issue a receipt to sign the latest 100 effects."));
  }

  private sagaRow(s: SagaRecord) {
    const rows = [...this.data.effects, ...this.data.summary?.pending ?? []].filter(e => e.sagaId === s.sagaId);
    const unresolved = rows.some(e => ["UNKNOWN_AMBIGUOUS","ESCALATED","DISPATCHED","LEASED"].includes(e.state));
    const commit = this.action("Commit", async () => {
      const res = await this.api.json<{saga:SagaRecord;flushedCount:number}>("/sagas/" + encodeURIComponent(s.sagaId) + "/commit",{});
      this.message(res.saga.state + " · " + res.flushedCount + " escrow deliveries flushed.");
    }, "small green","check");
    const rollback = this.action(s.state === "COMPENSATION_FAILED" ? "Retry rollback" : "Rollback", async () => {
      const res = await this.api.json<{saga:SagaRecord;compensatedCount:number;droppedEscrowCount:number}>(
        "/sagas/" + encodeURIComponent(s.sagaId) + "/rollback", {});
      this.message(res.saga.state + " · Compensated " + res.compensatedCount + " · Dropped " + res.droppedEscrowCount, tone(res.saga.state));
    }, "small danger","back");
    commit.disabled = unresolved || s.state !== "OPEN" || rows.some(e => e.state === "PLANNED" || e.state.startsWith("FAILED"));
    rollback.disabled = unresolved || !["OPEN","COMPENSATION_FAILED"].includes(s.state);
    return div("task", div("task-label", details(s.sagaId,s),
      div("row",tag(s.state,tone(s.state)),span("muted",s.effectKeys.length+" effects"))),div("row",commit,rollback));
  }

  private approvalRow(e: EffectRecord) {
    const target = e.sagaId ? this.findSaga(e.sagaId) : undefined;
    const approve = this.action("Approve & execute", async () => {
      const { approval } = await this.api.json<{approval: SignedWysiwysApproval}>("/effects/" + encodeURIComponent(e.effectKey) + "/approve",
        { preconditionEtag:e.preconditionEtag, approver:"studio-operator" });
      if (approval.keyFingerprint !== this.data.keyFingerprint || approval.payload.effectKey !== e.effectKey ||
          approval.payload.canonicalPayloadSha256 !== e.canonicalPayloadSha256) throw new Error("The signer or approval target changed.");
      await this.execute({
        provider:e.provider, operation:e.operation, tenant:e.tenant, scopeId:e.scopeId, args:e.args,
        sagaId:e.sagaId ?? undefined, intentNonce:e.intentNonce ?? undefined,
        preconditionEtag:e.preconditionEtag ?? undefined, approvalToken:approval,
      });
    }, "small primary","finger");
    approve.disabled = !!e.sagaId && target?.state !== "OPEN";
    return div("approval", div("task",el("strong","mono",e.provider+"."+e.operation),approve),
      el("pre","",json({tenant:e.tenant,scope:e.scopeId,saga:e.sagaId,args:e.args,preconditionEtag:e.preconditionEtag,nonce:e.intentNonce})));
  }

  private async execute(input: EffectIntentInput) {
    const {outcome} = await this.api.json<{outcome:ExecutionOutcome}>("/effects/execute", input);
    this.message(outcome.kind + " · " + outcome.message, outcome.ok ? tone(outcome.state) :
      ["UNKNOWN_AMBIGUOUS_LOCKED","BLOCKED_APPROVAL_REQUIRED"].includes(outcome.kind) ? "amber" : "red");
  }

  private findSaga(id: string) {
    return (this.data.summary?.active ?? this.data.sagas).find(s => s.sagaId === id);
  }
  private updateScope() {
    const selected = this.findSaga(this.saga.value);
    this.scope.disabled = !!this.saga.value;
    this.scope.value = selected?.scopeId ?? "checkout_" + crypto.randomUUID().slice(0, 8);
    this.resetArgs();
  }
  private resetArgs() {
    this.editor.value = json(templates(this.scope.value)[this.operation.value] ?? {});
  }
  private buildComposer() {
    for (const spec of this.data.manifests) {
      const name = spec.provider + "." + spec.operation;
      this.operation.append(option(name,name));
    }
    this.operation.value = charge;
    this.operation.addEventListener("change", () => this.resetArgs());
    this.saga.addEventListener("change", () => this.updateScope());
    this.editor.setAttribute("aria-label", "Effect arguments JSON");
    this.editor.spellcheck = false;
    this.editor.rows = 7;
    this.resetArgs();
    const execute = this.action("Execute effect", async () => {
      const spec = this.data.manifests.find(s => s.provider + "." + s.operation === this.operation.value)!;
      const target = this.findSaga(this.saga.value);
      if (this.saga.value && target?.state !== "OPEN") throw new Error("Select an open saga or a standalone effect.");
      const args = JSON.parse(this.editor.value);
      if (!this.scope.value.trim() || !args || typeof args !== "object" || Array.isArray(args)) throw new Error("Provide a scope and JSON object.");
      await this.execute({
        provider:spec.provider, operation:spec.operation, scopeId:this.scope.value.trim(), args,
        sagaId:target?.sagaId, tenant:target?.tenant, intentNonce:this.nonce.value.trim() || undefined,
        preconditionEtag:this.etag.value.trim() || undefined,
      });
    }, "primary", "play");
    this.composer.append(div("pair",this.saga,this.scope),this.operation,this.editor,div("pair",this.etag,this.nonce),execute);
  }

  private chaos() {
    const scenario = select("Chaos scenario", CHAOS_SCENARIOS.map(s => [s.id,s.title]));
    const outcome = div("");
    const run = this.action("Run chaos", async () => {
      const {result} = await this.api.json<{result:ComparisonRunResult}>("/chaos/run", {scenarioId:scenario.value});
      outcome.replaceChildren(div("stack",el("p","red", "Naive agent · " + result.naiveSummary),
        el("p","green","Airlock · " + result.sealedSummary), details("Inspect comparison",result)));
      this.message("Isolated simulation completed. The project ledger is unchanged.", "cyan");
    }, "", "bolt", false);
    return panel("Chaos runner","bolt",div("stack pad",div("row",scenario,run),outcome),span("muted","Isolated simulation"));
  }
}
