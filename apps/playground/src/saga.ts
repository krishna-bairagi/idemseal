import {
  ChaosProviderWorld, IdemSealEngine, InMemoryLedgerStore,
  type ChaosFaultConfig, type EffectIntentInput,
} from "@idemseal/core";
import {
  button, details, div, el, errorText, heading, icon, ledger, metrics, panel, report,
  span, status, tag, toggle, tone, cash,
} from "../../shared/src/ui.ts";
import type { BrowserLedger } from "./session.ts";

export function consoleTab(browser: BrowserLedger) {
  const fault504 = toggle("504 After Commit"), fault502 = toggle("Shipping 502");
  const fault503 = toggle("Compensation 503");
  const faults: ChaosFaultConfig = {};
  let world = new ChaosProviderWorld(faults);
  let engine = new IdemSealEngine({ executor: world, store: new InMemoryLedgerStore() });
  let id = "", busy = false;
  const feedback = status(), summary = div("stack"), effects = div(""), state = div(""), signature = div("");
  const order = { order_id: "ord_4812", sku: "SKU-PRO-99", quantity: 2 };
  const base = { customer_id: "cus_acme_1", order_id: order.order_id, amount_cents: 4900, currency: "usd", reason: "Checkout" };
  const steps = [
    ["stripe", "charges.create", base, "$49.00"],
    ["shopify", "inventory.reserve", order, "2 units"],
    ["resend", "emails.send", { order_id: order.order_id, to: "buyer@acme.io", template: "shipped", subject: "Your order shipped!" }, "Escrow"],
    ["shopify", "shipment.dispatch", { ...order, address: "123 Market St", warehouse_id: "wh-east" }, "Ship"],
  ] as const;

  function action(label: string, work: () => void | Promise<void>, style = "") {
    return button(label, async () => {
      if (busy) return;
      busy = true;
      refresh();
      try {
        await work();
        const saga = engine.store.getSaga(id);
        if (saga) {
          const snapshot = { source: "Saga Console", effects: engine.store.listEffects(), saga };
          browser.active = snapshot;
          const receipt = await browser.issue(snapshot);
          const check = await browser.verify(receipt);
          signature.replaceChildren(tag(check.valid ? "Ed25519 verified" : "Invalid signature", check.valid ? "green" : "red"));
          signature.title = receipt.payloadSha256;
        }
      } catch (e) {
        signature.replaceChildren();
        report(feedback, errorText(e), "red");
      } finally {
        busy = false;
        refresh();
      }
    }, style);
  }
  const begin = action("Begin Saga", () => {
    id = "saga_" + crypto.randomUUID().slice(0, 8);
    world = new ChaosProviderWorld(faults);
    engine = new IdemSealEngine({ store: new InMemoryLedgerStore(), executor: world });
    engine.beginSaga({ sagaId: id, scopeId: id });
    report(feedback, "OPEN · " + id + " · Dispatch an effect to add it to the saga.", "cyan");
  }, "primary");
  begin.prepend(icon("plus", 16));

  async function dispatch(input: Pick<EffectIntentInput, "provider" | "operation" | "args">) {
    faults.drop504AfterCommitOn = fault504.input.checked ? ["stripe.charges.create"] : [];
    faults.fail502On = fault502.input.checked ? ["shopify.shipment.dispatch"] : [];
    faults.failFirstCompensation503 = fault503.input.checked;
    const result = await engine.execute({ scopeId: id, sagaId: id, ...input });
    report(feedback, result.kind + " · " + result.message, result.ok ? tone(result.state) : result.state === "UNKNOWN_AMBIGUOUS" ? "amber" : "red");
  }
  const dispatchers = steps.map(([provider,operation,args,note], i) => {
    const btn = action(provider + "." + operation, () => dispatch({provider,operation,args}), "dispatch mono");
    btn.prepend(span("step", "0" + (i+1)));
    btn.append(span("dim", note));
    return btn;
  });
  const retry = action("Paraphrased Retry", () => dispatch({
    provider: "stripe", operation: "charges.create", args: { ...base, reason: "Complete my purchase again", tool_use_id: crypto.randomUUID() },
  }));
  const drift = action("Inject $4,900 Drift", () => dispatch({
    provider: "stripe", operation: "charges.create", args: { ...base, amount_cents: 490000 },
  }), "danger");
  const reconcile = action("Reconcile 504 UNKNOWN", async () => {
    const unknown = engine.store.listEffects().find(e => e.state === "UNKNOWN_AMBIGUOUS")!;
    const result = await engine.reconcile(unknown.effectKey);
    report(feedback, result.message, tone(result.state));
  }, "amber");
  const commit = action("Commit Saga (Flush Escrow)", async () => {
    const result = await engine.commitSaga(id);
    report(feedback, result.saga.state + " · Escrow deliveries flushed " + result.flushedCount, "green");
  }, "primary");
  const rollback = action("Rollback Saga (LIFO Unwind + Drop Escrow)", async () => {
    faults.failFirstCompensation503 = fault503.input.checked;
    const result = await engine.rollbackSaga(id, "Operator rollback");
    report(feedback, result.saga.state + " · Dropped " + result.droppedEscrowCount + " · Compensated " + result.compensatedCount +
      (result.rolledBack ? "" : " · Retry rollback to resume. " + result.failedCompensations.join(" · ")), result.rolledBack ? "green" : "amber");
  }, "danger");

  function refresh() {
    const saga = engine.store.getSaga(id);
    const rows = engine.store.listEffects();
    const open = saga?.state === "OPEN";
    const charge = rows.find(e => e.operation === "charges.create");
    const unknown = rows.some(e => e.state === "UNKNOWN_AMBIGUOUS");
    const resume = saga?.state === "COMPENSATION_FAILED";
    begin.disabled = busy || open || resume;
    dispatchers.forEach(b => b.disabled = busy || !open);
    retry.disabled = drift.disabled = busy || !open || !charge;
    reconcile.disabled = busy || !unknown;
    commit.disabled = busy || !open || unknown || rows.some(e => e.state.startsWith("FAILED"));
    rollback.disabled = busy || (!open && !resume) || unknown;
    fault504.input.disabled = busy || (!!charge && open);
    fault502.input.disabled = busy || (open && rows.some(e => e.operation === "shipment.dispatch"));
    fault503.input.disabled = busy;
    state.replaceChildren(tag(saga?.state ?? "IDLE", tone(saga?.state ?? "")));
    effects.replaceChildren(ledger(rows));
    const w = world.snapshot();
    summary.replaceChildren(metrics([
      ["Net charged", cash(w.netChargedCents - w.netRefundedCents), "green"],
      ["Stock", w.inventoryStock[order.sku]!], ["Emails sent", w.sentEmails.length, "cyan"],
      ["Escrowed", rows.filter(e => e.state === "ESCROWED").length, "amber"],
      ["Shipments", w.shipments.filter(s => !s.cancelled).length], ["Upstream calls", w.totalUpstreamCalls],
    ]), details("Inspect provider state", w));
    if (saga) {
      summary.append(details("Inspect saga & LIFO order", saga));
    }
  }
  refresh();
  report(feedback, "Begin a saga, then dispatch the four steps. Enable a fault before its step to test recovery.");
  return div("", heading("Saga & Escrow Console", "Each new saga starts with a fresh provider world. Your current session survives tab changes.", begin),
    div("stack", div("cols", panel("Dispatch effects", "terminal", div("pad stack",
      div("row", fault504.node, fault502.node, fault503.node), ...dispatchers, div("row", retry, drift)), state),
      div("stack", panel("Upstream world state", "db", div("pad", summary)),
        panel("Resolve saga", "branch", div("pad stack", feedback, div("row", reconcile, commit, rollback))))),
      panel("Effect Ledger", "file", effects, signature)));
}
