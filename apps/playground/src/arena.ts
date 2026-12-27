import {
  CHAOS_SCENARIOS, runSplitScreenChaosDemo, type ChaosFaultConfig, type ComparisonRunResult,
  type BalanceSample, type ComparisonJournalEntry,
} from "@idemseal/core";
import {
  button, cash, details, div, el, errorText, heading, icon, panel, report, select, span,
  status, svg, tag, toggle, tone, type Icon,
} from "../../shared/src/ui.ts";
import type { BrowserLedger } from "./session.ts";

const charge = "stripe.charges.create";
const shipment = "shopify.shipment.dispatch";

function plot(samples: BalanceSample[], range: number[], id: string) {
  const low = Math.min(...range), high = Math.max(...range);
  const chart = svg("svg", { viewBox: "0 0 320 94", preserveAspectRatio: "none", class: "plot", role: "img",
    "aria-label": "Net charged by dispatch. " + samples.map(s => s.operation + " " + cash(s.netCents)).join(", ") });
  const defs = svg("defs", {});
  const fade = svg("linearGradient", { id, x1: 0, y1: 0, x2: 0, y2: 1 });
  for (const [offset, opacity] of [[0, .34], [1, .015]] as const) {
    fade.append(svg("stop", { offset, "stop-color": "currentColor", "stop-opacity": opacity }));
  }
  defs.append(fade);
  chart.append(defs);
  const points = samples.map((sample, i) => ({
    x: 6 + i * 308 / (samples.length - 1),
    y: 81 - 68 * (sample.netCents - low) / (high - low || 1),
  }));
  let path = "";
  points.forEach(({ x, y }, i) => {
    if (!i) path = `M${x} ${y}`;
    else {
      const from = points[i-1]!;
      const mid = (from.x + x) / 2;
      path += ` H${mid - 10} C${mid + 2} ${from.y} ${mid - 2} ${y} ${mid + 10} ${y} H${x}`;
    }
  });
  const end = points.at(-1)!;
  chart.append(svg("path", { d: path + " V94 H6Z", fill: `url(#${id})` }),
    svg("path", { d: path, stroke: "currentColor", "stroke-width": 2.3, fill: "none", "vector-effect": "non-scaling-stroke" }),
    svg("circle", { cx: end.x, cy: end.y, r: 9, fill: "currentColor", opacity: .22 }));
  points.forEach(({ x, y }, i) => {
    const dot = svg("circle", { cx: x, cy: y, r: i === points.length - 1 ? 4.2 : 3.5,
      fill: i === points.length - 1 ? "currentColor" : "#0d141e", stroke: "currentColor", "stroke-width": 2 });
    const tip = svg("title", {});
    tip.textContent = samples[i]!.operation + " · " + cash(samples[i]!.netCents);
    dot.append(tip);
    chart.append(dot);
  });
  return chart;
}

function metric(name: string, count: number | string, glyph: Icon) {
  return div("reading", div("metric-label", icon(glyph, 15), name), el("strong", "", String(count)));
}

function card(run: ComparisonRunResult, sealed: boolean) {
  const world = sealed ? run.sealedWorld : run.naiveWorld;
  const samples = sealed ? run.sealedBalances : run.naiveBalances;
  const range = [...run.naiveBalances, ...run.sealedBalances].map(s => s.netCents);
  const net = world.netChargedCents - world.netRefundedCents;
  const extras = Math.max(0, world.stripeCharges.length - run.intendedPurchases);
  const stock = world.inventoryStock["SKU-PRO-99"]!;
  const failed = run.sagas[0]?.state === "ROLLED_BACK";
  const leaked = failed ? run.initialStock - stock : 0;
  const ghosts = failed ? world.sentEmails.length : 0;
  const settled = run.sagas[0]!.state.replaceAll("_", " ");
  const exposed = extras || leaked || ghosts || net < 0 || failed;
  const label = sealed ? settled : exposed ? "EXPOSED" : "UNGUARDED";
  const count = world.stripeCharges.length;
  const refunds = world.stripeRefunds.length;
  const summary = [count + (count === 1 ? " charge" : " charges"), refunds + (refunds === 1 ? " refund" : " refunds")];
  return el("article", "comparison " + (sealed ? "protected" : "exposed"),
    div("compare-title", el("h2", "", div("symbol", icon(sealed ? "shield" : "bot", 22)),
      sealed ? "IdemSeal Airlock" : "Unprotected Naive Agent"), tag(label)),
    div("balance", div("number", span("sub", "Net charged"), el("strong", "", cash(net)),
      span("mono", summary.join(" · "))), plot(samples, range, sealed ? "sealed" : "naive")),
    div("readings",
      metric("Double charges", extras, "card"),
      failed && sealed && !leaked ? metric("Stock restored", stock + "/" + run.initialStock, "box") :
        failed ? metric("Leaked inventory", leaked, "box") : metric("Stock on hand", stock, "box"),
      metric("Ghost emails", ghosts, "mail")),
    div("card-foot", div("row", icon("journal", 15), world.totalUpstreamCalls + " upstream calls"),
      span("", sealed && run.effects.some(e => e.dedupReplayCount > 0) ? "Dedup replay" :
        sealed && count === run.intendedPurchases ? "Once per intent" : stock + " in stock"),
      div("row", icon("mail", 14), world.sentEmails.length + " sent")));
}

function eventRow(event: ComparisonJournalEntry) {
  const { toState, timestamp, tool, detail } = event;
  return el("details", "event", el("summary", "",
    span("time", timestamp.slice(11, 23)), span("node " + tone(toState), ""),
    tag(toState, tone(toState)), span("operation", tool), icon("down", 13)),
    div("event-body", detail, div("dim", "Epoch " + event.leaseEpoch + " · " + event.effectKey)));
}

function journal() {
  const list = div("timeline");
  const entries: ComparisonJournalEntry[] = [];
  let all = false;
  const show = (entry: ComparisonJournalEntry) => {
    if (all || !["PLANNED","DISPATCHED","LEASED"].includes(entry.toState)) list.append(eventRow(entry));
  };
  const view = button("All events", () => {
    all = !all;
    view.textContent = all ? "Key events" : "All events";
    list.replaceChildren();
    entries.forEach(show);
  }, "small");
  return {
    node: panel("FSM Journal", "journal", list, div("row", span("sub", "13 states"), view)),
    reset() { entries.length = 0; list.replaceChildren(); },
    record(entry: ComparisonJournalEntry) { entries.push(entry); show(entry); },
  };
}

function trace(run: ComparisonRunResult) {
  const compensationKeys = new Set(run.effects.filter(e => e.workerId === "idemseal-compensator").map(e => e.effectKey));
  const events = run.journal.filter(e => ["ESCROWED","DROPPED","COMPENSATED"].includes(e.toState) ||
    (e.toState === "FAILED_RETRYABLE" && compensationKeys.has(e.effectKey)) ||
    (e.toState === "COMMITTED" && e.tool === "resend.emails.send"));
  const list = div("trace");
  for (const event of events) {
    const { toState, tool } = event;
    const source = run.effects.find(e => e.effectKey === event.effectKey);
    const inverse = run.effects.find(e => e.intentNonce && e.intentNonce === source?.compensationEffectKey);
    const title = inverse ? inverse.provider + "." + inverse.operation : tool;
    const glyph = toState === "ESCROWED" ? "lock" : toState === "DROPPED" ? "cross" : toState === "FAILED_RETRYABLE" ? "reset" : "back";
    const color = tone(toState);
    list.append(el("details", "trace-line", el("summary", "", div("symbol " + color, icon(glyph,16)),
      span("", title), tag(toState, color)), div("event-body", event.detail)));
  }
  if (!events.length) list.append(div("empty", "No escrow or compensation in this run."));
  list.append(details("Inspect both provider worlds", { naive: run.naiveWorld, protected: run.sealedWorld }));
  return panel("Escrow Outbox & LIFO Compensation", "layers", list, tag(run.sagas[0]!.state, tone(run.sagas[0]!.state)));
}

export function arena(ledger: BrowserLedger) {
  const preset = select("Scenario preset", CHAOS_SCENARIOS.map(s => [s.id, s.title.replace(/^\d+\. /, "")]));
  preset.value = "half-saga-escrow-rollback";
  const after = toggle("504 After Commit"), before = toggle("Timeout Before Commit");
  const shipping = toggle("Step 4 Shipping 502"), compensation = toggle("Compensation 503 Retry");
  const switches = [after, before, shipping, compensation];
  const info = status(), last = div("run-meta"), timeline = journal();
  const duel = div("duel"), logs = div("logs", timeline.node), inspect = div("");
  const results = div("stack results", duel, logs, inspect);
  const run = button("Run Split-Screen Comparison", () => void compare(), "primary run", "play");
  const config = div("config panel", div("preset", div("sub row", icon("layers", 15), "Scenario preset"), preset),
    div("faults", div("sub row", icon("bolt", 15), "Fault injection"), div("switches", ...switches.map(s => s.node))));
  let index = 0;
  function restore() {
    const selected = CHAOS_SCENARIOS.find(s => s.id === preset.value)!;
    const faults = selected.faults;
    after.input.checked = !!faults.drop504AfterCommitOn;
    before.input.checked = !!faults.timeoutBeforeCommitOn;
    shipping.input.checked = !!faults.fail502On;
    compensation.input.checked = !!faults.failFirstCompensation503;
    preset.title = selected.subtitle;
  }
  function changed() {
    report(info, "Settings changed. Run the comparison to update the results below.", "amber");
  }
  preset.addEventListener("change", () => { restore(); changed(); });
  switches.forEach(t => t.input.addEventListener("change", changed));
  async function compare() {
    const faults: ChaosFaultConfig = {
      drop504AfterCommitOn: after.input.checked ? [charge] : [],
      timeoutBeforeCommitOn: before.input.checked ? [charge] : [],
      fail502On: shipping.input.checked ? [shipment] : [],
      failFirstCompensation503: compensation.input.checked,
    };
    const controls = [run, preset, ...switches.map(s => s.input)];
    controls.forEach(c => c.disabled = true);
    report(info, "Running both agents…", "cyan");
    try {
      timeline.reset();
      const result = await runSplitScreenChaosDemo(preset.value, faults, timeline.record);
      duel.replaceChildren(card(result, false), span("versus", "VS"), card(result, true));
      logs.replaceChildren(timeline.node, trace(result));
      inspect.replaceChildren(details("Engine decisions & effect ledger", { decisions: result.decisions, effects: result.effects }));
      const snapshot = { source: "Chaos Arena", effects: result.effects, saga: result.sagas[0] };
      ledger.active = snapshot;
      const receipt = await ledger.issue(snapshot);
      const verification = await ledger.verify(receipt);
      const outcome = result.decisions.find(d => d.kind.startsWith("BLOCKED"));
      const signature = verification.valid ? "Ed25519 verified" : "Invalid receipt";
      const verified = div("row " + (verification.valid ? "green" : "red"), icon("finger", 16), signature);
      verified.title = receipt.payloadSha256;
      last.replaceChildren(div("row", span("sub", "Run " + String(++index).padStart(3, "0")),
        span("dim", receipt.payload.createdAt.slice(11, 23) + " UTC")), verified);
      report(info, outcome?.message ?? "", "red");
    } catch (e) {
      report(info, errorText(e) + " Use HTTPS or localhost with Web Crypto Ed25519 support.", "red");
    } finally {
      controls.forEach(c => c.disabled = false);
    }
  }
  restore();
  after.input.checked = true;
  void compare();
  return div("", heading("Split-Screen Chaos Arena", "Run the same provider faults against a naive agent and the IdemSeal Airlock.", run),
    config, info, last, results);
}
