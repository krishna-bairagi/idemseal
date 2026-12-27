import { expect, test } from "bun:test";
import { join } from "node:path";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import {
  CHAOS_SCENARIOS, ChaosProviderWorld, IdemSealEngine, runSplitScreenChaosDemo,
  type EffectIntentInput, type ExecutionOutcome, type SignedSettlementReceipt, type SignedWysiwysApproval,
} from "@idemseal/core";
import { IdemSealStudioServer, SqliteLedgerStore } from "@idemseal/daemon";
import { BrowserLedger } from "../../apps/playground/src/session.ts";
import { takeToken } from "../../apps/studio/src/connection.ts";

test("Studio removes query and fragment tokens immediately and keeps unrelated URL state", () => {
  for (const [suffix, expected] of [
    ["?token=demo&mode=local#queue", "/?mode=local#queue"],
    ["#token=demo", "/"],
    ["?mode=local#?token=demo&view=queue", "/?mode=local#view=queue"],
    ["?token=old#token=demo", "/"],
  ]) {
    let replacement = "";
    const value = takeToken("http://127.0.0.1:7661/" + suffix, {
      replaceState(_state, _title, url) { replacement = String(url); },
    });
    expect(value).toBe("demo");
    expect(replacement).toBe(expected!);
  }
});

test("arena presets exercise drift, signed substitution and intentional repeats", async () => {
  const drift = await runSplitScreenChaosDemo("payload-drift-409");
  expect(drift.decisions.some(d => d.kind === "BLOCKED_CONFLICT_DRIFT")).toBe(true);
  expect(drift.naiveWorld.netChargedCents).toBe(53900);
  expect(drift.sealedWorld.netChargedCents).toBe(4900);
  const signed = await runSplitScreenChaosDemo("wysiwys-bait-and-switch");
  expect(signed.decisions.some(d => d.message.includes("WYSIWYS_BAIT_AND_SWITCH"))).toBe(true);
  expect(signed.naiveWorld.netRefundedCents).toBe(400000);
  expect(signed.sealedWorld.stripeRefunds).toHaveLength(0);
  const repeat = await runSplitScreenChaosDemo("legitimate-repeat-nonce");
  expect(repeat.intendedPurchases).toBe(2);
  expect(repeat.sealedWorld.stripeCharges).toHaveLength(2);
  expect(repeat.naiveWorld.stripeCharges).toHaveLength(2);
});

test("combined chaos runs isolate faults, record journal order, and sign the real ledger", async () => {
  const defaults = structuredClone(CHAOS_SCENARIOS);
  const events: string[] = [];
  const run = await runSplitScreenChaosDemo("half-saga-escrow-rollback", {
    timeoutBeforeCommitOn: ["stripe.charges.create"],
    drop504AfterCommitOn: ["stripe.charges.create"],
    fail502On: ["shopify.shipment.dispatch"],
    failFirstCompensation503: true,
  }, event => events.push(event.toState));
  expect(events).toEqual(run.journal.map(event => event.toState));
  expect(run.journal.filter(e => e.toState === "UNKNOWN_AMBIGUOUS")).toHaveLength(2);
  expect(run.journal.filter(e => e.toState === "COMPENSATED").map(e => e.tool))
    .toEqual(["shopify.inventory.reserve","stripe.charges.create"]);
  expect(run.journal.some(e => e.toState === "FAILED_RETRYABLE" && e.detail.includes("503"))).toBe(true);
  expect(run.naiveWorld.stripeCharges).toHaveLength(2);
  expect(run.sealedWorld.sentEmails).toHaveLength(0);
  expect(run.sealedWorld.stripeRefunds).toHaveLength(1);
  expect(run.sealedBalances.at(-1)?.netCents).toBe(0);
  expect(run.sealedWorld.inventoryStock["SKU-PRO-99"]).toBe(run.initialStock);
  expect(CHAOS_SCENARIOS).toEqual(defaults);
  const success = await runSplitScreenChaosDemo("half-saga-escrow-rollback", {});
  expect(success.sagas[0]?.state).toBe("COMMITTED");
  expect(success.sealedWorld.sentEmails).toHaveLength(1);
  const ledger = new BrowserLedger();
  const snapshot = { source: "arena", saga: run.sagas[0], effects: run.effects };
  const receipt = await ledger.issue(snapshot);
  expect(receipt.payload.effectsCount).toBe(run.effects.length);
  expect(receipt.payload.compensatedCount).toBe(2);
  expect((await ledger.verify(receipt)).valid).toBe(true);
  expect((await ledger.issue(snapshot)).payload.prevReceiptHash).toBe(receipt.payloadSha256);
  const tampered = structuredClone(receipt);
  tampered.payload.receiptId = "x" + receipt.payload.receiptId.slice(1);
  expect((await ledger.verify(tampered)).valid).toBe(false);
});

test("Studio request handler streams authenticated updates, reconciles, signs and enforces single use", async () => {
  const home = mkdtempSync(join(tmpdir(), "studio-web-"));
  const prior = process.env.IDEMSEAL_HOME;
  process.env.IDEMSEAL_HOME = home;
  const store = await SqliteLedgerStore.open(home);
  const world = new ChaosProviderWorld({ drop504AfterCommitOn: ["stripe.charges.create"] });
  const signer = await store.getOrCreateKeyPair();
  const approver = await store.getOrCreateApproverKeyPair();
  const engine = new IdemSealEngine({ store, executor:world, pinnedApproverFingerprint:approver.fingerprint });
  const studio = new IdemSealStudioServer(engine, store, {staticDir: join(import.meta.dir, "../../apps/studio/public")});
  const host = "127.0.0.1:7661";
  function request(path:string, body?:unknown, auth = true) {
    const headers = new Headers({host,"Content-Type":"application/json"});
    if (auth) headers.set("Authorization","Bearer " + studio.token);
    return studio.fetch(new Request("http://" + host + path, {
      headers, method:body === undefined ? "GET" : "POST", body:JSON.stringify(body),
    }));
  }
  try {
    const page = await request("/",undefined,false);
    expect(page.status).toBe(200);
    expect(page.headers.get("Content-Security-Policy")).toContain("script-src 'self'");
    expect((await request("/api/events",undefined,false)).status).toBe(401);
    const stream = await request("/api/events");
    const reader = stream.body!.getReader();
    const next = async () => new TextDecoder().decode((await reader.read()).value);
    expect(await next()).toContain("event: connected");
    const scope = {sagaId:"web_saga",scopeId:"cart"};
    await request("/api/sagas/begin",scope);
    expect(await next()).toContain("event: saga_updated");
    const execute = async (input:EffectIntentInput) => {
      const res = await request("/api/effects/execute",input);
      return (await res.json() as {outcome:ExecutionOutcome}).outcome;
    };
    const charge = await execute({...scope,provider:"stripe",operation:"charges.create",
      args:{order_id:"42",customer_id:"a",currency:"usd",amount_cents:4900}});
    expect(charge.state).toBe("UNKNOWN_AMBIGUOUS");
    expect(await next()).toContain("event: effect_updated");
    await request("/api/effects/" + charge.effectKey + "/reconcile",{});
    expect(await next()).toContain("RECONCILED_COMMITTED");
    await reader.cancel();
    await request("/api/sagas/web_saga/rollback",{});
    expect(world.refunds).toHaveLength(1);
    const input = { scopeId:"high", provider:"stripe", operation:"refunds.create", preconditionEtag:"etag_v1",
      args:{order_id:"43",charge_id:"ch_high",amount_cents:150000,currency:"usd"} };
    const pending = await execute(input);
    expect(pending.kind).toBe("BLOCKED_APPROVAL_REQUIRED");
    const path = "/api/effects/" + pending.effectKey + "/approve";
    expect((await request(path,{preconditionEtag:"etag_v2"})).status).toBe(409);
    const {approval} = await (await request(path,{preconditionEtag:"etag_v1"})).json() as {approval:SignedWysiwysApproval};
    expect((await execute({...input,approvalToken:approval})).kind).toBe("EXECUTED_COMMITTED");
    expect((await execute({...input,approvalToken:approval})).message).toContain("APPROVAL_REPLAY_BLOCKED");
    expect(world.refunds).toHaveLength(2);
    const {receipt} = await (await request("/api/receipts/issue",{})).json() as {receipt:SignedSettlementReceipt};
    const result = await (await request("/api/receipts/verify",{receipt,pinnedFingerprint:signer.fingerprint})).json();
    expect(result).toMatchObject({result:{valid:true}});
    await execute({ ...input, scopeId: "older_pending" });
    for (let i = 0; i < 101; i++) {
      await execute({ scopeId: "history_" + i, provider: "stripe", operation: "charges.create",
        args: { order_id: "history_" + i, customer_id: "a", currency: "usd", amount_cents: 100 } });
    }
    const view = await (await request("/api/ledger")).json() as {effects: unknown[]; summary: ReturnType<typeof store.studioSummary>};
    expect(view.effects).toHaveLength(100);
    expect(view.summary.pending[0]?.scopeId).toBe("older_pending");
    expect(view.summary.counts.effects).toBe(store.listEffects().length);
    expect(view.summary.counts.receipts).toBe(1);
  } finally {
    studio.stop();
    store.close();
    if (prior === undefined) delete process.env.IDEMSEAL_HOME;
    else process.env.IDEMSEAL_HOME = prior;
    rmSync(home,{recursive:true,force:true});
  }
});
