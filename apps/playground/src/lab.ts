import {
  ChaosProviderWorld, IdemSealEngine, InMemoryLedgerStore, ProviderManifestRegistry, computeEffectIdentity,
  generateEd25519KeyPair, signWysiwysApproval, verifyWysiwysApproval,
  type Ed25519KeyPairHex, type SignedWysiwysApproval,
} from "@idemseal/core";
import {
  button, cash, details, div, el, errorText, heading, metrics, panel, report, span, status, tag, toggle,
} from "../../shared/src/ui.ts";
import type { BrowserLedger } from "./session.ts";

export function lab(browser: BrowserLedger) {
  const registry = new ProviderManifestRegistry();
  const provider = "stripe", operation = "refunds.create";
  const spec = { ...registry.get(provider, operation)!, approvalThresholdCents: 40000 };
  registry.register(spec);
  const args = { charge_id: "ch_4812", order_id: "ord_4812", amount_cents: 40000, currency: "usd" };
  const base = { scopeId: "refund_4812", provider, operation, args, preconditionEtag: "etag_v1" };
  const amount = toggle("Change amount_cents to $4,000.00");
  const stale = toggle("Change preconditionEtag to etag_v2");
  const feedback = status(), keyInfo = div(""), signed = div(""), preview = div(""), checks = div("stack");
  let keys: Ed25519KeyPairHex | undefined;
  let approval: SignedWysiwysApproval | undefined;
  let world: ChaosProviderWorld, engine: IdemSealEngine;
  let busy = false;

  function guarded(action: () => Promise<void>) {
    return async () => {
      if (busy) return;
      busy = true;
      update();
      try { await action(); }
      catch (e) { report(feedback, errorText(e), "red"); }
      finally { busy = false; update(); }
    };
  }

  const generate = button("Generate Ed25519 keypair", guarded(async () => {
    keys = await generateEd25519KeyPair();
    approval = undefined;
    checks.replaceChildren();
    signed.replaceChildren();
    keyInfo.replaceChildren(details("Public key · " + keys.fingerprint.slice(0, 18) + "…", {
      fingerprint: keys.fingerprint, publicKeyHex: keys.publicKeyHex,
    }));
    report(feedback, "Keypair generated. Review the refund and sign the approval.", "cyan");
  }), "", "key");
  const sign = button("Sign $400.00 approval", guarded(async () => {
    const identity = await computeEffectIdentity({ tenant: "default", scopeId: base.scopeId, spec, args });
    const now = Date.now();
    approval = await signWysiwysApproval({
      schemaVersion: "idemseal.approval.v1", approvalId: crypto.randomUUID(),
      effectKey: identity.effectKey, canonicalPayloadSha256: identity.canonicalPayloadSha256,
      preconditionEtag: base.preconditionEtag, approver: "browser-operator", maxUses: 1,
      nonce: crypto.randomUUID(), issuedAt: new Date(now).toISOString(),
      expiresAt: new Date(now + 600000).toISOString(), humanSummary: "Refund $400.00 USD to ch_4812 for ord_4812",
    }, keys!);
    world = new ChaosProviderWorld();
    engine = new IdemSealEngine({ registry, executor: world, store: new InMemoryLedgerStore(), pinnedApproverFingerprint: keys!.fingerprint });
    amount.input.checked = stale.input.checked = false;
    checks.replaceChildren();
    signed.replaceChildren(details("Signed approval · " + approval.payload.nonce.slice(0, 12), approval));
    report(feedback, "Approval signed. Test a mutation or execute the original refund.", "cyan");
  }), "primary", "finger");

  function request() {
    return { ...base, approvalToken: approval, preconditionEtag: stale.input.checked ? "etag_v2" : "etag_v1",
      args: { ...args, amount_cents: amount.input.checked ? 400000 : 40000 } };
  }
  const execute = guarded(async () => {
    const input = request();
    const identity = await computeEffectIdentity({ tenant: "default", scopeId: input.scopeId, args: input.args, spec });
    const verification = await verifyWysiwysApproval(approval!, {
      expectedEffectKey: identity.effectKey, expectedCanonicalPayloadSha256: identity.canonicalPayloadSha256,
      currentPreconditionEtag: input.preconditionEtag, pinnedApproverFingerprint: keys!.fingerprint,
    });
    const result = await engine.execute(input);
    const effects = engine.store.listEffects();
    browser.active = { source: "Tamper Lab", effects };
    checks.replaceChildren(div("row", tag(verification.valid ? "Binding verified" : "Invalid binding", verification.valid ? "green" : "red"),
      tag(engine.store.hasUsedApprovalNonce(approval!.payload.nonce) ? "Nonce consumed" : "Nonce available", "cyan")),
      details("Inspect verification & execution", { verification, result }));
    report(feedback, result.kind + " · " + result.message, result.ok ? "green" : "red");
  });
  const run = button("Execute refund", execute, "primary", "play");
  const replay = button("Replay used nonce", execute, "danger", "reset");

  function update() {
    const used = approval && engine.store.hasUsedApprovalNonce(approval.payload.nonce);
    generate.disabled = busy;
    sign.disabled = busy || !keys;
    replay.disabled = busy || !used;
    run.disabled = amount.input.disabled = stale.input.disabled = busy || !approval || !!used;
    const current = request();
    preview.replaceChildren(metrics([["Attempt", cash(current.args.amount_cents), amount.input.checked ? "amber" : "cyan"],
      ["ETag", current.preconditionEtag, stale.input.checked ? "amber" : ""], ["Refunds", approval ? world.refunds.length : 0]]));
  }
  for (const mutation of [amount,stale]) mutation.input.addEventListener("change", () => {
    checks.replaceChildren();
    report(feedback, "Request changed. Execute it to check the signed approval.");
    update();
  });
  update();
  report(feedback, "Generate a keypair to get started.");
  return div("", heading("WYSIWYS Ed25519 Tamper Lab", "Sign a refund, then change the request and see whether the engine allows it."),
    div("cols", panel("01   Human approval", "finger", div("stack pad", generate, keyInfo,
      div("ticket", span("sub","Stripe refund · ord_4812"), el("strong", "", cash(args.amount_cents)),
        span("mono", "ch_4812  ·  etag_v1  ·  USD"), span("muted", "Single use · Expires in 10 minutes")),
      sign, signed, el("p", "muted", "The lab requires approval at $400. Each signature starts an isolated refund trial."))),
    panel("02   Agent request", "terminal", div("stack pad", amount.node, stale.node, preview, div("row",run,replay), feedback, checks))));
}
