import {
  auditToolManifest,
  buildIdemSealOtlpTracePayload,
  ProviderManifestRegistry,
  signEscalationWebhook,
  verifyEscalationWebhook,
  type ExternalToolDefinition,
  type SignedSettlementReceipt,
} from "@idemseal/core";
import { button, details, div, el, errorText, heading, json, panel, report, span, status, tag } from "../../shared/src/ui.ts";
import type { BrowserLedger, Snapshot } from "./session.ts";

function toolsFrom(text: string): ExternalToolDefinition[] {
  const parsed = JSON.parse(text);
  const tools: unknown = Array.isArray(parsed) ? parsed : parsed?.tools;
  if (!Array.isArray(tools)) throw new Error("Enter a JSON array of tools or an object with a tools array.");
  for (const [i, tool] of tools.entries()) {
    const invalid = !tool || typeof tool.name !== "string" || !tool.name.trim() ||
      ["method", "provider", "operation"].some(field => field in tool && typeof tool[field] !== "string") ||
      ["idempotentHint","destructiveHint","readOnlyHint","supportsReadBack","deferrableInSaga"].some(
        field => field in tool && typeof tool[field] !== "boolean") ||
      ("businessKeyFields" in tool && (!Array.isArray(tool.businessKeyFields) ||
        tool.businessKeyFields.some((key: unknown) => typeof key !== "string" || !key.trim())));
    if (invalid) throw new Error("Invalid definition at tool " + (i+1) + ". Check the tool name and field types.");
  }
  return tools;
}

export function auditor(browser: BrowserLedger) {
  const current = div(""), result = status(), payload = div(""), otlpBox = div(""), auditResult = status(), findings = div("stack");
  let receipt: SignedSettlementReceipt | undefined;
  let original: SignedSettlementReceipt | undefined;
  let issuedFor: Snapshot | undefined;
  let busy = false;
  function update() {
    const snapshot = browser.active;
    if (issuedFor !== snapshot) {
      original = receipt = undefined;
      payload.replaceChildren();
      report(result, "");
    }
    current.replaceChildren(span("sub", "Active browser ledger"), el("h3", "", snapshot
      ? snapshot.source + " · " + snapshot.effects.length + " effects · " + (snapshot.saga?.state ?? "Standalone")
      : "Run a comparison or dispatch a saga effect first."));
    issue.disabled = busy || !snapshot;
    verify.disabled = busy || !receipt;
    tamper.disabled = busy || !receipt || original !== receipt;
    restore.disabled = busy || !original || receipt === original;
    if (receipt) payload.replaceChildren(details("Signed JSON · " + receipt.payload.receiptId.slice(0, 18), receipt));
  }

  async function inspect(mode: "issue" | "verify" | "tamper" | "restore") {
    busy = true;
    update();
    try {
      if (mode === "issue") {
        issuedFor = browser.active!;
        original = receipt = await browser.issue(issuedFor);
      }
      if (mode === "tamper") {
        receipt = structuredClone(original!);
        // The fixed ASCII prefix "rcpt_" makes this exactly one changed UTF-8 byte.
        receipt.payload.receiptId = "x" + receipt.payload.receiptId.slice(1);
      }
      if (mode === "restore") receipt = original;
      const check = await browser.verify(receipt!);
      report(result, check.valid ? "VERIFIED · Ed25519 signature and pinned fingerprint match.\n" + check.computedPayloadSha256 :
        "REJECTED · " + check.errors.join(" "), check.valid ? "green" : "red");
    } catch(e) { report(result, errorText(e), "red"); }
    finally { busy = false; update(); }
  }
  const issue = button("Issue signed receipt", () => void inspect("issue"), "primary", "file");
  const verify = button("Verify", () => void inspect("verify"), "", "shield");
  const tamper = button("Tamper 1 byte", () => void inspect("tamper"), "danger", "bolt");
  const restore = button("Restore", () => void inspect("restore"), "", "reset");
  const exportOtlp = button("Export OTLP & Signed Alert (v0.5)", async () => {
    try {
      const effects = browser.active?.effects ?? [];
      const trace = await buildIdemSealOtlpTracePayload(effects, { serviceName: "idemseal-playground" });
      const sampleAlert = JSON.stringify({
        event: "idemseal.escalation",
        effectCount: effects.length,
        spanCount: trace.resourceSpans[0]?.scopeSpans[0]?.spans.length ?? 0,
      });
      const signed = await signEscalationWebhook(sampleAlert, "idemseal_demo_hmac_secret", 1766889900);
      const ok = await verifyEscalationWebhook(
        sampleAlert,
        { "x-idemseal-timestamp": signed.timestamp, "x-idemseal-signature-256": signed.signatureHeader },
        "idemseal_demo_hmac_secret",
        { nowSec: 1766889905 }
      );
      otlpBox.replaceChildren(
        div("row", tag(ok.valid ? "OTLP_AND_HMAC_VERIFIED" : "HMAC_FAILED", ok.valid ? "green" : "red"),
          span("mono", "spans=" + (trace.resourceSpans[0]?.scopeSpans[0]?.spans.length ?? 0))),
        details("OTLP ExportTraceServiceRequest + X-IdemSeal-Signature", { signatureHeader: signed.signatureHeader, otlp: trace })
      );
    } catch (e) {
      otlpBox.replaceChildren(el("p", "muted", errorText(e)));
    }
  }, "", "shield");
  const editor = el("textarea");
  editor.setAttribute("aria-label", "Tool manifest JSON");
  editor.spellcheck = false;
  editor.rows = 12;
  editor.value = json([
    { name: "charge_customer", method: "POST", supportsReadBack: false },
    { name: "send_email", businessKeyFields: ["order_id"], deferrableInSaga: false },
  ]);
  editor.addEventListener("input", () => { findings.replaceChildren(); report(auditResult, ""); });
  const audit = button("Audit manifest", () => {
    findings.replaceChildren();
    try {
      const tools = toolsFrom(editor.value);
      const problems = auditToolManifest(tools, new ProviderManifestRegistry());
      report(auditResult, tools.length + " tools scanned · " + problems.length + " findings", problems.length ? "amber" : "green");
      for (const problem of problems) {
        findings.append(div("finding", div("row", tag(problem.severity, problem.severity === "critical" ? "red" : "amber"),
          span("mono", problem.ruleId + " · " + problem.code)), el("p","",problem.message), el("p","muted",problem.remediation)));
      }
    } catch(e) { report(auditResult, errorText(e), "red"); }
  }, "primary", "code");
  browser.onChange = update;
  update();
  const node = div("", heading("Settlement Receipt & Manifest Auditor", "Sign a snapshot of the latest ledger or check a tool definition for unsafe side effects."),
    div("cols", panel("Settlement receipt", "file", div("stack pad", current,
      div("row", issue,verify,tamper,restore,exportOtlp), result,payload,otlpBox, el("p","muted","Receipts form a hash chain for this page session. Tampering changes one byte of the receipt ID in a copy."))),
    panel("Tool manifest", "code", div("stack pad", editor,audit,auditResult,findings))));
  return { node, update };
}
