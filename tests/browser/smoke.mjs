import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { createRequire } from "node:module";

const { chromium } = createRequire(import.meta.url)("playwright-core");

const macChrome = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const executablePath = process.env.CHROME_BIN || (existsSync(macChrome) ? macChrome : undefined);
const browser = await chromium.launch({
  executablePath,
  channel: executablePath ? undefined : "chrome",
});

try {
  const page = await browser.newPage({ viewport: { width: 1360, height: 880 } });
  const errors = [];
  page.on("pageerror", (err) => errors.push(`pageerror: ${err.message}`));
  page.on("console", (msg) => {
    if (msg.type() === "error" || /Content Security Policy/i.test(msg.text())) {
      errors.push(`console(${msg.type()}): ${msg.text()}`);
    }
  });
  page.on("response", (res) => {
    if (res.status() >= 400) errors.push(`HTTP ${res.status()}: ${res.url()}`);
  });
  page.setDefaultTimeout(8000);

  await page.goto(process.env.PLAYGROUND, { waitUntil: "networkidle" });
  await page.getByText(/Engine online/i).first().waitFor({ state: "visible" });

  // Exercise Webhooks & 429 (v0.3) + Poison-Pill DLQ Circuit Breaker (v0.6)
  await page.getByRole("tab", { name: /Webhooks & 429/i }).click();
  await page.getByText(/HMAC_VERIFIED/i).first().waitFor({ state: "visible" });
  await page.getByRole("button", { name: /Fire HTTP 400 Poison Pill/i }).click();
  await page.getByText(/SCHEMA_400_POISON/i).first().waitFor({ state: "visible" });
  await page.getByRole("button", { name: /Fire HTTP 504 Timeout/i }).click();
  await page.getByText(/LOCK_AMBIGUOUS_RECONCILE/i).first().waitFor({ state: "visible" });
  await page.getByRole("button", { name: /Fire \$300 Over-Cap/i }).click();
  await page.getByText(/BUDGET_SINGLE_EFFECT_EXCEEDED/i).first().waitFor({ state: "visible" });

  // Exercise WYSIWYS Tamper Lab tab
  await page.getByRole("tab", { name: /WYSIWYS Tamper Lab/i }).click();
  await page.getByText(/Ed25519|approval|tamper/i).first().waitFor({ state: "visible" });

  // Exercise Receipts & Auditor tab + v0.5 OTLP & Signed Escalation Exporter
  await page.getByRole("tab", { name: /Receipts & Auditor/i }).click();
  await page.getByRole("button", { name: /Export OTLP & Signed Alert/i }).click();
  await page.getByText(/OTLP_AND_HMAC_VERIFIED/i).first().waitFor({ state: "visible" });

  // Mobile layout check
  await page.setViewportSize({ width: 390, height: 844 });
  assert.deepEqual(errors, [], `Browser errors detected: ${errors.join("; ")}`);
  console.log("IdemSeal playground Chrome E2E passed (0 errors, 0 CSP violations, 0 HTTP 4xx/5xx).");
} finally {
  await browser.close();
}
