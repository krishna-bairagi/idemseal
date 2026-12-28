#!/usr/bin/env bun
/**
 * IdemSeal v1.7.0 — Empirical Latency (p50/p95/p99) & Throughput Benchmark Suite.
 * Run: `bun run bench` or `bun run benchmarks/bench.ts --json`
 */

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  BudgetVelocityGuard,
  RetryCircuitBreaker,
  createIdemSealGuard,
  hmacSha256Hex,
  verifyProviderWebhookSignature,
} from "@idemseal/core";
import { SqliteGuardStore } from "../packages/daemon/src/sqlite-guard-store.ts";

interface BenchRow {
  name: string;
  iterations: number;
  p50Us: number;
  p95Us: number;
  p99Us: number;
  opsPerSec: number;
}

function summarize(name: string, samplesUs: number[]): BenchRow {
  const sorted = [...samplesUs].sort((a, b) => a - b);
  const pct = (p: number) => sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * p))]!;
  const totalUs = samplesUs.reduce((a, b) => a + b, 0);
  return {
    name,
    iterations: samplesUs.length,
    p50Us: Number(pct(0.5).toFixed(2)),
    p95Us: Number(pct(0.95).toFixed(2)),
    p99Us: Number(pct(0.99).toFixed(2)),
    opsPerSec: Math.round((samplesUs.length / totalUs) * 1_000_000),
  };
}

async function main() {
  const results: BenchRow[] = [];

  // 1. In-memory createIdemSealGuard settled replay hit
  const memGuard = createIdemSealGuard();
  const baseReq = {
    effectKey: "eff_bench_charge_1",
    provider: "stripe",
    operation: "charges.create",
    amountCents: 4900,
    payload: { orderId: "ord_1", amount: 4900 },
    execute: async () => ({ statusCode: 200, data: { chargeId: "ch_1" } }),
  };
  await memGuard.execute(baseReq);
  const memSamples: number[] = [];
  for (let i = 0; i < 2000; i++) {
    const t0 = performance.now();
    const out = await memGuard.execute(baseReq);
    if (!out.replayed) throw new Error("expected replay");
    memSamples.push((performance.now() - t0) * 1000);
  }
  results.push(summarize("createIdemSealGuard (InMemory settled replay)", memSamples));

  // 2. Durable SQLite WAL BEGIN IMMEDIATE settleAndRelease + replay
  const dir = mkdtempSync(join(tmpdir(), "idemseal-bench-"));
  const store = new SqliteGuardStore(join(dir, "guard.db"));
  const walGuard = createIdemSealGuard({
    store,
    budgetPolicy: { maxSessionSpendCents: 100_000_000, maxWindowSpendCents: 100_000_000, maxWindowEffectsCount: 100_000 },
  });
  try {
    const walWriteSamples: number[] = [];
    for (let i = 0; i < 400; i++) {
      const t0 = performance.now();
      await walGuard.execute({
        effectKey: `eff_wal_${i}`,
        provider: "stripe",
        operation: "charges.create",
        amountCents: 100,
        payload: { orderId: `ord_${i}` },
        execute: async () => ({ statusCode: 200, data: { id: i } }),
      });
      walWriteSamples.push((performance.now() - t0) * 1000);
    }
    results.push(summarize("SqliteGuardStore WAL (BEGIN IMMEDIATE commit)", walWriteSamples));

    const walReadSamples: number[] = [];
    for (let i = 0; i < 1000; i++) {
      const t0 = performance.now();
      const out = await walGuard.execute({
        effectKey: "eff_wal_0",
        provider: "stripe",
        operation: "charges.create",
        amountCents: 100,
        payload: { orderId: "ord_0" },
        execute: async () => ({ statusCode: 200, data: { id: 0 } }),
      });
      if (!out.replayed) throw new Error("expected WAL replay");
      walReadSamples.push((performance.now() - t0) * 1000);
    }
    results.push(summarize("SqliteGuardStore WAL (durable replay hit)", walReadSamples));
  } finally {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  }

  // 3. BudgetVelocityGuard + RetryCircuitBreaker hot path
  const budget = new BudgetVelocityGuard({ maxSessionSpendCents: 100_000_000, maxWindowSpendCents: 100_000_000, maxWindowEffectsCount: 100_000 });
  const breaker = new RetryCircuitBreaker();
  const guardSamples: number[] = [];
  for (let i = 0; i < 3000; i++) {
    const t0 = performance.now();
    budget.evaluate({ effectKey: `b_${i}`, provider: "stripe", amountCents: 100, timestampMs: 1000 + i });
    breaker.canExecute(`b_${i}`);
    guardSamples.push((performance.now() - t0) * 1000);
  }
  results.push(summarize("BudgetVelocityGuard + RetryCircuitBreaker", guardSamples));

  // 4. HMAC-SHA256 Stripe webhook verification
  const secret = "whsec_bench_secret_2026";
  const body = JSON.stringify({ id: "evt_1", type: "charge.succeeded", amount: 4900 });
  const ts = 1766889900;
  const mac = await hmacSha256Hex(secret, `${ts}.${body}`);
  const headers = { "Stripe-Signature": `t=${ts},v1=${mac}` };
  const whSamples: number[] = [];
  for (let i = 0; i < 1000; i++) {
    const t0 = performance.now();
    const res = await verifyProviderWebhookSignature("stripe", body, headers, secret, { nowMs: ts * 1000 });
    if (!res.valid) throw new Error("invalid sig");
    whSamples.push((performance.now() - t0) * 1000);
  }
  results.push(summarize("verifyProviderWebhookSignature (Stripe HMAC-SHA256)", whSamples));

  const report = {
    tool: "idemseal",
    version: "1.7.0",
    runtime: `Bun ${Bun.version} (${process.platform}/${process.arch})`,
    results,
  };

  if (process.argv.includes("--json")) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`\nIdemSeal v1.7.0 Benchmarks — ${report.runtime}\n`);
    console.table(results);
  }
}

main();
