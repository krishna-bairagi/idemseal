/**
 * IdemSeal v1.3.0 — Crash-Durable SQLite WAL Store for `createIdemSealGuard` (`SqliteGuardStore`).
 *
 * Solves P1-IS4 from the Claude Opus audit:
 *   - Persists permanent `effectKey -> payloadSha256` bindings, atomic cross-process in-flight leases
 *     (`INSERT ... ON CONFLICT DO NOTHING` under WAL `BEGIN IMMEDIATE`), and settled response caches
 *     across process restarts and concurrent worker replicas!
 */

import { Database } from "bun:sqlite";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import type { GuardSettledRecord, IdemSealGuardStore } from "@idemseal/core";

export class SqliteGuardStore implements IdemSealGuardStore {
  readonly db: Database;

  constructor(dbPath: string) {
    if (dbPath !== ":memory:") {
      mkdirSync(dirname(dbPath), { recursive: true });
    }
    this.db = new Database(dbPath, { create: true });
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = FULL;
      PRAGMA busy_timeout = 5000;
      CREATE TABLE IF NOT EXISTS guard_bound_payloads (
        effect_key TEXT PRIMARY KEY,
        payload_sha256 TEXT NOT NULL,
        bound_at_ms INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS guard_in_flight (
        effect_key TEXT PRIMARY KEY,
        payload_sha256 TEXT NOT NULL,
        acquired_at_ms INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS guard_settled (
        effect_key TEXT PRIMARY KEY,
        payload_sha256 TEXT NOT NULL,
        idempotency_key TEXT NOT NULL,
        data_json TEXT NOT NULL,
        budget_json TEXT NOT NULL,
        settled_at_ms INTEGER NOT NULL
      );
    `);
  }

  getBoundPayload(effectKey: string): string | undefined {
    const row = this.db
      .query("SELECT payload_sha256 FROM guard_bound_payloads WHERE effect_key = ?1")
      .get(effectKey) as { payload_sha256: string } | null;
    return row?.payload_sha256;
  }

  bindPayload(effectKey: string, payloadSha256: string): void {
    this.db
      .query(
        "INSERT OR IGNORE INTO guard_bound_payloads (effect_key, payload_sha256, bound_at_ms) VALUES (?1, ?2, ?3)"
      )
      .run(effectKey, payloadSha256, Date.now());
  }

  acquireInFlight(effectKey: string, payloadSha256: string): boolean {
    const res = this.db
      .query(
        "INSERT OR IGNORE INTO guard_in_flight (effect_key, payload_sha256, acquired_at_ms) VALUES (?1, ?2, ?3)"
      )
      .run(effectKey, payloadSha256, Date.now());
    return res.changes === 1;
  }

  releaseInFlight(effectKey: string): void {
    this.db.query("DELETE FROM guard_in_flight WHERE effect_key = ?1").run(effectKey);
  }

  getSettled(effectKey: string): GuardSettledRecord | undefined {
    const row = this.db
      .query(
        "SELECT payload_sha256, idempotency_key, data_json, budget_json FROM guard_settled WHERE effect_key = ?1"
      )
      .get(effectKey) as {
      payload_sha256: string;
      idempotency_key: string;
      data_json: string;
      budget_json: string;
    } | null;
    if (!row) return undefined;
    return {
      payloadSha256: row.payload_sha256,
      idempotencyKey: row.idempotency_key,
      data: JSON.parse(row.data_json),
      budget: JSON.parse(row.budget_json),
    };
  }

  setSettled(effectKey: string, record: GuardSettledRecord): void {
    this.db
      .query(
        "INSERT OR REPLACE INTO guard_settled (effect_key, payload_sha256, idempotency_key, data_json, budget_json, settled_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6)"
      )
      .run(
        effectKey,
        record.payloadSha256,
        record.idempotencyKey,
        JSON.stringify(record.data),
        JSON.stringify(record.budget),
        Date.now()
      );
  }

  close(): void {
    this.db.close();
  }
}
