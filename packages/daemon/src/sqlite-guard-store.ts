/**
 * IdemSeal v1.4.0 — Red-Team Hardened Crash-Durable SQLite WAL Guard Store (`SqliteGuardStore`).
 *
 * Hardened against ALL Claude Opus v1.3.0 audit findings (P0-IS-A, P0-IS-B, P0-IS-C, P1-IS1..4):
 *   - P0-IS-A: Atomic `settleAndRelease()` runs `INSERT OR IGNORE INTO guard_settled` + `DELETE FROM guard_in_flight`
 *     in ONE `BEGIN IMMEDIATE` transaction — eliminating the release-before-settle double-charge race!
 *   - P0-IS-B: `bindPayload()` atomically inserts-or-returns the existing stored hash inside `BEGIN IMMEDIATE`
 *     so callers detect concurrent payload-drift conflicts fail-closed!
 *   - P0-IS-C: Wraps `data` as `{ v: record.data }` (handling `204 No Content` / `undefined` cleanly!) AND writes
 *     an atomic settled tombstone `{ unserializable: true }` on BigInt/circular values so effects NEVER re-run!
 *   - P1-IS3: Sets `PRAGMA busy_timeout = 5000` BEFORE `PRAGMA journal_mode = WAL` to prevent startup `SQLITE_BUSY`.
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
    // P1-IS3: Set busy_timeout BEFORE journal_mode = WAL so concurrent startups wait cleanly!
    this.db.exec(`
      PRAGMA busy_timeout = 5000;
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = FULL;
      CREATE TABLE IF NOT EXISTS guard_bound_payloads (
        effect_key TEXT PRIMARY KEY,
        payload_sha256 TEXT NOT NULL,
        bound_at_ms INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS guard_in_flight (
        effect_key TEXT PRIMARY KEY,
        payload_sha256 TEXT NOT NULL,
        owner_id TEXT NOT NULL,
        acquired_at_ms INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS guard_settled (
        effect_key TEXT PRIMARY KEY,
        payload_sha256 TEXT NOT NULL,
        idempotency_key TEXT NOT NULL,
        data_json TEXT NOT NULL,
        budget_json TEXT NOT NULL,
        unserializable INTEGER NOT NULL DEFAULT 0,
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

  /** P0-IS-B: Atomically binds effectKey -> payloadSha256 and returns the authoritative stored hash. */
  bindPayload(effectKey: string, payloadSha256: string): string {
    let authoritative = payloadSha256;
    const tx = this.db.transaction(() => {
      this.db
        .query(
          "INSERT OR IGNORE INTO guard_bound_payloads (effect_key, payload_sha256, bound_at_ms) VALUES (?1, ?2, ?3)"
        )
        .run(effectKey, payloadSha256, Date.now());
      const row = this.db
        .query("SELECT payload_sha256 FROM guard_bound_payloads WHERE effect_key = ?1")
        .get(effectKey) as { payload_sha256: string };
      authoritative = row.payload_sha256;
    });
    tx.immediate();
    return authoritative;
  }

  acquireInFlight(effectKey: string, payloadSha256: string, ownerId = "default"): boolean {
    const res = this.db
      .query(
        "INSERT OR IGNORE INTO guard_in_flight (effect_key, payload_sha256, owner_id, acquired_at_ms) VALUES (?1, ?2, ?3, ?4)"
      )
      .run(effectKey, payloadSha256, ownerId, Date.now());
    return res.changes === 1;
  }

  releaseInFlight(effectKey: string, ownerId?: string): void {
    if (ownerId) {
      this.db.query("DELETE FROM guard_in_flight WHERE effect_key = ?1 AND owner_id = ?2").run(effectKey, ownerId);
    } else {
      this.db.query("DELETE FROM guard_in_flight WHERE effect_key = ?1").run(effectKey);
    }
  }

  getSettled(effectKey: string): GuardSettledRecord | undefined {
    const row = this.db
      .query(
        "SELECT payload_sha256, idempotency_key, data_json, budget_json, unserializable FROM guard_settled WHERE effect_key = ?1"
      )
      .get(effectKey) as {
      payload_sha256: string;
      idempotency_key: string;
      data_json: string;
      budget_json: string;
      unserializable: number;
    } | null;
    if (!row) return undefined;
    const parsedData = JSON.parse(row.data_json) as { v?: unknown };
    return {
      payloadSha256: row.payload_sha256,
      idempotencyKey: row.idempotency_key,
      data: parsedData.v,
      budget: JSON.parse(row.budget_json),
      unserializable: row.unserializable === 1,
    };
  }

  /**
   * P0-IS-A + P0-IS-C: Atomically commits the settled record (or unserializable tombstone)
   * AND releases the in-flight lease inside ONE `BEGIN IMMEDIATE` transaction!
   */
  settleAndRelease(effectKey: string, record: GuardSettledRecord, ownerId?: string): void {
    let dataJson: string;
    let unserializable = record.unserializable ? 1 : 0;
    try {
      // Wrapping as `{ v: record.data }` handles `undefined` (HTTP 204 No Content) cleanly as `{}`!
      dataJson = JSON.stringify({ v: record.data });
      if (typeof dataJson !== "string") {
        dataJson = "{}";
      }
    } catch {
      // P0-IS-C: Write a durable settled tombstone on BigInt/circular payloads so retries NEVER double-charge!
      dataJson = '{"unserializable":true}';
      unserializable = 1;
    }

    const budgetJson = JSON.stringify(record.budget);
    const tx = this.db.transaction(() => {
      this.db
        .query(
          "INSERT OR IGNORE INTO guard_settled (effect_key, payload_sha256, idempotency_key, data_json, budget_json, unserializable, settled_at_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)"
        )
        .run(
          effectKey,
          record.payloadSha256,
          record.idempotencyKey,
          dataJson,
          budgetJson,
          unserializable,
          Date.now()
        );
      if (ownerId) {
        this.db.query("DELETE FROM guard_in_flight WHERE effect_key = ?1 AND owner_id = ?2").run(effectKey, ownerId);
      } else {
        this.db.query("DELETE FROM guard_in_flight WHERE effect_key = ?1").run(effectKey);
      }
    });
    tx.immediate();
  }

  close(): void {
    this.db.close();
  }
}
