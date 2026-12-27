import { Database } from "bun:sqlite";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import {
  generateReceiptKeyPair,
  sha256Hex,
  signSettlementReceipt,
  type Ed25519KeyPairHex,
  type EffectRecord,
  type LedgerStore,
  type SagaRecord,
  type SettlementReceiptPayload,
  type SignedSettlementReceipt,
} from "@idemseal/core";

export function getIdemSealHomeDir(): string {
  return process.env.IDEMSEAL_HOME ? resolve(process.env.IDEMSEAL_HOME) : join(homedir(), ".idemseal");
}

export async function getProjectStateDir(projectDir: string): Promise<{ stateDir: string; projectHash: string }> {
  const resolved = resolve(projectDir);
  const canonical = existsSync(resolved) ? realpathSync(resolved) : resolved;
  const fullHash = await sha256Hex(canonical);
  const projectHash = fullHash.slice(0, 16);
  const stateDir = join(getIdemSealHomeDir(), "projects", projectHash);
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  try {
    chmodSync(stateDir, 0o700);
  } catch {
    // ignore
  }
  return { stateDir, projectHash };
}

/**
 * Durable External SQLite WAL Write-Ahead Effect Ledger (`~/.idemseal/projects/<hash>/state.db`).
 * Enforces cross-process atomic `INSERT ... ON CONFLICT DO NOTHING` claiming, `BEGIN IMMEDIATE` CAS
 * guarded by `lease_epoch` / saga `version`, atomic single-use nonces, fork-free `UNIQUE(prev_receipt_hash)`
 * receipt chaining, and separate isolated `0600` receipt + approver Ed25519 keys!
 */
export class SqliteLedgerStore implements LedgerStore {
  readonly db: Database;
  readonly stateDir: string;
  readonly projectHash: string;
  readonly dbPath: string;
  readonly keyPath: string;
  readonly approverKeyPath: string;
  readonly operatorTokenPath: string;

  private constructor(stateDir: string, projectHash: string) {
    this.stateDir = stateDir;
    this.projectHash = projectHash;
    this.dbPath = join(stateDir, "state.db");
    this.keyPath = join(stateDir, "ed25519.key.json");
    this.approverKeyPath = join(stateDir, "approver.key.json");
    this.operatorTokenPath = join(stateDir, "operator.token");
    this.db = new Database(this.dbPath, { create: true });
    try {
      chmodSync(this.dbPath, 0o600);
    } catch {
      // ignore
    }
    this.db.exec("PRAGMA busy_timeout = 5000;");
    this.execWithBusyRetry(() => {
      this.db.exec("PRAGMA journal_mode = WAL;");
      this.db.exec("PRAGMA synchronous = FULL;");
      this.initSchema();
    });
  }

  private execWithBusyRetry(fn: () => void, maxAttempts = 12): void {
    for (let i = 0; i < maxAttempts; i++) {
      try {
        fn();
        return;
      } catch (err) {
        const msg = String((err as Error).message ?? "");
        const code = (err as { code?: string }).code ?? "";
        if ((code === "SQLITE_BUSY" || msg.includes("database is locked")) && i + 1 < maxAttempts) {
          Bun.sleepSync(15 + i * 10);
          continue;
        }
        throw err;
      }
    }
  }

  static async open(projectDir: string): Promise<SqliteLedgerStore> {
    const { stateDir, projectHash } = await getProjectStateDir(projectDir);
    return new SqliteLedgerStore(stateDir, projectHash);
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS effects (
        effect_key TEXT PRIMARY KEY,
        lease_epoch INTEGER NOT NULL,
        state TEXT NOT NULL,
        saga_id TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        record_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS sagas (
        saga_id TEXT PRIMARY KEY,
        state TEXT NOT NULL,
        version INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        saga_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS used_approval_nonces (
        nonce TEXT PRIMARY KEY,
        used_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS receipts (
        receipt_id TEXT PRIMARY KEY,
        created_at TEXT NOT NULL,
        payload_sha256 TEXT NOT NULL,
        prev_receipt_hash TEXT NOT NULL UNIQUE,
        receipt_json TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_effects_created ON effects(created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_effects_saga ON effects(saga_id);
      CREATE INDEX IF NOT EXISTS idx_sagas_created ON sagas(created_at DESC);
    `);

    // Backwards-compatible column migration for pre-hardening DBs
    const effCols = this.db.query("PRAGMA table_info(effects)").all() as Array<{ name: string }>;
    if (!effCols.some((c) => c.name === "saga_id")) {
      this.db.exec("ALTER TABLE effects ADD COLUMN saga_id TEXT;");
    }
    const sagaCols = this.db.query("PRAGMA table_info(sagas)").all() as Array<{ name: string }>;
    if (!sagaCols.some((c) => c.name === "version")) {
      this.db.exec("ALTER TABLE sagas ADD COLUMN version INTEGER NOT NULL DEFAULT 1;");
    }
  }

  getEffect(effectKey: string): EffectRecord | null {
    const row = this.db.query("SELECT record_json FROM effects WHERE effect_key = ?").get(effectKey) as { record_json: string } | null;
    return row ? (JSON.parse(row.record_json) as EffectRecord) : null;
  }

  listEffects(limit = 200): EffectRecord[] {
    const rows = this.db
      .query("SELECT record_json FROM effects ORDER BY created_at DESC LIMIT ?")
      .all(limit) as Array<{ record_json: string }>;
    return rows.map((r) => JSON.parse(r.record_json) as EffectRecord);
  }

  listEffectsBySaga(sagaId: string): EffectRecord[] {
    const rows = this.db
      .query("SELECT record_json FROM effects WHERE saga_id = ? OR json_extract(record_json, '$.sagaId') = ? ORDER BY created_at ASC")
      .all(sagaId, sagaId) as Array<{ record_json: string }>;
    const primary = rows.map((r) => JSON.parse(r.record_json) as EffectRecord);
    const compKeys = primary.map((e) => e.compensationEffectKey).filter((k): k is string => Boolean(k));
    if (compKeys.length === 0) return primary;
    const placeholders = compKeys.map(() => "?").join(",");
    const extraRows = this.db
      .query(`SELECT record_json FROM effects WHERE json_extract(record_json, '$.intentNonce') IN (${placeholders})`)
      .all(...compKeys) as Array<{ record_json: string }>;
    const seen = new Set(primary.map((e) => e.effectKey));
    for (const r of extraRows) {
      const e = JSON.parse(r.record_json) as EffectRecord;
      if (!seen.has(e.effectKey)) {
        seen.add(e.effectKey);
        primary.push(e);
      }
    }
    return primary;
  }

  studioSummary() {
    return this.db.transaction(() => {
      const counts = this.db.query(`
        SELECT COUNT(*) AS effects,
               TOTAL(json_extract(record_json, '$.dedupReplayCount')) AS replays,
               COUNT(*) FILTER (WHERE state = 'ESCROWED') AS held,
               COUNT(*) FILTER (WHERE state = 'COMPENSATED') AS compensated,
               (SELECT COUNT(*) FROM receipts) AS receipts
        FROM effects
      `).get() as { effects: number; replays: number; held: number; compensated: number; receipts: number };
      const pending = this.db.query(`
        SELECT record_json FROM effects
        WHERE state IN ('UNKNOWN_AMBIGUOUS','PLANNED')
        ORDER BY created_at
      `).all() as { record_json: string }[];
      const active = this.db.query(`
        SELECT saga_json FROM sagas WHERE state NOT IN ('COMMITTED','ROLLED_BACK') ORDER BY created_at DESC
      `).all() as { saga_json: string }[];
      return {
        counts,
        pending: pending.map((row) => JSON.parse(row.record_json) as EffectRecord),
        active: active.map((row) => JSON.parse(row.saga_json) as SagaRecord),
      };
    })();
  }

  /** Atomic cross-process first-claim: returns true ONLY for the single process that inserted the row! (P0-1) */
  claimNewEffect(record: EffectRecord): boolean {
    const res = this.db
      .prepare(
        `INSERT INTO effects (effect_key, lease_epoch, state, saga_id, created_at, updated_at, record_json)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(effect_key) DO NOTHING`
      )
      .run(
        record.effectKey,
        record.leaseEpoch,
        record.state,
        record.sagaId ?? null,
        record.createdAt,
        record.updatedAt,
        JSON.stringify(record)
      );
    return res.changes === 1;
  }

  saveEffect(record: EffectRecord): void {
    this.db
      .prepare(
        `INSERT INTO effects (effect_key, lease_epoch, state, saga_id, created_at, updated_at, record_json)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(effect_key) DO UPDATE SET
           lease_epoch = excluded.lease_epoch,
           state = excluded.state,
           saga_id = excluded.saga_id,
           updated_at = excluded.updated_at,
           record_json = excluded.record_json`
      )
      .run(
        record.effectKey,
        record.leaseEpoch,
        record.state,
        record.sagaId ?? null,
        record.createdAt,
        record.updatedAt,
        JSON.stringify(record)
      );
  }

  /** Atomic SQLite BEGIN IMMEDIATE Compare-And-Swap guarded by monotonic lease_epoch! (P0-1) */
  compareAndSwapEffect(effectKey: string, expectedLeaseEpoch: number, next: EffectRecord): boolean {
    this.db.exec("BEGIN IMMEDIATE;");
    try {
      const res = this.db
        .prepare(
          `UPDATE effects SET lease_epoch = ?, state = ?, saga_id = ?, updated_at = ?, record_json = ?
           WHERE effect_key = ? AND lease_epoch = ?`
        )
        .run(
          next.leaseEpoch,
          next.state,
          next.sagaId ?? null,
          next.updatedAt,
          JSON.stringify(next),
          effectKey,
          expectedLeaseEpoch
        );
      if (res.changes !== 1) {
        this.db.exec("ROLLBACK;");
        return false;
      }
      this.db.exec("COMMIT;");
      return true;
    } catch (err) {
      if (this.db.inTransaction) this.db.exec("ROLLBACK;");
      throw err;
    }
  }

  getSaga(sagaId: string): SagaRecord | null {
    const row = this.db.query("SELECT saga_json FROM sagas WHERE saga_id = ?").get(sagaId) as { saga_json: string } | null;
    if (!row) return null;
    const parsed = JSON.parse(row.saga_json) as SagaRecord;
    if (typeof parsed.version !== "number") parsed.version = 1;
    if (typeof parsed.tainted !== "boolean") parsed.tainted = false;
    return parsed;
  }

  listSagas(limit = 100): SagaRecord[] {
    const rows = this.db
      .query("SELECT saga_json FROM sagas ORDER BY created_at DESC LIMIT ?")
      .all(limit) as Array<{ saga_json: string }>;
    return rows.map((r) => {
      const parsed = JSON.parse(r.saga_json) as SagaRecord;
      if (typeof parsed.version !== "number") parsed.version = 1;
      if (typeof parsed.tainted !== "boolean") parsed.tainted = false;
      return parsed;
    });
  }

  claimNewSaga(saga: SagaRecord): boolean {
    const res = this.db
      .prepare(
        `INSERT INTO sagas (saga_id, state, version, created_at, updated_at, saga_json)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(saga_id) DO NOTHING`
      )
      .run(saga.sagaId, saga.state, saga.version, saga.createdAt, saga.updatedAt, JSON.stringify(saga));
    return res.changes === 1;
  }

  compareAndSwapSaga(sagaId: string, expectedVersion: number, next: SagaRecord): boolean {
    this.db.exec("BEGIN IMMEDIATE;");
    try {
      const res = this.db
        .prepare(
          `UPDATE sagas SET state = ?, version = ?, updated_at = ?, saga_json = ?
           WHERE saga_id = ? AND version = ?`
        )
        .run(next.state, next.version, next.updatedAt, JSON.stringify(next), sagaId, expectedVersion);
      if (res.changes !== 1) {
        this.db.exec("ROLLBACK;");
        return false;
      }
      this.db.exec("COMMIT;");
      return true;
    } catch (err) {
      if (this.db.inTransaction) this.db.exec("ROLLBACK;");
      throw err;
    }
  }

  saveSaga(saga: SagaRecord): void {
    this.db
      .prepare(
        `INSERT INTO sagas (saga_id, state, version, created_at, updated_at, saga_json)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(saga_id) DO UPDATE SET
           state = excluded.state,
           version = excluded.version,
           updated_at = excluded.updated_at,
           saga_json = excluded.saga_json`
      )
      .run(saga.sagaId, saga.state, saga.version ?? 1, saga.createdAt, saga.updatedAt, JSON.stringify(saga));
  }

  hasUsedApprovalNonce(nonce: string): boolean {
    const row = this.db.query("SELECT nonce FROM used_approval_nonces WHERE nonce = ?").get(nonce);
    return row !== null;
  }

  /** Atomic single-use nonce consumption: returns true ONLY once across all processes! (P0-1) */
  consumeApprovalNonce(nonce: string): boolean {
    const res = this.db
      .prepare("INSERT INTO used_approval_nonces (nonce, used_at) VALUES (?, ?) ON CONFLICT(nonce) DO NOTHING")
      .run(nonce, new Date().toISOString());
    return res.changes === 1;
  }

  markApprovalNonceUsed(nonce: string): void {
    this.consumeApprovalNonce(nonce);
  }

  private async getOrCreateKeyFile(filePath: string): Promise<Ed25519KeyPairHex> {
    if (existsSync(filePath)) {
      const parsed = JSON.parse(readFileSync(filePath, "utf8")) as Ed25519KeyPairHex;
      if (parsed.publicKeyHex && parsed.privateKeyPkcs8Hex && parsed.fingerprint) {
        return parsed;
      }
    }
    const kp = await generateReceiptKeyPair();
    try {
      writeFileSync(filePath, JSON.stringify(kp, null, 2), { mode: 0o600, flag: "wx" });
      chmodSync(filePath, 0o600);
      return kp;
    } catch {
      // Another process created the key concurrently — read theirs
      return JSON.parse(readFileSync(filePath, "utf8")) as Ed25519KeyPairHex;
    }
  }

  /** Dedicated Receipt signing key (`ed25519.key.json`, mode 0600). */
  async getOrCreateKeyPair(): Promise<Ed25519KeyPairHex> {
    return this.getOrCreateKeyFile(this.keyPath);
  }

  /** Dedicated WYSIWYS Approver signing key (`approver.key.json`, mode 0600) — isolated from receipt key! (P1-10) */
  async getOrCreateApproverKeyPair(): Promise<Ed25519KeyPairHex> {
    return this.getOrCreateKeyFile(this.approverKeyPath);
  }

  getOrCreateOperatorToken(): string {
    if (existsSync(this.operatorTokenPath)) {
      const existing = readFileSync(this.operatorTokenPath, "utf8").trim();
      if (existing.length >= 32) return existing;
    }
    const tok = randomBytes(24).toString("hex");
    try {
      writeFileSync(this.operatorTokenPath, tok + "\n", { mode: 0o600, flag: "wx" });
      chmodSync(this.operatorTokenPath, 0o600);
      return tok;
    } catch {
      return readFileSync(this.operatorTokenPath, "utf8").trim();
    }
  }

  verifyOperatorToken(candidate: string | undefined): boolean {
    if (!candidate) return false;
    const expected = this.getOrCreateOperatorToken();
    const a = Buffer.from(candidate.trim());
    const b = Buffer.from(expected);
    if (a.length !== b.length) return false;
    return timingSafeEqual(a, b);
  }

  getLatestReceiptHash(): string {
    const row = this.db
      .query("SELECT payload_sha256 FROM receipts ORDER BY rowid DESC LIMIT 1")
      .get() as { payload_sha256: string } | null;
    return row?.payload_sha256 ?? "GENESIS";
  }

  /**
   * Fork-free hash-chained Ed25519 Settlement Receipt issuance (P1-11):
   * - Spreads caller fields FIRST, then enforces authoritative schemaVersion/projectHash/prevReceiptHash.
   * - UNIQUE(prev_receipt_hash) prevents concurrent processes from ever forking the receipt chain!
   */
  async issueReceipt(
    payloadWithoutChain: Omit<SettlementReceiptPayload, "schemaVersion" | "projectHash" | "prevReceiptHash">
  ): Promise<SignedSettlementReceipt> {
    const kp = await this.getOrCreateKeyPair();
    for (let attempt = 0; attempt < 16; attempt++) {
      const prevReceiptHash = this.getLatestReceiptHash();
      const payload: SettlementReceiptPayload = {
        ...payloadWithoutChain,
        schemaVersion: "idemseal.receipt.v1",
        projectHash: this.projectHash,
        prevReceiptHash,
      };
      const signed = await signSettlementReceipt(payload, kp);
      try {
        this.db.exec("BEGIN IMMEDIATE;");
        const currentLatest = this.getLatestReceiptHash();
        if (currentLatest !== prevReceiptHash) {
          this.db.exec("ROLLBACK;");
          continue;
        }
        this.db
          .prepare(
            `INSERT INTO receipts (receipt_id, created_at, payload_sha256, prev_receipt_hash, receipt_json)
             VALUES (?, ?, ?, ?, ?)`
          )
          .run(
            signed.payload.receiptId,
            signed.payload.createdAt,
            signed.payloadSha256,
            signed.payload.prevReceiptHash,
            JSON.stringify(signed)
          );
        this.db.exec("COMMIT;");
        return signed;
      } catch (err) {
        if (this.db.inTransaction) this.db.exec("ROLLBACK;");
        if (String((err as Error).message).includes("UNIQUE")) {
          continue;
        }
        throw err;
      }
    }
    throw new Error("RECEIPT_CHAIN_CONTENTION: Could not append receipt without forking.");
  }

  listReceipts(limit = 100): SignedSettlementReceipt[] {
    const rows = this.db
      .query("SELECT receipt_json FROM receipts ORDER BY rowid DESC LIMIT ?")
      .all(limit) as Array<{ receipt_json: string }>;
    return rows.map((r) => JSON.parse(r.receipt_json) as SignedSettlementReceipt);
  }

  /** Returns full receipt chain in chronological order (oldest -> newest) for `verifyReceiptChain()`. */
  listReceiptChain(): SignedSettlementReceipt[] {
    const rows = this.db
      .query("SELECT receipt_json FROM receipts ORDER BY rowid ASC")
      .all() as Array<{ receipt_json: string }>;
    return rows.map((r) => JSON.parse(r.receipt_json) as SignedSettlementReceipt);
  }

  getReceipt(receiptId: string): SignedSettlementReceipt | null {
    const row = this.db
      .query("SELECT receipt_json FROM receipts WHERE receipt_id = ?")
      .get(receiptId) as { receipt_json: string } | null;
    return row ? (JSON.parse(row.receipt_json) as SignedSettlementReceipt) : null;
  }

  close(): void {
    this.db.close();
  }
}
