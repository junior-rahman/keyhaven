import type { DatabaseSync } from 'node:sqlite';

export function initSyncDb(db: DatabaseSync): void {
  db.exec(`
    PRAGMA foreign_keys = ON;
    PRAGMA journal_mode = WAL;

    CREATE TABLE IF NOT EXISTS account (
      id TEXT PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      kdf_json TEXT NOT NULL,
      auth_salt TEXT NOT NULL,
      auth_hash TEXT NOT NULL,
      recovery_salt TEXT NOT NULL,
      recovery_hash TEXT NOT NULL,
      vault_id TEXT NOT NULL,
      wrapped_vk TEXT NOT NULL,
      recovery_vk TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS device (
      id TEXT PRIMARY KEY,
      account_id TEXT NOT NULL REFERENCES account(id),
      name TEXT NOT NULL,
      status TEXT NOT NULL,
      approval_code_hash TEXT,
      approval_expires_at INTEGER,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS session (
      token_hash TEXT PRIMARY KEY,
      account_id TEXT NOT NULL REFERENCES account(id),
      device_id TEXT NOT NULL REFERENCES device(id),
      expires_at INTEGER NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS vault (
      id TEXT PRIMARY KEY,
      account_id TEXT NOT NULL REFERENCES account(id),
      head INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS item (
      vault_id TEXT NOT NULL REFERENCES vault(id),
      id TEXT NOT NULL,
      seq INTEGER NOT NULL,
      ver INTEGER NOT NULL,
      wrapped_key TEXT NOT NULL,
      body TEXT NOT NULL,
      deleted INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (vault_id, id)
    );

    CREATE INDEX IF NOT EXISTS idx_item_vault_seq ON item(vault_id, seq);
  `);
}
