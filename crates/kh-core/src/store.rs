use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const INIT_SQL: &str = include_str!("../../../schema/vault.sql");

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("filesystem error: {0}")]
    Io(#[from] std::io::Error),
    #[error("vault not found")]
    NotFound,
    #[error("vault already exists")]
    AlreadyExists,
    #[error("invalid stored data: {0}")]
    InvalidData(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultRow {
    pub id: String,
    pub format: i64,
    pub kdf: String,
    pub wrapped_vk: String,
    pub recovery_vk: String,
    pub device_vk: Option<String>,
    pub created_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ItemRow {
    pub id: String,
    pub vault_id: String,
    pub ver: u64,
    pub seq: Option<i64>,
    pub wrapped_key: String,
    pub body: String,
    pub deleted: bool,
    pub updated_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedDocRow {
    pub name: String,
    pub ver: u64,
    pub body: String,
}

pub struct Store {
    conn: Connection,
}

impl Store {
    /// Creates an in-memory SQLite store initialized with `schema/vault.sql`.
    pub fn create_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;")?;
        conn.execute_batch(INIT_SQL)?;
        Ok(Self { conn })
    }

    /// Creates a new SQLite vault file initialized with `schema/vault.sql`.
    /// Fails if a non-empty file already exists at `path`.
    pub fn create_file(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref();
        if path.exists() && std::fs::metadata(path)?.len() > 0 {
            return Err(StoreError::AlreadyExists);
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE;
        let conn = Connection::open_with_flags(path, flags)?;
        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;")?;
        conn.execute_batch(INIT_SQL)?;
        Ok(Self { conn })
    }

    /// Opens an existing SQLite vault file without modifying its schema.
    pub fn open_file(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref();
        if !path.exists() {
            return Err(StoreError::NotFound);
        }
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;")?;
        let has_vault_table: Option<i64> = conn
            .query_row("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'vault'", [], |r| r.get(0))
            .optional()?;
        if has_vault_table.is_none() {
            return Err(StoreError::InvalidData("missing vault table".into()));
        }
        Ok(Self { conn })
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    pub fn conn_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }
}

pub fn insert_vault(conn: &Connection, row: &VaultRow) -> Result<(), StoreError> {
    conn.execute(
        "INSERT INTO vault (id, format, kdf, wrapped_vk, recovery_vk, device_vk, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![row.id, row.format, row.kdf, row.wrapped_vk, row.recovery_vk, row.device_vk, row.created_at],
    )?;
    Ok(())
}

pub fn load_vault(conn: &Connection) -> Result<VaultRow, StoreError> {
    let mut stmt = conn.prepare("SELECT id, format, kdf, wrapped_vk, recovery_vk, device_vk, created_at FROM vault")?;
    let mut rows = stmt.query_map([], |r| {
        Ok(VaultRow {
            id: r.get(0)?,
            format: r.get(1)?,
            kdf: r.get(2)?,
            wrapped_vk: r.get(3)?,
            recovery_vk: r.get(4)?,
            device_vk: r.get(5)?,
            created_at: r.get(6)?,
        })
    })?;
    let first = match rows.next() {
        Some(res) => res?,
        None => return Err(StoreError::NotFound),
    };
    if rows.next().is_some() {
        return Err(StoreError::InvalidData("multiple vault rows present".into()));
    }
    Ok(first)
}

pub fn update_vault_device_vk(conn: &Connection, vault_id: &str, device_vk: Option<&str>) -> Result<(), StoreError> {
    let changed = conn.execute("UPDATE vault SET device_vk = ?1 WHERE id = ?2", params![device_vk, vault_id])?;
    if changed == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

pub fn upsert_item(conn: &Connection, row: &ItemRow) -> Result<(), StoreError> {
    let ver = to_sql_ver(row.ver)?;
    let deleted: i64 = if row.deleted { 1 } else { 0 };
    conn.execute(
        "INSERT INTO item (id, vault_id, ver, seq, wrapped_key, body, deleted, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
         ON CONFLICT(id) DO UPDATE SET
           vault_id = excluded.vault_id,
           ver = excluded.ver,
           seq = excluded.seq,
           wrapped_key = excluded.wrapped_key,
           body = excluded.body,
           deleted = excluded.deleted,
           updated_at = excluded.updated_at",
        params![row.id, row.vault_id, ver, row.seq, row.wrapped_key, row.body, deleted, row.updated_at],
    )?;
    Ok(())
}

pub fn load_item(conn: &Connection, id: &str) -> Result<Option<ItemRow>, StoreError> {
    let raw = conn
        .query_row(
            "SELECT id, vault_id, ver, seq, wrapped_key, body, deleted, updated_at FROM item WHERE id = ?1",
            [id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, Option<i64>>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, i64>(6)?,
                    r.get::<_, String>(7)?,
                ))
            },
        )
        .optional()?;
    raw.map(row_to_item).transpose()
}

pub fn list_items(conn: &Connection, vault_id: &str) -> Result<Vec<ItemRow>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT id, vault_id, ver, seq, wrapped_key, body, deleted, updated_at
         FROM item WHERE vault_id = ?1 ORDER BY id",
    )?;
    let rows = stmt.query_map([vault_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, Option<i64>>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, i64>(6)?,
            r.get::<_, String>(7)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row_to_item(row?)?);
    }
    Ok(out)
}

pub fn upsert_sealed_doc(conn: &Connection, row: &SealedDocRow) -> Result<(), StoreError> {
    let ver = to_sql_ver(row.ver)?;
    conn.execute(
        "INSERT INTO sealed_doc (name, ver, body) VALUES (?1, ?2, ?3)
         ON CONFLICT(name) DO UPDATE SET ver = excluded.ver, body = excluded.body",
        params![row.name, ver, row.body],
    )?;
    Ok(())
}

pub fn load_sealed_doc(conn: &Connection, name: &str) -> Result<Option<SealedDocRow>, StoreError> {
    let raw = conn
        .query_row("SELECT name, ver, body FROM sealed_doc WHERE name = ?1", [name], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, String>(2)?))
        })
        .optional()?;
    raw.map(|(name, ver, body)| Ok(SealedDocRow { name, ver: from_sql_ver(ver)?, body })).transpose()
}

pub fn list_sealed_docs(conn: &Connection) -> Result<Vec<SealedDocRow>, StoreError> {
    let mut stmt = conn.prepare("SELECT name, ver, body FROM sealed_doc ORDER BY name")?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, String>(2)?)))?;
    let mut out = Vec::new();
    for row in rows {
        let (name, ver, body) = row?;
        out.push(SealedDocRow { name, ver: from_sql_ver(ver)?, body });
    }
    Ok(out)
}

fn row_to_item(
    (id, vault_id, ver, seq, wrapped_key, body, deleted, updated_at): (
        String,
        String,
        i64,
        Option<i64>,
        String,
        String,
        i64,
        String,
    ),
) -> Result<ItemRow, StoreError> {
    let deleted = match deleted {
        0 => false,
        1 => true,
        other => return Err(StoreError::InvalidData(format!("invalid deleted flag: {other}"))),
    };
    Ok(ItemRow { id, vault_id, ver: from_sql_ver(ver)?, seq, wrapped_key, body, deleted, updated_at })
}

fn to_sql_ver(ver: u64) -> Result<i64, StoreError> {
    if ver == 0 {
        return Err(StoreError::InvalidData("version must be >= 1".into()));
    }
    i64::try_from(ver).map_err(|_| StoreError::InvalidData("version exceeds SQLite i64 range".into()))
}

fn from_sql_ver(ver: i64) -> Result<u64, StoreError> {
    if ver < 1 {
        return Err(StoreError::InvalidData(format!("invalid stored version: {ver}")));
    }
    Ok(ver as u64)
}

/// Returns the current UTC timestamp formatted as RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn now_utc_rfc3339() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    format_unix_rfc3339(secs)
}

/// Formats Unix seconds since 1970-01-01T00:00:00Z as RFC 3339 UTC.
pub fn format_unix_rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

// Howard Hinnant's civil-from-days conversion (days since 1970-01-01).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32; // [1, 12]
    let year = y + i64::from(m <= 2);
    (year, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_utc_formatting_handles_epoch_leap_day_and_current_dates() {
        assert_eq!(format_unix_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_rfc3339(1_709_164_800), "2024-02-29T00:00:00Z");
        assert_eq!(format_unix_rfc3339(1_794_268_800), "2026-11-10T00:00:00Z");
    }
}
