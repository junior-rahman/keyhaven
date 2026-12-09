use crate::aead::Sealed;
use crate::vault::{Vault, VaultError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const SYNC_STATE_DOC: &str = "sync_state";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncItemBlob {
    pub ver: u64,
    pub wrapped_key: Sealed,
    pub body: Sealed,
    pub deleted: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteItem {
    pub id: String,
    pub seq: i64,
    pub ver: u64,
    pub wrapped_key: Sealed,
    pub body: Sealed,
    pub deleted: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PullResponse {
    pub head: i64,
    pub items: Vec<RemoteItem>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum PutResult {
    Accepted { seq: i64 },
    Conflict { current: Option<RemoteItem> },
}

#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    #[error("vault error: {0}")]
    Vault(#[from] VaultError),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("sync transport error: {0}")]
    Transport(String),
    #[error("remote rollback rejected on {item_id}: local ver {local_ver} > remote ver {remote_ver}")]
    RemoteRollback { item_id: String, local_ver: u64, remote_ver: u64 },
    #[error("unresolved sync conflict: {0}")]
    ConflictUnresolved(String),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncReport {
    pub pulled: usize,
    pub pushed: usize,
    pub conflicts_resolved: usize,
    pub head: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SyncState {
    cursor: i64,
    synced_ver: BTreeMap<String, u64>,
}

/// Abstract sync transport implemented by the host runtime (HTTP in production, in-memory/loopback in tests).
pub trait SyncTransport: Send + Sync {
    fn pull(&self, vault_id: &str, since_seq: i64) -> Result<PullResponse, String>;
    fn put(&self, vault_id: &str, item_id: &str, expected_seq: i64, blob: &SyncItemBlob) -> Result<PutResult, String>;
}

/// Synchronizes an unlocked `Vault` with a zero-knowledge sync server (`pull` then `push` with 409 conflict copies).
pub fn sync_vault(vault: &mut Vault, transport: &dyn SyncTransport) -> Result<SyncReport, SyncError> {
    if !vault.is_unlocked() {
        return Err(SyncError::Vault(VaultError::Locked));
    }

    let mut state: SyncState = match vault.get_sealed_doc(SYNC_STATE_DOC)? {
        Some(bytes) => serde_json::from_slice(&bytes)?,
        None => SyncState::default(),
    };
    let mut report = SyncReport { head: state.cursor, ..SyncReport::default() };

    // 1. Pull remote deltas ordered by server seq.
    let pulled = transport.pull(vault.vault_id(), state.cursor).map_err(SyncError::Transport)?;
    for remote in pulled.items {
        let local_opt = vault.raw_item_row(&remote.id)?;
        let synced_ver = state.synced_ver.get(&remote.id).copied().unwrap_or(0);
        let locally_dirty = local_opt.as_ref().is_some_and(|r| r.ver > synced_ver);

        if locally_dirty {
            let local = local_opt.expect("checked Some");
            if synced_ver > 0 && remote.ver <= synced_ver {
                return Err(SyncError::RemoteRollback {
                    item_id: remote.id,
                    local_ver: local.ver,
                    remote_ver: remote.ver,
                });
            }
            let min_conflict_ver = if synced_ver > 0 { synced_ver.saturating_add(1) } else { 1 };
            // Preserve local edits as a conflict copy before accepting the server's authoritative row.
            let local_payload = if local.deleted { None } else { vault.get_item(&local.id).ok().map(|r| r.payload) };
            let remote_payload =
                vault.decrypt_remote_item(&remote.id, remote.ver, &remote.wrapped_key, &remote.body, remote.deleted)?;
            if let Some(mut lp) = local_payload
                && remote_payload.as_ref() != Some(&lp)
            {
                lp.title = make_conflict_title(&lp.title);
                let _ = vault.create_item(&lp)?;
            }
            vault.apply_synced_item(
                &remote.id,
                remote.seq,
                remote.ver,
                &remote.wrapped_key,
                &remote.body,
                remote.deleted,
                min_conflict_ver,
            )?;
            report.conflicts_resolved += 1;
        } else {
            if let Some(ref local) = local_opt
                && (local.ver > remote.ver || (local.deleted && !remote.deleted && local.ver == remote.ver))
            {
                return Err(SyncError::RemoteRollback {
                    item_id: remote.id,
                    local_ver: local.ver,
                    remote_ver: remote.ver,
                });
            }
            let min_ver = local_opt.as_ref().map(|l| l.ver).unwrap_or(1);
            vault.apply_synced_item(
                &remote.id,
                remote.seq,
                remote.ver,
                &remote.wrapped_key,
                &remote.body,
                remote.deleted,
                min_ver,
            )?;
        }

        state.synced_ver.insert(remote.id, remote.ver);
        state.cursor = state.cursor.max(remote.seq);
        report.pulled += 1;
    }
    state.cursor = state.cursor.max(pulled.head);
    report.head = state.cursor;

    // 2. Push any locally created/modified items (up to 2 passes to flush newly created conflict copies).
    for _pass in 0..2 {
        let rows = vault.raw_item_rows()?;
        let mut pushed_any = false;
        for row in rows {
            let synced_ver = state.synced_ver.get(&row.id).copied().unwrap_or(0);
            if row.ver <= synced_ver {
                continue;
            }
            let blob = SyncItemBlob {
                ver: row.ver,
                wrapped_key: serde_json::from_str(&row.wrapped_key)?,
                body: serde_json::from_str(&row.body)?,
                deleted: row.deleted,
            };
            let expected_seq = row.seq.unwrap_or(0);
            match transport.put(vault.vault_id(), &row.id, expected_seq, &blob).map_err(SyncError::Transport)? {
                PutResult::Accepted { seq } => {
                    vault.mark_item_synced(&row.id, row.ver, seq)?;
                    state.synced_ver.insert(row.id, row.ver);
                    state.cursor = state.cursor.max(seq);
                    report.pushed += 1;
                    report.head = state.cursor;
                    pushed_any = true;
                }
                PutResult::Conflict { current } => {
                    let remote = current.ok_or_else(|| SyncError::ConflictUnresolved(row.id.clone()))?;
                    if synced_ver > 0 && remote.ver <= synced_ver {
                        return Err(SyncError::RemoteRollback {
                            item_id: remote.id,
                            local_ver: row.ver,
                            remote_ver: remote.ver,
                        });
                    }
                    let min_conflict_ver = if synced_ver > 0 { synced_ver.saturating_add(1) } else { 1 };
                    let local_payload =
                        if row.deleted { None } else { vault.get_item(&row.id).ok().map(|r| r.payload) };
                    let remote_payload = vault.decrypt_remote_item(
                        &remote.id,
                        remote.ver,
                        &remote.wrapped_key,
                        &remote.body,
                        remote.deleted,
                    )?;
                    if let Some(mut lp) = local_payload
                        && remote_payload.as_ref() != Some(&lp)
                    {
                        lp.title = make_conflict_title(&lp.title);
                        let _ = vault.create_item(&lp)?;
                    }
                    vault.apply_synced_item(
                        &remote.id,
                        remote.seq,
                        remote.ver,
                        &remote.wrapped_key,
                        &remote.body,
                        remote.deleted,
                        min_conflict_ver,
                    )?;
                    state.synced_ver.insert(remote.id, remote.ver);
                    state.cursor = state.cursor.max(remote.seq);
                    report.conflicts_resolved += 1;
                    report.head = state.cursor;
                    pushed_any = true;
                }
            }
        }
        if !pushed_any {
            break;
        }
    }

    let state_bytes = serde_json::to_vec(&state)?;
    vault.put_sealed_doc(SYNC_STATE_DOC, &state_bytes)?;
    Ok(report)
}

fn make_conflict_title(title: &str) -> String {
    const SUFFIX: &str = " (Conflict copy)";
    let max_prefix = 200usize.saturating_sub(SUFFIX.len());
    let prefix: String = title.chars().take(max_prefix).collect();
    format!("{prefix}{SUFFIX}")
}
