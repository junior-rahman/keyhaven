use crate::aead::{Sealed, aad, open, seal};
use crate::audit::{AuditError, AuditLog, Head};
use crate::item::{AiPolicy, Creator, ItemPayload, Kind, decode_padded, encode_padded};
use crate::keys::{CryptoError, KdfParams, Key, SUBKEY_KEK, VAULT_CONTEXT, derive_master_key, derive_subkey};
use crate::manifest::{Manifest, RowCheck};
use crate::store::{
    ItemRow, SealedDocRow, Store, StoreError, VaultRow, insert_vault, list_items, list_sealed_docs, load_item,
    load_sealed_doc, load_vault, now_utc_rfc3339, update_vault_device_vk, upsert_item, upsert_sealed_doc,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;
use zeroize::Zeroizing;

const VAULT_FORMAT_V1: i64 = 1;
const MANIFEST_DOC_NAME: &str = "manifest";
const MIN_TOMBSTONE_BYTES: usize = 256;

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("store error: {0}")]
    Store(#[from] StoreError),
    #[error("invalid item: {0}")]
    Validation(&'static str),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("vault is locked")]
    Locked,
    #[error("item not found: {0}")]
    ItemNotFound(String),
    #[error("integrity failure on {id}: {check:?}")]
    Integrity { id: String, check: RowCheck },
    #[error("manifest rollback detected: found counter {found}, expected at least {min_expected}")]
    ManifestCounterRollback { found: u64, min_expected: u64 },
    #[error("audit verification failed: {0:?}")]
    Audit(AuditError),
    #[error("unsupported vault format version: {0}")]
    UnsupportedFormat(i64),
    #[error("corrupt vault state: {0}")]
    Corrupt(String),
}

pub struct CreatedVault {
    pub vault: Vault,
    pub vault_id: String,
    pub secret_key: Zeroizing<[u8; 16]>,
    pub recovery_key: Key,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ItemRecord {
    pub id: String,
    pub ver: u64,
    pub seq: Option<i64>,
    pub deleted: bool,
    pub updated_at: String,
    pub payload: ItemPayload,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ItemMeta {
    pub id: String,
    pub ver: u64,
    pub title: String,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub ai: AiPolicy,
    pub created_by: Creator,
    pub updated_at: String,
    pub kind: &'static str,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditRecord {
    pub seq: i64,
    pub at: String,
    pub entry: serde_json::Value,
}

#[derive(Serialize, Deserialize)]
struct Tombstone {
    deleted: bool,
}

struct UnlockedState {
    vault_key: Key,
    manifest: Manifest,
}

pub struct Vault {
    store: Store,
    vault_id: String,
    unlocked: Option<UnlockedState>,
}

impl Vault {
    /// Creates a new vault inside `store` in a single atomic transaction and returns it unlocked
    /// alongside the generated 16-byte Secret Key and 32-byte Recovery Key.
    pub fn create(mut store: Store, password: &str, kdf_params: Option<KdfParams>) -> Result<CreatedVault, VaultError> {
        let kdf = kdf_params.unwrap_or_else(KdfParams::default_new);
        let mut secret_key = Zeroizing::new([0u8; 16]);
        getrandom::fill(&mut *secret_key).expect("operating system randomness");
        let mut vault_key = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *vault_key).expect("operating system randomness");
        let mut recovery_key = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *recovery_key).expect("operating system randomness");

        let master = derive_master_key(password, &secret_key, &kdf)?;
        let kek = derive_subkey(&master, SUBKEY_KEK, VAULT_CONTEXT);
        let vault_id = Uuid::now_v7().to_string();
        let now = now_utc_rfc3339();

        let wrapped_vk = serde_json::to_string(&seal(&kek, &vault_key[..], &aad::vault_key(&vault_id)))?;
        let recovery_vk =
            serde_json::to_string(&seal(&recovery_key, &vault_key[..], &aad::recovery_vault_key(&vault_id)))?;
        let kdf_json = serde_json::to_string(&kdf)?;

        let tx = store.conn_mut().transaction().map_err(StoreError::from)?;
        insert_vault(
            &tx,
            &VaultRow {
                id: vault_id.clone(),
                format: VAULT_FORMAT_V1,
                kdf: kdf_json,
                wrapped_vk,
                recovery_vk,
                device_vk: None,
                created_at: now.clone(),
            },
        )?;

        let head = AuditLog::new(&tx, &vault_key)
            .write(&now, &serde_json::json!({ "type": "vault.create", "vault_id": vault_id }))
            .map_err(VaultError::Audit)?;

        let manifest = Manifest { counter: 1, rows: BTreeMap::new(), audit_head: Some((head.seq, head.mac)) };
        let manifest_bytes = Zeroizing::new(serde_json::to_vec(&manifest)?);
        let sealed_manifest = serde_json::to_string(&seal(
            &vault_key,
            &manifest_bytes,
            &aad::sealed_doc(&vault_id, MANIFEST_DOC_NAME, manifest.counter),
        ))?;
        upsert_sealed_doc(
            &tx,
            &SealedDocRow { name: MANIFEST_DOC_NAME.into(), ver: manifest.counter, body: sealed_manifest },
        )?;
        tx.commit().map_err(StoreError::from)?;

        let vault = Self { store, vault_id: vault_id.clone(), unlocked: Some(UnlockedState { vault_key, manifest }) };
        Ok(CreatedVault { vault, vault_id, secret_key, recovery_key })
    }

    /// Opens an existing vault in the locked state (no key material loaded yet).
    pub fn open(store: Store) -> Result<Self, VaultError> {
        let header = load_vault(store.conn())?;
        if header.format != VAULT_FORMAT_V1 {
            return Err(VaultError::UnsupportedFormat(header.format));
        }
        Ok(Self { store, vault_id: header.id, unlocked: None })
    }

    /// Initializes a fresh local vault store for an additional device synced to an existing vault.
    pub fn create_synced_replica(mut store: Store, header: VaultRow, vault_key: Key) -> Result<Self, VaultError> {
        if header.format != VAULT_FORMAT_V1 {
            return Err(VaultError::UnsupportedFormat(header.format));
        }
        let vault_id = header.id.clone();
        let now = now_utc_rfc3339();
        let tx = store.conn_mut().transaction().map_err(StoreError::from)?;
        insert_vault(&tx, &header)?;
        let head = AuditLog::new(&tx, &vault_key)
            .write(&now, &serde_json::json!({ "type": "vault.replica_init", "vault_id": vault_id }))
            .map_err(VaultError::Audit)?;
        let manifest = Manifest { counter: 1, rows: BTreeMap::new(), audit_head: Some((head.seq, head.mac)) };
        write_sealed_manifest(&tx, &vault_key, &vault_id, &manifest)?;
        tx.commit().map_err(StoreError::from)?;
        Ok(Self { store, vault_id, unlocked: Some(UnlockedState { vault_key, manifest }) })
    }

    pub fn header(&self) -> Result<VaultRow, VaultError> {
        Ok(load_vault(self.store.conn())?)
    }

    /// Unlocks the vault using the user's password + 16-byte Secret Key, verifying manifest & audit integrity.
    pub fn unlock(
        &mut self,
        password: &str,
        secret_key: &[u8; 16],
        min_manifest_counter: Option<u64>,
    ) -> Result<(), VaultError> {
        let header = load_vault(self.store.conn())?;
        if header.format != VAULT_FORMAT_V1 {
            return Err(VaultError::UnsupportedFormat(header.format));
        }
        if header.id != self.vault_id {
            return Err(VaultError::Corrupt("vault id mismatch".into()));
        }
        let kdf: KdfParams = serde_json::from_str(&header.kdf)?;
        let master = derive_master_key(password, secret_key, &kdf)?;
        let kek = derive_subkey(&master, SUBKEY_KEK, VAULT_CONTEXT);
        let sealed_vk: Sealed = serde_json::from_str(&header.wrapped_vk)?;
        let vk_bytes = open(&kek, &sealed_vk, &aad::vault_key(&self.vault_id))?;
        let vault_key = bytes_to_key(&vk_bytes)?;
        self.finish_unlock(vault_key, min_manifest_counter)
    }

    /// Unlocks the vault using the 32-byte Recovery Key, verifying manifest & audit integrity.
    pub fn unlock_with_recovery_key(
        &mut self,
        recovery_key: &Key,
        min_manifest_counter: Option<u64>,
    ) -> Result<(), VaultError> {
        let header = load_vault(self.store.conn())?;
        if header.format != VAULT_FORMAT_V1 {
            return Err(VaultError::UnsupportedFormat(header.format));
        }
        let sealed_vk: Sealed = serde_json::from_str(&header.recovery_vk)?;
        let vk_bytes = open(recovery_key, &sealed_vk, &aad::recovery_vault_key(&self.vault_id))?;
        let vault_key = bytes_to_key(&vk_bytes)?;
        self.finish_unlock(vault_key, min_manifest_counter)
    }

    /// Unlocks the vault using a device-bound key (Windows Hello / Biometric quick unlock).
    pub fn unlock_with_device_key(
        &mut self,
        device_key: &Key,
        min_manifest_counter: Option<u64>,
    ) -> Result<(), VaultError> {
        let header = load_vault(self.store.conn())?;
        if header.format != VAULT_FORMAT_V1 {
            return Err(VaultError::UnsupportedFormat(header.format));
        }
        let device_vk_json = header.device_vk.ok_or_else(|| VaultError::Corrupt("quick unlock not enabled".into()))?;
        let sealed_vk: Sealed = serde_json::from_str(&device_vk_json)?;
        let vk_bytes = open(device_key, &sealed_vk, &aad::device_vault_key(&self.vault_id))?;
        let vault_key = bytes_to_key(&vk_bytes)?;
        self.finish_unlock(vault_key, min_manifest_counter)
    }

    /// Returns whether Windows Hello / Biometric quick unlock is enabled on this vault.
    pub fn has_quick_unlock(&self) -> Result<bool, VaultError> {
        Ok(load_vault(self.store.conn())?.device_vk.is_some())
    }

    /// Enables device quick unlock by wrapping the vault key with `device_key`.
    pub fn enable_quick_unlock(&mut self, device_key: &Key) -> Result<(), VaultError> {
        let (vault_key, mut next_manifest) = {
            let st = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
            (st.vault_key.clone(), st.manifest.clone())
        };
        let sealed_device_vk =
            serde_json::to_string(&seal(device_key, &vault_key[..], &aad::device_vault_key(&self.vault_id)))?;
        let now = now_utc_rfc3339();
        let vault_id = self.vault_id.clone();

        let tx = self.store.conn_mut().transaction().map_err(StoreError::from)?;
        update_vault_device_vk(&tx, &vault_id, Some(&sealed_device_vk))?;
        let head = AuditLog::new(&tx, &vault_key)
            .write(&now, &serde_json::json!({ "type": "vault.quick_unlock.enable", "vault_id": vault_id }))
            .map_err(VaultError::Audit)?;
        next_manifest.counter += 1;
        next_manifest.audit_head = Some((head.seq, head.mac));
        write_sealed_manifest(&tx, &vault_key, &vault_id, &next_manifest)?;
        tx.commit().map_err(StoreError::from)?;

        self.unlocked.as_mut().expect("verified unlocked").manifest = next_manifest;
        Ok(())
    }

    /// Disables device quick unlock by clearing `device_vk`.
    pub fn disable_quick_unlock(&mut self) -> Result<(), VaultError> {
        let (vault_key, mut next_manifest) = {
            let st = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
            (st.vault_key.clone(), st.manifest.clone())
        };
        let now = now_utc_rfc3339();
        let vault_id = self.vault_id.clone();

        let tx = self.store.conn_mut().transaction().map_err(StoreError::from)?;
        update_vault_device_vk(&tx, &vault_id, None)?;
        let head = AuditLog::new(&tx, &vault_key)
            .write(&now, &serde_json::json!({ "type": "vault.quick_unlock.disable", "vault_id": vault_id }))
            .map_err(VaultError::Audit)?;
        next_manifest.counter += 1;
        next_manifest.audit_head = Some((head.seq, head.mac));
        write_sealed_manifest(&tx, &vault_key, &vault_id, &next_manifest)?;
        tx.commit().map_err(StoreError::from)?;

        self.unlocked.as_mut().expect("verified unlocked").manifest = next_manifest;
        Ok(())
    }

    fn finish_unlock(&mut self, vault_key: Key, min_manifest_counter: Option<u64>) -> Result<(), VaultError> {
        let manifest_doc = load_sealed_doc(self.store.conn(), MANIFEST_DOC_NAME)?
            .ok_or_else(|| VaultError::Corrupt("missing sealed manifest".into()))?;
        let sealed_manifest: Sealed = serde_json::from_str(&manifest_doc.body)?;
        let manifest_pt =
            open(&vault_key, &sealed_manifest, &aad::sealed_doc(&self.vault_id, MANIFEST_DOC_NAME, manifest_doc.ver))?;
        let manifest: Manifest = serde_json::from_slice(&manifest_pt)?;
        if manifest.counter != manifest_doc.ver {
            return Err(VaultError::Corrupt("manifest counter mismatch".into()));
        }
        if let Some(min_expected) = min_manifest_counter
            && manifest.counter < min_expected
        {
            return Err(VaultError::ManifestCounterRollback { found: manifest.counter, min_expected });
        }

        let items = list_items(self.store.conn(), &self.vault_id)?;
        let docs = list_sealed_docs(self.store.conn())?;
        let rows = items.iter().map(|r| (r.id.as_str(), r.ver, r.body.as_str())).chain(
            docs.iter().filter(|d| d.name != MANIFEST_DOC_NAME).map(|d| (d.name.as_str(), d.ver, d.body.as_str())),
        );

        if let Err((id, check)) = manifest.verify_all(rows) {
            return Err(VaultError::Integrity { id, check });
        }

        for row in &items {
            let item_key = unwrap_item_key(&vault_key, &self.vault_id, row)?;
            let sealed_body: Sealed = serde_json::from_str(&row.body)?;
            let pt = open(&item_key, &sealed_body, &aad::item_body(&self.vault_id, &row.id, row.ver))?;
            if row.deleted {
                let tomb: Tombstone =
                    serde_json::from_slice(&pt).map_err(|_| VaultError::Corrupt("invalid tombstone payload".into()))?;
                if !tomb.deleted || decode_padded(&pt).is_ok() {
                    return Err(VaultError::Corrupt("corrupt tombstone marker".into()));
                }
            } else {
                let payload = decode_padded(&pt).map_err(|_| VaultError::Corrupt("invalid item payload".into()))?;
                payload.validate().map_err(VaultError::Validation)?;
            }
        }

        let expected_head = manifest.audit_head.as_ref().map(|(seq, mac)| Head { seq: *seq, mac: mac.clone() });
        AuditLog::new(self.store.conn(), &vault_key).verify(expected_head.as_ref()).map_err(VaultError::Audit)?;

        self.unlocked = Some(UnlockedState { vault_key, manifest });
        Ok(())
    }

    /// Wipes in-memory key material and transitions the vault to locked.
    pub fn lock(&mut self) {
        self.unlocked = None;
    }

    pub fn is_unlocked(&self) -> bool {
        self.unlocked.is_some()
    }

    pub fn vault_id(&self) -> &str {
        &self.vault_id
    }

    pub fn manifest_counter(&self) -> Result<u64, VaultError> {
        Ok(self.unlocked.as_ref().ok_or(VaultError::Locked)?.manifest.counter)
    }

    /// Creates a new item in one atomic SQLite transaction (item + audit + manifest).
    pub fn create_item(&mut self, payload: &ItemPayload) -> Result<ItemRecord, VaultError> {
        payload.validate().map_err(VaultError::Validation)?;
        let (vault_key, mut next_manifest) = {
            let st = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
            (st.vault_key.clone(), st.manifest.clone())
        };

        let id = Uuid::now_v7().to_string();
        let ver = 1u64;
        let now = now_utc_rfc3339();
        let mut item_key = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *item_key).expect("operating system randomness");

        let wrapped_key = serde_json::to_string(&seal(&vault_key, &item_key[..], &aad::item_key(&self.vault_id, &id)))?;
        let padded = encode_padded(payload)?;
        let body = serde_json::to_string(&seal(&item_key, &padded, &aad::item_body(&self.vault_id, &id, ver)))?;

        let row = ItemRow {
            id: id.clone(),
            vault_id: self.vault_id.clone(),
            ver,
            seq: None,
            wrapped_key,
            body: body.clone(),
            deleted: false,
            updated_at: now.clone(),
        };

        self.commit_item_write(
            &vault_key,
            &mut next_manifest,
            &row,
            &now,
            serde_json::json!({ "type": "item.create", "item_id": id, "ver": ver }),
        )?;
        self.unlocked.as_mut().expect("verified unlocked").manifest = next_manifest;

        Ok(ItemRecord { id, ver, seq: None, deleted: false, updated_at: now, payload: payload.clone() })
    }

    /// Reads and decrypts a live item after verifying its manifest entry.
    pub fn get_item(&self, item_id: &str) -> Result<ItemRecord, VaultError> {
        let st = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
        let row = load_item(self.store.conn(), item_id)?.ok_or_else(|| VaultError::ItemNotFound(item_id.into()))?;
        if row.vault_id != self.vault_id {
            return Err(VaultError::Corrupt("item vault_id mismatch".into()));
        }
        verify_row_manifest(&st.manifest, &row)?;
        if row.deleted {
            return Err(VaultError::ItemNotFound(item_id.into()));
        }
        let item_key = unwrap_item_key(&st.vault_key, &self.vault_id, &row)?;
        let sealed_body: Sealed = serde_json::from_str(&row.body)?;
        let pt = open(&item_key, &sealed_body, &aad::item_body(&self.vault_id, &row.id, row.ver))?;
        let payload = decode_padded(&pt)?;
        Ok(ItemRecord { id: row.id, ver: row.ver, seq: row.seq, deleted: false, updated_at: row.updated_at, payload })
    }

    /// Lists secret-free metadata for all non-deleted items in the vault.
    pub fn list_meta(&self) -> Result<Vec<ItemMeta>, VaultError> {
        let st = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
        let rows = list_items(self.store.conn(), &self.vault_id)?;
        let mut out = Vec::new();
        for row in rows {
            verify_row_manifest(&st.manifest, &row)?;
            if row.deleted {
                continue;
            }
            let item_key = unwrap_item_key(&st.vault_key, &self.vault_id, &row)?;
            let sealed_body: Sealed = serde_json::from_str(&row.body)?;
            let pt = open(&item_key, &sealed_body, &aad::item_body(&self.vault_id, &row.id, row.ver))?;
            let payload = decode_padded(&pt)?;
            out.push(ItemMeta {
                id: row.id,
                ver: row.ver,
                title: payload.title,
                tags: payload.tags,
                favorite: payload.favorite,
                ai: payload.ai,
                created_by: payload.created_by,
                updated_at: row.updated_at,
                kind: kind_label(&payload.kind),
            });
        }
        Ok(out)
    }

    /// Updates an existing live item in one atomic transaction (bumps `ver`, resets `seq`, updates manifest & audit).
    pub fn update_item(&mut self, item_id: &str, payload: &ItemPayload) -> Result<ItemRecord, VaultError> {
        payload.validate().map_err(VaultError::Validation)?;
        let (vault_key, mut next_manifest) = {
            let st = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
            (st.vault_key.clone(), st.manifest.clone())
        };

        let existing =
            load_item(self.store.conn(), item_id)?.ok_or_else(|| VaultError::ItemNotFound(item_id.into()))?;
        verify_row_manifest(&next_manifest, &existing)?;
        if existing.deleted {
            return Err(VaultError::ItemNotFound(item_id.into()));
        }

        let item_key = unwrap_item_key(&vault_key, &self.vault_id, &existing)?;
        let ver = existing.ver.checked_add(1).ok_or_else(|| VaultError::Corrupt("version overflow".into()))?;
        let now = now_utc_rfc3339();
        let padded = encode_padded(payload)?;
        let body = serde_json::to_string(&seal(&item_key, &padded, &aad::item_body(&self.vault_id, item_id, ver)))?;

        let row = ItemRow {
            id: existing.id,
            vault_id: self.vault_id.clone(),
            ver,
            seq: existing.seq,
            wrapped_key: existing.wrapped_key,
            body,
            deleted: false,
            updated_at: now.clone(),
        };

        self.commit_item_write(
            &vault_key,
            &mut next_manifest,
            &row,
            &now,
            serde_json::json!({ "type": "item.update", "item_id": item_id, "ver": ver }),
        )?;
        self.unlocked.as_mut().expect("verified unlocked").manifest = next_manifest;

        Ok(ItemRecord { id: row.id, ver, seq: existing.seq, deleted: false, updated_at: now, payload: payload.clone() })
    }

    /// Soft-deletes an item by writing an encrypted tombstone (`deleted = 1`) and bumping `ver`.
    pub fn delete_item(&mut self, item_id: &str) -> Result<u64, VaultError> {
        let (vault_key, mut next_manifest) = {
            let st = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
            (st.vault_key.clone(), st.manifest.clone())
        };

        let existing =
            load_item(self.store.conn(), item_id)?.ok_or_else(|| VaultError::ItemNotFound(item_id.into()))?;
        verify_row_manifest(&next_manifest, &existing)?;
        if existing.deleted {
            return Err(VaultError::ItemNotFound(item_id.into()));
        }

        let item_key = unwrap_item_key(&vault_key, &self.vault_id, &existing)?;
        let ver = existing.ver.checked_add(1).ok_or_else(|| VaultError::Corrupt("version overflow".into()))?;
        let now = now_utc_rfc3339();
        let tomb_bytes = encode_tombstone_padded()?;
        let body = serde_json::to_string(&seal(&item_key, &tomb_bytes, &aad::item_body(&self.vault_id, item_id, ver)))?;

        let row = ItemRow {
            id: existing.id,
            vault_id: self.vault_id.clone(),
            ver,
            seq: existing.seq,
            wrapped_key: existing.wrapped_key,
            body,
            deleted: true,
            updated_at: now.clone(),
        };

        self.commit_item_write(
            &vault_key,
            &mut next_manifest,
            &row,
            &now,
            serde_json::json!({ "type": "item.delete", "item_id": item_id, "ver": ver }),
        )?;
        self.unlocked.as_mut().expect("verified unlocked").manifest = next_manifest;

        Ok(ver)
    }

    fn commit_item_write(
        &mut self,
        vault_key: &Key,
        next_manifest: &mut Manifest,
        row: &ItemRow,
        at: &str,
        audit_entry: serde_json::Value,
    ) -> Result<(), VaultError> {
        let vault_id = self.vault_id.clone();
        let tx = self.store.conn_mut().transaction().map_err(StoreError::from)?;
        upsert_item(&tx, row)?;

        let head = AuditLog::new(&tx, vault_key).write(at, &audit_entry).map_err(VaultError::Audit)?;
        next_manifest.record(&row.id, row.ver, &row.body);
        next_manifest.audit_head = Some((head.seq, head.mac));

        let manifest_bytes = Zeroizing::new(serde_json::to_vec(next_manifest)?);
        let sealed_manifest = serde_json::to_string(&seal(
            vault_key,
            &manifest_bytes,
            &aad::sealed_doc(&vault_id, MANIFEST_DOC_NAME, next_manifest.counter),
        ))?;
        upsert_sealed_doc(
            &tx,
            &SealedDocRow { name: MANIFEST_DOC_NAME.into(), ver: next_manifest.counter, body: sealed_manifest },
        )?;
        tx.commit().map_err(StoreError::from)?;
        Ok(())
    }

    /// Reads and decrypts a named `sealed_doc` (excluding `"manifest"`), verifying its manifest mark.
    pub fn get_sealed_doc(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
        if name.is_empty() || name == MANIFEST_DOC_NAME {
            return Err(VaultError::Validation("invalid sealed_doc name"));
        }
        let st = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
        let Some(row) = load_sealed_doc(self.store.conn(), name)? else {
            if st.manifest.rows.contains_key(name) {
                return Err(VaultError::Integrity { id: name.into(), check: RowCheck::Missing });
            }
            return Ok(None);
        };
        match st.manifest.check(name, row.ver, &row.body) {
            RowCheck::Current => {}
            other => return Err(VaultError::Integrity { id: name.into(), check: other }),
        }
        let sealed: Sealed = serde_json::from_str(&row.body)?;
        let pt = open(&st.vault_key, &sealed, &aad::sealed_doc(&self.vault_id, name, row.ver))?;
        Ok(Some(pt))
    }

    /// Seals and stores a named `sealed_doc` (e.g. `settings`, `profiles`) in one atomic transaction.
    pub fn put_sealed_doc(&mut self, name: &str, plaintext: &[u8]) -> Result<u64, VaultError> {
        if name.is_empty() || name == MANIFEST_DOC_NAME {
            return Err(VaultError::Validation("invalid sealed_doc name"));
        }
        let (vault_key, mut next_manifest) = {
            let st = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
            (st.vault_key.clone(), st.manifest.clone())
        };
        let existing = load_sealed_doc(self.store.conn(), name)?;
        if let Some(ref doc) = existing {
            match next_manifest.check(name, doc.ver, &doc.body) {
                RowCheck::Current => {}
                other => return Err(VaultError::Integrity { id: name.into(), check: other }),
            }
        } else if next_manifest.rows.contains_key(name) {
            return Err(VaultError::Integrity { id: name.into(), check: RowCheck::Missing });
        }
        let ver = existing.map(|d| d.ver + 1).unwrap_or(1);
        let body = serde_json::to_string(&seal(&vault_key, plaintext, &aad::sealed_doc(&self.vault_id, name, ver)))?;
        let now = now_utc_rfc3339();
        let vault_id = self.vault_id.clone();

        let tx = self.store.conn_mut().transaction().map_err(StoreError::from)?;
        upsert_sealed_doc(&tx, &SealedDocRow { name: name.into(), ver, body: body.clone() })?;
        let head = AuditLog::new(&tx, &vault_key)
            .write(&now, &serde_json::json!({ "type": "doc.put", "doc_name": name, "ver": ver }))
            .map_err(VaultError::Audit)?;
        next_manifest.record(name, ver, &body);
        next_manifest.audit_head = Some((head.seq, head.mac));
        write_sealed_manifest(&tx, &vault_key, &vault_id, &next_manifest)?;
        tx.commit().map_err(StoreError::from)?;

        self.unlocked.as_mut().expect("verified unlocked").manifest = next_manifest;
        Ok(ver)
    }

    /// Appends a non-secret audit event in a single atomic transaction (audit + manifest).
    pub fn append_audit(&mut self, entry: serde_json::Value) -> Result<(), VaultError> {
        let (vault_key, mut next_manifest) = {
            let st = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
            (st.vault_key.clone(), st.manifest.clone())
        };
        let now = now_utc_rfc3339();
        let vault_id = self.vault_id.clone();

        let tx = self.store.conn_mut().transaction().map_err(StoreError::from)?;
        let head = AuditLog::new(&tx, &vault_key).write(&now, &entry).map_err(VaultError::Audit)?;
        next_manifest.counter += 1;
        next_manifest.audit_head = Some((head.seq, head.mac));
        write_sealed_manifest(&tx, &vault_key, &vault_id, &next_manifest)?;
        tx.commit().map_err(StoreError::from)?;

        self.unlocked.as_mut().expect("verified unlocked").manifest = next_manifest;
        Ok(())
    }

    /// Returns raw encrypted SQLite rows for all items in the vault after verifying their manifest entries.
    pub fn raw_item_rows(&self) -> Result<Vec<ItemRow>, VaultError> {
        let st = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
        let rows = list_items(self.store.conn(), &self.vault_id)?;
        for row in &rows {
            verify_row_manifest(&st.manifest, row)?;
        }
        Ok(rows)
    }

    /// Returns the raw encrypted SQLite row for a single item after verifying its manifest entry, if present.
    pub fn raw_item_row(&self, item_id: &str) -> Result<Option<ItemRow>, VaultError> {
        let st = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
        let Some(row) = load_item(self.store.conn(), item_id)? else {
            return Ok(None);
        };
        verify_row_manifest(&st.manifest, &row)?;
        Ok(Some(row))
    }

    /// Decrypts and validates a remote ciphertext item without mutating the local store.
    pub fn decrypt_remote_item(
        &self,
        id: &str,
        ver: u64,
        wrapped_key: &Sealed,
        body: &Sealed,
        deleted: bool,
    ) -> Result<Option<ItemPayload>, VaultError> {
        let st = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
        let key_bytes = open(&st.vault_key, wrapped_key, &aad::item_key(&self.vault_id, id))?;
        let item_key = bytes_to_key(&key_bytes)?;
        let pt = open(&item_key, body, &aad::item_body(&self.vault_id, id, ver))?;
        if deleted {
            let tomb: Tombstone =
                serde_json::from_slice(&pt).map_err(|_| VaultError::Corrupt("invalid tombstone payload".into()))?;
            if !tomb.deleted || decode_padded(&pt).is_ok() {
                return Err(VaultError::Corrupt("corrupt tombstone marker".into()));
            }
            Ok(None)
        } else {
            let payload = decode_padded(&pt).map_err(|_| VaultError::Corrupt("invalid item payload".into()))?;
            payload.validate().map_err(VaultError::Validation)?;
            Ok(Some(payload))
        }
    }

    /// Verifies ciphertext, checks monotonic version floor (`min_ver`), and atomically stores a synced item row.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_synced_item(
        &mut self,
        id: &str,
        seq: i64,
        ver: u64,
        wrapped_key: &Sealed,
        body: &Sealed,
        deleted: bool,
        min_ver: u64,
    ) -> Result<(), VaultError> {
        if id.is_empty() || ver == 0 || ver < min_ver {
            return Err(VaultError::Corrupt(format!(
                "rollback refused on {id}: remote ver {ver} < expected {min_ver}"
            )));
        }
        let _ = self.decrypt_remote_item(id, ver, wrapped_key, body, deleted)?;

        let (vault_key, mut next_manifest) = {
            let st = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
            (st.vault_key.clone(), st.manifest.clone())
        };
        if let Some(existing) = load_item(self.store.conn(), id)? {
            verify_row_manifest(&next_manifest, &existing)?;
            if existing.ver > ver && min_ver >= existing.ver {
                return Err(VaultError::Corrupt(format!(
                    "rollback refused on {id}: local ver {} > remote ver {ver}",
                    existing.ver
                )));
            }
            if existing.deleted && !deleted && existing.ver > ver {
                return Err(VaultError::Corrupt(format!(
                    "tombstone resurrection refused on {id}: local deleted ver {} > remote ver {ver}",
                    existing.ver
                )));
            }
        }

        let now = now_utc_rfc3339();
        let row = ItemRow {
            id: id.to_string(),
            vault_id: self.vault_id.clone(),
            ver,
            seq: Some(seq),
            wrapped_key: serde_json::to_string(wrapped_key)?,
            body: serde_json::to_string(body)?,
            deleted,
            updated_at: now.clone(),
        };
        self.commit_item_write(
            &vault_key,
            &mut next_manifest,
            &row,
            &now,
            serde_json::json!({ "type": "sync.apply", "item_id": id, "ver": ver, "seq": seq }),
        )?;
        self.unlocked.as_mut().expect("verified unlocked").manifest = next_manifest;
        Ok(())
    }

    /// Records the server-assigned `seq` on a locally encrypted item without altering its ciphertext/manifest.
    pub fn mark_item_synced(&mut self, id: &str, ver: u64, seq: i64) -> Result<(), VaultError> {
        let _ = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
        let tx = self.store.conn_mut().transaction().map_err(StoreError::from)?;
        let sql_ver = i64::try_from(ver).map_err(|_| VaultError::Corrupt("version overflow".into()))?;
        let changed = tx
            .execute(
                "UPDATE item SET seq = ?1 WHERE id = ?2 AND vault_id = ?3 AND ver = ?4",
                rusqlite::params![seq, id, self.vault_id, sql_ver],
            )
            .map_err(StoreError::from)?;
        if changed != 1 {
            return Err(VaultError::ItemNotFound(id.to_string()));
        }
        tx.commit().map_err(StoreError::from)?;
        Ok(())
    }

    /// Reads and decrypts the newest `limit` audit entries (newest first).
    pub fn read_audit_entries(&self, limit: usize) -> Result<Vec<AuditRecord>, VaultError> {
        let st = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
        if limit == 0 {
            return Ok(Vec::new());
        }
        let seal_key = derive_subkey(&st.vault_key, 1, b"KHAUDIT1");
        let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
        let mut stmt = self
            .store
            .conn()
            .prepare("SELECT seq, at, body FROM audit ORDER BY seq DESC LIMIT ?1")
            .map_err(StoreError::from)?;
        let rows = stmt
            .query_map([limit_i64], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?)))
            .map_err(StoreError::from)?;
        let mut out = Vec::new();
        for row in rows {
            let (seq, at, body_json) = row.map_err(StoreError::from)?;
            let sealed: Sealed = serde_json::from_str(&body_json)?;
            let pt = open(&seal_key, &sealed, "kh/v1/audit")?;
            let entry: serde_json::Value = serde_json::from_slice(&pt)?;
            out.push(AuditRecord { seq, at, entry });
        }
        Ok(out)
    }
}

fn write_sealed_manifest(
    conn: &rusqlite::Connection,
    vault_key: &Key,
    vault_id: &str,
    manifest: &Manifest,
) -> Result<(), VaultError> {
    let manifest_bytes = Zeroizing::new(serde_json::to_vec(manifest)?);
    let sealed_manifest = serde_json::to_string(&seal(
        vault_key,
        &manifest_bytes,
        &aad::sealed_doc(vault_id, MANIFEST_DOC_NAME, manifest.counter),
    ))?;
    upsert_sealed_doc(
        conn,
        &SealedDocRow { name: MANIFEST_DOC_NAME.into(), ver: manifest.counter, body: sealed_manifest },
    )?;
    Ok(())
}

fn verify_row_manifest(manifest: &Manifest, row: &ItemRow) -> Result<(), VaultError> {
    match manifest.check(&row.id, row.ver, &row.body) {
        RowCheck::Current => Ok(()),
        other => Err(VaultError::Integrity { id: row.id.clone(), check: other }),
    }
}

fn unwrap_item_key(vault_key: &Key, vault_id: &str, row: &ItemRow) -> Result<Key, VaultError> {
    let sealed_key: Sealed = serde_json::from_str(&row.wrapped_key)?;
    let key_bytes = open(vault_key, &sealed_key, &aad::item_key(vault_id, &row.id))?;
    bytes_to_key(&key_bytes)
}

fn bytes_to_key(bytes: &[u8]) -> Result<Key, VaultError> {
    let arr: [u8; 32] = bytes.try_into().map_err(|_| VaultError::Corrupt("expected 32-byte key".into()))?;
    Ok(Zeroizing::new(arr))
}

fn encode_tombstone_padded() -> Result<Zeroizing<Vec<u8>>, serde_json::Error> {
    let mut buf = Zeroizing::new(serde_json::to_vec(&Tombstone { deleted: true })?);
    let target = buf.len().max(MIN_TOMBSTONE_BYTES).next_power_of_two();
    buf.resize(target, b' ');
    Ok(buf)
}

fn kind_label(kind: &Kind) -> &'static str {
    match kind {
        Kind::Login { .. } => "login",
        Kind::ApiKey { .. } => "api_key",
        Kind::Note {} => "note",
        Kind::Passkey { .. } => "passkey",
    }
}
