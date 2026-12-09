use kh_core::aead::{Sealed, aad, open};
use kh_core::item::{AiPolicy, Creator, ItemPayload, Kind, Match, Secret, SiteRule};
use kh_core::keys::{KdfParams, Key, SUBKEY_KEK, VAULT_CONTEXT, derive_master_key, derive_subkey};
use kh_core::store::Store;
use kh_core::sync::{PullResponse, PutResult, RemoteItem, SyncError, SyncItemBlob, SyncTransport, sync_vault};
use kh_core::vault::Vault;
use std::collections::BTreeMap;
use std::sync::Mutex;
use zeroize::Zeroizing;

fn fast_kdf() -> KdfParams {
    KdfParams { alg: "argon2id13".into(), passes: 3, memory_kib: 65_536, salt: "EBESExQVFhcYGRobHB0eHw".into() }
}

struct FakeServerState {
    vault_id: String,
    head: i64,
    items: BTreeMap<String, RemoteItem>,
}

struct FakeSyncServer {
    state: Mutex<FakeServerState>,
}

impl FakeSyncServer {
    fn new(vault_id: &str) -> Self {
        Self { state: Mutex::new(FakeServerState { vault_id: vault_id.to_string(), head: 0, items: BTreeMap::new() }) }
    }
}

impl SyncTransport for FakeSyncServer {
    fn pull(&self, vault_id: &str, since_seq: i64) -> Result<PullResponse, String> {
        let st = self.state.lock().unwrap();
        if st.vault_id != vault_id {
            return Err("not_found".into());
        }
        let mut items: Vec<RemoteItem> = st.items.values().filter(|i| i.seq > since_seq).cloned().collect();
        items.sort_by_key(|i| i.seq);
        Ok(PullResponse { head: st.head, items })
    }

    fn put(&self, vault_id: &str, item_id: &str, expected_seq: i64, blob: &SyncItemBlob) -> Result<PutResult, String> {
        let mut st = self.state.lock().unwrap();
        if st.vault_id != vault_id {
            return Err("not_found".into());
        }
        if let Some(cur) = st.items.get(item_id) {
            if cur.seq != expected_seq || blob.ver <= cur.ver {
                return Ok(PutResult::Conflict { current: Some(cur.clone()) });
            }
        } else if expected_seq != 0 {
            return Ok(PutResult::Conflict { current: None });
        }
        st.head += 1;
        let seq = st.head;
        let stored = RemoteItem {
            id: item_id.to_string(),
            seq,
            ver: blob.ver,
            wrapped_key: blob.wrapped_key.clone(),
            body: blob.body.clone(),
            deleted: blob.deleted,
        };
        st.items.insert(item_id.to_string(), stored);
        Ok(PutResult::Accepted { seq })
    }
}

fn unwrap_vk_from_header(vault: &Vault, password: &str, secret_key: &[u8; 16]) -> Key {
    let header = vault.header().unwrap();
    let kdf: KdfParams = serde_json::from_str(&header.kdf).unwrap();
    let master = derive_master_key(password, secret_key, &kdf).unwrap();
    let kek = derive_subkey(&master, SUBKEY_KEK, VAULT_CONTEXT);
    let wrapped: Sealed = serde_json::from_str(&header.wrapped_vk).unwrap();
    let bytes = open(&kek, &wrapped, &aad::vault_key(&header.id)).unwrap();
    Zeroizing::new(bytes.as_slice().try_into().unwrap())
}

fn sample_login(title: &str, user: &str, pw: &str) -> ItemPayload {
    ItemPayload {
        title: title.into(),
        notes: None,
        tags: vec![],
        favorite: false,
        ai: AiPolicy::default(),
        created_by: Creator::You,
        kind: Kind::Login {
            username: Some(user.into()),
            password: Some(Secret::new(pw.into())),
            sites: vec![SiteRule { url: "https://example.com".into(), matching: Match::Site }],
            totp: None,
            history: Vec::new(),
        },
    }
}

#[test]
fn two_devices_converge_across_create_update_and_delete() {
    let created = Vault::create(Store::create_in_memory().unwrap(), "master-pw", Some(fast_kdf())).unwrap();
    let mut dev_a = created.vault;
    let vk_b = unwrap_vk_from_header(&dev_a, "master-pw", &created.secret_key);
    let mut dev_b =
        Vault::create_synced_replica(Store::create_in_memory().unwrap(), dev_a.header().unwrap(), vk_b).unwrap();
    let server = FakeSyncServer::new(dev_a.vault_id());

    let item1 = dev_a.create_item(&sample_login("GitHub", "juel", "PW-1")).unwrap().id;
    let rep_a1 = sync_vault(&mut dev_a, &server).unwrap();
    assert_eq!(rep_a1.pushed, 1);

    let rep_b1 = sync_vault(&mut dev_b, &server).unwrap();
    assert_eq!(rep_b1.pulled, 1);
    assert_eq!(dev_b.get_item(&item1).unwrap().payload.title, "GitHub");

    // Device B updates item1 and creates item2, while Device A creates item3 and deletes item3 later.
    dev_b.update_item(&item1, &sample_login("GitHub Rotated", "juel", "PW-2")).unwrap();
    let item2 = dev_b.create_item(&sample_login("Fastmail", "juel@fm", "PW-FM")).unwrap().id;
    let item3 = dev_a.create_item(&sample_login("Temp", "u", "PW-TMP")).unwrap().id;
    dev_a.delete_item(&item3).unwrap();

    sync_vault(&mut dev_b, &server).unwrap();
    sync_vault(&mut dev_a, &server).unwrap();
    sync_vault(&mut dev_b, &server).unwrap();

    assert_eq!(dev_a.get_item(&item1).unwrap().payload.title, "GitHub Rotated");
    assert_eq!(dev_b.get_item(&item1).unwrap().payload.title, "GitHub Rotated");
    assert_eq!(dev_a.get_item(&item2).unwrap().payload.title, "Fastmail");
    assert_eq!(dev_b.get_item(&item2).unwrap().payload.title, "Fastmail");
    assert!(dev_a.get_item(&item3).is_err());
    assert!(dev_b.get_item(&item3).is_err());
}

#[test]
fn concurrent_edit_triggers_409_conflict_copy_and_converges_without_data_loss() {
    let created = Vault::create(Store::create_in_memory().unwrap(), "master-pw", Some(fast_kdf())).unwrap();
    let mut dev_a = created.vault;
    let vk_b = unwrap_vk_from_header(&dev_a, "master-pw", &created.secret_key);
    let mut dev_b =
        Vault::create_synced_replica(Store::create_in_memory().unwrap(), dev_a.header().unwrap(), vk_b).unwrap();
    let server = FakeSyncServer::new(dev_a.vault_id());

    let shared_id = dev_a.create_item(&sample_login("Bank", "juel", "PW-INITIAL")).unwrap().id;
    sync_vault(&mut dev_a, &server).unwrap();
    sync_vault(&mut dev_b, &server).unwrap();

    // Both devices edit the same item offline before syncing.
    dev_a.update_item(&shared_id, &sample_login("Bank (Dev A)", "juel", "PW-A")).unwrap();
    dev_b.update_item(&shared_id, &sample_login("Bank (Dev B)", "juel", "PW-B")).unwrap();

    // Device A pushes first; Device B hits 409 conflict, keeps its copy, accepts A's edit, and pushes conflict copy.
    sync_vault(&mut dev_a, &server).unwrap();
    let rep_b = sync_vault(&mut dev_b, &server).unwrap();
    assert_eq!(rep_b.conflicts_resolved, 1);

    // Device A pulls again -> both devices hold the same two items without data loss.
    sync_vault(&mut dev_a, &server).unwrap();

    let mut titles_a: Vec<String> = dev_a.list_meta().unwrap().into_iter().map(|m| m.title).collect();
    let mut titles_b: Vec<String> = dev_b.list_meta().unwrap().into_iter().map(|m| m.title).collect();
    titles_a.sort();
    titles_b.sort();
    assert_eq!(titles_a, titles_b);
    assert_eq!(titles_a, vec!["Bank (Dev A)".to_string(), "Bank (Dev B) (Conflict copy)".to_string()]);
}

#[test]
fn tampered_ciphertext_and_remote_rollback_are_rejected() {
    let created = Vault::create(Store::create_in_memory().unwrap(), "master-pw", Some(fast_kdf())).unwrap();
    let mut dev_a = created.vault;
    let vk_b = unwrap_vk_from_header(&dev_a, "master-pw", &created.secret_key);
    let mut dev_b =
        Vault::create_synced_replica(Store::create_in_memory().unwrap(), dev_a.header().unwrap(), vk_b).unwrap();
    let server = FakeSyncServer::new(dev_a.vault_id());

    let id = dev_a.create_item(&sample_login("GitHub", "juel", "PW-1")).unwrap().id;
    dev_a.update_item(&id, &sample_login("GitHub v2", "juel", "PW-2")).unwrap();
    sync_vault(&mut dev_a, &server).unwrap();
    sync_vault(&mut dev_b, &server).unwrap();

    // 1. Inject an older ver=1 rollback for an existing item at a higher seq on the fake server.
    {
        let mut st = server.state.lock().unwrap();
        let cur = st.items.get(&id).unwrap().clone();
        st.head += 1;
        let next_seq = st.head;
        st.items.insert(id.clone(), RemoteItem { ver: 1, seq: next_seq, ..cur });
    }
    let rollback_err = sync_vault(&mut dev_b, &server).unwrap_err();
    assert!(matches!(rollback_err, SyncError::RemoteRollback { .. } | SyncError::Vault(_)));
    assert_eq!(dev_b.get_item(&id).unwrap().payload.title, "GitHub v2");

    // 2. Inject tampered ciphertext on the server -> fail closed cleanly without modifying local vault.
    {
        let mut st = server.state.lock().unwrap();
        let cur = st.items.get(&id).unwrap().clone();
        st.head += 1;
        let next_seq = st.head;
        st.items.insert(
            id.clone(),
            RemoteItem { ver: 3, seq: next_seq, body: Sealed { c: "AAAA".into(), ..cur.body }, ..cur },
        );
    }
    let tamper_err = sync_vault(&mut dev_b, &server).unwrap_err();
    assert!(matches!(tamper_err, SyncError::Vault(_)));
    assert_eq!(dev_b.get_item(&id).unwrap().payload.title, "GitHub v2");
}

#[test]
fn malicious_server_cannot_resurrect_tombstone_or_rollback_dirty_item() {
    let created = Vault::create(Store::create_in_memory().unwrap(), "master-pw", Some(fast_kdf())).unwrap();
    let mut dev_a = created.vault;
    let vk_b = unwrap_vk_from_header(&dev_a, "master-pw", &created.secret_key);
    let mut dev_b =
        Vault::create_synced_replica(Store::create_in_memory().unwrap(), dev_a.header().unwrap(), vk_b).unwrap();
    let server = FakeSyncServer::new(dev_a.vault_id());

    let id = dev_a.create_item(&sample_login("Banking", "juel", "PW-1")).unwrap().id;
    sync_vault(&mut dev_a, &server).unwrap();
    let snapshot_v1 = server.state.lock().unwrap().items.get(&id).unwrap().clone();

    // Advance to ver=2 and sync to both devices.
    dev_a.update_item(&id, &sample_login("Banking v2", "juel", "PW-2")).unwrap();
    sync_vault(&mut dev_a, &server).unwrap();
    sync_vault(&mut dev_b, &server).unwrap();

    // Device B deletes the item locally (ver=3, deleted=true) making it locally_dirty.
    dev_b.delete_item(&id).unwrap();

    // Malicious server replays old ver=1 ciphertext in dirty pull -> must reject RemoteRollback & keep tombstone!
    {
        let mut st = server.state.lock().unwrap();
        st.head += 1;
        let next_seq = st.head;
        st.items.insert(id.clone(), RemoteItem { seq: next_seq, ..snapshot_v1 });
    }
    let err = sync_vault(&mut dev_b, &server).unwrap_err();
    assert!(matches!(err, SyncError::RemoteRollback { .. }));
    assert!(dev_b.get_item(&id).is_err());
}
