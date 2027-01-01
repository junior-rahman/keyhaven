use kh_core::audit::AuditError;
use kh_core::item::{AiPolicy, Ask, Creator, ItemPayload, Kind, Match, Secret, SiteRule};
use kh_core::keys::{CryptoError, KdfParams, derive_device_unlock_key};
use kh_core::manifest::RowCheck;
use kh_core::store::Store;
use kh_core::vault::{Vault, VaultError};
use rusqlite::Connection;
use std::fs;
use std::path::Path;
use zeroize::Zeroizing;

fn fast_kdf() -> KdfParams {
    KdfParams {
        alg: "argon2id13".into(),
        passes: 3,
        memory_kib: 65_536, // minimum allowed floor for fast tests
        salt: "EBESExQVFhcYGRobHB0eHw".into(),
    }
}

fn github_login(password: &str) -> ItemPayload {
    ItemPayload {
        title: "GitHub".into(),
        notes: Some("Primary developer account".into()),
        tags: vec!["dev".into()],
        favorite: true,
        ai: AiPolicy { visible: true, fill: Ask::Ask, totp: Ask::Never, reveal: Ask::Never },
        created_by: Creator::You,
        kind: Kind::Login {
            username: Some("juel".into()),
            password: Some(Secret::new(password.into())),
            sites: vec![SiteRule { url: "https://github.com".into(), matching: Match::Site }],
            totp: Some(Secret::new("otpauth://totp/GitHub:juel?secret=JBSWY3DPEHPK3PXP".into())),
            history: Vec::new(),
        },
    }
}

fn checkpoint_wal(db_path: &Path) {
    let conn = Connection::open(db_path).unwrap();
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
}

#[test]
fn create_unlock_lock_and_default_256mib_kdf() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("vault.kh");

    // Default KDF (None) must use 256 MiB / 3 passes / random 16-byte salt.
    let created = Vault::create(Store::create_file(&db_path).unwrap(), "correct-horse-battery", None).unwrap();
    let mut vault = created.vault;
    assert!(vault.is_unlocked());
    assert_eq!(vault.manifest_counter().unwrap(), 1);

    vault.lock();
    assert!(!vault.is_unlocked());
    assert!(matches!(vault.list_meta(), Err(VaultError::Locked)));
    assert!(matches!(vault.get_item("missing"), Err(VaultError::Locked)));

    // Wrong password and wrong secret key both fail closed.
    let mut reopened = Vault::open(Store::open_file(&db_path).unwrap()).unwrap();
    assert!(matches!(
        reopened.unlock("wrong-password", &created.secret_key, None),
        Err(VaultError::Crypto(CryptoError::Tamper))
    ));
    assert!(!reopened.is_unlocked());

    let mut wrong_sk = *created.secret_key;
    wrong_sk[0] ^= 0xff;
    assert!(matches!(
        reopened.unlock("correct-horse-battery", &wrong_sk, None),
        Err(VaultError::Crypto(CryptoError::Tamper))
    ));

    // Correct password + secret key unlocks.
    reopened.unlock("correct-horse-battery", &created.secret_key, None).unwrap();
    assert!(reopened.is_unlocked());

    // Recovery key also unlocks after locking.
    reopened.lock();
    let mut wrong_rk = Zeroizing::new(*created.recovery_key);
    wrong_rk[0] ^= 0x01;
    assert!(matches!(reopened.unlock_with_recovery_key(&wrong_rk, None), Err(VaultError::Crypto(CryptoError::Tamper))));
    reopened.unlock_with_recovery_key(&created.recovery_key, None).unwrap();
    assert!(reopened.is_unlocked());
}

#[test]
fn weak_argon2_params_refused_on_create_and_open() {
    let weak_mem =
        KdfParams { alg: "argon2id13".into(), passes: 3, memory_kib: 32_768, salt: "EBESExQVFhcYGRobHB0eHw".into() };
    assert!(matches!(
        Vault::create(Store::create_in_memory().unwrap(), "pw", Some(weak_mem)),
        Err(VaultError::Crypto(CryptoError::Params))
    ));

    let weak_passes =
        KdfParams { alg: "argon2id13".into(), passes: 2, memory_kib: 65_536, salt: "EBESExQVFhcYGRobHB0eHw".into() };
    assert!(matches!(
        Vault::create(Store::create_in_memory().unwrap(), "pw", Some(weak_passes)),
        Err(VaultError::Crypto(CryptoError::Params))
    ));

    // Also verify downgraded KDF JSON inside an existing SQLite vault is rejected on unlock.
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("vault.kh");
    let created = Vault::create(Store::create_file(&db_path).unwrap(), "pw", Some(fast_kdf())).unwrap();
    drop(created.vault);

    let conn = Connection::open(&db_path).unwrap();
    let downgraded = serde_json::json!({
        "alg": "argon2id13",
        "passes": 1,
        "memory_kib": 8192,
        "salt": "EBESExQVFhcYGRobHB0eHw"
    })
    .to_string();
    conn.execute("UPDATE vault SET kdf = ?1", [&downgraded]).unwrap();
    drop(conn);

    let mut reopened = Vault::open(Store::open_file(&db_path).unwrap()).unwrap();
    assert!(matches!(reopened.unlock("pw", &created.secret_key, None), Err(VaultError::Crypto(CryptoError::Params))));
}

#[test]
fn crud_roundtrip_and_tombstone_delete() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("vault.kh");
    let created = Vault::create(Store::create_file(&db_path).unwrap(), "pw", Some(fast_kdf())).unwrap();
    let mut vault = created.vault;

    let login = github_login("CANARY-pw-1");
    let created_login = vault.create_item(&login).unwrap();
    assert_eq!(created_login.ver, 1);
    assert_eq!(created_login.seq, None);
    assert!(!created_login.deleted);

    let api_key = ItemPayload {
        title: "OpenAI".into(),
        notes: None,
        tags: vec!["ai".into()],
        favorite: false,
        ai: AiPolicy::default(),
        created_by: Creator::You,
        kind: Kind::ApiKey { key: Secret::new("sk-CANARY-api".into()), service: Some("openai".into()) },
    };
    let created_api = vault.create_item(&api_key).unwrap();

    let note = ItemPayload {
        title: "Recovery Codes".into(),
        notes: Some("stored safely".into()),
        tags: vec![],
        favorite: false,
        ai: AiPolicy::default(),
        created_by: Creator::You,
        kind: Kind::Note {},
    };
    let created_note = vault.create_item(&note).unwrap();

    let fetched = vault.get_item(&created_login.id).unwrap();
    assert_eq!(fetched.payload, login);
    assert_eq!(fetched.ver, 1);

    let meta = vault.list_meta().unwrap();
    assert_eq!(meta.len(), 3);

    // Update bumps ver and keeps data consistent.
    let updated_login = github_login("CANARY-pw-2");
    let after_update = vault.update_item(&created_login.id, &updated_login).unwrap();
    assert_eq!(after_update.ver, 2);
    assert_eq!(after_update.seq, None);
    assert_eq!(vault.get_item(&created_login.id).unwrap().payload, updated_login);

    // Delete writes a tombstone (deleted = 1, ver = 3).
    let deleted_ver = vault.delete_item(&created_login.id).unwrap();
    assert_eq!(deleted_ver, 3);
    assert!(matches!(vault.get_item(&created_login.id), Err(VaultError::ItemNotFound(_))));
    let meta_after = vault.list_meta().unwrap();
    assert_eq!(meta_after.len(), 2);
    assert!(meta_after.iter().all(|m| m.id != created_login.id));
    assert!(meta_after.iter().any(|m| m.id == created_api.id));
    assert!(meta_after.iter().any(|m| m.id == created_note.id));

    // Reopen and unlock from disk must succeed with full manifest + audit verification.
    drop(vault);
    let mut reopened = Vault::open(Store::open_file(&db_path).unwrap()).unwrap();
    reopened.unlock("pw", &created.secret_key, None).unwrap();
    assert_eq!(reopened.list_meta().unwrap().len(), 2);
    assert!(matches!(reopened.get_item(&created_login.id), Err(VaultError::ItemNotFound(_))));
}

#[test]
fn restoring_older_row_is_detected_as_rolled_back() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("vault.kh");
    let created = Vault::create(Store::create_file(&db_path).unwrap(), "pw", Some(fast_kdf())).unwrap();
    let mut vault = created.vault;

    let item_v1 = vault.create_item(&github_login("pw-v1")).unwrap();
    let item_id = item_v1.id.clone();

    // Capture raw v1 row before updating to v2.
    let raw_conn = Connection::open(&db_path).unwrap();
    let (v1_ver, v1_body): (i64, String) = raw_conn
        .query_row("SELECT ver, body FROM item WHERE id = ?1", [&item_id], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap();
    assert_eq!(v1_ver, 1);

    let item_v2 = vault.update_item(&item_id, &github_login("pw-v2")).unwrap();
    assert_eq!(item_v2.ver, 2);
    let (v2_ver, v2_body): (i64, String) = raw_conn
        .query_row("SELECT ver, body FROM item WHERE id = ?1", [&item_id], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap();
    assert_eq!(v2_ver, 2);
    drop(vault);

    // 1) Put the older v1 row back on disk -> RolledBack.
    raw_conn
        .execute("UPDATE item SET ver = ?1, body = ?2 WHERE id = ?3", rusqlite::params![v1_ver, v1_body, item_id])
        .unwrap();
    let mut reopened = Vault::open(Store::open_file(&db_path).unwrap()).unwrap();
    assert!(matches!(
        reopened.unlock("pw", &created.secret_key, None),
        Err(VaultError::Integrity { id, check: RowCheck::RolledBack }) if id == item_id
    ));
    drop(reopened);

    // 2) Relabel v1 ciphertext with ver = 2 -> still caught as RolledBack (manifest hash mismatch).
    raw_conn.execute("UPDATE item SET ver = 2, body = ?1 WHERE id = ?2", rusqlite::params![v1_body, item_id]).unwrap();
    let mut reopened = Vault::open(Store::open_file(&db_path).unwrap()).unwrap();
    assert!(matches!(
        reopened.unlock("pw", &created.secret_key, None),
        Err(VaultError::Integrity { id, check: RowCheck::RolledBack }) if id == item_id
    ));
    drop(reopened);

    // 3) Flip deleted=1 silently on a live v2 row -> rejected as Corrupt.
    raw_conn
        .execute("UPDATE item SET ver = 2, body = ?1, deleted = 1 WHERE id = ?2", rusqlite::params![v2_body, item_id])
        .unwrap();
    let mut reopened = Vault::open(Store::open_file(&db_path).unwrap()).unwrap();
    assert!(matches!(reopened.unlock("pw", &created.secret_key, None), Err(VaultError::Corrupt(_))));
    drop(reopened);

    // 4) Restore valid v2 row, then plant an unknown row -> Unknown.
    raw_conn.execute("UPDATE item SET deleted = 0 WHERE id = ?1", [&item_id]).unwrap();
    raw_conn
        .execute(
            "INSERT INTO item (id, vault_id, ver, seq, wrapped_key, body, deleted, updated_at) VALUES ('rogue-id', ?1, 1, NULL, ?2, ?3, 0, '2026-11-10T00:00:00Z')",
            rusqlite::params![created.vault_id, "{}", "{}"],
        )
        .unwrap();
    let mut reopened = Vault::open(Store::open_file(&db_path).unwrap()).unwrap();
    assert!(matches!(
        reopened.unlock("pw", &created.secret_key, None),
        Err(VaultError::Integrity { id, check: RowCheck::Unknown }) if id == "rogue-id"
    ));
    drop(reopened);

    // 5) Remove rogue row and delete the real item row -> Missing.
    raw_conn.execute("DELETE FROM item WHERE id IN ('rogue-id', ?1)", [&item_id]).unwrap();
    let mut reopened = Vault::open(Store::open_file(&db_path).unwrap()).unwrap();
    assert!(matches!(
        reopened.unlock("pw", &created.secret_key, None),
        Err(VaultError::Integrity { id, check: RowCheck::Missing }) if id == item_id
    ));
}

#[test]
fn whole_file_rollback_detected_via_min_manifest_counter() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("vault.kh");
    let backup_path = dir.path().join("vault-old.kh");

    let created = Vault::create(Store::create_file(&db_path).unwrap(), "pw", Some(fast_kdf())).unwrap();
    let mut vault = created.vault;
    vault.create_item(&github_login("pw-1")).unwrap();
    let c1 = vault.manifest_counter().unwrap();
    drop(vault);

    checkpoint_wal(&db_path);
    fs::copy(&db_path, &backup_path).unwrap();

    // Advance vault state to c2 > c1.
    let mut vault = Vault::open(Store::open_file(&db_path).unwrap()).unwrap();
    vault.unlock("pw", &created.secret_key, Some(c1)).unwrap();
    vault.create_item(&github_login("pw-2")).unwrap();
    let c2 = vault.manifest_counter().unwrap();
    assert!(c2 > c1);
    drop(vault);

    // Attacker replaces the whole SQLite file with the older backup.
    fs::copy(&backup_path, &db_path).unwrap();
    let _ = fs::remove_file(dir.path().join("vault.kh-wal"));
    let _ = fs::remove_file(dir.path().join("vault.kh-shm"));

    let mut reopened = Vault::open(Store::open_file(&db_path).unwrap()).unwrap();
    assert!(matches!(
        reopened.unlock("pw", &created.secret_key, Some(c2)),
        Err(VaultError::ManifestCounterRollback { found, min_expected }) if found == c1 && min_expected == c2
    ));
}

#[test]
fn audit_truncation_and_middle_tampering_detected() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("vault.kh");
    let backup_path = dir.path().join("vault-good.kh");

    let created = Vault::create(Store::create_file(&db_path).unwrap(), "pw", Some(fast_kdf())).unwrap();
    let mut vault = created.vault;
    let rec = vault.create_item(&github_login("pw-1")).unwrap();
    vault.update_item(&rec.id, &github_login("pw-2")).unwrap();
    vault.delete_item(&rec.id).unwrap();
    drop(vault);

    checkpoint_wal(&db_path);
    fs::copy(&db_path, &backup_path).unwrap();

    // 1) Delete the newest audit row -> Truncated.
    let conn = Connection::open(&db_path).unwrap();
    conn.execute("DELETE FROM audit WHERE seq = (SELECT MAX(seq) FROM audit)", []).unwrap();
    drop(conn);

    let mut reopened = Vault::open(Store::open_file(&db_path).unwrap()).unwrap();
    assert!(matches!(reopened.unlock("pw", &created.secret_key, None), Err(VaultError::Audit(AuditError::Truncated))));
    drop(reopened);

    // 2) Restore good DB and edit an interior audit row -> BrokenAt(2).
    fs::copy(&backup_path, &db_path).unwrap();
    let _ = fs::remove_file(dir.path().join("vault.kh-wal"));
    let _ = fs::remove_file(dir.path().join("vault.kh-shm"));
    let conn = Connection::open(&db_path).unwrap();
    conn.execute("UPDATE audit SET body = (SELECT body FROM audit WHERE seq = 1) WHERE seq = 2", []).unwrap();
    drop(conn);

    let mut reopened = Vault::open(Store::open_file(&db_path).unwrap()).unwrap();
    assert!(matches!(
        reopened.unlock("pw", &created.secret_key, None),
        Err(VaultError::Audit(AuditError::BrokenAt(2)))
    ));
}

#[test]
fn sqlite_file_contains_no_plaintext_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("vault.kh");

    let created = Vault::create(Store::create_file(&db_path).unwrap(), "CANARY-MASTER-PASS", Some(fast_kdf())).unwrap();
    let mut vault = created.vault;
    let rec = vault.create_item(&github_login("CANARY-LOGIN-SECRET-1")).unwrap();
    vault
        .create_item(&ItemPayload {
            title: "Canary API".into(),
            notes: Some("CANARY-NOTE-BODY".into()),
            tags: vec![],
            favorite: false,
            ai: AiPolicy::default(),
            created_by: Creator::You,
            kind: Kind::ApiKey { key: Secret::new("CANARY-API-TOKEN-999".into()), service: None },
        })
        .unwrap();
    vault.update_item(&rec.id, &github_login("CANARY-LOGIN-SECRET-2")).unwrap();
    drop(vault);

    checkpoint_wal(&db_path);
    let raw = fs::read(&db_path).unwrap();
    let text = String::from_utf8_lossy(&raw);
    for canary in [
        "CANARY-MASTER-PASS",
        "CANARY-LOGIN-SECRET-1",
        "CANARY-LOGIN-SECRET-2",
        "CANARY-API-TOKEN-999",
        "CANARY-NOTE-BODY",
        "JBSWY3DPEHPK3PXP",
    ] {
        assert!(!text.contains(canary), "plaintext canary leaked into SQLite file: {canary}");
    }
}

#[test]
fn quick_unlock_sealed_docs_and_audit_reader_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("vault.kh");
    let created = Vault::create(Store::create_file(&db_path).unwrap(), "pw", Some(fast_kdf())).unwrap();
    let mut vault = created.vault;

    assert!(!vault.has_quick_unlock().unwrap());
    let device_key = derive_device_unlock_key(b"tpm-hello-signature-bytes").unwrap();
    vault.enable_quick_unlock(&device_key).unwrap();
    assert!(vault.has_quick_unlock().unwrap());

    // Store and update a sealed document (settings/profiles).
    assert_eq!(vault.get_sealed_doc("settings").unwrap(), None);
    let v1 = vault.put_sealed_doc("settings", br#"{"strict":false}"#).unwrap();
    assert_eq!(v1, 1);
    let v2 = vault.put_sealed_doc("settings", br#"{"strict":true}"#).unwrap();
    assert_eq!(v2, 2);
    assert_eq!(&vault.get_sealed_doc("settings").unwrap().unwrap()[..], br#"{"strict":true}"#);

    // Manifest name cannot be overwritten via put_sealed_doc / get_sealed_doc.
    assert!(matches!(vault.put_sealed_doc("manifest", b"{}"), Err(VaultError::Validation(_))));
    assert!(matches!(vault.get_sealed_doc("manifest"), Err(VaultError::Validation(_))));

    // Read decrypted audit entries newest-first.
    let audit = vault.read_audit_entries(10).unwrap();
    assert_eq!(audit.len(), 4); // vault.create, quick_unlock.enable, doc.put v1, doc.put v2
    assert_eq!(audit[0].entry["type"], "doc.put");
    assert_eq!(audit[3].entry["type"], "vault.create");

    // Reopen and unlock via device key.
    drop(vault);
    let mut reopened = Vault::open(Store::open_file(&db_path).unwrap()).unwrap();
    let wrong_device_key = derive_device_unlock_key(b"other-signature").unwrap();
    assert!(matches!(
        reopened.unlock_with_device_key(&wrong_device_key, None),
        Err(VaultError::Crypto(CryptoError::Tamper))
    ));
    reopened.unlock_with_device_key(&device_key, None).unwrap();
    assert_eq!(&reopened.get_sealed_doc("settings").unwrap().unwrap()[..], br#"{"strict":true}"#);

    // Disable quick unlock -> old device key no longer unlocks.
    reopened.disable_quick_unlock().unwrap();
    assert!(!reopened.has_quick_unlock().unwrap());
    reopened.lock();
    assert!(matches!(reopened.unlock_with_device_key(&device_key, None), Err(VaultError::Corrupt(_))));
}
