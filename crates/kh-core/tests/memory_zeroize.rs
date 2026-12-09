use kh_core::item::{AiPolicy, Creator, ItemPayload, Kind, Match, Secret, SiteRule};
use kh_core::keys::{KdfParams, MIN_MEMORY_KIB, MIN_PASSES};
use kh_core::store::Store;
use kh_core::vault::{Vault, VaultError};
use zeroize::Zeroizing;

const MASK_BYTE: u8 = 0x5A;

fn build_canary_masked(tag: u8) -> [u8; 48] {
    let mut masked = [0u8; 48];
    for (idx, slot) in masked.iter_mut().enumerate() {
        let ch = b'A' + (((idx as u8).wrapping_mul(7).wrapping_add(tag)) % 26);
        *slot = ch ^ MASK_BYTE;
    }
    masked
}

fn unmask_into_zeroizing(masked: &[u8; 48]) -> Zeroizing<String> {
    let mut bytes = Zeroizing::new(vec![0u8; masked.len()]);
    for (dst, &m) in bytes.iter_mut().zip(masked.iter()) {
        *dst = m ^ MASK_BYTE;
    }
    let text = String::from_utf8(bytes.to_vec()).expect("ASCII canary");
    Zeroizing::new(text)
}

#[inline(never)]
fn create_populate_and_lock(master_masked: &[u8; 48], item_masked: &[u8; 48]) {
    let master_pw = unmask_into_zeroizing(master_masked);
    let item_pw = unmask_into_zeroizing(item_masked);

    let mut params = KdfParams::default_new();
    params.memory_kib = MIN_MEMORY_KIB;
    params.passes = MIN_PASSES;

    let store = Store::create_in_memory().expect("in-memory sqlite store");
    let mut created = Vault::create(store, &master_pw, Some(params)).expect("create vault");

    let payload = ItemPayload {
        title: "Canary Memory Item".into(),
        notes: None,
        tags: vec![],
        favorite: false,
        ai: AiPolicy::default(),
        created_by: Creator::You,
        kind: Kind::Login {
            username: Some("canary@example.com".into()),
            password: Some(Secret::new(item_pw.to_string())),
            sites: vec![SiteRule { url: "https://canary.example.com".into(), matching: Match::Site }],
            totp: None,
            history: vec![],
        },
    };
    let created_rec = created.vault.create_item(&payload).expect("add canary item");
    let item_id = created_rec.id.clone();
    drop(created_rec);
    drop(payload);

    assert!(created.vault.is_unlocked());
    {
        let rec = created.vault.get_item(&item_id).expect("read unlocked item");
        match &rec.payload.kind {
            Kind::Login { password: Some(pw), .. } => assert_eq!(pw.expose(), item_pw.as_str()),
            _ => panic!("expected login item"),
        }
    }

    drop(item_pw);
    drop(master_pw);
    created.vault.lock();
    assert!(!created.vault.is_unlocked());
    assert!(matches!(created.vault.get_item(&item_id), Err(VaultError::Locked)));
    assert!(matches!(created.vault.list_meta(), Err(VaultError::Locked)));
}

#[cfg(target_os = "linux")]
fn assert_no_canary_in_process_heap(masked: &[u8; 48], label: &str) {
    use std::fs::File;
    use std::io::{Read, Seek, SeekFrom};

    let maps = std::fs::read_to_string("/proc/self/maps").expect("read /proc/self/maps");
    let Ok(mut mem) = File::open("/proc/self/mem") else {
        // Environments with ptrace/YAMA restrictions may disallow self mem reads cleanly.
        return;
    };

    let needle_len = masked.len();
    let mut buf = vec![0u8; 1024 * 1024];

    for line in maps.lines() {
        let mut parts = line.split_whitespace();
        let Some(range) = parts.next() else { continue };
        let Some(perms) = parts.next() else { continue };
        let _offset = parts.next();
        let _dev = parts.next();
        let Some(inode) = parts.next() else { continue };
        let path = parts.collect::<Vec<_>>().join(" ");

        // Scan writable private anonymous heap/allocator regions (skipping stack & file-backed mappings).
        if !perms.starts_with("rw-p") || inode != "0" || (!path.is_empty() && path != "[heap]") {
            continue;
        }
        let Some((start_hex, end_hex)) = range.split_once('-') else { continue };
        let Ok(start) = u64::from_str_radix(start_hex, 16) else { continue };
        let Ok(end) = u64::from_str_radix(end_hex, 16) else { continue };
        if end <= start || end - start > 64 * 1024 * 1024 {
            continue;
        }

        let mut cursor = start;
        let mut overlap = [0u8; 47];
        let mut overlap_len = 0usize;

        while cursor < end {
            let to_read = ((end - cursor) as usize).min(buf.len());
            if mem.seek(SeekFrom::Start(cursor)).is_err() {
                break;
            }
            let Ok(n) = mem.read(&mut buf[..to_read]) else {
                break;
            };
            if n == 0 {
                break;
            }

            // Search overlap + fresh slice without materializing the unmasked canary anywhere.
            let total = overlap_len + n;
            if total >= needle_len {
                for pos in 0..=(total - needle_len) {
                    let mut matched = true;
                    for (k, &m) in masked.iter().enumerate() {
                        let idx = pos + k;
                        let b = if idx < overlap_len { overlap[idx] } else { buf[idx - overlap_len] };
                        if b != (m ^ MASK_BYTE) {
                            matched = false;
                            break;
                        }
                    }
                    assert!(!matched, "{label} canary remained in writable heap region {range} after vault.lock()");
                }
            }

            let keep = total.min(overlap.len());
            for j in 0..keep {
                let src_idx = total - keep + j;
                overlap[j] = if src_idx < overlap_len { overlap[src_idx] } else { buf[src_idx - overlap_len] };
            }
            overlap_len = keep;
            cursor += n as u64;
        }
    }
}

#[test]
fn secrets_and_master_password_zeroized_after_vault_lock() {
    let master_masked = build_canary_masked(11);
    let item_masked = build_canary_masked(29);

    create_populate_and_lock(&master_masked, &item_masked);

    #[cfg(target_os = "linux")]
    {
        assert_no_canary_in_process_heap(&master_masked, "master_password");
        assert_no_canary_in_process_heap(&item_masked, "item_password");
    }
}
