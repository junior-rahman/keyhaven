use kh_core::approvals::{ApprovalRequest, Limits, Presence, Prompt};
use kh_core::item::{AiPolicy, Creator, ItemPayload, Kind, Match, Secret, SiteRule};
use kh_core::keys::KdfParams;
use kh_core::policy::Settings;
use kh_core::store::Store;
use kh_core::vault::Vault;
use kh_ipc::peer::PeerAllowlist;
use kh_ipc::profiles::{ProfileKind, Scopes, create_extension_pairing_challenge, write_profile_token_file};
use kh_ipc::protocol::MAX_FRAME_BYTES;
use kh_ipc::runtime::{CoreRuntime, NoopFillDispatcher};
use kh_ipc::server::{IpcEndpoint, IpcServer};
use kh_native_host::{
    NativeHostConfig, read_native_message, render_native_host_manifest, run_native_host, write_native_message,
};
use serde_json::{Value, json};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::AsyncWriteExt;

struct ScriptedPrompt(Arc<AtomicBool>);
impl Prompt for ScriptedPrompt {
    async fn ask(&self, _req: &ApprovalRequest) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

struct ScriptedPresence(Arc<AtomicBool>);
impl Presence for ScriptedPresence {
    async fn verify(&self, _message: &str) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

fn fast_kdf() -> KdfParams {
    KdfParams { alg: "argon2id13".into(), passes: 3, memory_kib: 65_536, salt: "EBESExQVFhcYGRobHB0eHw".into() }
}

fn test_endpoint(dir: &Path, name: &str) -> IpcEndpoint {
    #[cfg(unix)]
    {
        IpcEndpoint::unix(dir.join(format!("{name}.sock")))
    }
    #[cfg(windows)]
    {
        let _ = dir;
        IpcEndpoint::named_pipe(format!(r"\\.\pipe\keyhaven-nh-{name}-{}", std::process::id()))
    }
}

#[tokio::test]
async fn native_host_pairing_psl_lookalike_ip_and_strict_mode_e2e() {
    let prompt_flag = Arc::new(AtomicBool::new(false));
    let hello_flag = Arc::new(AtomicBool::new(false));
    let created = Vault::create(Store::create_in_memory().unwrap(), "master-pw", Some(fast_kdf())).unwrap();
    let rt = Arc::new(CoreRuntime::with_vault(
        created.vault,
        ScriptedPrompt(prompt_flag.clone()),
        ScriptedPresence(hello_flag.clone()),
        Limits { max_pending: 3, per_window: 10, window: Duration::from_secs(600), ttl: Duration::from_secs(45) },
        Arc::new(NoopFillDispatcher),
    ));

    let ext_profile = rt
        .owner_create_profile(
            "browser-extension",
            ProfileKind::Extension,
            Scopes { read: true, write: true, fill: true, reveal: true },
        )
        .unwrap();

    let gh_id = rt
        .owner_create_item(&ItemPayload {
            title: "GitHub".into(),
            notes: None,
            tags: vec![],
            favorite: false,
            ai: AiPolicy::default(),
            created_by: Creator::You,
            kind: Kind::Login {
                username: Some("juel-gh".into()),
                password: Some(Secret::new("PW-GITHUB-1".into())),
                sites: vec![SiteRule { url: "https://github.com".into(), matching: Match::Site }],
                totp: None,
                history: Vec::new(),
            },
        })
        .unwrap()
        .id;

    let alice_id = rt
        .owner_create_item(&ItemPayload {
            title: "Alice Pages".into(),
            notes: None,
            tags: vec![],
            favorite: false,
            ai: AiPolicy::default(),
            created_by: Creator::You,
            kind: Kind::Login {
                username: Some("alice".into()),
                password: Some(Secret::new("PW-ALICE-PAGES".into())),
                sites: vec![SiteRule { url: "https://alice.github.io".into(), matching: Match::Site }],
                totp: None,
                history: Vec::new(),
            },
        })
        .unwrap()
        .id;

    let lan_id = rt
        .owner_create_item(&ItemPayload {
            title: "LAN Router".into(),
            notes: None,
            tags: vec![],
            favorite: false,
            ai: AiPolicy::default(),
            created_by: Creator::You,
            kind: Kind::Login {
                username: Some("admin".into()),
                password: Some(Secret::new("PW-LAN-8080".into())),
                sites: vec![SiteRule { url: "https://192.168.1.50:8080".into(), matching: Match::Exact }],
                totp: None,
                history: Vec::new(),
            },
        })
        .unwrap()
        .id;

    let dir = tempfile::tempdir().unwrap();
    let clients_dir = dir.path().join("clients");
    write_profile_token_file(&clients_dir, "browser-extension", &ext_profile.token_b64).unwrap();
    let challenge =
        create_extension_pairing_challenge(&clients_dir, "browser-extension", Duration::from_secs(120)).unwrap();

    let endpoint = test_endpoint(dir.path(), "e2e");
    let allowlist = PeerAllowlist::for_single_exe_all_kinds(std::env::current_exe().unwrap());
    let server = IpcServer::bind(endpoint.clone(), allowlist, rt.clone()).unwrap();
    let srv_handle = tokio::spawn(server.serve());

    let (ext_side, host_side) = tokio::io::duplex(256 * 1024);
    let (host_read, host_write) = tokio::io::split(host_side);
    let (mut ext_read, mut ext_write) = tokio::io::split(ext_side);

    let cfg = NativeHostConfig {
        profile: "browser-extension".into(),
        clients_dir: clients_dir.clone(),
        endpoint: endpoint.clone(),
    };
    let host_task = tokio::spawn(run_native_host(host_read, host_write, cfg));

    async fn call(
        w: &mut tokio::io::WriteHalf<tokio::io::DuplexStream>,
        r: &mut tokio::io::ReadHalf<tokio::io::DuplexStream>,
        v: Value,
    ) -> Value {
        write_native_message(w, &v).await.unwrap();
        read_native_message(r).await.unwrap().expect("expected response")
    }

    // 1. Unpaired fill must be rejected.
    let unpaired = call(
        &mut ext_write,
        &mut ext_read,
        json!({ "id": 1, "command": "fill", "itemId": gh_id, "tabId": 7, "origin": "https://github.com" }),
    )
    .await;
    assert_eq!(unpaired["ok"], false);

    // 2. Wrong pairing code fails; valid one-time code pairs; replay fails.
    let wrong_pair =
        call(&mut ext_write, &mut ext_read, json!({ "id": 2, "command": "pair", "code": "BAD0-CODE" })).await;
    assert_eq!(wrong_pair["ok"], false);

    let good_pair =
        call(&mut ext_write, &mut ext_read, json!({ "id": 3, "command": "pair", "code": challenge.code.as_str() }))
            .await;
    assert_eq!(good_pair["ok"], true);
    let session = good_pair["sessionToken"].as_str().unwrap().to_string();

    let replay_pair =
        call(&mut ext_write, &mut ext_read, json!({ "id": 4, "command": "pair", "code": challenge.code.as_str() }))
            .await;
    assert_eq!(replay_pair["ok"], false);

    // 3. Search returns metadata only for matching site without any password.
    let search_gh = call(
        &mut ext_write,
        &mut ext_read,
        json!({ "id": 5, "command": "search", "sessionToken": session, "origin": "https://github.com" }),
    )
    .await;
    assert_eq!(search_gh["ok"], true);
    assert_eq!(search_gh["items"].as_array().unwrap().len(), 1);
    assert!(!search_gh.to_string().contains("PW-GITHUB-1"));

    // 4. Standard mode fills matching GitHub tab.
    let fill_gh = call(
        &mut ext_write,
        &mut ext_read,
        json!({
            "id": 6,
            "command": "fill",
            "sessionToken": session,
            "itemId": gh_id,
            "tabId": 42,
            "origin": "https://github.com"
        }),
    )
    .await;
    assert_eq!(fill_gh["status"], "filled");
    assert_eq!(fill_gh["tabId"], 42);
    assert_eq!(fill_gh["origin"], "https://github.com");
    assert_eq!(fill_gh["username"], "juel-gh");
    assert_eq!(fill_gh["password"], "PW-GITHUB-1");

    // 5. Look-alike domains are refused with zero secret leak.
    for lookalike in ["https://g1thub.com", "https://github.com.evil.example", "https://mygithub.com"] {
        let resp = call(
            &mut ext_write,
            &mut ext_read,
            json!({
                "id": 7,
                "command": "fill",
                "sessionToken": session,
                "itemId": gh_id,
                "tabId": 42,
                "origin": lookalike
            }),
        )
        .await;
        assert_eq!(resp["status"], "no_matching_tab", "must refuse lookalike {lookalike}");
        assert!(resp.get("password").is_none());
        assert!(!resp.to_string().contains("PW-GITHUB-1"));
    }

    // 6. PSL private suffix: alice.github.io fills alice.github.io, refuses mallory.github.io.
    let fill_alice = call(
        &mut ext_write,
        &mut ext_read,
        json!({
            "id": 8,
            "command": "fill",
            "sessionToken": session,
            "itemId": alice_id,
            "tabId": 9,
            "origin": "https://alice.github.io"
        }),
    )
    .await;
    assert_eq!(fill_alice["status"], "filled");
    assert_eq!(fill_alice["password"], "PW-ALICE-PAGES");

    let fill_mallory = call(
        &mut ext_write,
        &mut ext_read,
        json!({
            "id": 9,
            "command": "fill",
            "sessionToken": session,
            "itemId": alice_id,
            "tabId": 9,
            "origin": "https://mallory.github.io"
        }),
    )
    .await;
    assert_eq!(fill_mallory["status"], "no_matching_tab");
    assert!(!fill_mallory.to_string().contains("PW-ALICE-PAGES"));

    // 7. IP-address exact match works for exact HTTPS IP+port, refuses different IP, port, or HTTP downgrade.
    let fill_ip = call(
        &mut ext_write,
        &mut ext_read,
        json!({
            "id": 10,
            "command": "fill",
            "sessionToken": session,
            "itemId": lan_id,
            "tabId": 15,
            "origin": "https://192.168.1.50:8080"
        }),
    )
    .await;
    assert_eq!(fill_ip["status"], "filled");
    assert_eq!(fill_ip["password"], "PW-LAN-8080");

    for wrong_ip in ["https://192.168.1.51:8080", "https://192.168.1.50:9090", "http://192.168.1.50:8080"] {
        let resp = call(
            &mut ext_write,
            &mut ext_read,
            json!({
                "id": 11,
                "command": "fill",
                "sessionToken": session,
                "itemId": lan_id,
                "tabId": 15,
                "origin": wrong_ip
            }),
        )
        .await;
        assert_eq!(resp["status"], "no_matching_tab", "must refuse {wrong_ip}");
        assert!(!resp.to_string().contains("PW-LAN-8080"));
    }

    // 8. Strict mode forces Hold + Hello presence gate on extension fills.
    rt.owner_update_settings(Settings { locked: false, strict: true, ai_enabled: true, ai_reveal_enabled: false }, 900)
        .unwrap();
    let strict_denied = call(
        &mut ext_write,
        &mut ext_read,
        json!({
            "id": 12,
            "command": "fill",
            "sessionToken": session,
            "itemId": gh_id,
            "tabId": 42,
            "origin": "https://github.com"
        }),
    )
    .await;
    assert_eq!(strict_denied["status"], "denied");
    assert!(!strict_denied.to_string().contains("PW-GITHUB-1"));

    prompt_flag.store(true, Ordering::SeqCst);
    hello_flag.store(true, Ordering::SeqCst);
    let strict_ok = call(
        &mut ext_write,
        &mut ext_read,
        json!({
            "id": 13,
            "command": "fill",
            "sessionToken": session,
            "itemId": gh_id,
            "tabId": 42,
            "origin": "https://github.com"
        }),
    )
    .await;
    assert_eq!(strict_ok["status"], "filled");
    assert_eq!(strict_ok["password"], "PW-GITHUB-1");

    // 9. save_login creates an item with ai.visible = false.
    let saved = call(
        &mut ext_write,
        &mut ext_read,
        json!({
            "id": 14,
            "command": "save_login",
            "sessionToken": session,
            "origin": "https://example.org",
            "title": "Example",
            "username": "juel",
            "password": "PW-NEW-LOGIN"
        }),
    )
    .await;
    assert_eq!(saved["ok"], true);
    assert_eq!(saved["status"], "created");
    let created_id = saved["itemId"].as_str().unwrap();
    let rec = rt.owner_get_item(created_id).unwrap();
    assert!(!rec.payload.ai.visible);

    drop(ext_write);
    drop(ext_read);
    let _ = host_task.await;
    srv_handle.abort();
}

#[tokio::test]
async fn native_framing_rejects_oversized_frames_and_manifest_validates_extension_id() {
    let (mut w, mut r) = tokio::io::duplex(4096);
    let bad_len: u32 = (MAX_FRAME_BYTES as u32) + 1;
    w.write_all(&bad_len.to_le_bytes()).await.unwrap();
    let err = read_native_message(&mut r).await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

    assert!(render_native_host_manifest(r"C:\Program Files\Keyhaven\kh-native-host.exe", "*").is_err());
    assert!(render_native_host_manifest(r"C:\Program Files\Keyhaven\kh-native-host.exe", "bad-id").is_err());
    let manifest_json = render_native_host_manifest(
        r"C:\Program Files\Keyhaven\kh-native-host.exe",
        "abcdefghijklmnopabcdefghijklmnop",
    )
    .unwrap();
    assert!(manifest_json.contains("chrome-extension://abcdefghijklmnopabcdefghijklmnop/"));
}
