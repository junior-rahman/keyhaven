#![cfg(unix)]

use kh_core::approvals::{ApprovalRequest, Limits, Presence, Prompt};
use kh_core::item::{AiPolicy, Creator, ItemPayload, Kind, Match, Secret, SiteRule};
use kh_core::keys::KdfParams;
use kh_core::store::Store;
use kh_core::vault::Vault;
use kh_ipc::peer::PeerAllowlist;
use kh_ipc::profiles::{ProfileKind, Scopes, write_profile_token_file};
use kh_ipc::runtime::{CoreRuntime, NoopFillDispatcher};
use kh_ipc::server::{IpcEndpoint, IpcServer};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

struct FlagPrompt(Arc<AtomicBool>);
impl Prompt for FlagPrompt {
    async fn ask(&self, _req: &ApprovalRequest) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

struct FlagPresence(Arc<AtomicBool>);
impl Presence for FlagPresence {
    async fn verify(&self, _message: &str) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

fn fast_kdf() -> KdfParams {
    KdfParams { alg: "argon2id13".into(), passes: 3, memory_kib: 65_536, salt: "EBESExQVFhcYGRobHB0eHw".into() }
}

#[tokio::test]
async fn cli_commands_roundtrip_and_profile_mutation_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("kh-cli.sock");
    let clients_dir = dir.path().join("clients");

    let approved = Arc::new(AtomicBool::new(true));
    let created = Vault::create(Store::create_in_memory().unwrap(), "pw", Some(fast_kdf())).unwrap();
    let rt = Arc::new(CoreRuntime::with_vault(
        created.vault,
        FlagPrompt(approved.clone()),
        FlagPresence(approved.clone()),
        Limits::default(),
        Arc::new(NoopFillDispatcher),
    ));

    let cli_profile = rt
        .owner_create_profile("kh-cli", ProfileKind::Cli, Scopes { read: true, write: false, fill: true, reveal: true })
        .unwrap();
    write_profile_token_file(&clients_dir, "kh-cli", &cli_profile.token_b64).unwrap();

    let item = rt
        .owner_create_item(&ItemPayload {
            title: "GitHub CLI Test".into(),
            notes: None,
            tags: vec!["dev".into()],
            favorite: false,
            ai: AiPolicy::default(),
            created_by: Creator::You,
            kind: Kind::Login {
                username: Some("juel".into()),
                password: Some(Secret::new("CANARY-CLI-PW".into())),
                sites: vec![SiteRule { url: "https://github.com".into(), matching: Match::Site }],
                totp: None,
                history: Vec::new(),
            },
        })
        .unwrap();

    let exe = std::env::current_exe().unwrap();
    let server =
        IpcServer::bind(IpcEndpoint::unix(sock.clone()), PeerAllowlist::for_single_exe_all_kinds(exe), rt).unwrap();
    let handle = tokio::spawn(server.serve());

    let sock_str = sock.to_string_lossy().to_string();

    // 1) status
    let mut out = Vec::new();
    kh_cli::run_with_args(&["--endpoint".into(), sock_str.clone(), "status".into()], Some(&clients_dir), &mut out)
        .await
        .unwrap();
    let status_json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(status_json["locked"], false);

    // 2) search (no secrets!)
    let mut out = Vec::new();
    kh_cli::run_with_args(
        &["--endpoint".into(), sock_str.clone(), "search".into(), "github".into()],
        Some(&clients_dir),
        &mut out,
    )
    .await
    .unwrap();
    let search_str = String::from_utf8(out).unwrap();
    assert!(search_str.contains(&item.id));
    assert!(!search_str.contains("CANARY-CLI-PW"));

    // 3) generate
    let mut out = Vec::new();
    kh_cli::run_with_args(
        &["--endpoint".into(), sock_str.clone(), "generate".into(), "--length".into(), "20".into()],
        Some(&clients_dir),
        &mut out,
    )
    .await
    .unwrap();
    assert_eq!(String::from_utf8(out).unwrap().trim().len(), 20);

    // 4) get (approved -> prints secret; denied -> errors without printing)
    let mut out = Vec::new();
    kh_cli::run_with_args(
        &["--endpoint".into(), sock_str.clone(), "get".into(), item.id.clone()],
        Some(&clients_dir),
        &mut out,
    )
    .await
    .unwrap();
    assert_eq!(String::from_utf8(out).unwrap().trim(), "CANARY-CLI-PW");

    approved.store(false, Ordering::SeqCst);
    let mut out = Vec::new();
    let denied_err = kh_cli::run_with_args(
        &["--endpoint".into(), sock_str.clone(), "get".into(), item.id.clone()],
        Some(&clients_dir),
        &mut out,
    )
    .await
    .unwrap_err();
    assert!(denied_err.contains("denied"));
    assert!(out.is_empty());

    // 5) profile add/remove/list never touches pipe
    let mut out = Vec::new();
    let prof_err = kh_cli::run_with_args(
        &["--endpoint".into(), sock_str, "profile".into(), "add".into()],
        Some(&clients_dir),
        &mut out,
    )
    .await
    .unwrap_err();
    assert!(prof_err.contains("desktop app"));

    tokio::time::sleep(Duration::from_millis(10)).await;
    handle.abort();
}
