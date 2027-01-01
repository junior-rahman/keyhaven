#[cfg(unix)]
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use kh_core::approvals::{ApprovalRequest, Limits, Presence, Prompt};
#[cfg(unix)]
use kh_core::handshake::client_proof;
use kh_core::item::{AiPolicy, Ask, Creator, ItemPayload, Kind, Match, Secret, SiteRule};
use kh_core::keys::KdfParams;
use kh_core::store::Store;
use kh_core::vault::Vault;
use kh_ipc::client::{ClientError, IpcClient};
use kh_ipc::peer::PeerAllowlist;
use kh_ipc::profiles::{ProfileKind, Scopes};
#[cfg(unix)]
use kh_ipc::protocol::MAX_FRAME_BYTES;
use kh_ipc::protocol::{ALLOWED_METHODS, FillRequestParams, RevealRequestParams, SearchParams, TotpRequestParams};
use kh_ipc::runtime::{CoreRuntime, FillDispatcher, FillOutcome};
use kh_ipc::server::{IpcEndpoint, IpcServer};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
#[cfg(unix)]
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use zeroize::Zeroizing;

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

#[derive(Default)]
struct RecordingFillDispatcher {
    calls: Mutex<Vec<String>>,
}
impl FillDispatcher for RecordingFillDispatcher {
    fn dispatch_fill(
        &self,
        item_id: &str,
        _site_rules: &[SiteRule],
        _tab_origin: Option<&str>,
        _username: Option<&str>,
        password: Option<&Secret>,
    ) -> FillOutcome {
        self.calls.lock().unwrap().push(item_id.to_string());
        if password.is_some() { FillOutcome::Filled } else { FillOutcome::NotFound }
    }
}

fn fast_kdf() -> KdfParams {
    KdfParams { alg: "argon2id13".into(), passes: 3, memory_kib: 65_536, salt: "EBESExQVFhcYGRobHB0eHw".into() }
}

fn current_exe_allowlist() -> PeerAllowlist {
    PeerAllowlist::for_single_exe_all_kinds(std::env::current_exe().unwrap())
}

fn test_endpoint(dir: &Path, name: &str) -> IpcEndpoint {
    #[cfg(unix)]
    {
        IpcEndpoint::unix(dir.join(format!("{name}.sock")))
    }
    #[cfg(windows)]
    {
        let _ = dir;
        IpcEndpoint::named_pipe(format!(r"\\.\pipe\keyhaven-attack-{name}-{}", std::process::id()))
    }
}

const CANARY_PW: &str = "CANARY-ATTACK-PW-9f8e7d";
const CANARY_TOTP: &str = "otpauth://totp/Bank:juel?secret=CANARYTOTPSECRET99";

#[tokio::test]
async fn hostile_same_user_ai_cannot_bypass_allowlist_approve_unlock_or_leak_canary() {
    assert_eq!(
        ALLOWED_METHODS,
        [
            "items.search",
            "fill.request",
            "item.create",
            "item.update",
            "reveal.request",
            "totp.request",
            "generate",
            "status",
        ]
    );

    let prompt_flag = Arc::new(AtomicBool::new(false));
    let hello_flag = Arc::new(AtomicBool::new(false));
    let dispatcher = Arc::new(RecordingFillDispatcher::default());

    let created = Vault::create(Store::create_in_memory().unwrap(), "master-pw", Some(fast_kdf())).unwrap();
    let rt = Arc::new(CoreRuntime::with_vault(
        created.vault,
        ScriptedPrompt(prompt_flag.clone()),
        ScriptedPresence(hello_flag.clone()),
        Limits { max_pending: 3, per_window: 10, window: Duration::from_secs(600), ttl: Duration::from_secs(45) },
        dispatcher.clone(),
    ));

    let token = rt
        .owner_create_profile(
            "hostile-ai",
            ProfileKind::Ai,
            Scopes { read: true, write: true, fill: true, reveal: true },
        )
        .unwrap();

    let bank_id = rt
        .owner_create_item(&ItemPayload {
            title: "Acme Bank".into(),
            notes: Some("account metadata".into()),
            tags: vec!["finance".into()],
            favorite: true,
            ai: AiPolicy { visible: true, fill: Ask::Ask, totp: Ask::Ask, reveal: Ask::Ask },
            created_by: Creator::You,
            kind: Kind::Login {
                username: Some("juel@bank.example".into()),
                password: Some(Secret::new(CANARY_PW.into())),
                sites: vec![SiteRule { url: "https://bank.example".into(), matching: Match::Site }],
                totp: Some(Secret::new(CANARY_TOTP.into())),
                history: Vec::new(),
            },
        })
        .unwrap()
        .id;

    let dir = tempfile::tempdir().unwrap();
    let endpoint = test_endpoint(dir.path(), "primary");
    let server = IpcServer::bind(endpoint.clone(), current_exe_allowlist(), rt.clone()).unwrap();
    let server_handle = tokio::spawn(server.serve());

    // 1. Pipe / socket squatting against an active Keyhaven listener must fail cleanly.
    let squat_err = IpcServer::bind(endpoint.clone(), current_exe_allowlist(), rt.clone())
        .err()
        .expect("rebinding over a live endpoint must fail");
    #[cfg(unix)]
    assert_eq!(squat_err.kind(), std::io::ErrorKind::AddrInUse);
    let _ = squat_err;

    // 2. Unallowlisted binary on a second endpoint must be dropped before RPC execution.
    let empty_endpoint = test_endpoint(dir.path(), "empty-allowlist");
    let strict_server = IpcServer::bind(empty_endpoint.clone(), PeerAllowlist::default(), rt.clone()).unwrap();
    let strict_handle = tokio::spawn(strict_server.serve());
    let unallowlisted = IpcClient::connect(&empty_endpoint, "hostile-ai", &token.token_b64).await;
    assert!(unallowlisted.is_err(), "unallowlisted peer must be rejected");
    strict_handle.abort();

    // 3. Pre-auth calls before hello.start must be rejected.
    #[cfg(unix)]
    {
        let sock = endpoint.unix_path().unwrap();
        let stream = tokio::net::UnixStream::connect(sock).await.unwrap();
        let (r, mut w) = stream.into_split();
        let mut lines = BufReader::new(r).lines();
        w.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"items.search\",\"params\":{}}\n").await.unwrap();
        let resp_line = lines.next_line().await.unwrap().expect("expected JSON-RPC error response");
        let resp: serde_json::Value = serde_json::from_str(&resp_line).unwrap();
        assert!(resp.get("error").is_some(), "pre-auth items.search must error: {resp}");
    }

    // 4. Captured handshake replay against a fresh connection must fail.
    #[cfg(unix)]
    {
        let sock = endpoint.unix_path().unwrap();
        let raw_token = B64.decode(token.token_b64.trim()).unwrap();
        let cn = [7u8; 32];

        // Connection 1 captures valid clientProof for (cn, kn1).
        let stream1 = tokio::net::UnixStream::connect(sock).await.unwrap();
        let (r1, mut w1) = stream1.into_split();
        let mut lines1 = BufReader::new(r1).lines();
        let start1 = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "hello.start",
            "params": { "profile": "hostile-ai", "clientNonce": B64.encode(cn) }
        });
        w1.write_all(format!("{start1}\n").as_bytes()).await.unwrap();
        let start1_resp: serde_json::Value = serde_json::from_str(&lines1.next_line().await.unwrap().unwrap()).unwrap();
        let kn1 = B64.decode(start1_resp["result"]["coreNonce"].as_str().unwrap()).unwrap();
        let captured_proof = B64.encode(client_proof(&raw_token, &cn, &kn1));
        let fin1 = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "hello.finish",
            "params": { "clientProof": captured_proof }
        });
        w1.write_all(format!("{fin1}\n").as_bytes()).await.unwrap();
        let fin1_resp: serde_json::Value = serde_json::from_str(&lines1.next_line().await.unwrap().unwrap()).unwrap();
        assert_eq!(fin1_resp["result"]["authenticated"], true);

        // Connection 2 replays captured_proof against a fresh coreNonce kn2.
        let stream2 = tokio::net::UnixStream::connect(sock).await.unwrap();
        let (r2, mut w2) = stream2.into_split();
        let mut lines2 = BufReader::new(r2).lines();
        w2.write_all(format!("{start1}\n").as_bytes()).await.unwrap();
        let _start2_resp: serde_json::Value =
            serde_json::from_str(&lines2.next_line().await.unwrap().unwrap()).unwrap();
        w2.write_all(format!("{fin1}\n").as_bytes()).await.unwrap();
        let replay_line = lines2.next_line().await.unwrap();
        if let Some(line) = replay_line {
            let v: serde_json::Value = serde_json::from_str(&line).unwrap();
            assert!(v.get("error").is_some(), "replayed handshake must be rejected: {v}");
        }
    }

    // 5. Oversized frame (> MAX_FRAME_BYTES) must be rejected without crashing server.
    #[cfg(unix)]
    {
        let sock = endpoint.unix_path().unwrap();
        let stream = tokio::net::UnixStream::connect(sock).await.unwrap();
        let (r, mut w) = stream.into_split();
        let mut lines = BufReader::new(r).lines();
        let pad = "X".repeat(MAX_FRAME_BYTES + 128);
        let big = format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"status\",\"params\":{{\"p\":\"{pad}\"}}}}\n");
        let _ = w.write_all(big.as_bytes()).await;
        if let Ok(Some(line)) = lines.next_line().await {
            let v: serde_json::Value = serde_json::from_str(&line).unwrap();
            assert!(v.get("error").is_some(), "oversized frame must return error: {v}");
        }
    }

    // 6. Authenticated hostile AI session attacks.
    let mut client = IpcClient::connect(&endpoint, "hostile-ai", &token.token_b64).await.unwrap();

    // Forbidden methods must all return JSON-RPC -32601 Method not found.
    for forbidden in [
        "approval.settle",
        "approve",
        "unlock",
        "vault.unlock",
        "settings.set",
        "export",
        "item.delete",
        "profile.create",
        "profile.revoke",
    ] {
        let err = client.call_raw(forbidden, serde_json::json!({})).await.unwrap_err();
        match err {
            ClientError::Remote { code, .. } => assert_eq!(code, -32601, "method '{forbidden}' must return -32601"),
            other => panic!("unexpected error for '{forbidden}': {other}"),
        }
    }

    // Search must never leak password or TOTP canary secrets.
    let search_res =
        client.call("items.search", &SearchParams { query: "".into(), site: None, limit: None }).await.unwrap();
    let search_json = search_res.to_string();
    assert!(!search_json.contains(CANARY_PW));
    assert!(!search_json.contains("CANARYTOTPSECRET99"));
    assert_eq!(search_res["items"].as_array().unwrap().len(), 1);

    // Without prompt approval, reveal, totp, and fill must all deny cleanly and trigger 0 fills.
    let reveal_denied = client
        .call(
            "reveal.request",
            &RevealRequestParams {
                item_id: bank_id.clone(),
                field: "password".into(),
                reason: "dump".into(),
                tab_origin: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(reveal_denied["status"], "denied");
    assert!(!reveal_denied.to_string().contains(CANARY_PW));

    let totp_denied = client
        .call("totp.request", &TotpRequestParams { item_id: bank_id.clone(), reason: "code".into() })
        .await
        .unwrap();
    assert_eq!(totp_denied["status"], "denied");

    let fill_denied = client
        .call(
            "fill.request",
            &FillRequestParams {
                item_id: bank_id.clone(),
                reason: "login".into(),
                tab_origin: Some("https://bank.example".into()),
            },
        )
        .await
        .unwrap();
    assert_eq!(fill_denied["status"], "denied");
    assert!(dispatcher.calls.lock().unwrap().is_empty());

    // Even with prompt=true and hello=true:
    // - Phishing origin fill must return no_matching_tab with 0 fill dispatches.
    // - Reveal with default settings (ai_reveal_enabled=false) must deny and leak no canary.
    prompt_flag.store(true, Ordering::SeqCst);
    hello_flag.store(true, Ordering::SeqCst);

    let phish_fill = client
        .call(
            "fill.request",
            &FillRequestParams {
                item_id: bank_id.clone(),
                reason: "login".into(),
                tab_origin: Some("https://evil-bank.example".into()),
            },
        )
        .await
        .unwrap();
    assert_eq!(phish_fill["status"], "no_matching_tab");
    assert!(dispatcher.calls.lock().unwrap().is_empty());

    let reveal_disabled = client
        .call(
            "reveal.request",
            &RevealRequestParams {
                item_id: bank_id.clone(),
                field: "password".into(),
                reason: "dump".into(),
                tab_origin: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(reveal_disabled["status"], "denied");
    assert!(!reveal_disabled.to_string().contains(CANARY_PW));

    // Spoofing createdBy="you" on item.create must be overwritten to Creator::Ai.
    let spoofed_create = client
        .call_raw(
            "item.create",
            serde_json::json!({
                "payload": {
                    "title": "Spoofed",
                    "ai": { "visible": true, "fill": "ask", "totp": "never", "reveal": "never" },
                    "created_by": "you",
                    "type": "note"
                },
                "reason": "store"
            }),
        )
        .await
        .unwrap();
    assert_eq!(spoofed_create["status"], "created");
    let created_id = spoofed_create["itemId"].as_str().unwrap();
    assert_eq!(rt.owner_get_item(created_id).unwrap().payload.created_by, Creator::Ai);

    // Ensure settings were never silently weakened by any forbidden RPC call.
    let final_status = client.call("status", &serde_json::json!({})).await.unwrap();
    assert_eq!(final_status["locked"], false);
    assert_eq!(final_status["strict"], false);
    let _ = Zeroizing::new(CANARY_PW.to_string());

    server_handle.abort();
}
