use kh_core::approvals::{ApprovalRequest, Limits, Presence, Prompt};
use kh_core::generator::GeneratorOptions;
use kh_core::item::{ItemPayload, Kind};
use kh_core::policy::Settings;
use kh_core::store::Store;
use kh_core::vault::{AuditRecord, ItemMeta};
use kh_ipc::peer::PeerAllowlist;
#[cfg(windows)]
use kh_ipc::peer::{BinaryPinStore, default_pins_path};
use kh_ipc::profiles::{
    ProfileKind, ProfilePublicInfo, Scopes, create_extension_pairing_challenge, default_clients_dir,
    write_profile_token_file,
};
use kh_ipc::runtime::{CoreRuntime, NoopFillDispatcher, RuntimeStatus};
use kh_ipc::server::{IpcEndpoint, IpcServer};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::{Emitter, Manager};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

#[cfg(windows)]
use kh_core::keys::derive_device_unlock_key;

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct PendingApprovalEvent {
    request_id: String,
    profile: String,
    action: String,
    peer: String,
    item_title: Option<String>,
    target: Option<String>,
    reason_from_ai: Option<String>,
    ttl_secs: u64,
}

type PendingMap = Arc<Mutex<HashMap<String, oneshot::Sender<bool>>>>;

struct PendingCleanup {
    id: String,
    pending: PendingMap,
}

impl Drop for PendingCleanup {
    fn drop(&mut self) {
        if let Ok(mut map) = self.pending.lock() {
            map.remove(&self.id);
        }
    }
}

struct TauriPrompt {
    app: tauri::AppHandle,
    next_id: AtomicU64,
    pending: PendingMap,
}

impl Prompt for TauriPrompt {
    async fn ask(&self, req: &ApprovalRequest) -> bool {
        let request_id = format!("req-{}", self.next_id.fetch_add(1, Ordering::Relaxed));
        let (tx, rx) = oneshot::channel();
        {
            let mut map = self.pending.lock().unwrap();
            map.insert(request_id.clone(), tx);
        }
        let _cleanup = PendingCleanup { id: request_id.clone(), pending: self.pending.clone() };
        let payload = PendingApprovalEvent {
            request_id,
            profile: req.profile.clone(),
            action: req.action.to_string(),
            peer: req.peer.clone(),
            item_title: req.item_title.clone(),
            target: req.target.clone(),
            reason_from_ai: req.reason_from_ai.clone(),
            ttl_secs: 45,
        };
        if self.app.emit("approval:requested", payload).is_err() {
            return false;
        }
        rx.await.unwrap_or(false)
    }
}

struct PlatformPresence {
    #[cfg_attr(not(windows), allow(dead_code))]
    app: tauri::AppHandle,
}

impl Presence for PlatformPresence {
    async fn verify(&self, message: &str) -> bool {
        #[cfg(windows)]
        {
            use windows::Win32::Foundation::HWND;
            let Some(window) = self.app.get_webview_window("main") else {
                return false;
            };
            let Ok(raw_hwnd) = window.hwnd() else {
                return false;
            };
            let hwnd_val = raw_hwnd.0 as isize;
            let msg = message.to_string();
            tokio::task::spawn_blocking(move || {
                kh_win::hello::verify_presence(HWND(hwnd_val as *mut std::ffi::c_void), &msg).unwrap_or(false)
            })
            .await
            .unwrap_or(false)
        }
        #[cfg(not(windows))]
        {
            let _ = message;
            false
        }
    }
}

struct AppState {
    runtime: Arc<CoreRuntime<TauriPrompt, PlatformPresence>>,
    pending_approvals: PendingMap,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreatedVaultResponse {
    vault_id: String,
    secret_key_hex: String,
    recovery_key_hex: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ItemDetailResponse {
    id: String,
    ver: u64,
    updated_at: String,
    title: String,
    kind: String,
    username: Option<String>,
    sites: Vec<String>,
    notes: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreatedProfileResponse {
    info: ProfilePublicInfo,
    token_b64: Zeroizing<String>,
    token_path: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SettingsUpdateArgs {
    strict: bool,
    ai_enabled: bool,
    ai_reveal_enabled: bool,
    idle_lock_secs: u64,
}

#[tauri::command]
fn vault_status(state: tauri::State<'_, AppState>) -> RuntimeStatus {
    state.runtime.owner_status()
}

#[tauri::command]
fn vault_create(
    path: String,
    password: String,
    state: tauri::State<'_, AppState>,
) -> Result<CreatedVaultResponse, String> {
    let store = Store::create_file(&path).map_err(|e| e.to_string())?;
    let created = state.runtime.owner_create_vault(store, &password, None).map_err(|e| e.to_string())?;
    persist_counter_watermark(&state.runtime);
    Ok(CreatedVaultResponse {
        vault_id: created.vault_id,
        secret_key_hex: hex::encode(*created.secret_key),
        recovery_key_hex: hex::encode(*created.recovery_key),
    })
}

#[tauri::command]
fn vault_open(path: String, state: tauri::State<'_, AppState>) -> Result<(), String> {
    let store = Store::open_file(&path).map_err(|e| e.to_string())?;
    state.runtime.owner_open_vault(store).map_err(|e| e.to_string())
}

#[tauri::command]
fn vault_unlock(password: String, secret_key_hex: String, state: tauri::State<'_, AppState>) -> Result<(), String> {
    let sk_bytes = Zeroizing::new(hex::decode(secret_key_hex.trim()).map_err(|e| e.to_string())?);
    let sk: [u8; 16] =
        sk_bytes.as_slice().try_into().map_err(|_| "secret key must be 16 bytes (32 hex chars)".to_string())?;
    let min_counter = state.runtime.owner_vault_id().and_then(|vid| read_counter_watermark(&vid));
    state.runtime.owner_unlock(&password, &sk, min_counter).map_err(|e| e.to_string())?;
    persist_counter_watermark(&state.runtime);
    Ok(())
}

#[tauri::command]
async fn vault_unlock_hello(state: tauri::State<'_, AppState>) -> Result<(), String> {
    #[cfg(windows)]
    {
        let sig = tokio::task::spawn_blocking(|| kh_win::hello::hello_signature(b"keyhaven-quick-unlock-v1"))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "Windows Hello quick unlock cancelled or unavailable".to_string())?;
        let key = derive_device_unlock_key(&sig).map_err(|e| e.to_string())?;
        let min_counter = state.runtime.owner_vault_id().and_then(|vid| read_counter_watermark(&vid));
        state.runtime.owner_unlock_device_key(&key, min_counter).map_err(|e| e.to_string())?;
        persist_counter_watermark(&state.runtime);
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = state;
        Err("Windows Hello quick unlock is only available on Windows".into())
    }
}

#[tauri::command]
async fn vault_enable_hello(state: tauri::State<'_, AppState>) -> Result<(), String> {
    #[cfg(windows)]
    {
        let sig = tokio::task::spawn_blocking(|| kh_win::hello::hello_signature(b"keyhaven-quick-unlock-v1"))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "Windows Hello quick unlock cancelled or unavailable".to_string())?;
        let key = derive_device_unlock_key(&sig).map_err(|e| e.to_string())?;
        state.runtime.owner_enable_quick_unlock(&key).map_err(|e| e.to_string())?;
        persist_counter_watermark(&state.runtime);
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = state;
        Err("Windows Hello quick unlock is only available on Windows".into())
    }
}

#[tauri::command]
fn vault_disable_hello(state: tauri::State<'_, AppState>) -> Result<(), String> {
    state.runtime.owner_disable_quick_unlock().map_err(|e| e.to_string())?;
    persist_counter_watermark(&state.runtime);
    Ok(())
}

#[tauri::command]
fn vault_lock(state: tauri::State<'_, AppState>) {
    state.runtime.owner_lock();
}

#[tauri::command]
fn vault_set_ai_paused(paused: bool, state: tauri::State<'_, AppState>) {
    state.runtime.owner_set_ai_paused(paused);
}

#[tauri::command]
fn items_list(state: tauri::State<'_, AppState>) -> Result<Vec<ItemMeta>, String> {
    state.runtime.owner_list_meta().map_err(|e| e.to_string())
}

#[tauri::command]
fn item_get(item_id: String, state: tauri::State<'_, AppState>) -> Result<ItemDetailResponse, String> {
    let rec = state.runtime.owner_get_item(&item_id).map_err(|e| e.to_string())?;
    let (kind, username, sites) = match &rec.payload.kind {
        Kind::Login { username, sites, .. } => {
            ("login".to_string(), username.clone(), sites.iter().map(|s| s.url.clone()).collect())
        }
        Kind::ApiKey { service, .. } => ("api_key".to_string(), service.clone(), Vec::new()),
        Kind::Note {} => ("note".to_string(), None, Vec::new()),
        Kind::Passkey { rp_id, .. } => ("passkey".to_string(), Some(rp_id.clone()), Vec::new()),
    };
    Ok(ItemDetailResponse {
        id: rec.id,
        ver: rec.ver,
        updated_at: rec.updated_at,
        title: rec.payload.title,
        kind,
        username,
        sites,
        notes: rec.payload.notes,
    })
}

#[tauri::command]
fn item_create(payload: ItemPayload, state: tauri::State<'_, AppState>) -> Result<String, String> {
    let rec = state.runtime.owner_create_item(&payload).map_err(|e| e.to_string())?;
    persist_counter_watermark(&state.runtime);
    Ok(rec.id)
}

#[tauri::command]
fn item_update(item_id: String, payload: ItemPayload, state: tauri::State<'_, AppState>) -> Result<u64, String> {
    let rec = state.runtime.owner_update_item(&item_id, &payload).map_err(|e| e.to_string())?;
    persist_counter_watermark(&state.runtime);
    Ok(rec.ver)
}

#[tauri::command]
fn item_delete(item_id: String, state: tauri::State<'_, AppState>) -> Result<u64, String> {
    let counter = state.runtime.owner_delete_item(&item_id).map_err(|e| e.to_string())?;
    persist_counter_watermark(&state.runtime);
    Ok(counter)
}

#[tauri::command]
fn generate_password(length: usize, state: tauri::State<'_, AppState>) -> Result<String, String> {
    let opts = GeneratorOptions { length, ..GeneratorOptions::default() };
    let sec = state.runtime.owner_generate_password(&opts).map_err(|e| e.to_string())?;
    Ok(sec.expose().to_string())
}

#[tauri::command]
fn settings_update(args: SettingsUpdateArgs, state: tauri::State<'_, AppState>) -> Result<(), String> {
    state
        .runtime
        .owner_update_settings(
            Settings {
                locked: false,
                strict: args.strict,
                ai_enabled: args.ai_enabled,
                ai_reveal_enabled: args.ai_reveal_enabled,
            },
            args.idle_lock_secs,
        )
        .map_err(|e| e.to_string())?;
    persist_counter_watermark(&state.runtime);
    Ok(())
}

#[tauri::command]
fn profiles_list(state: tauri::State<'_, AppState>) -> Result<Vec<ProfilePublicInfo>, String> {
    state.runtime.owner_list_profiles().map_err(|e| e.to_string())
}

fn desktop_clients_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("KEYHAVEN_CLIENTS_DIR").filter(|s| !s.is_empty()) {
        return PathBuf::from(dir);
    }
    if let Some(data_dir) = std::env::var_os("KEYHAVEN_DATA_DIR").filter(|s| !s.is_empty()) {
        return PathBuf::from(data_dir).join("clients");
    }
    default_clients_dir()
}

#[tauri::command]
fn profile_create(
    id: String,
    kind: ProfileKind,
    scopes: Scopes,
    state: tauri::State<'_, AppState>,
) -> Result<CreatedProfileResponse, String> {
    let created = state.runtime.owner_create_profile(&id, kind, scopes).map_err(|e| e.to_string())?;
    let dir = desktop_clients_dir();
    let path = write_profile_token_file(&dir, &created.info.id, &created.token_b64).map_err(|e| e.to_string())?;
    persist_counter_watermark(&state.runtime);
    Ok(CreatedProfileResponse {
        info: created.info,
        token_b64: created.token_b64,
        token_path: path.display().to_string(),
    })
}

#[tauri::command]
fn profile_revoke(id: String, state: tauri::State<'_, AppState>) -> Result<bool, String> {
    let ok = state.runtime.owner_revoke_profile(&id).map_err(|e| e.to_string())?;
    persist_counter_watermark(&state.runtime);
    Ok(ok)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ExtensionPairingResponse {
    profile_id: String,
    pairing_code: String,
    expires_at_ms: u64,
}

#[tauri::command]
fn extension_begin_pairing(
    profile_id: Option<String>,
    state: tauri::State<'_, AppState>,
) -> Result<ExtensionPairingResponse, String> {
    let id = profile_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "browser-extension".to_string());
    let _ = state.runtime.owner_revoke_profile(&id);
    let created = state
        .runtime
        .owner_create_profile(&id, ProfileKind::Extension, Scopes { read: true, write: true, fill: true, reveal: true })
        .map_err(|e| e.to_string())?;
    let dir = desktop_clients_dir();
    write_profile_token_file(&dir, &created.info.id, &created.token_b64).map_err(|e| e.to_string())?;
    let challenge = create_extension_pairing_challenge(&dir, &created.info.id, Duration::from_secs(120))
        .map_err(|e| e.to_string())?;
    Ok(ExtensionPairingResponse {
        profile_id: created.info.id,
        pairing_code: challenge.code.to_string(),
        expires_at_ms: challenge.expires_at_ms,
    })
}

#[tauri::command]
fn audit_list(limit: usize, state: tauri::State<'_, AppState>) -> Result<Vec<AuditRecord>, String> {
    state.runtime.owner_read_audit(limit).map_err(|e| e.to_string())
}

#[tauri::command]
fn approval_resolve(request_id: String, approved: bool, state: tauri::State<'_, AppState>) -> bool {
    if let Some(tx) = state.pending_approvals.lock().unwrap().remove(&request_id) {
        let _ = tx.send(approved);
        true
    } else {
        false
    }
}

#[tauri::command]
fn approval_block_ai(minutes: u64, state: tauri::State<'_, AppState>) {
    state.runtime.owner_block_ai_for(Duration::from_secs(minutes.saturating_mul(60)));
    let mut map = state.pending_approvals.lock().unwrap();
    for (_, tx) in map.drain() {
        let _ = tx.send(false);
    }
}

fn watermark_path(vault_id: &str) -> Option<PathBuf> {
    let safe_id: String = vault_id.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_').collect();
    if safe_id.is_empty() {
        return None;
    }
    let state_dir = desktop_clients_dir().parent().map(|p| p.join("state")).unwrap_or_else(|| PathBuf::from("state"));
    Some(state_dir.join(format!("{safe_id}.counter")))
}

fn read_counter_watermark(vault_id: &str) -> Option<u64> {
    let path = watermark_path(vault_id)?;
    let raw = std::fs::read_to_string(path).ok()?;
    raw.trim().parse::<u64>().ok()
}

fn persist_counter_watermark(runtime: &CoreRuntime<TauriPrompt, PlatformPresence>) {
    let Some((vault_id, counter)) = runtime.owner_manifest_counter() else {
        return;
    };
    let Some(path) = watermark_path(&vault_id) else {
        return;
    };
    let next = read_counter_watermark(&vault_id).map_or(counter, |prev| prev.max(counter));
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(&path, format!("{next}\n"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
}

#[tauri::command]
async fn copy_secret(item_id: String, field: String, state: tauri::State<'_, AppState>) -> Result<(), String> {
    let secret = state.runtime.owner_reveal_secret(&item_id, &field).await?;
    persist_counter_watermark(&state.runtime);

    #[cfg(windows)]
    {
        kh_win::clipboard::copy_secret_excluded(&secret).map_err(|e| e.to_string())?;
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(Duration::from_secs(30)).await;
            let _ = tokio::task::spawn_blocking(move || kh_win::clipboard::clear_if_matches(&secret)).await;
        });
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = secret;
        Err("excluded clipboard copy is only supported on Windows".into())
    }
}

fn default_ipc_endpoint() -> Result<IpcEndpoint, String> {
    if let Ok(override_path) = std::env::var("KEYHAVEN_PIPE")
        && !override_path.trim().is_empty()
    {
        #[cfg(windows)]
        return Ok(IpcEndpoint::named_pipe(override_path));
        #[cfg(unix)]
        return Ok(IpcEndpoint::unix(PathBuf::from(override_path)));
    }
    #[cfg(windows)]
    {
        let name = kh_win::sid::default_pipe_name().map_err(|e| e.to_string())?;
        Ok(IpcEndpoint::named_pipe(name))
    }
    #[cfg(unix)]
    {
        let dir = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/tmp"));
        Ok(IpcEndpoint::unix(dir.join(format!("keyhaven-{}.sock", std::process::id()))))
    }
}

pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let pending_approvals: PendingMap = Arc::new(Mutex::new(HashMap::new()));
            let prompt = TauriPrompt {
                app: app.handle().clone(),
                next_id: AtomicU64::new(1),
                pending: pending_approvals.clone(),
            };
            let presence = PlatformPresence { app: app.handle().clone() };
            let runtime =
                Arc::new(CoreRuntime::new_unloaded(prompt, presence, Limits::default(), Arc::new(NoopFillDispatcher)));

            #[cfg(windows)]
            let allowlist = {
                let explicit_install_dir =
                    std::env::var_os("KEYHAVEN_INSTALL_DIR").filter(|s| !s.is_empty()).map(PathBuf::from);
                let exe_dir = std::env::current_exe().ok().and_then(|p| p.parent().map(PathBuf::from));
                let program_files = PathBuf::from(r"C:\Program Files\Keyhaven");
                let mut dirs: Vec<&std::path::Path> = vec![program_files.as_path()];
                if let Some(dir) = explicit_install_dir.as_deref() {
                    dirs.push(dir);
                } else if let Some(dir) = exe_dir.as_deref() {
                    // Never weaken allowlist paths on default runs, only record missing pins.
                    dirs.push(dir);
                }
                match BinaryPinStore::record_install_dirs(&dirs, &default_pins_path()) {
                    Ok(pins) => match explicit_install_dir.as_deref() {
                        Some(dir) => PeerAllowlist::windows_personal_for_dir(dir, pins),
                        None => PeerAllowlist::default_windows_personal_or_signed(pins),
                    },
                    Err(err) => {
                        eprintln!("Binary pin store unavailable ({err}); enforcing strict signed-only peer check");
                        PeerAllowlist::default_windows_install()
                    }
                }
            };
            #[cfg(not(windows))]
            let allowlist = PeerAllowlist::default_windows_install();

            match default_ipc_endpoint() {
                Ok(endpoint) => match IpcServer::bind(endpoint, allowlist, runtime.clone()) {
                    Ok(server) => {
                        tauri::async_runtime::spawn(async move {
                            let _ = server.serve().await;
                        });
                    }
                    Err(err) => {
                        eprintln!(
                            "SECURITY ALERT: failed to bind Keyhaven IPC pipe (possible pre-launch squatter): {err}"
                        );
                        let _ = app.emit("ipc:bind_error", err.to_string());
                    }
                },
                Err(err) => {
                    eprintln!("Failed to resolve Keyhaven IPC endpoint: {err}");
                }
            }

            let idle_rt = runtime.clone();
            tauri::async_runtime::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(30));
                loop {
                    ticker.tick().await;
                    idle_rt.check_idle_lock();
                }
            });

            app.manage(AppState { runtime, pending_approvals });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            vault_status,
            vault_create,
            vault_open,
            vault_unlock,
            vault_unlock_hello,
            vault_enable_hello,
            vault_disable_hello,
            vault_lock,
            vault_set_ai_paused,
            items_list,
            item_get,
            item_create,
            item_update,
            item_delete,
            generate_password,
            settings_update,
            profiles_list,
            profile_create,
            profile_revoke,
            extension_begin_pairing,
            audit_list,
            approval_resolve,
            approval_block_ai,
            copy_secret,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Keyhaven desktop application");
}
