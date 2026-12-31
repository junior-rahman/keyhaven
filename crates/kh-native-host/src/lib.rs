use kh_core::item::{AiPolicy, Creator, ItemPayload, Kind, Match, Secret, SiteRule};
use kh_ipc::client::IpcClient;
use kh_ipc::profiles::{
    default_clients_dir, read_profile_token_file, verify_and_consume_pairing_code, verify_extension_session_token,
};
use kh_ipc::protocol::{ItemCreateParams, MAX_FRAME_BYTES, RevealRequestParams, SearchParams};
use kh_ipc::server::IpcEndpoint;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io;
use std::path::PathBuf;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use url::Url;
use zeroize::Zeroizing;

pub const DEFAULT_EXTENSION_PROFILE: &str = "browser-extension";
pub const NATIVE_HOST_NAME: &str = "com.keyhaven.native_host";

#[derive(Clone, Debug)]
pub struct NativeHostConfig {
    pub profile: String,
    pub clients_dir: PathBuf,
    pub endpoint: IpcEndpoint,
}

impl NativeHostConfig {
    pub fn resolve_default() -> Result<Self, String> {
        let profile = std::env::var("KEYHAVEN_EXT_PROFILE")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_EXTENSION_PROFILE.to_string());
        let clients_dir =
            std::env::var_os("KEYHAVEN_CLIENTS_DIR").map(PathBuf::from).unwrap_or_else(default_clients_dir);
        let endpoint = default_endpoint()?;
        Ok(Self { profile, clients_dir, endpoint })
    }
}

fn default_endpoint() -> Result<IpcEndpoint, String> {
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
        Ok(IpcEndpoint::unix(dir.join("keyhaven.sock")))
    }
}

/// Verifies the immediate parent process is an allowlisted, signed Chrome/Edge browser binary.
pub fn verify_browser_parent() -> Result<(), String> {
    #[cfg(windows)]
    {
        const ALLOWED_PATHS: &[&str] = &[
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        ];
        let chain = kh_win::peer::parent_chain(std::process::id()).map_err(|e| format!("parent lookup failed: {e}"))?;
        let Some(first) = chain.first() else {
            return Err("missing parent browser process".into());
        };
        let sys_root =
            std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let cmd_exe = sys_root.join("System32").join("cmd.exe");
        let first_norm = kh_ipc::peer::strip_windows_verbatim_prefix(
            &std::fs::canonicalize(first).unwrap_or_else(|_| first.to_path_buf()),
        );
        let cmd_norm = kh_ipc::peer::strip_windows_verbatim_prefix(&std::fs::canonicalize(&cmd_exe).unwrap_or(cmd_exe));
        // Chromium/Edge native-messaging on Windows spawns the host via `System32\cmd.exe /c`.
        let browser = if first_norm.to_string_lossy().eq_ignore_ascii_case(&cmd_norm.to_string_lossy()) {
            chain.get(1).ok_or_else(|| "missing browser ancestor behind cmd.exe".to_string())?
        } else {
            first
        };
        let browser_canon = kh_ipc::peer::strip_windows_verbatim_prefix(
            &std::fs::canonicalize(browser).unwrap_or_else(|_| browser.to_path_buf()),
        );
        let browser_str = browser_canon.to_string_lossy();
        let path_ok = ALLOWED_PATHS.iter().any(|allowed| browser_str.eq_ignore_ascii_case(allowed));
        if path_ok && kh_win::peer::verify_authenticode(browser) {
            Ok(())
        } else {
            Err(format!("parent process '{browser_str}' is not an allowlisted signed browser"))
        }
    }
    #[cfg(unix)]
    {
        const ALLOWED: &[&str] =
            &["chrome", "chromium", "chromium-browser", "msedge", "microsoft-edge", "brave", "brave-browser"];
        let stat =
            std::fs::read_to_string("/proc/self/stat").map_err(|e| format!("cannot read /proc/self/stat: {e}"))?;
        let rparen = stat.rfind(')').ok_or_else(|| "malformed /proc/self/stat".to_string())?;
        let after = stat.get(rparen + 2..).ok_or_else(|| "malformed /proc/self/stat".to_string())?;
        let mut fields = after.split_whitespace();
        let _state = fields.next();
        let ppid = fields
            .next()
            .and_then(|s| s.parse::<u32>().ok())
            .ok_or_else(|| "missing ppid in /proc/self/stat".to_string())?;
        let exe =
            std::fs::read_link(format!("/proc/{ppid}/exe")).map_err(|e| format!("cannot inspect parent exe: {e}"))?;
        let name = exe.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if ALLOWED.contains(&name) {
            Ok(())
        } else {
            Err(format!("parent process '{name}' is not an allowlisted browser"))
        }
    }
}

/// Validates a 32-character Chrome/Edge extension ID and renders the Native Messaging manifest JSON.
pub fn render_native_host_manifest(binary_path: &str, extension_id: &str) -> Result<String, String> {
    if binary_path.trim().is_empty() {
        return Err("binary_path cannot be empty".into());
    }
    let valid_id = extension_id.len() == 32 && extension_id.bytes().all(|b| matches!(b, b'a'..=b'p'));
    if !valid_id {
        return Err("extension_id must be 32 lowercase characters in 'a'..'p'".into());
    }
    let doc = json!({
        "name": NATIVE_HOST_NAME,
        "description": "Keyhaven Browser Extension Native Messaging Host",
        "path": binary_path,
        "type": "stdio",
        "allowed_origins": [format!("chrome-extension://{extension_id}/")]
    });
    serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())
}

/// Reads one 4-byte little-endian length-prefixed Native Messaging frame (`1..=65536` bytes).
pub async fn read_native_message<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Option<Value>> {
    let mut len_buf = [0u8; 4];
    let n = reader.read(&mut len_buf).await?;
    if n == 0 {
        return Ok(None);
    }
    if n < 4 {
        reader.read_exact(&mut len_buf[n..]).await?;
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("native message length {len} outside 1..={MAX_FRAME_BYTES}"),
        ));
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).await?;
    let val = serde_json::from_slice(&body).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(Some(val))
}

/// Writes one 4-byte little-endian length-prefixed Native Messaging frame (`<= 65536` bytes).
pub async fn write_native_message<W: AsyncWrite + Unpin>(writer: &mut W, msg: &Value) -> io::Result<()> {
    let body = serde_json::to_vec(msg).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if body.len() > MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("native response exceeds {MAX_FRAME_BYTES} bytes"),
        ));
    }
    let len = u32::try_from(body.len()).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "frame too large"))?;
    writer.write_all(&len.to_le_bytes()).await?;
    writer.write_all(&body).await?;
    writer.flush().await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HostRequest {
    #[serde(default)]
    id: Option<Value>,
    command: String,
    #[serde(default)]
    session_token: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    origin: Option<String>,
    #[serde(default)]
    query: Option<String>,
    #[serde(default)]
    item_id: Option<String>,
    #[serde(default)]
    tab_id: Option<i64>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct FillResponse {
    ok: bool,
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    tab_id: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    origin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    password: Option<Zeroizing<String>>,
}

fn validate_http_origin(raw: &str) -> Result<(String, String), String> {
    let parsed = Url::parse(raw).map_err(|_| "invalid origin URL".to_string())?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("only http and https origins are supported".into());
    }
    let host = parsed.host_str().ok_or_else(|| "origin missing host".to_string())?.to_string();
    let normalized = match parsed.port() {
        Some(port) => format!("{}://{host}:{port}", parsed.scheme()),
        None => format!("{}://{host}", parsed.scheme()),
    };
    Ok((normalized, host))
}

async fn connect_core(cfg: &NativeHostConfig) -> Result<IpcClient, String> {
    let token = read_profile_token_file(&cfg.clients_dir, &cfg.profile)
        .map_err(|e| format!("extension profile not paired in Keyhaven app: {e}"))?;
    IpcClient::connect(&cfg.endpoint, &cfg.profile, &token)
        .await
        .map_err(|e| format!("cannot reach Keyhaven core: {e}"))
}

fn authorize_session(cfg: &NativeHostConfig, req: &HostRequest) -> Result<(), String> {
    let Some(token) = req.session_token.as_deref() else {
        return Err("missing extension sessionToken".into());
    };
    if verify_extension_session_token(&cfg.clients_dir, &cfg.profile, token) {
        Ok(())
    } else {
        Err("extension session is not paired or invalid".into())
    }
}

pub async fn run_native_host<R, W>(mut reader: R, mut writer: W, cfg: NativeHostConfig) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    while let Some(raw) = read_native_message(&mut reader).await? {
        let parsed: Result<HostRequest, _> = serde_json::from_value(raw);
        let resp = match parsed {
            Err(e) => json!({ "ok": false, "error": format!("invalid request: {e}") }),
            Ok(req) => {
                let id = req.id.clone();
                let mut body = handle_request(&cfg, req).await;
                if let Some(id_val) = id
                    && let Some(obj) = body.as_object_mut()
                {
                    obj.insert("id".into(), id_val);
                }
                body
            }
        };
        write_native_message(&mut writer, &resp).await?;
    }
    Ok(())
}

async fn handle_request(cfg: &NativeHostConfig, req: HostRequest) -> Value {
    match req.command.as_str() {
        "status" => {
            let paired = req
                .session_token
                .as_deref()
                .is_some_and(|t| verify_extension_session_token(&cfg.clients_dir, &cfg.profile, t));
            match connect_core(cfg).await {
                Ok(mut client) => match client.call("status", &json!({})).await {
                    Ok(st) => json!({
                        "ok": true,
                        "paired": paired,
                        "locked": st.get("locked").and_then(Value::as_bool).unwrap_or(true),
                        "strict": st.get("strict").and_then(Value::as_bool).unwrap_or(false),
                    }),
                    Err(e) => json!({ "ok": false, "paired": paired, "error": e.to_string() }),
                },
                Err(e) => json!({ "ok": false, "paired": paired, "error": e }),
            }
        }
        "pair" => {
            let Some(code) = req.code.as_deref() else {
                return json!({ "ok": false, "error": "missing pairing code" });
            };
            // Verify IPC connection before consuming the one-time code so core must be reachable.
            let mut client = match connect_core(cfg).await {
                Ok(c) => c,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            if let Err(e) = client.call("status", &json!({})).await {
                return json!({ "ok": false, "error": e.to_string() });
            }
            match verify_and_consume_pairing_code(&cfg.clients_dir, &cfg.profile, code) {
                Ok(session_token) => json!({ "ok": true, "paired": true, "sessionToken": *session_token }),
                Err(e) => json!({ "ok": false, "error": e }),
            }
        }
        "search" => {
            if let Err(e) = authorize_session(cfg, &req) {
                return json!({ "ok": false, "error": e });
            }
            let Some(raw_origin) = req.origin.as_deref() else {
                return json!({ "ok": false, "error": "missing origin" });
            };
            let (_, host) = match validate_http_origin(raw_origin) {
                Ok(v) => v,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            let mut client = match connect_core(cfg).await {
                Ok(c) => c,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            let params = SearchParams { query: req.query.unwrap_or_default(), site: Some(host), limit: Some(15) };
            match client.call("items.search", &params).await {
                Ok(res) => json!({
                    "ok": true,
                    "locked": res.get("locked").and_then(Value::as_bool).unwrap_or(false),
                    "items": res.get("items").cloned().unwrap_or_else(|| Value::Array(Vec::new())),
                }),
                Err(e) => json!({ "ok": false, "error": e.to_string() }),
            }
        }
        "fill" => {
            if let Err(e) = authorize_session(cfg, &req) {
                return json!({ "ok": false, "error": e });
            }
            let (Some(item_id), Some(tab_id), Some(raw_origin)) = (req.item_id, req.tab_id, req.origin.as_deref())
            else {
                return json!({ "ok": false, "error": "fill requires itemId, tabId, and origin" });
            };
            let (norm_origin, _) = match validate_http_origin(raw_origin) {
                Ok(v) => v,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            let mut client = match connect_core(cfg).await {
                Ok(c) => c,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            let rpc = RevealRequestParams {
                item_id,
                field: "password".into(),
                reason: "Browser extension fill".into(),
                tab_origin: Some(norm_origin.clone()),
            };
            match client.call("reveal.request", &rpc).await {
                Ok(res) => {
                    let status = res.get("status").and_then(Value::as_str).unwrap_or("denied");
                    if status == "approved" {
                        let password = res.get("value").and_then(Value::as_str).map(|s| Zeroizing::new(s.to_string()));
                        let username = res.get("username").and_then(Value::as_str).map(str::to_string);
                        let resp = FillResponse {
                            ok: true,
                            status: "filled".into(),
                            tab_id: Some(tab_id),
                            origin: Some(norm_origin),
                            username,
                            password,
                        };
                        serde_json::to_value(resp).unwrap_or_else(|e| json!({ "ok": false, "error": e.to_string() }))
                    } else {
                        let resp = FillResponse {
                            ok: true,
                            status: status.into(),
                            tab_id: None,
                            origin: None,
                            username: None,
                            password: None,
                        };
                        serde_json::to_value(resp).unwrap_or_else(|e| json!({ "ok": false, "error": e.to_string() }))
                    }
                }
                Err(e) => json!({ "ok": false, "error": e.to_string() }),
            }
        }
        "save_login" => {
            if let Err(e) = authorize_session(cfg, &req) {
                return json!({ "ok": false, "error": e });
            }
            let (Some(raw_origin), Some(password)) = (req.origin.as_deref(), req.password) else {
                return json!({ "ok": false, "error": "save_login requires origin and password" });
            };
            let password = Zeroizing::new(password);
            let (norm_origin, host) = match validate_http_origin(raw_origin) {
                Ok(v) => v,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            let title = req.title.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).unwrap_or(host);
            let payload = ItemPayload {
                title,
                notes: None,
                tags: Vec::new(),
                favorite: false,
                ai: AiPolicy::default(),
                created_by: Creator::You,
                kind: Kind::Login {
                    username: req.username.filter(|s| !s.trim().is_empty()),
                    password: Some(Secret::new(password.to_string())),
                    sites: vec![SiteRule { url: norm_origin, matching: Match::Site }],
                    totp: None,
                    history: Vec::new(),
                },
            };
            let mut client = match connect_core(cfg).await {
                Ok(c) => c,
                Err(e) => return json!({ "ok": false, "error": e }),
            };
            let rpc = ItemCreateParams { payload, reason: "Save login from browser extension".into() };
            match client.call("item.create", &rpc).await {
                Ok(res) => json!({
                    "ok": true,
                    "status": res.get("status").and_then(Value::as_str).unwrap_or("created"),
                    "itemId": res.get("itemId").cloned().unwrap_or(Value::Null),
                }),
                Err(e) => json!({ "ok": false, "error": e.to_string() }),
            }
        }
        other => json!({ "ok": false, "error": format!("unknown native host command: {other}") }),
    }
}
