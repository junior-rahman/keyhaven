use kh_ipc::client::IpcClient;
use kh_ipc::profiles::{default_clients_dir, read_profile_token_file};
use kh_ipc::protocol::{GenerateParams, RevealRequestParams, SearchParams};
use kh_ipc::server::IpcEndpoint;
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Status,
    Search { query: String, site: Option<String>, limit: usize },
    Get { item_id: String, field: String, reason: String },
    Generate { length: usize, uppercase: bool, lowercase: bool, digits: bool, symbols: bool },
    ProfileHelp { sub: String },
}

#[derive(Debug, PartialEq, Eq)]
pub struct ParsedArgs {
    pub endpoint: Option<String>,
    pub profile: String,
    pub token_file: Option<PathBuf>,
    pub cmd: Command,
}

pub fn parse_args(args: &[String]) -> Result<ParsedArgs, String> {
    let mut endpoint = std::env::var("KEYHAVEN_PIPE").ok().filter(|s| !s.trim().is_empty());
    let mut profile =
        std::env::var("KEYHAVEN_PROFILE").ok().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| "kh-cli".to_string());
    let mut token_file: Option<PathBuf> = None;

    let mut pos: Vec<&str> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--endpoint" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| "--endpoint requires a value".to_string())?;
                endpoint = Some(v.clone());
            }
            "--profile" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| "--profile requires a value".to_string())?;
                profile = v.clone();
            }
            "--token-file" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| "--token-file requires a value".to_string())?;
                token_file = Some(PathBuf::from(v));
            }
            _ => {
                pos.extend(args[i..].iter().map(String::as_str));
                break;
            }
        }
        i += 1;
    }

    let sub = *pos.first().ok_or_else(|| usage().to_string())?;
    let cmd = match sub {
        "status" => Command::Status,
        "search" => parse_search(&pos[1..])?,
        "get" => parse_get(&pos[1..])?,
        "generate" => parse_generate(&pos[1..])?,
        "profile" => {
            let action = pos.get(1).copied().unwrap_or("list");
            if !matches!(action, "list" | "add" | "remove") {
                return Err(format!("unknown profile subcommand: {action}"));
            }
            Command::ProfileHelp { sub: action.to_string() }
        }
        other => return Err(format!("unknown command '{other}'\n\n{}", usage())),
    };

    Ok(ParsedArgs { endpoint, profile, token_file, cmd })
}

fn parse_search(rest: &[&str]) -> Result<Command, String> {
    let mut query = String::new();
    let mut site: Option<String> = None;
    let mut limit = 10usize;
    let mut i = 0usize;
    while i < rest.len() {
        match rest[i] {
            "--site" => {
                i += 1;
                site = Some(rest.get(i).ok_or("--site requires a domain")?.to_string());
            }
            "--limit" => {
                i += 1;
                let raw = rest.get(i).ok_or("--limit requires a number")?;
                limit = raw.parse::<usize>().map_err(|_| "invalid --limit".to_string())?;
            }
            arg if arg.starts_with('-') => return Err(format!("unknown flag: {arg}")),
            word => {
                if !query.is_empty() {
                    query.push(' ');
                }
                query.push_str(word);
            }
        }
        i += 1;
    }
    Ok(Command::Search { query, site, limit })
}

fn parse_get(rest: &[&str]) -> Result<Command, String> {
    let mut item_id: Option<String> = None;
    let mut field = "password".to_string();
    let mut reason = "CLI secret read".to_string();
    let mut i = 0usize;
    while i < rest.len() {
        match rest[i] {
            "--field" => {
                i += 1;
                field = rest.get(i).ok_or("--field requires password, totp, or key")?.to_string();
            }
            "--reason" => {
                i += 1;
                reason = rest.get(i).ok_or("--reason requires text")?.to_string();
            }
            arg if arg.starts_with('-') => return Err(format!("unknown flag: {arg}")),
            id => item_id = Some(id.to_string()),
        }
        i += 1;
    }
    let item_id = item_id.ok_or("usage: kh get <item_id> [--field password|totp|key] [--reason text]")?;
    Ok(Command::Get { item_id, field, reason })
}

fn parse_generate(rest: &[&str]) -> Result<Command, String> {
    let mut length = 24usize;
    let mut uppercase = true;
    let mut lowercase = true;
    let mut digits = true;
    let mut symbols = true;
    let mut i = 0usize;
    while i < rest.len() {
        match rest[i] {
            "--length" => {
                i += 1;
                let raw = rest.get(i).ok_or("--length requires a number")?;
                length = raw.parse::<usize>().map_err(|_| "invalid --length".to_string())?;
            }
            "--no-uppercase" => uppercase = false,
            "--no-lowercase" => lowercase = false,
            "--no-digits" => digits = false,
            "--no-symbols" => symbols = false,
            other => return Err(format!("unknown flag: {other}")),
        }
        i += 1;
    }
    Ok(Command::Generate { length, uppercase, lowercase, digits, symbols })
}

pub fn usage() -> &'static str {
    "Usage: kh [--endpoint PATH] [--profile NAME] [--token-file PATH] <command>\n\
     Commands:\n  \
       status\n  \
       search [query] [--site DOMAIN] [--limit N]\n  \
       get <item_id> [--field password|totp|key] [--reason TEXT]\n  \
       generate [--length N] [--no-uppercase] [--no-lowercase] [--no-digits] [--no-symbols]\n  \
       profile <list|add|remove>"
}

pub fn resolve_endpoint(override_path: Option<&str>) -> Result<IpcEndpoint, String> {
    #[cfg(windows)]
    {
        if let Some(p) = override_path {
            return Ok(IpcEndpoint::named_pipe(p));
        }
        let sid = default_windows_sid().ok_or_else(|| "cannot determine Windows SID; pass --endpoint".to_string())?;
        Ok(IpcEndpoint::named_pipe(format!(r"\\.\pipe\keyhaven-{sid}")))
    }
    #[cfg(unix)]
    {
        if let Some(p) = override_path {
            return Ok(IpcEndpoint::unix(PathBuf::from(p)));
        }
        let dir = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/tmp"));
        Ok(IpcEndpoint::unix(dir.join("keyhaven.sock")))
    }
}

#[cfg(windows)]
fn default_windows_sid() -> Option<String> {
    let out = std::process::Command::new("whoami").args(["/user", "/fo", "csv", "/nh"]).output().ok()?;
    let txt = String::from_utf8_lossy(&out.stdout);
    txt.split('"').find(|part| part.starts_with("S-1-")).map(str::to_string)
}

pub async fn run_with_args<W: Write>(args: &[String], clients_dir: Option<&Path>, out: &mut W) -> Result<(), String> {
    let parsed = parse_args(args)?;

    // Profiles can NEVER be created or modified over the pipe (PLAN.md §7 / §11).
    if let Command::ProfileHelp { sub } = parsed.cmd {
        return Err(format!(
            "profile '{sub}' must be performed inside the Keyhaven desktop app UI; the named pipe never creates, edits, or removes profiles."
        ));
    }

    let token_b64 = if let Some(ref tf) = parsed.token_file {
        Zeroizing::new(
            std::fs::read_to_string(tf)
                .map_err(|e| format!("failed to read token file {}: {e}", tf.display()))?
                .trim()
                .to_string(),
        )
    } else {
        let dir = clients_dir.map(Path::to_path_buf).unwrap_or_else(default_clients_dir);
        read_profile_token_file(&dir, &parsed.profile)
            .map_err(|e| format!("failed to load token for profile '{}': {e}", parsed.profile))?
    };

    let endpoint = resolve_endpoint(parsed.endpoint.as_deref())?;
    let mut client = IpcClient::connect(&endpoint, &parsed.profile, &token_b64)
        .await
        .map_err(|e| format!("cannot connect to Keyhaven: {e}"))?;

    match parsed.cmd {
        Command::Status => {
            let val = client.call("status", &serde_json::json!({})).await.map_err(|e| e.to_string())?;
            writeln!(out, "{val}").map_err(|e| e.to_string())?;
        }
        Command::Search { query, site, limit } => {
            let val = client
                .call("items.search", &SearchParams { query, site, limit: Some(limit) })
                .await
                .map_err(|e| e.to_string())?;
            writeln!(out, "{val}").map_err(|e| e.to_string())?;
        }
        Command::Get { item_id, field, reason } => {
            let val = client
                .call("reveal.request", &RevealRequestParams { item_id, field, reason, tab_origin: None })
                .await
                .map_err(|e| e.to_string())?;
            let status = val.get("status").and_then(|v| v.as_str()).unwrap_or("denied");
            if status != "approved" {
                return Err(format!("secret access {status}"));
            }
            let secret = Zeroizing::new(
                val.get("value")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "missing secret value".to_string())?
                    .to_string(),
            );
            writeln!(out, "{}", *secret).map_err(|e| e.to_string())?;
        }
        Command::Generate { length, uppercase, lowercase, digits, symbols } => {
            let val = client
                .call("generate", &GenerateParams { length, uppercase, lowercase, digits, symbols })
                .await
                .map_err(|e| e.to_string())?;
            let pw = Zeroizing::new(
                val.get("password").and_then(|v| v.as_str()).ok_or_else(|| "missing password".to_string())?.to_string(),
            );
            writeln!(out, "{}", *pw).map_err(|e| e.to_string())?;
        }
        Command::ProfileHelp { .. } => unreachable!(),
    }
    Ok(())
}
