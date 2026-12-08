use crate::profiles::ProfileKind;
use std::path::{Path, PathBuf};

/// Verified OS identity of the peer connected on the IPC pipe/socket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerInfo {
    pub pid: u32,
    pub exe: PathBuf,
    pub ancestors: Vec<PathBuf>,
}

/// Allowlist enforcing which binaries (and ancestor browsers) can connect and claim each profile kind.
#[derive(Clone, Debug, Default)]
pub struct PeerAllowlist {
    pub ai_exes: Vec<PathBuf>,
    pub cli_exes: Vec<PathBuf>,
    pub native_host_exes: Vec<PathBuf>,
    pub browser_ancestors: Vec<PathBuf>,
}

impl PeerAllowlist {
    /// Allows a single trusted executable path for all profile kinds (useful in tests).
    pub fn for_single_exe_all_kinds(exe: PathBuf) -> Self {
        Self {
            ai_exes: vec![exe.clone()],
            cli_exes: vec![exe.clone()],
            native_host_exes: vec![exe],
            browser_ancestors: Vec::new(),
        }
    }

    /// Standard Windows per-machine install allowlist per PLAN.md §7.
    pub fn default_windows_install() -> Self {
        let install_dir = PathBuf::from(r"C:\Program Files\Keyhaven");
        Self {
            ai_exes: vec![install_dir.join("keyhaven-mcp.exe"), PathBuf::from("node.exe")],
            cli_exes: vec![install_dir.join("kh.exe")],
            native_host_exes: vec![install_dir.join("kh-native-host.exe")],
            browser_ancestors: vec![PathBuf::from("chrome.exe"), PathBuf::from("msedge.exe")],
        }
    }

    /// Returns true if the connected process matches at least one configured allowlist entry.
    pub fn is_connected_peer_allowed(&self, peer: &PeerInfo) -> bool {
        self.is_allowed(ProfileKind::Ai, peer)
            || self.is_allowed(ProfileKind::Cli, peer)
            || self.is_allowed(ProfileKind::Extension, peer)
    }

    /// Returns true if `peer` is authorized to authenticate as `kind`.
    pub fn is_allowed(&self, kind: ProfileKind, peer: &PeerInfo) -> bool {
        match kind {
            ProfileKind::Ai => matches_any_exe(&peer.exe, &self.ai_exes),
            ProfileKind::Cli => matches_any_exe(&peer.exe, &self.cli_exes),
            ProfileKind::Extension => {
                if !matches_any_exe(&peer.exe, &self.native_host_exes) {
                    return false;
                }
                if self.browser_ancestors.is_empty() {
                    return true;
                }
                peer.ancestors.iter().any(|anc| matches_any_exe(anc, &self.browser_ancestors))
            }
        }
    }
}

fn matches_any_exe(actual: &Path, allowed: &[PathBuf]) -> bool {
    let actual_canon = std::fs::canonicalize(actual).unwrap_or_else(|_| actual.to_path_buf());
    allowed.iter().any(|entry| {
        if entry.components().count() == 1 {
            // Bare binary name (e.g. `chrome.exe`, `node.exe`) matches filename case-insensitively on Windows.
            return match (actual.file_name().and_then(|s| s.to_str()), entry.to_str()) {
                (Some(a), Some(b)) => {
                    if cfg!(windows) {
                        a.eq_ignore_ascii_case(b)
                    } else {
                        a == b
                    }
                }
                _ => false,
            };
        }
        let entry_canon = std::fs::canonicalize(entry).unwrap_or_else(|_| entry.clone());
        if cfg!(windows) {
            actual_canon.to_string_lossy().eq_ignore_ascii_case(&entry_canon.to_string_lossy())
        } else {
            actual_canon == entry_canon
        }
    })
}

#[cfg(unix)]
pub fn identify_unix_peer(stream: &tokio::net::UnixStream) -> std::io::Result<PeerInfo> {
    let cred = stream.peer_cred()?;
    let pid_i32 = cred.pid().ok_or_else(|| std::io::Error::other("missing peer PID"))?;
    let pid = u32::try_from(pid_i32).map_err(|_| std::io::Error::other("invalid peer PID"))?;
    let exe = std::fs::read_link(format!("/proc/{pid}/exe"))?;

    let mut ancestors = Vec::new();
    let mut cur = pid;
    for _ in 0..8 {
        let Some(ppid) = read_proc_ppid(cur) else {
            break;
        };
        if ppid == 0 || ppid == cur {
            break;
        }
        if let Ok(path) = std::fs::read_link(format!("/proc/{ppid}/exe")) {
            ancestors.push(path);
        }
        cur = ppid;
    }
    Ok(PeerInfo { pid, exe, ancestors })
}

#[cfg(unix)]
fn read_proc_ppid(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = stat.rfind(')')?;
    let after = stat.get(rparen + 2..)?;
    let mut fields = after.split_whitespace();
    let _state = fields.next()?;
    fields.next()?.parse::<u32>().ok()
}

#[cfg(windows)]
pub fn identify_windows_peer(server: &tokio::net::windows::named_pipe::NamedPipeServer) -> std::io::Result<PeerInfo> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    let raw = server.as_raw_handle();
    let peer = kh_win::peer::identify(HANDLE(raw)).map_err(|e| std::io::Error::other(e.to_string()))?;
    Ok(PeerInfo { pid: peer.pid, exe: peer.exe, ancestors: peer.ancestors })
}
