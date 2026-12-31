use crate::profiles::ProfileKind;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;

/// Trust policy for Windows peer binaries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryTrustMode {
    /// Production default: require a valid Authenticode signature (`WinVerifyTrust`).
    #[default]
    SignedOnly,
    /// Personal-use fallback until a code-signing certificate is provisioned:
    /// accept a valid Authenticode signature OR a matching install-time/first-run SHA-256 pin.
    SignedOrPinnedSha256,
}

/// SHA-256 binary pin store recorded at install time or first run for unsigned personal-use builds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryPinStore {
    pub version: u32,
    pub pins: BTreeMap<String, String>,
}

impl Default for BinaryPinStore {
    fn default() -> Self {
        Self { version: 1, pins: BTreeMap::new() }
    }
}

/// Strips the Windows `\\?\` verbatim canonicalization prefix when running on Windows.
pub fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    if cfg!(windows) {
        let s = path.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

impl BinaryPinStore {
    /// Canonicalizes and normalizes an executable path for pin-map lookup.
    pub fn normalize_path(path: &Path) -> String {
        let canon = strip_windows_verbatim_prefix(&std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()));
        let raw = canon.to_string_lossy();
        if cfg!(windows) { raw.to_ascii_lowercase() } else { raw.into_owned() }
    }

    /// Computes lowercase hex SHA-256 over the contents of `path`.
    pub fn sha256_file(path: &Path) -> io::Result<String> {
        let mut file = std::fs::File::open(path)?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(64);
        for byte in digest {
            let _ = write!(&mut hex, "{byte:02x}");
        }
        Ok(hex)
    }

    /// Loads a persisted pin store from JSON on disk.
    pub fn load(path: &Path) -> io::Result<Self> {
        let raw = std::fs::read_to_string(path)?;
        let store: Self = serde_json::from_str(&raw).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if store.version != 1 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "unsupported binary pin store version"));
        }
        Ok(store)
    }

    /// Persists the pin store to disk (`0o600` on Unix).
    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        std::fs::write(path, json)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    /// Computes and records/updates the SHA-256 pin for `exe` (intended for explicit install-time pinning).
    pub fn insert_file(&mut self, exe: &Path) -> io::Result<String> {
        let key = Self::normalize_path(exe);
        let hash = Self::sha256_file(exe)?;
        self.pins.insert(key, hash.clone());
        Ok(hash)
    }

    /// Records a first-run pin for `exe` only if the file exists and has no prior pin (never silently overwrites).
    pub fn record_if_missing(&mut self, exe: &Path) -> io::Result<bool> {
        if !exe.is_file() {
            return Ok(false);
        }
        let key = Self::normalize_path(exe);
        if self.pins.contains_key(&key) {
            return Ok(false);
        }
        let hash = Self::sha256_file(exe)?;
        self.pins.insert(key, hash);
        Ok(true)
    }

    /// Loads or initializes `pin_file` and records missing pins for standard Keyhaven binaries in `dirs`.
    pub fn record_install_dirs(dirs: &[&Path], pin_file: &Path) -> io::Result<Self> {
        let existed = pin_file.exists();
        let mut store = if existed { Self::load(pin_file)? } else { Self::default() };
        let mut changed = !existed;
        for dir in dirs {
            for bin in ["Keyhaven.exe", "keyhaven_desktop.exe", "kh.exe", "kh-native-host.exe", "keyhaven-mcp.exe"] {
                if store.record_if_missing(&dir.join(bin))? {
                    changed = true;
                }
            }
        }
        if changed {
            store.save(pin_file)?;
        }
        Ok(store)
    }

    /// Verifies in constant time that `exe` has a stored pin whose SHA-256 matches the file on disk.
    pub fn verify(&self, exe: &Path) -> bool {
        let key = Self::normalize_path(exe);
        let Some(expected) = self.pins.get(&key) else {
            return false;
        };
        if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        let Ok(actual) = Self::sha256_file(exe) else {
            return false;
        };
        let expected_lower = expected.to_ascii_lowercase();
        actual.len() == expected_lower.len() && actual.as_bytes().ct_eq(expected_lower.as_bytes()).unwrap_u8() == 1
    }
}

/// Default location for install-time / first-run SHA-256 binary pins (`KEYHAVEN_BINARY_PINS` overrides).
pub fn default_pins_path() -> PathBuf {
    if let Some(p) = std::env::var_os("KEYHAVEN_BINARY_PINS") {
        return PathBuf::from(p);
    }
    #[cfg(windows)]
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        return PathBuf::from(local).join("Keyhaven").join("binary-pins.json");
    }
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
        return PathBuf::from(xdg).join("keyhaven").join("binary-pins.json");
    }
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    home.join(".local").join("share").join("keyhaven").join("binary-pins.json")
}

/// Verified OS identity of the peer connected on the IPC pipe/socket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerInfo {
    pub pid: u32,
    pub exe: PathBuf,
    pub ancestors: Vec<PathBuf>,
    pub authenticode_valid: bool,
    pub ancestors_authenticode_valid: Vec<bool>,
}

/// Allowlist enforcing which binaries (and ancestor browsers) can connect and claim each profile kind.
#[derive(Clone, Debug, Default)]
pub struct PeerAllowlist {
    pub ai_exes: Vec<PathBuf>,
    pub cli_exes: Vec<PathBuf>,
    pub native_host_exes: Vec<PathBuf>,
    pub browser_ancestors: Vec<PathBuf>,
    pub require_authenticode: bool,
    pub trust_mode: BinaryTrustMode,
    pub binary_pins: Option<BinaryPinStore>,
}

impl PeerAllowlist {
    /// Allows a single trusted executable path for all profile kinds (useful in tests).
    pub fn for_single_exe_all_kinds(exe: PathBuf) -> Self {
        Self {
            ai_exes: vec![exe.clone()],
            cli_exes: vec![exe.clone()],
            native_host_exes: vec![exe],
            browser_ancestors: Vec::new(),
            require_authenticode: false,
            trust_mode: BinaryTrustMode::SignedOnly,
            binary_pins: None,
        }
    }

    /// Standard Windows per-machine install allowlist per PLAN.md §7.
    /// Every path points under protected `Program Files` directories and requires a valid Authenticode signature.
    pub fn default_windows_install() -> Self {
        Self {
            ai_exes: vec![PathBuf::from(r"C:\Program Files\Keyhaven\keyhaven-mcp.exe")],
            cli_exes: vec![PathBuf::from(r"C:\Program Files\Keyhaven\kh.exe")],
            native_host_exes: vec![PathBuf::from(r"C:\Program Files\Keyhaven\kh-native-host.exe")],
            browser_ancestors: vec![
                PathBuf::from(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
                PathBuf::from(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
                PathBuf::from(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
                PathBuf::from(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
            ],
            require_authenticode: true,
            trust_mode: BinaryTrustMode::SignedOnly,
            binary_pins: None,
        }
    }

    /// Personal-use Windows install allowlist: enforces the same protected `Program Files` paths and accepts
    /// either a valid Authenticode signature (unchanged) or an exact install-time/first-run SHA-256 pin.
    pub fn default_windows_personal_or_signed(pins: BinaryPinStore) -> Self {
        Self {
            trust_mode: BinaryTrustMode::SignedOrPinnedSha256,
            binary_pins: Some(pins),
            ..Self::default_windows_install()
        }
    }

    /// Personal-use Windows allowlist scoped to an explicit `install_dir` (e.g., an isolated release staging dir),
    /// still requiring Authenticode or an exact SHA-256 pin and signed browser ancestors.
    pub fn windows_personal_for_dir(install_dir: &Path, pins: BinaryPinStore) -> Self {
        Self {
            ai_exes: vec![install_dir.join("keyhaven-mcp.exe")],
            cli_exes: vec![install_dir.join("kh.exe")],
            native_host_exes: vec![install_dir.join("kh-native-host.exe")],
            trust_mode: BinaryTrustMode::SignedOrPinnedSha256,
            binary_pins: Some(pins),
            ..Self::default_windows_install()
        }
    }

    /// Returns true if `exe` satisfies the configured signature/pin trust policy.
    pub fn is_binary_trusted(&self, exe: &Path, authenticode_valid: bool) -> bool {
        if !self.require_authenticode {
            return true;
        }
        if authenticode_valid {
            return true;
        }
        match self.trust_mode {
            BinaryTrustMode::SignedOnly => false,
            BinaryTrustMode::SignedOrPinnedSha256 => self.binary_pins.as_ref().is_some_and(|store| store.verify(exe)),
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
        if !self.is_binary_trusted(&peer.exe, peer.authenticode_valid) {
            return false;
        }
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
                let Some((parent, parent_signed)) = effective_browser_parent(peer) else {
                    return false;
                };
                matches_any_exe(parent, &self.browser_ancestors) && self.is_binary_trusted(parent, parent_signed)
            }
        }
    }
}

fn effective_browser_parent(peer: &PeerInfo) -> Option<(&Path, bool)> {
    let first = peer.ancestors.first()?;
    if cfg!(windows) {
        let sys_root =
            std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let cmd_exe = sys_root.join("System32").join("cmd.exe");
        let first_norm = strip_windows_verbatim_prefix(&std::fs::canonicalize(first).unwrap_or_else(|_| first.clone()));
        let cmd_norm = strip_windows_verbatim_prefix(&std::fs::canonicalize(&cmd_exe).unwrap_or(cmd_exe));
        if first_norm.to_string_lossy().eq_ignore_ascii_case(&cmd_norm.to_string_lossy()) {
            let second = peer.ancestors.get(1)?;
            let second_signed = peer.ancestors_authenticode_valid.get(1).copied().unwrap_or(false);
            return Some((second.as_path(), second_signed));
        }
    }
    let first_signed = peer.ancestors_authenticode_valid.first().copied().unwrap_or(false);
    Some((first.as_path(), first_signed))
}

fn matches_any_exe(actual: &Path, allowed: &[PathBuf]) -> bool {
    let actual_canon =
        strip_windows_verbatim_prefix(&std::fs::canonicalize(actual).unwrap_or_else(|_| actual.to_path_buf()));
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
        let entry_canon =
            strip_windows_verbatim_prefix(&std::fs::canonicalize(entry).unwrap_or_else(|_| entry.clone()));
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
    let ancestors_authenticode_valid = vec![true; ancestors.len()];
    Ok(PeerInfo { pid, exe, ancestors, authenticode_valid: true, ancestors_authenticode_valid })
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
    Ok(PeerInfo {
        pid: peer.pid,
        exe: peer.exe,
        ancestors: peer.ancestors,
        authenticode_valid: peer.authenticode_valid,
        ancestors_authenticode_valid: peer.ancestors_authenticode_valid,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_windows_allowlist_requires_authenticode_and_protected_program_files_paths() {
        let allowlist = PeerAllowlist::default_windows_install();
        assert!(allowlist.require_authenticode);

        let signed_cli = PeerInfo {
            pid: 100,
            exe: PathBuf::from(r"C:\Program Files\Keyhaven\kh.exe"),
            ancestors: Vec::new(),
            authenticode_valid: true,
            ancestors_authenticode_valid: Vec::new(),
        };
        assert!(allowlist.is_allowed(ProfileKind::Cli, &signed_cli));

        let unsigned_cli = PeerInfo { authenticode_valid: false, ..signed_cli.clone() };
        assert!(!allowlist.is_allowed(ProfileKind::Cli, &unsigned_cli));

        let user_writable_node = PeerInfo {
            pid: 101,
            exe: PathBuf::from(r"C:\Users\juel\Temp\node.exe"),
            ancestors: Vec::new(),
            authenticode_valid: true,
            ancestors_authenticode_valid: Vec::new(),
        };
        assert!(!allowlist.is_allowed(ProfileKind::Ai, &user_writable_node));

        let generic_node = PeerInfo {
            pid: 102,
            exe: PathBuf::from(r"C:\Program Files\nodejs\node.exe"),
            ancestors: Vec::new(),
            authenticode_valid: true,
            ancestors_authenticode_valid: Vec::new(),
        };
        assert!(!allowlist.is_allowed(ProfileKind::Ai, &generic_node));

        let signed_mcp = PeerInfo {
            pid: 103,
            exe: PathBuf::from(r"C:\Program Files\Keyhaven\keyhaven-mcp.exe"),
            ancestors: Vec::new(),
            authenticode_valid: true,
            ancestors_authenticode_valid: Vec::new(),
        };
        assert!(allowlist.is_allowed(ProfileKind::Ai, &signed_mcp));

        let signed_native_host_valid_browser = PeerInfo {
            pid: 200,
            exe: PathBuf::from(r"C:\Program Files\Keyhaven\kh-native-host.exe"),
            ancestors: vec![PathBuf::from(r"C:\Program Files\Google\Chrome\Application\chrome.exe")],
            authenticode_valid: true,
            ancestors_authenticode_valid: vec![true],
        };
        assert!(allowlist.is_allowed(ProfileKind::Extension, &signed_native_host_valid_browser));

        let native_host_user_browser = PeerInfo {
            ancestors: vec![PathBuf::from(r"C:\Users\juel\Temp\chrome.exe")],
            ..signed_native_host_valid_browser.clone()
        };
        assert!(!allowlist.is_allowed(ProfileKind::Extension, &native_host_user_browser));

        let native_host_unsigned_browser =
            PeerInfo { ancestors_authenticode_valid: vec![false], ..signed_native_host_valid_browser.clone() };
        assert!(!allowlist.is_allowed(ProfileKind::Extension, &native_host_unsigned_browser));

        let native_host_spoofed_grandparent = PeerInfo {
            ancestors: vec![
                PathBuf::from(r"C:\Users\juel\evil-launcher.exe"),
                PathBuf::from(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            ],
            ancestors_authenticode_valid: vec![true, true],
            ..signed_native_host_valid_browser
        };
        assert!(!allowlist.is_allowed(ProfileKind::Extension, &native_host_spoofed_grandparent));
    }

    #[test]
    fn unsigned_mode_accepts_matching_sha256_pin() {
        let dir = tempfile::tempdir().unwrap();
        let cli = dir.path().join("kh.exe");
        std::fs::write(&cli, b"binary-v1-contents").unwrap();

        let mut pins = BinaryPinStore::default();
        pins.insert_file(&cli).unwrap();

        let allowlist = PeerAllowlist {
            cli_exes: vec![cli.clone()],
            require_authenticode: true,
            trust_mode: BinaryTrustMode::SignedOrPinnedSha256,
            binary_pins: Some(pins),
            ..PeerAllowlist::default()
        };

        let peer = PeerInfo {
            pid: 300,
            exe: cli,
            ancestors: Vec::new(),
            authenticode_valid: false,
            ancestors_authenticode_valid: Vec::new(),
        };
        assert!(allowlist.is_allowed(ProfileKind::Cli, &peer));
    }

    #[test]
    fn unsigned_mode_rejects_mismatched_sha256_pin() {
        let dir = tempfile::tempdir().unwrap();
        let cli = dir.path().join("kh.exe");
        std::fs::write(&cli, b"original-binary").unwrap();

        let mut pins = BinaryPinStore::default();
        pins.insert_file(&cli).unwrap();
        std::fs::write(&cli, b"tampered-binary").unwrap();

        let allowlist = PeerAllowlist {
            cli_exes: vec![cli.clone()],
            require_authenticode: true,
            trust_mode: BinaryTrustMode::SignedOrPinnedSha256,
            binary_pins: Some(pins),
            ..PeerAllowlist::default()
        };

        let peer = PeerInfo {
            pid: 301,
            exe: cli,
            ancestors: Vec::new(),
            authenticode_valid: false,
            ancestors_authenticode_valid: Vec::new(),
        };
        assert!(!allowlist.is_allowed(ProfileKind::Cli, &peer));
    }

    #[test]
    fn unsigned_mode_rejects_missing_pin_and_preserves_signed_path() {
        let dir = tempfile::tempdir().unwrap();
        let unpinned_cli = dir.path().join("unpinned-kh.exe");
        let signed_cli = dir.path().join("signed-kh.exe");
        std::fs::write(&unpinned_cli, b"unpinned").unwrap();
        std::fs::write(&signed_cli, b"signed").unwrap();

        let empty_pins = BinaryPinStore::default();
        let personal_allowlist = PeerAllowlist {
            cli_exes: vec![unpinned_cli.clone(), signed_cli.clone()],
            require_authenticode: true,
            trust_mode: BinaryTrustMode::SignedOrPinnedSha256,
            binary_pins: Some(empty_pins),
            ..PeerAllowlist::default()
        };

        let unsigned_missing_pin = PeerInfo {
            pid: 302,
            exe: unpinned_cli.clone(),
            ancestors: Vec::new(),
            authenticode_valid: false,
            ancestors_authenticode_valid: Vec::new(),
        };
        assert!(!personal_allowlist.is_allowed(ProfileKind::Cli, &unsigned_missing_pin));

        // Signed binaries remain accepted even with an empty pin store.
        let signed_no_pin = PeerInfo {
            pid: 303,
            exe: signed_cli,
            ancestors: Vec::new(),
            authenticode_valid: true,
            ancestors_authenticode_valid: Vec::new(),
        };
        assert!(personal_allowlist.is_allowed(ProfileKind::Cli, &signed_no_pin));

        // SignedOnly never falls back to pins, even if a matching pin exists.
        let mut pins_with_cli = BinaryPinStore::default();
        pins_with_cli.insert_file(&unpinned_cli).unwrap();
        let strict_signed_only = PeerAllowlist {
            cli_exes: vec![unpinned_cli.clone()],
            require_authenticode: true,
            trust_mode: BinaryTrustMode::SignedOnly,
            binary_pins: Some(pins_with_cli),
            ..PeerAllowlist::default()
        };
        assert!(!strict_signed_only.is_allowed(ProfileKind::Cli, &unsigned_missing_pin));
    }

    #[test]
    fn pin_store_persists_and_never_silently_overwrites_existing_pin() {
        let dir = tempfile::tempdir().unwrap();
        let install_dir = dir.path().join("install");
        std::fs::create_dir_all(&install_dir).unwrap();
        let kh = install_dir.join("kh.exe");
        std::fs::write(&kh, b"good-install-v1").unwrap();
        let pin_file = dir.path().join("binary-pins.json");

        let recorded = BinaryPinStore::record_install_dirs(&[&install_dir], &pin_file).unwrap();
        assert!(recorded.verify(&kh));

        // Overwriting the executable later must fail verification and never auto-re-pin.
        std::fs::write(&kh, b"evil-replacement-v2").unwrap();
        let reloaded = BinaryPinStore::record_install_dirs(&[&install_dir], &pin_file).unwrap();
        assert!(!reloaded.verify(&kh));
    }

    #[test]
    fn windows_verbatim_canonical_paths_match_dos_paths() {
        let verbatim = PathBuf::from(r"\\?\C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe");
        let dos = PathBuf::from(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe");
        if cfg!(windows) {
            assert_eq!(strip_windows_verbatim_prefix(&verbatim), dos);
            assert!(matches_any_exe(&verbatim, &[dos]));
        } else {
            assert_eq!(strip_windows_verbatim_prefix(&verbatim), verbatim);
        }
    }

    #[test]
    fn windows_cmd_trampoline_allows_signed_browser_grandparent_and_rejects_untrusted_parent() {
        let allowlist = PeerAllowlist::default_windows_install();
        let nh = PathBuf::from(r"C:\Program Files\Keyhaven\kh-native-host.exe");
        let cmd = PathBuf::from(r"C:\Windows\System32\cmd.exe");
        let edge = PathBuf::from(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe");

        let via_cmd = PeerInfo {
            pid: 400,
            exe: nh.clone(),
            ancestors: vec![cmd.clone(), edge],
            authenticode_valid: true,
            ancestors_authenticode_valid: vec![false, true],
        };
        if cfg!(windows) {
            assert!(allowlist.is_allowed(ProfileKind::Extension, &via_cmd));
        } else {
            assert!(!allowlist.is_allowed(ProfileKind::Extension, &via_cmd));
        }

        // `cmd.exe` spawned by an untrusted user binary must always be rejected.
        let cmd_evil = PeerInfo {
            pid: 401,
            exe: nh,
            ancestors: vec![cmd, PathBuf::from(r"C:\Users\juel\evil.exe")],
            authenticode_valid: true,
            ancestors_authenticode_valid: vec![false, true],
        };
        assert!(!allowlist.is_allowed(ProfileKind::Extension, &cmd_evil));
    }
}
