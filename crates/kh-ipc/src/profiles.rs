use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use kh_core::store::now_utc_rfc3339;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileKind {
    Ai,
    Extension,
    Cli,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scopes {
    pub read: bool,
    pub write: bool,
    pub fill: bool,
    pub reveal: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ClientProfile {
    pub id: String,
    pub kind: ProfileKind,
    pub scopes: Scopes,
    pub enabled: bool,
    pub token_b64: Zeroizing<String>,
    pub created_at: String,
}

impl std::fmt::Debug for ClientProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientProfile")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("scopes", &self.scopes)
            .field("enabled", &self.enabled)
            .field("token_b64", &"[hidden]")
            .field("created_at", &self.created_at)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfilePublicInfo {
    pub id: String,
    pub kind: ProfileKind,
    pub scopes: Scopes,
    pub enabled: bool,
    pub created_at: String,
}

impl From<&ClientProfile> for ProfilePublicInfo {
    fn from(p: &ClientProfile) -> Self {
        Self { id: p.id.clone(), kind: p.kind, scopes: p.scopes, enabled: p.enabled, created_at: p.created_at.clone() }
    }
}

pub struct CreatedProfile {
    pub info: ProfilePublicInfo,
    pub token_b64: Zeroizing<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ProfileStore {
    pub profiles: BTreeMap<String, ClientProfile>,
}

impl ProfileStore {
    pub fn create_profile(&mut self, id: &str, kind: ProfileKind, scopes: Scopes) -> Result<CreatedProfile, String> {
        let valid_id =
            !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !valid_id {
            return Err("profile id must be 1..=64 ASCII alphanumeric, '-' or '_' characters".into());
        }
        if self.profiles.contains_key(id) {
            return Err(format!("profile already exists: {id}"));
        }
        let mut raw_token = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *raw_token).expect("operating system randomness");
        let token_b64 = Zeroizing::new(B64.encode(*raw_token));
        let profile = ClientProfile {
            id: id.to_string(),
            kind,
            scopes,
            enabled: true,
            token_b64: token_b64.clone(),
            created_at: now_utc_rfc3339(),
        };
        let info = ProfilePublicInfo::from(&profile);
        self.profiles.insert(id.to_string(), profile);
        Ok(CreatedProfile { info, token_b64 })
    }

    pub fn revoke_profile(&mut self, id: &str) -> bool {
        self.profiles.remove(id).is_some()
    }

    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> bool {
        let Some(p) = self.profiles.get_mut(id) else {
            return false;
        };
        p.enabled = enabled;
        true
    }

    pub fn get(&self, id: &str) -> Option<&ClientProfile> {
        self.profiles.get(id)
    }

    pub fn decode_token(&self, id: &str) -> Option<Zeroizing<Vec<u8>>> {
        let p = self.profiles.get(id)?;
        if !p.enabled {
            return None;
        }
        B64.decode(p.token_b64.as_str()).ok().map(Zeroizing::new)
    }

    pub fn list_public(&self) -> Vec<ProfilePublicInfo> {
        self.profiles.values().map(ProfilePublicInfo::from).collect()
    }
}

/// Default directory for per-client pairing tokens (`%LOCALAPPDATA%\Keyhaven\clients` on Windows).
pub fn default_clients_dir() -> PathBuf {
    #[cfg(windows)]
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        return PathBuf::from(local).join("Keyhaven").join("clients");
    }
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        return PathBuf::from(home).join(".keyhaven").join("clients");
    }
    PathBuf::from(".keyhaven-clients")
}

/// Writes `{dir}/{profile}.token` with restrictive permissions (`0o600` on Unix).
pub fn write_profile_token_file(dir: &Path, profile: &str, token_b64: &str) -> io::Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(format!("{profile}.token"));
    std::fs::write(&path, format!("{token_b64}\n"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(path)
}

pub fn read_profile_token_file(dir: &Path, profile: &str) -> io::Result<Zeroizing<String>> {
    let path = dir.join(format!("{profile}.token"));
    let contents = Zeroizing::new(std::fs::read_to_string(path)?);
    Ok(Zeroizing::new(contents.trim().to_string()))
}

const PAIRING_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

#[derive(Clone)]
pub struct ExtensionPairingCode {
    pub code: Zeroizing<String>,
    pub expires_at_ms: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PairingChallengeDoc {
    code_hash: String,
    expires_at_ms: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExtensionSessionDoc {
    session_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mac_b64: Option<String>,
}

fn extension_session_mac(clients_dir: &Path, profile: &str, session_hash: &str) -> Option<String> {
    let token = read_profile_token_file(clients_dir, profile).ok()?;
    let key = B64.decode(token.as_bytes()).ok()?;
    let mut hex = String::with_capacity(64);
    for b in kh_core::handshake::core_proof(&key, profile.as_bytes(), session_hash.as_bytes()) {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Some(hex)
}

fn now_unix_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

fn set_private_perms(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    let _ = path;
    Ok(())
}

fn sha256_b64(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    B64.encode(h.finalize())
}

fn normalize_pairing_code(code: &str) -> Zeroizing<String> {
    let clean: String =
        code.trim().chars().filter(|c| !c.is_whitespace() && *c != '-').map(|c| c.to_ascii_uppercase()).collect();
    Zeroizing::new(clean)
}

/// Generates a one-time pairing code (`XXXX-XXXX`) and stores its SHA-256 challenge at `{dir}/{profile}.pair`.
pub fn create_extension_pairing_challenge(
    clients_dir: &Path,
    profile: &str,
    ttl: Duration,
) -> io::Result<ExtensionPairingCode> {
    std::fs::create_dir_all(clients_dir)?;
    let mut rnd = Zeroizing::new([0u8; 8]);
    getrandom::fill(&mut *rnd).expect("operating system randomness");
    let mut raw = Zeroizing::new(String::with_capacity(8));
    for b in rnd.iter() {
        let idx = (*b as usize) % PAIRING_ALPHABET.len();
        raw.push(PAIRING_ALPHABET[idx] as char);
    }
    let formatted = Zeroizing::new(format!("{}-{}", &raw[..4], &raw[4..]));
    let expires_at_ms = now_unix_ms().saturating_add(ttl.as_millis() as u64);
    let doc = PairingChallengeDoc { code_hash: sha256_b64(raw.as_bytes()), expires_at_ms };
    let path = clients_dir.join(format!("{profile}.pair"));
    std::fs::write(&path, serde_json::to_vec(&doc).map_err(io::Error::other)?)?;
    set_private_perms(&path)?;
    Ok(ExtensionPairingCode { code: formatted, expires_at_ms })
}

/// Verifies a one-time pairing code in constant time, deletes `{profile}.pair`, and mints a paired session token.
pub fn verify_and_consume_pairing_code(
    clients_dir: &Path,
    profile: &str,
    code: &str,
) -> Result<Zeroizing<String>, String> {
    let pair_path = clients_dir.join(format!("{profile}.pair"));
    let raw_doc = std::fs::read(&pair_path).map_err(|_| "no pending extension pairing code".to_string())?;
    let doc: PairingChallengeDoc =
        serde_json::from_slice(&raw_doc).map_err(|_| "invalid pairing challenge".to_string())?;
    if now_unix_ms() > doc.expires_at_ms {
        let _ = std::fs::remove_file(&pair_path);
        return Err("pairing code has expired".to_string());
    }
    let normalized = normalize_pairing_code(code);
    let expected = B64.decode(doc.code_hash.as_bytes()).map_err(|_| "corrupt pairing hash".to_string())?;
    let mut hasher = Sha256::new();
    hasher.update(normalized.as_bytes());
    let actual = Zeroizing::new(hasher.finalize().to_vec());
    if actual.len() != expected.len() || actual.ct_eq(&expected).unwrap_u8() != 1 {
        return Err("invalid pairing code".to_string());
    }
    // Single-use: remove challenge before returning session token.
    std::fs::remove_file(&pair_path).map_err(|e| format!("failed to consume pairing challenge: {e}"))?;

    let mut session_bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *session_bytes).expect("operating system randomness");
    let session_token = Zeroizing::new(B64.encode(*session_bytes));
    let session_hash = sha256_b64(session_token.as_bytes());
    let mac_b64 = extension_session_mac(clients_dir, profile, &session_hash);
    let session_doc = ExtensionSessionDoc { session_hash, mac_b64 };
    let sess_path = clients_dir.join(format!("{profile}.ext-paired"));
    std::fs::write(&sess_path, serde_json::to_vec(&session_doc).map_err(|e| e.to_string())?)
        .map_err(|e| format!("failed to persist extension session: {e}"))?;
    set_private_perms(&sess_path).map_err(|e| format!("failed to protect extension session: {e}"))?;
    Ok(session_token)
}

/// Verifies a previously issued extension session token in constant time against `{dir}/{profile}.ext-paired`.
pub fn verify_extension_session_token(clients_dir: &Path, profile: &str, session_token: &str) -> bool {
    let sess_path = clients_dir.join(format!("{profile}.ext-paired"));
    let Ok(raw_doc) = std::fs::read(&sess_path) else {
        return false;
    };
    let Ok(doc) = serde_json::from_slice::<ExtensionSessionDoc>(&raw_doc) else {
        return false;
    };
    if let Some(expected_mac) = extension_session_mac(clients_dir, profile, &doc.session_hash) {
        let Some(actual_mac) = doc.mac_b64.as_deref() else {
            return false;
        };
        if actual_mac.len() != expected_mac.len()
            || actual_mac.as_bytes().ct_eq(expected_mac.as_bytes()).unwrap_u8() != 1
        {
            return false;
        }
    }
    let Ok(expected) = B64.decode(doc.session_hash.as_bytes()) else {
        return false;
    };
    let mut hasher = Sha256::new();
    hasher.update(session_token.trim().as_bytes());
    let actual = Zeroizing::new(hasher.finalize().to_vec());
    actual.len() == expected.len() && actual.ct_eq(&expected).unwrap_u8() == 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extension_pairing_is_single_use_and_verified_in_constant_time() {
        let dir = tempfile::tempdir().unwrap();
        let challenge =
            create_extension_pairing_challenge(dir.path(), "browser-extension", Duration::from_secs(120)).unwrap();
        assert_eq!(challenge.code.len(), 9);
        assert!(verify_and_consume_pairing_code(dir.path(), "browser-extension", "WRONG-CODE").is_err());

        let token =
            verify_and_consume_pairing_code(dir.path(), "browser-extension", &challenge.code.to_lowercase()).unwrap();
        assert!(verify_extension_session_token(dir.path(), "browser-extension", &token));
        assert!(!verify_extension_session_token(dir.path(), "browser-extension", "bad-token"));

        // Replay of the already-consumed pairing code must fail.
        assert!(verify_and_consume_pairing_code(dir.path(), "browser-extension", &challenge.code).is_err());

        // When profile token exists, tampering `.ext-paired` without knowing `{profile}.token` must fail HMAC check.
        let profile_tok = B64.encode([42u8; 32]);
        write_profile_token_file(dir.path(), "browser-extension", &profile_tok).unwrap();
        let ch2 =
            create_extension_pairing_challenge(dir.path(), "browser-extension", Duration::from_secs(120)).unwrap();
        let tok2 = verify_and_consume_pairing_code(dir.path(), "browser-extension", &ch2.code).unwrap();
        assert!(verify_extension_session_token(dir.path(), "browser-extension", &tok2));

        let forged_hash = sha256_b64(b"attacker-session-token");
        std::fs::write(
            dir.path().join("browser-extension.ext-paired"),
            format!(r#"{{"sessionHash":"{forged_hash}"}}"#),
        )
        .unwrap();
        assert!(!verify_extension_session_token(dir.path(), "browser-extension", "attacker-session-token"));
    }
}
