use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use kh_core::store::now_utc_rfc3339;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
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
