mod android_match;

use android_match::{
    AndroidAppRule, default_pinned_browsers, is_allowlisted_browser, match_native_app, verify_asset_links,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use kh_core::generator::{GeneratorOptions, generate_password as core_generate_password};
use kh_core::item::{AiPolicy, Creator, ItemPayload, Kind, Match, Secret, SiteRule};
use kh_core::keys::{CryptoError, KdfParams, Key, derive_device_unlock_key};
use kh_core::sites::site_matches;
use kh_core::store::Store;
use kh_core::vault::{Vault as CoreVault, VaultError as CoreVaultError};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

uniffi::setup_scaffolding!();

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum FfiError {
    #[error("the vault is locked")]
    Locked,
    #[error("wrong password, Secret Key, or Recovery Key")]
    BadCredentials,
    #[error("validation error: {msg}")]
    Validation { msg: String },
    #[error("item not found: {id}")]
    NotFound { id: String },
    #[error("autofill request denied: {reason}")]
    Denied { reason: String },
    #[error("vault integrity error: {msg}")]
    Integrity { msg: String },
    #[error("i/o error: {msg}")]
    Io { msg: String },
}

impl From<CoreVaultError> for FfiError {
    fn from(err: CoreVaultError) -> Self {
        match err {
            CoreVaultError::Locked => Self::Locked,
            CoreVaultError::Crypto(_) => Self::BadCredentials,
            CoreVaultError::Validation(msg) => Self::Validation { msg: msg.to_string() },
            CoreVaultError::ItemNotFound(id) => Self::NotFound { id },
            CoreVaultError::Store(e) => Self::Io { msg: e.to_string() },
            other => Self::Integrity { msg: other.to_string() },
        }
    }
}

impl From<CryptoError> for FfiError {
    fn from(_: CryptoError) -> Self {
        Self::BadCredentials
    }
}

#[derive(uniffi::Record)]
pub struct CreatedVaultResult {
    pub vault: Arc<Vault>,
    pub vault_id: String,
    pub secret_key_b64: String,
    pub recovery_key_b64: String,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct ItemSummary {
    pub id: String,
    pub title: String,
    pub site: Option<String>,
    pub username: Option<String>,
    pub tags: Vec<String>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct AutofillAppRule {
    pub package_name: String,
    pub cert_sha256_digests: Vec<String>,
}

#[derive(Clone, Debug, uniffi::Record)]
pub struct AndroidAutofillRequest {
    pub caller_package: String,
    pub caller_cert_sha256: String,
    pub web_origin: Option<String>,
    pub allowed_apps: Vec<AutofillAppRule>,
    pub asset_links_json: Option<String>,
}

#[derive(Clone, uniffi::Record)]
pub struct AutofillCredential {
    pub item_id: String,
    pub title: String,
    pub username: Option<String>,
    pub password: String,
}

/// The same Rust core the desktop app runs, exposed to Kotlin via UniFFI.
#[derive(uniffi::Object)]
pub struct Vault {
    core: Mutex<CoreVault>,
}

/// Creates a new SQLite vault at `path` using the default 256 MiB Argon2id KDF.
#[uniffi::export]
pub fn create_vault(path: String, password: String) -> Result<CreatedVaultResult, FfiError> {
    create_vault_with_kdf(&path, &password, KdfParams::default_new())
}

/// Non-exported helper for unit/integration tests so test KDF can run fast without altering production defaults.
pub fn create_vault_with_kdf(path: &str, password: &str, kdf: KdfParams) -> Result<CreatedVaultResult, FfiError> {
    let store = Store::create_file(path).map_err(|e| FfiError::Io { msg: e.to_string() })?;
    let created = CoreVault::create(store, password, Some(kdf))?;
    Ok(CreatedVaultResult {
        vault: Arc::new(Vault { core: Mutex::new(created.vault) }),
        vault_id: created.vault_id,
        secret_key_b64: B64.encode(*created.secret_key),
        recovery_key_b64: B64.encode(*created.recovery_key),
    })
}

#[uniffi::export]
pub fn verify_asset_links_json(asset_links_json: String, package_name: String, cert_sha256: String) -> bool {
    verify_asset_links(&asset_links_json, &package_name, &cert_sha256)
}

#[uniffi::export]
pub fn is_allowlisted_android_browser(package_name: String, cert_sha256: String) -> bool {
    is_allowlisted_browser(&package_name, &default_pinned_browsers(), &cert_sha256)
}

#[uniffi::export]
impl Vault {
    #[uniffi::constructor]
    pub fn open(path: String) -> Result<Arc<Self>, FfiError> {
        let store = Store::open_file(path).map_err(|e| FfiError::Io { msg: e.to_string() })?;
        let core = CoreVault::open(store)?;
        Ok(Arc::new(Self { core: Mutex::new(core) }))
    }

    pub fn unlock_with_password(
        &self,
        password: String,
        secret_key_b64: String,
        min_manifest_counter: Option<u64>,
    ) -> Result<(), FfiError> {
        let sk_bytes = Zeroizing::new(B64.decode(secret_key_b64.trim()).map_err(|_| FfiError::BadCredentials)?);
        let sk: [u8; 16] = sk_bytes.as_slice().try_into().map_err(|_| FfiError::BadCredentials)?;
        let mut core = self.core.lock().unwrap();
        core.unlock(&password, &sk, min_manifest_counter)?;
        Ok(())
    }

    pub fn unlock_with_recovery_key(
        &self,
        recovery_key_b64: String,
        min_manifest_counter: Option<u64>,
    ) -> Result<(), FfiError> {
        let rk = decode_key_32(&recovery_key_b64)?;
        let mut core = self.core.lock().unwrap();
        core.unlock_with_recovery_key(&rk, min_manifest_counter)?;
        Ok(())
    }

    /// Derives the 32-byte device unlock key from the Android Keystore biometric secret and seals `device_vk`.
    pub fn enable_device_key_unlock(&self, keystore_secret: Vec<u8>) -> Result<(), FfiError> {
        let dk = derive_device_unlock_key(&keystore_secret)?;
        let mut core = self.core.lock().unwrap();
        core.enable_quick_unlock(&dk)?;
        Ok(())
    }

    /// Unlocks the vault using a Keystore-backed biometric secret released after `BiometricPrompt`.
    pub fn unlock_with_device_key(
        &self,
        keystore_secret: Vec<u8>,
        min_manifest_counter: Option<u64>,
    ) -> Result<(), FfiError> {
        let dk = derive_device_unlock_key(&keystore_secret)?;
        let mut core = self.core.lock().unwrap();
        core.unlock_with_device_key(&dk, min_manifest_counter)?;
        Ok(())
    }

    pub fn lock(&self) {
        self.core.lock().unwrap().lock();
    }

    pub fn is_unlocked(&self) -> bool {
        self.core.lock().unwrap().is_unlocked()
    }

    pub fn vault_id(&self) -> String {
        self.core.lock().unwrap().vault_id().to_string()
    }

    pub fn search(&self, query: String) -> Result<Vec<ItemSummary>, FfiError> {
        let core = self.core.lock().unwrap();
        let needle = query.trim().to_ascii_lowercase();
        let metas = core.list_meta()?;
        let mut out = Vec::new();
        for meta in metas {
            let rec = core.get_item(&meta.id)?;
            let (site, username) = match &rec.payload.kind {
                Kind::Login { sites, username, .. } => (sites.first().map(|s| s.url.clone()), username.clone()),
                Kind::ApiKey { service, .. } => (service.clone(), None),
                Kind::Passkey { rp_id, .. } => (Some(rp_id.clone()), None),
                Kind::Note {} => (None, None),
            };
            if !needle.is_empty()
                && !rec.payload.title.to_ascii_lowercase().contains(&needle)
                && !site.as_deref().unwrap_or("").to_ascii_lowercase().contains(&needle)
                && !username.as_deref().unwrap_or("").to_ascii_lowercase().contains(&needle)
                && !rec.payload.tags.iter().any(|t| t.to_ascii_lowercase().contains(&needle))
            {
                continue;
            }
            out.push(ItemSummary { id: rec.id, title: rec.payload.title, site, username, tags: rec.payload.tags });
        }
        Ok(out)
    }

    pub fn create_login(
        &self,
        title: String,
        username: Option<String>,
        password: String,
        site_url: String,
        tags: Vec<String>,
    ) -> Result<String, FfiError> {
        let payload = ItemPayload {
            title,
            notes: None,
            tags,
            favorite: false,
            ai: AiPolicy::default(),
            created_by: Creator::You,
            kind: Kind::Login {
                username,
                password: Some(Secret::new(password)),
                sites: vec![SiteRule { url: site_url, matching: Match::Site }],
                totp: None,
                history: Vec::new(),
            },
        };
        let rec = self.core.lock().unwrap().create_item(&payload)?;
        Ok(rec.id)
    }

    pub fn delete_item(&self, item_id: String) -> Result<(), FfiError> {
        self.core.lock().unwrap().delete_item(&item_id)?;
        Ok(())
    }

    pub fn generate_password(
        &self,
        length: u32,
        uppercase: bool,
        lowercase: bool,
        digits: bool,
        symbols: bool,
    ) -> Result<String, FfiError> {
        let opts = GeneratorOptions { length: length as usize, uppercase, lowercase, digits, symbols };
        let pw = core_generate_password(&opts).map_err(|msg| FfiError::Validation { msg: msg.to_string() })?;
        Ok(pw.expose().to_string())
    }

    /// Resolves matching login credentials for Android `AutofillService` or `CredentialProviderService`,
    /// enforcing browser compatibility allowlisting or package + SHA-256 signing-cert / DAL verification.
    pub fn match_for_autofill(&self, req: AndroidAutofillRequest) -> Result<Vec<AutofillCredential>, FfiError> {
        let core = self.core.lock().unwrap();
        if !core.is_unlocked() {
            return Err(FfiError::Locked);
        }

        let rules: Vec<AndroidAppRule> = req
            .allowed_apps
            .iter()
            .map(|r| AndroidAppRule {
                package_name: r.package_name.clone(),
                cert_sha256_digests: r.cert_sha256_digests.clone(),
            })
            .collect();

        if let Some(ref origin) = req.web_origin {
            let mut browser_pins = default_pinned_browsers();
            for custom in &rules {
                if let Some(existing) = browser_pins.iter_mut().find(|r| r.package_name == custom.package_name) {
                    existing.cert_sha256_digests = custom.cert_sha256_digests.clone();
                } else {
                    browser_pins.push(custom.clone());
                }
            }
            if !is_allowlisted_browser(&req.caller_package, &browser_pins, &req.caller_cert_sha256) {
                return Err(FfiError::Denied {
                    reason: format!("browser package '{}' failed compatibility allowlist", req.caller_package),
                });
            }
            let metas = core.list_meta()?;
            let mut out = Vec::new();
            for meta in metas {
                let rec = core.get_item(&meta.id)?;
                if let Kind::Login { username, password: Some(pw), sites, .. } = &rec.payload.kind
                    && sites.iter().any(|s| site_matches(s, origin))
                {
                    out.push(AutofillCredential {
                        item_id: rec.id,
                        title: rec.payload.title,
                        username: username.clone(),
                        password: pw.expose().to_string(),
                    });
                }
            }
            return Ok(out);
        }

        if !match_native_app(&req.caller_package, &req.caller_cert_sha256, &rules, req.asset_links_json.as_deref()) {
            return Err(FfiError::Denied {
                reason: format!("native app '{}' failed signing-cert / DAL verification", req.caller_package),
            });
        }

        let pkg_tag = req.caller_package.as_str();
        let prefixed_tag = format!("android:{pkg_tag}");
        let metas = core.list_meta()?;
        let mut out = Vec::new();
        for meta in metas {
            let rec = core.get_item(&meta.id)?;
            if !rec.payload.tags.iter().any(|t| t == pkg_tag || t == &prefixed_tag) {
                continue;
            }
            if let Kind::Login { username, password: Some(pw), .. } = &rec.payload.kind {
                out.push(AutofillCredential {
                    item_id: rec.id,
                    title: rec.payload.title,
                    username: username.clone(),
                    password: pw.expose().to_string(),
                });
            }
        }
        Ok(out)
    }
}

fn decode_key_32(b64_str: &str) -> Result<Key, FfiError> {
    let raw = Zeroizing::new(B64.decode(b64_str.trim()).map_err(|_| FfiError::BadCredentials)?);
    let arr: [u8; 32] = raw.as_slice().try_into().map_err(|_| FfiError::BadCredentials)?;
    Ok(Zeroizing::new(arr))
}
