use crate::profiles::{CreatedProfile, ProfileKind, ProfilePublicInfo, ProfileStore, Scopes};
use crate::protocol::{
    ALLOWED_METHODS, FillRequestParams, FillRequestResult, GenerateParams, GenerateResult, ItemCreateParams,
    ItemCreateResult, ItemUpdateParams, RevealRequestParams, RevealRequestResult, RpcError, SearchItemMeta,
    SearchParams, SearchResult, StatusResult, TotpRequestParams, TotpRequestResult, sanitize_title,
};
use kh_core::approvals::{ApprovalBroker, ApprovalRequest, Limits, Outcome, Presence, Prompt};
use kh_core::generator::{GeneratorOptions, generate_password};
use kh_core::item::{Creator, ItemPayload, Kind, Secret, SiteRule};
use kh_core::keys::{KdfParams, Key};
use kh_core::policy::{Action, Caller, Deny, Gate, Settings, decide};
use kh_core::sites::site_matches;
use kh_core::store::Store;
use kh_core::vault::{AuditRecord, ItemMeta, ItemRecord, Vault, VaultError};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;
use zeroize::Zeroizing;

const PROFILES_DOC_NAME: &str = "profiles";
const SETTINGS_DOC_NAME: &str = "settings";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LockState {
    Locked,
    Unlocked,
    AiPaused,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    pub strict: bool,
    pub ai_enabled: bool,
    pub ai_reveal_enabled: bool,
    pub idle_lock_secs: u64,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self { strict: false, ai_enabled: true, ai_reveal_enabled: false, idle_lock_secs: 900 }
    }
}

impl AppSettings {
    pub fn to_policy_settings(self, locked: bool, ai_paused: bool) -> Settings {
        Settings {
            locked,
            strict: self.strict,
            ai_enabled: self.ai_enabled && !ai_paused,
            ai_reveal_enabled: self.ai_reveal_enabled,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FillOutcome {
    Filled,
    NoMatchingTab,
    NotFound,
    Failed,
}

pub trait FillDispatcher: Send + Sync {
    fn dispatch_fill(
        &self,
        item_id: &str,
        site_rules: &[SiteRule],
        tab_origin: Option<&str>,
        username: Option<&str>,
        password: Option<&Secret>,
    ) -> FillOutcome;
}

#[derive(Default)]
pub struct NoopFillDispatcher;

impl FillDispatcher for NoopFillDispatcher {
    fn dispatch_fill(
        &self,
        _item_id: &str,
        _site_rules: &[SiteRule],
        _tab_origin: Option<&str>,
        _username: Option<&str>,
        _password: Option<&Secret>,
    ) -> FillOutcome {
        FillOutcome::NoMatchingTab
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeStatus {
    pub vault_loaded: bool,
    pub lock_state: LockState,
    pub quick_unlock_enabled: bool,
    pub vault_id: Option<String>,
    pub settings: AppSettings,
    pub ai_blocked: bool,
}

struct CoreState {
    vault: Option<Vault>,
    settings: AppSettings,
    profiles: ProfileStore,
    ai_paused: bool,
    last_activity: Instant,
}

impl CoreState {
    fn is_unlocked(&self) -> bool {
        self.vault.as_ref().is_some_and(Vault::is_unlocked)
    }

    fn lock_state(&self) -> LockState {
        if !self.is_unlocked() {
            LockState::Locked
        } else if self.ai_paused {
            LockState::AiPaused
        } else {
            LockState::Unlocked
        }
    }

    fn touch(&mut self) {
        self.last_activity = Instant::now();
    }
}

pub struct CoreRuntime<U: Prompt, P: Presence> {
    state: Mutex<CoreState>,
    approvals: ApprovalBroker<U, P>,
    dispatcher: Arc<dyn FillDispatcher>,
}

impl<U: Prompt, P: Presence> CoreRuntime<U, P> {
    pub fn new_unloaded(ui: U, presence: P, limits: Limits, dispatcher: Arc<dyn FillDispatcher>) -> Self {
        Self {
            state: Mutex::new(CoreState {
                vault: None,
                settings: AppSettings::default(),
                profiles: ProfileStore::default(),
                ai_paused: false,
                last_activity: Instant::now(),
            }),
            approvals: ApprovalBroker::new(ui, presence, limits),
            dispatcher,
        }
    }

    pub fn with_vault(vault: Vault, ui: U, presence: P, limits: Limits, dispatcher: Arc<dyn FillDispatcher>) -> Self {
        let rt = Self::new_unloaded(ui, presence, limits, dispatcher);
        if vault.is_unlocked() {
            let mut st = rt.state.lock().unwrap();
            st.vault = Some(vault);
            let _ = load_runtime_docs(&mut st);
        } else {
            rt.state.lock().unwrap().vault = Some(vault);
        }
        rt
    }

    pub fn owner_create_vault(
        &self,
        store: Store,
        password: &str,
        kdf_params: Option<KdfParams>,
    ) -> Result<CreatedVaultInfo, VaultError> {
        let created = Vault::create(store, password, kdf_params)?;
        let info = CreatedVaultInfo {
            vault_id: created.vault_id,
            secret_key: created.secret_key,
            recovery_key: created.recovery_key,
        };
        let mut st = self.state.lock().unwrap();
        st.vault = Some(created.vault);
        st.settings = AppSettings::default();
        st.profiles = ProfileStore::default();
        st.ai_paused = false;
        st.touch();
        Ok(info)
    }

    pub fn owner_open_vault(&self, store: Store) -> Result<(), VaultError> {
        let vault = Vault::open(store)?;
        let mut st = self.state.lock().unwrap();
        st.vault = Some(vault);
        st.ai_paused = false;
        st.touch();
        Ok(())
    }

    pub fn owner_unlock(
        &self,
        password: &str,
        secret_key: &[u8; 16],
        min_manifest_counter: Option<u64>,
    ) -> Result<(), VaultError> {
        let mut st = self.state.lock().unwrap();
        let vault = st.vault.as_mut().ok_or(VaultError::Locked)?;
        vault.unlock(password, secret_key, min_manifest_counter)?;
        load_runtime_docs(&mut st)?;
        st.ai_paused = false;
        st.touch();
        Ok(())
    }

    pub fn owner_unlock_recovery_key(
        &self,
        recovery_key: &Key,
        min_manifest_counter: Option<u64>,
    ) -> Result<(), VaultError> {
        let mut st = self.state.lock().unwrap();
        let vault = st.vault.as_mut().ok_or(VaultError::Locked)?;
        vault.unlock_with_recovery_key(recovery_key, min_manifest_counter)?;
        load_runtime_docs(&mut st)?;
        st.ai_paused = false;
        st.touch();
        Ok(())
    }

    pub fn owner_unlock_device_key(
        &self,
        device_key: &Key,
        min_manifest_counter: Option<u64>,
    ) -> Result<(), VaultError> {
        let mut st = self.state.lock().unwrap();
        let vault = st.vault.as_mut().ok_or(VaultError::Locked)?;
        vault.unlock_with_device_key(device_key, min_manifest_counter)?;
        load_runtime_docs(&mut st)?;
        st.ai_paused = false;
        st.touch();
        Ok(())
    }

    pub fn owner_enable_quick_unlock(&self, device_key: &Key) -> Result<(), VaultError> {
        let mut st = self.state.lock().unwrap();
        let vault = st.vault.as_mut().ok_or(VaultError::Locked)?;
        vault.enable_quick_unlock(device_key)?;
        st.touch();
        Ok(())
    }

    pub fn owner_disable_quick_unlock(&self) -> Result<(), VaultError> {
        let mut st = self.state.lock().unwrap();
        let vault = st.vault.as_mut().ok_or(VaultError::Locked)?;
        vault.disable_quick_unlock()?;
        st.touch();
        Ok(())
    }

    pub fn owner_lock(&self) {
        let mut st = self.state.lock().unwrap();
        if let Some(vault) = st.vault.as_mut() {
            vault.lock();
        }
        st.profiles = ProfileStore::default();
        st.ai_paused = false;
    }

    pub fn owner_set_ai_paused(&self, paused: bool) {
        let mut st = self.state.lock().unwrap();
        st.ai_paused = paused;
        st.touch();
    }

    pub fn owner_block_ai_for(&self, duration: Duration) {
        self.approvals.block_ai_for(duration);
        let mut st = self.state.lock().unwrap();
        if st.is_unlocked()
            && let Some(vault) = st.vault.as_mut()
        {
            let _ = vault.append_audit(serde_json::json!({
                "type": "ai.block",
                "seconds": duration.as_secs(),
            }));
        }
    }

    pub fn check_idle_lock(&self) -> bool {
        let mut st = self.state.lock().unwrap();
        if !st.is_unlocked() || st.settings.idle_lock_secs == 0 {
            return false;
        }
        if st.last_activity.elapsed() >= Duration::from_secs(st.settings.idle_lock_secs) {
            if let Some(vault) = st.vault.as_mut() {
                vault.lock();
            }
            st.profiles = ProfileStore::default();
            st.ai_paused = false;
            return true;
        }
        false
    }

    pub fn owner_status(&self) -> RuntimeStatus {
        self.check_idle_lock();
        let st = self.state.lock().unwrap();
        RuntimeStatus {
            vault_loaded: st.vault.is_some(),
            lock_state: st.lock_state(),
            quick_unlock_enabled: st.vault.as_ref().and_then(|v| v.has_quick_unlock().ok()).unwrap_or(false),
            vault_id: st.vault.as_ref().map(|v| v.vault_id().to_string()),
            settings: st.settings,
            ai_blocked: self.approvals.is_ai_blocked(),
        }
    }

    pub fn owner_list_meta(&self) -> Result<Vec<ItemMeta>, VaultError> {
        self.check_idle_lock();
        let mut st = self.state.lock().unwrap();
        let vault = st.vault.as_ref().ok_or(VaultError::Locked)?;
        let out = vault.list_meta()?;
        st.touch();
        Ok(out)
    }

    pub fn owner_get_item(&self, item_id: &str) -> Result<ItemRecord, VaultError> {
        self.check_idle_lock();
        let mut st = self.state.lock().unwrap();
        let vault = st.vault.as_ref().ok_or(VaultError::Locked)?;
        let out = vault.get_item(item_id)?;
        st.touch();
        Ok(out)
    }

    pub fn owner_vault_id(&self) -> Option<String> {
        let st = self.state.lock().unwrap();
        st.vault.as_ref().map(|v| v.vault_id().to_string())
    }

    pub fn owner_manifest_counter(&self) -> Option<(String, u64)> {
        let st = self.state.lock().unwrap();
        let vault = st.vault.as_ref()?;
        let counter = vault.manifest_counter().ok()?;
        Some((vault.vault_id().to_string(), counter))
    }

    /// Reveals a single secret field for the desktop owner, enforcing Strict mode Windows Hello presence.
    pub async fn owner_reveal_secret(&self, item_id: &str, field: &str) -> Result<Zeroizing<String>, String> {
        self.check_idle_lock();
        let (gate, item_title) = {
            let st = self.state.lock().unwrap();
            let vault = st.vault.as_ref().ok_or_else(|| "vault is locked".to_string())?;
            let rec = vault.get_item(item_id).map_err(|e| e.to_string())?;
            let policy_settings = st.settings.to_policy_settings(!st.is_unlocked(), st.ai_paused);
            let gate = decide(Caller::Owner, Some(&rec.payload), Action::Reveal, &policy_settings)
                .map_err(|e| deny_to_rpc(e).message)?;
            (gate, sanitize_title(&rec.payload.title))
        };

        if gate == Gate::Presence {
            let outcome = self
                .approvals
                .request_owner_presence(ApprovalRequest {
                    profile: "desktop".into(),
                    action: "reveal",
                    peer: "Keyhaven Desktop".into(),
                    item_title: Some(item_title),
                    target: Some(sanitize_text(field, 32)),
                    reason_from_ai: None,
                })
                .await;
            if outcome != Outcome::Approved {
                return Err("approval or Windows Hello presence required".into());
            }
        }

        let mut st = self.state.lock().unwrap();
        let policy_settings = st.settings.to_policy_settings(!st.is_unlocked(), st.ai_paused);
        let (item_id_logged, out) = {
            let vault = st.vault.as_ref().ok_or_else(|| "vault is locked".to_string())?;
            let rec = vault.get_item(item_id).map_err(|e| e.to_string())?;
            if decide(Caller::Owner, Some(&rec.payload), Action::Reveal, &policy_settings).is_err() {
                return Err("denied by policy".into());
            }
            let sec =
                extract_field(&rec.payload, field).ok_or_else(|| "requested secret field not found".to_string())?;
            (rec.id, Zeroizing::new(sec.expose().to_string()))
        };
        st.touch();
        if let Some(vault) = st.vault.as_mut() {
            let _ = vault.append_audit(serde_json::json!({
                "type": "owner.copy_secret",
                "item_id": item_id_logged,
                "field": sanitize_text(field, 32),
            }));
        }
        Ok(out)
    }

    pub fn owner_create_item(&self, payload: &ItemPayload) -> Result<ItemRecord, VaultError> {
        let mut st = self.state.lock().unwrap();
        st.touch();
        let vault = st.vault.as_mut().ok_or(VaultError::Locked)?;
        vault.create_item(payload)
    }

    pub fn owner_update_item(&self, item_id: &str, payload: &ItemPayload) -> Result<ItemRecord, VaultError> {
        let mut st = self.state.lock().unwrap();
        st.touch();
        let vault = st.vault.as_mut().ok_or(VaultError::Locked)?;
        vault.update_item(item_id, payload)
    }

    pub fn owner_delete_item(&self, item_id: &str) -> Result<u64, VaultError> {
        let mut st = self.state.lock().unwrap();
        st.touch();
        let vault = st.vault.as_mut().ok_or(VaultError::Locked)?;
        vault.delete_item(item_id)
    }

    pub fn owner_generate_password(
        &self,
        opts: &GeneratorOptions,
    ) -> Result<Secret, kh_core::generator::GeneratorError> {
        generate_password(opts)
    }

    pub fn owner_update_settings(&self, policy_settings: Settings, idle_lock_secs: u64) -> Result<(), VaultError> {
        let mut st = self.state.lock().unwrap();
        if !st.is_unlocked() {
            return Err(VaultError::Locked);
        }
        let next = AppSettings {
            strict: policy_settings.strict,
            ai_enabled: policy_settings.ai_enabled,
            ai_reveal_enabled: policy_settings.ai_reveal_enabled,
            idle_lock_secs,
        };
        let bytes = serde_json::to_vec(&next)?;
        st.vault.as_mut().ok_or(VaultError::Locked)?.put_sealed_doc(SETTINGS_DOC_NAME, &bytes)?;
        st.settings = next;
        st.touch();
        Ok(())
    }

    pub fn owner_list_profiles(&self) -> Result<Vec<ProfilePublicInfo>, VaultError> {
        let st = self.state.lock().unwrap();
        if !st.is_unlocked() {
            return Err(VaultError::Locked);
        }
        Ok(st.profiles.list_public())
    }

    pub fn owner_create_profile(
        &self,
        id: &str,
        kind: ProfileKind,
        scopes: Scopes,
    ) -> Result<CreatedProfile, VaultError> {
        let mut st = self.state.lock().unwrap();
        if !st.is_unlocked() {
            return Err(VaultError::Locked);
        }
        let mut next_profiles = st.profiles.clone();
        let created = next_profiles.create_profile(id, kind, scopes).map_err(VaultError::Corrupt)?;
        let bytes = Zeroizing::new(serde_json::to_vec(&next_profiles)?);
        st.vault.as_mut().ok_or(VaultError::Locked)?.put_sealed_doc(PROFILES_DOC_NAME, &bytes)?;
        st.profiles = next_profiles;
        st.touch();
        Ok(created)
    }

    pub fn owner_revoke_profile(&self, id: &str) -> Result<bool, VaultError> {
        let mut st = self.state.lock().unwrap();
        if !st.is_unlocked() {
            return Err(VaultError::Locked);
        }
        let mut next_profiles = st.profiles.clone();
        if !next_profiles.revoke_profile(id) {
            return Ok(false);
        }
        let bytes = Zeroizing::new(serde_json::to_vec(&next_profiles)?);
        st.vault.as_mut().ok_or(VaultError::Locked)?.put_sealed_doc(PROFILES_DOC_NAME, &bytes)?;
        st.profiles = next_profiles;
        st.touch();
        Ok(true)
    }

    pub fn owner_read_audit(&self, limit: usize) -> Result<Vec<AuditRecord>, VaultError> {
        let st = self.state.lock().unwrap();
        let vault = st.vault.as_ref().ok_or(VaultError::Locked)?;
        vault.read_audit_entries(limit)
    }

    /// Looks up an enabled profile's decoded HMAC token and kind for connection handshake.
    pub fn profile_auth_info(&self, profile_id: &str) -> Option<(ProfileKind, Zeroizing<Vec<u8>>)> {
        let st = self.state.lock().unwrap();
        let p = st.profiles.get(profile_id)?;
        let token = st.profiles.decode_token(profile_id)?;
        Some((p.kind, token))
    }

    /// Dispatches ONLY the 8 pipe methods allowed by PLAN.md §7.
    pub async fn handle_pipe_request(
        &self,
        profile_id: &str,
        peer_label: &str,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcError> {
        if !ALLOWED_METHODS.contains(&method) {
            return Err(RpcError::method_not_found(method));
        }
        self.check_idle_lock();

        match method {
            "status" => {
                let st = self.state.lock().unwrap();
                let res = StatusResult {
                    locked: !st.is_unlocked(),
                    ai_paused: st.ai_paused,
                    strict: st.settings.strict,
                    vault_id: st.vault.as_ref().map(|v| v.vault_id().to_string()),
                };
                serde_json::to_value(res).map_err(|e| RpcError::server_error(e.to_string()))
            }
            "generate" => {
                let p: GenerateParams = if params.is_null() {
                    serde_json::from_value(serde_json::json!({}))
                        .map_err(|e| RpcError::invalid_params(e.to_string()))?
                } else {
                    serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?
                };
                let opts = GeneratorOptions {
                    length: p.length,
                    uppercase: p.uppercase,
                    lowercase: p.lowercase,
                    digits: p.digits,
                    symbols: p.symbols,
                };
                let password = generate_password(&opts).map_err(|e| RpcError::invalid_params(e.to_string()))?;
                serde_json::to_value(GenerateResult { password }).map_err(|e| RpcError::server_error(e.to_string()))
            }
            "items.search" => self.pipe_search(profile_id, peer_label, params).await,
            "fill.request" => self.pipe_fill(profile_id, peer_label, params).await,
            "item.create" => self.pipe_create(profile_id, peer_label, params).await,
            "item.update" => self.pipe_update(profile_id, peer_label, params).await,
            "reveal.request" => self.pipe_reveal(profile_id, peer_label, params).await,
            "totp.request" => self.pipe_totp(profile_id, peer_label, params).await,
            _ => Err(RpcError::method_not_found(method)),
        }
    }

    async fn pipe_search(
        &self,
        profile_id: &str,
        peer_label: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcError> {
        let p: SearchParams = serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
        let gate = {
            let mut st = self.state.lock().unwrap();
            if !st.is_unlocked() {
                return serde_json::to_value(SearchResult { locked: true, items: Vec::new() })
                    .map_err(|e| RpcError::server_error(e.to_string()));
            }
            let (caller, policy_settings) = resolve_caller(&st, profile_id)?;
            match decide(caller, None, Action::Search, &policy_settings) {
                Ok(g) => {
                    st.touch();
                    g
                }
                Err(Deny::Locked) => {
                    return serde_json::to_value(SearchResult { locked: true, items: Vec::new() })
                        .map_err(|e| RpcError::server_error(e.to_string()));
                }
                Err(e) => return Err(deny_to_rpc(e)),
            }
        };
        if gate == Gate::Presence {
            let outcome = self
                .approvals
                .request(ApprovalRequest {
                    profile: profile_id.into(),
                    action: "search",
                    peer: peer_label.into(),
                    item_title: None,
                    target: None,
                    reason_from_ai: None,
                })
                .await;
            if outcome != Outcome::Approved {
                return Err(RpcError::server_error("approval denied or expired"));
            }
        }

        let needle = p.query.trim().to_ascii_lowercase();
        let site_filter = p.site.as_deref().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
        let limit = p.limit.unwrap_or(10).clamp(1, 25);

        let mut st = self.state.lock().unwrap();
        if !st.is_unlocked() {
            return serde_json::to_value(SearchResult { locked: true, items: Vec::new() })
                .map_err(|e| RpcError::server_error(e.to_string()));
        }
        let Ok((caller, policy_settings)) = resolve_caller(&st, profile_id) else {
            return Err(RpcError::server_error("unknown or disabled profile"));
        };
        if decide(caller, None, Action::Search, &policy_settings).is_err() {
            return Err(RpcError::server_error("denied by policy"));
        }
        let vault = st.vault.as_mut().ok_or_else(|| RpcError::server_error("vault is locked"))?;
        let metas = vault.list_meta().map_err(|e| RpcError::server_error(e.to_string()))?;

        let mut out = Vec::new();
        for meta in metas {
            if out.len() >= limit {
                break;
            }
            let Ok(rec) = vault.get_item(&meta.id) else {
                continue;
            };
            if decide(caller, Some(&rec.payload), Action::ReadMeta, &policy_settings).is_err() {
                continue;
            }
            let (username, first_site, all_sites) = match &rec.payload.kind {
                Kind::Login { username, sites, .. } => {
                    (username.clone(), sites.first().map(|s| s.url.clone()), sites.as_slice())
                }
                Kind::ApiKey { service, .. } => (service.clone(), None, &[][..]),
                Kind::Note {} => (None, None, &[][..]),
                Kind::Passkey { rp_id, .. } => (Some(rp_id.clone()), None, &[][..]),
            };
            if let Some(ref sf) = site_filter {
                let candidate_url = if sf.starts_with("https://") { sf.clone() } else { format!("https://{sf}") };
                let site_hit = all_sites.iter().any(|rule| {
                    site_matches(rule, &candidate_url) || rule.url.to_ascii_lowercase().contains(sf.as_str())
                });
                if !site_hit {
                    continue;
                }
            }
            let matches_query = needle.is_empty()
                || rec.payload.title.to_ascii_lowercase().contains(&needle)
                || rec.payload.tags.iter().any(|t| t.to_ascii_lowercase().contains(&needle))
                || username.as_ref().is_some_and(|u| u.to_ascii_lowercase().contains(&needle))
                || first_site.as_ref().is_some_and(|u| u.to_ascii_lowercase().contains(&needle));
            if matches_query {
                out.push(SearchItemMeta {
                    id: rec.id,
                    title: sanitize_title(&rec.payload.title),
                    kind: meta.kind.into(),
                    username: username.map(|u| sanitize_text(&u, 120)),
                    site: first_site.map(|s| sanitize_text(&s, 200)),
                    tags: rec.payload.tags.into_iter().take(20).map(|t| sanitize_text(&t, 40)).collect(),
                    favorite: rec.payload.favorite,
                    updated_at: rec.updated_at,
                });
            }
        }
        let _ = vault.append_audit(serde_json::json!({
            "type": "pipe.search",
            "profile": profile_id,
            "count": out.len(),
        }));
        serde_json::to_value(SearchResult { locked: false, items: out })
            .map_err(|e| RpcError::server_error(e.to_string()))
    }

    async fn pipe_fill(
        &self,
        profile_id: &str,
        peer_label: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcError> {
        let p: FillRequestParams =
            serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;

        let (gate, item_title, site_rules) = {
            let st = self.state.lock().unwrap();
            let (caller, policy_settings) = resolve_caller(&st, profile_id)?;
            let vault = st.vault.as_ref().ok_or_else(|| RpcError::server_error("vault is locked"))?;
            let rec = match vault.get_item(&p.item_id) {
                Ok(r) => r,
                Err(VaultError::ItemNotFound(_)) => return status_json("not_found"),
                Err(e) => return Err(RpcError::server_error(e.to_string())),
            };
            let gate = match decide(caller, Some(&rec.payload), Action::Fill, &policy_settings) {
                Ok(g) => g,
                Err(Deny::Locked) => return status_json("locked"),
                Err(Deny::NotFound) => return status_json("not_found"),
                Err(_) => return status_json("denied"),
            };
            let sites = match &rec.payload.kind {
                Kind::Login { sites, .. } => sites.clone(),
                _ => return status_json("not_found"),
            };
            (gate, sanitize_title(&rec.payload.title), sites)
        };

        if let Some(ref origin) = p.tab_origin {
            if !site_rules.iter().any(|rule| site_matches(rule, origin)) {
                return status_json("no_matching_tab");
            }
        } else if site_rules.is_empty() {
            return status_json("no_matching_tab");
        }

        let prompt_target = p
            .tab_origin
            .clone()
            .or_else(|| Some(site_rules.iter().map(|s| sanitize_text(&s.url, 100)).collect::<Vec<_>>().join(", ")));

        if gate == Gate::Presence {
            let outcome = self
                .approvals
                .request(ApprovalRequest {
                    profile: profile_id.into(),
                    action: "fill",
                    peer: peer_label.into(),
                    item_title: Some(item_title),
                    target: prompt_target,
                    reason_from_ai: Some(p.reason),
                })
                .await;
            match outcome {
                Outcome::Approved => {}
                Outcome::Denied => return status_json("denied"),
                Outcome::Expired => return status_json("expired"),
                Outcome::RateLimited => return status_json("rate_limited"),
            }
        }

        let mut st = self.state.lock().unwrap();
        if !st.is_unlocked() {
            return status_json("locked");
        }
        let Ok((caller, policy_settings)) = resolve_caller(&st, profile_id) else {
            return status_json("denied");
        };
        let rec = {
            let vault = st.vault.as_ref().ok_or_else(|| RpcError::server_error("vault is locked"))?;
            match vault.get_item(&p.item_id) {
                Ok(r) => r,
                Err(VaultError::ItemNotFound(_)) => return status_json("not_found"),
                Err(e) => return Err(RpcError::server_error(e.to_string())),
            }
        };
        match decide(caller, Some(&rec.payload), Action::Fill, &policy_settings) {
            Ok(_) => {}
            Err(Deny::Locked) => return status_json("locked"),
            Err(Deny::NotFound) => return status_json("not_found"),
            Err(_) => return status_json("denied"),
        }
        st.touch();
        let vault = st.vault.as_mut().ok_or_else(|| RpcError::server_error("vault is locked"))?;
        let (username, password, sites) = match &rec.payload.kind {
            Kind::Login { username, password, sites, .. } => (username.as_deref(), password.as_ref(), sites.as_slice()),
            _ => return status_json("not_found"),
        };
        let fill_res = self.dispatcher.dispatch_fill(&rec.id, sites, p.tab_origin.as_deref(), username, password);
        let status_str = match fill_res {
            FillOutcome::Filled => "filled",
            FillOutcome::NoMatchingTab => "no_matching_tab",
            FillOutcome::NotFound => "not_found",
            FillOutcome::Failed => "denied",
        };
        let _ = vault.append_audit(serde_json::json!({
            "type": "pipe.fill",
            "profile": profile_id,
            "item_id": rec.id,
            "outcome": status_str,
        }));
        status_json(status_str)
    }

    async fn pipe_create(
        &self,
        profile_id: &str,
        peer_label: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcError> {
        let mut p: ItemCreateParams =
            serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
        p.payload.validate().map_err(RpcError::invalid_params)?;

        let (caller, gate) = {
            let st = self.state.lock().unwrap();
            let (caller, policy_settings) = resolve_caller(&st, profile_id)?;
            let gate = decide(caller, None, Action::Create, &policy_settings).map_err(deny_to_rpc)?;
            (caller, gate)
        };
        if matches!(caller, Caller::Ai { .. }) {
            p.payload.created_by = Creator::Ai;
            p.payload.ai.totp = kh_core::item::Ask::Never;
            p.payload.ai.reveal = kh_core::item::Ask::Never;
        }
        let create_target = match &p.payload.kind {
            Kind::Login { sites, .. } if !sites.is_empty() => {
                Some(sites.iter().map(|s| sanitize_text(&s.url, 100)).collect::<Vec<_>>().join(", "))
            }
            _ => None,
        };
        if gate == Gate::Presence {
            let outcome = self
                .approvals
                .request(ApprovalRequest {
                    profile: profile_id.into(),
                    action: "create",
                    peer: peer_label.into(),
                    item_title: Some(sanitize_title(&p.payload.title)),
                    target: create_target,
                    reason_from_ai: Some(p.reason),
                })
                .await;
            match outcome {
                Outcome::Approved => {}
                Outcome::Denied => return create_status_json("denied", None),
                Outcome::Expired => return create_status_json("expired", None),
                Outcome::RateLimited => return create_status_json("rate_limited", None),
            }
        }

        let mut st = self.state.lock().unwrap();
        let Ok((re_caller, policy_settings)) = resolve_caller(&st, profile_id) else {
            return create_status_json("denied", None);
        };
        if decide(re_caller, None, Action::Create, &policy_settings).is_err() {
            return create_status_json("denied", None);
        }
        st.touch();
        let vault = st.vault.as_mut().ok_or_else(|| RpcError::server_error("vault is locked"))?;
        let created = vault.create_item(&p.payload).map_err(|e| RpcError::server_error(e.to_string()))?;
        create_status_json("created", Some(created.id))
    }

    async fn pipe_update(
        &self,
        profile_id: &str,
        peer_label: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcError> {
        let mut p: ItemUpdateParams =
            serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
        p.payload.validate().map_err(RpcError::invalid_params)?;

        let (caller, gate, existing_title, was_ai, existing_ai) = {
            let st = self.state.lock().unwrap();
            let (caller, policy_settings) = resolve_caller(&st, profile_id)?;
            let vault = st.vault.as_ref().ok_or_else(|| RpcError::server_error("vault is locked"))?;
            let rec = match vault.get_item(&p.item_id) {
                Ok(r) => r,
                Err(VaultError::ItemNotFound(_)) => return status_json("not_found"),
                Err(e) => return Err(RpcError::server_error(e.to_string())),
            };
            let gate = match decide(caller, Some(&rec.payload), Action::Update, &policy_settings) {
                Ok(g) => g,
                Err(Deny::Locked) => return status_json("locked"),
                Err(Deny::NotFound) => return status_json("not_found"),
                Err(_) => return status_json("denied"),
            };
            (caller, gate, sanitize_title(&rec.payload.title), rec.payload.created_by == Creator::Ai, rec.payload.ai)
        };
        if matches!(caller, Caller::Ai { .. }) {
            p.payload.created_by = Creator::Ai;
            // An AI caller cannot self-escalate item visibility or fill/totp/reveal policies.
            p.payload.ai = existing_ai;
        } else if was_ai {
            p.payload.created_by = Creator::Ai;
        }
        let update_target = match &p.payload.kind {
            Kind::Login { sites, .. } if !sites.is_empty() => {
                Some(sites.iter().map(|s| sanitize_text(&s.url, 100)).collect::<Vec<_>>().join(", "))
            }
            _ => None,
        };
        if gate == Gate::Presence {
            let outcome = self
                .approvals
                .request(ApprovalRequest {
                    profile: profile_id.into(),
                    action: "update",
                    peer: peer_label.into(),
                    item_title: Some(existing_title),
                    target: update_target,
                    reason_from_ai: Some(p.reason),
                })
                .await;
            match outcome {
                Outcome::Approved => {}
                Outcome::Denied => return status_json("denied"),
                Outcome::Expired => return status_json("expired"),
                Outcome::RateLimited => return status_json("rate_limited"),
            }
        }

        let mut st = self.state.lock().unwrap();
        let Ok((re_caller, policy_settings)) = resolve_caller(&st, profile_id) else {
            return status_json("denied");
        };
        let existing_rec = {
            let vault = st.vault.as_ref().ok_or_else(|| RpcError::server_error("vault is locked"))?;
            match vault.get_item(&p.item_id) {
                Ok(r) => r,
                Err(VaultError::ItemNotFound(_)) => return status_json("not_found"),
                Err(e) => return Err(RpcError::server_error(e.to_string())),
            }
        };
        match decide(re_caller, Some(&existing_rec.payload), Action::Update, &policy_settings) {
            Ok(_) => {}
            Err(Deny::Locked) => return status_json("locked"),
            Err(Deny::NotFound) => return status_json("not_found"),
            Err(_) => return status_json("denied"),
        }
        if matches!(re_caller, Caller::Ai { .. }) {
            p.payload.created_by = Creator::Ai;
            p.payload.ai = existing_rec.payload.ai;
        }
        st.touch();
        let vault = st.vault.as_mut().ok_or_else(|| RpcError::server_error("vault is locked"))?;
        vault.update_item(&p.item_id, &p.payload).map_err(|e| RpcError::server_error(e.to_string()))?;
        status_json("updated")
    }

    async fn pipe_reveal(
        &self,
        profile_id: &str,
        peer_label: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcError> {
        let p: RevealRequestParams =
            serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
        let (gate, item_title) = {
            let st = self.state.lock().unwrap();
            let (caller, policy_settings) = resolve_caller(&st, profile_id)?;
            let vault = st.vault.as_ref().ok_or_else(|| RpcError::server_error("vault is locked"))?;
            let rec = match vault.get_item(&p.item_id) {
                Ok(r) => r,
                Err(VaultError::ItemNotFound(_)) => return reveal_json("not_found", None, None),
                Err(e) => return Err(RpcError::server_error(e.to_string())),
            };
            let sites = match &rec.payload.kind {
                Kind::Login { sites, .. } => sites.clone(),
                _ => Vec::new(),
            };
            if matches!(caller, Caller::Extension) {
                let matched = p
                    .tab_origin
                    .as_deref()
                    .is_some_and(|origin| !sites.is_empty() && sites.iter().any(|r| site_matches(r, origin)));
                if !matched {
                    return reveal_json("no_matching_tab", None, None);
                }
            }
            let gate = match decide(caller, Some(&rec.payload), Action::Reveal, &policy_settings) {
                Ok(g) => g,
                Err(Deny::Locked) => return reveal_json("locked", None, None),
                Err(Deny::NotFound) => return reveal_json("not_found", None, None),
                Err(_) => return reveal_json("denied", None, None),
            };
            (gate, sanitize_title(&rec.payload.title))
        };

        if gate == Gate::Presence {
            let outcome = self
                .approvals
                .request(ApprovalRequest {
                    profile: profile_id.into(),
                    action: "reveal",
                    peer: peer_label.into(),
                    item_title: Some(item_title),
                    target: p.tab_origin.clone().or_else(|| Some(p.field.clone())),
                    reason_from_ai: Some(p.reason),
                })
                .await;
            match outcome {
                Outcome::Approved => {}
                Outcome::Denied => return reveal_json("denied", None, None),
                Outcome::Expired => return reveal_json("expired", None, None),
                Outcome::RateLimited => return reveal_json("rate_limited", None, None),
            }
        }

        let mut st = self.state.lock().unwrap();
        if !st.is_unlocked() {
            return reveal_json("locked", None, None);
        }
        let Ok((caller, policy_settings)) = resolve_caller(&st, profile_id) else {
            return reveal_json("denied", None, None);
        };
        let rec = {
            let vault = st.vault.as_ref().ok_or_else(|| RpcError::server_error("vault is locked"))?;
            match vault.get_item(&p.item_id) {
                Ok(r) => r,
                Err(VaultError::ItemNotFound(_)) => return reveal_json("not_found", None, None),
                Err(e) => return Err(RpcError::server_error(e.to_string())),
            }
        };
        match decide(caller, Some(&rec.payload), Action::Reveal, &policy_settings) {
            Ok(_) => {}
            Err(Deny::Locked) => return reveal_json("locked", None, None),
            Err(Deny::NotFound) => return reveal_json("not_found", None, None),
            Err(_) => return reveal_json("denied", None, None),
        }
        if matches!(caller, Caller::Extension) {
            let matched = match (&rec.payload.kind, p.tab_origin.as_deref()) {
                (Kind::Login { sites, .. }, Some(origin)) => {
                    !sites.is_empty() && sites.iter().any(|r| site_matches(r, origin))
                }
                _ => false,
            };
            if !matched {
                return reveal_json("no_matching_tab", None, None);
            }
        }
        st.touch();
        let vault = st.vault.as_mut().ok_or_else(|| RpcError::server_error("vault is locked"))?;
        let value = extract_field(&rec.payload, &p.field);
        let username = if matches!(caller, Caller::Extension) && value.is_some() {
            match &rec.payload.kind {
                Kind::Login { username, .. } => username.clone(),
                _ => None,
            }
        } else {
            None
        };
        let status_str = if value.is_some() { "approved" } else { "not_found" };
        let _ = vault.append_audit(serde_json::json!({
            "type": "pipe.reveal",
            "profile": profile_id,
            "item_id": rec.id,
            "field": p.field,
            "outcome": status_str,
        }));
        reveal_json(status_str, value, username)
    }

    async fn pipe_totp(
        &self,
        profile_id: &str,
        peer_label: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcError> {
        let p: TotpRequestParams =
            serde_json::from_value(params).map_err(|e| RpcError::invalid_params(e.to_string()))?;
        let (gate, item_title) = {
            let st = self.state.lock().unwrap();
            let (caller, policy_settings) = resolve_caller(&st, profile_id)?;
            let vault = st.vault.as_ref().ok_or_else(|| RpcError::server_error("vault is locked"))?;
            let rec = match vault.get_item(&p.item_id) {
                Ok(r) => r,
                Err(VaultError::ItemNotFound(_)) => return totp_json("not_found"),
                Err(e) => return Err(RpcError::server_error(e.to_string())),
            };
            let gate = match decide(caller, Some(&rec.payload), Action::Totp, &policy_settings) {
                Ok(g) => g,
                Err(Deny::Locked) => return totp_json("locked"),
                Err(Deny::NotFound) => return totp_json("not_found"),
                Err(_) => return totp_json("denied"),
            };
            (gate, sanitize_title(&rec.payload.title))
        };

        if gate == Gate::Presence {
            let outcome = self
                .approvals
                .request(ApprovalRequest {
                    profile: profile_id.into(),
                    action: "totp",
                    peer: peer_label.into(),
                    item_title: Some(item_title),
                    target: None,
                    reason_from_ai: Some(p.reason),
                })
                .await;
            match outcome {
                Outcome::Approved => {}
                Outcome::Denied => return totp_json("denied"),
                Outcome::Expired => return totp_json("expired"),
                Outcome::RateLimited => return totp_json("rate_limited"),
            }
        }

        let mut st = self.state.lock().unwrap();
        let Ok((caller, policy_settings)) = resolve_caller(&st, profile_id) else {
            return totp_json("denied");
        };
        let rec = {
            let vault = st.vault.as_ref().ok_or_else(|| RpcError::server_error("vault is locked"))?;
            match vault.get_item(&p.item_id) {
                Ok(r) => r,
                Err(VaultError::ItemNotFound(_)) => return totp_json("not_found"),
                Err(e) => return Err(RpcError::server_error(e.to_string())),
            }
        };
        match decide(caller, Some(&rec.payload), Action::Totp, &policy_settings) {
            Ok(_) => {}
            Err(Deny::Locked) => return totp_json("locked"),
            Err(Deny::NotFound) => return totp_json("not_found"),
            Err(_) => return totp_json("denied"),
        }
        st.touch();
        let vault = st.vault.as_mut().ok_or_else(|| RpcError::server_error("vault is locked"))?;
        let has_totp = matches!(&rec.payload.kind, Kind::Login { totp: Some(_), .. });
        let status_str = if has_totp { "approved" } else { "not_found" };
        let _ = vault.append_audit(serde_json::json!({
            "type": "pipe.totp",
            "profile": profile_id,
            "item_id": rec.id,
            "outcome": status_str,
        }));
        totp_json(status_str)
    }
}

pub struct CreatedVaultInfo {
    pub vault_id: String,
    pub secret_key: Zeroizing<[u8; 16]>,
    pub recovery_key: Key,
}

fn load_runtime_docs(st: &mut CoreState) -> Result<(), VaultError> {
    let vault = st.vault.as_ref().ok_or(VaultError::Locked)?;
    if let Some(bytes) = vault.get_sealed_doc(SETTINGS_DOC_NAME)? {
        st.settings = serde_json::from_slice(&bytes)?;
    } else {
        st.settings = AppSettings::default();
    }
    if let Some(bytes) = vault.get_sealed_doc(PROFILES_DOC_NAME)? {
        st.profiles = serde_json::from_slice(&bytes)?;
    } else {
        st.profiles = ProfileStore::default();
    }
    Ok(())
}

fn resolve_caller(st: &CoreState, profile_id: &str) -> Result<(Caller, Settings), RpcError> {
    let p = st
        .profiles
        .get(profile_id)
        .filter(|p| p.enabled)
        .ok_or_else(|| RpcError::server_error("unknown or disabled profile"))?;
    let caller = match p.kind {
        ProfileKind::Ai => {
            Caller::Ai { read: p.scopes.read, write: p.scopes.write, fill: p.scopes.fill, reveal: p.scopes.reveal }
        }
        ProfileKind::Extension => Caller::Extension,
        ProfileKind::Cli => Caller::Cli { console_grant: false },
    };
    let policy_settings = st.settings.to_policy_settings(!st.is_unlocked(), st.ai_paused);
    Ok((caller, policy_settings))
}

fn deny_to_rpc(deny: Deny) -> RpcError {
    let msg = match deny {
        Deny::Locked => "vault is locked",
        Deny::Scope => "profile lacks required scope",
        Deny::AiOff => "AI access is paused or disabled",
        Deny::NotFound => "item not found",
        Deny::Policy => "denied by policy",
    };
    RpcError::server_error(msg)
}

fn extract_field(payload: &ItemPayload, field: &str) -> Option<Secret> {
    match (&payload.kind, field) {
        (Kind::Login { password: Some(p), .. }, "password") => Some(p.clone()),
        (Kind::Login { totp: Some(t), .. }, "totp") => Some(t.clone()),
        (Kind::ApiKey { key, .. }, "key" | "api_key") => Some(key.clone()),
        _ => None,
    }
}

fn status_json(status: &str) -> Result<serde_json::Value, RpcError> {
    serde_json::to_value(FillRequestResult { status: status.into() }).map_err(|e| RpcError::server_error(e.to_string()))
}

fn create_status_json(status: &str, item_id: Option<String>) -> Result<serde_json::Value, RpcError> {
    serde_json::to_value(ItemCreateResult { status: status.into(), item_id })
        .map_err(|e| RpcError::server_error(e.to_string()))
}

fn reveal_json(status: &str, value: Option<Secret>, username: Option<String>) -> Result<serde_json::Value, RpcError> {
    serde_json::to_value(RevealRequestResult { status: status.into(), value, username })
        .map_err(|e| RpcError::server_error(e.to_string()))
}

fn sanitize_text(raw: &str, max_chars: usize) -> String {
    raw.chars().filter(|c| !c.is_control()).take(max_chars).collect()
}

fn totp_json(status: &str) -> Result<serde_json::Value, RpcError> {
    serde_json::to_value(TotpRequestResult { status: status.into() }).map_err(|e| RpcError::server_error(e.to_string()))
}
