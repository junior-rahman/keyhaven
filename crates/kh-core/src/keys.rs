// crates/kh-crypto/src/keys.rs
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use blake2::digest::{Digest, KeyInit, Mac, consts::U32};
use blake2::{Blake2b, Blake2bMac};
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

/// Every key lives in a buffer that is wiped when it is dropped.
pub type Key = Zeroizing<[u8; 32]>;

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("bad parameters")]
    Params,
    #[error("wrong key, wrong associated data, or modified ciphertext")]
    Tamper,
}

pub const MIN_MEMORY_KIB: u32 = 65_536;
pub const MAX_MEMORY_KIB: u32 = 1_048_576;
pub const MIN_PASSES: u32 = 3;
pub const MAX_PASSES: u32 = 20;
pub const SALT_LEN: usize = 16;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KdfParams {
    pub alg: String,     // "argon2id13"
    pub passes: u32,     // 3
    pub memory_kib: u32, // 262_144 = 256 MiB
    pub salt: String,    // base64url, 16 bytes; public by design
}

impl KdfParams {
    /// Default parameters for new vaults (256 MiB, 3 passes, 16-byte random salt).
    pub fn default_new() -> Self {
        let mut salt = [0u8; SALT_LEN];
        getrandom::fill(&mut salt).expect("operating system randomness");
        Self { alg: "argon2id13".into(), passes: 3, memory_kib: 262_144, salt: B64.encode(salt) }
    }
}

/// Both secrets are required: Argon2id(password), then BLAKE2b keyed by the Secret Key.
pub fn derive_master_key(password: &str, secret_key: &[u8; 16], p: &KdfParams) -> Result<Key, CryptoError> {
    if p.alg != "argon2id13"
        || !(MIN_MEMORY_KIB..=MAX_MEMORY_KIB).contains(&p.memory_kib)
        || !(MIN_PASSES..=MAX_PASSES).contains(&p.passes)
    {
        return Err(CryptoError::Params); // never accept parameters outside safe bounds
    }
    stretch_and_mix(password, secret_key, p)
}

pub(crate) fn stretch_and_mix(password: &str, secret_key: &[u8; 16], p: &KdfParams) -> Result<Key, CryptoError> {
    let salt = B64.decode(&p.salt).map_err(|_| CryptoError::Params)?;
    if salt.len() != SALT_LEN {
        return Err(CryptoError::Params);
    }
    let params = Params::new(p.memory_kib, p.passes, 1, Some(32)).map_err(|_| CryptoError::Params)?;
    let password: Zeroizing<String> = Zeroizing::new(password.nfkc().collect());
    let mut stretched = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), &salt, &mut *stretched)
        .map_err(|_| CryptoError::Params)?;
    let mut mac = Blake2bMac::<U32>::new_from_slice(secret_key).map_err(|_| CryptoError::Params)?;
    mac.update(&*stretched);
    Ok(Zeroizing::new(mac.finalize().into_bytes().into()))
}

pub const SUBKEY_AUTH: u64 = 1; // logs in to the sync server; cannot decrypt anything
pub const SUBKEY_KEK: u64 = 2; // unwraps the vault key

/// Same construction as libsodium's crypto_kdf, so the two implementations can be cross-checked.
pub fn derive_subkey(parent: &Key, id: u64, context: &[u8; 8]) -> Key {
    let mut salt = [0u8; 16];
    salt[..8].copy_from_slice(&id.to_le_bytes());
    let mut persona = [0u8; 16];
    persona[..8].copy_from_slice(context);
    let mac = Blake2bMac::<U32>::new_with_salt_and_personal(Some(&parent[..]), &salt, &persona).expect("fixed sizes");
    Zeroizing::new(mac.finalize().into_bytes().into())
}

pub const VAULT_CONTEXT: &[u8; 8] = b"KHVAULT1";

/// Derives the 32-byte device quick-unlock key from a Windows Hello / Biometric signature.
pub fn derive_device_unlock_key(hello_signature: &[u8]) -> Result<Key, CryptoError> {
    if hello_signature.is_empty() {
        return Err(CryptoError::Params);
    }
    let mut hasher = Blake2b::<U32>::new();
    hasher.update(b"kh/v1/device-unlock/");
    hasher.update(hello_signature);
    Ok(Zeroizing::new(hasher.finalize().into()))
}

/// Derives the server authentication verifier for `/v1/login/recovery` so the raw `recovery_key` never leaves the device.
pub fn derive_recovery_auth_verifier(recovery_key: &Key) -> Key {
    let mut hasher = Blake2b::<U32>::new();
    hasher.update(b"kh/v1/recovery-auth/");
    hasher.update(&recovery_key[..]);
    Zeroizing::new(hasher.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdf_bounds_and_salt_length_enforced() {
        let mut p = KdfParams::default_new();
        assert_eq!(p.memory_kib, 262_144);
        assert_eq!(p.passes, 3);
        assert_eq!(B64.decode(&p.salt).unwrap().len(), SALT_LEN);

        p.memory_kib = MAX_MEMORY_KIB + 1;
        assert!(matches!(derive_master_key("x", &[0; 16], &p), Err(CryptoError::Params)));

        let mut p2 = KdfParams::default_new();
        p2.passes = MAX_PASSES + 1;
        assert!(matches!(derive_master_key("x", &[0; 16], &p2), Err(CryptoError::Params)));

        let bad_salt =
            KdfParams { alg: "argon2id13".into(), passes: 3, memory_kib: 65_536, salt: B64.encode([1u8; 8]) };
        assert!(matches!(derive_master_key("x", &[0; 16], &bad_salt), Err(CryptoError::Params)));
    }

    #[test]
    fn device_unlock_key_derivation_is_domain_separated_and_rejects_empty() {
        assert!(matches!(derive_device_unlock_key(&[]), Err(CryptoError::Params)));
        let k1 = derive_device_unlock_key(b"sig-1").unwrap();
        let k2 = derive_device_unlock_key(b"sig-2").unwrap();
        assert_ne!(k1, k2);
        assert_eq!(k1, derive_device_unlock_key(b"sig-1").unwrap());
    }

    #[test]
    fn recovery_auth_verifier_is_domain_separated_from_recovery_key() {
        let rk = Zeroizing::new([0x5Au8; 32]);
        let v = derive_recovery_auth_verifier(&rk);
        assert_ne!(v, rk);
        assert_eq!(v, derive_recovery_auth_verifier(&rk));
        let rk2 = Zeroizing::new([0x5Bu8; 32]);
        assert_ne!(v, derive_recovery_auth_verifier(&rk2));
    }
}
