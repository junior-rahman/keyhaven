use serde::Deserialize;
use subtle::ConstantTimeEq;

pub const ALLOWLISTED_BROWSERS: &[&str] = &[
    "com.android.chrome",
    "com.microsoft.emmx",
    "org.mozilla.firefox",
    "com.brave.browser",
    "com.sec.android.app.sbrowser",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AndroidAppRule {
    pub package_name: String,
    pub cert_sha256_digests: Vec<String>,
}

#[derive(Deserialize)]
struct AssetLinkStatement {
    #[serde(default)]
    relation: Vec<String>,
    target: AssetLinkTarget,
}

#[derive(Deserialize)]
struct AssetLinkTarget {
    #[serde(default)]
    namespace: String,
    #[serde(default)]
    package_name: String,
    #[serde(default)]
    sha256_cert_fingerprints: Vec<String>,
}

/// Normalizes a colon-separated or raw hex SHA-256 fingerprint to 64 lowercase hex characters.
pub fn normalize_sha256_hex(raw: &str) -> Option<String> {
    let hex: String = raw.chars().filter(|c| !c.is_whitespace() && *c != ':').map(|c| c.to_ascii_lowercase()).collect();
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) { Some(hex) } else { None }
}

/// Compares two SHA-256 certificate fingerprints in constant time after normalization.
pub fn constant_time_digest_eq(a: &str, b: &str) -> bool {
    let (Some(na), Some(nb)) = (normalize_sha256_hex(a), normalize_sha256_hex(b)) else {
        return false;
    };
    na.as_bytes().ct_eq(nb.as_bytes()).unwrap_u8() == 1
}

/// Verifies an Android Digital Asset Links JSON document grants `delegate_permission/common.get_login_creds`
/// (or `common.handle_all_urls`) to exact `package_name` and `cert_sha256`.
pub fn verify_asset_links(asset_links_json: &str, package_name: &str, cert_sha256: &str) -> bool {
    if package_name.trim().is_empty() || normalize_sha256_hex(cert_sha256).is_none() {
        return false;
    }
    let Ok(statements) = serde_json::from_str::<Vec<AssetLinkStatement>>(asset_links_json) else {
        return false;
    };
    statements.iter().any(|st| {
        st.target.namespace == "android_app"
            && st.target.package_name == package_name
            && st.relation.iter().any(|r| {
                r == "delegate_permission/common.get_login_creds" || r == "delegate_permission/common.handle_all_urls"
            })
            && st.target.sha256_cert_fingerprints.iter().any(|fp| constant_time_digest_eq(fp, cert_sha256))
    })
}

/// Official release APK SHA-256 certificate fingerprints for allowlisted Android browsers.
pub fn default_pinned_browsers() -> Vec<AndroidAppRule> {
    vec![
        AndroidAppRule {
            package_name: "com.android.chrome".into(),
            cert_sha256_digests: vec!["f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83".into()],
        },
        AndroidAppRule {
            package_name: "com.microsoft.emmx".into(),
            cert_sha256_digests: vec!["01e1999710a82c2749b4d50c445dc85d670b6136089d0a766a73827c82a1eac9".into()],
        },
        AndroidAppRule {
            package_name: "org.mozilla.firefox".into(),
            cert_sha256_digests: vec!["a78b62a5165b4494b2fead9e76a280d22d937fee6251aece599446b2ea319b04".into()],
        },
        AndroidAppRule {
            package_name: "com.brave.browser".into(),
            cert_sha256_digests: vec!["9c2db70513515fdbfbbc585b3edf3d7123d4dc67c94ffd306361c1d79bbf18ac".into()],
        },
        AndroidAppRule {
            package_name: "com.sec.android.app.sbrowser".into(),
            cert_sha256_digests: vec![
                "34df0e7a9f1cf1892e45c056b4973cd81ccf148a4050d11aea4ac5a65f900a42".into(),
                "c8a2e9bccf597c2fb6dc66bee293fc13f2fc47ec77bc6b2b0d52c11f51192ab8".into(),
            ],
        },
    ]
}

/// Checks whether `package_name` is an allowlisted browser AND matches its pinned signing certificate.
/// Fails closed if `pinned_certs` has no entry for `package_name`.
pub fn is_allowlisted_browser(package_name: &str, pinned_certs: &[AndroidAppRule], caller_cert_sha256: &str) -> bool {
    if !ALLOWLISTED_BROWSERS.contains(&package_name) || normalize_sha256_hex(caller_cert_sha256).is_none() {
        return false;
    }
    let Some(rule) = pinned_certs.iter().find(|r| r.package_name == package_name) else {
        return false;
    };
    rule.cert_sha256_digests.iter().any(|d| constant_time_digest_eq(d, caller_cert_sha256))
}

/// Checks whether a native Android app matches by package name + SHA-256 signing-cert digest
/// via explicit app pinning rules or Digital Asset Links JSON.
pub fn match_native_app(
    caller_package: &str,
    caller_cert_sha256: &str,
    allowed_apps: &[AndroidAppRule],
    asset_links_json: Option<&str>,
) -> bool {
    if caller_package.trim().is_empty() || normalize_sha256_hex(caller_cert_sha256).is_none() {
        return false;
    }
    let rule_match = allowed_apps.iter().any(|rule| {
        rule.package_name == caller_package
            && rule.cert_sha256_digests.iter().any(|d| constant_time_digest_eq(d, caller_cert_sha256))
    });
    if rule_match {
        return true;
    }
    asset_links_json.is_some_and(|json| verify_asset_links(json, caller_package, caller_cert_sha256))
}
