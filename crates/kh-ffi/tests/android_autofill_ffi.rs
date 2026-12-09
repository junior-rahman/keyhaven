use kh_core::keys::KdfParams;
use kh_ffi::{
    AndroidAutofillRequest, AutofillAppRule, FfiError, Vault, create_vault_with_kdf, is_allowlisted_android_browser,
    verify_asset_links_json,
};

fn fast_kdf() -> KdfParams {
    KdfParams { alg: "argon2id13".into(), passes: 3, memory_kib: 65_536, salt: "EBESExQVFhcYGRobHB0eHw".into() }
}

const CHROME_CERT: &str = "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83";
const GITHUB_APP_CERT: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const CHASE_APP_CERT: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const ROGUE_CERT: &str = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";

#[test]
fn ffi_lifecycle_keystore_unlock_chrome_and_app_cert_matching() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("android-vault.db");

    let created = create_vault_with_kdf(db_path.to_str().unwrap(), "master-pw", fast_kdf()).unwrap();
    let vault = created.vault;
    assert!(vault.is_unlocked());

    // Seed Chrome/web + two allowlisted native Android app logins.
    vault
        .create_login(
            "GitHub".into(),
            Some("juel".into()),
            "PW-GITHUB".into(),
            "https://github.com".into(),
            vec!["com.github.android".into()],
        )
        .unwrap();
    vault
        .create_login(
            "Alice Pages".into(),
            Some("alice".into()),
            "PW-ALICE".into(),
            "https://alice.github.io".into(),
            vec![],
        )
        .unwrap();
    vault
        .create_login(
            "Chase Bank".into(),
            Some("juel-chase".into()),
            "PW-CHASE".into(),
            "https://chase.com".into(),
            vec!["com.chase.sig.android".into()],
        )
        .unwrap();

    // Biometric Keystore quick unlock seals device_vk, lock wipes keys, and device unlock restores.
    let keystore_secret = b"android-keystore-biometric-secret-32".to_vec();
    vault.enable_device_key_unlock(keystore_secret.clone()).unwrap();
    vault.lock();
    assert!(!vault.is_unlocked());
    assert!(matches!(vault.search("".into()), Err(FfiError::Locked)));

    let reopened = Vault::open(db_path.to_str().unwrap().into()).unwrap();
    reopened.unlock_with_device_key(keystore_secret, None).unwrap();
    assert!(reopened.is_unlocked());
    assert_eq!(reopened.search("github".into()).unwrap().len(), 2);
    assert_eq!(reopened.search("chase".into()).unwrap().len(), 1);

    let allowed_apps = vec![AutofillAppRule {
        package_name: "com.github.android".into(),
        cert_sha256_digests: vec![GITHUB_APP_CERT.into()],
    }];

    let chase_dal = format!(
        r#"[{{"relation":["delegate_permission/common.get_login_creds"],"target":{{"namespace":"android_app","package_name":"com.chase.sig.android","sha256_cert_fingerprints":["{CHASE_APP_CERT}"]}}}}]"#
    );

    // 1. Chrome fills matching origin, refuses look-alike and mallory.github.io; unlisted browser is denied.
    let chrome_gh = reopened
        .match_for_autofill(AndroidAutofillRequest {
            caller_package: "com.android.chrome".into(),
            caller_cert_sha256: CHROME_CERT.into(),
            web_origin: Some("https://github.com/login".into()),
            allowed_apps: allowed_apps.clone(),
            asset_links_json: None,
        })
        .unwrap();
    assert_eq!(chrome_gh.len(), 1);
    assert_eq!(chrome_gh[0].password, "PW-GITHUB");

    let lookalike = reopened
        .match_for_autofill(AndroidAutofillRequest {
            caller_package: "com.android.chrome".into(),
            caller_cert_sha256: CHROME_CERT.into(),
            web_origin: Some("https://g1thub.com/login".into()),
            allowed_apps: allowed_apps.clone(),
            asset_links_json: None,
        })
        .unwrap();
    assert!(lookalike.is_empty());

    let psl_isolation = reopened
        .match_for_autofill(AndroidAutofillRequest {
            caller_package: "com.android.chrome".into(),
            caller_cert_sha256: CHROME_CERT.into(),
            web_origin: Some("https://mallory.github.io/".into()),
            allowed_apps: allowed_apps.clone(),
            asset_links_json: None,
        })
        .unwrap();
    assert!(psl_isolation.is_empty());

    assert!(!is_allowlisted_android_browser("com.rogue.browser".into(), ROGUE_CERT.into()));
    // Self-signed APK claiming an uninstalled browser (Firefox) fails closed!
    assert!(!is_allowlisted_android_browser("org.mozilla.firefox".into(), ROGUE_CERT.into()));
    let rogue_firefox = reopened.match_for_autofill(AndroidAutofillRequest {
        caller_package: "org.mozilla.firefox".into(),
        caller_cert_sha256: ROGUE_CERT.into(),
        web_origin: Some("https://github.com".into()),
        allowed_apps: allowed_apps.clone(),
        asset_links_json: None,
    });
    assert!(matches!(rogue_firefox, Err(FfiError::Denied { .. })));

    let rogue_browser = reopened.match_for_autofill(AndroidAutofillRequest {
        caller_package: "com.rogue.browser".into(),
        caller_cert_sha256: ROGUE_CERT.into(),
        web_origin: Some("https://github.com".into()),
        allowed_apps: allowed_apps.clone(),
        asset_links_json: None,
    });
    assert!(matches!(rogue_browser, Err(FfiError::Denied { .. })));

    // 2. Two allowlisted native apps (pinned + DAL) fill cleanly.
    let gh_native = reopened
        .match_for_autofill(AndroidAutofillRequest {
            caller_package: "com.github.android".into(),
            caller_cert_sha256: GITHUB_APP_CERT.into(),
            web_origin: None,
            allowed_apps: allowed_apps.clone(),
            asset_links_json: None,
        })
        .unwrap();
    assert_eq!(gh_native.len(), 1);
    assert_eq!(gh_native[0].password, "PW-GITHUB");

    assert!(verify_asset_links_json(
        chase_dal.clone(),
        "com.chase.sig.android".into(),
        "22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22:22".into(),
    ));
    let chase_native = reopened
        .match_for_autofill(AndroidAutofillRequest {
            caller_package: "com.chase.sig.android".into(),
            caller_cert_sha256: CHASE_APP_CERT.into(),
            web_origin: None,
            allowed_apps: allowed_apps.clone(),
            asset_links_json: Some(chase_dal.clone()),
        })
        .unwrap();
    assert_eq!(chase_native.len(), 1);
    assert_eq!(chase_native[0].password, "PW-CHASE");

    // 3. Wrong-signature impersonator apps are ALWAYS refused with Err(FfiError::Denied).
    let wrong_pinned = reopened.match_for_autofill(AndroidAutofillRequest {
        caller_package: "com.github.android".into(),
        caller_cert_sha256: ROGUE_CERT.into(),
        web_origin: None,
        allowed_apps,
        asset_links_json: None,
    });
    assert!(matches!(wrong_pinned, Err(FfiError::Denied { .. })));

    let wrong_dal = reopened.match_for_autofill(AndroidAutofillRequest {
        caller_package: "com.chase.sig.android".into(),
        caller_cert_sha256: ROGUE_CERT.into(),
        web_origin: None,
        allowed_apps: vec![],
        asset_links_json: Some(chase_dal),
    });
    assert!(matches!(wrong_dal, Err(FfiError::Denied { .. })));
}
