use kh_core::item::{
    AiPolicy, Ask, Creator, ItemPayload, Kind, Match, OldPassword, Secret, SiteRule, decode_padded, encode_padded,
};
use kh_core::sites::site_matches;
use proptest::prelude::*;

fn arb_ask() -> impl Strategy<Value = Ask> {
    prop_oneof![Just(Ask::Never), Just(Ask::Ask)]
}

fn arb_match() -> impl Strategy<Value = Match> {
    prop_oneof![Just(Match::Site), Just(Match::Host), Just(Match::Exact)]
}

fn arb_creator() -> impl Strategy<Value = Creator> {
    prop_oneof![Just(Creator::You), Just(Creator::Ai)]
}

fn arb_label() -> impl Strategy<Value = String> {
    "[a-z][a-z0-9-]{0,12}[a-z0-9]"
}

fn arb_https_url() -> impl Strategy<Value = String> {
    (
        arb_label(),
        prop_oneof![Just("example.com"), Just("github.com"), Just("github.io"), Just("bbc.co.uk")],
        "[a-z0-9/_-]{0,12}",
    )
        .prop_map(|(sub, dom, path)| format!("https://{sub}.{dom}/{path}"))
}

fn arb_site_rule() -> impl Strategy<Value = SiteRule> {
    (arb_https_url(), arb_match()).prop_map(|(url, matching)| SiteRule { url, matching })
}

fn arb_secret() -> impl Strategy<Value = Secret> {
    "[A-Za-z0-9!@#$%^&*_-]{1,32}".prop_map(|s| Secret::new(format!("CANARY-{s}")))
}

fn arb_ai_policy() -> impl Strategy<Value = AiPolicy> {
    (any::<bool>(), arb_ask(), arb_ask(), arb_ask()).prop_map(|(visible, fill, totp, reveal)| AiPolicy {
        visible,
        fill,
        totp,
        reveal,
    })
}

fn arb_kind() -> impl Strategy<Value = Kind> {
    prop_oneof![
        (
            prop::option::of("[a-z0-9._-]{1,20}"),
            prop::option::of(arb_secret()),
            prop::collection::vec(arb_site_rule(), 0..=4),
            prop::option::of(arb_secret()),
            prop::collection::vec(
                (arb_secret(), Just("2026-11-10T00:00:00Z".to_string()))
                    .prop_map(|(password, changed_at)| OldPassword { password, changed_at }),
                0..=3,
            ),
        )
            .prop_map(|(username, password, sites, totp, history)| Kind::Login {
                username,
                password,
                sites,
                totp,
                history,
            }),
        (arb_secret(), prop::option::of("[a-z0-9-]{1,16}")).prop_map(|(key, service)| Kind::ApiKey { key, service }),
        Just(Kind::Note {}),
        ("[a-z0-9.-]{3,24}", "[a-zA-Z0-9_-]{8,24}", "[a-zA-Z0-9_-]{8,24}", arb_secret(), any::<u32>(),).prop_map(
            |(rp_id, credential_id, user_handle, private_key, sign_count)| Kind::Passkey {
                rp_id,
                credential_id,
                user_handle,
                private_key,
                sign_count,
            }
        ),
    ]
}

fn arb_item_payload() -> impl Strategy<Value = ItemPayload> {
    (
        "\\PC{1,60}",
        prop::option::of("\\PC{0,200}"),
        prop::collection::vec("[a-z0-9_-]{1,16}", 0..=6),
        any::<bool>(),
        arb_ai_policy(),
        arb_creator(),
        arb_kind(),
    )
        .prop_map(|(title, notes, tags, favorite, ai, created_by, kind)| ItemPayload {
            title,
            notes,
            tags,
            favorite,
            ai,
            created_by,
            kind,
        })
}

proptest! {
    #[test]
    fn item_payload_roundtrip_and_padding(item in arb_item_payload()) {
        prop_assert!(item.validate().is_ok());
        let padded = encode_padded(&item).unwrap();
        prop_assert!(padded.len() >= 256);
        prop_assert!(padded.len().is_power_of_two());
        let decoded = decode_padded(&padded).unwrap();
        prop_assert_eq!(&decoded, &item);

        let dbg = format!("{item:?}");
        prop_assert!(!dbg.contains("CANARY-"));
    }

    #[test]
    fn site_matches_properties(
        a in arb_label(),
        b in arb_label(),
        suffix in prop_oneof![Just("github.io"), Just("vercel.app"), Just("myshopify.com"), Just("pages.dev")],
        url in arb_https_url(),
        scheme in prop_oneof![Just("http"), Just("ftp"), Just("ws"), Just("file")],
    ) {
        // Reflexive for Exact, Host, Site on valid https URLs.
        for matching in [Match::Exact, Match::Host, Match::Site] {
            let rule = SiteRule { url: url.clone(), matching };
            prop_assert!(site_matches(&rule, &url));
        }

        // Non-https schemes never match.
        let non_https = url.replacen("https://", &format!("{scheme}://"), 1);
        let site_rule = SiteRule { url: url.clone(), matching: Match::Site };
        prop_assert!(!site_matches(&site_rule, &non_https));

        // Private-suffix isolation (e.g. alice.github.io != mallory.github.io).
        if a != b {
            let site_a = SiteRule { url: format!("https://{a}.{suffix}/login"), matching: Match::Site };
            let site_b = format!("https://{b}.{suffix}/login");
            prop_assert!(!site_matches(&site_a, &site_b));
        }

        // Suffix-spoofing ({host}.evil.io) never matches.
        let host = url.trim_start_matches("https://").split('/').next().unwrap();
        let spoofed = format!("https://{host}.evil.io/");
        for matching in [Match::Exact, Match::Host, Match::Site] {
            let rule = SiteRule { url: url.clone(), matching };
            prop_assert!(!site_matches(&rule, &spoofed));
        }
    }
}
