#![no_main]

use kh_core::aead::Sealed;
use kh_core::item::{Match, SiteRule, decode_padded, encode_padded};
use kh_core::manifest::Manifest;
use kh_core::sites::site_matches;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(item) = decode_padded(data) {
        let _ = item.validate();
        let _ = encode_padded(&item);
        let _ = format!("{item:?}");
    }
    let _ = serde_json::from_slice::<Sealed>(data);
    let _ = serde_json::from_slice::<Manifest>(data);
    if let Ok(s) = std::str::from_utf8(data) {
        let mut mid = s.len() / 2;
        while !s.is_char_boundary(mid) {
            mid -= 1;
        }
        let (a, b) = s.split_at(mid);
        let rule = SiteRule { url: a.to_string(), matching: Match::Site };
        let _ = site_matches(&rule, b);
    }
});
