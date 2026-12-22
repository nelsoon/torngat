//! Bytes a stranger may send: nothing panics, and nothing but the token as it was signed passes.
//! The random inputs come from fixed seeds, so that a failure comes again.

#![allow(clippy::unwrap_used)]

mod common;

use common::*;
use serde_json::json;
use torngat_oidc::{KeySet, KeySetError, MAX_KEY_SET_BYTES, Refusal, Unverified};

const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.=";

/// Every byte of a good token set to every other value (ES256; RS256: each bit turned), taken out,
/// and given twice: refused each time.
#[test]
fn one_changed_byte_refuses_a_token() {
    for signer in [Signer::ec(), Signer::rsa()] {
        let (keys, provider) = (key_set(&[signer.jwk("k1")]), provider());
        let good = signer.with(json!({})).into_bytes();
        let passes = |token: &[u8]| judge(token, &provider, &keys, at(NOW)).is_ok();
        assert!(passes(&good));
        let mut changed = good.clone();
        for at in 0..good.len() {
            for turned in 1..=255_u8 {
                if matches!(signer, Signer::Ec(_)) || turned.is_power_of_two() {
                    changed[at] = good[at] ^ turned;
                    assert!(!passes(&changed), "byte {at} ^ {turned:#x}");
                }
            }
            changed[at] = good[at];
            let without = [&good[..at], &good[at + 1..]].concat();
            assert!(!passes(&without), "byte {at} taken out");
            let twice = [&good[..=at], &good[at..]].concat();
            assert!(!passes(&twice), "byte {at} twice");
            assert!(!passes(&good[..at]), "cut at {at}");
        }
    }
}

/// Parts of good input cut, repeated, changed and joined anew.
#[test]
fn random_tokens_are_refused_without_a_panic() {
    let signer = Signer::ec();
    let (keys, provider) = (key_set(&[signer.jwk("k1")]), provider());
    let good = signer.with(json!({})).into_bytes();
    let mut rng = Rng(0x5EED_0557);
    for round in 0..20_000 {
        let mut token = good.clone();
        for _ in 0..=rng.below(4) {
            let (a, b) = (rng.below(token.len() + 1), rng.below(token.len() + 1));
            let (from, to) = (a.min(b), a.max(b));
            match rng.below(4) {
                0 => token.truncate(to),
                1 => drop(token.drain(from..to)),
                2 => token.extend_from_within(from..to),
                _ => token[from..to].fill_with(|| ALPHABET[rng.below(ALPHABET.len())]),
            }
        }
        if token != good {
            assert!(
                judge(&token, &provider, &keys, at(NOW)).is_err(),
                "round {round}"
            );
        }
    }
}

/// The JSON under the base64, changed the same way and signed by the provider itself: whatever it
/// says, no panic. It is what a hostile provider can send.
#[test]
fn random_signed_claims_and_key_sets_do_not_panic() {
    const SCRAPS: [&str; 16] = [
        "{",
        "}",
        "[",
        "]",
        "\"",
        ":",
        ",",
        "null",
        "-1",
        "1e999",
        "18446744073709551615",
        "\\u0000",
        "\\ud800",
        "\u{202e}",
        "\"exp\":",
        "\"$serde_json::private::RawValue\":",
    ];
    let signer = Signer::ec();
    let provider = provider();
    let keys = json!({"keys": [signer.jwk("k1"), Signer::rsa().jwk("k2")]}).to_string();
    let held = KeySet::parse(SOURCE, keys.as_bytes()).unwrap();
    let (header, claims) = (signer.header().to_string(), claims().to_string());
    let mut rng = Rng(0x5EED_0558);
    let mut change = |text: &str| {
        let mut text: Vec<char> = text.chars().collect();
        for _ in 0..=rng.below(3) {
            let (a, b) = (rng.below(text.len() + 1), rng.below(text.len() + 1));
            let to = a.max(b).min(a.min(b) + rng.below(12));
            let scrap = SCRAPS[rng.below(SCRAPS.len())];
            text.splice(a.min(b).min(to)..to, scrap.chars());
        }
        text.into_iter().collect::<String>()
    };
    for _ in 0..20_000 {
        let _ = judge(
            signer.token(&header, &change(&claims)),
            &provider,
            &held,
            at(NOW),
        );
        let _ = Unverified::parse(signer.token(&change(&header), &claims).as_bytes());
        let _ = KeySet::parse(SOURCE, change(&keys).as_bytes());
    }
}

#[test]
fn deep_and_wide_json_is_refused_or_bounded() {
    let signer = Signer::ec();
    let deep = |n: usize| format!("{{\"a\":{}{}}}", "[".repeat(n), "]".repeat(n));
    let parse = |claims: &str| {
        Unverified::parse(
            signer
                .token(&signer.header().to_string(), claims)
                .as_bytes(),
        )
        .map(drop)
    };
    assert_eq!(parse(&deep(100)), Ok(()));
    assert_eq!(parse(&deep(5_000)), Err(Refusal::NotJson));
    assert_eq!(
        KeySet::parse(SOURCE, deep(100_000).as_bytes()).unwrap_err(),
        KeySetError::Malformed
    );
    let wide = format!("{{\"keys\":[],\"a\":[{}0]}}", "{\"\":0},".repeat(30_000));
    assert!(wide.len() < MAX_KEY_SET_BYTES);
    assert!(KeySet::parse(SOURCE, wide.as_bytes()).unwrap().is_empty());
}
