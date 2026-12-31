//! Local accounts are one place: these tests read the sources and the manifests.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Every file below `dir` whose name ends with `end`, with its text.
fn files(dir: &Path, end: &str, out: &mut Vec<(PathBuf, String)>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files(&path, end, out);
        } else if path.to_str().unwrap().ends_with(end) {
            let text = fs::read_to_string(&path).unwrap();
            out.push((path, text));
        }
    }
}

/// The crate's own sources, without its tests.
fn sources() -> Vec<(PathBuf, String)> {
    let mut all = Vec::new();
    files(&root().join("crates/accounts/src"), ".rs", &mut all);
    all.retain(|(path, _)| !path.to_str().unwrap().contains("/src/tests"));
    assert!(all.len() >= 6, "{}", all.len());
    all
}

fn workspace(end: &str) -> Vec<(PathBuf, String)> {
    let mut all = Vec::new();
    for dir in ["api", "crates", "third_party"] {
        files(&root().join(dir), end, &mut all);
    }
    assert!(all.len() > 15, "{}", all.len());
    all
}

/// The names of a manifest's `[dependencies]`.
fn dependencies(manifest: &str) -> Vec<&str> {
    let (_, after) = manifest.split_once("\n[dependencies]\n").unwrap();
    let table = after.split("\n[").next().unwrap();
    let names = table.lines().filter(|l| !l.starts_with('#'));
    let names = names.filter_map(|l| l.split(['=', '.', ' ']).next());
    names.filter(|n| !n.is_empty()).collect()
}

#[test]
fn accounts_reaches_nothing() {
    let manifest = fs::read_to_string(root().join("crates/accounts/Cargo.toml")).unwrap();
    let allowed = "aws-lc-rs base64 serde serde_json time tracing uuid zeroize torngat-pki \
                   serde_cbor_2 webauthn-rs webauthn-rs-core";
    assert_eq!(dependencies(&manifest).join(" "), allowed);
    for (path, text) in sources() {
        for word in [
            "std::net",
            "std::fs",
            "std::process",
            "std::env",
            "async ",
            "SystemTime",
            "Instant",
            "now_utc",
            "Permission",
            "println!",
        ] {
            assert!(!text.contains(word), "{} names {word}", path.display());
        }
        // `tracing` is there to be silenced alone.
        for line in text.lines().filter(|l| l.contains("tracing::")) {
            assert!(line.contains("tracing::dispatcher::"), "{line}");
        }
    }
}

#[test]
fn only_passkey_names_the_passkey_library() {
    for (path, text) in workspace(".rs") {
        let path = path.to_str().unwrap();
        let named = text.contains("webauthn_rs");
        let place = path.ends_with("crates/accounts/src/passkey.rs");
        let this_test = path.ends_with("crates/accounts/tests/one_place.rs");
        assert!(named == place || this_test, "{path}");
    }
    for (path, text) in workspace("Cargo.toml") {
        let named = text.contains("webauthn-rs");
        let place = path.ends_with("crates/accounts/Cargo.toml");
        assert_eq!(named, place, "{}", path.display());
    }
    // Each call into the library is one that can log nothing.
    let (_, text) = sources()
        .into_iter()
        .find(|(path, _)| path.ends_with("passkey.rs"))
        .unwrap();
    let text: String = text.split_whitespace().collect();
    let calls =
        text.matches("self.webauthn.").count() + text.matches("WebauthnBuilder::new(").count();
    let quiet = text.matches("quietly(||").count();
    assert_eq!((calls, quiet), (5, 5));
}

#[test]
fn only_the_api_server_may_use_accounts() {
    for (path, text) in workspace("Cargo.toml") {
        let path = path.to_str().unwrap();
        let may = ["crates/accounts/Cargo.toml", "crates/apiserver/Cargo.toml"];
        let may = may.iter().any(|m| path.ends_with(m));
        assert!(may || !text.contains("torngat-accounts"), "{path}");
    }
}

/// The same check serves every account: this crate is not told what one is for.
#[test]
fn accounts_does_not_know_what_an_account_is_for() {
    for (path, text) in sources() {
        let text = text.to_lowercase();
        for word in [
            "emergency",
            "break-glass",
            "break glass",
            "super admin",
            "super_admin",
            "superadmin",
        ] {
            assert!(!text.contains(word), "{} names {word}", path.display());
        }
    }
}
