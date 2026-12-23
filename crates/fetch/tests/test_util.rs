//! `test-util` lets a fetch reach loopback. A build without debug assertions, so every release
//! build, does not compile with it (the `compile_error!` of src/lib.rs); this test shows sooner
//! that no crate turns it on for its own code.

#![allow(clippy::unwrap_used)]

use std::path::Path;

/// The lines of a manifest that turn `test-util` of the fetch on, by its own name or through
/// `torngat-oidc`, other than for tests: outside a dev-dependency and a feature `test-util`.
fn turned_on(manifest: &str) -> Vec<&str> {
    let mut section = "";
    let mut bad = Vec::new();
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            section = line;
        }
        let for_tests = section.contains("dev-dependencies")
            || (section == "[features]" && line.starts_with("test-util ="));
        // In a table of its own, the crate's name is in the section's.
        let of_ours = |text: &str| {
            ["torngat-fetch", "torngat-oidc"]
                .iter()
                .any(|c| text.contains(c))
        };
        let own = section == "[features]" && line.contains("\"test-util\"");
        if line.contains("test-util") && !for_tests && (of_ours(line) || of_ours(section) || own) {
            bad.push(line);
        }
    }
    bad
}

#[test]
fn no_crate_turns_on_loopback_outside_its_tests() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut read = 0;
    for entry in std::fs::read_dir(crates).unwrap() {
        let path = entry.unwrap().path().join("Cargo.toml");
        let Ok(manifest) = std::fs::read_to_string(&path) else {
            continue;
        };
        read += 1;
        let bad = turned_on(&manifest);
        assert!(bad.is_empty(), "{}: {bad:?}", path.display());
    }
    assert!(read > 15, "{read}");
}

#[test]
fn a_manifest_that_turns_it_on_is_found() {
    for bad in [
        "[dependencies]\ntorngat-fetch = { path = \"../fetch\", features = [\"test-util\"] }",
        "[dependencies.torngat-oidc]\nfeatures = [\"test-util\"]",
        "[target.'cfg(unix)'.dependencies]\ntorngat-oidc = { features = [\"test-util\"] }",
        "[features]\ndefault = [\"test-util\"]",
        "[features]\nx = [\"torngat-fetch/test-util\"]",
    ] {
        assert_eq!(turned_on(bad).len(), 1, "{bad}");
    }
    for good in [
        "[dev-dependencies]\ntorngat-fetch = { path = \"../fetch\", features = [\"test-util\"] }",
        "[features]\ntest-util = [\"torngat-fetch/test-util\"]",
        "[dependencies]\ntorngat-store = { features = [\"test-util\"] }",
    ] {
        assert!(turned_on(good).is_empty(), "{good}");
    }
}
