//! Reads the release name from the workspace manifest (the one place it is written) and hands it
//! to the crate as `TORNGAT_RELEASE_NAME`.
//!
//! The rule for the name and the way it is read are the same in `image/build.sh` and
//! `image/mkosi.postinst.chroot`: the exact key `release-name` in `[workspace.metadata.torngat]`,
//! its value up to the closing quote, a comment allowed after the header and after the value, one
//! definition only; the name is 1 to 32 characters, letters, digits, `.`, `_` or `-`, the first a
//! letter or a digit.

use std::path::Path;

const MAX_LEN: usize = 32;

/// The value of `release-name` in `[workspace.metadata.torngat]`.
fn release_name(manifest: &str) -> Result<String, String> {
    let mut in_section = false;
    let mut found: Option<&str> = None;
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            let header = line.split_once('#').map_or(line, |(h, _)| h).trim();
            in_section = header == "[workspace.metadata.torngat]";
            continue;
        }
        if !in_section {
            continue;
        }
        let Some((key, rest)) = line.split_once('=') else {
            continue;
        };
        if key.trim() != "release-name" {
            continue;
        }
        if found.is_some() {
            return Err("release-name is defined twice in [workspace.metadata.torngat]".into());
        }
        let (value, after) = rest
            .trim()
            .strip_prefix('"')
            .and_then(|v| v.split_once('"'))
            .ok_or("release-name must be a string: release-name = \"...\"")?;
        let after = after.trim();
        if !after.is_empty() && !after.starts_with('#') {
            return Err(format!(
                "release-name: unexpected text after the value: {after:?}"
            ));
        }
        found = Some(value);
    }
    let value = found.ok_or("[workspace.metadata.torngat] release-name is missing")?;
    let mut bytes = value.bytes();
    let valid = (1..=MAX_LEN).contains(&value.len())
        && bytes.next().is_some_and(|b| b.is_ascii_alphanumeric())
        && bytes.all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if !valid {
        return Err(format!(
            "release-name {value:?} must be 1 to {MAX_LEN} characters: letters, digits, '.', '_' or '-', \
             the first a letter or a digit"
        ));
    }
    Ok(value.to_string())
}

fn main() -> Result<(), String> {
    let dir = std::env::var("CARGO_MANIFEST_DIR").map_err(|e| e.to_string())?;
    let path = Path::new(&dir).join("..").join("Cargo.toml");
    println!("cargo:rerun-if-changed={}", path.display());
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("cannot read the workspace manifest {}: {e}", path.display()))?;
    println!(
        "cargo:rustc-env=TORNGAT_RELEASE_NAME={}",
        release_name(&text)?
    );
    Ok(())
}
