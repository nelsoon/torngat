//! Reads the release name from the workspace manifest (the one place it is written) and hands it
//! to the crate as `TORNGAT_RELEASE_NAME`.

use std::path::Path;

/// The value of `release-name` in `[workspace.metadata.torngat]`.
fn release_name(manifest: &str) -> Result<String, String> {
    let mut in_section = false;
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_section = line == "[workspace.metadata.torngat]";
        } else if in_section && let Some(rest) = line.strip_prefix("release-name") {
            let value = rest
                .trim_start()
                .strip_prefix('=')
                .map(str::trim)
                .and_then(|v| v.strip_prefix('"'))
                .and_then(|v| v.split_once('"'))
                .map(|(v, _)| v)
                .ok_or("release-name must be a string: release-name = \"...\"")?;
            if value.is_empty()
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b" ._-".contains(&b))
            {
                return Err(format!(
                    "release-name {value:?} must be letters, digits, space, '.', '_' or '-'"
                ));
            }
            return Ok(value.to_string());
        }
    }
    Err("[workspace.metadata.torngat] release-name is missing".into())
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
