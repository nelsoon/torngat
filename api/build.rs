//! Reads the release name from the workspace manifest (the one place it is written) and hands it
//! to the crate as `TORNGAT_RELEASE_NAME`. The rule and the reading are in `src/release_name.rs`.
//!
//! A standalone copy of `api/` (outside this workspace) has no such manifest and needs the name
//! supplied another way.

use std::path::Path;

#[path = "src/release_name.rs"]
mod release_name;

fn main() -> Result<(), String> {
    let dir = std::env::var("CARGO_MANIFEST_DIR").map_err(|e| e.to_string())?;
    let path = Path::new(&dir).join("..").join("Cargo.toml");
    println!("cargo:rerun-if-changed={}", path.display());
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("cannot read the workspace manifest {}: {e}", path.display()))?;
    println!(
        "cargo:rustc-env=TORNGAT_RELEASE_NAME={}",
        release_name::from_manifest(&text)?
    );
    Ok(())
}
