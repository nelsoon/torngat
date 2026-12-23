//! Writes the API's description into `api/openapi/` of this checkout (#562).

use std::error::Error;
use std::path::Path;

fn main() -> Result<(), Box<dyn Error>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for (path, text) in torngat_apiserver::describe::files()? {
        std::fs::write(root.join(path), text)?;
    }
    Ok(())
}
