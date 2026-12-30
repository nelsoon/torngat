//! No old name is left where a user of Torngat reads: the API's description, the guides, the web
//! interface's texts and the API's error texts. What the CLI says of itself is scanned in
//! `torngat`'s own tests. Stored words keep their old form and are not read here.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::path::{Path, PathBuf};

/// Old names, lower case. `outside`, `reference` and `forget` alone are ordinary words and stay.
const REFUSED: &[&str] = &[
    "emergency",
    "visit",
    "freez",
    "froz",
    "thaw",
    "lifted",
    ":lift",
    "liftunreadable",
    "outsideorg",
    "outside_org",
    "outsideagreement",
    "outside organization",
    "newreference",
    "--reference",
    "accountreference",
    "reference_time",
    "member forget",
    "members.forget",
    "forgetmember",
    "withdrawforce",
    "withdraw-force",
    "customlimit",
    "custom limit",
    "custom_limit",
    "custom-limit",
    "lets_in",
    "lets_out",
    "--lets-",
    "bootproof",
    "boot proof",
    "boot_proof",
    "torngat trust",
    "new-nodes",
    "newnodes",
];

/// Phrases of another meaning, lower case. One that nothing uses fails the test.
const ALLOWED: &[&str] = &[
    // The English word, and a shell of the node's.
    "emergency shell",
    "emergency stop",
    "in an emergency",
    // The old provider name, which no provider may take.
    "`emergency` and `local` are not names",
    // What a request for access says of itself keeps its option.
    "--reference t-1",
    "--reference 1234",
    "--reference text",
    "and the `--reference`",
    // A heading about nodes that are new.
    "#give-roles-to-new-nodes-automatically",
];

/// The section of the change notes that maps each old name to its new one.
const MAP: &str = "## Names changed to standard terms (breaking)";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn markdown(dir: &Path, found: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_dir() {
            markdown(&path, found);
        } else if path.extension().is_some_and(|e| e == "md") {
            found.push(path);
        }
    }
}

/// Each line that a user reads, with its file and number.
fn public_texts() -> Vec<(String, usize, String)> {
    let root = root();
    let mut files = vec![
        root.join("api/openapi/customer.json"),
        root.join("api/openapi/operator.json"),
        root.join("web/src/strings.ts"),
    ];
    markdown(&root.join("docs/user"), &mut files);
    markdown(&root.join("docs/admin"), &mut files);
    let mut lines = Vec::new();
    for file in files {
        let shown = file.strip_prefix(&root).unwrap().display().to_string();
        let mut in_map = false;
        for (n, line) in read(&file).lines().enumerate() {
            if line.starts_with("## ") {
                in_map = line == MAP;
            }
            if !in_map {
                lines.push((shown.clone(), n + 1, line.to_owned()));
            }
        }
    }
    let errors = "crates/apiserver/src/error.rs";
    for (n, line) in read(&root.join(errors)).lines().enumerate() {
        if line.starts_with("#[cfg(test)]") {
            break;
        }
        if !line.trim_start().starts_with("//") && line.contains('"') {
            lines.push((errors.to_owned(), n + 1, line.to_owned()));
        }
    }
    lines
}

#[test]
fn no_old_name_is_left_where_users_read() {
    let mut used = [false; ALLOWED.len()];
    let mut left = Vec::new();
    for (file, n, line) in public_texts() {
        let mut low = line.to_lowercase();
        for (phrase, used) in ALLOWED.iter().zip(&mut used) {
            if low.contains(phrase) {
                *used = true;
                low = low.replace(phrase, " ");
            }
        }
        if let Some(word) = REFUSED.iter().find(|w| low.contains(**w)) {
            left.push(format!("{file}:{n}: `{word}` in {}", line.trim()));
        }
    }
    assert!(left.is_empty(), "old names:\n{}", left.join("\n"));
    let unused: Vec<_> = ALLOWED.iter().zip(used).filter(|(_, u)| !u).collect();
    assert!(unused.is_empty(), "allowed and not used: {unused:?}");
}
