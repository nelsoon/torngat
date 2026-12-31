//! No old name is left where a user of Torngat reads: the API's description, the guides, the web
//! interface's texts and the API's error texts; nor in the two design documents, but for what is
//! stored under the old word. What the CLI says of itself is scanned in `torngat`'s own tests.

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
    "outside:",
    "\"outside\"",
    "outside list",
    "outside delete",
    "outside set",
    "outside show",
    "outside.rs",
    "other-organizations.md",
    "newreference",
    "--reference",
    "accountreference",
    "reference_time",
    "member forget",
    "members.forget",
    "forgetmember",
    "withdraw",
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
    "boot-proof",
    "torngat trust",
    "new-nodes",
    "newnodes",
];

/// Old column headings, as `torngat` printed them: as they are, since "lets in" is plain English.
const HEADINGS: [&str; 2] = ["LETS IN", "LETS OUT"];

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

/// The same for the design documents, which name what is stored as it is stored.
const ALLOWED_DESIGN: &[&str] = &[
    "emergency stop",
    // systemd's.
    "emergency mode",
    // Store keys: where the super admin's records are.
    "iam/emergency/",
    "local/emergency/",
    // The kind of a session file, and a provider name that is refused, both as older records have it.
    "`emergency`",
    // The store key of the default node roles, and the type that is stored there.
    "platform/settings/newnodes",
    "settings::newnodes",
    "the word `newnodes`",
    // Store keys: where the switches and the custom constraints are.
    "/visits/",
    "iam/orgs/<org>/customlimits",
    // English words that only look like old names.
    "revisit",
    // Whoever's browser opens a page: not the visit that is now a switch.
    "visitor's",
    "from outside:",
    "could be lifted by the person it binds",
    "a withdrawn `deleting`",
    "the order is withdrawn",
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

/// Each line of these files, but for the map of old to new names, with its file and number.
fn lines_of(files: Vec<PathBuf>) -> Vec<(String, usize, String)> {
    let root = root();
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
    lines
}

/// Each line that a user reads.
fn public_texts() -> Vec<(String, usize, String)> {
    let root = root();
    let mut files = vec![
        root.join("api/openapi/customer.json"),
        root.join("api/openapi/operator.json"),
        root.join("web/src/strings.ts"),
    ];
    markdown(&root.join("docs/user"), &mut files);
    markdown(&root.join("docs/admin"), &mut files);
    let mut lines = lines_of(files);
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

/// The line without the names of tests that it cites, which nobody outside reads.
fn without_test_names(line: &str) -> String {
    let is_test = |span: &str| {
        let name = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_';
        span.matches('_').count() >= 3 && span.chars().all(name)
    };
    let spans = line.split('`').enumerate();
    let kept = spans.filter(|(i, span)| i % 2 == 0 || !is_test(span));
    kept.map(|(_, span)| span).collect::<Vec<_>>().join("`")
}

fn scan(lines: Vec<(String, usize, String)>, allowed: &[&str]) {
    let mut used = vec![false; allowed.len()];
    let mut left = Vec::new();
    for (file, n, line) in lines {
        let mut low = line.to_lowercase();
        for (phrase, used) in allowed.iter().zip(&mut used) {
            if low.contains(phrase) {
                *used = true;
                low = low.replace(phrase, " ");
            }
        }
        let word = REFUSED.iter().find(|w| low.contains(**w));
        if let Some(word) = word.or_else(|| HEADINGS.iter().find(|h| line.contains(**h))) {
            left.push(format!("{file}:{n}: `{word}` in {}", line.trim()));
        }
    }
    assert!(left.is_empty(), "old names:\n{}", left.join("\n"));
    let unused: Vec<_> = allowed.iter().zip(used).filter(|(_, u)| !u).collect();
    assert!(unused.is_empty(), "allowed and not used: {unused:?}");
}

#[test]
fn no_old_name_is_left_where_users_read() {
    scan(public_texts(), ALLOWED);
}

#[test]
fn no_old_name_is_left_in_the_design_documents() {
    let files = ["docs/ARCHITECTURE.md", "docs/SECURITY-NOTES.md"];
    let mut lines = lines_of(files.map(|f| root().join(f)).to_vec());
    for (_, _, line) in &mut lines {
        *line = without_test_names(line);
    }
    scan(lines, ALLOWED_DESIGN);
}
