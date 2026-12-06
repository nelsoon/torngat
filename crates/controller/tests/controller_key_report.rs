//! What a node reports of the keys it holds (`status.controller_keys`) is its word: only the step
//! that makes a controller record `ready` reads it (`controller_keys::ready_once`), besides the
//! decoding of the report (`service.rs`, `Report` and its `split`). A scan of the source for the
//! field's name, not a proof: code that reached the field another way (through `serde_json::Value`
//! with a key built at run time, a macro, a renamed import) would pass it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};

/// The items (files under the workspace root, and the `fn` or `struct` that holds the name) where
/// the report's field may be named.
const ALLOWED: [(&str, &str); 3] = [
    ("crates/controller/src/controller_keys.rs", "ready_once"),
    ("crates/controller/src/service.rs", "Report"),
    ("crates/controller/src/service.rs", "split"),
];

/// The crates that write or show the report, not decide from it: the node's agent (it makes its
/// own report), the CLI (it prints answers) and `api/` (where the field is defined).
const SKIPPED: [&str; 3] = ["crates/agent", "crates/cli", "api"];

fn ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// The code without its comment lines and from its first `#[cfg(test)]` on.
fn code(text: &str) -> String {
    let text = &text[..text.find("#[cfg(test)]").unwrap_or(text.len())];
    text.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The name of the `fn` or `struct` that holds each place `controller_keys` is named as a
/// field (a word, not a path: `controller_keys::` and `::controller_keys` are the modules).
fn fields_named(code: &str) -> Vec<String> {
    const NAME: &str = "controller_keys";
    let mut found = Vec::new();
    for (at, _) in code.match_indices(NAME) {
        let before = &code[..at];
        let after = &code[at + NAME.len()..];
        if before.chars().next_back().is_some_and(ident)
            || after.chars().next().is_some_and(ident)
            || before.ends_with("::")
            || after.starts_with("::")
            || before.trim_end().ends_with("mod")
        {
            continue;
        }
        let item = ["fn ", "struct "]
            .iter()
            .filter_map(|k| before.rfind(k).map(|i| i + k.len()))
            .max()
            .map(|i| {
                before[i..]
                    .chars()
                    .take_while(|c| ident(*c))
                    .collect::<String>()
            })
            .unwrap_or_default();
        found.push(item);
    }
    found
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        if p.is_dir() {
            if name != "target" && name != "tests" {
                rust_files(&p, out);
            }
        } else if name.ends_with(".rs") {
            out.push(p);
        }
    }
}

#[test]
fn controller_key_ids_are_read_only_by_the_ready_step() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    rust_files(&root.join("api"), &mut files);
    let mut seen = Vec::new();
    for f in files {
        let rel = f
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        if SKIPPED.iter().any(|s| rel.starts_with(s)) {
            continue;
        }
        for item in fields_named(&code(&std::fs::read_to_string(&f).unwrap())) {
            assert!(
                ALLOWED.contains(&(rel.as_str(), item.as_str())),
                "{rel}: `{item}` names the report's controller_keys"
            );
            seen.push((rel.clone(), item));
        }
    }
    // The scan finds what it allows: each allowed item names it.
    for (file, item) in ALLOWED {
        assert!(
            seen.iter().any(|(f, i)| f == file && i == item),
            "{file}: {item} not seen: {seen:?}"
        );
    }
}

/// The matcher: a field is found with the item that holds it; module paths, other words and
/// comment lines are not; test code is cut.
#[test]
fn the_scan_finds_fields_not_paths() {
    let src = "use crate::controller_keys::give;\nmod controller_keys;\n\
               fn ready_once() { node.status.controller_keys.as_ref(); }\n\
               struct Report { controller_keys: Option<X> }\n\
               // fn other() { s.controller_keys }\n\
               fn set_controller_keys() {}\n\
               #[cfg(test)]\nfn t() { s.controller_keys }";
    assert_eq!(fields_named(&code(src)), ["ready_once", "Report"]);
}
