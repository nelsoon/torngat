//! What a node reports of the keys it holds (`status.controller_keys`) is its word: only the step
//! that makes a controller record `ready` reads it (`controller_keys::ready_once`), besides the
//! decoding of the report (`service.rs`, `Report` and its `split`; `crates/local/src/message.rs`,
//! which carries the controller program's report to its agent and checks its form). A scan of the source for the
//! field's name, not a proof: code that reached the field another way (through `serde_json::Value`
//! with a key built at run time, a macro, a renamed import) would pass it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};

/// The items (files under the workspace root, and the `fn` or `struct` that holds the name) where
/// the report's field may be named.
const ALLOWED: [(&str, &str); 8] = [
    // The rule on what the serving program writes of a node (#571): it lets the field through.
    ("crates/seam/src/node_record.rs", "reported"),
    ("crates/controller/src/controller_keys.rs", "ready_once"),
    ("crates/controller/src/service.rs", "Report"),
    ("crates/controller/src/service.rs", "split"),
    // The local protocol carries the report from the controller program to its node's agent and
    // checks its form; it never decides from it.
    ("crates/local/src/message.rs", "Report"),
    ("crates/local/src/message.rs", "check_controller_keys"),
    // #144 step 1, S1-6 (owner's decision D1): the controller program writes the ids it holds into
    // its report (it produces them; it decides nothing from them).
    ("crates/torngatd/src/program.rs", "held_keys"),
    // The node's agent carries the program's ids into the node's status, as its own inventory did
    // before the split (`crates/agent` is skipped as the maker of the report); it decides nothing
    // from them: the switch to the controller's role reads the report's `keys_held`, not the ids.
    ("crates/torngatd/src/agent_side.rs", "report"),
];

/// The crates that write or show the report, not decide from it: the node's agent (it makes its
/// own report), the CLI (it prints answers) and `api/` (where the field is defined).
const SKIPPED: [&str; 3] = ["crates/agent", "crates/cli", "api"];

fn ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// The code without its comment lines and without its test modules: each `mod` item under a
/// `#[cfg(...)]` that names `test` (`mod tests;`, or `mod tests { ... }` to its matching brace;
/// `pub` or `pub(crate)` too). Other items under such an attribute (a test helper) stay scanned.
fn code(text: &str) -> String {
    let text = text
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    let mut kept: Vec<&str> = Vec::new();
    let mut rest = text.as_str();
    while let Some(at) = rest.find("#[cfg(") {
        let attr_end = rest[at..].find(")]").map_or(rest.len(), |e| at + e + 2);
        let item = rest[attr_end..].trim_start();
        let module = rest[at..attr_end].contains("test")
            && ["mod ", "pub mod ", "pub(crate) mod "]
                .iter()
                .any(|m| item.starts_with(m));
        if !module {
            kept.extend([&rest[..attr_end]]);
            rest = &rest[attr_end..];
            continue;
        }
        kept.extend([&rest[..at]]);
        let start = rest.len() - item.len();
        let end = match (item.find(';'), item.find('{')) {
            (Some(s), o) if o.is_none_or(|o| s < o) => start + s + 1,
            (_, Some(o)) => start + o + matching_brace(&item[o..]),
            _ => rest.len(),
        };
        rest = &rest[end.min(rest.len())..];
    }
    kept.extend([rest]);
    kept.concat()
}

/// The length of `text` (which starts with `{`) up to and with its matching `}`, or all of it.
fn matching_brace(text: &str) -> usize {
    let mut depth = 0usize;
    for (i, c) in text.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
    }
    text.len()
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

/// Whether `parent` (a module's source) declares its file module `name` only under a
/// `#[cfg(...)]` that names `test`: `mod name;` is in its text, and not in what [`code`] keeps.
fn declared_for_tests(parent: &str, name: &str) -> bool {
    let declares = |text: &str| {
        text.lines()
            .any(|l| l.trim_end().ends_with(&format!("mod {name};")))
    };
    declares(parent) && !declares(&code(parent))
}

/// Whether the file `f` is a test module's own file: its parent module (`mod.rs`, `lib.rs` or
/// `main.rs` beside it, or the file named as its directory) declares it for tests only.
fn test_module_file(f: &Path) -> bool {
    let (Some(dir), Some(name)) = (f.parent(), f.file_stem()) else {
        return false;
    };
    let name = name.to_string_lossy();
    [
        dir.join("mod.rs"),
        dir.join("lib.rs"),
        dir.join("main.rs"),
        dir.with_extension("rs"),
    ]
    .iter()
    .filter_map(|p| std::fs::read_to_string(p).ok())
    .any(|text| declared_for_tests(&text, &name))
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
/// comment lines are not; test modules are cut, and only they.
#[test]
fn the_scan_finds_fields_not_paths() {
    let src = "use crate::controller_keys::give;\nmod controller_keys;\n\
               fn ready_once() { node.status.controller_keys.as_ref(); }\n\
               struct Report { controller_keys: Option<X> }\n\
               // fn other() { s.controller_keys }\n\
               fn set_controller_keys() {}\n\
               #[cfg(test)]\nmod tests { fn t() { s.controller_keys } }";
    assert_eq!(fields_named(&code(src)), ["ready_once", "Report"]);
    // A reader after an early test helper (an item under `#[cfg(test)]` that is not the test
    // module) is still found; a test module, inline or in its own file, is not scanned.
    let src = "#[cfg(test)]\nfn helper() {}\n\
               fn decide() { node.status.controller_keys }\n\
               #[cfg(test)]\nmod tests;\n\
               fn after() { s.controller_keys }\n\
               #[cfg(all(test, feature = \"x\"))]\nmod tests { fn t() { s.controller_keys } }";
    assert_eq!(fields_named(&code(src)), ["decide", "after"]);
    // A test module visible to the crate (`pub(crate) mod tests`) is cut too.
    let src = "fn decide() { node.status.controller_keys }\n\
               #[cfg(test)]\npub(crate) mod tests { fn t() { s.controller_keys } }";
    assert_eq!(fields_named(&code(src)), ["decide"]);
    // A file module is test code only when its parent declares it for tests: a `tests.rs`
    // declared plainly is scanned.
    assert!(declared_for_tests(
        "fn a() {}\n#[cfg(test)]\nmod tests;\n",
        "tests"
    ));
    assert!(declared_for_tests(
        "#[cfg(test)]\npub(crate) mod tests;",
        "tests"
    ));
    assert!(!declared_for_tests("pub mod tests;\nfn a() {}", "tests"));
    assert!(!declared_for_tests(
        "#[cfg(test)]\nfn helper() {}\nmod tests;",
        "tests"
    ));
    assert!(!declared_for_tests("#[cfg(test)]\nmod tests;", "other"));
}

/// The items where the membership report's field (`NodeStatus.membership`, RR-2, #240) is named
/// after a dot (role removal, RR-3, spec row 3).
const MEMBERSHIP_READERS: [(&str, &str); 10] = [
    // The rule on what the serving program writes of a node (#571): it lets the field through, and
    // decides nothing from it.
    ("crates/seam/src/node_record.rs", "reported"),
    // The member gate's second half.
    ("crates/members/src/admit.rs", "gate"),
    // The step that ends a removal's wait, read from a node's report: the one place of the
    // leader's removal pass (`members_once`), and of `Register`, which asks it whether the write
    // it is about to make takes that step, to exempt it from the node's write budget (#158,
    // owner's decisions Q319 a and Q329 a). Registration reaches the field only through it:
    // `step_of_removal_has_two_callers` pins its callers.
    ("crates/controller/src/removals.rs", "step_of_removal"),
    // Whether a registration's report differs from the stored one, before `Register` reads the
    // member records (#158): a comparison, which decides nothing about a removal.
    (
        "crates/controller/src/removals.rs",
        "membership_report_changed",
    ),
    // The decoding of the report: it passes the field on, validated with the rest.
    ("crates/controller/src/service.rs", "split"),
    // What the API shows (`status.role_removals`, the member list's `node_reports`): display.
    (
        "crates/apiserver/src/platform/nodes.rs",
        "with_server_status",
    ),
    ("crates/apiserver/src/platform/members.rs", "list"),
    // The list of removals, running or ended (`GET /v1/platform/roleRemovals`, owner's decision
    // Q83 a): display only. Force and forget do not read the report.
    ("crates/apiserver/src/platform/removals.rs", "list"),
    // The renewal's pre-check refuses a node that sends no report, or one with an unknown part
    // (owner's decision Q78 a): only whether there is a report it can read. One function for the
    // API's `renew` and the operation `Members.Renew` since #144 S2-3c.
    ("crates/members/src/admit.rs", "renewable"),
    // openraft's stored membership in a snapshot's head, not the node's report.
    ("crates/peer/src/wire.rs", "decode_head"),
];

/// The name of the `fn` or `struct` that holds each `.<name>` (a word after a dot, not a method
/// call: `.membership()` is not the field).
fn fields_read(code: &str, name: &str) -> Vec<String> {
    let mut found = Vec::new();
    for (at, _) in code.match_indices(&format!(".{name}")) {
        let before = &code[..at];
        let after = &code[at + 1 + name.len()..];
        if after.chars().next().is_some_and(|c| ident(c) || c == '(') {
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
        found.extend([item]);
    }
    found
}

/// The function `step_of_removal` (the one place the node's membership report is read to decide a
/// removal's step) is called only by the leader's removal pass and by `Register`'s check of the
/// step for the write budget (#158, Q329 a): anything else would be a new reader that the list
/// above does not name. The readers list holds the 9 entries that the owner allowed (Q329 a), and the
/// one of #571 that lets the field through (for the owner's approval): registration
/// reaches the field only through this function and the comparison `membership_report_changed`,
/// both in `removals.rs`.
#[test]
fn step_of_removal_has_two_callers() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    let mut callers = Vec::new();
    for f in files {
        let rel = f
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        if test_module_file(&f) {
            continue;
        }
        let code = code(&std::fs::read_to_string(&f).unwrap());
        for (at, _) in code.match_indices("step_of_removal(") {
            let before = &code[..at];
            // Its definition, not a call.
            if before.ends_with("fn ") {
                continue;
            }
            let item: String = before
                .rfind("fn ")
                .map(|i| &before[i + 3..])
                .unwrap_or_default()
                .chars()
                .take_while(|c| ident(*c))
                .collect();
            callers.push((rel.clone(), item));
        }
    }
    callers.sort();
    callers.dedup();
    assert_eq!(
        callers,
        [
            (
                "crates/controller/src/removals.rs".to_owned(),
                "members_once".to_owned()
            ),
            (
                "crates/controller/src/service.rs".to_owned(),
                "takes_a_removal_step".to_owned()
            ),
        ]
    );
}

/// What a node reports of its membership is read only by the 10 readers of `MEMBERSHIP_READERS` (the
/// member gate, the leader's removal pass through `step_of_removal`, and the others named there),
/// besides its decoding and what the API shows (spec row 3, M13). Skipped: the node's agent
/// (`crates/agent`, which sends the report), the report's builder in the daemon
/// (`crates/torngatd/src/agent_side.rs`), the CLI (it prints answers), `api/` (where the field is
/// defined, outside `crates/`), and test code: test modules, `tests/` directories, and a file
/// whose parent declares it only for tests (as `crates/torngatd/src/reset/tests.rs`, whose
/// harness stands in for the agent; a `tests.rs` declared plainly is scanned). The rest of
/// `crates/torngatd` is scanned. A scan of the source for the field after a dot, not a proof, as
/// the one above.
#[test]
fn the_membership_report_is_read_only_by_the_removal_pass_and_the_gate() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    let mut seen = Vec::new();
    for f in files {
        let rel = f
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let skipped = [
            "crates/agent/",
            "crates/cli/",
            "crates/torngatd/src/agent_side.rs",
        ];
        // `rust_files` already leaves out every `tests/` directory.
        if skipped.iter().any(|s| rel.starts_with(s)) || test_module_file(&f) {
            continue;
        }
        for item in fields_read(&code(&std::fs::read_to_string(&f).unwrap()), "membership") {
            assert!(
                MEMBERSHIP_READERS.contains(&(rel.as_str(), item.as_str())),
                "{rel}: `{item}` reads the node's membership report"
            );
            seen.extend([(rel.clone(), item)]);
        }
    }
    for (file, item) in MEMBERSHIP_READERS {
        assert!(
            seen.iter().any(|(f, i)| f == file && i == item),
            "{file}: {item} not seen: {seen:?}"
        );
    }
    // The matcher: a field after a dot, not a method of that name nor a longer word.
    let src = "fn gate() { node.status.membership.as_ref() }\n\
               fn other() { m.membership(); m.membership_config; membership::run() }";
    assert_eq!(fields_read(src, "membership"), ["gate"]);
}
