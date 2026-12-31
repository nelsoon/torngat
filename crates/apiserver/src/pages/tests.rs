#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::path::Path;

use torngat_store::Precondition;

use super::*;
use crate::auth::proof::tests::function;
use crate::handlers::name_of;

/// An item of `len` bytes as JSON.
fn item(len: usize) -> String {
    "x".repeat(len - 2)
}

/// The lengths of the page's items, and its token.
fn told(page: &List<String>) -> (Vec<usize>, Option<&str>) {
    let lens = page.items.iter().map(|i| i.len() + 2);
    (lens.collect(), page.next_page_token.as_deref())
}

/// A page ends before the item that would bring its bytes over the bound, with the token of the last
/// one given. The first is given however large it is, alone.
#[test]
fn a_page_ends_before_the_item_that_is_over_its_bytes() {
    let page = |lens: &[usize], size, next: Option<&str>| {
        let items = (1..).zip(lens);
        let items = items.map(|(n, len)| (format!("t{n}"), item(*len)));
        of(size, items, next.map(Into::into))
    };
    let half = PAGE_BYTES / 2;
    for (lens, size, next, given, token) in [
        // With their commas they are at the bound exactly, and one byte over.
        (&[half - 1, half - 1][..], None, None, 2, None),
        (&[half - 1, half], None, None, 1, Some("t1")),
        (&[half - 1, half - 1, 2], None, None, 2, Some("t2")),
        // Larger than the bound: alone, wherever it is.
        (&[PAGE_BYTES + 1], None, None, 1, None),
        (&[PAGE_BYTES + 1, 2], None, None, 1, Some("t1")),
        (&[2, PAGE_BYTES + 1], None, None, 1, Some("t1")),
        // More follow after all of them: only a page that took all goes on there.
        (&[2, 2], None, Some("t9"), 2, Some("t9")),
        (&[2, PAGE_BYTES], None, Some("t9"), 1, Some("t1")),
        (&[2, 2, 2], Some(2), None, 2, Some("t2")),
        (&[2, 2], Some(2), None, 2, None),
        (&[2, 2], Some(0), None, 1, Some("t1")),
        (&[], None, None, 0, None),
        (&[], None, Some("t9"), 0, Some("t9")),
    ] {
        let page = page(lens, size, next);
        assert_eq!(told(&page), (lens[..given].to_vec(), token), "{lens:?}");
    }
}

/// What is stored is small and what is answered of it large, or the other way round: the page ends at
/// the bound that comes first, and the pages give every item once, those that a list leaves out
/// between them too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_page_ends_at_the_bound_of_what_is_read_or_of_what_is_answered() {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::testing::open_store(dir.path()).await;
    let st = crate::testing::state(&store, dir.path());
    let all = Prefix::new("compute", ["l"]).unwrap();
    let at = |name: &str| Key::new("compute", ["l", name]).unwrap();
    let large = 900 << 10;
    for (stored, answered) in [(2, large), (large, 2)] {
        for i in 0..11 {
            let put = store.put(at(&format!("{i:02}")), vec![7; stored], Precondition::None);
            put.await.unwrap();
        }
        let (mut found, mut pages, mut after) = (Vec::new(), 0, None);
        loop {
            let read = Found::read(&st, &all, after.as_ref(), Some(1000), name_of);
            let read = read.await.unwrap();
            let shown = read.filter_map(|(k, _)| {
                let name = name_of(&k);
                let left_out = ["00", "05", "10"].contains(&name.as_str());
                Ok((!left_out).then(|| name + &"x".repeat(answered)))
            });
            let page = shown.unwrap().page();
            let bytes = serde_json::to_vec(&page.items).unwrap().len();
            assert!(bytes <= PAGE_BYTES + 2, "{bytes}");
            found.extend(page.items.iter().map(|i| i[..2].to_owned()));
            pages += 1;
            after = page.next_page_token.map(|t| at(&t));
            if after.is_none() {
                break;
            }
        }
        let want = ["01", "02", "03", "04", "06", "07", "08", "09"];
        assert_eq!(found, want, "{stored} bytes stored, {answered} answered");
        assert!(pages > 1, "{stored} bytes stored, {answered} answered");
    }
    store.shutdown().await.unwrap();
}

/// `text` without its modules of tests (`#[cfg(test)]`, `#[cfg(all(test, ..))]`), each up to the first
/// line that is a `}` alone: what comes after one is kept.
fn without_tests(text: &str) -> String {
    let mut lines = text.lines();
    let mut kept = String::new();
    while let Some(line) = lines.next() {
        let mut item = vec![line];
        if line.starts_with("#[cfg(test)") || line.starts_with("#[cfg(all(test") {
            for next in lines.by_ref() {
                item.push(next);
                if !next.starts_with("#[") {
                    break;
                }
            }
            let last = item.last().unwrap();
            if last.ends_with('{') && last.split(' ').any(|word| word == "mod") {
                let _ = lines.by_ref().find(|l| *l == "}");
                continue;
            }
        }
        for line in item {
            kept.push_str(line);
            kept.push('\n');
        }
    }
    kept
}

/// The code of this crate, tests aside, by file.
fn code() -> Vec<(String, String)> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let (mut dirs, mut found) = (vec![src.clone()], Vec::new());
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap();
            if path.is_dir() {
                if name != "tests" {
                    dirs.push(path);
                }
            } else if name.ends_with(".rs") && name != "tests.rs" && name != "testing.rs" {
                let text = std::fs::read_to_string(&path).unwrap();
                let path = path.strip_prefix(&src).unwrap().to_str().unwrap();
                found.push((path.to_owned(), without_tests(&text)));
            }
        }
    }
    assert!(found.len() > 60, "{} files", found.len());
    found
}

/// Whether `code` makes a value of the type `name`, by its fields.
fn makes(code: &str, name: &str) -> bool {
    code.match_indices(name).any(|(at, _)| {
        let before = code[..at].chars().next_back();
        let after = code[at + name.len()..].trim_start();
        !before.is_some_and(|c| c.is_alphanumeric() || c == '_')
            && (after.starts_with('{') || after.starts_with("::<"))
    })
}

/// A list's page is made in this module only: one made elsewhere is bounded by nobody.
#[test]
fn a_list_is_made_here_only() {
    let made: Vec<_> = (code().into_iter())
        .filter(|(_, code)| makes(code, "List") || makes(code, "ListResponse"))
        .map(|(path, _)| path)
        .collect();
    assert_eq!(made, ["pages.rs"]);
    // Nor under a name that this test does not know.
    for (path, code) in code() {
        let renamed = code.contains("List as ") && path != "handlers.rs";
        assert!(!renamed, "{path} gives a list another name");
    }
    assert!(makes("Ok(List {", "List") && makes("List::<T> {", "List"));
    assert!(!makes("MemberList {", "List") && !makes("-> List<T> {", "List"));
}

/// The reads of rows in `code` with no bound of bytes, by function: `<function>: <method>`. They are
/// calls on anything but a constant (a `Kind`, whose list is a page), so also on a handle that has
/// another name than `seam`.
fn unbounded(code: &str) -> Vec<String> {
    let lines = code.lines().map(|l| l.split("//").next().unwrap().trim());
    let code: String = lines.collect();
    let mut found = Vec::new();
    for method in ["list", "read_prefixes", "read_set", "read_behind_leader"] {
        for (at, _) in code.match_indices(&format!(".{method}(")) {
            let word = |c: char| c.is_alphanumeric() || c == '_';
            let on = code[..at].rsplit(|c| !word(c)).next().unwrap();
            let constant = !on.is_empty() && !on.contains(|c: char| c.is_lowercase());
            if !constant {
                found.push(format!("{}: {method}", function(&code, at)));
            }
        }
    }
    found
}

/// The functions that read rows with no bound of bytes: to decide, to search or to delete, never for
/// the items of a page, which [`rows`] reads, but for those named so. One that is new here says what it
/// reads for. A second read of the same kind in a function named here is not seen.
#[test]
fn what_is_read_with_no_bound_of_bytes_is_no_page() {
    let known = BTreeSet::from([
        // The handle that a request writes with, for its callers.
        "auth/proof.rs list: list",
        "auth/proof.rs read_prefixes: read_prefixes",
        // To decide: who calls, what their roles, sessions and tokens say, and whether a switch stands.
        "auth/browser.rs still_agreed: read_set",
        "auth/passkey.rs read_at: read_set",
        "auth/passkey/user.rs read_named: read_set",
        "auth/exchange.rs read: read_set",
        "auth/session.rs read: read_set",
        "load.rs read_in: read_set",
        // The states of the folders above a project, four at most.
        "load/folders.rs above: read_set",
        // The state and the record of one place, and the tree that says which folders it is in.
        "load/folders.rs placed: read_set",
        // The records of the local users that role bindings and deny rules name, a few in one view.
        "local_users.rs find: read_set",
        "external.rs agreed_with: read_set",
        "role_bindings.rs may_make_admin: read_prefixes",
        "role_bindings.rs read_set: read_set",
        "role_bindings.rs read_with: read_prefixes",
        "tag_bindings.rs tags_by_name: list",
        "tokens.rs read: read_set",
        // To count, or to look for one of a name, before a write.
        "allowed.rs has_room: list",
        "auth/exchange.rs count_again: list",
        "auth/exchange.rs room: list",
        "custom_roles.rs create_in: list",
        "deny_rules.rs all_of: list",
        "deny_rules.rs create_in: list",
        "access_requests.rs approved_by: list",
        "eligibilities.rs create_in: list",
        "identity_providers.rs has_room: list",
        "external.rs has_room: list",
        "service_accounts.rs create: list",
        "tags.rs by: list",
        "tags.rs create_in: list",
        "users.rs has_room: list",
        // To search for one, or for what still uses something.
        "crud.rs any_keyed: list",
        "eligibilities.rs naming: list",
        "suspensions.rs find_row: list",
        "role_bindings.rs resting: list",
        "tags.rs attached: list",
        "tenancy/delete.rs what_is_in: list",
        "users.rs unreadable_at: list",
        "tenancy/empty.rs an_object_of: list",
        "tenancy/empty.rs refuse_in_use: list",
        "tenancy/folders.rs read: list",
        // To delete.
        "allowed.rs end_most: list",
        "auth/exchange.rs clear: list",
        "auth/exchange.rs more_ended: list",
        "platform/join_tokens.rs delete_bound_to: list",
        "service_accounts.rs delete_unread: read_prefixes",
        "tenancy/delete.rs clear: list",
        "tenancy/delete.rs clear_request: list",
        // One object, with its record of addresses.
        "platform/provider_networks.rs get_provider_network: read_prefixes",
        // Beside the items of a page, a few small rows: what other organizations say, the records of
        // its nodes, the names of its keys, the states of its organizations or projects.
        "external.rs said_of: read_set",
        "platform/node_records.rs read_together: list",
        "tag_bindings.rs list_tag_bindings: list",
        "tenancy.rs list_shown: list",
        "tenancy.rs load: read_prefixes",
        // The records and the states of eight entries of a page of a folder's projects.
        "tenancy/in_folder.rs found: read_set",
        // An organization's groups of local users and its users, few of both, for a group or a page of them.
        "groups.rs read: read_set",
        // The records of five of a page's local users, with their accounts and codes.
        "users.rs read: read_set",
        // A page's items, all of them read for each page: the operator makes few.
        "platform/provider_networks.rs list_provider_networks: read_prefixes",
        // Answers that are no pages: the members with the nodes, the removals.
        "platform/members.rs with_nodes: read_prefixes",
        "platform/removals.rs list: read_prefixes",
    ]);
    let code = code();
    let found = (code.iter()).flat_map(|(path, code)| {
        unbounded(code)
            .into_iter()
            .map(move |f| format!("{path} {f}"))
    });
    let found: BTreeSet<_> = found.collect();
    assert_eq!(found, known.into_iter().map(str::to_owned).collect());
    for (planted, seen) in [
        ("fn a(st: &S) { st.seam.list(&all, None, 9) }", "a: list"),
        (
            "fn a() {}\nfn b<T>(s: T) {\n    s\n        .read_set(set) }",
            "b: read_set",
        ),
        (
            "fn a() { self.authorized.read_prefixes(&p) }",
            "a: read_prefixes",
        ),
        ("fn a() { handle(st).list(&all, None, 9) }", "a: list"),
        (
            "fn a() { let store = &st.seam; store.list(&all, None, 9) }",
            "a: list",
        ),
        (
            "fn a() { seam.read_behind_leader(node, all, by) }",
            "a: read_behind_leader",
        ),
    ] {
        assert_eq!(unbounded(planted), [seen], "{planted}");
    }
    for not in [
        "fn a() { NODES.list(st) }",
        "fn a() { st.seam.list_within(&all) }",
    ] {
        assert!(unbounded(not).is_empty(), "{not}");
    }
    let after = "#[cfg(test)]\nmod b;\n#[cfg(test)]\nfn c() {}\nfn d() {}\n";
    for cfg in ["#[cfg(test)]", "#[cfg(all(test, feature = \"x\"))]"] {
        let text =
            format!("fn a() {{}}\n{cfg}\n#[allow(x)]\npub(crate) mod t {{\n    x\n}}\n{after}");
        assert_eq!(without_tests(&text), format!("fn a() {{}}\n{after}"));
    }
}
