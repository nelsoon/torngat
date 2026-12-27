#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::path::Path;

use torngat_store::Precondition;

use super::*;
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
                let end = text.find("#[cfg(test)]\nmod tests").unwrap_or(text.len());
                let path = path.strip_prefix(&src).unwrap().to_str().unwrap();
                found.push((path.to_owned(), text[..end].to_owned()));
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

/// The files that list rows with no bound of bytes: to decide, to search or to delete, never for the
/// items of a page, which [`rows`] reads. One that is new here says which of them it does.
#[test]
fn what_is_read_with_no_bound_of_bytes_is_no_page() {
    let known = BTreeSet::from([
        "auth/exchange.rs",
        "auth/proof.rs",
        "crud.rs",
        "custom_roles.rs",
        "deny_rules.rs",
        "freezes.rs",
        "handlers.rs",
        "identity_providers.rs",
        "outside.rs",
        "platform/join_tokens.rs",
        "platform/node_records.rs",
        "role_bindings.rs",
        "service_accounts.rs",
        // The names of a page's keys, a few small rows.
        "tag_bindings.rs",
        "tags.rs",
        // The states of a page's organizations or projects, a few small rows.
        "tenancy.rs",
        "tenancy/delete.rs",
        "tenancy/empty.rs",
    ]);
    let code = code();
    let lists = |code: &str| code.contains("seam.list(") || code.contains("seam\n.list(");
    let found = code.iter().filter(|(_, code)| {
        let joined: String = code.lines().map(str::trim).collect();
        lists(&joined)
    });
    let found: BTreeSet<_> = found.map(|(path, _)| path.as_str()).collect();
    assert_eq!(found, known);
}
