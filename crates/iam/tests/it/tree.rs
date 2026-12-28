//! The tree of an organization's folders, as it is stored and as it changes.

use std::collections::BTreeMap;

use serde_json::json;
use torngat_api::Name;
use torngat_api::tenancy::MAX_FOLDER_DEPTH;
use torngat_iam::{
    BadTree, FolderTree, MAX_FOLDER_TREE_LEN, MAX_FOLDERS_PER_ORGANIZATION, Misread,
    folder_tree_path,
};
use uuid::Uuid;

use crate::model::Rng;
use crate::world::name;

/// The tree of an organization with `eng`, `eng/web` and `ops`, version 1. Only ever added to.
const KNOWN: &str = r#"{"v":1,"folders":{"eng":{"parent":null,"uid":"00000000-0000-0000-0000-000000000001"},"ops":{"parent":null,"uid":"00000000-0000-0000-0000-000000000003"},"web":{"parent":"eng","uid":"00000000-0000-0000-0000-000000000002"}}}"#;

const UNREADABLE: Result<FolderTree, BadTree> = Err(BadTree::Misread(Misread::Unreadable));

fn uid(n: usize) -> Uuid {
    Uuid::from_u128(n as u128)
}

fn read(value: &str) -> Result<FolderTree, BadTree> {
    FolderTree::decode(value.as_bytes())
}

/// Reads a tree of these folders, whether it is one or not: the name, the parent and the uid of each.
fn read_of(folders: &[(&str, Option<&str>, usize)]) -> Result<FolderTree, BadTree> {
    let folders = folders
        .iter()
        .map(|(folder, parent, n)| (*folder, json!({"parent": parent, "uid": uid(*n)})));
    let folders = json!(folders.collect::<BTreeMap<_, _>>());
    read(&format!(r#"{{"v":1,"folders":{folders}}}"#))
}

#[test]
fn the_folder_tree_known_answer() {
    let known = read(KNOWN).unwrap();
    let (eng, web, ops) = (&name("eng"), &name("web"), &name("ops"));
    assert_eq!(known.down_to(web), Some(vec![(eng, uid(1)), (web, uid(2))]));
    assert_eq!(known.down_to(ops), Some(vec![(ops, uid(3))]));
    assert_eq!(known.down_to(&name("other")), None);
    assert_eq!(known.children(None).collect::<Vec<_>>(), [eng, ops]);
    assert_eq!(known.children(Some(eng)).collect::<Vec<_>>(), [web]);
    assert_eq!(known.children(Some(web)).count(), 0);
    assert_eq!(known.encode().unwrap().unwrap(), KNOWN.as_bytes());

    let mut made = FolderTree::default();
    made.add(name("eng"), uid(1), None).unwrap();
    made.add(name("web"), uid(2), Some(name("eng"))).unwrap();
    made.add(name("ops"), uid(3), None).unwrap();
    assert_eq!(made, known);
    let acme = name("acme");
    let (keyspace, at) = folder_tree_path(&acme);
    assert_eq!((keyspace, at), ("tenancy", ["orgs", "acme", "tree"]));
}

/// Without a folder there is no record, and one that says so is damaged.
#[test]
fn no_folder_is_no_record() {
    let mut tree = FolderTree::default();
    assert_eq!(tree.encode(), Ok(None));
    tree.add(name("eng"), uid(1), None).unwrap();
    tree.remove(&name("eng")).unwrap();
    assert_eq!(tree.encode(), Ok(None));
    assert_eq!(read(r#"{"v":1,"folders":{}}"#), UNREADABLE);
}

/// A tree is read whole or refused: one with a part that is not known, or that is there twice, could
/// say that a project is somewhere else than it is.
#[test]
fn a_tree_is_read_whole_or_refused() {
    let eng = r#""eng":{"parent":null,"uid":"00000000-0000-0000-0000-000000000001"}"#;
    let ops = eng.replace("eng", "ops").replace("0001", "0002");
    let whole = |folders: &str| format!(r#"{{"v":1,"folders":{{{folders}}}}}"#);
    assert!(read(&whole(&format!("{eng},{ops}"))).is_ok());
    for other in [
        String::new(),
        "null".to_owned(),
        "{}".to_owned(),
        format!("[1,{{{eng}}}]"),
        whole(eng).replace(r#""v":1"#, r#""v":2"#),
        whole(eng).replace(r#""v":1,"#, ""),
        whole(eng).replace(r#""v":1"#, r#""v":1,"w":1"#),
        whole(eng).replace(r#""parent":null,"#, ""),
        whole(eng).replace(r#""parent":null"#, r#""parent":"""#),
        whole(eng).replace(r#""parent":null"#, r#""parent":null,"tags":{}"#),
        whole(eng).replace("eng", "Eng"),
        whole(eng).replace(r#""v":1"#, r#""v": 1"#),
        // The last of the two is what serde would take.
        whole(&format!("{},{eng}", eng.replace("0001", "0002"))),
        // In another order than the names'.
        whole(&format!("{ops},{eng}")),
    ] {
        assert_eq!(read(&other), UNREADABLE, "{other}");
    }
    let over = KNOWN.to_owned() + &" ".repeat(MAX_FOLDER_TREE_LEN);
    assert_eq!(read(&over), Err(BadTree::Misread(Misread::TooLong)));
}

/// What is stored and is no tree is an error, whichever folder is asked about.
#[test]
fn a_stored_tree_that_is_none_is_refused() {
    let deepest = [
        ("a", None, 1),
        ("b", Some("a"), 2),
        ("c", Some("b"), 3),
        ("d", Some("c"), 4),
    ];
    assert_eq!(deepest.len(), MAX_FOLDER_DEPTH);
    let tree = read_of(&deepest).unwrap();
    assert_eq!(tree.down_to(&name("d")).unwrap().len(), MAX_FOLDER_DEPTH);
    let in_each_other = [("a", Some("b"), 1), ("b", Some("a"), 2)];
    for (folders, why) in [
        (vec![("a", Some("z"), 1)], BadTree::UnknownParent),
        (vec![("a", Some("a"), 1)], BadTree::Loop),
        (in_each_other.to_vec(), BadTree::Loop),
        // The loop is not one of it, but above it.
        (
            [&in_each_other[..], &[("c", Some("a"), 3)]].concat(),
            BadTree::Loop,
        ),
        (
            [&deepest[..], &[("e", Some("d"), 5)]].concat(),
            BadTree::TooDeep,
        ),
        (vec![("a", None, 0)], BadTree::BadUid),
        (vec![("a", None, 1), ("b", None, 1)], BadTree::BadUid),
    ] {
        assert_eq!(read_of(&folders), Err(why), "{folders:?}");
    }
}

/// As many folders as there can be, with the longest names, fit the record, and one more is refused.
#[test]
fn the_largest_tree_fits_its_record() {
    let folder = |n: usize| name(&format!("n{n:x<62}"));
    let mut tree = FolderTree::default();
    for n in 0..MAX_FOLDERS_PER_ORGANIZATION {
        let parent = (n > 0).then(|| folder(0));
        let uid = Uuid::from_u128(u128::MAX - 1 - n as u128);
        tree.add(folder(n), uid, parent).unwrap();
    }
    let value = tree.encode().unwrap().unwrap();
    assert!(value.len() <= MAX_FOLDER_TREE_LEN, "{}", value.len());
    assert_eq!(FolderTree::decode(&value), Ok(tree.clone()));
    let before = tree.clone();
    let more = tree.add(name("more"), uid(1), None);
    assert_eq!((more, &tree), (Err(BadTree::TooMany), &before));
}

/// The names of the folders above each folder, from the top, which is how somebody would write it down.
type Paths = BTreeMap<Name, Vec<Name>>;

/// Random changes, against paths that are kept another way: each is made or refused as there, and what
/// was made is read again as it was written. A refused one leaves the tree as it was.
#[test]
fn the_tree_agrees_with_an_independent_model() {
    let rng = &mut Rng(559);
    let names: Vec<_> = ('a'..='h').map(|c| name(&c.to_string())).collect();
    let mut refused = BTreeMap::new();
    let mut made = 0;
    for round in 0..100 {
        let (mut tree, mut paths) = (FolderTree::default(), Paths::new());
        for step in 1..=200 {
            let folder = names[rng.below(names.len())].clone();
            let parent = (!rng.one_in(8)).then(|| names[rng.below(names.len())].clone());
            let before = tree.clone();
            // The folders that would be above it.
            let above = match &parent {
                None => Some(Vec::new()),
                Some(p) => paths
                    .get(p)
                    .map(|above| [&above[..], std::slice::from_ref(p)].concat()),
            };
            let there = paths.contains_key(&folder);
            let (want, got) = match rng.below(8) {
                0..=3 => {
                    let want = match above {
                        _ if there => Err(BadTree::Taken),
                        // Not there yet, so in itself is as good as in one that is not there.
                        None if parent.as_ref() == Some(&folder) => Err(BadTree::Loop),
                        None => Err(BadTree::UnknownParent),
                        Some(above) if above.len() == MAX_FOLDER_DEPTH => Err(BadTree::TooDeep),
                        Some(above) => {
                            paths.insert(folder.clone(), above);
                            Ok(())
                        }
                    };
                    let got = tree.add(folder, uid(round * 1000 + step), parent);
                    (want, got)
                }
                4..=6 => {
                    // It and the deepest of what is in it.
                    let height = || {
                        let below = paths.values().filter(|above| above.contains(&folder));
                        let deepest = below.map(|above| above.len() - paths[&folder].len());
                        1 + deepest.max().unwrap_or(0)
                    };
                    let want = match above {
                        _ if !there => Err(BadTree::NoFolder),
                        None => Err(BadTree::UnknownParent),
                        Some(new) if new.contains(&folder) => Err(BadTree::Loop),
                        Some(new) if new.len() + height() > MAX_FOLDER_DEPTH => {
                            Err(BadTree::TooDeep)
                        }
                        Some(new) => {
                            let was = paths[&folder].len();
                            for (name, above) in &mut paths {
                                if *name == folder || above.contains(&folder) {
                                    above.splice(..was, new.iter().cloned());
                                }
                            }
                            Ok(())
                        }
                    };
                    (want, tree.move_to(&folder, parent))
                }
                _ => {
                    let want = if paths.values().any(|above| above.last() == Some(&folder)) {
                        Err(BadTree::NotEmpty)
                    } else {
                        paths.remove(&folder).map(drop).ok_or(BadTree::NoFolder)
                    };
                    (want, tree.remove(&folder))
                }
            };
            assert_eq!(got, want, "round {round}, step {step}: {before:?}");
            match got {
                Ok(()) => made += 1,
                Err(why) => {
                    assert_eq!(tree, before);
                    *refused.entry(why.to_string()).or_insert(0) += 1;
                }
            }
            for folder in &names {
                let chain = tree.down_to(folder).map(|chain| {
                    let names = chain.into_iter().map(|(name, _)| name.clone());
                    names.collect::<Vec<_>>()
                });
                let itself = std::slice::from_ref(folder);
                let want = paths.get(folder).map(|above| [above, itself].concat());
                assert_eq!(chain, want);
            }
            if let Some(value) = tree.encode().unwrap() {
                assert_eq!(FolderTree::decode(&value), Ok(tree.clone()));
            }
        }
    }
    // Each kind came up often enough to say something.
    assert!(made > 1000, "{made}");
    assert_eq!(refused.len(), 6, "{refused:?}");
    assert!(refused.values().all(|n| *n > 50), "{refused:?}");
}
