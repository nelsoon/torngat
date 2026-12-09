#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use super::*;

fn member_of(cluster: &str, id: NodeId) -> member::MemberConfig {
    member::MemberConfig::controller(id, member::parse_uid(cluster).unwrap())
}

const UID: &str = "0123456789abcdef0123456789abcdef";

/// Known answers of `recover.json`: only ever added to. A change here is a change of an at-rest
/// format. A file of another version, with an unknown field or phase, of another membership, or
/// naming a set-aside directory that is not a plain name, is refused: nothing is done from it.
#[test]
fn the_recovery_state_known_answers() {
    let forced = Position {
        term: 7,
        leader: 1,
        index: 42,
    };
    let cases = [
        (
            State::Forced {
                version: 1,
                cluster: UID.into(),
                id: 1,
                forced,
            },
            format!(
                r#"{{"phase":"forced","version":1,"cluster":"{UID}","id":1,"forced":{{"term":7,"leader":1,"index":42}}}}"#
            ),
        ),
        (
            State::Swap {
                version: 1,
                cluster: UID.into(),
                id: 1,
                forced,
                aside: format!("{UID}-20270101T000005Z"),
            },
            format!(
                r#"{{"phase":"swap","version":1,"cluster":"{UID}","id":1,"forced":{{"term":7,"leader":1,"index":42}},"aside":"{UID}-20270101T000005Z"}}"#
            ),
        ),
    ];
    let m = member_of(UID, 1);
    for (state, text) in &cases {
        assert_eq!(&serde_json::to_string(state).unwrap(), text);
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(STATE_FILE), text).unwrap();
        assert_eq!(read_state(dir.path(), &m).unwrap().as_ref(), Some(state));
        assert!(refuse_if_cut(dir.path()).is_err());
    }
    let swap = &cases[1].1;
    for bad in [
        swap.replace(r#""version":1"#, r#""version":2"#),
        swap.replace(r#""id":1,"#, r#""id":1,"x":1,"#),
        swap.replace(r#""phase":"swap""#, r#""phase":"void""#),
        swap.replace(r#""id":1,"#, r#""id":2,"#),
        swap.replace(UID, &"ab".repeat(16)),
        swap.replace(&format!(r#""{UID}-2027"#), r#""../x-2027"#),
        swap.replace(&format!(r#""{UID}-2027"#), r#"".x-2027"#),
    ] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(STATE_FILE), &bad).unwrap();
        assert!(read_state(dir.path(), &m).is_err(), "{bad}");
    }
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(read_state(dir.path(), &m).unwrap(), None);
    refuse_if_cut(dir.path()).unwrap();
}

/// Every file under `dir`, with its bytes, by path relative to `dir`.
fn tree(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(root, &p, out);
            } else {
                out.insert(
                    p.strip_prefix(root).unwrap().to_path_buf(),
                    std::fs::read(&p).unwrap(),
                );
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

fn write(path: &Path, bytes: &[u8]) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, bytes).unwrap();
}

/// A copy is the original byte for byte, its files and directories made anew; anything but a file
/// or a directory is refused.
#[test]
fn a_copy_of_the_store_is_byte_for_byte() {
    let dir = tempfile::tempdir().unwrap();
    let from = dir.path().join("store");
    write(&from.join("log/a"), b"1");
    write(&from.join("sm/x/y"), b"22");
    write(&from.join("cluster"), b"uid");
    copy_tree(&from, &dir.path().join("copy")).unwrap();
    assert_eq!(tree(&dir.path().join("copy")), tree(&from));
    std::os::unix::fs::symlink(from.join("cluster"), from.join("link")).unwrap();
    assert!(copy_tree(&from, &dir.path().join("copy2")).is_err());
}

/// A swap cut at each of its steps is finished by the next run: the original moves whole into the
/// directory named in `recover.json`, the copy becomes the store, and `recover.json` goes. With
/// neither the copy nor the original set aside, nothing is moved and `recover.json` stays.
#[test]
fn a_swap_cut_at_any_step_is_finished() {
    let aside = "a-20270101T000005Z";
    // Made as the recovery leaves it at phase `swap`, then cut after `steps` of its moves.
    let made = |steps: usize| {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        write(&d.join("store/log/a"), b"original");
        write(&d.join("member/peer.pem"), b"cert");
        write(&d.join("store.new/log/a"), b"recovered");
        write(&d.join("replaced").join(aside).join("section.json"), b"{}");
        write(&d.join(STATE_FILE), b"{}");
        let to = d.join("replaced").join(aside);
        if steps >= 1 {
            std::fs::rename(d.join("store"), to.join("store")).unwrap();
        }
        if steps >= 2 {
            std::fs::rename(d.join("member"), to.join("member")).unwrap();
        }
        if steps >= 3 {
            std::fs::rename(d.join("store.new"), d.join("store")).unwrap();
        }
        dir
    };
    for steps in 0..=3 {
        let dir = made(steps);
        let d = dir.path();
        let to = finish_swap(d, aside).unwrap();
        assert_eq!(to, d.join("replaced").join(aside));
        assert_eq!(std::fs::read(d.join("store/log/a")).unwrap(), b"recovered");
        assert_eq!(std::fs::read(to.join("store/log/a")).unwrap(), b"original");
        assert_eq!(std::fs::read(to.join("member/peer.pem")).unwrap(), b"cert");
        assert!(!d.join("store.new").exists() && !d.join("member").exists());
        refuse_if_cut(d).unwrap();
        // Run again (a cut after the moves, before `recover.json` went): nothing moves.
        let done = tree(d);
        finish_swap(d, aside).unwrap();
        assert_eq!(tree(d), done);
    }
    // Neither the copy nor the original set aside: refused, nothing moved.
    let dir = made(0);
    let d = dir.path();
    std::fs::remove_dir_all(d.join("store.new")).unwrap();
    let before = tree(d);
    assert!(finish_swap(d, aside).is_err());
    assert_eq!(tree(d), before);
    // The directory for the original missing: refused, nothing moved.
    let dir = made(0);
    let d = dir.path();
    std::fs::remove_dir_all(d.join("replaced")).unwrap();
    let before = tree(d);
    assert!(finish_swap(d, aside).is_err());
    assert_eq!(tree(d), before);
}
