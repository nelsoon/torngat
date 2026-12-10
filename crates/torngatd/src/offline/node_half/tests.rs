#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{PipeReader, PipeWriter, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use torngat_api::Name;
use torngat_api::node::MemberKind;
use torngat_store::ClusterUid;

use super::*;
use crate::member::MemberConfig;
use crate::offline::wire::{self, FromHalf, Incoming, ToHalf};

/// H-o1 (the half of it that can be checked here): the node half names none of the controller's
/// crates, none of its directory's paths and none of the functions that open them, and calls
/// only the membership functions that write `node.json`. A scan of its code (not its tests, not
/// its comments), not a proof.
#[test]
fn the_node_half_names_nothing_of_the_controller() {
    let text = include_str!("../node_half.rs");
    let code: String = text
        .split("#[cfg(test)]\nmod tests")
        .next()
        .unwrap()
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    for name in [
        "torngat_controller",
        "torngat_peer",
        "torngat_store",
        "torngat_members",
        "controller_dir",
        "store_dir",
        "member_dirs",
        "member_key",
        "key_files",
        "open_offline",
        "wipe(",
        "recover::",
        "replaced::",
        "kept::",
        "program::",
        "controller_half",
        // The controller's directories, as path literals (not words of a message).
        "\"pki\"",
        "\"pki/",
        "\"store\"",
        "\"store/",
        "\"keys\"",
        "\"keys/",
        "\"member\"",
        "\"member/",
        "\"replaced",
        "\"uploads",
        "recover.json",
        "/var/lib/torngat-controller",
    ] {
        assert!(!code.contains(name), "the node half names {name}");
    }
    let allowed = ["member::write_section(", "member::Cleared::of"];
    let mut rest = code.as_str();
    while let Some(at) = rest.find("member::") {
        let used = &rest[at..];
        assert!(
            allowed.iter().any(|a| used.starts_with(a)),
            "{}",
            &used[..used.len().min(40)]
        );
        rest = &rest[at + "member::".len()..];
    }
}

/// A node's directory (`torngat`) and its controller's beside it.
struct Dirs {
    _dir: tempfile::TempDir,
    node: PathBuf,
    controller: PathBuf,
}

fn dirs(cfg: &NodeConfig) -> Dirs {
    let dir = tempfile::tempdir().unwrap();
    let node = dir.path().join("torngat");
    let controller = dir.path().join("torngat-controller");
    for d in [&node, &controller] {
        crate::private_dir(d).unwrap();
    }
    member::write_section(&node, cfg, cfg.member.clone()).unwrap();
    Dirs {
        _dir: dir,
        node,
        controller,
    }
}

fn section(id: u64, kind: MemberKind) -> MemberConfig {
    MemberConfig {
        kind,
        ..MemberConfig::controller(id, ClusterUid::from_bytes([1; 16]))
    }
}

fn node(role: Role, member: Option<MemberConfig>, controller: Option<&str>) -> NodeConfig {
    NodeConfig {
        role,
        name: Name::new("s2").unwrap(),
        controller: controller.map(Into::into),
        key: crate::node_key::KeyConfig::File,
        member,
        cleared_member: None,
    }
}

/// A controller half in this process that takes the node half's `start`, then runs `body` on its
/// input and output.
fn fake(body: impl Fn(&mut PipeReader, &mut PipeWriter) + Send + Sync + 'static) -> Launch {
    Launch::Thread(Arc::new(move |mut i, mut o| {
        assert!(matches!(next(&mut i), ToHalf::Start(_)));
        body(&mut i, &mut o);
    }))
}

/// The next message the fake half is sent.
fn next(i: &mut PipeReader) -> ToHalf {
    match wire::read::<ToHalf>(i).unwrap() {
        Some(Incoming::Message(m)) => m,
        _ => panic!("no message"),
    }
}

fn refuse(_: &mut PipeReader, o: &mut PipeWriter) {
    let _ = wire::send(o, &FromHalf::Refused { text: "x".into() });
}

fn no() -> Res<Zeroizing<String>> {
    panic!("nothing is asked")
}

/// K-o1: `new-recovery-code`, `set-admin-key` and `recover-store` on a node that is not a
/// controller are refused from `node.json` by the node half: its controller half is never started.
#[test]
fn a_command_of_a_controller_never_starts_the_half_on_another_node() {
    let d = dirs(&node(
        Role::Agent,
        Some(section(5, MemberKind::NonVoting)),
        Some("192.0.2.1:7443"),
    ));
    let started = Arc::new(AtomicBool::new(false));
    let seen = started.clone();
    let launch = fake(move |_, _| seen.store(true, Ordering::SeqCst));
    let fp = format!("torngatk1-sha256:{}", "ab".repeat(32));
    let e = new_recovery_code(&d.node, &launch).unwrap_err().to_string();
    assert_eq!(e, "this node is not a controller");
    let e = set_admin_key(&d.node, &fp, "admin", &launch)
        .unwrap_err()
        .to_string();
    assert_eq!(e, "this node is not a controller");
    for show in [true, false] {
        let command = Command::RecoverStore {
            show,
            admin_key: Some(fp.clone()),
            without: vec![],
            keep: vec![],
        };
        let e = recover_store(&d.node, command, &launch)
            .unwrap_err()
            .to_string();
        assert!(e.starts_with("this node is not a controller"), "{e}");
    }
    assert!(!started.load(Ordering::SeqCst), "a half was started");
}

/// H-o3: each command takes only its own frames: a recovery code during `member reset`, a
/// question during `set-admin-key`, text during `new-recovery-code`, a `done` before the `found`
/// of a reset are refused, and nothing is written.
#[test]
fn a_command_takes_only_its_own_frames() {
    let cfg = node(
        Role::Agent,
        Some(section(5, MemberKind::NonVoting)),
        Some("192.0.2.1:7443"),
    );
    let d = dirs(&cfg);
    let json = std::fs::read(d.node.join("node.json")).unwrap();
    let code = fake(|_, o| {
        wire::send_code(o, &torngat_keys::RecoveryCode::generate().unwrap()).unwrap();
    });
    let early = fake(|_, o| wire::send(o, &FromHalf::Done(Done::default())).unwrap());
    for launch in [code, early] {
        let e = reset(&d.node, None, &mut no, &launch)
            .unwrap_err()
            .to_string();
        assert!(e.contains("refused"), "{e}");
        assert_eq!(std::fs::read(d.node.join("node.json")).unwrap(), json);
    }
    let d = dirs(&node(
        Role::Controller,
        Some(section(1, MemberKind::Controller)),
        None,
    ));
    let ask = fake(|_, o| {
        wire::send(o, &FromHalf::Ask { prompt: "?".into() }).unwrap();
    });
    let fp = format!("torngatk1-sha256:{}", "ab".repeat(32));
    let e = set_admin_key(&d.node, &fp, "admin", &ask)
        .unwrap_err()
        .to_string();
    assert!(e.contains("does not take"), "{e}");
    let say = fake(|_, o| {
        wire::send(o, &FromHalf::Say { text: "?".into() }).unwrap();
    });
    let e = new_recovery_code(&d.node, &say).unwrap_err().to_string();
    assert!(e.contains("does not take"), "{e}");
}

/// H-o2 (S1-7a's part): what the controller half hands back is checked before it is used: a
/// leader to dial that is not an address is refused before `node.json` is written; a code frame
/// that holds no recovery code is refused and nothing is printed; a half that ends without a word
/// is an error that says so; a refusal is shown as the half's.
#[test]
fn the_node_half_checks_what_the_controller_half_hands_it() {
    let cfg = node(
        Role::Controller,
        Some(section(1, MemberKind::Controller)),
        None,
    );
    let d = dirs(&cfg);
    let json = std::fs::read(d.node.join("node.json")).unwrap();
    for leader in ["/etc/x", "h\u{1b}]0;x\u{7}:7443", "h\nx:7443"] {
        let hostile = fake(move |i, o| {
            wire::send(
                o,
                &FromHalf::Found(Found {
                    dirs: true,
                    void_control: Some(leader.into()),
                    replaced: vec![],
                }),
            )
            .unwrap();
            let _ = wire::read::<ToHalf>(i);
        });
        let e = reset(
            &d.node,
            None,
            &mut || Ok(Zeroizing::new("yes".into())),
            &hostile,
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("not an address"), "{leader:?}: {e}");
        assert_eq!(std::fs::read(d.node.join("node.json")).unwrap(), json);
    }

    let garbage = fake(|_, o| {
        o.write_all(b"c\x00\x00\x00\x03abc").unwrap();
    });
    let e = new_recovery_code(&d.node, &garbage)
        .unwrap_err()
        .to_string();
    assert!(e.contains("does not hold a recovery code"), "{e}");
    let silent = fake(|_, _| {});
    let e = new_recovery_code(&d.node, &silent).unwrap_err().to_string();
    assert!(e.contains("ended without an answer"), "{e}");
    let e = new_recovery_code(&d.node, &fake(refuse))
        .unwrap_err()
        .to_string();
    assert_eq!(e, "x");
}

/// O4 (S1-7a's part): the controller half sends the code once the store holds it; a half that
/// then ends without its `done` still leaves the code shown, the one now in force, and the
/// command says that the half ended after it.
#[test]
fn a_code_sent_is_shown_even_if_the_half_then_ends() {
    let d = dirs(&node(
        Role::Controller,
        Some(section(1, MemberKind::Controller)),
        None,
    ));
    let made = torngat_keys::RecoveryCode::generate().unwrap();
    let sent = made.encode().unwrap();
    let dies = fake(move |_, o| wire::send_code(o, &made).unwrap());
    let mut shown = None;
    let e = new_code_shown(&d.node, &dies, |c| {
        shown = Some(c.encode()?);
        Ok(())
    })
    .unwrap_err()
    .to_string();
    assert_eq!(shown.as_deref(), Some(&*sent), "the code was not shown");
    assert!(e.contains("the recovery code above is the new one"), "{e}");
}

/// O3: a reset cut between its halves (`node.json` written, the controller half ended before
/// its wipe) leaves a plain node with the mark, its controller's directory as it was, which the
/// agent's wipe does not empty (the copy holds no evidence); the reset run again finishes it.
#[test]
fn a_reset_cut_between_its_halves_is_finished_by_running_it_again() {
    let m = section(5, MemberKind::NonVoting);
    let d = dirs(&node(Role::Agent, Some(m.clone()), Some("192.0.2.1:7443")));
    let ca = torngat_pki::Ca::generate().unwrap().cert_pem().to_string();
    crate::kept::tests::sample(&ca)
        .write(&d.controller)
        .unwrap();
    std::fs::create_dir_all(d.controller.join("store/sm")).unwrap();
    std::fs::write(d.controller.join("store/sm/data"), "rows").unwrap();
    let cut = fake(|i, o| {
        wire::send(
            o,
            &FromHalf::Found(Found {
                dirs: true,
                ..Found::default()
            }),
        )
        .unwrap();
        assert!(matches!(next(i), ToHalf::Commit));
        // Ends here, before its wipe.
    });
    let e = reset(&d.node, None, &mut no, &cut).unwrap_err().to_string();
    assert!(e.contains("ended without an answer"), "{e}");
    let after = crate::node_config(&d.node).unwrap();
    assert_eq!(
        (after.role, after.member.is_none(), after.cleared_member),
        (Role::Agent, true, Some(member::Cleared::of(&m)))
    );
    assert!(d.controller.join("store/sm/data").exists());
    assert!(
        crate::kept::wipe_allowed(&d.controller).is_err(),
        "the agent's wipe would empty it"
    );
    let launch = Launch::in_process(d.controller.clone(), false);
    let r = reset(&d.node, None, &mut no, &launch).unwrap();
    assert_eq!(r.section, None);
    assert_eq!(
        r.wiped,
        [d.controller.join("store"), d.controller.join("member")]
    );
    assert!(!d.controller.join("store").exists() && !d.controller.join("member").exists());
    assert_eq!(
        crate::node_config(&d.node).unwrap().cleared_member,
        Some(member::Cleared::of(&m))
    );
}
