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
/// `init`'s arguments for a node `n1` without a TPM, its boot event log missing (under `dir`).
fn init_args(dir: &Path) -> InitArgs {
    InitArgs {
        name: "n1".into(),
        admin_key: format!("torngatk1-sha256:{}", "ab".repeat(32)),
        tpm: crate::TpmRequirement::Optional,
        boot_proof: crate::boot::BootProof::Auto,
        tpm_device: "none".into(),
        tpm_ca: Vec::new(),
        roles: vec![crate::NodeRole::Controller, crate::NodeRole::Compute],
        peer_address: None,
        boot_log: dir.join("no-boot-log"),
    }
}

/// O1b (#144 step 1, S1-7b): an `init` whose controller half dies before it answers writes no
/// `node.json` and nothing of the node's but its key: a partial setup, which the next `init`
/// refuses before it starts any half, naming the two directories to remove (owner's decision
/// S7-8 a).
#[test]
fn an_init_whose_controller_half_dies_writes_no_node() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("torngat");
    let e = init(&data, &init_args(dir.path()), &fake(|_, _| {}))
        .unwrap_err()
        .to_string();
    assert!(e.contains("ended without an answer"), "{e}");
    for f in [
        "node.json",
        "identity/ca.pem",
        "identity/node.pem",
        "join-token",
    ] {
        assert!(!data.join(f).exists(), "{f} written");
    }
    assert!(
        data.join("identity/node.key").exists(),
        "its key: made first"
    );
    let started = Arc::new(AtomicBool::new(false));
    let seen = started.clone();
    let again = fake(move |_, _| seen.store(true, Ordering::SeqCst));
    let e = init(&data, &init_args(dir.path()), &again)
        .unwrap_err()
        .to_string();
    assert!(
        e.contains("holds a partial setup")
            && e.contains(&data.display().to_string())
            && e.contains(&dir.path().join("torngat-controller").display().to_string()),
        "{e}"
    );
    assert!(!started.load(Ordering::SeqCst), "a half was started");
}

/// A controller half of `init` that answers with the set-up `answer` makes of the CA, the node's
/// request and the name it was sent, after a recovery code.
fn set_up_half(
    answer: impl Fn(&torngat_pki::Ca, &[u8], &Name) -> wire::SetUp + Send + Sync + 'static,
) -> Launch {
    Launch::Thread(Arc::new(move |mut i, mut o| {
        let ToHalf::Start(start) = next(&mut i) else {
            panic!("no start");
        };
        let wire::Command::Init(init) = start.command else {
            panic!("not init");
        };
        let ca = torngat_pki::Ca::generate().unwrap();
        wire::send_code(&mut o, &torngat_keys::RecoveryCode::generate().unwrap()).unwrap();
        let set_up = answer(&ca, &init.key.csr, &init.name);
        wire::send(&mut o, &FromHalf::SetUp(Box::new(set_up))).unwrap();
    }))
}

/// The set-up an honest controller half hands back for `csr` named `name`, signed by `ca`.
fn honest(ca: &torngat_pki::Ca, csr: &[u8], name: &Name) -> wire::SetUp {
    wire::SetUp {
        name: name.clone(),
        ca_pem: ca.cert_pem().to_owned(),
        chain_pem: Some(ca.sign_node_csr(csr, name).unwrap().chain_pem),
        member: section(1, MemberKind::Controller),
        lines: Vec::new(),
    }
}

/// H-o2 (S1-7b's part): what the controller half of `init` hands back is checked before the node
/// half writes anything: a certificate for another key, for another name, signed by another CA
/// than the one it hands back, no certificate, another node's name, a member section that is not
/// a controller's: each refused, and nothing of the node written but its key. In place, a CA that
/// is not the node's own is refused. The honest answer is taken.
#[test]
fn the_node_half_checks_the_set_up_its_controller_half_hands_it() {
    type Bad = fn(&torngat_pki::Ca, &[u8], &Name) -> wire::SetUp;
    let other_key = |ca: &torngat_pki::Ca, _: &[u8], name: &Name| {
        let key = torngat_pki::ca::node_key().unwrap();
        let csr = torngat_pki::ca::node_csr(&key).unwrap();
        honest(ca, &csr, name)
    };
    let other_name = |ca: &torngat_pki::Ca, csr: &[u8], name: &Name| wire::SetUp {
        chain_pem: honest(ca, csr, &Name::new("x9").unwrap()).chain_pem,
        ..honest(ca, csr, name)
    };
    let other_ca = |ca: &torngat_pki::Ca, csr: &[u8], name: &Name| wire::SetUp {
        ca_pem: torngat_pki::Ca::generate().unwrap().cert_pem().to_owned(),
        ..honest(ca, csr, name)
    };
    let no_chain = |ca: &torngat_pki::Ca, csr: &[u8], name: &Name| wire::SetUp {
        chain_pem: None,
        ..honest(ca, csr, name)
    };
    let renamed = |ca: &torngat_pki::Ca, csr: &[u8], _: &Name| {
        let x9 = Name::new("x9").unwrap();
        honest(ca, csr, &x9)
    };
    let not_a_controller = |ca: &torngat_pki::Ca, csr: &[u8], name: &Name| wire::SetUp {
        member: section(1, MemberKind::NonVoting),
        ..honest(ca, csr, name)
    };
    let cases: [(Bad, &str); 6] = [
        (other_key, "for another key"),
        (other_name, "for another name"),
        (other_ca, "the CA did not sign"),
        (no_chain, "none where one was"),
        (renamed, "another node's name"),
        (not_a_controller, "not a controller's"),
    ];
    for (bad, why) in cases {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("torngat");
        let e = init(&data, &init_args(dir.path()), &set_up_half(bad))
            .unwrap_err()
            .to_string();
        assert!(
            e.contains(why) && e.contains("nothing written"),
            "{why}: {e}"
        );
        for f in [
            "node.json",
            "identity/ca.pem",
            "identity/node.pem",
            "join-token",
        ] {
            assert!(!data.join(f).exists(), "{why}: {f} written");
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("torngat");
    init(&data, &init_args(dir.path()), &set_up_half(honest)).unwrap();
    assert_eq!(crate::node_config(&data).unwrap().role, Role::Controller);
    // In place: the CA must be the node's own.
    let ca = torngat_pki::Ca::generate().unwrap();
    let in_place = wire::SetUp {
        name: Name::new("n1").unwrap(),
        ca_pem: ca.cert_pem().to_owned(),
        chain_pem: None,
        member: section(2, MemberKind::Controller),
        lines: Vec::new(),
    };
    let other = torngat_pki::Ca::generate().unwrap();
    let n1 = Name::new("n1").unwrap();
    let e = super::super::check_set_up(&in_place, &n1, None, Some(other.cert_pem()))
        .unwrap_err()
        .to_string();
    assert!(e.contains("another CA than this node's"), "{e}");
    assert!(super::super::check_set_up(&in_place, &n1, None, Some(ca.cert_pem())).is_ok());
}

/// M6 (#144 step 1, S1-7b; SECURITY-NOTES, the TPM's file descriptor): tpm2-tss opens the TPM
/// without close-on-exec, so the node half never holds it while it starts its controller half.
/// `init` makes (and closes) the node's key before it starts the half; `restore` touches the TPM
/// only once the half runs; and the key is closed in `make_key` before it returns, which hands
/// back no key. A scan of the code, not a proof.
#[test]
fn the_tpm_is_closed_before_the_half_starts() {
    let text = include_str!("../node_half.rs");
    let code = text.split("#[cfg(test)]\nmod tests").next().unwrap();
    let body = |name: &str| {
        let at = code
            .find(&format!("fn {name}("))
            .unwrap_or_else(|| panic!("no fn {name}"));
        let rest = &code[at..];
        &rest[..rest.find("\n}\n").unwrap()]
    };
    let at = |body: &str, what: &str| {
        body.find(what)
            .unwrap_or_else(|| panic!("no {what} in {}", &body[..40]))
    };
    let init = body("init");
    assert!(at(init, "make_key(") < at(init, "launch.start("));
    assert!(at(init, "for_controller(") < at(init, "launch.start("));
    let restore = body("restore");
    let started = at(restore, "launch.start(");
    for tpm in ["make_key(", "for_controller("] {
        assert!(
            started < at(restore, tpm),
            "restore: {tpm} before the half starts"
        );
    }
    let make = body("make_key");
    assert!(
        make.starts_with("fn make_key(ident: &Path, cfg: &KeyConfig) -> Res<(KeyMade, String)>")
    );
    let dropped = at(make, "drop(key);");
    assert!(dropped < at(make, "ek_pin(") && dropped < at(make, "Ok("));
    assert_eq!(
        make.matches("key.").count(),
        3,
        "the key used only before it is dropped"
    );
}
