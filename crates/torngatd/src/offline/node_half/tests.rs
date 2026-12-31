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

/// The bytes the fake half is sent in blob frames, to their end.
fn blob(i: &mut PipeReader) -> Vec<u8> {
    let mut bytes = Vec::new();
    loop {
        match wire::read::<ToHalf>(i).unwrap() {
            Some(Incoming::Blob(part)) => bytes.extend_from_slice(&part),
            Some(Incoming::Message(ToHalf::BlobEnd { .. })) => return bytes,
            _ => panic!("no blob"),
        }
    }
}

/// `init`'s fake half after `start`: takes the `--tpm-ca` certificates, asks for the node's key and
/// takes it.
fn key_of_init(i: &mut PipeReader, o: &mut PipeWriter) -> wire::KeyMade {
    blob(i);
    wire::send(
        o,
        &FromHalf::MakeKey {
            tpm_required: false,
        },
    )
    .unwrap();
    let ToHalf::Key(key) = next(i) else {
        panic!("no key");
    };
    *key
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
        boot_attestation: crate::boot::BootAttestation::Auto,
        tpm_device: "none".into(),
        tpm_ca: Vec::new(),
        roles: vec![crate::NodeRole::Controller, crate::NodeRole::Compute],
        peer_address: "192.0.2.10:7445".parse().unwrap(),
        boot_log: dir.join("no-boot-log"),
    }
}

/// O1b (#144 step 1, S1-7b): an `init` whose controller half dies before it asks for the node's
/// key writes nothing of the node (`identity/` included: `init` runs again); one whose half dies
/// after the key writes no `node.json` and nothing of the node's but its key: a partial setup,
/// which the next `init` refuses before it starts any half, naming the two directories to remove
/// (owner's decision S7-8 a).
#[test]
fn an_init_whose_controller_half_dies_writes_no_node() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("torngat");
    let e = init(&data, &init_args(dir.path()), &fake(|_, _| {}))
        .unwrap_err()
        .to_string();
    assert!(e.contains("ended without an answer"), "{e}");
    assert!(
        !data.join("identity").exists(),
        "identity/ made before the key was asked"
    );
    let after_key = fake(|i, o| {
        key_of_init(i, o);
    });
    let e = init(&data, &init_args(dir.path()), &after_key)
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
        let key = key_of_init(&mut i, &mut o);
        let ca = torngat_pki::Ca::generate().unwrap();
        wire::send_code(&mut o, &torngat_keys::RecoveryCode::generate().unwrap()).unwrap();
        let set_up = answer(&ca, &key.csr, &init.name);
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
        ak_proof: None,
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
    // The node's certificate alone (with the CA's after it, a CA that is not the one handed back
    // is refused by the chain's shape first).
    let other_ca = |ca: &torngat_pki::Ca, csr: &[u8], name: &Name| {
        let set_up = honest(ca, csr, name);
        let leaf = set_up
            .chain_pem
            .as_ref()
            .map(|c| torngat_pki::cert_pem(&torngat_pki::pem_certs(c.as_bytes()).unwrap()[0]));
        wire::SetUp {
            ca_pem: torngat_pki::Ca::generate().unwrap().cert_pem().to_owned(),
            chain_pem: leaf,
            ..set_up
        }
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
    // #441: a file key has no attestation key, so no account of one.
    let ak_vendor = |ca: &torngat_pki::Ca, csr: &[u8], name: &Name| wire::SetUp {
        ak_proof: Some(AkProof::Vendor),
        ..honest(ca, csr, name)
    };
    let ak_this_tpm = |ca: &torngat_pki::Ca, csr: &[u8], name: &Name| wire::SetUp {
        ak_proof: Some(AkProof::ThisTpm),
        ..honest(ca, csr, name)
    };
    let ak_word = |ca: &torngat_pki::Ca, csr: &[u8], name: &Name| wire::SetUp {
        ak_proof: Some(AkProof::OperatorWord),
        ..honest(ca, csr, name)
    };
    let ak = "account of the attestation key";
    let cases: [(Bad, &str); 9] = [
        (other_key, "for another key"),
        (other_name, "for another name"),
        (other_ca, "the CA did not sign"),
        (no_chain, "none where one was"),
        (renamed, "another node's name"),
        (not_a_controller, "not a controller's"),
        (ak_vendor, ak),
        (ak_this_tpm, ak),
        (ak_word, ak),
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
        ak_proof: None,
    };
    let other = torngat_pki::Ca::generate().unwrap();
    let n1 = Name::new("n1").unwrap();
    let e = super::super::check_set_up(&in_place, &n1, None, Some(other.cert_pem()))
        .unwrap_err()
        .to_string();
    assert!(e.contains("another CA than this node's"), "{e}");
    assert!(super::super::check_set_up(&in_place, &n1, None, Some(ca.cert_pem())).is_ok());
}

/// #441: the controller half's `ak_proof` must be what this half did with the attestation key:
/// taken on the operator's word only if no endorsement certificate was sent, proven only if a
/// challenge was answered, none only if no attestation key was made. Every other pair refuses.
#[test]
fn the_node_half_checks_the_attestation_key_s_account_against_what_it_did() {
    let proofs = [
        None,
        Some(AkProof::Vendor),
        Some(AkProof::ThisTpm),
        Some(AkProof::OperatorWord),
    ];
    let mut passed = 0;
    for done in [AkDone::NoKey, AkDone::NoCertificate, AkDone::Challenged] {
        for proof in proofs {
            let fits = match done {
                AkDone::NoKey => proof.is_none(),
                AkDone::NoCertificate => proof == Some(AkProof::OperatorWord),
                AkDone::Challenged => {
                    matches!(proof, Some(AkProof::Vendor | AkProof::ThisTpm))
                }
            };
            match check_ak_proof(done, proof) {
                Ok(()) => {
                    assert!(fits, "{done:?} {proof:?} passed");
                    passed += 1;
                }
                Err(e) => {
                    assert!(!fits, "{done:?} {proof:?} refused: {e}");
                    let e = e.to_string();
                    assert!(
                        e.contains("account of the attestation key")
                            && e.contains("nothing written"),
                        "{e}"
                    );
                }
            }
        }
    }
    assert_eq!(passed, 4);
}

/// M6 (#144 step 1, S1-7b; SECURITY-NOTES, the TPM's file descriptor): tpm2-tss opens the TPM
/// without close-on-exec, so the node half never holds it while it starts its controller half or
/// any other process. `init` and `restore` make the node's key only once the half runs, and start
/// no process after (no other `launch.start(`, no `Command::new`); `init`'s `for_controller` (a
/// probe of the TPM, closed when it returns) comes before the half; and the key is closed in
/// `make_key` before it returns, which hands back no key. A scan of the code, not a proof.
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
    assert!(at(init, "launch.start(") < at(init, "make_key("));
    assert!(at(init, "for_controller(") < at(init, "launch.start("));
    let restore = body("restore");
    let started = at(restore, "launch.start(");
    for tpm in ["make_key(", "for_controller("] {
        assert!(
            started < at(restore, tpm),
            "restore: {tpm} before the half starts"
        );
    }
    for (name, body) in [("init", init), ("restore", restore)] {
        let after = &body[at(body, "make_key(")..];
        for spawn in ["launch.start(", "Command::new", "std::process::"] {
            assert!(
                !after.contains(spawn),
                "{name}: {spawn} after the key is made"
            );
        }
    }
    // #441: the attestation key is made after the key, the half running, and starts nothing.
    let ak = body("make_ak");
    for (name, body) in [("init", init), ("restore", restore)] {
        assert!(at(body, "make_key(") < at(body, "make_ak("), "{name}");
    }
    for spawn in ["launch.start(", "Command::new", "std::process::"] {
        assert!(!ak.contains(spawn), "make_ak: {spawn}");
    }
    let make = body("make_key");
    assert!(
        make.starts_with("fn make_key(ident: &Path, cfg: &KeyConfig) -> Res<(KeyMade, String)>")
    );
    // The endorsement key's pin is taken from the certificate's read before the key is made
    // (#235), so no other TPM client is open while the key is; the key is dropped before it
    // returns.
    // #367: one TPM client at a time. The certificate is read once, through the call that opens
    // the TPM for it, before the key's own client is opened; never through `node_key::ek_pin`,
    // which opens the TPM again.
    assert_eq!(
        make.matches("ek_certificate").count(),
        1,
        "make_key reads the endorsement certificate once (#367: one TPM client at a time)"
    );
    assert!(
        at(make, "ek_certificate") < at(make, "create_or_resume("),
        "the certificate's TPM session comes before the key's (#367: one TPM client at a time)"
    );
    assert!(
        !make.contains("node_key::ek_pin("),
        "node_key::ek_pin opens the TPM again (#367: one TPM client at a time)"
    );
    let dropped = at(make, "drop(key);");
    assert!(
        at(make, "ek_pin(") < at(make, "create_or_resume("),
        "the pin taken before the key is made (#235), no TPM client open for it after"
    );
    assert!(
        at(make, "create_or_resume(") < dropped && dropped < at(make, "Ok("),
        "the key closed before make_key returns (#367: the half never holds the TPM)"
    );
    assert_eq!(
        make.matches("key.").count(),
        3,
        "the key used only before it is dropped"
    );
}
/// `restore`'s arguments, an empty state directory's or in place, the backup a file never read.
fn restore_args() -> RestoreArgs {
    RestoreArgs {
        backup: PathBuf::from("/nonexistent"),
        tpm_device: "none".into(),
        peer_address: None,
        keep: Vec::new(),
        name: None,
        admin_key: format!("torngatk1-sha256:{}", "ab".repeat(32)),
    }
}

/// `restore`'s fake half on an empty state directory: asks for the node's key and takes it.
fn key_of_restore(i: &mut PipeReader, o: &mut PipeWriter) -> wire::KeyMade {
    wire::send(
        o,
        &FromHalf::MakeKey {
            tpm_required: false,
        },
    )
    .unwrap();
    let ToHalf::Key(key) = next(i) else {
        panic!("no key");
    };
    *key
}

/// H-o3 (S1-7b's part, code review S3): `init` and `restore` take only their own frames, and a
/// frame out of its place ends them with nothing of the node written: `init` refuses a `done`, a
/// line to show (now, or once `node.json` is written: `restore`'s alone), a recovery code and a
/// challenge for the attestation key (#441) before it asked for the node's key; `restore`
/// refuses a recovery code and backup bytes from its half, a challenge before any key, a key
/// asked for twice, and on a node in place a key asked for at all.
#[test]
fn init_and_restore_take_only_their_own_frames() {
    let challenge = |_: &mut PipeReader, o: &mut PipeWriter| {
        let c = wire::AkChallenge {
            id_object: vec![1],
            encrypted_secret: vec![2],
            nonce: vec![3],
        };
        wire::send(o, &FromHalf::Challenge(Box::new(c))).unwrap();
    };
    let code = |_: &mut PipeReader, o: &mut PipeWriter| {
        wire::send_code(o, &torngat_keys::RecoveryCode::generate().unwrap()).unwrap();
    };
    let done = |_: &mut PipeReader, o: &mut PipeWriter| {
        wire::send(o, &FromHalf::Done(Done::default())).unwrap();
    };
    let out = |_: &mut PipeReader, o: &mut PipeWriter| {
        wire::send(o, &FromHalf::Out { line: "x".into() }).unwrap();
    };
    let later = |_: &mut PipeReader, o: &mut PipeWriter| {
        wire::send(o, &FromHalf::Later { line: "x".into() }).unwrap();
    };
    // `init`'s half takes the `--tpm-ca` certificates first, as a real one does: `init` then sends
    // nothing more before it reads the frame. A half that ended before they were sent would fail
    // `init`'s write instead, which looks only for a `refused` among the frames left: "ended
    // without an answer", an error too, but not this frame's refusal (a race, flaky on CI).
    let init_half = |body: fn(&mut PipeReader, &mut PipeWriter)| {
        fake(move |i, o| {
            blob(i);
            body(i, o);
        })
    };
    for (what, launch) in [
        ("done", init_half(done)),
        ("out", init_half(out)),
        ("later", init_half(later)),
        ("code", init_half(code)),
        ("challenge", init_half(challenge)),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("torngat");
        let e = init(&data, &init_args(dir.path()), &launch)
            .unwrap_err()
            .to_string();
        assert!(e.contains("refused"), "init, {what}: {e}");
        assert!(
            !data.join("identity").exists(),
            "init, {what}: identity/ made"
        );
    }
    let blob = |_: &mut PipeReader, o: &mut PipeWriter| {
        wire::send_blob(o, b"x").unwrap();
    };
    let twice = |i: &mut PipeReader, o: &mut PipeWriter| {
        key_of_restore(i, o);
        wire::send(
            o,
            &FromHalf::MakeKey {
                tpm_required: false,
            },
        )
        .unwrap();
    };
    for (what, launch) in [
        ("code", fake(code)),
        ("blob", fake(blob)),
        ("challenge", fake(challenge)),
        ("twice", fake(twice)),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("torngat");
        let e = restore(&data, &restore_args(), &mut no, &mut no, &launch)
            .unwrap_err()
            .to_string();
        assert!(e.contains("does not take"), "restore, {what}: {e}");
        assert!(
            !data.join("node.json").exists(),
            "restore, {what}: node.json written"
        );
    }
    // In place: the node keeps its key, so none is asked for.
    let d = dirs(&node(
        Role::Controller,
        Some(section(1, MemberKind::Controller)),
        None,
    ));
    let ident = d.node.join("identity");
    crate::private_dir(&ident).unwrap();
    for f in ["ca.pem", "node.pem"] {
        std::fs::write(ident.join(f), "x").unwrap();
    }
    let json = std::fs::read(d.node.join("node.json")).unwrap();
    let in_place = fake(|i, o| {
        key_of_restore(i, o);
    });
    let e = restore(&d.node, &restore_args(), &mut no, &mut no, &in_place)
        .unwrap_err()
        .to_string();
    assert!(e.contains("does not take"), "{e}");
    assert_eq!(std::fs::read(d.node.join("node.json")).unwrap(), json);
    assert!(!ident.join("node.key").exists(), "a key made in place");
}

/// H-o2 for `restore` on an empty state directory (code review S3): the set-up its half hands
/// back is checked as `init`'s, before anything but the key is written: a certificate for another
/// key is refused, and `node.json` and `identity/` hold nothing else.
#[test]
fn an_empty_restore_checks_the_set_up_its_controller_half_hands_it() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("torngat");
    let launch = fake(|i, o| {
        key_of_restore(i, o);
        let ca = torngat_pki::Ca::generate().unwrap();
        let other = torngat_pki::ca::node_csr(&torngat_pki::ca::node_key().unwrap()).unwrap();
        let set_up = honest(&ca, &other, &Name::new("c1").unwrap());
        wire::send(o, &FromHalf::SetUp(Box::new(set_up))).unwrap();
    });
    let e = restore(&data, &restore_args(), &mut no, &mut no, &launch)
        .unwrap_err()
        .to_string();
    assert!(
        e.contains("for another key") && e.contains("nothing written"),
        "{e}"
    );
    for f in ["node.json", "identity/ca.pem", "identity/node.pem"] {
        assert!(!data.join(f).exists(), "{f} written");
    }
}

/// Security nit 1, senior N4 (S1-7b): the CA handed back is exactly one certificate, and the
/// node's chain is its certificate and at most the CA's: more is refused. What is written in
/// `identity/` is the certificates as checked, made again from their DER, never the half's text
/// (here, with text around the certificates).
#[test]
fn the_node_half_writes_only_the_certificates_it_checked() {
    let two_cas = |ca: &torngat_pki::Ca, csr: &[u8], name: &Name| wire::SetUp {
        ca_pem: format!(
            "{}{}",
            ca.cert_pem(),
            torngat_pki::Ca::generate().unwrap().cert_pem()
        ),
        ..honest(ca, csr, name)
    };
    let long_chain = |ca: &torngat_pki::Ca, csr: &[u8], name: &Name| {
        let set_up = honest(ca, csr, name);
        let other = torngat_pki::Ca::generate().unwrap();
        wire::SetUp {
            chain_pem: set_up
                .chain_pem
                .as_ref()
                .map(|c| format!("{c}{}", other.cert_pem())),
            ..set_up
        }
    };
    type Bad = fn(&torngat_pki::Ca, &[u8], &Name) -> wire::SetUp;
    let cases: [(Bad, &str); 2] = [
        (two_cas, "more than one"),
        (long_chain, "not the node's certificate and the CA's"),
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
        assert!(!data.join("node.json").exists(), "{why}: node.json written");
    }
    let noisy = |ca: &torngat_pki::Ca, csr: &[u8], name: &Name| {
        let set_up = honest(ca, csr, name);
        wire::SetUp {
            ca_pem: format!("written by the half\n{}", set_up.ca_pem),
            chain_pem: set_up
                .chain_pem
                .as_ref()
                .map(|c| format!("{c}\ntrailing text\n")),
            ..set_up
        }
    };
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("torngat");
    init(&data, &init_args(dir.path()), &set_up_half(noisy)).unwrap();
    for f in ["ca.pem", "node.pem"] {
        let written = std::fs::read_to_string(data.join("identity").join(f)).unwrap();
        let again: String = torngat_pki::pem_certs(written.as_bytes())
            .unwrap()
            .iter()
            .map(|der| torngat_pki::cert_pem(der))
            .collect();
        assert_eq!(
            written, again,
            "{f}: not made again from the checked certificates"
        );
    }
}

/// Fix round 1, item 3 (S1-7b): what `init`'s controller half refuses before it asks for the
/// node's key leaves nothing of the node, so `init` runs again: a controller directory that is
/// not empty, more `--tpm-ca` certificates than the store keeps. And `--tpm-ca` text larger than
/// one frame (64 certificates and their comments, over 64 KiB) crosses and is taken.
#[test]
fn what_init_refuses_before_the_key_leaves_nothing() {
    let roots = |dir: &Path, n: usize, comment: usize| {
        let mut pem = String::new();
        for _ in 0..n {
            pem.push_str(&"# a vendor's comment line, kept out of the store\n".repeat(comment));
            pem.push_str(torngat_pki::Ca::generate().unwrap().cert_pem());
        }
        let f = dir.join("roots.pem");
        std::fs::write(&f, pem).unwrap();
        f
    };
    // A leftover controller directory.
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("torngat");
    let cdata = crate::controller_dir(&data).unwrap();
    crate::private_dir(&cdata.join("store")).unwrap();
    let launch = Launch::in_process(cdata.clone(), false);
    let e = init(&data, &init_args(dir.path()), &launch)
        .unwrap_err()
        .to_string();
    assert!(e.contains(&cdata.display().to_string()), "{e}");
    assert!(!data.join("identity").exists(), "identity/ made");
    // Too many roots.
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("torngat");
    let args = InitArgs {
        tpm_ca: vec![roots(dir.path(), 65, 0)],
        ..init_args(dir.path())
    };
    let launch = Launch::in_process(crate::controller_dir(&data).unwrap(), false);
    let e = init(&data, &args, &launch).unwrap_err().to_string();
    assert!(e.contains("--tpm-ca") && e.contains("64"), "{e}");
    assert!(!data.join("identity").exists(), "identity/ made");
    // 64 roots with their comments, more than a frame: taken.
    let file = roots(dir.path(), 64, 25);
    assert!(std::fs::metadata(&file).unwrap().len() > 64 * 1024);
    let args = InitArgs {
        tpm_ca: vec![file],
        ..init_args(dir.path())
    };
    init(&data, &args, &launch).unwrap();
    assert_eq!(crate::node_config(&data).unwrap().role, Role::Controller);
}

/// `init` and a `restore` on an empty state directory check again for a node under the lock
/// (#227): a node partly set up by another command between their first check and the lock (its
/// `identity/`, made by the test hook) is refused as a partial setup, and no key is made.
#[test]
fn a_node_set_up_while_init_or_restore_took_the_directory_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("torngat");
    crate::tests::set_up_meanwhile(false);
    let e = init(&data, &init_args(dir.path()), &fake(|_, _| {}))
        .unwrap_err()
        .to_string();
    assert!(
        crate::tests::set_up_ran(),
        "init did not take it with hold_fresh: {e}"
    );
    assert!(e.contains("holds a partial setup"), "init: {e}");
    assert!(!data.join("identity/node.key").exists(), "init: a key made");

    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("torngat");
    crate::tests::set_up_meanwhile(false);
    // Asks for the key, then reads until the node half ends (it is not to get one).
    let ask_key = fake(|i, o| {
        let _ = wire::send(
            o,
            &FromHalf::MakeKey {
                tpm_required: false,
            },
        );
        while let Ok(Some(_)) = wire::read::<ToHalf>(i) {}
    });
    let e = restore(&data, &restore_args(), &mut no, &mut no, &ask_key)
        .unwrap_err()
        .to_string();
    assert!(
        crate::tests::set_up_ran(),
        "restore did not take it with hold_fresh: {e}"
    );
    assert!(e.contains("holds a partial setup"), "restore: {e}");
    assert!(
        !data.join("identity/node.key").exists(),
        "restore: a key made"
    );
}

/// `init` on a node that is set up and whose daemon runs (it holds the state directory) is refused
/// as a node already there (exit 1), as before #227, not as busy: stopping the daemon would not
/// help.
#[test]
fn init_on_a_running_node_says_it_already_holds_a_node() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("torngat");
    crate::data_root(&data).unwrap();
    std::fs::write(data.join("node.json"), "{}").unwrap();
    let running = crate::hold_state(&data).unwrap();
    let e = init(&data, &init_args(dir.path()), &fake(|_, _| {})).unwrap_err();
    assert_eq!(crate::exit_status(&*e), 1, "{e}");
    assert!(e.to_string().contains("already holds a node"), "{e}");
    drop(running);
}

/// `init` and a `restore` on an empty state directory, which holds an `identity/` and no node:
/// busy (exit 75) while another process holds the directory (a join that has made its
/// `identity/`, Q219 a), whenever it made it; a partial setup (exit 1) once nothing holds it (a
/// setup cut short). Nothing is written either way.
#[test]
fn an_identity_without_a_node_is_busy_while_held_and_a_partial_setup_once_let_go() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("torngat");
    crate::data_root(&data).unwrap();
    crate::private_dir(&data.join("identity")).unwrap();
    let commands: [(&str, &dyn Fn() -> Res<()>); 2] = [
        ("init", &|| {
            init(&data, &init_args(dir.path()), &fake(|_, _| {}))
        }),
        ("restore", &|| {
            restore(&data, &restore_args(), &mut no, &mut no, &fake(|_, _| {}))
        }),
    ];
    for (what, command) in commands {
        let joining = crate::hold_state(&data).unwrap();
        let e = command().unwrap_err();
        assert_eq!(crate::exit_status(&*e), crate::EXIT_BUSY, "{what}: {e}");
        drop(joining);
        let e = command().unwrap_err();
        assert_eq!(crate::exit_status(&*e), 1, "{what}: {e}");
        assert!(
            e.to_string().contains("holds a partial setup"),
            "{what}: {e}"
        );
        assert_eq!(
            std::fs::read_dir(&data).unwrap().count(),
            1,
            "{what}: wrote beside identity/"
        );
        assert_eq!(
            std::fs::read_dir(data.join("identity")).unwrap().count(),
            0,
            "{what}: wrote in identity/"
        );
    }
}

/// Q348 b, Q354 a (fails before the fix: a failed read gave `ek_sha256: None`, as a TPM without
/// a certificate does): `make_key`, for `init` and a `restore` on an empty state directory,
/// refuses when the TPM's endorsement certificate cannot be read, and says so. The read comes
/// first: a refused one leaves no `identity/` and no key, and says only to run the command again.
/// A TPM that has none still gives a key without an endorsement key, and one that has one its pin.
#[cfg(feature = "tpm")]
#[test]
fn make_key_refuses_when_the_endorsement_certificate_cannot_be_read() {
    let _tpm = crate::tests::TPM.blocking_lock();
    let Some(tcti) = crate::tpm_env::tcti_or_skip() else {
        return;
    };
    let cfg = KeyConfig::Tpm { tcti: tcti.clone() };
    let dir = tempfile::tempdir().unwrap();
    let ident = dir.path().join("identity");
    let failed = {
        let _read = node_key::EkReadAs::failed();
        make_key(&ident, &cfg)
    };
    let e = failed.expect_err("a failed read refuses").to_string();
    assert!(e.contains("endorsement certificate"), "{e}");
    assert!(e.contains("the read failed (test)"), "{e}");
    assert!(e.contains("nothing was made: run the command again"), "{e}");
    assert!(!e.contains("remove"), "{e}");
    assert!(!ident.exists(), "identity/ made");
    assert!(!ident.join("node.tpmkey").exists(), "a node key made");
    let (made, _) = {
        let _read = node_key::EkReadAs::absent();
        make_key(&ident, &cfg).unwrap()
    };
    assert_eq!(made.ek_sha256, None);
    let (made, _) = make_key(&ident, &cfg).unwrap();
    assert_eq!(made.ek_sha256, Some(node_key::ek_pin(&tcti).unwrap()));
}

/// #235 (fails before the fix: the pin was taken after the node key was made, in `identity/`): a
/// certificate that `make_key`'s first read gets whole but that does not parse refuses before
/// anything is made, as a failed read does, and says to run the command again.
#[cfg(feature = "tpm")]
#[test]
fn make_key_refuses_a_malformed_endorsement_certificate_before_anything_is_made() {
    let _tpm = crate::tests::TPM.blocking_lock();
    let Some(tcti) = crate::tpm_env::tcti_or_skip() else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let ident = dir.path().join("identity");
    let refused = {
        let _read = node_key::EkReadAs::malformed();
        make_key(&ident, &KeyConfig::Tpm { tcti })
    };
    let e = refused
        .expect_err("a malformed certificate refuses")
        .to_string();
    assert!(
        e.contains("the endorsement certificate of this node's TPM: "),
        "{e}"
    );
    assert!(e.contains("nothing was made: run the command again"), "{e}");
    assert!(!e.contains("remove"), "{e}");
    assert!(!ident.exists(), "identity/ made");
}

/// #235 (fails before the fix: the TSS error came up as it was): when the third read of the
/// endorsement certificate (`TpmKey::attest`'s, for the attestation key's challenge) fails, the
/// attestation key is refused, and none saved, with the text and the advice of the second read's
/// failure.
#[cfg(feature = "tpm")]
#[test]
fn the_attestation_key_is_refused_with_advice_when_its_own_read_of_the_certificate_fails() {
    let _tpm = crate::tests::TPM.blocking_lock();
    let Some(tcti) = crate::tpm_env::tcti_or_skip() else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let ident = dir.path().join("identity");
    make_key(&ident, &KeyConfig::Tpm { tcti: tcti.clone() }).unwrap();
    let failed = {
        let _read = torngat_agent::tpm::test_util::EkReadFails::new();
        // The second read still works: the refusal comes from `attest`'s own.
        assert!(node_key::ek_certificate(&tcti).unwrap().is_some());
        node_key::NewAk::make(&ident, &tcti).map(|_| ())
    };
    let e = failed.expect_err("a failed read refuses").to_string();
    assert!(
        e.contains(&format!(
            "cannot read the endorsement certificate of the TPM at {tcti} ("
        )),
        "{e}"
    );
    assert!(e.contains("the read failed (test)"), "{e}");
    assert!(
        e.contains("remove the two directories the next run names and run it again"),
        "{e}"
    );
    assert!(
        !ident.join(node_key::AK_FILE).exists(),
        "an attestation key saved"
    );
}

/// Q348 b, Q354 a (fails before the fix: a failed read made an attestation key without an
/// endorsement certificate, which the controller half takes on the operator's word): the
/// attestation key of `init` and of a `restore` on an empty state directory is refused, and none
/// saved, when the TPM's endorsement certificate cannot be read; a TPM that has none still gets
/// one without a certificate.
#[cfg(feature = "tpm")]
#[test]
fn the_attestation_key_is_refused_when_the_endorsement_certificate_cannot_be_read() {
    let _tpm = crate::tests::TPM.blocking_lock();
    let Some(tcti) = crate::tpm_env::tcti_or_skip() else {
        return;
    };
    let cfg = KeyConfig::Tpm { tcti: tcti.clone() };
    let dir = tempfile::tempdir().unwrap();
    let ident = dir.path().join("identity");
    make_key(&ident, &cfg).unwrap();
    let ak_file = ident.join(node_key::AK_FILE);
    let failed = {
        let _read = node_key::EkReadAs::failed();
        node_key::NewAk::make(&ident, &tcti).map(|(_, made)| made.ek_cert.is_some())
    };
    let e = failed.expect_err("a failed read refuses").to_string();
    assert!(e.contains("endorsement certificate"), "{e}");
    assert!(!ak_file.exists(), "an attestation key saved");
    let made = {
        let _read = node_key::EkReadAs::absent();
        let (ak, made) = node_key::NewAk::make(&ident, &tcti).unwrap();
        drop(ak); // the TPM closed
        made
    };
    assert_eq!(made.ek_cert, None);
    assert!(ak_file.exists());
}
