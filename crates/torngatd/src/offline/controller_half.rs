//! The controller half of an offline command (`torngatd controller-half`, hidden): run as the
//! controller's user, never root, on the controller's directory, which it holds for the whole
//! command (as the controller program holds it); it reads the node half's messages on its standard
//! input and answers on its standard output ([`super::wire`]). It ends at once when its input
//! closes before it answered (the node half gone): as if killed.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use zeroize::Zeroizing;

use torngat_keys::RecoveryCode;
use torngat_pki::{Ca, TpmPolicy};

use super::Talk;
use super::wire::{self, Command, Done, Found, FromHalf, Incoming, Init, KeyMade, SetUp, ToHalf};
use crate::member::MemberConfig;
use crate::{NodeConfig, Res};

/// `torngatd controller-half`, on the controller's directory `data`.
pub(crate) async fn main(data: PathBuf) -> Res<()> {
    crate::program::refuse_root()?;
    let inbox = Inbox::spawn(std::io::stdin(), Some(gone));
    if serve(&data, inbox, &mut std::io::stdout(), false)
        .await
        .is_err()
    {
        // Told to the node half (`refused`), which shows it: not printed again.
        std::process::exit(1);
    }
    Ok(())
}

/// The program's end when its input closes before it answered: as if killed.
fn gone() -> ! {
    std::process::exit(1)
}

/// The node half's messages, read by a thread of their own: the half ends at once when its input
/// closes before it answered (`gone`, the program's `exit`), whatever it is doing; without it (a
/// half in a test's process) the next read fails instead.
pub(crate) struct Inbox {
    frames: std::sync::mpsc::Receiver<Incoming<ToHalf>>,
    answered: Arc<AtomicBool>,
}

impl Inbox {
    pub(crate) fn spawn(mut input: impl Read + Send + 'static, gone: Option<fn() -> !>) -> Self {
        let (tx, frames) = std::sync::mpsc::channel();
        let answered = Arc::new(AtomicBool::new(false));
        let done = answered.clone();
        std::thread::spawn(move || {
            // A frame that does not read ends the input: what was taken before stays.
            while let Ok(Some(f)) = wire::read::<ToHalf>(&mut input) {
                if tx.send(f).is_err() {
                    return;
                }
            }
            // The end comes first, the sender still held (#139): a read waiting meanwhile is not
            // woken with an error, on which the half would go on and undo what it made (a
            // recovery's copy, removed by its clean-up) while the end runs.
            if let Some(gone) = gone
                && !done.load(Ordering::SeqCst)
            {
                gone();
            }
            drop(tx);
        });
        Self { frames, answered }
    }

    /// The next frame.
    fn frame(&self) -> Res<Incoming<ToHalf>> {
        self.frames
            .recv()
            .map_err(|_| "the node half is gone: nothing more is done".into())
    }

    /// The next message.
    fn next(&self) -> Res<ToHalf> {
        match self.frame()? {
            Incoming::Message(m) => Ok(m),
            _ => Err("the node half sent a frame where a message was due: refused".into()),
        }
    }
}

/// The half talking to its node half.
struct Half<'a> {
    inbox: Inbox,
    out: &'a mut (dyn Write + Send),
}

impl Half<'_> {
    fn send(&mut self, m: &FromHalf) -> Res<()> {
        wire::send(self.out, m)
    }

    /// Bytes the node half sends in [`wire::BLOB`] frames, whole: their end must count them, and
    /// more than `max` bytes is refused (`what` names them).
    fn blob(&mut self, max: usize, what: &str) -> Res<Vec<u8>> {
        let mut bytes = Vec::new();
        loop {
            match self.inbox.frame()? {
                Incoming::Blob(part) if bytes.len().saturating_add(part.len()) <= max => {
                    bytes.extend_from_slice(&part);
                }
                Incoming::Blob(_) => return Err(format!("{what}: more than {max} bytes").into()),
                Incoming::Message(ToHalf::BlobEnd { len }) if len == bytes.len() as u64 => {
                    return Ok(bytes);
                }
                Incoming::Message(ToHalf::BlobEnd { .. }) => {
                    return Err(format!(
                        "{what} did not cross whole: it is refused, as damaged ones are"
                    )
                    .into());
                }
                _ => return Err(format!("the node half did not send {what}").into()),
            }
        }
    }

    /// Says what it found and waits for the node half's `commit`.
    fn found(&mut self, found: Found) -> Res<()> {
        self.send(&FromHalf::Found(found))?;
        match self.inbox.next()? {
            ToHalf::Commit => Ok(()),
            _ => Err("the node half did not answer `commit`: nothing more is done".into()),
        }
    }
}

impl Talk for Half<'_> {
    fn out(&mut self, line: &str) -> Res<()> {
        self.send(&FromHalf::Out { line: line.into() })
    }

    fn say(&mut self, text: &str) -> Res<()> {
        self.send(&FromHalf::Say { text: text.into() })
    }

    fn ask(&mut self, prompt: &str) -> Res<Zeroizing<String>> {
        self.send(&FromHalf::Ask {
            prompt: prompt.into(),
        })?;
        match self.inbox.next()? {
            ToHalf::Answer { line } => Ok(Zeroizing::new(line)),
            _ => Err("the node half did not answer the question".into()),
        }
    }

    fn backup(&mut self) -> Res<(RecoveryCode, Vec<u8>)> {
        self.send(&FromHalf::AskBackup)?;
        let Incoming::Code(wire::Code(code)) = self.inbox.frame()? else {
            return Err("the node half did not send the recovery code".into());
        };
        // No limit but the half's memory (owner's decision Q15 a).
        Ok((code, self.blob(usize::MAX, "the backup")?))
    }

    fn check_key(&mut self, tpm_required: bool) -> Res<()> {
        self.send(&FromHalf::CheckKey { tpm_required })
    }

    fn later(&mut self, line: &str) -> Res<()> {
        self.send(&FromHalf::Later { line: line.into() })
    }

    fn node_key(&mut self, tpm_required: bool) -> Res<KeyMade> {
        self.send(&FromHalf::MakeKey { tpm_required })?;
        match self.inbox.next()? {
            ToHalf::Key(k) => Ok(*k),
            _ => Err("the node half did not send the node's key".into()),
        }
    }

    fn attestation_key(&mut self) -> Res<wire::AkMade> {
        match self.inbox.next()? {
            ToHalf::Ak(a) => Ok(*a),
            _ => Err("the node half did not send the node's attestation key".into()),
        }
    }

    fn challenge(&mut self, challenge: wire::AkChallenge) -> Res<wire::AkAnswer> {
        self.send(&FromHalf::Challenge(Box::new(challenge)))?;
        match self.inbox.next()? {
            ToHalf::AkAnswer(a) => Ok(*a),
            _ => Err("the node half did not answer the attestation key's challenge".into()),
        }
    }
}

/// The most PEM text of `--tpm-ca` the half takes: four times the most DER the store keeps
/// (`tpm_roots::MAX_ROOTS_BYTES`), room for base64, headers and other text.
const MAX_ROOTS_PEM: usize = 4 * torngat_controller::tpm_roots::MAX_ROOTS_BYTES;

/// The half on the controller's directory `data`, with its messages in `inbox`, its answers on
/// `out`: the command `start` names, then `done`, or `refused` with why (also returned).
/// `shared`: `data` is the node's directory too, which the node half holds (tests of one
/// directory).
pub(crate) async fn serve(
    data: &Path,
    inbox: Inbox,
    out: &mut (dyn Write + Send),
    shared: bool,
) -> Res<()> {
    let mut half = Half { inbox, out };
    let (last, result) = match run(&mut half, data, shared).await {
        Ok(last) => (last, Ok(())),
        Err(e) => {
            let text = e.to_string();
            (FromHalf::Refused { text }, Err(e))
        }
    };
    half.inbox.answered.store(true, Ordering::SeqCst);
    half.send(&last)?;
    result
}

/// The command of the first message, on `data` held: its last word, `done` or `set_up`.
async fn run(half: &mut Half<'_>, data: &Path, shared: bool) -> Res<FromHalf> {
    let start = match half.inbox.next()? {
        ToHalf::Start(s) => *s,
        _ => return Err("the node half did not begin with `start`".into()),
    };
    wire::check(&start)?;
    // Made by systemd (`StateDirectory=`) on a node, by the half itself in the child form.
    let _held = if shared {
        None
    } else {
        crate::private_dir(data)?;
        Some(crate::hold_controller_dir(data)?)
    };
    let node = || {
        start
            .node
            .as_ref()
            .ok_or("the node half sent no node.json for a command that needs it")
    };
    let done = match start.command {
        Command::NewRecoveryCode => {
            let code = new_code(data, node()?).await?;
            wire::send_code(half.out, &code)?;
            Done::default()
        }
        Command::SetAdminKey {
            ref fingerprint,
            ref name,
        } => {
            set_admin_key(data, node()?, fingerprint, name).await?;
            Done::default()
        }
        Command::RecoverStore {
            show,
            ref admin_key,
            ref without,
            ref keep,
        } => {
            let asked = (!show)
                .then(|| crate::recover::Asked::parse(admin_key.as_deref(), without, keep))
                .transpose()?;
            crate::recover::recover_with(data, node()?, start.ca.as_deref(), asked, half).await?;
            Done::default()
        }
        Command::Reset => crate::reset::controller_half(data, |f| half.found(f))?,
        Command::ResetReplaced => crate::reset::replaced_half(data, |f| half.found(f))?,
        Command::Init(ref init) => {
            let (code, set_up) = init_half(data, init, half).await?;
            wire::send_code(half.out, &code)?;
            return Ok(FromHalf::SetUp(Box::new(set_up)));
        }
        Command::Restore(ref asked) => {
            let set_up = crate::backup::restore_half(data, &start, asked, half).await?;
            return Ok(FromHalf::SetUp(Box::new(set_up)));
        }
    };
    Ok(FromHalf::Done(done))
}

/// `init`'s half, in the controller's directory `data`, which must hold nothing of a controller:
/// the cluster CA and the node's certificate (for the key the node half made; the server
/// certificates are the serving program's, made at its first start), the store as its first member's, its member key and pin, the platform key, a recovery
/// code, and every setting of the cluster. The code made, and what the node half writes.
async fn init_half(data: &Path, init: &Init, half: &mut Half<'_>) -> Res<(RecoveryCode, SetUp)> {
    crate::fresh_controller(data)?;
    let admin_keys = crate::admin_keys_from(&init.admin_key, crate::ADMIN_KEY_NAME)?;
    // Vendor roots for TPM endorsement certificates (the `--tpm-ca` files, PEM): checked as the
    // store keeps them before the node's key is asked for, so that a refusal leaves nothing of
    // the node nor of the controller.
    let pem = half.blob(MAX_ROOTS_PEM, "--tpm-ca")?;
    let roots = if pem.is_empty() {
        Vec::new()
    } else {
        torngat_pki::pem_certs(&pem).map_err(|_| "--tpm-ca: expected PEM certificates")?
    };
    torngat_controller::tpm_roots::encode(&roots).map_err(|e| format!("--tpm-ca: {e}"))?;
    let key = half.node_key(init.tpm_required)?;
    let ak = crate::own_ak::take(half, &key, &roots)?;
    let ca = Ca::generate()?;
    // The node's unique id: one for its identity and its record (#181).
    let node_uid = uuid::Uuid::now_v7();
    let (identity, chain_pem) =
        crate::set_up_controller(data, &ca, (&init.name, node_uid), &key, ak.as_ref())?;
    let store = crate::open_store(data, crate::Cluster::New, torngat_members::FIRST_ID).await?;
    let setup = async {
        // Its own peer key, written durably before its pin (#144, S1-3).
        let member_key =
            crate::member_key::MemberKey::load_or_make(data, torngat_members::FIRST_ID)?;
        let platform_key = crate::load_platform_key(&store, data).await?;
        let code = crate::backup::new_code(&store, &platform_key).await?;
        let put = |key, value| store.put(key, value, torngat_store::Precondition::Absent);
        put(
            torngat_controller::keys::tpm_policy()?,
            serde_json::to_vec(&TpmPolicy {
                required: init.tpm_required,
            })?,
        )
        .await?;
        put(
            torngat_controller::keys::boot_policy()?,
            serde_json::to_vec(&init.boot_policy)?,
        )
        .await?;
        // The administrator key's fingerprint (the key is only on the administrator's machine)
        // and the TPM vendor roots: cluster state, which backups carry.
        put(
            torngat_apiserver::admin_keys::admin_keys_key()?,
            admin_keys.encode()?,
        )
        .await?;
        torngat_controller::tpm_roots::write(&store, &roots).await?;
        // The cluster level starts at this release: the only member runs it.
        let level = torngat_controller::level::own().ok_or("this build has no release version")?;
        torngat_members::level::write_first(&store, level).await?;
        torngat_controller::identity::enroll(&store, &init.name, &identity).await?;
        // This node is the store's first member (Raft id 1, as the store was opened), a
        // controller voter, at the peer address `init` requires; the next member takes id 2.
        torngat_members::init_first(
            &store,
            torngat_members::NewMember {
                node: init.name.clone(),
                kind: torngat_api::node::MemberKind::Controller,
                address: Some(init.peer_address),
                spki_sha256: identity.spki_sha256.clone(),
            },
            time::OffsetDateTime::now_utc(),
        )
        .await?;
        // Its member key, pinned with its record: its peer certificates are only for it.
        torngat_members::pin(&store, torngat_members::FIRST_ID, &member_key.spki_sha256()).await?;
        // The store's history: every node's `Sync` stream names it.
        torngat_controller::sync_history::ensure_history(&store).await?;
        // The operators' own organization (#553), empty.
        torngat_apiserver::ensure_platform_organization(&store).await?;
        // Server-side, so that the agent's registration only finds it and keeps its roles.
        torngat_controller::create_first_node(&store, &init.name, node_uid, init.roles.clone())
            .await?;
        // The join token the node half made: its record only (a hash of its secret).
        put(
            torngat_controller::keys::join_token(&init.join_token.id)?,
            serde_json::to_vec(&init.join_token)?,
        )
        .await?;
        Res::Ok(code)
    }
    .await;
    store.shutdown().await?;
    let code = setup?;
    let member = MemberConfig::controller(torngat_members::FIRST_ID, crate::store_uid(data)?);
    Ok((
        code,
        SetUp {
            name: init.name.clone(),
            ca_pem: ca.cert_pem().to_owned(),
            chain_pem: Some(chain_pem),
            member,
            ak_proof: ak.map(|a| a.proof),
        },
    ))
}

/// `new-recovery-code`'s half: a new code registered in the store of the stopped controller
/// `node`, which must be its only voter.
async fn new_code(data: &Path, node: &NodeConfig) -> Res<torngat_keys::RecoveryCode> {
    let store = crate::open_offline(data, node).await?;
    let made = async {
        let platform_key = crate::load_platform_key(&store, data).await?;
        crate::backup::new_code(&store, &platform_key).await
    }
    .await;
    store.shutdown().await?;
    made
}

/// `set-admin-key`'s half: the administrator keys of the stopped controller `node`, the only voter
/// of its store, replaced by `fingerprint` named `name` ([`crate::replace_admin_keys`]).
async fn set_admin_key(data: &Path, node: &NodeConfig, fingerprint: &str, name: &str) -> Res<()> {
    let keys = crate::admin_keys_from(fingerprint, name)?;
    let store = crate::open_offline(data, node).await?;
    let written = crate::replace_admin_keys(&store, &keys).await;
    match (written, store.shutdown().await) {
        (Ok(()), Ok(())) => Ok(()),
        (Ok(()), Err(e)) => {
            Err(format!("the key was set; stopping the store then failed: {e}").into())
        }
        // Not known whether the write was applied: running the command again settles it.
        (Err(e), Ok(())) => {
            Err(format!("the administrator key may not be set ({e}): run the command again").into())
        }
        (Err(e), Err(s)) => Err(format!(
            "the administrator key may not be set ({e}): run the command again (stopping the \
             store failed too: {s})"
        )
        .into()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    /// Whether `code` prints to standard output: `print!`, `println!`, `dbg!` (`eprint!` and
    /// `eprintln!` write to standard error) or `stdout()`.
    fn prints(code: &str) -> Option<&str> {
        for name in ["print!(", "println!(", "dbg!(", "stdout()"] {
            let mut from = 0;
            while let Some(at) = code[from..].find(name) {
                let at = from + at;
                let before = code[..at].chars().next_back();
                if !before.is_some_and(|c| c.is_alphanumeric() || c == '_') {
                    return Some(&code[at..(at + 60).min(code.len())]);
                }
                from = at + name.len();
            }
        }
        None
    }

    /// `text` without its unit tests.
    fn without_tests(text: &str) -> &str {
        text.split("#[cfg(test)]\nmod tests").next().unwrap()
    }

    /// The body of `fn name` in `code`, up to the end of its block.
    fn body<'a>(code: &'a str, name: &str) -> &'a str {
        let at = code
            .find(&format!("fn {name}("))
            .unwrap_or_else(|| panic!("no fn {name}"));
        let rest = &code[at..];
        &rest[..rest.find("\n}\n").unwrap()]
    }

    /// The controller half's standard output is the protocol ([`super::wire`]): nothing on its
    /// path writes there but its `main`, which hands it to `serve`. A scan of the modules it runs
    /// and of the functions it calls in `main.rs` and `backup.rs` (not a proof: what those call in
    /// other crates is not scanned, and none of them prints).
    #[test]
    fn the_half_s_standard_output_is_the_protocol_only() {
        let own = without_tests(include_str!("controller_half.rs"));
        let main_body = body(own, "main");
        let rest = &own[own.find(main_body).unwrap() + main_body.len()..];
        assert!(
            main_body.contains("serve(&data, inbox, &mut std::io::stdout(), false)"),
            "main hands its standard output to serve"
        );
        assert_eq!(prints(rest), None);
        for (file, text) in [
            ("recover.rs", include_str!("../recover.rs")),
            ("reset.rs", include_str!("../reset.rs")),
            ("member.rs", include_str!("../member.rs")),
            ("kept.rs", include_str!("../kept.rs")),
            ("member_key.rs", include_str!("../member_key.rs")),
            ("meeting.rs", include_str!("../meeting.rs")),
            ("replaced.rs", include_str!("../replaced.rs")),
        ] {
            assert_eq!(prints(without_tests(text)), None, "{file}");
        }
        let main = without_tests(include_str!("../main.rs"));
        for f in [
            "open_offline",
            "load_platform_key",
            "replace_admin_keys",
            "admin_keys_from",
            "private_dir",
            "hold_state",
            "hold_controller_dir",
            "hold",
            "check_stored_settings",
            "leading",
            "node_name",
            "platform_key_path",
            "remove_if_any",
            "replace_private",
            // `init` and `restore` (S1-7b).
            "fresh_controller",
            "set_up_controller",
            "open_store",
            "open_store_unled",
            "store_uid",
            "check_admin_keys",
        ] {
            assert_eq!(prints(body(main, f)), None, "main.rs: {f}");
        }
        let backup = without_tests(include_str!("../backup.rs"));
        for f in [
            "new_code",
            "role_holders_in",
            "set_roles",
            "without_renewal_token",
            // What the recovery drops as the restore does (#240).
            "kept_value",
            "without_membership_report",
            // `restore` (S1-7b).
            "restore_half",
            "decode",
            "check_in_place",
            "identity_in_place",
            "record_of_key",
            "ca_held",
            "keys_in_place",
            "old_controllers",
            "old_controllers_note",
            "check",
            "fill",
            "standby_lines",
            "controller_lines",
        ] {
            assert_eq!(prints(body(backup, f)), None, "backup.rs: {f}");
        }
    }

    /// #139: an input that closes before the half answered ends the half before anything else is
    /// done: a read waiting meanwhile is not woken with an error (on which a recovery removed its
    /// copy before the process ended, a cut recovery then left nothing to finish). The end here
    /// never returns, as the program's `exit` does not.
    #[test]
    fn a_closed_input_ends_the_half_before_a_waiting_read_fails() {
        use super::*;
        fn never() -> ! {
            loop {
                std::thread::park();
            }
        }
        let (r, w) = std::io::pipe().unwrap();
        let inbox = Inbox::spawn(r, Some(never));
        drop(w);
        let read = inbox
            .frames
            .recv_timeout(std::time::Duration::from_millis(500));
        assert!(
            matches!(read, Err(std::sync::mpsc::RecvTimeoutError::Timeout)),
            "the read went on: {:?}",
            read.map(|_| "a frame")
        );
    }

    /// B2 (#144 step 1, S1-7b): a backup larger than a frame crosses whole, after the code, in
    /// frames of at most 64 KiB; one whose end does not count the bytes that crossed is refused as
    /// a damaged backup, and one whose node half is gone before its end is refused too.
    #[test]
    fn a_backup_crosses_in_frames_whole_or_not_at_all() {
        use super::*;
        use torngat_local::frame::MAX_FRAME;
        let backup: Vec<u8> = (0..3 * MAX_FRAME + 7).map(|i| (i % 251) as u8).collect();
        let half = |write: &dyn Fn(&mut std::io::PipeWriter)| {
            let (r, mut w) = std::io::pipe().unwrap();
            let inbox = Inbox::spawn(r, None);
            write(&mut w);
            drop(w);
            let mut out = Vec::new();
            let mut half = Half {
                inbox,
                out: &mut out,
            };
            let got = half.backup().map(|(_, b)| b);
            // It asked for them first.
            assert!(out.starts_with(b"m"));
            got
        };
        let code = RecoveryCode::generate().unwrap();
        let whole = half(&|w| {
            wire::send_code(w, &code).unwrap();
            wire::send_blob(w, &backup).unwrap();
        });
        assert!(whole.unwrap() == backup, "not whole");
        let short = half(&|w| {
            wire::send_code(w, &code).unwrap();
            for part in backup[..2 * MAX_FRAME].chunks(MAX_FRAME) {
                w.write_all(b"b").unwrap();
                w.write_all(&(part.len() as u32).to_be_bytes()).unwrap();
                w.write_all(part).unwrap();
            }
            wire::send(
                w,
                &ToHalf::BlobEnd {
                    len: backup.len() as u64,
                },
            )
            .unwrap();
        });
        // Never the backup in a failure's message: it is 196 KiB.
        let Err(e) = short else {
            panic!("a short backup was taken");
        };
        let e = e.to_string();
        assert!(e.contains("did not cross whole"), "{e}");
        let cut = half(&|w| {
            wire::send_code(w, &code).unwrap();
            // A frame of 4 bytes, cut after 2.
            w.write_all(&[b'b', 0, 0, 0, 4, 1, 2]).unwrap();
        });
        let Err(e) = cut else {
            panic!("a cut backup was taken");
        };
        let e = e.to_string();
        assert!(e.contains("node half is gone"), "{e}");
    }

    /// N1: the controller half refuses to run as root before it reads anything (the first thing
    /// its command does).
    #[test]
    fn the_controller_half_never_runs_as_root() {
        let text = include_str!("controller_half.rs");
        let code = text.split("#[cfg(test)]\nmod tests").next().unwrap();
        let start = "pub(crate) async fn main(data: PathBuf) -> Res<()>";
        let at = code.find(start).unwrap() + start.len();
        let body = code[at..].trim_start().strip_prefix('\u{7b}').unwrap();
        assert!(
            body.trim_start()
                .starts_with("crate::program::refuse_root()?;")
        );
    }
}
