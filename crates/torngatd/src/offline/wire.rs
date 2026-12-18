//! What the two halves of an offline command say to each other (the "offline protocol", version
//! [`OFFLINE`]): frames of one byte of kind, four of length (big endian) and the body, as the
//! local socket's (`torngat_local::frame`), over the controller half's standard input and output.
//! Not the local protocol, and no change to it: both halves are one executable, so the only other
//! version that can ever talk to a half is a copied binary, which `start` refuses.
//!
//! - A message ([`MESSAGE`]) is JSON, `deny_unknown_fields`, at most
//!   [`torngat_local::frame::MAX_FRAME`] bytes. None carries a secret: arguments (fingerprints,
//!   names, addresses), `node.json`, the node's CA certificate, text for the terminal, the
//!   operator's answers to questions that are not secrets (`yes`, the digits of a cluster uid),
//!   paths.
//! - The one secret that crosses is a recovery code, in a frame of its own ([`CODE`]), in either
//!   direction: the code `init` and `new-recovery-code` make (controller half to node half), the
//!   code typed for `restore` (node half to controller half). Its body is the code's text alone,
//!   written from the code's own zeroized text and read into a zeroized buffer, parsed at once
//!   into a [`RecoveryCode`]. [`Code`] and [`Incoming`] have no `Debug` and no `Display`
//!   (`secret_frames_have_no_debug`).
//! - Bytes larger than a message cross from the node half in frames of raw bytes ([`BLOB`]), then
//!   [`ToHalf::BlobEnd`] with their length ([`send_blob`]): the backup a `restore` opens, sealed
//!   (it opens only with the recovery code), with no limit of size but the half's memory, as when
//!   `restore` read the file itself; and the `--tpm-ca` certificates of `init` (public), which the
//!   half bounds.
//! - The join token `init` makes never crosses: the node half makes it, keeps it and sends its
//!   record only (a hash of its secret).
//! - The node's attestation key crosses as its public part only ([`AkMade`]), never its blob;
//!   the answer to its challenge ([`AkAnswer`]) holds the activated credential, a random value
//!   the controller half made for that one check and drops after it, as the join's
//!   `TpmJoinAnswer` does; [`AkAnswer`] has no `Debug`.
//! - Nothing here logs a body, and a refusal names what was wrong, never what was sent.

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::PathBuf;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use torngat_keys::RecoveryCode;
use torngat_local::frame::MAX_FRAME;
use zeroize::Zeroizing;

use torngat_api::Name;

use crate::member::MemberConfig;
use crate::{NodeConfig, Res};

/// The version of this protocol, in `start`. It stays 1 while it changes within a release (as for
/// S1-7b's `init` and `restore`): both halves are one executable, and `start` also names the
/// release, so a half of another build is refused whatever this number says. It is raised only
/// if two builds of one release could ever talk.
pub(crate) const OFFLINE: u32 = 1;
/// A JSON message's frame.
const MESSAGE: u8 = b'm';
/// The frame of a recovery code: made by the controller half, or typed for `restore`.
const CODE: u8 = b'c';
/// A part of the sealed backup `restore` opens, as it is (node half to controller half).
const BLOB: u8 = b'b';
/// The largest body of [`CODE`]: a code is 49 characters.
const CODE_MAX: usize = 256;

/// The release both halves must be of.
pub(crate) fn release() -> &'static str {
    torngat_api::version::LONG
}

/// The command a node half asks its controller half to do, with its public arguments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Command {
    NewRecoveryCode,
    SetAdminKey {
        fingerprint: String,
        name: String,
    },
    RecoverStore {
        show: bool,
        #[serde(default)]
        admin_key: Option<String>,
        #[serde(default)]
        without: Vec<String>,
        #[serde(default)]
        keep: Vec<String>,
    },
    Reset,
    ResetReplaced,
    Init(Box<Init>),
    Restore(Box<Restore>),
}

/// What `init`'s node half asks its controller half to set up: its public arguments, what it read
/// on the node (the boot policy from the event log, the TPM vendor roots from `--tpm-ca`), the
/// request for the node's key it made, and the record of the join token it made (the token stays
/// in the node half).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Init {
    pub name: Name,
    /// `--admin-key`: a fingerprint.
    pub admin_key: String,
    /// Whether nodes must hold their key in an attested TPM.
    pub tpm_required: bool,
    pub boot_policy: torngat_pki::BootPolicy,
    pub roles: std::collections::BTreeSet<torngat_api::node::Role>,
    pub peer_address: SocketAddr,
    /// The record of the join token the node half made and keeps (a hash of its secret).
    pub join_token: torngat_pki::JoinTokenRecord,
    // Not here: the `--tpm-ca` certificates, which follow `start` in [`BLOB`] frames (they can be
    // larger than a message), and the node's key, made once the half asked for it
    // ([`FromHalf::MakeKey`]), after its checks: a refusal leaves nothing of the node.
}

/// What `restore`'s node half asks of its controller half: its public arguments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Restore {
    #[serde(default)]
    pub peer_address: Option<SocketAddr>,
    #[serde(default)]
    pub keep: Vec<Name>,
    /// `--name`, on an empty state directory only.
    #[serde(default)]
    pub name: Option<Name>,
    /// `--admin-key`: a fingerprint.
    pub admin_key: String,
}

/// The node's key, as its node half made it: a request for a certificate (DER), how it is held,
/// and the SHA-256 of its TPM's endorsement key (a TPM key). Never the key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KeyMade {
    pub csr: Vec<u8>,
    pub storage: torngat_pki::KeyStorage,
    #[serde(default)]
    pub ek_sha256: Option<String>,
}

/// A TPM node key's attestation key, made by the node half in the node key's TPM after it, as a
/// join makes it, and saved beside it (`identity/ak.tpmkey`): the public parts the controller half
/// checks, as the join's controller does, and records (#441). Never a key's private part nor its
/// blob.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AkMade {
    /// The attestation key's marshalled `TPMT_PUBLIC`.
    pub ak_public: Vec<u8>,
    /// The node key's marshalled `TPMT_PUBLIC`.
    pub node_key_public: Vec<u8>,
    /// The TPM's endorsement key certificate (DER), if it has one: then the controller half sends
    /// the join's challenge ([`FromHalf::Challenge`]) and the node half answers it
    /// ([`ToHalf::AkAnswer`]).
    #[serde(default)]
    pub ek_cert: Option<Vec<u8>>,
}

/// The join's challenge for the attestation key ([`torngat_attest::Challenge`]): a credential
/// only the TPM of the checked endorsement key, holding that attestation key, can activate, and
/// the nonce over which the attestation key certifies the node key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AkChallenge {
    pub id_object: Vec<u8>,
    pub encrypted_secret: Vec<u8>,
    pub nonce: Vec<u8>,
}

/// The node half's answer to [`AkChallenge`], as a join's (`TpmJoinAnswer`): the activated
/// credential (the random value the controller half made for this one check, worth nothing once
/// checked, never shown: no `Debug`), and the attestation key's certification of the node key.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AkAnswer {
    pub activated_secret: Vec<u8>,
    /// Marshalled `TPMS_ATTEST` and `TPMT_SIGNATURE`.
    pub certify_attest: Vec<u8>,
    pub certify_signature: Vec<u8>,
}

/// What the attestation key that `init` or `restore` records was taken on (#441), for the node
/// half to show.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AkProof {
    /// The join's proof: the TPM's endorsement certificate chains to a vendor root of the
    /// cluster, and the TPM activated the challenge for the attestation key.
    Vendor,
    /// The join's proof, the endorsement certificate taken on the operator's word (no vendor root
    /// of the cluster signs it, or it is not valid now): the attestation key lives in the TPM of
    /// that endorsement key.
    ThisTpm,
    /// The TPM has no endorsement certificate: the attestation key is taken on the operator's
    /// word, as the node key is. A failed read of one refuses instead (Q348 b, Q354 a).
    OperatorWord,
}

/// The first message, from the node half.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Start {
    /// [`OFFLINE`].
    pub offline: u32,
    /// [`release`].
    pub release: String,
    pub command: Command,
    /// `node.json`: none for `init` and a `restore` on an empty state directory.
    #[serde(default)]
    pub node: Option<NodeConfig>,
    /// The node's `identity/ca.pem` (a recovery, a restore in place).
    #[serde(default)]
    pub ca: Option<String>,
    /// The node's `identity/node.pem` (a restore in place).
    #[serde(default)]
    pub node_pem: Option<String>,
}

impl Start {
    pub(crate) fn new(command: Command, node: Option<NodeConfig>, ca: Option<String>) -> Self {
        Self {
            offline: OFFLINE,
            release: release().to_owned(),
            command,
            node,
            ca,
            node_pem: None,
        }
    }
}

/// From the node half to the controller half.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum ToHalf {
    Start(Box<Start>),
    /// The operator's answer to an `ask`.
    Answer {
        line: String,
    },
    /// The node half wrote its part after `found`: the controller half goes on.
    Commit,
    /// The end of the backup's [`BLOB`] frames, and how many bytes they held.
    BlobEnd {
        len: u64,
    },
    /// The node's key, made when the controller half asked ([`FromHalf::MakeKey`]).
    Key(Box<KeyMade>),
    /// After a TPM key ([`ToHalf::Key`]): its attestation key.
    Ak(Box<AkMade>),
    /// The answer to [`FromHalf::Challenge`].
    AkAnswer(Box<AkAnswer>),
}

/// What the controller half found before it changes anything (`member reset`, its
/// `--replaced`): the node half decides, asks and writes `node.json`, then sends `commit`.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Found {
    /// Whether the store or member directory is there.
    #[serde(default)]
    pub dirs: bool,
    /// The control endpoint of the leader a controller that stood down follows (`recover.json`
    /// phase `void`), if it names one.
    #[serde(default)]
    pub void_control: Option<String>,
    /// The copies a restore set aside.
    #[serde(default)]
    pub replaced: Vec<PathBuf>,
}

/// The end of a command the controller half did.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Done {
    /// What it removed.
    #[serde(default)]
    pub removed: Vec<PathBuf>,
    /// The copies a restore set aside, left as they are.
    #[serde(default)]
    pub replaced: Vec<PathBuf>,
}

/// From the controller half to the node half.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum FromHalf {
    /// A line for the operator's standard output.
    Out {
        line: String,
    },
    /// Text for the operator's terminal (standard error), as it is.
    Say {
        text: String,
    },
    /// A question whose answer is not a secret: the node half shows `prompt` and answers.
    Ask {
        prompt: String,
    },
    Found(Found),
    Done(Done),
    /// `restore`: the node half asks the operator for the recovery code, reads the backup, and
    /// sends both: the code ([`CODE`]), then the backup ([`BLOB`] frames, [`ToHalf::BlobEnd`]).
    AskBackup,
    /// `init`, once its checks passed, and `restore` on an empty state directory, once confirmed:
    /// the node half makes the node's key (in the TPM, or in a file when the cluster allows file
    /// keys and there is no TPM) and answers with [`ToHalf::Key`].
    MakeKey {
        tpm_required: bool,
    },
    /// `init` and `restore` on an empty state directory, for a TPM key with an endorsement
    /// certificate ([`AkMade::ek_cert`]): the challenge the node half answers
    /// ([`ToHalf::AkAnswer`]).
    Challenge(Box<AkChallenge>),
    /// `restore` on an empty state directory, before the confirmation: the node half checks that
    /// it can make the key [`FromHalf::MakeKey`] will ask for (a TPM the backup's cluster
    /// requires), and ends the command if not. No answer.
    CheckKey {
        tpm_required: bool,
    },
    /// `restore`: a line for the operator's standard output, shown once `node.json` is written
    /// (one frame each: a cluster's summary can be larger than a message).
    Later {
        line: String,
    },
    /// The end of `init` and `restore`: what the node half checks, then writes in its own
    /// directory.
    SetUp(Box<SetUp>),
    /// The command was refused or failed: why.
    Refused {
        text: String,
    },
}

/// What the controller half of `init` or `restore` set up, for the node half to write in its own
/// directory once it checked it ([`super::check_set_up`]).
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SetUp {
    /// The node's name.
    pub name: Name,
    /// The cluster CA's certificate.
    pub ca_pem: String,
    /// The node's certificate and the CA's, for the key the node half made (none in place: the
    /// node keeps its own).
    #[serde(default)]
    pub chain_pem: Option<String>,
    /// `node.json`'s member section: the controller voter the store was set up with.
    pub member: MemberConfig,
    /// What the attestation key the node's identity records was taken on: a TPM key made here
    /// (none for a file key, nor in place).
    #[serde(default)]
    pub ak_proof: Option<AkProof>,
}

/// A recovery code that crossed in its own frame. No `Debug`, no `Display`.
pub(crate) struct Code(pub RecoveryCode);

/// A frame read: a message, a recovery code, or a part of a backup. No `Debug`, no `Display`.
pub(crate) enum Incoming<T> {
    Message(T),
    Code(Code),
    Blob(Vec<u8>),
}

/// Writes one frame and flushes it.
fn put(w: &mut (impl Write + ?Sized), kind: u8, body: &[u8]) -> Res<()> {
    let len = u32::try_from(body.len())
        .ok()
        .filter(|_| body.len() <= MAX_FRAME)
        .ok_or_else(|| format!("a frame of {} bytes, more than {MAX_FRAME}", body.len()))?;
    w.write_all(&[kind])?;
    w.write_all(&len.to_be_bytes())?;
    w.write_all(body)?;
    w.flush()?;
    Ok(())
}

/// Sends the message `m`.
pub(crate) fn send(w: &mut (impl Write + ?Sized), m: &impl Serialize) -> Res<()> {
    put(w, MESSAGE, &serde_json::to_vec(m)?)
}

/// Sends a recovery code, in its own frame, from its own zeroized text.
pub(crate) fn send_code(w: &mut (impl Write + ?Sized), code: &RecoveryCode) -> Res<()> {
    put(w, CODE, code.encode()?.as_bytes())
}

/// Sends `bytes` (a sealed backup) in [`BLOB`] frames, then [`ToHalf::BlobEnd`].
pub(crate) fn send_blob(w: &mut (impl Write + ?Sized), bytes: &[u8]) -> Res<()> {
    for part in bytes.chunks(MAX_FRAME) {
        put(w, BLOB, part)?;
    }
    send(
        w,
        &ToHalf::BlobEnd {
            len: bytes.len() as u64,
        },
    )
}

/// The next frame; `None` at the end of the input (between frames). A frame cut short, too large,
/// of an unknown kind or whose body does not read is refused, its body never quoted.
pub(crate) fn read<T: DeserializeOwned>(r: &mut (impl Read + ?Sized)) -> Res<Option<Incoming<T>>> {
    let mut kind = [0u8; 1];
    loop {
        match r.read(&mut kind) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    match kind[0] {
        MESSAGE => {
            if len > MAX_FRAME {
                return Err(format!("a frame of {len} bytes, more than {MAX_FRAME}").into());
            }
            let mut body = vec![0; len];
            r.read_exact(&mut body)?;
            let m = serde_json::from_slice(&body)
                .map_err(|e| format!("a message that does not read ({:?})", e.classify()))?;
            Ok(Some(Incoming::Message(m)))
        }
        CODE => {
            if len > CODE_MAX {
                return Err(format!("a recovery code frame of {len} bytes").into());
            }
            let mut body = Zeroizing::new(vec![0; len]);
            r.read_exact(&mut body)?;
            let code = std::str::from_utf8(&body)
                .ok()
                .and_then(|text| RecoveryCode::parse(text).ok())
                .ok_or("a recovery code frame that does not hold a recovery code")?;
            Ok(Some(Incoming::Code(Code(code))))
        }
        BLOB => {
            if len > MAX_FRAME {
                return Err(format!("a frame of {len} bytes, more than {MAX_FRAME}").into());
            }
            let mut body = vec![0; len];
            r.read_exact(&mut body)?;
            Ok(Some(Incoming::Blob(body)))
        }
        k => Err(format!("a frame of unknown kind {k}").into()),
    }
}

/// Checks `start`'s protocol and release against this half's.
pub(crate) fn check(start: &Start) -> Res<()> {
    if start.offline != OFFLINE || start.release != release() {
        return Err(format!(
            "the command was started by a torngatd of another release ({}, offline protocol {}) \
             than its controller half ({}, offline protocol {OFFLINE}): run /usr/bin/torngatd",
            start.release,
            start.offline,
            release()
        )
        .into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    /// `IS` is true only for a type that implements `Debug` (an inherent constant, which wins
    /// over the trait's default when its bound holds).
    struct DebugOf<T: ?Sized>(std::marker::PhantomData<T>);
    trait NoDebug {
        const IS: bool = false;
    }
    impl<T: ?Sized> NoDebug for DebugOf<T> {}
    impl<T: ?Sized + std::fmt::Debug> DebugOf<T> {
        #[allow(dead_code)]
        const IS: bool = true;
    }
    struct DisplayOf<T: ?Sized>(std::marker::PhantomData<T>);
    trait NoDisplay {
        const IS: bool = false;
    }
    impl<T: ?Sized> NoDisplay for DisplayOf<T> {}
    impl<T: ?Sized + std::fmt::Display> DisplayOf<T> {
        #[allow(dead_code)]
        const IS: bool = true;
    }

    /// The frame that carries a recovery code, and what it is read into, can be neither printed
    /// nor logged with `{:?}` or `{}`. (The check itself: `String` is caught.)
    #[test]
    fn secret_frames_have_no_debug() {
        const { assert!(DebugOf::<String>::IS && DisplayOf::<String>::IS) };
        const { assert!(!DebugOf::<Code>::IS && !DisplayOf::<Code>::IS) };
        const { assert!(!DebugOf::<Incoming<ToHalf>>::IS && !DisplayOf::<Incoming<ToHalf>>::IS) };
        const { assert!(!DebugOf::<Incoming<FromHalf>>::IS && !DisplayOf::<Incoming<FromHalf>>::IS) };
        const { assert!(!DebugOf::<FromHalf>::IS && !DebugOf::<ToHalf>::IS) };
        const { assert!(!DebugOf::<AkAnswer>::IS && !DisplayOf::<AkAnswer>::IS) };
    }

    fn code() -> RecoveryCode {
        RecoveryCode::generate().unwrap()
    }

    /// The code crosses alone in its frame, as its text, and is read back as the same code;
    /// a message is JSON in a frame of its own kind.
    #[test]
    fn the_code_crosses_in_its_own_frame() {
        let c = code();
        let mut out = Vec::new();
        send_code(&mut out, &c).unwrap();
        let text = c.encode().unwrap();
        assert_eq!(out[0], CODE);
        assert_eq!(&out[5..], text.as_bytes());
        let Some(Incoming::Code(Code(back))) = read::<FromHalf>(&mut out.as_slice()).unwrap()
        else {
            panic!("not a code");
        };
        assert_eq!(*back.encode().unwrap(), *text);
        let mut out = Vec::new();
        send(&mut out, &FromHalf::Say { text: "x".into() }).unwrap();
        assert_eq!(&out[..5], b"m\x00\x00\x00\x14");
        assert_eq!(&out[5..], br#"{"say":{"text":"x"}}"#);
    }

    /// A frame too large, of an unknown kind, cut short, or whose body does not read is refused,
    /// and the refusal does not quote the body.
    #[test]
    fn a_bad_frame_is_refused_without_its_body() {
        let big = ((MAX_FRAME + 1) as u32).to_be_bytes();
        let mut f = vec![MESSAGE];
        f.extend(big);
        assert!(read::<FromHalf>(&mut f.as_slice()).is_err());
        let e = read::<FromHalf>(&mut &b"z\x00\x00\x00\x00"[..])
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("unknown kind"), "{e}");
        assert!(read::<FromHalf>(&mut &b"m\x00\x00\x00\x09{}"[..]).is_err());
        let e = read::<FromHalf>(&mut &b"m\x00\x00\x00\x0bsecret-text"[..])
            .err()
            .unwrap()
            .to_string();
        assert!(!e.contains("secret"), "{e}");
        let e = read::<FromHalf>(&mut &b"c\x00\x00\x00\x0bsecret-text"[..])
            .err()
            .unwrap()
            .to_string();
        assert!(!e.contains("secret"), "{e}");
        assert!(read::<FromHalf>(&mut &b""[..]).unwrap().is_none());
    }

    /// V1: a `start` of another release or protocol is refused, naming the program to run.
    #[test]
    fn a_half_of_another_release_is_refused() {
        let node: NodeConfig =
            serde_json::from_str(r#"{"role":"agent","name":"n1","controller":"192.0.2.1:7443"}"#)
                .unwrap();
        let mut s = Start::new(Command::Reset, Some(node), None);
        assert!(check(&s).is_ok());
        s.release = "2020.1.0 (old)".into();
        let e = check(&s).unwrap_err().to_string();
        assert!(
            e.contains("another release") && e.contains("/usr/bin/torngatd"),
            "{e}"
        );
        s.release = release().into();
        s.offline = OFFLINE + 1;
        assert!(check(&s).is_err());
    }
}
