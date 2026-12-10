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
//! - The recovery code made by `new-recovery-code` is the one secret that crosses (in S1-7a), in a
//!   frame of its own ([`MADE_CODE`]): its body is the code's text alone, written from the code's
//!   own zeroized text and read into a zeroized buffer, parsed at once into a
//!   [`RecoveryCode`]. [`MadeCode`] and [`Incoming`] have no `Debug` and no `Display`
//!   (`secret_frames_have_no_debug`).
//! - Nothing here logs a body, and a refusal names what was wrong, never what was sent.

use std::io::{Read, Write};
use std::path::PathBuf;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use torngat_keys::RecoveryCode;
use torngat_local::frame::MAX_FRAME;
use zeroize::Zeroizing;

use crate::{NodeConfig, Res};

/// The version of this protocol, in `start`.
pub(crate) const OFFLINE: u32 = 1;
/// A JSON message's frame.
const MESSAGE: u8 = b'm';
/// The frame of a recovery code made by the controller half.
const MADE_CODE: u8 = b'c';
/// The largest body of [`MADE_CODE`]: a code is 49 characters.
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
    /// `node.json`.
    pub node: NodeConfig,
    /// The node's `identity/ca.pem` (a recovery only).
    #[serde(default)]
    pub ca: Option<String>,
}

impl Start {
    pub(crate) fn new(command: Command, node: NodeConfig, ca: Option<String>) -> Self {
        Self {
            offline: OFFLINE,
            release: release().to_owned(),
            command,
            node,
            ca,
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
    /// The command was refused or failed: why.
    Refused {
        text: String,
    },
}

/// The recovery code the controller half made. No `Debug`, no `Display`.
pub(crate) struct MadeCode(pub RecoveryCode);

/// A frame read: a message, or the code made. No `Debug`, no `Display`.
pub(crate) enum Incoming<T> {
    Message(T),
    MadeCode(MadeCode),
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

/// Sends the recovery code made, in its own frame, from its own zeroized text.
pub(crate) fn send_code(w: &mut (impl Write + ?Sized), code: &RecoveryCode) -> Res<()> {
    put(w, MADE_CODE, code.encode()?.as_bytes())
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
        MADE_CODE => {
            if len > CODE_MAX {
                return Err(format!("a recovery code frame of {len} bytes").into());
            }
            let mut body = Zeroizing::new(vec![0; len]);
            r.read_exact(&mut body)?;
            let code = std::str::from_utf8(&body)
                .ok()
                .and_then(|text| RecoveryCode::parse(text).ok())
                .ok_or("a recovery code frame that does not hold a recovery code")?;
            Ok(Some(Incoming::MadeCode(MadeCode(code))))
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
        const { assert!(!DebugOf::<MadeCode>::IS && !DisplayOf::<MadeCode>::IS) };
        const { assert!(!DebugOf::<Incoming<FromHalf>>::IS && !DisplayOf::<Incoming<FromHalf>>::IS) };
        const { assert!(!DebugOf::<FromHalf>::IS && !DebugOf::<ToHalf>::IS) };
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
        assert_eq!(out[0], MADE_CODE);
        assert_eq!(&out[5..], text.as_bytes());
        let Some(Incoming::MadeCode(MadeCode(back))) =
            read::<FromHalf>(&mut out.as_slice()).unwrap()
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
        let mut s = Start::new(Command::Reset, node, None);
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
