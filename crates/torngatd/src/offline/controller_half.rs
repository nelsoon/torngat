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

use super::Talk;
use super::wire::{self, Command, Done, Found, FromHalf, Incoming, ToHalf};
use crate::{NodeConfig, Res};

/// `torngatd controller-half`, on the controller's directory `data`.
pub(crate) async fn main(data: PathBuf) -> Res<()> {
    crate::program::refuse_root()?;
    let inbox = Inbox::spawn(std::io::stdin(), true);
    if serve(&data, inbox, &mut std::io::stdout(), false)
        .await
        .is_err()
    {
        // Told to the node half (`refused`), which shows it: not printed again.
        std::process::exit(1);
    }
    Ok(())
}

/// The node half's messages, read by a thread of their own: the half ends at once when its input
/// closes before it answered (`exit`), whatever it is doing; without `exit` (a half in a test's
/// process) the next read fails instead.
pub(crate) struct Inbox {
    messages: std::sync::mpsc::Receiver<Res<ToHalf>>,
    answered: Arc<AtomicBool>,
}

impl Inbox {
    pub(crate) fn spawn(mut input: impl Read + Send + 'static, exit: bool) -> Self {
        let (tx, messages) = std::sync::mpsc::channel();
        let answered = Arc::new(AtomicBool::new(false));
        let done = answered.clone();
        std::thread::spawn(move || {
            loop {
                let m = match wire::read::<ToHalf>(&mut input) {
                    Ok(Some(Incoming::Message(m))) => Ok(m),
                    Ok(Some(Incoming::MadeCode(_))) => {
                        Err("a frame a controller half never takes".into())
                    }
                    Ok(None) | Err(_) => break,
                };
                let bad = m.is_err();
                if tx.send(m).is_err() || bad {
                    return;
                }
            }
            if exit && !done.load(Ordering::SeqCst) {
                std::process::exit(1);
            }
        });
        Self { messages, answered }
    }

    /// The next message.
    fn next(&self) -> Res<ToHalf> {
        self.messages
            .recv()
            .map_err(|_| "the node half is gone: nothing more is done")?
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
}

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
        Ok(done) => (FromHalf::Done(done), Ok(())),
        Err(e) => {
            let text = e.to_string();
            (FromHalf::Refused { text }, Err(e))
        }
    };
    half.inbox.answered.store(true, Ordering::SeqCst);
    half.send(&last)?;
    result
}

/// The command of the first message, on `data` held.
async fn run(half: &mut Half<'_>, data: &Path, shared: bool) -> Res<Done> {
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
        Some(crate::hold_state(data)?)
    };
    let node = &start.node;
    match start.command {
        Command::NewRecoveryCode => {
            let code = new_code(data, node).await?;
            wire::send_code(half.out, &code)?;
            Ok(Done::default())
        }
        Command::SetAdminKey { fingerprint, name } => {
            set_admin_key(data, node, &fingerprint, &name).await?;
            Ok(Done::default())
        }
        Command::RecoverStore {
            show,
            admin_key,
            without,
            keep,
        } => {
            let asked = (!show)
                .then(|| crate::recover::Asked::parse(admin_key.as_deref(), &without, &keep))
                .transpose()?;
            crate::recover::recover_with(data, node, start.ca.as_deref(), asked, half).await?;
            Ok(Done::default())
        }
        Command::Reset => crate::reset::controller_half(data, |f| half.found(f)),
        Command::ResetReplaced => crate::reset::replaced_half(data, |f| half.found(f)),
    }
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
