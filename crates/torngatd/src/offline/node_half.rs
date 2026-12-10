//! The node half of an offline command: the process the operator starts, as root. It holds the
//! node's state directory and the terminal, reads and writes `node.json`, starts the controller
//! half ([`super::Launch`]) and relays it: what it says to show, what it asks to answer, the
//! recovery code it made to print. It opens nothing under the controller's directory: a scan of
//! this file keeps the controller's crates and paths out of it
//! (`the_node_half_names_nothing_of_the_controller`, not a proof), and what the half hands back
//! is checked before it is used (an address it writes in `node.json`, a recovery code).

use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use super::wire::{Command, Done, Found, FromHalf, Incoming, Start, ToHalf};
use super::{Launch, Running, clean};
use crate::reset::Reset;
use crate::{NodeConfig, Res, Role, member};

/// The admin token's file, where `init` wrote it before administrator keys.
const ADMIN_TOKEN: &str = "admin-token";
/// Where `new-admin-token` wrote a new token before administrator keys.
const ADMIN_TOKEN_NEXT: &str = "admin-token.new";

/// The operator's answer to a question.
type Answer<'a> = &'a mut dyn FnMut() -> Res<Zeroizing<String>>;

/// What the controller half said that ends a step of the command.
enum Heard {
    Found(Found),
    Code(super::wire::MadeCode),
    Done(Done),
}

/// Whether `command` takes `frame` from its controller half: each command its own list.
fn takes(command: &Command, frame: &Incoming<FromHalf>) -> bool {
    match frame {
        Incoming::Message(FromHalf::Done(_) | FromHalf::Refused { .. }) => true,
        Incoming::Message(FromHalf::Out { .. } | FromHalf::Say { .. } | FromHalf::Ask { .. }) => {
            matches!(command, Command::RecoverStore { .. })
        }
        Incoming::Message(FromHalf::Found(_)) => {
            matches!(command, Command::Reset | Command::ResetReplaced)
        }
        Incoming::MadeCode(_) => matches!(command, Command::NewRecoveryCode),
    }
}

/// Relays `half`, doing `command`, until it says what ends a step: its text shown, its questions
/// asked (`answer`), a refusal returned as the error.
fn hear(half: &mut Running, command: &Command, answer: Answer<'_>) -> Res<Heard> {
    loop {
        let frame = half.read()?;
        if !takes(command, &frame) {
            return Err(
                "the controller half sent what this command does not take: refused, nothing more \
                 is done"
                    .into(),
            );
        }
        match frame {
            Incoming::Message(FromHalf::Out { line }) => println!("{}", clean(&line)),
            Incoming::Message(FromHalf::Say { text }) => eprint!("{}", clean(&text)),
            Incoming::Message(FromHalf::Ask { prompt }) => {
                eprint!("{}", clean(&prompt));
                let line = answer()?;
                half.send(&ToHalf::Answer {
                    line: line.as_str().to_owned(),
                })?;
            }
            Incoming::Message(FromHalf::Refused { text }) => return Err(clean(&text).into()),
            Incoming::Message(FromHalf::Found(f)) => return Ok(Heard::Found(f)),
            Incoming::Message(FromHalf::Done(d)) => return Ok(Heard::Done(d)),
            Incoming::MadeCode(c) => return Ok(Heard::Code(c)),
        }
    }
}

/// [`hear`], which must end with `done`.
fn done(half: &mut Running, command: &Command, answer: Answer<'_>) -> Res<Done> {
    match hear(half, command, answer)? {
        Heard::Done(d) => Ok(d),
        _ => Err("the controller half did not end its command: refused".into()),
    }
}

/// [`hear`], which must end with what the half found (a reset's first step).
fn found(half: &mut Running, command: &Command) -> Res<Found> {
    match hear(half, command, &mut unasked)? {
        Heard::Found(f) => Ok(f),
        _ => Err("the controller half did not say what it found: refused".into()),
    }
}

/// A path the controller half named, as shown to the operator ([`clean`]).
fn shown(p: &Path) -> String {
    clean(&p.display().to_string())
}

/// A command that asks nothing.
fn unasked() -> Res<Zeroizing<String>> {
    Err("the controller half asked a question this command does not ask".into())
}

/// `node.json` of a controller; refused on any other node, before anything is started.
fn controller_node(data: &Path) -> Res<NodeConfig> {
    let cfg = crate::node_config(data)?;
    if cfg.role != Role::Controller {
        return Err("this node is not a controller".into());
    }
    Ok(cfg)
}

/// `torngatd new-recovery-code`: a new recovery code, made by the controller half in the store of
/// this stopped controller, printed here. The half sends the code once the store holds it and is
/// stopped: it is printed as soon as it comes, and the half's `done` that follows only confirms
/// (a half that ends before it still leaves the code printed, the one now in force).
pub(crate) fn new_recovery_code(data: &Path, launch: &Launch) -> Res<()> {
    new_code_shown(data, launch, |code| {
        crate::backup::print_code(code)?;
        println!("Backups made before still need the old code.");
        Ok(())
    })
}

/// [`new_recovery_code`], the code shown by `show`.
fn new_code_shown(
    data: &Path,
    launch: &Launch,
    show: impl FnOnce(&torngat_keys::RecoveryCode) -> Res<()>,
) -> Res<()> {
    let _held = crate::hold_state(data)?;
    let command = Command::NewRecoveryCode;
    let mut half = launch.start(Start::new(command.clone(), controller_node(data)?, None))?;
    let code = match hear(&mut half, &command, &mut unasked)? {
        Heard::Code(c) => c,
        _ => return Err("the controller half made no recovery code".into()),
    };
    show(&code.0)?;
    drop(code);
    match done(&mut half, &command, &mut unasked) {
        Ok(_) => {
            half.finish();
            Ok(())
        }
        Err(e) => Err(format!(
            "the recovery code above is the new one, registered in the store; the controller \
             half then ended without its last word ({e})"
        )
        .into()),
    }
}

/// `torngatd set-admin-key`: this stopped controller's administrator keys replaced by
/// `fingerprint` named `name`, by the controller half.
pub(crate) fn set_admin_key(
    data: &Path,
    fingerprint: &str,
    name: &str,
    launch: &Launch,
) -> Res<()> {
    crate::admin_keys_from(fingerprint, name)?;
    let _held = crate::hold_state(data)?;
    let command = Command::SetAdminKey {
        fingerprint: fingerprint.into(),
        name: name.into(),
    };
    let mut half = launch.start(Start::new(command.clone(), controller_node(data)?, None))?;
    done(&mut half, &command, &mut unasked)?;
    half.finish();
    println!(
        "The administrator key is now {fingerprint} ({name}); every other key is refused. Start \
         torngatd again."
    );
    Ok(())
}

/// `torngatd recover-store` (`command`): the recovery by the controller half, its prompt shown and
/// its confirmation read here.
pub(crate) fn recover_store(data: &Path, command: Command, launch: &Launch) -> Res<()> {
    let _held = crate::hold_state(data)?;
    let cfg = crate::node_config(data)?;
    if cfg.role != Role::Controller {
        return Err(
            "this node is not a controller: a recovery runs on a controller that was a voter of \
             its store"
                .into(),
        );
    }
    // A recovery checks the cluster CA it holds against the node's own; the half requires it
    // only there (a swap cut short is finished without it).
    let ca = match &command {
        Command::RecoverStore { show: false, .. } => {
            let file = data.join("identity").join("ca.pem");
            match std::fs::read_to_string(&file) {
                Ok(ca) => Some(ca),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(format!("{}: {e}", file.display()).into()),
            }
        }
        _ => None,
    };
    let mut half = launch.start(Start::new(command.clone(), cfg, ca))?;
    done(&mut half, &command, &mut crate::read_line)?;
    half.finish();
    Ok(())
}

/// `host:port`, as `node.json` keeps the controller address: a host that is not empty and a port.
pub(crate) fn controller_address(s: &str) -> Res<String> {
    let ok = s
        .rsplit_once(':')
        .is_some_and(|(h, p)| !h.is_empty() && !h.contains('/') && p.parse::<u16>().is_ok());
    if !ok {
        return Err(format!(
            "--controller takes the control endpoint as host:port (got {s:?}), e.g. \
             192.0.2.1:7443"
        )
        .into());
    }
    Ok(s.to_owned())
}

/// `torngatd member reset` on the node whose state directory is `data` (see [`crate::reset`]):
/// `controller` is `--controller`; `answer` reads the confirmation (asked on a node whose role is
/// the controller's only). The controller half first says what its directory holds and holds it;
/// this half then decides, asks, and writes `node.json` (an agent's role, no section, the mark),
/// and only then lets the half wipe; it removes the admin token files last.
pub(crate) fn reset(
    data: &Path,
    controller: Option<&str>,
    answer: Answer<'_>,
    launch: &Launch,
) -> Res<Reset> {
    let _running = crate::hold_state(data)?;
    let cfg = crate::node_config(data)?;
    let given = match (cfg.role, controller) {
        (Role::Agent, Some(_)) => {
            return Err(
                "--controller is for a node whose role is the controller's: this node dials \
                 the controller address its node.json has"
                    .into(),
            );
        }
        (_, c) => c.map(controller_address).transpose()?,
    };
    let command = Command::Reset;
    let mut half = launch.start(Start::new(command.clone(), cfg.clone(), None))?;
    let found = found(&mut half, &command)?;
    // Written in node.json below: a socket address, as `recover.json` holds it, or refused.
    let void = found
        .void_control
        .as_deref()
        .map(|v| {
            v.parse::<std::net::SocketAddr>()
                .map(|a| a.to_string())
                .map_err(|_| "the controller half named a leader that is not an address: refused")
        })
        .transpose()?;
    let dials = match cfg.role {
        Role::Agent => None,
        // Given, or the one it had, or, for one that stood down, the leader that refused its
        // recovery.
        Role::Controller => match given.or_else(|| cfg.controller.clone()).or(void) {
            Some(c) => Some(c),
            None => {
                return Err(
                    "this node is a controller with no controller address to dial once it is a \
                     plain node (the cluster's first controller): give the control endpoint of \
                     the controller it is to follow with --controller <host:port>"
                        .into(),
                );
            }
        },
    };
    let tokens = [ADMIN_TOKEN, ADMIN_TOKEN_NEXT].map(|f| data.join(f));
    if cfg.member.is_none() && dials.is_none() && !found.dirs && !tokens.iter().any(|p| p.exists())
    {
        return Err(
            "nothing to reset: node.json has no member section, and there is no store \
             directory, member directory or admin token file"
                .into(),
        );
    }
    let section = cfg
        .member
        .as_ref()
        .map(|m| (m.id, m.cluster.clone(), m.kind));
    if let Some(dials) = &dials {
        let what = match &section {
            Some((id, cluster, _)) => format!("member {id} of the store of cluster {cluster}"),
            None => "a controller without a member section".to_owned(),
        };
        eprint!(
            "This node is a controller: {what}. The reset deletes here its copy of the store, its \
             member certificates, the cluster CA's key, the platform key and the admin token \
             files, and makes it a plain node that dials {dials}. If this controller still is \
             one of its cluster's, the cluster loses it, and if it is the cluster's only one, \
             the cluster is gone. Type yes: "
        );
        if answer()?.trim() != "yes" {
            return Err("this node is a controller, and was not reset (not confirmed)".into());
        }
    }
    // As a leave: `node.json` first (with the mark of what it held, and an agent's role on a
    // controller, so that nothing reads its role as the controller's once its keys are gone),
    // then the controller half's wipe.
    let marked = NodeConfig {
        role: Role::Agent,
        controller: dials.clone().or(cfg.controller.clone()),
        cleared_member: cfg
            .member
            .as_ref()
            .map(member::Cleared::of)
            .or(cfg.cleared_member.clone()),
        ..cfg.clone()
    };
    // A controller address given: the node dials it, not a list of the cluster it leaves (as
    // `set-controller`, the list first).
    let list = data.join(torngat_agent::controllers::LIST_FILE);
    let forgot = controller.is_some() && crate::forget_controllers(data)?;
    member::write_section(data, &marked, None)?;
    half.send(&ToHalf::Commit)?;
    let done = done(&mut half, &command, &mut unasked)?;
    half.finish();
    let mut wiped = done.removed;
    if forgot {
        wiped.push(list);
    }
    // Whatever the role: a reset cut before this point leaves an agent's role in `node.json`, and
    // its rerun must still remove them.
    for p in tokens {
        if crate::remove_if_any(&p)? {
            wiped.push(p);
        }
    }
    std::fs::File::open(data)?.sync_all()?;
    Ok(Reset {
        section,
        wiped,
        dials,
        replaced: done.replaced,
    })
}

/// `torngatd member reset --replaced`: the copies a restore set aside, listed by the controller
/// half, deleted by it once the operator confirmed (`answer`). The copies deleted.
pub(crate) fn reset_replaced(
    data: &Path,
    answer: Answer<'_>,
    launch: &Launch,
) -> Res<Vec<PathBuf>> {
    let _running = crate::hold_state(data)?;
    let command = Command::ResetReplaced;
    let mut half = launch.start(Start::new(command.clone(), crate::node_config(data)?, None))?;
    let found = found(&mut half, &command)?;
    eprintln!("Copies of old stores set aside by a restore (they hold wrapped keys):");
    for p in &found.replaced {
        eprintln!("    {}", shown(p));
    }
    eprint!("Delete them for good? Type yes: ");
    if answer()?.trim() != "yes" {
        return Err("nothing deleted (not confirmed)".into());
    }
    half.send(&ToHalf::Commit)?;
    let done = done(&mut half, &command, &mut unasked)?;
    half.finish();
    Ok(done.removed)
}

/// `torngatd member reset`: [`reset`] (or [`reset_replaced`]), and what it removed.
pub(crate) fn reset_cmd(
    data: &Path,
    controller: Option<&str>,
    replaced: bool,
    launch: &Launch,
) -> Res<()> {
    if replaced {
        for p in reset_replaced(data, &mut crate::read_line, launch)? {
            println!("Deleted {}.", shown(&p));
        }
        return Ok(());
    }
    let r = reset(data, controller, &mut crate::read_line, launch)?;
    if let Some((id, cluster, _)) = &r.section {
        println!(
            "Removed from node.json: membership of the store as member {id} of cluster {cluster}."
        );
    }
    for d in &r.wiped {
        println!("Removed {}.", shown(d));
    }
    if let Some(c) = &r.dials {
        println!("This node is a plain node now; its agent dials the controller at {c}.");
    }
    for p in &r.replaced {
        println!(
            "Left as it is: {}, a copy of an old store set aside by a restore (`torngatd member \
             reset --replaced` deletes it).",
            shown(p)
        );
    }
    println!(
        "Start torngatd again: the node runs as a plain node. It joins a cluster that makes it a \
         member under another id (a restored cluster, or after `torngat member renew <node>`); \
         it does not join the membership cleared here again."
    );
    Ok(())
}

#[cfg(test)]
mod tests;
