//! The node half of an offline command: the process the operator starts, as root. It holds the
//! node's state directory and the terminal, reads and writes `node.json`, starts the controller
//! half ([`super::Launch`]) and relays it: what it says to show, what it asks to answer, the
//! recovery code it made to print; for `init` and `restore` it makes the node's key and hands the
//! half the recovery code typed and the backup read. It opens nothing under the controller's directory: a scan of
//! this file keeps the controller's crates and paths out of it
//! (`the_node_half_names_nothing_of_the_controller`, not a proof), and what the half hands back
//! is checked before it is used (an address it writes in `node.json`, a recovery code, the CA, the
//! certificate and the member section of a set-up).

use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use super::wire::{
    AkChallenge, AkProof, Code, Command, Done, Found, FromHalf, Incoming, KeyMade, SetUp, Start,
    ToHalf,
};
use super::{Launch, Running, clean};
use crate::node_key::{self, KeyConfig};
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
    Code(Code),
    Done(Done),
    /// `restore`: the operator's recovery code and the backup are due.
    AskBackup,
    /// `init`, and `restore` on an empty state directory: the node's key is due.
    MakeKey(bool),
    /// `restore` on an empty state directory: check that the key can be made.
    CheckKey(bool),
    /// `restore`: a line to show once `node.json` is written.
    Later(String),
    SetUp(Box<SetUp>),
    /// `init`, and `restore` on an empty state directory: the challenge for the node's
    /// attestation key.
    #[cfg_attr(not(feature = "tpm"), allow(dead_code))]
    Challenge(Box<AkChallenge>),
}

/// Whether `command` takes `frame` from its controller half: each command its own list.
fn takes(command: &Command, frame: &Incoming<FromHalf>) -> bool {
    let set_up = matches!(command, Command::Init(_) | Command::Restore(_));
    let restore = matches!(command, Command::Restore(_));
    match frame {
        Incoming::Message(FromHalf::Refused { .. }) => true,
        Incoming::Message(FromHalf::Done(_)) => !set_up,
        Incoming::Message(FromHalf::SetUp(_)) => set_up,
        Incoming::Message(FromHalf::Out { .. } | FromHalf::Say { .. } | FromHalf::Ask { .. }) => {
            restore || matches!(command, Command::RecoverStore { .. })
        }
        Incoming::Message(FromHalf::MakeKey { .. } | FromHalf::Challenge(_)) => set_up,
        Incoming::Message(
            FromHalf::AskBackup | FromHalf::CheckKey { .. } | FromHalf::Later { .. },
        ) => restore,
        Incoming::Message(FromHalf::Found(_)) => {
            matches!(command, Command::Reset | Command::ResetReplaced)
        }
        Incoming::Code(_) => matches!(command, Command::NewRecoveryCode | Command::Init(_)),
        Incoming::Blob(_) => false,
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
                // Answers to questions that are not secrets (`yes`, a cluster uid's digits): a
                // recovery code is never asked here, only on `ask_backup`, and crosses in its own
                // frame.
                let line = answer()?;
                half.send(&ToHalf::Answer {
                    line: line.as_str().to_owned(),
                })?;
            }
            Incoming::Message(FromHalf::Refused { text }) => return Err(clean(&text).into()),
            Incoming::Message(FromHalf::Found(f)) => return Ok(Heard::Found(f)),
            Incoming::Message(FromHalf::Done(d)) => return Ok(Heard::Done(d)),
            Incoming::Message(FromHalf::AskBackup) => return Ok(Heard::AskBackup),
            Incoming::Message(FromHalf::MakeKey { tpm_required }) => {
                return Ok(Heard::MakeKey(tpm_required));
            }
            Incoming::Message(FromHalf::CheckKey { tpm_required }) => {
                return Ok(Heard::CheckKey(tpm_required));
            }
            Incoming::Message(FromHalf::Challenge(c)) => return Ok(Heard::Challenge(c)),
            Incoming::Message(FromHalf::Later { line }) => return Ok(Heard::Later(line)),
            Incoming::Message(FromHalf::SetUp(s)) => return Ok(Heard::SetUp(s)),
            Incoming::Code(c) => return Ok(Heard::Code(c)),
            // Never taken (`takes`).
            Incoming::Blob(_) => return Err("the controller half sent a backup: refused".into()),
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
    let mut half = launch.start(Start::new(
        command.clone(),
        Some(controller_node(data)?),
        None,
    ))?;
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
    let mut half = launch.start(Start::new(
        command.clone(),
        Some(controller_node(data)?),
        None,
    ))?;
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
    let mut half = launch.start(Start::new(command.clone(), Some(cfg), ca))?;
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

/// The confirmation `member reset` asks of the controller whose `node.json` is `cfg`: `what` it
/// clears, `dials` the address the plain node dials afterwards. The cluster's first controller
/// (no controller address in `cfg`) is told that every node dials it in this version.
pub(crate) fn reset_prompt(what: &str, dials: &str, cfg: &NodeConfig) -> String {
    let every = if cfg.controller.is_none() {
        " It is the first controller, which every node dials in this version: every node loses \
         its controller."
    } else {
        ""
    };
    format!(
        "This node is a controller: {what}. The reset deletes here its copy of the store, its \
         member certificates, the cluster CA's key, the platform key, the admin token files, \
         its server keys and the image uploads it holds, and makes it a plain node that dials \
         {dials}. If this controller still is \
         one of its cluster's, the cluster loses it, and if it is the cluster's only one, \
         the cluster is gone.{every} Type yes: "
    )
}

/// `torngatd member reset` on the node whose state directory is `data` (see [`crate::reset`]):
/// `controller` is `--controller`; `answer` reads the confirmation (asked on a node whose role is
/// the controller's only). The controller half first says what its directory holds and holds it;
/// this half then decides, asks, and writes `node.json` (an agent's role, no section, the mark),
/// and only then lets the half wipe; it then removes the admin token files, and has the serving
/// program's directory and the customers' program's emptied last ([`Launch::empty_programs`]).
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
    let mut half = launch.start(Start::new(command.clone(), Some(cfg.clone()), None))?;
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
    if cfg.member.is_none()
        && dials.is_none()
        && !found.dirs
        && !tokens.iter().any(|p| p.exists())
        && !super::programs_left(data)?
    {
        return Err(
            "nothing to reset: node.json has no member section, and there is no store \
             directory, member directory, admin token file, server key or image upload"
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
        eprint!("{}", reset_prompt(&what, dials, &cfg));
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
    // Last, once the controller half wiped. A failure fails the reset; run again, it finds what is
    // left there.
    wiped.extend(launch.empty_programs(data)?);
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
    let mut half = launch.start(Start::new(
        command.clone(),
        Some(crate::node_config(data)?),
        None,
    ))?;
    let found = found(&mut half, &command)?;
    eprintln!(
        "Copies of old stores set aside by a restore (they hold wrapped keys; a copy may hold the \
         only record of changes made after the backup):"
    );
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

/// Makes the node's key in `ident` as `cfg` says (in the TPM, or a file), and what the controller
/// half needs of it: its request, how it is held, its TPM's endorsement key; with the SHA-256 of
/// its public key, to check the certificate the half hands back. The key, and the TPM with it, is
/// closed before this returns: tpm2-tss opens the TPM without close-on-exec, and the controller
/// half this process starts must never hold it (`the_tpm_is_closed_before_the_half_starts`).
fn make_key(ident: &Path, cfg: &KeyConfig) -> Res<(KeyMade, String)> {
    // Read and pinned before anything is made, in its own TPM session: a failed read, or a
    // certificate that does not parse, leaves nothing of the node to remove (Q348 b, Q354 a; #235).
    let ek_sha256 = match cfg {
        KeyConfig::Tpm { tcti } => node_key::ek_certificate(tcti)
            .and_then(|cert| {
                cert.map(|c| torngat_attest::ek_pin(&c))
                    .transpose()
                    .map_err(|e| {
                        format!("the endorsement certificate of this node's TPM: {e}").into()
                    })
            })
            .map_err(|e| {
                format!(
                    "{e}; nothing was made: run the command again, and if it persists check the \
                     TPM"
                )
            })?,
        KeyConfig::File => None,
    };
    crate::private_dir(ident)?;
    let (key, _) = node_key::create_or_resume(ident, cfg, node_key::SaveTpmKey::Now)?;
    let made = KeyMade {
        csr: key.csr()?,
        storage: key.storage(),
        ek_sha256,
    };
    let spki = torngat_pki::hex_sha256(&key.spki()?);
    // Closed before this returns: the controller half must never hold the TPM.
    drop(key);
    Ok((made, spki))
}

/// After [`make_key`], for a TPM key (#441): its attestation key, made in its TPM as a join makes
/// it and saved beside it, sent to the controller half ([`ToHalf::Ak`]), which checks and records
/// it; with the TPM's endorsement certificate, the half's challenge answered as a join answers it.
/// The TPM is closed before this returns, and nothing is started meanwhile. Nothing for a file
/// key. What it did, for [`check_ak_proof`].
fn make_ak(half: &mut Running, command: &Command, ident: &Path, cfg: &KeyConfig) -> Res<AkDone> {
    #[cfg(feature = "tpm")]
    if let KeyConfig::Tpm { tcti } = cfg {
        let (ak, made) = node_key::NewAk::make(ident, tcti)?;
        let challenged = made.ek_cert.is_some();
        half.send(&ToHalf::Ak(Box::new(made)))?;
        if !challenged {
            return Ok(AkDone::NoCertificate);
        }
        let Heard::Challenge(c) = hear(half, command, &mut unasked)? else {
            return Err(
                "the controller half sent no challenge for the attestation key: refused".into(),
            );
        };
        half.send(&ToHalf::AkAnswer(Box::new(ak.answer(&c)?)))?;
        return Ok(AkDone::Challenged);
    }
    // Without TPM support, `make_key` refuses a TPM key.
    #[cfg(not(feature = "tpm"))]
    let _ = (half, command, ident, cfg);
    Ok(AkDone::NoKey)
}

/// What [`make_ak`] did with the node's attestation key. Without TPM support only `NoKey`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(feature = "tpm"), allow(dead_code))]
enum AkDone {
    /// None made: a file key, or a restore in place.
    NoKey,
    /// Sent without an endorsement certificate: the TPM has none (a failed read refuses).
    NoCertificate,
    /// Sent with an endorsement certificate, and the half's challenge answered.
    Challenged,
}

/// Checks the set-up's `ak_proof` against what this half did, like the other checks of what the
/// controller half hands back: taken on the operator's word only if no endorsement certificate
/// was sent, proven only if a challenge was answered, none only if no attestation key was made.
/// A mismatch refuses, before anything is written.
fn check_ak_proof(done: AkDone, proof: Option<AkProof>) -> Res<()> {
    let fits = matches!(
        (done, proof),
        (AkDone::NoKey, None)
            | (AkDone::NoCertificate, Some(AkProof::OperatorWord))
            | (AkDone::Challenged, Some(AkProof::Vendor | AkProof::ThisTpm))
    );
    if fits {
        return Ok(());
    }
    Err(
        "the controller half's account of the attestation key is not what this node did: \
         refused, nothing written"
            .into(),
    )
}

/// What `init` and `restore` show of the attestation key they recorded.
fn ak_line(proof: Option<AkProof>) -> Option<&'static str> {
    Some(match proof? {
        AkProof::Vendor => {
            "proven in this TPM, whose endorsement certificate a vendor root of the cluster signs"
        }
        AkProof::ThisTpm => {
            "proven in the TPM of this machine's endorsement key, taken on your word (no vendor \
             root of the cluster signs its certificate, or it is not valid now)"
        }
        AkProof::OperatorWord => {
            "taken on your word (this TPM has no endorsement certificate to prove it with)"
        }
    })
}

/// `torngatd init`'s arguments.
pub(crate) struct InitArgs {
    pub name: String,
    pub admin_key: String,
    pub tpm: crate::TpmRequirement,
    pub boot_attestation: crate::boot::BootAttestation,
    pub tpm_device: String,
    pub tpm_ca: Vec<PathBuf>,
    pub roles: Vec<crate::NodeRole>,
    pub peer_address: std::net::SocketAddr,
    /// The boot event log ([`torngat_agent::BOOT_EVENT_LOG`] on a node).
    pub boot_log: PathBuf,
}

/// `torngatd init` on the empty state directory `data`: the arguments checked, the boot policy
/// read from the boot event log, the `--tpm-ca` files read and a join token made, here; then the
/// controller half started, which checks its directory, the administrator key and the
/// certificates before it asks for the node's key, made (and closed) here only then, so that a
/// refusal leaves nothing; the cluster set up by the controller half, which hands back the CA, the
/// node's certificate, its member section and the recovery code; then, once that is checked,
/// `identity/ca.pem`, `identity/node.pem`, `node.json`, the roles and the join token's file written
/// here (`node.json` before the last two, as before the split).
pub(crate) fn init(data: &Path, a: &InitArgs, launch: &Launch) -> Res<()> {
    let name = crate::node_name(&a.name)?;
    crate::admin_keys_from(&a.admin_key, crate::ADMIN_KEY_NAME)?;
    crate::fresh_node_or_busy(data)?;
    let required = a.tpm == crate::TpmRequirement::Required;
    let key_cfg = node_key::for_controller(required, &a.tpm_device)?;
    let (boot_policy, boot_line) =
        crate::boot::for_init(a.boot_attestation, required, &a.boot_log)?;
    let mut tpm_ca = String::new();
    let mut roots = 0;
    for f in &a.tpm_ca {
        let pem = std::fs::read_to_string(f).map_err(|e| format!("{}: {e}", f.display()))?;
        roots += torngat_pki::pem_certs(pem.as_bytes())
            .map_err(|_| format!("{}: expected PEM certificates", f.display()))?
            .len();
        tpm_ca.push_str(&pem);
        tpm_ca.push('\n');
    }
    crate::data_root(data)?;
    let _held = crate::hold_fresh(data, crate::STOP_FIRST, crate::fresh_node)?;
    let ident = data.join("identity");
    // Made here, kept here: only its record crosses.
    let token = torngat_pki::JoinToken::generate()?;
    let roles: std::collections::BTreeSet<torngat_api::node::Role> =
        a.roles.iter().copied().map(Into::into).collect();
    let command = Command::Init(Box::new(super::wire::Init {
        name: name.clone(),
        admin_key: a.admin_key.clone(),
        tpm_required: required,
        boot_policy,
        roles: roles.clone(),
        peer_address: a.peer_address,
        join_token: token.record(
            None,
            torngat_pki::token::DEFAULT_TTL,
            "created by init".into(),
        ),
    }));
    let mut half = launch.start(Start::new(command.clone(), None, None))?;
    half.send_blob(tpm_ca.as_bytes())?;
    // The TPM is opened only now, the half running: it cannot inherit the TPM's descriptor.
    let Heard::MakeKey(_) = hear(&mut half, &command, &mut unasked)? else {
        return Err("the controller half did not ask for the node's key: refused".into());
    };
    let (key, spki) = make_key(&ident, &key_cfg)?;
    half.send(&ToHalf::Key(Box::new(key)))?;
    let ak_done = make_ak(&mut half, &command, &ident, &key_cfg)?;
    let Heard::Code(code) = hear(&mut half, &command, &mut unasked)? else {
        return Err("the controller half made no recovery code: refused".into());
    };
    let Heard::SetUp(set_up) = hear(&mut half, &command, &mut unasked)? else {
        return Err("the controller half did not end its setup: refused".into());
    };
    half.finish();
    let checked = super::check_set_up(&set_up, &name, Some(&spki), None)?;
    check_ak_proof(ak_done, set_up.ak_proof)?;
    write_new_node(data, &checked, &set_up, name.clone(), key_cfg.clone())?;
    // Its roles, as its agent keeps them when told: it starts with them at once.
    torngat_agent::roles::write(data, &torngat_api::node::NodeRoles::new(roles))?;
    let join_token = data.join("join-token");
    let ca = torngat_pki::CaHash::of(&checked.ca);
    crate::write_private(&join_token, token.encode(&ca).as_bytes())?;

    let (api, operators) = (crate::API_TLS_PORT, crate::PLATFORM_TLS_PORT);
    println!("Cluster created; this node is {name}.");
    println!("  CA:          {ca}");
    println!("  Node key:    {key_cfg}");
    if let Some(line) = ak_line(set_up.ak_proof) {
        println!("  Attestation key: {line}");
    }
    println!("  Peer address: {} (member 1 of the store)", a.peer_address);
    println!(
        "  Roles:       {}",
        a.roles
            .iter()
            .filter_map(|r| clap::ValueEnum::to_possible_value(r).map(|v| v.get_name().to_owned()))
            .collect::<Vec<_>>()
            .join(",")
    );
    println!(
        "  TPM policy:  {}",
        if required {
            "required (only attested TPM keys may join)"
        } else {
            "optional (file keys allowed)"
        }
    );
    println!("  Boot attestation:  {boot_line}");
    if required && roots == 0 {
        println!(
            "  No TPM vendor roots (--tpm-ca): joins need a token pinned to the TPM (ek_sha256, see `torngatd tpm-pin`)."
        );
    }
    println!("  Admin key:   {} (admin)", a.admin_key);
    println!(
        "  Join token:  {} (single use, expires in 24 h)",
        join_token.display()
    );
    println!(
        "  API:         https://<this host>:{api}, and :{operators} for operators (clients check the \
         CA above); https://127.0.0.1:8081 for operators on this machine (torngat's default)"
    );
    println!(
        "On the administrator's machine, take the CA with: torngat ca download --api \
         https://<this host>:{api} --ca-fingerprint {ca}"
    );
    println!(
        "Start this node with: torngatd run --data {}",
        data.display()
    );
    println!(
        "Add a node: copy the join token to it, then run\n  torngatd join --controller <this host> --token-file <file>"
    );
    println!(
        "More join tokens: torngat with the administrator's key (POST /v1/platform/joinTokens)."
    );
    println!();
    crate::backup::print_code(&code.0)?;
    Ok(())
}

/// `torngatd restore`'s arguments.
pub(crate) struct RestoreArgs {
    pub backup: PathBuf,
    pub tpm_device: String,
    pub peer_address: Option<std::net::SocketAddr>,
    pub keep: Vec<torngat_api::Name>,
    pub name: Option<String>,
    pub admin_key: String,
}

/// `torngatd restore` on the state directory `data`: on an empty one, or in place on a stopped
/// node (its `node.json`, held). This half reads the backup and streams it, sealed, to the
/// controller half, which opens it with the recovery code read here (`code`), checks it, asks
/// for the confirmation (`answer`), and sets the controller up; on an empty directory, the
/// node's key is made here when the half asks, after the confirmation (in the TPM the backup's
/// cluster requires). Once what the half hands back is checked, this half writes `node.json`
/// (and, on an empty directory, the node's certificates) and shows what the half said.
pub(crate) fn restore(
    data: &Path,
    a: &RestoreArgs,
    answer: Answer<'_>,
    code: Answer<'_>,
    launch: &Launch,
) -> Res<()> {
    crate::admin_keys_from(&a.admin_key, crate::ADMIN_KEY_NAME)?;
    let name = a.name.as_deref().map(crate::node_name).transpose()?;
    let ident = data.join("identity");
    let mut held = None;
    let mut start_node = None;
    let (mut own_ca, mut own_node) = (None, None);
    if data.join("node.json").exists() {
        if name.is_some() {
            return Err(
                "--name is for a restore on an empty directory: in place, the node keeps its name"
                    .into(),
            );
        }
        held = Some(crate::hold_state(data)?);
        start_node = Some(crate::node_config(data)?);
        let read = |f: &str| {
            let file = ident.join(f);
            std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))
        };
        (own_ca, own_node) = (Some(read("ca.pem")?), Some(read("node.pem")?));
    } else {
        crate::fresh_node_or_busy(data)?;
    }
    let command = Command::Restore(Box::new(super::wire::Restore {
        peer_address: a.peer_address,
        keep: a.keep.clone(),
        name: name.clone(),
        admin_key: a.admin_key.clone(),
    }));
    let mut start = Start::new(command.clone(), start_node.clone(), own_ca.clone());
    start.node_pem = own_node;
    let mut half = launch.start(start)?;
    let mut made = None;
    let mut later = Vec::new();
    let set_up = loop {
        match hear(&mut half, &command, answer)? {
            Heard::AskBackup => {
                eprint!("Recovery code: ");
                let code = torngat_keys::RecoveryCode::parse(&code()?)?;
                let sealed =
                    std::fs::read(&a.backup).map_err(|e| format!("{}: {e}", a.backup.display()))?;
                half.send_code(&code)?;
                half.send_blob(&sealed)?;
            }
            Heard::CheckKey(required) if start_node.is_none() && made.is_none() => {
                node_key::for_controller(required, &a.tpm_device)?;
            }
            Heard::Later(line) => later.push(line),
            Heard::MakeKey(required) if start_node.is_none() && made.is_none() => {
                let cfg = node_key::for_controller(required, &a.tpm_device)?;
                crate::data_root(data)?;
                held = Some(crate::hold_fresh(
                    data,
                    crate::STOP_FIRST,
                    crate::fresh_node,
                )?);
                let (key, spki) = make_key(&ident, &cfg)?;
                half.send(&ToHalf::Key(Box::new(key)))?;
                let ak_done = make_ak(&mut half, &command, &ident, &cfg)?;
                made = Some((cfg, spki, ak_done));
            }
            Heard::SetUp(s) => break s,
            _ => {
                return Err(
                    "the controller half sent what this command does not take: refused, nothing \
                     more is done"
                        .into(),
                );
            }
        }
    };
    half.finish();
    let _held = held;
    match (start_node, made) {
        (Some(node), None) => {
            super::check_set_up(&set_up, &node.name, None, own_ca.as_deref())?;
            check_ak_proof(AkDone::NoKey, set_up.ak_proof)?;
            // Its agent dials its own control endpoint: no controller address.
            let cfg = NodeConfig {
                role: Role::Controller,
                controller: None,
                member: Some(set_up.member),
                cleared_member: None,
                ..node
            };
            crate::replace_private(&data.join("node.json"), &serde_json::to_vec_pretty(&cfg)?)?;
        }
        (None, Some((key_cfg, spki, ak_done))) => {
            let name = name.unwrap_or_else(|| set_up.name.clone());
            let checked = super::check_set_up(&set_up, &name, Some(&spki), None)?;
            check_ak_proof(ak_done, set_up.ak_proof)?;
            write_new_node(data, &checked, &set_up, name, key_cfg)?;
            if let Some(line) = ak_line(set_up.ak_proof) {
                println!("Attestation key: {line}");
            }
        }
        _ => return Err("the controller half set up no node key: refused, nothing written".into()),
    }
    for line in &later {
        println!("{}", clean(line));
    }
    Ok(())
}

/// Writes a new controller node once its set-up is checked: the CA and the node's certificate as
/// checked (`identity/`, made again from their DER), then its `node.json`, named `name`, its key
/// as `key` says, its member section the set-up's.
fn write_new_node(
    data: &Path,
    checked: &super::Checked,
    set_up: &SetUp,
    name: torngat_api::Name,
    key: KeyConfig,
) -> Res<()> {
    let ident = data.join("identity");
    let chain = checked.chain_pem().unwrap_or_default();
    crate::write_private(&ident.join("ca.pem"), checked.ca_pem().as_bytes())?;
    crate::write_private(&ident.join("node.pem"), chain.as_bytes())?;
    let cfg = NodeConfig {
        role: Role::Controller,
        name,
        controller: None,
        key,
        member: Some(set_up.member.clone()),
        cleared_member: None,
    };
    crate::write_private(&data.join("node.json"), &serde_json::to_vec_pretty(&cfg)?)
}
#[cfg(test)]
mod tests;
