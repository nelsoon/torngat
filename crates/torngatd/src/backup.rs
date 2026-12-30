//! Backup and restore of the cluster: its CA, platform key and store.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::node::Role as NodeRole;
use torngat_controller::keys;
use torngat_controller::volume_keys::PlatformKeyRecord;
use torngat_keys::{PlatformKey, Recovery, RecoveryCode};
use torngat_pki::{Ca, KeyStorage, NodeIdentity, TpmPolicy};
use torngat_store::{Key, Precondition, Store};
use zeroize::Zeroizing;

use crate::node_key::KeyConfig;
use torngat_apiserver::admin_keys::{admin_keys_key, former_token_key};

use crate::offline::Talk;
use crate::offline::wire::{SetUp, Start};
use crate::{
    Cluster, NodeConfig, Res, Role, SET_UP_AGAIN, StoredSettings, check_stored_settings,
    open_store, platform_key_path, private_dir, set_up_controller,
};

/// The version of a backup's contents (inside the sealed envelope, whose own format is
/// `torngat_keys`'). 0 is a backup made before contents had one; 1 has no cluster uid; 2 has it.
const CONTENTS_VERSION: u32 = 2;

/// The contents version before the cluster uid was recorded: still restored.
const CONTENTS_WITHOUT_UID: u32 = 1;

/// What a sealed backup holds. A new field needs a default, so that older backups still open.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Contents {
    /// [`CONTENTS_VERSION`] when made; missing (0) in a backup made before versions.
    #[serde(default)]
    version: u32,
    #[serde(with = "time::serde::rfc3339")]
    create_time: OffsetDateTime,
    /// Name of the controller that made it.
    name: Name,
    ca_pem: String,
    ca_key: Zeroizing<String>,
    platform_key: Zeroizing<String>,
    store: Vec<(Key, Vec<u8>)>,
    /// The cluster uid of the store it was made from (32 lowercase hex digits): from version 2 on,
    /// absent before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cluster_uid: Option<String>,
}

/// Makes encrypted backups while the controller runs: the controller program's `Backup.Make`
/// (#144 S2-5c, Q383 c), given to the API's handle as its [`torngat_seam::BackupOperations`].
#[derive(Clone)]
pub struct Backups {
    pub store: Store,
    pub platform_key: Arc<PlatformKey>,
    pub data: PathBuf,
    pub name: Name,
    /// The cluster uid of `store`, recorded in each backup.
    pub cluster: torngat_store::ClusterUid,
}

impl Backups {
    pub async fn make(&self) -> Res<Option<Vec<u8>>> {
        // Leader-only work: the platform key seals a copy of the whole store.
        self.store.confirm_leader().await?;
        let Some(rec) = self.store.get(&keys::recovery()?).await? else {
            return Ok(None);
        };
        let recovery: Recovery = serde_json::from_slice(&rec.value)?;
        let pki = self.data.join("pki");
        let text =
            |p: PathBuf| std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()));
        let contents = Contents {
            version: CONTENTS_VERSION,
            create_time: OffsetDateTime::now_utc(),
            name: self.name.clone(),
            ca_pem: text(pki.join("ca.pem"))?,
            ca_key: Zeroizing::new(text(pki.join("ca.key"))?),
            platform_key: self.platform_key.encode(),
            store: self
                .store
                .export()
                .await?
                .into_iter()
                .map(|(k, v)| (k, v.value))
                .collect(),
            cluster_uid: Some(self.cluster.to_string()),
        };
        tracing::info!(recovery_code = recovery.id(), "making a backup");
        Ok(Some(
            recovery.seal(&self.platform_key, &encode(&contents)?)?,
        ))
    }
}

fn encode(contents: &Contents) -> Res<Zeroizing<Vec<u8>>> {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0 += b.len();
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    // A buffer that grows would leave copies of the keys in memory.
    let mut size = Count(0);
    rmp_serde::encode::write_named(&mut size, contents)?;
    let mut out = Zeroizing::new(Vec::with_capacity(size.0));
    rmp_serde::encode::write_named(&mut *out, contents)?;
    Ok(out)
}

/// `Backup.Make`: [`Backups::make`], the whole store read and sealed off the threads that serve.
impl torngat_seam::BackupOperations for Backups {
    fn make_backup(&self) -> torngat_seam::BackupFuture<'_> {
        let backups = self.clone();
        Box::pin(async move {
            let rt = tokio::runtime::Handle::current();
            tokio::task::spawn_blocking(move || rt.block_on(backups.make()))
                .await
                .map_err(|e| torngat_seam::OpError::Internal(e.to_string()))?
                .map(|made| made.map(torngat_seam::SealedBackup::new))
                .map_err(op_error)
        })
    }
}

/// A backup that was not made, as the operation answers it: a store error as itself, anything
/// else an internal error with its text. The API answers them as it answers every operation's
/// (`ApiError::from(OpError)`): the store's as every other store error (`NotLeader` and
/// `Unavailable` are `503`: try again, elsewhere or later), the rest an internal error.
fn op_error(e: Box<dyn std::error::Error + Send + Sync>) -> torngat_seam::OpError {
    match e.downcast::<torngat_store::StoreError>() {
        Ok(e) => torngat_seam::OpError::Store(*e),
        Err(e) => torngat_seam::OpError::Internal(e.to_string()),
    }
}

/// What the API answers for a backup that was not made: [`op_error`], then the API's own mapping.
#[cfg(test)]
fn api_error(e: Box<dyn std::error::Error + Send + Sync>) -> torngat_apiserver::ApiError {
    torngat_apiserver::ApiError::from(op_error(e))
}

/// Makes a new recovery code, for backups made from now on.
pub async fn new_code(store: &Store, platform_key: &PlatformKey) -> Res<RecoveryCode> {
    let code = RecoveryCode::generate()?;
    store
        .put(
            keys::recovery()?,
            serde_json::to_vec(&code.register(platform_key)?)?,
            Precondition::None,
        )
        .await?;
    Ok(code)
}

pub fn print_code(code: &RecoveryCode) -> Res<()> {
    println!(
        "Recovery code, shown only now. Store it away from the cluster, and not with its backups:"
    );
    println!("\n    {}\n", *code.encode()?);
    println!(
        "With a backup it restores the cluster, and gives whoever has both full control of it."
    );
    Ok(())
}

/// A backup's contents, of version 1 or [`CONTENTS_VERSION`] only: one made before versions, or by
/// a later version, is refused with what it is, never read as something else; one of version 2
/// without a cluster uid, or of version 1 with one, is refused too. Only the version is read first,
/// so a backup of an earlier version (which also had the TPM vendor roots as a field of their own)
/// is refused for its version, whatever else it holds.
fn decode(plain: &[u8]) -> Res<Contents> {
    #[derive(Deserialize)]
    struct Version {
        #[serde(default)]
        version: u32,
    }
    let v: Version = rmp_serde::from_slice(plain)?;
    match v.version {
        CONTENTS_WITHOUT_UID | CONTENTS_VERSION => {
            let c: Contents = rmp_serde::from_slice(plain)?;
            let uid_ok = match (&c.cluster_uid, c.version) {
                (None, CONTENTS_WITHOUT_UID) => true,
                (Some(u), CONTENTS_VERSION) => crate::member::parse_uid(u).is_some(),
                _ => false,
            };
            if !uid_ok {
                return Err(format!(
                    "the backup's contents of version {} do not hold a cluster uid as that \
                     version does: it was not made by torngatd",
                    c.version
                )
                .into());
            }
            Ok(c)
        }
        0 => Err(format!(
            "the backup was made by an earlier version, which this one does not restore. \
             {SET_UP_AGAIN}"
        )
        .into()),
        n => Err(format!(
            "the backup's contents are of version {n}, made by a later version of torngatd: \
             restore it with that version"
        )
        .into()),
    }
}

/// Whether a key of the backup is written to the restored store: not the restored node's identity
/// (`me`: [`fill`] writes it), not a join token (one used after the backup must not work again),
/// not a session of anybody who signed in nor a count of them (one that was ended after the backup
/// must not work again, #558), not the backup's history identifier (the restored store starts a new history), not its
/// administrator keys (the restore writes the key given: no key removed since the backup comes
/// back) and not the admin token's digest of a version before them (without it, such a version
/// refuses the restored store), and not the recovery record (#234: it names the old voters of the
/// backup's cluster).
fn restored(key: &Key, me: &Key) -> Result<bool, torngat_store::KeyError> {
    Ok(key != me
        && !key.has_prefix(&keys::join_tokens()?)
        && of_sessions(key).is_none()
        && *key != keys::sync_history()?
        && *key != admin_keys_key()?
        && *key != former_token_key()?
        // A recovery of the backup's cluster (its old voters, its state) says nothing of the
        // restored cluster, which has a new uid and a new member: never carried over (#234, 10c).
        && *key != torngat_members::recovery::recovery_key()?)
}

/// A key that neither a restore nor a recovery leaves in the store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OfSessions {
    Session,
    /// The count of them.
    Count,
}

/// Whether `key` is that of a session, or of a count of them, of an organization or of the platform
/// (`torngat_iam::session_path` and those beside it).
///
/// The one of an organization's emergency account (#557) is apart from the others, and not counted. Those of
/// another organization's people (#559, `torngat_iam::visit_path`) have a count for each of these.
pub(crate) fn of_sessions(key: &Key) -> Option<OfSessions> {
    let segs: Vec<&str> = key.as_str().split('/').collect();
    match segs[..] {
        ["iam", "orgs", _, "sessions", ..]
        | ["iam", "orgs", _, "visits", _, "sessions", ..]
        | ["iam", "platform", "sessions", ..]
        | ["iam", "orgs", _, "local", "emergency", "session"] => Some(OfSessions::Session),
        ["iam", "orgs", _, "sessioncount"]
        | ["iam", "orgs", _, "visits", _, "count"]
        | ["iam", "platform", "sessioncount"] => Some(OfSessions::Count),
        _ => None,
    }
}

/// The value of `key` of `what.0` (a backup, or the store a recovery fixes up) as the store
/// made by `what.1` (the restore, the recovery) keeps it: a node identity without its renewal
/// token (one spent before must not work again, as join tokens are left out), a node record
/// without what its node reported of its membership and of its compute side
/// ([`without_membership_report`]), anything
/// else as it is. A node identity or a node record that does not decode refuses `what.1`
/// ([`check`] decodes every one of a backup and refuses the restore before anything is written,
/// and a recovery decodes the node records when it takes the roles, so it is not met there); one
/// with nothing to drop is kept byte for byte.
pub(crate) fn kept_value(key: &Key, value: Vec<u8>, what: (&str, &str)) -> Res<Vec<u8>> {
    if key.has_prefix(&keys::nodes()?) {
        return without_membership_report(key, value, what);
    }
    without_renewal_token(key, value, what)
}

/// A node record of `what.0` (`value`, at `key`) without its node's membership report and the
/// time it was stored (`status.membership`, `status.membership_time`; owner's decisions Q120 b for
/// a restore, Q190 a for a recovery, #240): after a restore or a recovery, a report is believed
/// only if it was stored after it, as the node may have joined since (the old cluster since the
/// backup; the same cluster, whose recovery may have lost that join, before the recovery). Until
/// the node registers again, the member gate refuses it as a node that does not report its
/// membership, and the removal pass ends nothing of it. Its compute report (`status.compute`) goes
/// too (#240 RR-5): a removal of `compute` is released only on a report the node sent after the
/// restore or the recovery, so a `swept` stored before (perhaps for a removal number seen again)
/// is never taken; the node sweeps and reports again. A record that does not decode refuses
/// `what.1`, naming the class of error only.
fn without_membership_report(key: &Key, value: Vec<u8>, what: (&str, &str)) -> Res<Vec<u8>> {
    let mut node: serde_json::Value = serde_json::from_slice(&value).map_err(|e| {
        format!(
            "{}: a node record of {} cannot be read ({:?}): {} is refused",
            key.as_str(),
            what.0,
            e.classify(),
            what.1
        )
    })?;
    let Some(status) = node.get_mut("status").and_then(|s| s.as_object_mut()) else {
        return Ok(value);
    };
    let dropped = [
        status.remove("membership"),
        status.remove("membership_time"),
        status.remove("compute"),
        // When the report last changed (#167 PR 6): it goes with the report.
        status.remove("compute_since"),
    ];
    if dropped.iter().all(Option::is_none) {
        return Ok(value);
    }
    Ok(serde_json::to_vec(&node)?)
}

/// `value` at `key` without its renewal token, if it is a node identity that has one; an identity
/// of `what.0` that cannot be read refuses `what.1` (the class of error only, never the value).
fn without_renewal_token(key: &Key, value: Vec<u8>, what: (&str, &str)) -> Res<Vec<u8>> {
    if !key.has_prefix(&keys::node_identities()?) {
        return Ok(value);
    }
    let mut ident = identity_of(key, &value, what)?;
    if ident.renewal_token.take().is_none() {
        return Ok(value);
    }
    Ok(serde_json::to_vec(&ident)?)
}

/// A node identity of the backup (`value`, at `key`): the class of error only, never the value.
fn identity_of(key: &Key, value: &[u8], what: (&str, &str)) -> Res<NodeIdentity> {
    serde_json::from_slice(value).map_err(|e| {
        format!(
            "{}: a node identity of {} cannot be read ({:?}): {} is refused",
            key.as_str(),
            what.0,
            e.classify(),
            what.1
        )
        .into()
    })
}

/// The controllers other than node `name` that the stopped store in `store` names, as
/// `node (member id)`: the old cluster's, which a restore does not reach.
#[derive(Debug, Default, PartialEq)]
struct OldControllers {
    /// Member records of kind controller that are not removed.
    current: Vec<String>,
    /// Those the store records as removed: one that was away when it was removed (#241) still
    /// holds the keys.
    removed: Vec<String>,
}

/// The [`OldControllers`] of the store in `store`. Read once the restore is confirmed
/// ([`torngat_store::applied_rows`] opens the store). An error when the store cannot be read, or
/// one of its records.
fn old_controllers(store: &Path, name: &Name) -> Res<OldControllers> {
    use torngat_api::node::{MemberKind, MemberState};
    let rows = torngat_store::applied_rows(store, &torngat_members::raft_prefix()?)?;
    let members = torngat_members::Members::from_rows(rows);
    if let Some(id) = members.unreadable().next() {
        return Err(format!("member record {id} cannot be read").into());
    }
    let mut found = OldControllers::default();
    for (id, r) in members.records() {
        if r.kind != MemberKind::Controller || r.node == *name {
            continue;
        }
        let list = if r.state == MemberState::Removed {
            &mut found.removed
        } else {
            &mut found.current
        };
        list.push(format!("{} (member {id})", r.node));
    }
    Ok(found)
}

/// What a restore in place tells of the old cluster's other controllers ([`old_controllers`]), if
/// anything: never a reason to stop the restore.
fn old_controllers_note(found: Res<OldControllers>) -> Option<String> {
    const RESET: &str = "stop it for good, or reset it (`torngatd member reset`; on the old first \
                         controller, with `--controller <host:port>`, the restored controller's \
                         control endpoint) before it starts again: a restore does not reach it, and \
                         it keeps the old cluster's keys";
    let found = match found {
        Ok(found) => found,
        Err(e) => {
            return Some(format!(
                "The old store's controllers cannot be read ({e}). On each old controller, \
                 {RESET}."
            ));
        }
    };
    let mut note = Vec::new();
    match found.current.as_slice() {
        [] => {}
        [one] => note.push(format!(
            "The old store names another controller: {one}. On it, {RESET}."
        )),
        several => note.push(format!(
            "The old store names other controllers: {}. On each, {RESET}.",
            several.join(", ")
        )),
    }
    if !found.removed.is_empty() {
        let advice = if found.current.is_empty() {
            format!("on each, {RESET}")
        } else {
            "treat each the same".to_owned()
        };
        note.push(format!(
            "Controllers the old store records as removed: {}. Any that was away when it was \
             removed may still hold the keys: {advice}.",
            found.removed.join(", ")
        ));
    }
    (!note.is_empty()).then(|| note.join(" "))
}

/// What the checks of a restore in place read on the node, before the prompt.
struct InPlace {
    /// The node's `node.json`.
    cfg: NodeConfig,
    /// Its identity, from its node certificate ([`identity_in_place`]).
    identity: NodeIdentity,
}

/// The checks of a restore in place on the node `cfg`, whose `identity/ca.pem` and
/// `identity/node.pem` its node half sent (`own`), against the backup's CA, platform key and TPM
/// setting, all made before the prompt and before anything is moved or written, so that a
/// refusal leaves the node as it was: the node's CA file must be the backup's (the node is of that
/// cluster); its key must not be in a file when the backup requires TPMs (in place the key is
/// kept, never made again); a CA (`pki/`) or a platform key already in the controller's directory
/// `data` must be the backup's (never replaced); and its node certificate must be there.
fn check_in_place(
    data: &Path,
    (cfg, own): (NodeConfig, (Option<&str>, Option<&str>)),
    ca: &Ca,
    platform_key: &PlatformKey,
    policy: &TpmPolicy,
) -> Res<InPlace> {
    let (Some(own_ca), Some(node_pem)) = own else {
        return Err(
            "the node half sent no identity/ca.pem or identity/node.pem for a restore in place"
                .into(),
        );
    };
    let first = torngat_pki::pem_certs(own_ca.as_bytes()).ok();
    if first.as_ref().and_then(|c| c.first()).map(Vec::as_slice) != Some(ca.cert_der()) {
        return Err(
            "identity/ca.pem is not the backup's CA: this node is not of the cluster the backup \
             was made of (restore on an empty directory instead)"
                .into(),
        );
    }
    if policy.required && matches!(cfg.key, KeyConfig::File) {
        return Err(format!(
            "node {} holds its key in a file while the backup's cluster requires TPMs: a restore \
             in place keeps the node's key (restore on a node with a TPM key, or on an empty \
             directory)",
            cfg.name
        )
        .into());
    }
    let pki = data.join("pki");
    // A CA file that cannot be read, or whose existence cannot be told, is refused with its own
    // error; CA files that do not make a pair (with each other, or a lone one with the backup's
    // other file) are refused as another CA, as one that is not the backup's is.
    if ca_held(&pki, ca)
        .map_err(|e| format!("{}: {e}", pki.display()))?
        .is_none_or(|held| held.hash() != ca.hash())
    {
        return Err(format!(
            "{} holds another CA than the backup's, or CA files that are not a pair",
            pki.display()
        )
        .into());
    }
    // Read-only: a refusal leaves `keys/` as it was, a leftover temp file included.
    let path = platform_key_path(data);
    if PlatformKey::load_read_only(&path)?.is_some_and(|k| k.id() != platform_key.id()) {
        return Err(format!("{} is not the backup's platform key", path.display()).into());
    }
    let identity = identity_in_place(node_pem, &cfg)?;
    Ok(InPlace { cfg, identity })
}

/// The identity of the node restored in place: its node certificate as it is (`identity/node.pem`,
/// `pem`, for the key it holds), never made again. [`fill`] keeps the backup's record instead when
/// it is for the same key. Without a node id: the restore gives it the one of [`Checked`].
fn identity_in_place(pem: &str, cfg: &NodeConfig) -> Res<NodeIdentity> {
    let file = "identity/node.pem";
    let leaf = torngat_pki::pem_certs(pem.as_bytes())
        .map_err(|e| format!("{file}: {e}"))?
        .into_iter()
        .next()
        .ok_or_else(|| format!("{file}: no certificate"))?;
    Ok(NodeIdentity {
        spki_sha256: torngat_pki::spki_sha256(&leaf)?,
        key_storage: match cfg.key {
            KeyConfig::File => KeyStorage::File,
            KeyConfig::Tpm { .. } => KeyStorage::Tpm,
        },
        issue_time: OffsetDateTime::now_utc(),
        not_after: torngat_pki::Validity::of(&leaf)?.not_after,
        ek_sha256: None,
        renewal_token: None,
        ak_sha256: None,
        node_uid: None,
    })
}
/// The backup's identity record of node `name` (in `rows`), when it is for the key of `identity`:
/// the one [`fill`] keeps, with the attestation keys it names.
fn record_of_key(
    rows: &[(Key, Vec<u8>)],
    name: &Name,
    identity: &NodeIdentity,
) -> Res<Option<NodeIdentity>> {
    let me = keys::node_identity(name)?;
    Ok(match rows.iter().find(|(k, _)| *k == me) {
        Some((k, v)) => Some(identity_of(k, v, ("the backup", "the restore"))?),
        None => None,
    }
    .filter(|i| torngat_pki::digest_eq(&i.spki_sha256, &identity.spki_sha256)))
}

/// The CA that `pki` holds, where a restore in place cut between its two files may have left one
/// only: a file missing is taken as the backup's `ca`, so that the one there is checked against it.
/// `None` when the files are not a pair (a key that is not the certificate's, as a lone file of
/// another CA is). An error when a file cannot be read or its existence cannot be told.
fn ca_held(pki: &Path, ca: &Ca) -> Res<Option<Ca>> {
    let read = |f: &str, backup: &str| -> Res<zeroize::Zeroizing<String>> {
        let path = pki.join(f);
        Ok(zeroize::Zeroizing::new(if path.try_exists()? {
            std::fs::read_to_string(&path)?
        } else {
            backup.to_owned()
        }))
    };
    let cert = read("ca.pem", ca.cert_pem())?;
    let key = read("ca.key", &ca.key_pem())?;
    Ok(Ca::from_pem(&cert, &key).ok())
}

/// Writes the cluster CA and the platform key on the node restored in place where they are not.
/// Its server certificates are the serving program's, in its own directory, and stay: they chain
/// to the same CA (#144 S2-6e). A CA or a platform
/// key already there is the backup's ([`check_in_place`]) and is never replaced. Each CA file
/// missing (both, or the one a cut between them left out) is written whole and durably (a temp
/// file, a rename, the directory synced), so a rerun finds either file whole or not at all.
/// `data` is the controller's state directory.
fn keys_in_place(data: &Path, ca: &Ca, platform_key: &PlatformKey) -> Res<()> {
    let pki = data.join("pki");
    private_dir(&pki)?;
    for (f, content) in [
        ("ca.pem", ca.cert_pem().as_bytes()),
        ("ca.key", ca.key_pem().as_bytes()),
    ] {
        if !pki.join(f).exists() {
            crate::replace_private(&pki.join(f), content)?;
        }
    }
    private_dir(&data.join("keys"))?;
    let path = platform_key_path(data);
    if !path.exists() {
        platform_key.save(&path)?;
        PlatformKey::sync(&path)?;
    }
    Ok(())
}

/// The controller half of `restore` (`torngatd restore`'s node half: `offline::node_half::restore`),
/// on the controller's directory `data`, which it holds: sets this machine up as the controller of
/// the cluster a backup was made of, on an empty state directory (`start.node` none) or in place
/// on a stopped node of that cluster (its `node.json`, `identity/ca.pem` and `identity/node.pem`
/// in `start`). The backup and the recovery code come from the node half, and so does the node's
/// key on an empty state directory, asked for once the restore is confirmed. What the node half is
/// to write and show.
pub(crate) async fn restore_half(
    data: &Path,
    start: &Start,
    asked: &crate::offline::wire::Restore,
    talk: &mut dyn Talk,
) -> Res<SetUp> {
    match &start.node {
        None => crate::fresh_controller(data)?,
        Some(_) => {
            crate::recover::refuse_if_cut(data)?;
            let store = crate::member::store_dir(data);
            if store.exists() {
                drop(torngat_store::lock(&store).map_err(|e| {
                    format!(
                        "{e}: is torngatd running? Stop both units before `torngatd restore`: \
                         `systemctl stop torngatd torngat-controller`"
                    )
                })?);
            }
        }
    }
    let admin_keys = crate::admin_keys_from(&asked.admin_key, crate::ADMIN_KEY_NAME)?;
    let keep: std::collections::BTreeSet<Name> = asked.keep.iter().cloned().collect();
    let (code, sealed) = talk.backup()?;
    let b = decode(&code.open(sealed)?)?;
    drop(code);
    let find = |key: Key| b.store.iter().find(|(k, _)| *k == key).map(|(_, v)| v);
    // A version 1 backup without them was not made by this version: refused too. The backup's
    // level is kept as it is (written below with the rest of its store).
    check_stored_settings(
        StoredSettings {
            roots: find(torngat_controller::tpm_roots::key()?).map(Vec::as_slice),
            level: find(torngat_members::level::key()?).map(Vec::as_slice),
        },
        "the backup",
    )?;
    let ca = Ca::from_pem(&b.ca_pem, &b.ca_key)?;
    let platform_key = PlatformKey::decode(&b.platform_key)?;
    // The key that the store needs, before anything is written.
    let record = find(keys::platform_key()?).ok_or("the backup has no platform key record")?;
    let record: PlatformKeyRecord = serde_json::from_slice(record)?;
    if record.id != platform_key.id() {
        return Err("the backup's platform key is not its cluster's".into());
    }
    let policy = match find(keys::tpm_policy()?) {
        Some(v) => serde_json::from_slice(v)?,
        None => TpmPolicy::default(),
    };
    let own = (start.ca.as_deref(), start.node_pem.as_deref());
    let in_place = start
        .node
        .clone()
        .map(|cfg| check_in_place(data, (cfg, own), &ca, &platform_key, &policy))
        .transpose()?;
    let name = match (&in_place, &asked.name) {
        (Some(p), _) => p.cfg.name.clone(),
        (None, Some(n)) => {
            // Another node's name would give the new node that node's records (its identity
            // replaced, its instances and volumes taken as this one's).
            if *n != b.name
                && (find(keys::node(n)?).is_some() || find(keys::node_identity(n)?).is_some())
            {
                return Err(format!(
                    "node {n} is another node of the backup's cluster: a restore on an empty \
                     directory takes the name of the backup's controller ({}) or one the backup \
                     does not hold; to make {n} the controller, restore in place on it",
                    b.name
                )
                .into());
            }
            n.clone()
        }
        (None, None) => b.name.clone(),
    };
    let checked = check(&b.store, &name, &keep)?;
    // Its peer address, given or the backup's: a restore without one is refused here, before
    // anything is written (Q159).
    checked.restorable.peer_address(asked.peer_address)?;
    let backup_has_members = checked.restorable.has_members;
    let when = b
        .create_time
        .replace_nanosecond(0)?
        .format(&time::format_description::well_known::Rfc3339)?;
    let of = b.cluster_uid.as_deref().map_or(
        "a cluster (a backup made before backups named it)".into(),
        |u| format!("cluster {u}"),
    );
    let ending = checked
        .members
        .iter()
        .map(|(n, id)| format!("{n} (member {id})"))
        .collect::<Vec<_>>();
    talk.say(&format!(
        "The backup of {of}, made on controller {} as of {when} (UTC).\n",
        b.name
    ))?;
    if !ending.is_empty() {
        talk.say(&format!(
            "Every membership of the store it holds ends: {}.\n",
            ending.join(", ")
        ))?;
    }
    let off = match &in_place {
        Some(p) if p.cfg.role == Role::Controller || checked.holds_controller => {
            "This node is one of the old controllers: the others must be off for good. A \
             restore does not reach them: each keeps the old cluster's keys until it is reset \
             (`torngatd member reset`; on the old first controller, with `--controller \
             <host:port>`, the restored controller's control endpoint)."
        }
        _ => {
            "The old controllers must be off for good. A restore does not reach them: each keeps \
             the old cluster's keys until it is reset (`torngatd member reset`; on the old first \
             controller, with `--controller <host:port>`, the restored controller's control \
             endpoint)."
        }
    };
    let here = match &in_place {
        Some(p) => {
            if !checked.known {
                talk.say(&format!(
                    "Node {name} joined after the backup: the restored controller does not know \
                     its instances, which its agent stops at its first comparison, nor the \
                     volumes made since, which stay on it unreadable.\n"
                ))?;
            }
            if record_of_key(&b.store, &name, &p.identity)?.is_none() {
                talk.say(&format!(
                    "The backup has no identity record of node {name}'s key: the node is \
                     enrolled from its certificate alone, without an attestation key, so it \
                     cannot prove its boot until it joins again with its TPM.\n"
                ))?;
            }
            format!(
                "this node, {name}, in place (its key, volumes and instances kept; its copy of \
                 the store set aside under {}/)",
                crate::replaced::DIR
            )
        }
        None => {
            // A TPM the cluster requires and this machine lacks: refused before the question.
            talk.check_key(policy.required)?;
            format!("this machine, as node {name}")
        }
    };
    let confirmed = talk.ask(&format!(
        "Restore it on {here}, which becomes the cluster's one controller? Changes made since \
         then are lost. {off} Type yes: "
    ))?;
    if confirmed.trim() != "yes" {
        return Err("not restored".into());
    }
    // Only now: the old store is read by opening it, which may write its own files.
    let old_store = crate::member::store_dir(data);
    if in_place.is_some()
        && old_store.exists()
        && let Some(note) = old_controllers_note(old_controllers(&old_store, &name))
    {
        talk.say(&format!("\n{note}\n"))?;
    }

    // The restored node keeps the unique id of the backup's record of its name, whatever its key
    // (#181, owner's decision Q244 a); a new one when the backup has none ([`check`]).
    let node_uid = checked.node_uid;
    let (identity, set_aside, chain_pem, ak_proof) = match &in_place {
        Some(p) => {
            let set_aside = crate::replaced::set_aside(data, &p.cfg, OffsetDateTime::now_utc())?;
            keys_in_place(data, &ca, &platform_key)?;
            let identity = NodeIdentity {
                node_uid: Some(node_uid),
                ..p.identity.clone()
            };
            (identity, set_aside, None, None)
        }
        None => {
            // Made by the node half, in the TPM the backup's cluster requires, with its
            // attestation key, checked against the backup's vendor roots (checked above).
            let key = talk.node_key(policy.required)?;
            let roots = find(torngat_controller::tpm_roots::key()?)
                .map(|r| torngat_controller::tpm_roots::decode(r))
                .transpose()?
                .unwrap_or_default();
            let ak = crate::own_ak::take(talk, &key, &roots)?;
            private_dir(&data.join("keys"))?;
            let path = platform_key_path(data);
            platform_key.save(&path)?;
            PlatformKey::sync(&path)?;
            let (identity, chain) =
                set_up_controller(data, &ca, (&name, node_uid), &key, ak.as_ref())?;
            (identity, None, Some(chain), ak.map(|a| a.proof))
        }
    };

    let id = checked.restorable.id;
    // Its own peer key (a new one in place: the old member directory was set aside), written
    // durably before it is pinned.
    let member_key = crate::member_key::MemberKey::load_or_make(data, id)?;
    let store = open_store(data, Cluster::New, id).await?;
    let filled = async {
        let filled = fill(
            &store,
            b.store,
            &name,
            &identity,
            (asked.peer_address, &member_key.spki_sha256()),
            &keep,
            checked,
        )
        .await?;
        // The administrator key given: the backup's keys are not restored.
        store
            .put(admin_keys_key()?, admin_keys.encode()?, Precondition::None)
            .await?;
        Res::Ok(filled)
    }
    .await;
    store.shutdown().await?;
    let Filled {
        members:
            torngat_members::Restored {
                id: restored_id,
                address,
                standbys,
                controllers,
                removing_controllers,
            },
        roles_taken,
        controller_roles_taken,
    } = filled?;
    if restored_id != id {
        return Err(format!(
            "the restored store made member {restored_id}, not member {id} as checked: restore again"
        )
        .into());
    }

    let mut lines = vec![format!(
        "Restored controller {name}, member {id} of the store. Administrator keys: {}.",
        admin_keys
            .keys()
            .iter()
            .map(|k| format!("{} ({})", k.fingerprint, k.name))
            .collect::<Vec<_>>()
            .join(", ")
    )];
    if let Some(dir) = set_aside {
        lines.push(format!(
            "This node's copy of the old store is set aside in {} (deleted only by `torngatd \
             member reset --replaced`).",
            dir.display()
        ));
    }
    let from = if backup_has_members && asked.peer_address.is_none() {
        "the backup's"
    } else {
        "given with --peer-address"
    };
    lines.push(format!(
        "Member {id} of the store (this controller) has the peer address {address}, {from}."
    ));
    lines.push(
        "The other nodes connect again if this machine has the address they dial (the old \
         controller's)."
            .to_owned(),
    );
    lines.extend(standby_lines(&standbys, &roles_taken));
    lines.extend(controller_lines(
        &controllers,
        &removing_controllers,
        &controller_roles_taken,
    ));
    let member = crate::member::MemberConfig::controller(id, crate::store_uid(data)?);
    // One frame each, before the set-up: shown once `node.json` is written.
    for line in &lines {
        talk.later(line)?;
    }
    Ok(SetUp {
        name,
        ca_pem: ca.cert_pem().to_owned(),
        chain_pem,
        member,
        ak_proof,
    })
}
/// What became of the backup's controller members (ended, or being removed: none kept) and of the
/// role `controller` on other nodes than this one, each with what to do on the node. A member's
/// role is said to be taken away only when it was (its node record is in the backup).
fn controller_lines(
    ended: &[torngat_members::RestoredController],
    removing: &[torngat_members::RestoredController],
    roles_taken: &[Name],
) -> Vec<String> {
    let mut lines = Vec::new();
    if !ended.is_empty() || !removing.is_empty() {
        lines.extend([
            "Controller members of the backup (none is kept: its copy of the store and the keys \
             it may hold are of the old cluster):"
                .to_owned(),
        ]);
    }
    let all = ended
        .iter()
        .map(|c| (c, "membership ended"))
        .chain(removing.iter().map(|c| {
            (
                c,
                "membership being removed, ended by this controller once it runs",
            )
        }));
    for (c, what) in all {
        let role = if roles_taken.contains(&c.node) {
            "; its role controller taken away"
        } else {
            ""
        };
        lines.extend([format!(
            "    {} (member {} of the backup): {what}{role}; on the node, stop torngatd, run \
             `torngatd member reset` (it removes its old copy and the two keys it was given), then \
             start it; give it the role controller again to make it a controller member of this \
             cluster",
            c.node, c.old
        )]);
    }
    let others: Vec<&str> = roles_taken
        .iter()
        .filter(|n| !ended.iter().chain(removing).any(|c| &c.node == *n))
        .map(Name::as_str)
        .collect();
    if !others.is_empty() {
        lines.extend([format!(
            "The role controller was also taken away from these nodes, which held it without a \
             current membership: {}",
            others.join(", ")
        )]);
    }
    lines
}

/// What became of the backup's standby controllers, kept or not, and of the role on the nodes
/// not kept, and which ones need `torngatd member reset`: lines for the operator.
fn standby_lines(
    standbys: &[torngat_members::RestoredStandby],
    roles_taken: &[Name],
) -> Vec<String> {
    let mut lines = Vec::new();
    if !standbys.is_empty() {
        lines.push("Standby controllers of the backup (each membership ended):".to_owned());
    }
    for s in standbys {
        let what = if s.kept {
            "kept: once this controller runs, it makes the node a member again under a new number, \
             when the node passes the role's checks, and only once the node reports that it holds \
             no membership (its old copy cleared); on the node, stop torngatd, run `torngatd \
             member reset`, then start it"
        } else {
            "not kept (--keep-standby): its role standby-controller taken away; on the node, run \
             `torngatd member reset` to clear its old copy"
        };
        lines.push(format!(
            "    {} (member {} of the backup): {what}",
            s.node, s.old
        ));
    }
    let others: Vec<&str> = roles_taken
        .iter()
        .filter(|n| !standbys.iter().any(|s| &s.node == *n))
        .map(Name::as_str)
        .collect();
    if !others.is_empty() {
        lines.push(format!(
            "The role standby-controller was also taken away from these nodes, which held it \
             without a current membership: {}",
            others.join(", ")
        ));
    }
    lines
}

/// What [`check`] found in a backup.
#[derive(Debug)]
pub(crate) struct Checked {
    /// What the restore makes of the backup's members: the restored controller's new id.
    pub restorable: torngat_members::Restorable,
    /// The memberships the restore ends: the node and id of every record that is not removed.
    pub members: Vec<(Name, torngat_store::NodeId)>,
    /// Whether the backup has a node record of the restored node (it did not join after it).
    pub known: bool,
    /// The nodes that hold the role `standby-controller` ([`role_holders`]).
    pub holders: Vec<Name>,
    /// The nodes other than the restored one that hold the role `controller`.
    pub controllers: Vec<Name>,
    /// Whether the restored node holds the role `controller` in the backup.
    pub holds_controller: bool,
    /// The unique id the restored node gets (#181, owner's decision Q244 a): that of the backup's
    /// record of its name, whatever its key; a new one when the backup has no record of it.
    pub node_uid: uuid::Uuid,
}

/// The checks of a backup's `rows` for a restore of node `name`, made before the prompt so that a
/// refusal writes nothing: its members are ones this version restores (any number of voters, of
/// any node: [`torngat_members::Members::restorable`]), every node record and node identity can
/// be read (whether a node holds a role must be told, and a renewal token must be dropped), every
/// node identity has a node id (#181, owner's decision Q243 a: a backup made before node ids is
/// refused by its content; its contents version is the same), and
/// each node of `keep` is a standby of the backup, other than `name`, whose node holds the role
/// `standby-controller` (else it would not be made a member again).
pub(crate) fn check(
    rows: &[(Key, Vec<u8>)],
    name: &Name,
    keep: &std::collections::BTreeSet<Name>,
) -> Res<Checked> {
    let members = torngat_members::Members::from_rows(rows.iter().map(|(k, v)| {
        let v = torngat_store::Versioned {
            revision: 0,
            value: v.clone(),
        };
        (k.clone(), v)
    }));
    let restorable = members.restorable(name)?;
    members.keepable(keep, name)?;
    let identities = keys::node_identities()?;
    for (k, v) in rows.iter().filter(|(k, _)| k.has_prefix(&identities)) {
        if identity_of(k, v, ("the backup", "the restore"))?
            .node_uid
            .is_none()
        {
            return Err(
                "this backup was made before node ids: it cannot be restored by this release"
                    .into(),
            );
        }
    }
    let holders = role_holders(rows, NodeRole::StandbyController)?;
    let (here, controllers): (Vec<Name>, _) = role_holders(rows, NodeRole::Controller)?
        .into_iter()
        .partition(|n| n == name);
    if let Some(n) = keep.iter().find(|n| !holders.contains(n)) {
        return Err(format!(
            "node {n}, named to be kept, does not hold the role standby-controller in the backup: \
             it would not be made a member again (give it the role after the restore instead)"
        )
        .into());
    }
    let node = keys::node(name)?;
    let record = rows.iter().find(|(k, _)| *k == node);
    let node_uid = match record {
        Some((k, v)) => {
            serde_json::from_slice::<torngat_api::node::Node>(v)
                .map_err(|e| {
                    format!(
                        "{}: the backup's node record cannot be read ({:?}): the restore is \
                         refused",
                        k.as_str(),
                        e.classify()
                    )
                })?
                .metadata
                .uid
        }
        None => uuid::Uuid::now_v7(),
    };
    Ok(Checked {
        restorable,
        members: members
            .records()
            .filter(|(_, r)| r.is_current())
            .map(|(id, r)| (r.node.clone(), id))
            .collect(),
        known: record.is_some(),
        holders,
        controllers,
        holds_controller: !here.is_empty(),
        node_uid,
    })
}

/// What [`fill`] did to the members and the roles.
pub(crate) struct Filled {
    pub members: torngat_members::Restored,
    /// The nodes whose role `standby-controller` was taken away (not named in `keep`).
    pub roles_taken: Vec<Name>,
    /// The nodes whose role `controller` was taken away (every one but the restored node).
    pub controller_roles_taken: Vec<Name>,
}

/// Writes a backup's keys (`rows`) into the restored store and makes the node `name` its
/// controller, enrolled with `identity`: a new history; renewal tokens left out of every node
/// identity; this node's identity the backup's record if it is for the same key (the attestation
/// keys it names kept, its `not_after` that of `identity`, the certificate the node holds), else
/// `identity`; every membership of the backup ended and this node a new
/// member, a voter, at `peer_address` if given (also as its node's `spec.peer_address`), its member
/// key's SHA-256 `peer_key` pinned with its record (#144, S1-3); the role
/// `standby-controller` kept only on the nodes named in `keep`, taken away from every other node
/// of `checked.holders` (those that hold it in the backup, [`check`]), whatever its records; the
/// role `controller` taken away from every node of `checked.controllers` (those other than
/// `name` that hold it in the backup): none is kept; and this node's record made, or edited, to
/// hold the role `controller` and not `standby-controller`. Restore makes no standby member: the
/// running leader's reconciler makes a kept standby one again, under the role's checks.
pub(crate) async fn fill(
    store: &Store,
    rows: Vec<(Key, Vec<u8>)>,
    name: &Name,
    identity: &NodeIdentity,
    (peer_address, peer_key): (Option<std::net::SocketAddr>, &str),
    keep: &std::collections::BTreeSet<Name>,
    Checked {
        holders,
        controllers,
        ..
    }: Checked,
) -> Res<Filled> {
    let me = keys::node_identity(name)?;
    let kept = record_of_key(&rows, name, identity)?.map(|i| NodeIdentity {
        renewal_token: None,
        // The certificate the node holds now: it may have been renewed since the backup.
        not_after: identity.not_after,
        // The one the restore gives (Q244 a), which its record holds.
        node_uid: identity.node_uid,
        ..i
    });
    // This node is enrolled below: a registration of its name in the backup (it joined after the
    // backup was made) is not restored, never left beside the node (#167).
    let registration = keys::node_registration(name)?;
    for (k, v) in rows {
        if k == registration {
            tracing::info!(node = %name,
                "the registration of the node is not restored: this node is enrolled");
        } else if restored(&k, &me)? {
            let v = kept_value(&k, v, ("the backup", "the restore"))?;
            store.put(k, v, Precondition::Absent).await?;
        }
    }
    // A new history: nodes take this store's revisions, which are lower than theirs.
    torngat_controller::sync_history::replace_history(store).await?;
    // The platform's own organization (#553), when the backup has none; active again when it was
    // marked for deletion. A damaged one is logged and left, as any other organization's records
    // are: it keeps no backup from being restored.
    torngat_apiserver::ensure_platform_organization(store).await?;
    torngat_controller::identity::enroll(store, name, kept.as_ref().unwrap_or(identity)).await?;
    // Its membership of the store: a new member, for that key, its member key pinned.
    let members = torngat_members::restore(
        store,
        name,
        &identity.spki_sha256,
        peer_key,
        peer_address,
        keep,
        OffsetDateTime::now_utc(),
    )
    .await?;
    let (roles_taken, controller_roles_taken) =
        set_roles(store, name, keep, (holders, controllers), peer_address).await?;
    Ok(Filled {
        members,
        roles_taken,
        controller_roles_taken,
    })
}

/// The roles of a store whose one controller is node `name` (a restore's, a recovery's): the
/// role `standby-controller` taken away from every node of `holders` (those that hold it) not
/// named in `keep`, the role `controller` from every node of `controllers` (those other than
/// `name` that hold it), and `name`'s record made, or edited, to hold the role `controller` and
/// not `standby-controller`, at `peer_address` if given (as its `spec.peer_address`). The nodes
/// whose role `standby-controller` was taken away, then those whose role `controller` was.
pub(crate) async fn set_roles(
    store: &Store,
    name: &Name,
    keep: &std::collections::BTreeSet<Name>,
    (holders, controllers): (Vec<Name>, Vec<Name>),
    peer_address: Option<std::net::SocketAddr>,
) -> Res<(Vec<Name>, Vec<Name>)> {
    let mut roles_taken = Vec::new();
    for node in holders.into_iter().filter(|n| !keep.contains(n)) {
        edit_spec(store, &node, |spec| {
            spec.roles
                .remove(&torngat_api::node::Role::StandbyController)
        })
        .await?;
        roles_taken.extend([node]);
    }
    let mut controller_roles_taken = Vec::new();
    for node in controllers {
        edit_spec(store, &node, |spec| {
            spec.roles.remove(&NodeRole::Controller)
        })
        .await?;
        controller_roles_taken.extend([node]);
    }
    // This node is the controller: its record holds the role (made for a node that joined after
    // the backup, with the node id of its identity, enrolled before: #181), and the address given.
    if store.get(&keys::node(name)?).await?.is_none() {
        let ikey = keys::node_identity(name)?;
        let uid = store
            .get(&ikey)
            .await?
            .map(|v| identity_of(&ikey, &v.value, ("the store", "the role")))
            .transpose()?
            .and_then(|i| i.node_uid)
            .ok_or_else(|| format!("node {name} has no identity with a node id"))?;
        torngat_controller::create_first_node(store, name, uid, [NodeRole::Controller].into())
            .await?;
    }
    edit_spec(store, name, |spec| {
        let mut changed = spec.roles.insert(NodeRole::Controller);
        changed |= spec.roles.remove(&NodeRole::StandbyController);
        if let Some(a) = peer_address {
            changed |= spec.peer_address != Some(a);
            spec.peer_address = Some(a);
        }
        changed
    })
    .await?;
    Ok((roles_taken, controller_roles_taken))
}

/// The nodes of a backup's `rows` that hold `role`. A node record that does not decode refuses the
/// restore: whether it holds the role cannot be told.
pub(crate) fn role_holders(rows: &[(Key, Vec<u8>)], role: NodeRole) -> Res<Vec<Name>> {
    role_holders_in(rows, role, ("the backup", "the restore"))
}

/// [`role_holders`] of the rows of `what.0` (a backup, a store), whose refusal names `what.1`
/// (the command refused).
pub(crate) fn role_holders_in(
    rows: &[(Key, Vec<u8>)],
    role: NodeRole,
    what: (&str, &str),
) -> Res<Vec<Name>> {
    let prefix = keys::nodes()?;
    let mut found = Vec::new();
    for (k, v) in rows.iter().filter(|(k, _)| k.has_prefix(&prefix)) {
        // The class of error only: serde's message can quote the value.
        let n: torngat_api::node::Node = serde_json::from_slice(v).map_err(|e| {
            format!(
                "{}: a node record of {} cannot be read ({:?}): {} is refused, as whether it \
                 holds a role cannot be told",
                k.as_str(),
                what.0,
                e.classify(),
                what.1
            )
        })?;
        if n.spec.roles.contains(&role) {
            found.extend([n.metadata.name]);
        }
    }
    Ok(found)
}

/// Changes `node`'s spec in the restored store with `change` (which says whether it changed
/// anything), by compare-and-swap, so that its settings and its member record agree: its peer
/// address given with `restore --peer-address`, the role of a standby not kept. A store without
/// that node's record is left as it is.
async fn edit_spec(
    store: &Store,
    node: &Name,
    change: impl FnOnce(&mut torngat_api::node::NodeSpec) -> bool,
) -> Res<()> {
    let key = keys::node(node)?;
    let Some(v) = store.get(&key).await? else {
        return Ok(());
    };
    let mut n: torngat_api::node::Node = serde_json::from_slice(&v.value)?;
    if !change(&mut n.spec) {
        return Ok(());
    }
    n.metadata.generation += 1;
    n.metadata.update_time = Some(OffsetDateTime::now_utc());
    store
        .put(
            key,
            serde_json::to_vec(&n)?,
            Precondition::Revision(v.revision),
        )
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// A restore leaves out the backup's history identifier, its administrator keys and the admin
    /// token's digest of a version before them.
    #[test]
    fn a_restore_leaves_out_the_old_history() {
        let me = keys::node_identity(&Name::new("c1").unwrap()).unwrap();
        let n1 = Name::new("n1").unwrap();
        for (key, kept) in [
            (keys::sync_history().unwrap(), false),
            (keys::join_token("t").unwrap(), false),
            (me.clone(), false),
            (keys::node(&n1).unwrap(), true),
            (keys::node_identity(&n1).unwrap(), true),
            (keys::image_settings().unwrap(), true),
            (keys::boot_policy().unwrap(), true),
            (keys::boot_record(&n1).unwrap(), true),
            // Role removal (RR-1): the cleared marks and the removal records are the backup's.
            (torngat_members::cleared::mark_key(7).unwrap(), true),
            (
                torngat_members::removal::removal_key(&n1, torngat_api::node::Role::Compute)
                    .unwrap(),
                true,
            ),
            // The restore writes the key given instead: no key removed since the backup comes
            // back, and a binary made before administrator keys refuses the restored store.
            (admin_keys_key().unwrap(), false),
            (former_token_key().unwrap(), false),
        ] {
            assert_eq!(restored(&key, &me).unwrap(), kept, "{}", key.as_str());
        }
        // The TPM vendor roots are restored with the store.
        for key in [
            torngat_controller::tpm_roots::key().unwrap(),
            // The cluster level is the backup's own: the restore keeps it.
            torngat_members::level::key().unwrap(),
        ] {
            assert!(restored(&key, &me).unwrap(), "{}", key.as_str());
        }
    }

    /// A restore leaves out the recovery record (#234, 10c): it names the old voters of the
    /// backup's cluster, whom the restored cluster, with its new member, must never call.
    #[test]
    fn a_restore_drops_the_recovery_record() {
        let me = keys::node_identity(&Name::new("c1").unwrap()).unwrap();
        let key = torngat_members::recovery::recovery_key().unwrap();
        assert!(!restored(&key, &me).unwrap());
    }

    /// N8 (#558): a session that was ended after the backup must not work again, so none comes back,
    /// nor a count of those left out. What else is an organization's or the platform's does, whatever
    /// its name.
    #[test]
    fn a_restore_brings_back_no_session() {
        let me = keys::node_identity(&Name::new("c1").unwrap()).unwrap();
        let (rest, id) = ("0".repeat(62), "5".repeat(32));
        let session = ["sessions", "8a", &rest, &id];
        let binding = ["bindings", "0193b2a4-0000-7000-8000-000000000001"];
        for (path, kept) in [
            ([&["orgs", "acme"][..], &session].concat(), false),
            (vec!["orgs", "acme", "sessioncount"], false),
            ([&["platform"][..], &session].concat(), false),
            (vec!["platform", "sessioncount"], false),
            (
                [&["orgs", "acme", "visits", "beta"][..], &session].concat(),
                false,
            ),
            (vec!["orgs", "acme", "visits", "beta", "count"], false),
            (vec!["orgs", "acme", "outside", "visits"], true),
            ([&["orgs", "visits"][..], &binding].concat(), true),
            ([&["orgs", "acme"][..], &binding].concat(), true),
            ([&["orgs", "sessions"][..], &binding].concat(), true),
            (
                [&["orgs", "acme", "projects", "sessions"][..], &binding].concat(),
                true,
            ),
            (vec!["orgs", "acme", "providers", "sessions"], true),
            (vec!["platform", "state"], true),
            (vec!["orgs", "acme", "local", "emergency", "session"], false),
            (vec!["orgs", "acme", "local", "emergency", "account"], true),
            // A local user may be named so.
            (vec!["orgs", "acme", "local", "usernames", "session"], true),
            (vec!["orgs", "acme", "local", "users", binding[1]], true),
            (vec!["orgs", "acme", "local", "accounts", binding[1]], true),
            (vec!["orgs", "acme", "local", "codes", binding[1]], true),
            (vec!["orgs", "acme", "local", "groups", binding[1]], true),
            (vec!["orgs", "acme", "local", "groupnames", "session"], true),
            (vec!["emergency", "orgs", "acme"], true),
        ] {
            let key = Key::new("iam", path).unwrap();
            assert_eq!(restored(&key, &me).unwrap(), kept, "{}", key.as_str());
        }
    }

    /// The administrator key the tests restore with.
    fn test_keys() -> torngat_apiserver::admin_keys::AdminKeys {
        crate::admin_keys_from(&format!("torngatk1-sha256:{}", "ab".repeat(32)), "admin").unwrap()
    }

    /// Known answers: only ever added to. A change here is a change of an at-rest format. The
    /// contents of a backup (inside the sealed envelope) as MessagePack with field names, version
    /// first; a version this one does not know is refused, a later one too.
    #[test]
    fn backup_contents_known_answer() {
        let text = "87a776657273696f6e01ab6372656174655f74696d65b4313937302d30312d30315430303a3030\
                    3a30305aa46e616d65a26331a663615f70656da26361a663615f6b6579a36b6579ac706c617466\
                    6f726d5f6b6579a2706ba573746f72659192aa706c6174666f726d2f619101";
        let c = Contents {
            version: CONTENTS_WITHOUT_UID,
            create_time: OffsetDateTime::UNIX_EPOCH,
            name: Name::new("c1").unwrap(),
            ca_pem: "ca".into(),
            ca_key: Zeroizing::new("key".into()),
            platform_key: Zeroizing::new("pk".into()),
            store: vec![(Key::new("platform", ["a"]).unwrap(), vec![1])],
            cluster_uid: None,
        };
        let bytes = encode(&c).unwrap();
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, text);
        let back = decode(&bytes).unwrap();
        assert_eq!(
            (back.version, back.name.as_str(), back.store.len()),
            (1, "c1", 1)
        );
        // A later version: refused, whatever else it holds. (Version 2 is known since it records
        // the cluster uid: `backup_contents_with_a_cluster_uid_known_answer`.)
        let mut later = bytes.to_vec();
        later[9] = 3;
        let e = decode(&later).err().unwrap().to_string();
        assert!(e.contains("of version 3, made by a later version"), "{e}");
    }

    /// Known answers: only ever added to. Contents of version 2 record the cluster uid of the
    /// store they were made from, as the last field; version 2 without one, and version 1 with
    /// one, are refused; a version 1 backup still opens (`backup_contents_known_answer`).
    #[test]
    fn backup_contents_with_a_cluster_uid_known_answer() {
        let text = "88a776657273696f6e02ab6372656174655f74696d65b4313937302d30312d30315430303a3030\
                    3a30305aa46e616d65a26331a663615f70656da26361a663615f6b6579a36b6579ac706c617466\
                    6f726d5f6b6579a2706ba573746f72659192aa706c6174666f726d2f619101ab636c7573746572\
                    5f756964d9203131313131313131313131313131313131313131313131313131313131313131";
        let c = Contents {
            version: CONTENTS_VERSION,
            create_time: OffsetDateTime::UNIX_EPOCH,
            name: Name::new("c1").unwrap(),
            ca_pem: "ca".into(),
            ca_key: Zeroizing::new("key".into()),
            platform_key: Zeroizing::new("pk".into()),
            store: vec![(Key::new("platform", ["a"]).unwrap(), vec![1])],
            cluster_uid: Some("11".repeat(16)),
        };
        let bytes = encode(&c).unwrap();
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, text);
        let back = decode(&bytes).unwrap();
        assert_eq!(
            (back.version, back.cluster_uid.as_deref()),
            (2, Some("11".repeat(16).as_str()))
        );
        for (version, uid) in [
            (2, None),
            (1, Some("11".repeat(16))),
            (2, Some("xy".into())),
        ] {
            let odd = Contents {
                version,
                create_time: OffsetDateTime::UNIX_EPOCH,
                name: Name::new("c1").unwrap(),
                ca_pem: "ca".into(),
                ca_key: Zeroizing::new("key".into()),
                platform_key: Zeroizing::new("pk".into()),
                store: Vec::new(),
                cluster_uid: uid.clone(),
            };
            let e = decode(&encode(&odd).unwrap()).err().unwrap().to_string();
            assert!(
                e.contains("do not hold a cluster uid as that version does"),
                "{version} {uid:?}: {e}"
            );
        }
    }

    /// A backup is made only by the confirmed leader: a store that refuses the confirmation (a
    /// leader just deposed, whose reads still succeed) gets no backup, and the API answers `503`
    /// (try again), not an internal error.
    #[tokio::test]
    async fn a_backup_is_made_only_by_the_confirmed_leader() {
        let data = tempfile::tempdir().unwrap();
        let store = open_store(data.path(), Cluster::New, 1).await.unwrap();
        let b = Backups {
            store: store.clone(),
            platform_key: Arc::new(PlatformKey::generate().unwrap()),
            data: data.path().to_path_buf(),
            name: Name::new("c1").unwrap(),
            cluster: torngat_store::ClusterUid::from_bytes([1; 16]),
        };
        store.refuse_confirmations(true);
        let e = api_error(b.make().await.unwrap_err());
        assert!(
            matches!(e, torngat_apiserver::ApiError::Unavailable),
            "{e:?}"
        );
        // Confirmed: it reads on (no recovery code here, so no backup).
        store.refuse_confirmations(false);
        assert!(b.make().await.unwrap().is_none());
        let e = api_error("not a store error".into());
        assert!(
            matches!(e, torngat_apiserver::ApiError::Internal(_)),
            "{e:?}"
        );
        store.shutdown().await.unwrap();
    }

    /// A stopped store in `dir` holding the member records `records` (written through Raft, as
    /// member 1 alone), and `garbage` as the record of each id given: what a restore in place
    /// finds on a node before it sets its store aside. Beside them, cleared marks (role removal,
    /// RR-1): one that reads for each record, and one that does not.
    async fn old_store(
        dir: &Path,
        records: &[(
            u64,
            &str,
            torngat_api::node::MemberKind,
            torngat_api::node::MemberState,
        )],
        garbage: &[u64],
    ) {
        let s = Store::open(
            dir,
            1,
            torngat_store::default_config(),
            torngat_store::nonet::NoNetwork,
        )
        .await
        .unwrap();
        s.initialize([(1, torngat_store::Node::default())].into())
            .await
            .unwrap();
        crate::leading(&s).await.unwrap();
        for (id, node, kind, state) in records {
            let r = torngat_members::Record {
                node: Name::new(*node).unwrap(),
                kind: *kind,
                state: *state,
                address: None,
                spki_sha256: "ab".repeat(32),
                since: OffsetDateTime::UNIX_EPOCH,
                keys_sent: None,
            };
            let key = torngat_members::record_key(*id).unwrap();
            let value = torngat_members::encode(&r).unwrap();
            s.put(key, value, Precondition::Absent).await.unwrap();
        }
        for id in garbage {
            let key = torngat_members::record_key(*id).unwrap();
            s.put(key, b"not a record".to_vec(), Precondition::Absent)
                .await
                .unwrap();
        }
        use torngat_members::cleared::{How, Mark, encode_mark, mark_key};
        let mark = encode_mark(&Mark::new(How::Reported, OffsetDateTime::UNIX_EPOCH)).unwrap();
        for (id, ..) in records {
            s.put(mark_key(*id).unwrap(), mark.clone(), Precondition::Absent)
                .await
                .unwrap();
        }
        s.put(
            mark_key(999).unwrap(),
            b"not a mark".to_vec(),
            Precondition::Absent,
        )
        .await
        .unwrap();
        s.shutdown().await.unwrap();
    }

    /// Once a restore in place is confirmed, it names the old cluster's other controllers that
    /// the node's store holds (records of kind controller of other nodes), to be stopped or reset,
    /// those it records as removed apart (#241: one removed while away still holds the keys);
    /// nothing when there is none. A store that cannot be read, or one of whose records cannot,
    /// gives the general advice instead, never an error.
    #[tokio::test]
    async fn a_confirmed_restore_in_place_names_the_old_controllers_its_store_holds() {
        use torngat_api::node::MemberKind::{Controller, NonVoting};
        use torngat_api::node::MemberState::{Learner, Removed, Removing, Voter};
        let me = Name::new("c1").unwrap();
        let data = tempfile::tempdir().unwrap();
        let dir = data.path().join("named");
        old_store(
            &dir,
            &[
                (1, "c1", Controller, Voter),
                (3, "c3", Controller, Voter),
                (4, "c4", Controller, Removing),
                (5, "c5", Controller, Removed),
                (6, "s6", NonVoting, Learner),
                (7, "c7", Controller, Learner),
            ],
            &[],
        )
        .await;
        let found = old_controllers(&dir, &me).unwrap();
        assert_eq!(
            found.current,
            ["c3 (member 3)", "c4 (member 4)", "c7 (member 7)"]
        );
        assert_eq!(found.removed, ["c5 (member 5)"]);
        let note = old_controllers_note(Ok(found)).unwrap();
        assert!(
            note.starts_with(
                "The old store names other controllers: c3 (member 3), c4 (member 4), c7 (member 7)."
            ) && note.contains("`torngatd member reset`")
                && note.contains("keeps the old cluster's keys")
                && note.ends_with(
                    " Controllers the old store records as removed: c5 (member 5). Any that was \
                     away when it was removed may still hold the keys: treat each the same."
                ),
            "{note}"
        );
        // Only itself: nothing to say.
        let alone = data.path().join("alone");
        old_store(&alone, &[(1, "c1", Controller, Voter)], &[]).await;
        assert_eq!(
            old_controllers(&alone, &me).unwrap(),
            OldControllers::default()
        );
        assert_eq!(old_controllers_note(old_controllers(&alone, &me)), None);
        // Another controller that the old store records as removed only (removed while away,
        // #241): named, with the same advice.
        let removed = data.path().join("removed");
        old_store(
            &removed,
            &[(1, "c1", Controller, Voter), (5, "c5", Controller, Removed)],
            &[],
        )
        .await;
        let note = old_controllers_note(old_controllers(&removed, &me)).unwrap_or_default();
        assert!(
            note.starts_with("Controllers the old store records as removed: c5 (member 5).")
                && note.contains("may still hold the keys")
                && note.contains("`torngatd member reset`")
                && !note.contains("names other controllers"),
            "{note}"
        );
        // A single other controller: named in the singular.
        let single = data.path().join("single");
        old_store(
            &single,
            &[(1, "c1", Controller, Voter), (3, "c3", Controller, Voter)],
            &[],
        )
        .await;
        let note = old_controllers_note(old_controllers(&single, &me)).unwrap_or_default();
        assert!(
            note.starts_with("The old store names another controller: c3 (member 3). On it, stop"),
            "{note}"
        );
        // Only a removed one, itself not in the store.
        let only_removed = data.path().join("only-removed");
        old_store(&only_removed, &[(5, "c5", Controller, Removed)], &[]).await;
        let note = old_controllers_note(old_controllers(&only_removed, &me)).unwrap_or_default();
        assert!(
            note.starts_with("Controllers the old store records as removed: c5 (member 5).")
                && note.contains("`torngatd member reset`"),
            "{note}"
        );
        // Cannot be read: a record that does not decode, or no database at all.
        let damaged = data.path().join("damaged");
        old_store(&damaged, &[(3, "c3", Controller, Voter)], &[8]).await;
        let empty = data.path().join("empty");
        std::fs::create_dir(&empty).unwrap();
        for store in [&damaged, &empty] {
            let note = old_controllers_note(old_controllers(store, &me)).unwrap();
            assert!(
                note.starts_with("The old store's controllers cannot be read (")
                    && note.contains("On each old controller, stop it for good")
                    && note.contains("`torngatd member reset`"),
                "{note}"
            );
        }
        assert!(
            old_controllers(&damaged, &me)
                .unwrap_err()
                .to_string()
                .contains("member record 8 cannot be read")
        );
    }

    /// Restores `plain` (a backup's contents) sealed for a new recovery code, answering the
    /// code and "yes": `restore`'s own path, from the file on. Into `data`, which must stay as
    /// it was (absent) when the restore is refused.
    async fn restore_contents(plain: &[u8], data: &Path) -> Res<()> {
        let dir = tempfile::tempdir().unwrap();
        let platform_key = PlatformKey::generate().unwrap();
        let code = RecoveryCode::generate().unwrap();
        let sealed = code
            .register(&platform_key)
            .unwrap()
            .seal(&platform_key, plain)
            .unwrap();
        let file = dir.path().join("backup");
        std::fs::write(&file, sealed).unwrap();
        let mut code = Some(code.encode().unwrap());
        let mut yes = Some(Zeroizing::new("yes".to_owned()));
        // Both halves of the command, the controller's in this process (#144 step 1, S1-7b).
        let args = crate::offline::node_half::RestoreArgs {
            backup: file,
            tpm_device: "none".into(),
            peer_address: None,
            keep: Vec::new(),
            name: None,
            admin_key: test_keys().keys()[0].fingerprint.to_string(),
        };
        let launch = crate::offline::Launch::in_process(crate::controller_dir(data)?, false);
        let r = crate::offline::node_half::restore(
            data,
            &args,
            &mut move || yes.take().ok_or_else(|| "no more answers".into()),
            &mut move || code.take().ok_or_else(|| "no more codes".into()),
            &launch,
        );
        assert!(r.is_err() && !data.exists(), "refused, nothing written");
        r
    }

    /// A backup whose cluster level is above this release is refused by `restore`, before anything
    /// is written.
    #[tokio::test]
    async fn a_backup_of_a_later_level_is_refused_by_restore_before_anything_is_written() {
        use torngat_members::level::{Level, Stored, encode as level};
        let above = Level::new(9999, 999).unwrap();
        let b = Contents {
            version: CONTENTS_WITHOUT_UID,
            create_time: OffsetDateTime::UNIX_EPOCH,
            name: Name::new("c1").unwrap(),
            ca_pem: "ca".into(),
            ca_key: Zeroizing::new("key".into()),
            platform_key: Zeroizing::new("platform".into()),
            store: vec![
                (admin_keys_key().unwrap(), test_keys().encode().unwrap()),
                (
                    torngat_controller::tpm_roots::key().unwrap(),
                    torngat_controller::tpm_roots::encode(&[]).unwrap(),
                ),
                (
                    torngat_members::level::key().unwrap(),
                    level(&Stored {
                        level: above,
                        hold: false,
                    })
                    .unwrap(),
                ),
            ],
            cluster_uid: None,
        };
        let data = tempfile::tempdir().unwrap();
        let target = data.path().join("restored");
        let e = restore_contents(&encode(&b).unwrap(), &target)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.starts_with("the backup holds the cluster level 9999.999, above this release")
                && e.ends_with("use a release of at least 9999.999"),
            "{e}"
        );
    }

    /// A backup of the previous version (no version in its contents, its TPM vendor roots as a
    /// field of their own, no roots in its store) is refused by `restore`
    /// for its version, with what it costs to go on, before anything is written. One of version
    /// 1 without them in its store (not one this version makes) is refused for what it lacks.
    #[tokio::test]
    async fn a_backup_of_an_earlier_version_is_refused_by_restore_before_anything_is_written() {
        #[derive(Serialize)]
        struct Previous {
            #[serde(with = "time::serde::rfc3339")]
            create_time: OffsetDateTime,
            name: Name,
            ca_pem: String,
            ca_key: String,
            platform_key: String,
            tpm_roots: Vec<String>,
            store: Vec<(Key, Vec<u8>)>,
        }
        let node = keys::node(&Name::new("n1").unwrap()).unwrap();
        let old = Previous {
            create_time: OffsetDateTime::UNIX_EPOCH,
            name: Name::new("c1").unwrap(),
            ca_pem: "ca".into(),
            ca_key: "key".into(),
            platform_key: "platform".into(),
            tpm_roots: vec!["-----BEGIN CERTIFICATE-----\n...".into()],
            store: vec![(node.clone(), b"{}".to_vec())],
        };
        let data = tempfile::tempdir().unwrap();
        let target = data.path().join("restored");
        let e = restore_contents(&rmp_serde::to_vec_named(&old).unwrap(), &target)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.starts_with("the backup was made by an earlier version")
                && e.contains("makes a new cluster")
                && e.contains("stay on the earlier version"),
            "{e}"
        );
        // Version 1, its store without the settings, then with the roots only.
        let mut b = Contents {
            version: CONTENTS_WITHOUT_UID,
            create_time: OffsetDateTime::UNIX_EPOCH,
            name: Name::new("c1").unwrap(),
            ca_pem: "ca".into(),
            ca_key: Zeroizing::new("key".into()),
            platform_key: Zeroizing::new("platform".into()),
            store: vec![(node, b"{}".to_vec())],
            cluster_uid: None,
        };
        let e = restore_contents(&encode(&b).unwrap(), &target)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.starts_with("the backup does not hold the TPM vendor roots")
                && e.contains("makes a new cluster"),
            "{e}"
        );
        b.store.extend([(
            torngat_controller::tpm_roots::key().unwrap(),
            torngat_controller::tpm_roots::encode(&[]).unwrap(),
        )]);
        let e = restore_contents(&encode(&b).unwrap(), &target)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.starts_with("the backup does not hold the cluster level"),
            "{e}"
        );
        // A backup of this version has no field for the roots: they are in its store.
        let text = String::from_utf8_lossy(&encode(&b).unwrap()).into_owned();
        assert!(!text.contains("tpm_roots"));
    }

    /// Case 11 of PR A: a backup made before administrator keys (the admin token's digest in its
    /// store, no keys) passes the checks of a restore with the key given (it is then refused, for
    /// its CA, before anything is written: its contents here are not a cluster's). That digest and
    /// the backup's keys are never written to the restored store ([`restored`]).
    #[tokio::test]
    async fn an_older_backup_is_taken_with_the_key_given() {
        use torngat_members::level::{Stored, encode as level};
        let own = torngat_controller::level::own().unwrap();
        let b = Contents {
            version: CONTENTS_VERSION,
            create_time: OffsetDateTime::UNIX_EPOCH,
            name: Name::new("c1").unwrap(),
            ca_pem: "ca".into(),
            ca_key: Zeroizing::new("key".into()),
            platform_key: Zeroizing::new("platform".into()),
            store: vec![
                (
                    former_token_key().unwrap(),
                    format!(r#"{{"version":1,"sha256":"{}"}}"#, "ab".repeat(32)).into_bytes(),
                ),
                (
                    torngat_controller::tpm_roots::key().unwrap(),
                    torngat_controller::tpm_roots::encode(&[]).unwrap(),
                ),
                (
                    torngat_members::level::key().unwrap(),
                    level(&Stored {
                        level: own,
                        hold: false,
                    })
                    .unwrap(),
                ),
            ],
            cluster_uid: Some("11".repeat(16)),
        };
        let data = tempfile::tempdir().unwrap();
        let target = data.path().join("restored");
        let e = restore_contents(&encode(&b).unwrap(), &target)
            .await
            .unwrap_err()
            .to_string();
        assert!(!e.contains("admin"), "{e}");
        let me = keys::node_identity(&Name::new("c1").unwrap()).unwrap();
        for (k, _) in &b.store[..1] {
            assert!(!restored(k, &me).unwrap(), "{}", k.as_str());
        }
    }

    fn name(s: &str) -> Name {
        Name::new(s).unwrap()
    }

    /// A node record, with `roles`.
    /// The unique id of node `n` in these tests (#181).
    fn uid_of(n: &str) -> uuid::Uuid {
        uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, n.as_bytes())
    }

    fn node_row(n: &str, roles: &[&str]) -> (Key, Vec<u8>) {
        let v = serde_json::json!({
            "metadata": {"name": n, "scope": {"kind": "platform"}, "uid": uid_of(n)},
            "spec": {"roles": roles},
            "status": {"phase": "active"},
        });
        (
            keys::node(&name(n)).unwrap(),
            serde_json::to_vec(&v).unwrap(),
        )
    }

    /// A member record of `node`.
    fn member_row(
        id: u64,
        node: &str,
        kind: torngat_api::node::MemberKind,
        state: torngat_api::node::MemberState,
    ) -> (Key, Vec<u8>) {
        let r = torngat_members::Record {
            node: name(node),
            kind,
            state,
            address: Some("192.0.2.9:7445".parse().unwrap()),
            spki_sha256: "ab".repeat(32),
            since: OffsetDateTime::UNIX_EPOCH,
            keys_sent: None,
        };
        (
            torngat_members::record_key(id).unwrap(),
            torngat_members::encode(&r).unwrap(),
        )
    }

    /// A backup of controller c1 (member 1) with a standby s2 (member 2), and the node records of
    /// `nodes`.
    fn backup(nodes: Vec<(Key, Vec<u8>)>) -> Vec<(Key, Vec<u8>)> {
        use torngat_api::node::{MemberKind as K, MemberState as S};
        let mut rows = vec![
            (
                torngat_members::next_id_key().unwrap(),
                torngat_members::encode_next_id(3).unwrap(),
            ),
            member_row(1, "c1", K::Controller, S::Voter),
            member_row(2, "s2", K::NonVoting, S::Ready),
        ];
        rows.extend(nodes);
        rows
    }

    /// The checks made before restore's prompt (so that a refusal writes nothing): a node record
    /// that cannot be read refuses the restore (the class of error only, never the value); a name
    /// to keep that is no standby, or whose node does not hold the role, is refused; the holders
    /// of the role are found whatever their records.
    #[test]
    fn a_backup_is_checked_before_anything_is_written() {
        let keep = |names: &[&str]| names.iter().map(|n| name(n)).collect();
        let fine = backup(vec![
            node_row("c1", &["controller", "standby-controller"]),
            node_row("s2", &["standby-controller"]),
            node_row("n6", &["compute", "standby-controller"]),
            node_row("n7", &["compute"]),
        ]);
        let c = check(&fine, &name("c1"), &keep(&["s2"])).unwrap();
        assert!(c.restorable.has_members);
        assert_eq!(c.holders, vec![name("c1"), name("s2"), name("n6")]);
        let e = check(&fine, &name("c1"), &keep(&["n6"]))
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("named to be kept, is not a standby controller"),
            "{e}"
        );
        // A standby whose node no longer holds the role.
        let roleless = backup(vec![node_row("s2", &["compute"])]);
        let e = check(&roleless, &name("c1"), &keep(&["s2"]))
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("does not hold the role standby-controller"),
            "{e}"
        );
        // A node record that cannot be read: refused, whatever is kept, its value not shown.
        let mut bad = fine.clone();
        bad.push((
            keys::node(&name("n9")).unwrap(),
            br#"{"secret-looking":1}"#.to_vec(),
        ));
        let e = check(&bad, &name("c1"), &keep(&[]))
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("platform/nodes/n9") && e.contains("cannot be read"),
            "{e}"
        );
        assert!(!e.contains("secret-looking"), "{e}");
    }

    /// What restore says of the backup's controller members: each ended or being removed gets the
    /// reset hint; the role is said to be taken away only from a node whose record the backup has;
    /// a node that held the role without a membership is listed apart.
    #[test]
    fn restore_says_what_became_of_each_controller_member() {
        let c = |n: &str, old| torngat_members::RestoredController { node: name(n), old };
        let lines = controller_lines(
            &[c("k2", 2), c("gone", 3)],
            &[c("k5", 5)],
            &[name("k2"), name("k5"), name("n8")],
        );
        assert_eq!(lines.len(), 5, "{lines:?}");
        assert!(
            lines[1].starts_with("    k2 (member 2 of the backup): membership ended; its role")
        );
        assert!(
            lines[2].starts_with("    gone (member 3 of the backup): membership ended; on the")
        );
        assert!(lines[3].contains("k5 (member 5 of the backup): membership being removed"));
        assert!(
            lines[1..4]
                .iter()
                .all(|l| l.contains("torngatd member reset"))
        );
        assert!(lines[4].ends_with("current membership: n8"), "{}", lines[4]);
        assert!(controller_lines(&[], &[], &[]).is_empty());
    }

    /// The fill takes the role away from every node that holds it and is not kept, whatever its
    /// records: a node with no member record at all, and the restored node itself; a kept one keeps
    /// it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn every_node_not_kept_loses_the_role() {
        let data = tempfile::tempdir().unwrap();
        let rows = backup(vec![
            node_row("c1", &["controller", "standby-controller"]),
            node_row("s2", &["standby-controller"]),
            node_row("n6", &["compute", "standby-controller"]),
        ]);
        let keep = [name("s2")].into_iter().collect();
        let checked = check(&rows, &name("c1"), &keep).unwrap();
        let store = crate::open_store(data.path(), Cluster::New, torngat_members::FIRST_ID)
            .await
            .unwrap();
        let now = OffsetDateTime::now_utc();
        let identity = torngat_pki::NodeIdentity {
            spki_sha256: "cd".repeat(32),
            key_storage: torngat_pki::KeyStorage::File,
            issue_time: now,
            not_after: now + time::Duration::days(365),
            ek_sha256: None,
            ak_sha256: None,
            renewal_token: None,
            node_uid: Some(checked.node_uid),
        };
        let filled = fill(
            &store,
            rows,
            &name("c1"),
            &identity,
            (None, &"9a".repeat(32)),
            &keep,
            checked,
        )
        .await
        .unwrap();
        assert_eq!(filled.roles_taken, vec![name("c1"), name("n6")]);
        for (n, holds) in [("c1", false), ("n6", false), ("s2", true)] {
            let v = store
                .get(&keys::node(&name(n)).unwrap())
                .await
                .unwrap()
                .unwrap();
            let node: torngat_api::node::Node = serde_json::from_slice(&v.value).unwrap();
            assert_eq!(
                node.spec
                    .roles
                    .contains(&torngat_api::node::Role::StandbyController),
                holds,
                "{n}"
            );
        }
        store.shutdown().await.unwrap();
    }

    /// Nodes' renewal tokens are not restored (one spent after the backup must not work again): the
    /// fill writes a node identity without its token, everything else of it kept, and an identity
    /// without a token byte for byte; one that cannot be read refuses the restore before the
    /// prompt, the error naming the key, never the value.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_restore_drops_renewal_tokens() {
        let now = OffsetDateTime::now_utc();
        let ident = |token: bool| torngat_pki::NodeIdentity {
            spki_sha256: "ab".repeat(32),
            key_storage: torngat_pki::KeyStorage::File,
            issue_time: now,
            not_after: now + time::Duration::days(365),
            ek_sha256: Some("ee".repeat(32)),
            ak_sha256: None,
            renewal_token: token.then(|| torngat_pki::RenewalTokenRecord {
                secret_sha256: "77".repeat(32),
                create_time: now,
                expire_time: now + time::Duration::days(1),
            }),
            node_uid: Some(uid_of("n6")),
        };
        let (with, without) = (
            serde_json::to_vec(&ident(true)).unwrap(),
            serde_json::to_vec(&ident(false)).unwrap(),
        );
        let key = |n: &str| keys::node_identity(&name(n)).unwrap();
        let mut rows = backup(vec![
            node_row("n6", &["compute"]),
            node_row("n7", &["compute"]),
        ]);
        rows.extend([(key("n6"), with.clone()), (key("n7"), without.clone())]);
        let mut broken = rows.clone();
        broken.push((key("n8"), b"{\"renewal_token\": 7}".to_vec()));
        let keep = Default::default();
        let e = check(&broken, &name("c1"), &keep).unwrap_err().to_string();
        assert!(
            e.contains("platform/") && e.contains("cannot be read"),
            "{e}"
        );
        assert!(!e.contains("renewal_token"), "{e}");
        let checked = check(&rows, &name("c1"), &keep).unwrap();
        let data = tempfile::tempdir().unwrap();
        let store = crate::open_store(data.path(), Cluster::New, checked.restorable.id)
            .await
            .unwrap();
        let mine = torngat_pki::NodeIdentity {
            spki_sha256: "cd".repeat(32),
            ..ident(false)
        };
        fill(
            &store,
            rows,
            &name("c1"),
            &mine,
            (None, &"9a".repeat(32)),
            &keep,
            checked,
        )
        .await
        .unwrap();
        let got = async |n: &str| store.get(&key(n)).await.unwrap().unwrap().value;
        assert_eq!(got("n7").await, without, "kept byte for byte");
        let n6: torngat_pki::NodeIdentity = serde_json::from_slice(&got("n6").await).unwrap();
        assert_eq!(n6, ident(false), "the token dropped, the rest kept");
        store.shutdown().await.unwrap();
    }

    /// #167: a node registered in advance when the backup was made and that joined since comes
    /// back as a registration. Restored in place on it, the restore enrolls it: its registration
    /// is not restored, so it is never left beside the node (a later join of the name would take
    /// it). Another name's registration is restored.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_restore_leaves_no_registration_beside_the_node_it_enrolls() {
        let registration = br#"{"version":1,"roles":["compute"],"labels":{},"ek_sha256":null,"serial":null,"bmc_address":null,"create_time":"2026-12-14T10:00:00Z"}"#;
        let key = |n: &str| keys::node_registration(&name(n)).unwrap();
        let mut rows = backup(vec![node_row("n6", &["compute"])]);
        rows.extend([
            (key("c1"), registration.to_vec()),
            (key("n9"), registration.to_vec()),
        ]);
        let keep = Default::default();
        let checked = check(&rows, &name("c1"), &keep).unwrap();
        let data = tempfile::tempdir().unwrap();
        let store = crate::open_store(data.path(), Cluster::New, checked.restorable.id)
            .await
            .unwrap();
        let now = OffsetDateTime::now_utc();
        let mine = torngat_pki::NodeIdentity {
            spki_sha256: "cd".repeat(32),
            key_storage: torngat_pki::KeyStorage::File,
            issue_time: now,
            not_after: now + time::Duration::days(365),
            ek_sha256: None,
            ak_sha256: None,
            renewal_token: None,
            node_uid: Some(checked.node_uid),
        };
        fill(
            &store,
            rows,
            &name("c1"),
            &mine,
            (None, &"9a".repeat(32)),
            &keep,
            checked,
        )
        .await
        .unwrap();
        assert!(
            store
                .get(&keys::node_identity(&name("c1")).unwrap())
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            store.get(&key("c1")).await.unwrap().is_none(),
            "left beside the node"
        );
        assert!(store.get(&key("n9")).await.unwrap().is_some());
        store.shutdown().await.unwrap();
    }

    /// RR-5 (#240): a restore drops what each node reported of its compute side, its sweep
    /// included: a removal of `compute` is released only on a report sent after the restore. The
    /// rest of the record is kept, and a record without a report byte for byte.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_restore_drops_the_nodes_compute_reports() {
        let v = serde_json::json!({
            "metadata": {"name": "n6", "scope": {"kind": "platform"}},
            "spec": {"roles": []},
            "status": {
                "phase": "active",
                "agent_version": "2026.12.0",
                "compute": {"state": "off", "instances": 0, "removal": 2, "swept": 2}
            },
        });
        let reported = (
            keys::node(&name("n6")).unwrap(),
            serde_json::to_vec(&v).unwrap(),
        );
        let plain = node_row("n7", &["compute"]);
        let rows = backup(vec![reported, plain.clone()]);
        let keep = Default::default();
        let checked = check(&rows, &name("c1"), &keep).unwrap();
        let data = tempfile::tempdir().unwrap();
        let store = crate::open_store(data.path(), Cluster::New, checked.restorable.id)
            .await
            .unwrap();
        let now = OffsetDateTime::now_utc();
        let identity = torngat_pki::NodeIdentity {
            spki_sha256: "cd".repeat(32),
            key_storage: torngat_pki::KeyStorage::File,
            issue_time: now,
            not_after: now + time::Duration::days(365),
            ek_sha256: None,
            ak_sha256: None,
            renewal_token: None,
            node_uid: Some(checked.node_uid),
        };
        fill(
            &store,
            rows,
            &name("c1"),
            &identity,
            (None, &"9a".repeat(32)),
            &keep,
            checked,
        )
        .await
        .unwrap();
        let got = async |n: &str| {
            store
                .get(&keys::node(&name(n)).unwrap())
                .await
                .unwrap()
                .unwrap()
                .value
        };
        let n6: torngat_api::node::Node = serde_json::from_slice(&got("n6").await).unwrap();
        assert_eq!(n6.status.compute, None, "the report dropped");
        assert_eq!(n6.status.agent_version.as_deref(), Some("2026.12.0"));
        assert_eq!(n6.status.phase, torngat_api::node::NodePhase::Active);
        assert_eq!(got("n7").await, plain.1, "kept byte for byte");
        store.shutdown().await.unwrap();
    }

    /// A restore drops what each node reported of its membership and when it was stored (#240,
    /// owner's decision Q120 b): after a restore a report is believed only if it was stored after
    /// it (a node may have joined the old cluster since the backup). The rest of the record is
    /// kept, and a record without a report byte for byte.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_restore_drops_the_nodes_membership_reports() {
        let reported = |n: &str| {
            let v = serde_json::json!({
                "metadata": {"name": n, "scope": {"kind": "platform"}},
                "spec": {"roles": ["compute"]},
                "status": {
                    "phase": "active",
                    "agent_version": "2026.12.0",
                    "membership": {},
                    "membership_time": "2026-12-11T10:00:00Z",
                    "compute": {"state": "active", "instances": 0},
                    "compute_since": "2026-12-11T10:00:00Z",
                    "member_fault": "cannot_catch_up",
                    "member_fault_since": "2026-12-11T10:00:00Z"
                },
            });
            (
                keys::node(&name(n)).unwrap(),
                serde_json::to_vec(&v).unwrap(),
            )
        };
        let plain = node_row("n7", &["compute"]);
        let rows = backup(vec![reported("n6"), plain.clone()]);
        let keep = Default::default();
        let checked = check(&rows, &name("c1"), &keep).unwrap();
        let data = tempfile::tempdir().unwrap();
        let store = crate::open_store(data.path(), Cluster::New, checked.restorable.id)
            .await
            .unwrap();
        let now = OffsetDateTime::now_utc();
        let identity = torngat_pki::NodeIdentity {
            spki_sha256: "cd".repeat(32),
            key_storage: torngat_pki::KeyStorage::File,
            issue_time: now,
            not_after: now + time::Duration::days(365),
            ek_sha256: None,
            ak_sha256: None,
            renewal_token: None,
            node_uid: Some(checked.node_uid),
        };
        fill(
            &store,
            rows,
            &name("c1"),
            &identity,
            (None, &"9a".repeat(32)),
            &keep,
            checked,
        )
        .await
        .unwrap();
        let got = async |n: &str| {
            store
                .get(&keys::node(&name(n)).unwrap())
                .await
                .unwrap()
                .unwrap()
                .value
        };
        let n6: torngat_api::node::Node = serde_json::from_slice(&got("n6").await).unwrap();
        assert_eq!(n6.status.membership, None);
        assert_eq!(n6.status.membership_time, None);
        // The compute report and when it last changed go too (#167 PR 6).
        assert_eq!(n6.status.compute, None);
        assert_eq!(n6.status.compute_since, None);
        // The member fault and its time are kept (#141 PR 2): the node's word, deciding nothing.
        assert_eq!(n6.status.member_fault.as_deref(), Some("cannot_catch_up"));
        assert!(n6.status.member_fault_since.is_some());
        assert_eq!(n6.status.agent_version.as_deref(), Some("2026.12.0"));
        assert_eq!(
            n6.spec.roles,
            [torngat_api::node::Role::Compute].into_iter().collect()
        );
        assert_eq!(got("n7").await, plain.1, "kept byte for byte");
        // Until it reports again, the member gate refuses it, saying why.
        let members = torngat_members::read(&store).await.unwrap();
        let m = match torngat_members::admit::gate(&n6, &members) {
            Err(torngat_members::admit::Refusal::Precondition(m)) => m,
            other => format!("not refused as a precondition: {other:?}"),
        };
        assert!(
            m.contains("node n6 does not report its membership of the store")
                && m.contains("no report since a restore")
                && m.contains("after a restore, let it connect to the controller"),
            "{m}"
        );
        store.shutdown().await.unwrap();
    }

    /// The backup's identity record of the restored node, for the key it holds, is kept with the
    /// attestation keys it names, but with the expiry of the certificate the node holds now (it may
    /// have been renewed since the backup); one for another key is not kept.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_kept_identity_takes_the_expiry_of_the_certificate_held() {
        let now = OffsetDateTime::now_utc();
        let then = torngat_pki::NodeIdentity {
            spki_sha256: "cd".repeat(32),
            key_storage: torngat_pki::KeyStorage::Tpm,
            issue_time: now - time::Duration::days(300),
            not_after: now + time::Duration::days(1),
            ek_sha256: Some("ee".repeat(32)),
            ak_sha256: Some("aa".repeat(32)),
            renewal_token: None,
            node_uid: Some(uid_of("c1")),
        };
        let held = torngat_pki::NodeIdentity {
            issue_time: now,
            not_after: now + time::Duration::days(365),
            ek_sha256: None,
            ak_sha256: None,
            ..then.clone()
        };
        let key = keys::node_identity(&name("c1")).unwrap();
        for (spki, want) in [
            (
                "cd",
                torngat_pki::NodeIdentity {
                    not_after: held.not_after,
                    ..then.clone()
                },
            ),
            (
                "ef",
                torngat_pki::NodeIdentity {
                    spki_sha256: "ef".repeat(32),
                    ..held.clone()
                },
            ),
        ] {
            let mut rows = backup(vec![node_row("c1", &["controller"])]);
            rows.extend([(key.clone(), serde_json::to_vec(&then).unwrap())]);
            let keep = Default::default();
            let checked = check(&rows, &name("c1"), &keep).unwrap();
            let data = tempfile::tempdir().unwrap();
            let store = crate::open_store(data.path(), Cluster::New, checked.restorable.id)
                .await
                .unwrap();
            let mine = torngat_pki::NodeIdentity {
                spki_sha256: spki.repeat(32),
                ..held.clone()
            };
            fill(
                &store,
                rows,
                &name("c1"),
                &mine,
                (None, &"9a".repeat(32)),
                &keep,
                checked,
            )
            .await
            .unwrap();
            let got: torngat_pki::NodeIdentity =
                serde_json::from_slice(&store.get(&key).await.unwrap().unwrap().value).unwrap();
            assert_eq!(got, want, "{spki}");
            store.shutdown().await.unwrap();
        }
    }
    /// A node identity of key `spki` with `node_uid`, as a backup holds it.
    fn ident(spki: &str, node_uid: Option<uuid::Uuid>) -> torngat_pki::NodeIdentity {
        let now = OffsetDateTime::now_utc();
        torngat_pki::NodeIdentity {
            spki_sha256: spki.repeat(32),
            key_storage: torngat_pki::KeyStorage::File,
            issue_time: now,
            not_after: now + time::Duration::days(365),
            ek_sha256: None,
            ak_sha256: None,
            renewal_token: None,
            node_uid,
        }
    }

    /// The identity and the record of `n` in the restored `store`: their node ids.
    async fn uids_in(store: &Store, n: &str) -> (Option<uuid::Uuid>, uuid::Uuid) {
        let get = async |k: Key| store.get(&k).await.unwrap().unwrap().value;
        let i: torngat_pki::NodeIdentity =
            serde_json::from_slice(&get(keys::node_identity(&name(n)).unwrap()).await).unwrap();
        let r: torngat_api::node::Node =
            serde_json::from_slice(&get(keys::node(&name(n)).unwrap()).await).unwrap();
        (i.node_uid, r.metadata.uid)
    }

    /// #553: a restore makes the platform's own organization when the backup has none, and keeps the
    /// one it has with its uid, active again when it was marked for deletion. One that is damaged
    /// refuses nothing: the backup is restored, that organization as it was in it.
    #[tokio::test]
    async fn a_restore_keeps_or_makes_the_platform_organization_and_never_fails_for_it() {
        use torngat_api::tenancy::{State, StateKey};
        let tenancy = torngat_store::Prefix::new("tenancy", []).unwrap();
        let restored = async |more: Vec<(Key, Vec<u8>)>| {
            let mut rows = backup(vec![node_row("c1", &["controller"])]);
            rows.extend(more);
            let keep = Default::default();
            let checked = check(&rows, &name("c1"), &keep).unwrap();
            let data = tempfile::tempdir().unwrap();
            let store = crate::open_store(data.path(), Cluster::New, checked.restorable.id)
                .await
                .unwrap();
            let mine = ident("ab", Some(checked.node_uid));
            fill(
                &store,
                rows,
                &name("c1"),
                &mine,
                (None, &"9a".repeat(32)),
                &keep,
                checked,
            )
            .await
            .unwrap();
            let rows = store.list(&tenancy, None, 10).await.unwrap();
            store.shutdown().await.unwrap();
            let rows = rows.into_iter().map(|(k, v)| (k, v.value));
            rows.collect::<Vec<_>>()
        };
        let made = restored(Vec::new()).await;
        let names: Vec<_> = made.iter().map(|(k, _)| k.as_str()).collect();
        let (record, state) = (
            "tenancy/organizations/system",
            "tenancy/state/organizations/system",
        );
        assert_eq!(names, [record, state]);
        assert_eq!(restored(made.clone()).await, made);
        let deleting = |uid| {
            let state = State::Deleting(OffsetDateTime::UNIX_EPOCH);
            StateKey { uid, state }.encode().unwrap()
        };
        let with_state = |state| {
            let mut rows = made.clone();
            rows[1].1 = state;
            rows
        };
        let record: serde_json::Value = serde_json::from_slice(&made[0].1).unwrap();
        let uid = record["metadata"]["uid"].as_str().unwrap().parse().unwrap();
        assert_eq!(restored(with_state(deleting(uid))).await, made);
        for damaged in [b"{}".to_vec(), deleting(uuid::Uuid::now_v7())] {
            let rows = with_state(damaged);
            assert_eq!(restored(rows.clone()).await, rows);
        }
    }

    /// Restores `rows` as node `n`, enrolled with a key of `spki`: the identity and the record of
    /// `n` that the restored store holds, by their node ids, and the id [`check`] gave.
    async fn restored_as(
        rows: Vec<(Key, Vec<u8>)>,
        n: &str,
        spki: &str,
    ) -> ((Option<uuid::Uuid>, uuid::Uuid), uuid::Uuid) {
        let keep = Default::default();
        let checked = check(&rows, &name(n), &keep).unwrap();
        let given = checked.node_uid;
        let data = tempfile::tempdir().unwrap();
        let store = crate::open_store(data.path(), Cluster::New, checked.restorable.id)
            .await
            .unwrap();
        let mine = ident(spki, Some(given));
        fill(
            &store,
            rows,
            &name(n),
            &mine,
            (None, &"9a".repeat(32)),
            &keep,
            checked,
        )
        .await
        .unwrap();
        let got = uids_in(&store, n).await;
        store.shutdown().await.unwrap();
        (got, given)
    }

    /// #181, owner's decision Q243 a: a backup whose node identities hold no node id (made
    /// before node ids) is refused by its content in the checks made before the prompt, so
    /// nothing is written; with ids, the same backup passes.
    #[test]
    fn restore_refuses_a_backup_whose_identities_have_no_node_uid() {
        let rows = |uid: Option<uuid::Uuid>| {
            let mut rows = backup(vec![node_row("n6", &["compute"])]);
            rows.push((
                keys::node_identity(&name("n6")).unwrap(),
                serde_json::to_vec(&ident("ab", uid)).unwrap(),
            ));
            rows
        };
        let keep = Default::default();
        let e = check(&rows(None), &name("c1"), &keep)
            .unwrap_err()
            .to_string();
        assert_eq!(
            e,
            "this backup was made before node ids: it cannot be restored by this release"
        );
        check(&rows(Some(uid_of("n6"))), &name("c1"), &keep).unwrap();
    }

    /// #181: a backup of this contents version whose identities hold node ids is restored, each
    /// node's identity and record keeping their one id.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_backup_of_contents_version_2_with_node_uids_is_restored() {
        let mut rows = backup(vec![
            node_row("c1", &["controller"]),
            node_row("n6", &["compute"]),
        ]);
        rows.push((
            keys::node_identity(&name("n6")).unwrap(),
            serde_json::to_vec(&ident("ab", Some(uid_of("n6")))).unwrap(),
        ));
        let keep = Default::default();
        let checked = check(&rows, &name("c1"), &keep).unwrap();
        let data = tempfile::tempdir().unwrap();
        let store = crate::open_store(data.path(), Cluster::New, checked.restorable.id)
            .await
            .unwrap();
        let mine = ident("cd", Some(checked.node_uid));
        fill(
            &store,
            rows,
            &name("c1"),
            &mine,
            (None, &"9a".repeat(32)),
            &keep,
            checked,
        )
        .await
        .unwrap();
        assert_eq!(
            uids_in(&store, "n6").await,
            (Some(uid_of("n6")), uid_of("n6"))
        );
        assert_eq!(
            uids_in(&store, "c1").await,
            (Some(uid_of("c1")), uid_of("c1"))
        );
        store.shutdown().await.unwrap();
    }

    /// #181, owner's decision Q244 a: restored with a key the backup has no identity of (a machine
    /// installed again), the node keeps the id of the backup's record of its name.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_restored_node_keeps_its_record_s_uid_with_a_new_key() {
        let mut rows = backup(vec![node_row("c1", &["controller"])]);
        rows.push((
            keys::node_identity(&name("c1")).unwrap(),
            serde_json::to_vec(&ident("cd", Some(uid_of("c1")))).unwrap(),
        ));
        let ((identity, record), given) = restored_as(rows, "c1", "ef").await;
        assert_eq!(given, uid_of("c1"));
        assert_eq!((identity, record), (Some(uid_of("c1")), uid_of("c1")));
    }

    /// #181, Q244 a: restored in place, with the key of the backup's identity, the node keeps
    /// that id too.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_restored_node_keeps_its_record_s_uid_in_place() {
        let mut rows = backup(vec![node_row("c1", &["controller"])]);
        rows.push((
            keys::node_identity(&name("c1")).unwrap(),
            serde_json::to_vec(&ident("cd", Some(uid_of("c1")))).unwrap(),
        ));
        let ((identity, record), given) = restored_as(rows, "c1", "cd").await;
        assert_eq!(given, uid_of("c1"));
        assert_eq!((identity, record), (Some(uid_of("c1")), uid_of("c1")));
    }

    /// #181, Q244 a: a name the backup has no record of gets a new id, the same in the identity
    /// and in the record the restore makes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_restore_under_a_new_name_makes_one_uid_for_the_identity_and_the_record() {
        let rows = backup(vec![node_row("n6", &["compute"])]);
        let ((identity, record), given) = restored_as(rows, "c1", "cd").await;
        assert_ne!(given, uid_of("c1"));
        assert_ne!(given, uuid::Uuid::nil());
        assert_eq!((identity, record), (Some(given), given));
    }
}
