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
use torngat_pki::{Ca, TpmPolicy};
use torngat_store::{Key, Precondition, Store};
use zeroize::Zeroizing;

use crate::{
    Cluster, NodeConfig, Res, Role, SET_UP_AGAIN, StoredSettings, check_stored_settings, data_root,
    fresh_controller, new_admin_token, node_key, open_store, platform_key_path, private_dir,
    read_line, set_up_controller, write_private,
};

/// The version of a backup's contents (inside the sealed envelope, whose own format is
/// `torngat_keys`'). 0 is a backup made before contents had one.
const CONTENTS_VERSION: u32 = 1;

/// What a sealed backup holds. A new field needs a default, so that older backups still open.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Contents {
    /// [`CONTENTS_VERSION`] when made; missing (0) in a backup made before versions.
    #[serde(default)]
    version: u32,
    #[serde(with = "time::serde::rfc3339")]
    create_time: OffsetDateTime,
    /// Name of the controller.
    name: Name,
    ca_pem: String,
    ca_key: Zeroizing<String>,
    platform_key: Zeroizing<String>,
    store: Vec<(Key, Vec<u8>)>,
}

/// Makes encrypted backups while the controller runs.
pub struct Backups {
    pub store: Store,
    pub platform_key: Arc<PlatformKey>,
    pub data: PathBuf,
    pub name: Name,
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

/// What the API answers for a backup that was not made: a store error as the API maps every
/// other one (`NotLeader` and `Unavailable` are `503`: try again, elsewhere or later), anything
/// else an internal error.
pub fn api_error(e: Box<dyn std::error::Error + Send + Sync>) -> torngat_apiserver::ApiError {
    match e.downcast::<torngat_store::StoreError>() {
        Ok(e) => torngat_apiserver::ApiError::from(*e),
        Err(e) => torngat_apiserver::ApiError::Internal(e.to_string()),
    }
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

/// Opens a backup and shows what it is.
fn open(file: &Path, code: &RecoveryCode) -> Res<Contents> {
    let sealed = std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
    decode(&code.open(sealed)?)
}

/// A backup's contents, of [`CONTENTS_VERSION`] only: one made before versions, or by a later
/// version, is refused with what it is, never read as something else. Only the version is read
/// first, so a backup of an earlier version (which also had the TPM vendor roots as a field of
/// their own) is refused for its version, whatever else it holds.
fn decode(plain: &[u8]) -> Res<Contents> {
    #[derive(Deserialize)]
    struct Version {
        #[serde(default)]
        version: u32,
    }
    let v: Version = rmp_serde::from_slice(plain)?;
    match v.version {
        CONTENTS_VERSION => Ok(rmp_serde::from_slice(plain)?),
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

/// Whether a key of the backup is written to the restored store: not the old controller's
/// identity (this machine's replaces it), not a join token (one used after the backup must not
/// work again), and not the backup's history identifier (the restored store starts a new
/// history).
fn restored(key: &Key, me: &Key) -> Result<bool, torngat_store::KeyError> {
    Ok(key != me && !key.has_prefix(&keys::join_tokens()?) && *key != keys::sync_history()?)
}

/// Sets this machine up as the controller that the backup was made on.
pub async fn restore(
    data: PathBuf,
    file: PathBuf,
    tpm_device: String,
    peer_address: Option<std::net::SocketAddr>,
    keep: std::collections::BTreeSet<Name>,
) -> Res<()> {
    restore_with(data, file, tpm_device, peer_address, keep, read_line).await
}

/// [`restore`], with the operator's answers (the recovery code, then the confirmation) from
/// `answer`.
async fn restore_with(
    data: PathBuf,
    file: PathBuf,
    tpm_device: String,
    peer_address: Option<std::net::SocketAddr>,
    keep: std::collections::BTreeSet<Name>,
    mut answer: impl FnMut() -> Res<Zeroizing<String>>,
) -> Res<()> {
    fresh_controller(&data)?;
    eprint!("Recovery code: ");
    let b = open(&file, &RecoveryCode::parse(&answer()?)?)?;
    let find = |key: Key| b.store.iter().find(|(k, _)| *k == key).map(|(_, v)| v);
    // A version 1 backup without them was not made by this version: refused too. The backup's
    // level is kept as it is (written below with the rest of its store).
    check_stored_settings(
        StoredSettings {
            digest: find(torngat_apiserver::auth::admin_token_key()?).map(Vec::as_slice),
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
    let checked = check(&b.store, &b.name, &keep)?;
    let backup_has_members = checked.has_members;
    let key_cfg = node_key::for_controller(policy.required, &tpm_device)?;
    eprint!(
        "Restore controller {} as of {} (UTC)? Changes made since then are lost. \
         The old controller must be off for good. Type yes: ",
        b.name,
        b.create_time
            .replace_nanosecond(0)?
            .format(&time::format_description::well_known::Rfc3339)?,
    );
    if answer()?.trim() != "yes" {
        return Err("not restored".into());
    }

    data_root(&data)?;
    private_dir(&data.join("keys"))?;
    let path = platform_key_path(&data);
    platform_key.save(&path)?;
    PlatformKey::sync(&path)?;
    let identity = set_up_controller(&data, &ca, &b.name, &key_cfg)?;
    // A new admin token, as `init` makes one: the backup's digest is replaced, so the old token
    // (on the old controller's disk) no longer opens the API.
    let digest = new_admin_token(&data.join(crate::ADMIN_TOKEN))?;

    let store = open_store(&data, Cluster::New, torngat_members::FIRST_ID).await?;
    let filled = async {
        let filled = fill(
            &store,
            b.store,
            &b.name,
            &identity,
            peer_address,
            &keep,
            checked,
        )
        .await?;
        // The new token's digest replaces the backup's.
        store
            .put(
                torngat_apiserver::auth::admin_token_key()?,
                digest.encode()?,
                Precondition::None,
            )
            .await?;
        Res::Ok(filled)
    }
    .await;
    store.shutdown().await?;
    let Filled {
        members:
            torngat_members::Restored {
                address,
                standbys,
                controllers,
                removing_controllers,
            },
        roles_taken,
        controller_roles_taken,
    } = filled?;

    let cfg = NodeConfig {
        role: Role::Controller,
        name: b.name.clone(),
        controller: None,
        key: key_cfg,
        member: Some(crate::member::MemberConfig::first(crate::store_uid(&data)?)),
        cleared_member: None,
    };
    write_private(&data.join("node.json"), &serde_json::to_vec_pretty(&cfg)?)?;
    println!(
        "Restored controller {}. New admin token: {}",
        b.name,
        data.join(crate::ADMIN_TOKEN).display()
    );
    match address {
        Some(a) if backup_has_members && peer_address.is_none() => println!(
            "Member 1 of the store (this controller) has the peer address {a}, the backup's."
        ),
        Some(a) => println!(
            "Member 1 of the store (this controller) has the peer address {a}, given with \
             --peer-address."
        ),
        None => println!(
            "Member 1 of the store (this controller) has no peer address: set it once with \
             `torngat node set-roles {} <its roles> --peer-address <ip>` before adding controllers.",
            b.name
        ),
    }
    println!("The other nodes connect again if this machine has the old controller's address.");
    print_standbys(&standbys, &roles_taken);
    for line in controller_lines(&controllers, &removing_controllers, &controller_roles_taken) {
        println!("{line}");
    }
    Ok(())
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

/// Says what became of the backup's standby controllers, kept or not, and of the role on the
/// nodes not kept, and which ones need `torngatd member reset`.
fn print_standbys(standbys: &[torngat_members::RestoredStandby], roles_taken: &[Name]) {
    if !standbys.is_empty() {
        println!("Standby controllers of the backup (each membership ended):");
    }
    for s in standbys {
        let what = if s.kept {
            "kept: once this controller runs, it makes the node a member again under a new number, \
             when the node passes the role's checks; on the node, stop torngatd, run `torngatd \
             member reset`, then start it"
        } else {
            "not kept (--keep-standby): its role standby-controller taken away; on the node, run \
             `torngatd member reset` to clear its old copy"
        };
        println!("    {} (member {} of the backup): {what}", s.node, s.old);
    }
    let others: Vec<&str> = roles_taken
        .iter()
        .filter(|n| !standbys.iter().any(|s| &s.node == *n))
        .map(Name::as_str)
        .collect();
    if !others.is_empty() {
        println!(
            "The role standby-controller was also taken away from these nodes, which held it \
             without a current membership: {}",
            others.join(", ")
        );
    }
}

/// What [`check`] found in a backup.
#[derive(Debug)]
pub(crate) struct Checked {
    /// Whether the backup has member records (a backup of a version that keeps them).
    pub has_members: bool,
    /// The nodes that hold the role `standby-controller` ([`role_holders`]).
    pub holders: Vec<Name>,
    /// The nodes other than the restored one that hold the role `controller`.
    pub controllers: Vec<Name>,
}

/// The checks of a backup's `rows`, made before the prompt so that a refusal writes nothing: its
/// members are ones this version restores (one controller, member 1 of `name`, or none at all),
/// every node record can be read (whether it holds the role must be told), and each node of
/// `keep` is a standby of the backup whose node holds the role `standby-controller` (else it
/// would not be made a member again).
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
    let has_members = members.restorable(name)?.is_some();
    members.keepable(keep)?;
    let holders = role_holders(rows, NodeRole::StandbyController)?;
    let controllers = role_holders(rows, NodeRole::Controller)?
        .into_iter()
        .filter(|n| n != name)
        .collect();
    if let Some(n) = keep.iter().find(|n| !holders.contains(n)) {
        return Err(format!(
            "node {n}, named to be kept, does not hold the role standby-controller in the backup: \
             it would not be made a member again (give it the role after the restore instead)"
        )
        .into());
    }
    Ok(Checked {
        has_members,
        holders,
        controllers,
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

/// Writes a backup's keys (`rows`) into the restored store and makes this machine its controller,
/// `name`, enrolled with `identity`: a new history, this machine's identity in place of the old
/// controller's, member 1 for its new key at `peer_address` if given (also as its node's
/// `spec.peer_address`); the backup's standbys ended; and the role `standby-controller` kept only
/// on the nodes named in `keep`, taken away from every other node of `checked.holders` (those
/// that hold it in the backup, [`check`]), whatever its records; the backup's controller members
/// that never voted ended, and the role `controller` taken away from every node of
/// `checked.controllers` (those other than `name` that hold it in the backup): none is kept.
/// Restore makes no member: the running leader's reconciler makes a kept standby one again, under
/// the role's checks.
pub(crate) async fn fill(
    store: &Store,
    rows: Vec<(Key, Vec<u8>)>,
    name: &Name,
    identity: &torngat_pki::NodeIdentity,
    peer_address: Option<std::net::SocketAddr>,
    keep: &std::collections::BTreeSet<Name>,
    Checked {
        holders,
        controllers,
        ..
    }: Checked,
) -> Res<Filled> {
    let me = keys::node_identity(name)?;
    for (k, v) in rows {
        if restored(&k, &me)? {
            store.put(k, v, Precondition::Absent).await?;
        }
    }
    // A new history: nodes take this store's revisions, which are lower than theirs.
    torngat_controller::sync_history::replace_history(store).await?;
    // This machine's own key replaces the old controller's.
    torngat_controller::identity::enroll(store, name, identity).await?;
    // Its membership of the store: member 1, now for that key.
    let members = torngat_members::restore_first(
        store,
        name,
        &identity.spki_sha256,
        peer_address,
        keep,
        OffsetDateTime::now_utc(),
    )
    .await?;
    if let Some(a) = peer_address {
        edit_spec(store, name, |spec| {
            let changed = spec.peer_address != Some(a);
            spec.peer_address = Some(a);
            changed
        })
        .await?;
    }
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
    Ok(Filled {
        members,
        roles_taken,
        controller_roles_taken,
    })
}

/// The nodes of a backup's `rows` that hold `role`. A node record that does not decode refuses the
/// restore: whether it holds the role cannot be told.
pub(crate) fn role_holders(rows: &[(Key, Vec<u8>)], role: NodeRole) -> Res<Vec<Name>> {
    let prefix = keys::nodes()?;
    let mut found = Vec::new();
    for (k, v) in rows.iter().filter(|(k, _)| k.has_prefix(&prefix)) {
        // The class of error only: serde's message can quote the value.
        let n: torngat_api::node::Node = serde_json::from_slice(v).map_err(|e| {
            format!(
                "{}: a node record of the backup cannot be read ({:?}): the restore is refused, \
                 as whether it holds a role cannot be told",
                k.as_str(),
                e.classify()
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

    /// A restore leaves out the backup's history identifier.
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
        ] {
            assert_eq!(restored(&key, &me).unwrap(), kept, "{}", key.as_str());
        }
        // The TPM vendor roots are restored with the store, and so is the admin token's digest
        // (which the restore then replaces with a new token's).
        for key in [
            torngat_apiserver::auth::admin_token_key().unwrap(),
            torngat_controller::tpm_roots::key().unwrap(),
            // The cluster level is the backup's own: the restore keeps it.
            torngat_members::level::key().unwrap(),
        ] {
            assert!(restored(&key, &me).unwrap(), "{}", key.as_str());
        }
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
            version: CONTENTS_VERSION,
            create_time: OffsetDateTime::UNIX_EPOCH,
            name: Name::new("c1").unwrap(),
            ca_pem: "ca".into(),
            ca_key: Zeroizing::new("key".into()),
            platform_key: Zeroizing::new("pk".into()),
            store: vec![(Key::new("platform", ["a"]).unwrap(), vec![1])],
        };
        let bytes = encode(&c).unwrap();
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, text);
        let back = decode(&bytes).unwrap();
        assert_eq!(
            (back.version, back.name.as_str(), back.store.len()),
            (1, "c1", 1)
        );
        // A later version: refused, whatever else it holds.
        let mut later = bytes.to_vec();
        later[9] = 2;
        let e = decode(&later).err().unwrap().to_string();
        assert!(e.contains("of version 2, made by a later version"), "{e}");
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
        let mut answers = vec![Zeroizing::new("yes".to_owned()), code.encode().unwrap()];
        let r = restore_with(
            data.to_path_buf(),
            file,
            "none".into(),
            None,
            Default::default(),
            move || answers.pop().ok_or_else(|| "no more answers".into()),
        )
        .await;
        assert!(r.is_err() && !data.exists(), "refused, nothing written");
        r
    }

    /// A backup whose cluster level is above this release is refused by `restore`, before anything
    /// is written.
    #[tokio::test]
    async fn a_backup_of_a_later_level_is_refused_by_restore_before_anything_is_written() {
        use torngat_members::level::{Level, Stored, encode as level};
        let digest = torngat_apiserver::auth::TokenDigest::of(&"t".repeat(40)).unwrap();
        let above = Level::new(9999, 999).unwrap();
        let b = Contents {
            version: CONTENTS_VERSION,
            create_time: OffsetDateTime::UNIX_EPOCH,
            name: Name::new("c1").unwrap(),
            ca_pem: "ca".into(),
            ca_key: Zeroizing::new("key".into()),
            platform_key: Zeroizing::new("platform".into()),
            store: vec![
                (
                    torngat_apiserver::auth::admin_token_key().unwrap(),
                    digest.encode().unwrap(),
                ),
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
    /// field of their own, no admin token digest or roots in its store) is refused by `restore`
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
        // Version 1, its store without the settings, then with the digest only.
        let mut b = Contents {
            version: CONTENTS_VERSION,
            create_time: OffsetDateTime::UNIX_EPOCH,
            name: Name::new("c1").unwrap(),
            ca_pem: "ca".into(),
            ca_key: Zeroizing::new("key".into()),
            platform_key: Zeroizing::new("platform".into()),
            store: vec![(node, b"{}".to_vec())],
        };
        let e = restore_contents(&encode(&b).unwrap(), &target)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.starts_with("the backup does not hold the admin token's digest")
                && e.contains("makes a new cluster"),
            "{e}"
        );
        let digest = torngat_apiserver::auth::TokenDigest::of(&"t".repeat(40)).unwrap();
        b.store.extend([(
            torngat_apiserver::auth::admin_token_key().unwrap(),
            digest.encode().unwrap(),
        )]);
        let e = restore_contents(&encode(&b).unwrap(), &target)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            e.starts_with("the backup does not hold the TPM vendor roots"),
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

    fn name(s: &str) -> Name {
        Name::new(s).unwrap()
    }

    /// A node record, with `roles`.
    fn node_row(n: &str, roles: &[&str]) -> (Key, Vec<u8>) {
        let v = serde_json::json!({
            "metadata": {"name": n, "scope": {"kind": "platform"}},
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
        assert!(c.has_members);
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
        };
        let filled = fill(&store, rows, &name("c1"), &identity, None, &keep, checked)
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
}
