//! Backup and restore of the cluster: its CA, platform key and store.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use torngat_api::Name;
use torngat_controller::keys;
use torngat_controller::volume_keys::PlatformKeyRecord;
use torngat_keys::{PlatformKey, Recovery, RecoveryCode};
use torngat_pki::{Ca, TpmPolicy};
use torngat_store::{Key, Precondition, Store};
use zeroize::Zeroizing;

use crate::{
    Cluster, NodeConfig, Res, Role, data_root, fresh_controller, node_key, open_store,
    platform_key_path, private_dir, read_line, read_tpm_roots, set_up_controller, write_private,
};

/// A new field needs a default, so that older backups still open.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Contents {
    #[serde(with = "time::serde::rfc3339")]
    create_time: OffsetDateTime,
    /// Name of the controller.
    name: Name,
    ca_pem: String,
    ca_key: Zeroizing<String>,
    platform_key: Zeroizing<String>,
    tpm_roots: Vec<String>,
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
        let Some(rec) = self.store.get(&keys::recovery()?).await? else {
            return Ok(None);
        };
        let recovery: Recovery = serde_json::from_slice(&rec.value)?;
        let pki = self.data.join("pki");
        let text =
            |p: PathBuf| std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()));
        let contents = Contents {
            create_time: OffsetDateTime::now_utc(),
            name: self.name.clone(),
            ca_pem: text(pki.join("ca.pem"))?,
            ca_key: Zeroizing::new(text(pki.join("ca.key"))?),
            platform_key: self.platform_key.encode(),
            tpm_roots: read_tpm_roots(&pki.join("tpm-roots"))?
                .into_iter()
                .map(String::from_utf8)
                .collect::<Result<_, _>>()?,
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
    let plain = code.open(sealed)?;
    Ok(rmp_serde::from_slice(&plain)?)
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
    fresh_controller(&data)?;
    eprint!("Recovery code: ");
    let b = open(&file, &RecoveryCode::parse(&read_line()?)?)?;
    let ca = Ca::from_pem(&b.ca_pem, &b.ca_key)?;
    let platform_key = PlatformKey::decode(&b.platform_key)?;
    let find = |key: Key| b.store.iter().find(|(k, _)| *k == key).map(|(_, v)| v);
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
    // The backup's members must be ones this version restores (one controller, member 1 of this
    // node, or none at all): checked before anything is written.
    let rows = b.store.iter().map(|(k, v)| {
        let v = torngat_store::Versioned {
            revision: 0,
            value: v.clone(),
        };
        (k.clone(), v)
    });
    let backup_members = torngat_members::Members::from_rows(rows);
    let backup_has_members = backup_members.restorable(&b.name)?.is_some();
    // Only standbys of the backup can be kept: any other name refuses the restore.
    backup_members.keepable(&keep)?;
    let key_cfg = node_key::for_controller(policy.required, &tpm_device)?;
    for pem in &b.tpm_roots {
        torngat_pki::pem_certs(pem.as_bytes())?;
    }
    eprint!(
        "Restore controller {} as of {} (UTC)? Changes made since then are lost. \
         The old controller must be off for good. Type yes: ",
        b.name,
        b.create_time
            .replace_nanosecond(0)?
            .format(&time::format_description::well_known::Rfc3339)?,
    );
    if read_line()?.trim() != "yes" {
        return Err("not restored".into());
    }

    data_root(&data)?;
    private_dir(&data.join("keys"))?;
    let path = platform_key_path(&data);
    platform_key.save(&path)?;
    PlatformKey::sync(&path)?;
    let roots: Vec<_> = b.tpm_roots.into_iter().map(String::into_bytes).collect();
    let identity = set_up_controller(&data, &ca, &b.name, &key_cfg, &roots)?;

    let store = open_store(&data, Cluster::New, torngat_members::FIRST_ID).await?;
    let filled = fill(&store, b.store, &b.name, &identity, peer_address, &keep).await;
    store.shutdown().await?;
    let Filled {
        members: torngat_members::Restored { address, standbys },
        roles_taken,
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
        data.join("admin-token").display()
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
    Ok(())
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

/// What [`fill`] did to the members and the roles.
pub(crate) struct Filled {
    pub members: torngat_members::Restored,
    /// The nodes whose role `standby-controller` was taken away (not named in `keep`).
    pub roles_taken: Vec<Name>,
}

/// Writes a backup's keys (`rows`) into the restored store and makes this machine its controller,
/// `name`, enrolled with `identity`: a new history, this machine's identity in place of the old
/// controller's, member 1 for its new key at `peer_address` if given (also as its node's
/// `spec.peer_address`); the backup's standbys ended; and the role `standby-controller` kept only
/// on the nodes named in `keep`, taken away from every other node that holds it, whatever its
/// records. Restore makes no member: the running leader's reconciler makes a kept standby one
/// again, under the role's checks.
pub(crate) async fn fill(
    store: &Store,
    rows: Vec<(Key, Vec<u8>)>,
    name: &Name,
    identity: &torngat_pki::NodeIdentity,
    peer_address: Option<std::net::SocketAddr>,
    keep: &std::collections::BTreeSet<Name>,
) -> Res<Filled> {
    let me = keys::node_identity(name)?;
    let holders = role_holders(&rows)?;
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
    Ok(Filled {
        members,
        roles_taken,
    })
}

/// The nodes of a backup's `rows` that hold the role `standby-controller`. A node record that
/// does not decode refuses the restore: whether it holds the role cannot be told.
fn role_holders(rows: &[(Key, Vec<u8>)]) -> Res<Vec<Name>> {
    let prefix = keys::nodes()?;
    let mut found = Vec::new();
    for (k, v) in rows.iter().filter(|(k, _)| k.has_prefix(&prefix)) {
        let n: torngat_api::node::Node = serde_json::from_slice(v).map_err(|e| {
            format!(
                "{}: a node record of the backup cannot be read: {e}",
                k.as_str()
            )
        })?;
        if n.spec
            .roles
            .contains(&torngat_api::node::Role::StandbyController)
        {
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
        ] {
            assert_eq!(restored(&key, &me).unwrap(), kept, "{}", key.as_str());
        }
    }
}
