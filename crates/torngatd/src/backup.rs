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
    let backup_has_members = torngat_members::Members::from_rows(rows)
        .restorable(&b.name)?
        .is_some();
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
    let filled = fill(&store, b.store, &b.name, &identity, peer_address).await;
    store.shutdown().await?;
    let torngat_members::Restored { address, standbys } = filled?;

    let cfg = NodeConfig {
        role: Role::Controller,
        name: b.name.clone(),
        controller: None,
        key: key_cfg,
        member: Some(crate::member::MemberConfig::first(crate::store_uid(&data)?)),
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
    print_standbys(&standbys);
    Ok(())
}

/// Says which standby controllers of the backup need `torngatd member reset`.
fn print_standbys(standbys: &[torngat_members::RestoredStandby]) {
    let again: Vec<_> = standbys
        .iter()
        .filter_map(|s| s.new.map(|new| (s, new)))
        .collect();
    if !again.is_empty() {
        println!(
            "Standby controllers of the backup, each made a member of the restored cluster again \
             under a new id. On each, stop torngatd, run `torngatd member reset`, then start it:"
        );
        for (s, new) in again {
            println!("    {} (member {}, now member {new})", s.node, s.old);
        }
    }
    for s in standbys.iter().filter(|s| s.new.is_none()) {
        println!(
            "Standby controller {} (member {}) was ended: the backup has no identity for that \
             node. Its role stays: take it away, or join the node again, then give it back. On \
             that node, run `torngatd member reset` with torngatd stopped.",
            s.node, s.old
        );
    }
}

/// Writes a backup's keys (`rows`) into the restored store and makes this machine its controller,
/// `name`, enrolled with `identity`: a new history, this machine's identity in place of the old
/// controller's, member 1 for its new key at `peer_address` if given (also as its node's
/// `spec.peer_address`), and the backup's standbys made members again under new ids, for the key
/// of their node's identity in the backup.
pub(crate) async fn fill(
    store: &Store,
    rows: Vec<(Key, Vec<u8>)>,
    name: &Name,
    identity: &torngat_pki::NodeIdentity,
    peer_address: Option<std::net::SocketAddr>,
) -> Res<torngat_members::Restored> {
    let me = keys::node_identity(name)?;
    let identities = identity_keys(&rows)?;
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
        &identities,
        OffsetDateTime::now_utc(),
    )
    .await?;
    if let Some(a) = peer_address {
        set_peer_address(store, name, a).await?;
    }
    Ok(members)
}

/// The key of each node's identity in a backup's `rows` (`spki_sha256`, by node name). An
/// identity that does not decode is left out: its node is treated as one without an identity.
fn identity_keys(rows: &[(Key, Vec<u8>)]) -> Res<std::collections::BTreeMap<Name, String>> {
    let prefix = keys::node_identities()?;
    let mut found = std::collections::BTreeMap::new();
    for (k, v) in rows.iter().filter(|(k, _)| k.has_prefix(&prefix)) {
        let node = k.as_str().rsplit('/').next().map(Name::new);
        let identity = serde_json::from_slice::<torngat_pki::NodeIdentity>(v);
        if let (Some(Ok(node)), Ok(i)) = (node, identity) {
            found.insert(node, i.spki_sha256);
        }
    }
    Ok(found)
}

/// Sets `node`'s `spec.peer_address` to `address` (its member record's, given with `restore
/// --peer-address`), by compare-and-swap, so that its settings and its record agree. A store
/// without that node's record is left as it is.
async fn set_peer_address(store: &Store, node: &Name, address: std::net::SocketAddr) -> Res<()> {
    let key = keys::node(node)?;
    let Some(v) = store.get(&key).await? else {
        return Ok(());
    };
    let mut n: torngat_api::node::Node = serde_json::from_slice(&v.value)?;
    if n.spec.peer_address == Some(address) {
        return Ok(());
    }
    n.spec.peer_address = Some(address);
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
