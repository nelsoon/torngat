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
) -> Res<()> {
    restore_with(data, file, tpm_device, peer_address, read_line).await
}

/// [`restore`], with the operator's answers (the recovery code, then the confirmation) from
/// `answer`.
async fn restore_with(
    data: PathBuf,
    file: PathBuf,
    tpm_device: String,
    peer_address: Option<std::net::SocketAddr>,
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
        let me = keys::node_identity(&b.name)?;
        for (k, v) in b.store {
            if restored(&k, &me)? {
                store.put(k, v, Precondition::Absent).await?;
            }
        }
        // A new history: nodes take this store's revisions, which are lower than theirs.
        torngat_controller::sync_history::replace_history(&store).await?;
        store
            .put(
                torngat_apiserver::auth::admin_token_key()?,
                digest.encode()?,
                Precondition::None,
            )
            .await?;
        // This machine's own key replaces the old controller's.
        torngat_controller::identity::enroll(&store, &b.name, &identity).await?;
        // Its membership of the store: member 1, now for that key.
        let address = torngat_members::restore_first(
            &store,
            &b.name,
            &identity.spki_sha256,
            peer_address,
            time::OffsetDateTime::now_utc(),
        )
        .await?;
        Res::Ok(address)
    }
    .await;
    store.shutdown().await?;
    let address = filled?;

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
        let r = restore_with(data.to_path_buf(), file, "none".into(), None, move || {
            answers.pop().ok_or_else(|| "no more answers".into())
        })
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
}
