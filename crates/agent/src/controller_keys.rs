//! The keys a leader needs (the cluster CA's key and the platform key), on a node whose member
//! record is a controller's that does not vote yet: asked of the leader once
//! (`GetControllerSecrets`, [`fetch`]), checked, and written where and as the first controller
//! keeps them ([`install`]); then their ids are reported in the node's status ([`held`],
//! `inventory::set_controller_keys`).
//!
//! They are held in memory that is zeroed when dropped, from the answer to the files; never logged,
//! never in an error's text. On disk, as on the first controller: `pki/ca.pem` and `pki/ca.key`,
//! `keys/platform.key`, each 0600, created new (never over another file), synced, and their
//! directory synced. The first controller keeps them as plain files (not sealed to its TPM), so
//! this node does too.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use torngat_api::node::ControllerKeys;
use torngat_keys::PlatformKey;
use torngat_pki::Ca;
use zeroize::{Zeroize, Zeroizing};

use crate::{AgentConfig, AgentError, connect};

/// Where the first controller keeps the CA (`ca.pem`, `ca.key`), under the state directory.
pub const PKI_DIR: &str = "pki";
/// Where the first controller keeps the platform key, under the state directory.
pub const PLATFORM_KEY: &str = "keys/platform.key";

/// The CA's key file and the platform key file in `data`: what a node that holds the keys has.
pub fn key_files(data: &Path) -> [PathBuf; 2] {
    [data.join(PKI_DIR).join("ca.key"), data.join(PLATFORM_KEY)]
}

/// The keys as the leader gave them, in memory zeroed when dropped. Its `Debug` shows nothing.
pub struct Secrets {
    ca_key_pem: Zeroizing<String>,
    platform_key: Zeroizing<String>,
}

impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secrets(<redacted>)")
    }
}

impl Secrets {
    /// The keys out of the answer (its buffers emptied; the answer zeroes what is left).
    pub fn take(mut answer: torngat_proto::v1::ControllerSecrets) -> Result<Self, KeysError> {
        Ok(Self {
            ca_key_pem: text(std::mem::take(&mut answer.ca_key_pem))?,
            platform_key: text(std::mem::take(&mut answer.platform_key))?,
        })
    }
}

/// `bytes` as text, zeroed whatever happens.
fn text(bytes: Vec<u8>) -> Result<Zeroizing<String>, KeysError> {
    String::from_utf8(bytes).map(Zeroizing::new).map_err(|e| {
        e.into_bytes().zeroize();
        KeysError::Malformed
    })
}

/// Why the keys were not taken. Never names a key's content.
#[derive(Debug, thiserror::Error)]
pub enum KeysError {
    #[error("the keys given are not text")]
    Malformed,
    #[error(
        "the CA key given is not the key of this node's CA certificate (identity/ca.pem): not taken"
    )]
    OtherCa,
    #[error("the platform key given does not decode: not taken")]
    BadPlatformKey,
    #[error("the platform key given is not the one the store records (its id differs): not taken")]
    OtherPlatformKey,
    #[error("{0} exists and holds something else: not replaced")]
    Exists(String),
    #[error("{0}: {1}")]
    Io(String, std::io::Error),
    #[error("{0}: {1}")]
    Read(String, String),
}

/// Asks the leader for the keys (`GetControllerSecrets`, on a connection of its own); refused
/// unless this node's member record is a controller's that may take them now (each refusal says
/// why).
pub async fn fetch(cfg: &AgentConfig) -> Result<Secrets, FetchError> {
    let answer = connect(cfg)
        .await?
        .get_controller_secrets(torngat_proto::v1::ControllerSecretsRequest {
            api_version: torngat_proto::API_VERSION.into(),
        })
        .await
        .map_err(AgentError::from)?
        .into_inner();
    Ok(Secrets::take(answer)?)
}

#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    #[error(transparent)]
    Agent(#[from] AgentError),
    #[error(transparent)]
    Keys(#[from] KeysError),
}

/// The ids of `ca` and `platform`, as the node reports them.
fn ids(ca: &Ca, platform: &PlatformKey) -> ControllerKeys {
    ControllerKeys {
        ca_sha256: torngat_pki::hex_sha256(ca.cert_der()),
        platform_key_id: platform.id().to_owned(),
    }
}

/// Checks `secrets` and writes them into `data`: the CA's key must be the key of `ca_pem` (this
/// node's CA certificate, `identity/ca.pem`: their public keys equal), the platform key's id must
/// be `platform_key_id` (as the store records it). Files that exist already must hold the same
/// (a write cut short and done again); anything else is refused, never replaced. The ids of what
/// it now holds.
pub fn install(
    data: &Path,
    ca_pem: &str,
    secrets: &Secrets,
    platform_key_id: &str,
) -> Result<ControllerKeys, KeysError> {
    let ca = Ca::from_pem(ca_pem, &secrets.ca_key_pem).map_err(|_| KeysError::OtherCa)?;
    let platform =
        PlatformKey::decode(&secrets.platform_key).map_err(|_| KeysError::BadPlatformKey)?;
    if platform.id() != platform_key_id {
        return Err(KeysError::OtherPlatformKey);
    }
    let pki = data.join(PKI_DIR);
    private_dir(&pki)?;
    write_new(&pki.join("ca.pem"), ca_pem.as_bytes())?;
    write_new(&pki.join("ca.key"), secrets.ca_key_pem.as_bytes())?;
    sync_dir(&pki)?;
    let path = data.join(PLATFORM_KEY);
    if let Some(dir) = path.parent() {
        private_dir(dir)?;
    }
    match PlatformKey::load(&path).map_err(|e| read_err(&path, e))? {
        Some(held) if held.id() == platform.id() => {}
        Some(_) => return Err(KeysError::Exists(path.display().to_string())),
        None => platform.save(&path).map_err(|e| read_err(&path, e))?,
    }
    PlatformKey::sync(&path).map_err(|e| read_err(&path, e))?;
    Ok(ids(&ca, &platform))
}

/// The ids of the keys `data` holds, if it holds both: `pki/ca.key` the key of `pki/ca.pem`, which
/// is `ca_pem` (this node's CA certificate), and `keys/platform.key`. `None` if it holds neither
/// file; an error if it holds one, or one that does not match.
pub fn held(data: &Path, ca_pem: &str) -> Result<Option<ControllerKeys>, KeysError> {
    let [ca_key, platform_key] = key_files(data);
    match (ca_key.exists(), platform_key.exists()) {
        (false, false) => return Ok(None),
        (true, true) => {}
        _ => {
            return Err(KeysError::Read(
                data.display().to_string(),
                "it holds one of the CA key and the platform key, not both".into(),
            ));
        }
    }
    let pki = data.join(PKI_DIR);
    let ca =
        Ca::load(&pki).map_err(|e| KeysError::Read(pki.display().to_string(), e.to_string()))?;
    let own = Ca::from_pem(ca_pem, &ca.key_pem()).map_err(|_| KeysError::OtherCa)?;
    if own.hash() != ca.hash() {
        return Err(KeysError::OtherCa);
    }
    let platform = PlatformKey::load(&platform_key)
        .map_err(|e| read_err(&platform_key, e))?
        .ok_or_else(|| KeysError::Read(platform_key.display().to_string(), "missing".into()))?;
    Ok(Some(ids(&ca, &platform)))
}

fn read_err(path: &Path, e: impl std::fmt::Display) -> KeysError {
    KeysError::Read(path.display().to_string(), e.to_string())
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> KeysError + '_ {
    move |e| KeysError::Io(path.display().to_string(), e)
}

/// A directory only its owner can enter (made 0700 if missing; one that others can reach is
/// refused).
fn private_dir(dir: &Path) -> Result<(), KeysError> {
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(io(dir)(e)),
    }
    if std::fs::metadata(dir).map_err(io(dir))?.mode() & 0o077 != 0 {
        return Err(KeysError::Read(
            dir.display().to_string(),
            "must not be accessible to others".into(),
        ));
    }
    Ok(())
}

/// Writes `content` to a new file at `path` (0600, synced), or finds it there already with
/// exactly that content.
fn write_new(path: &Path, content: &[u8]) -> Result<(), KeysError> {
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(mut f) => {
            f.write_all(content).map_err(io(path))?;
            f.sync_all().map_err(io(path))
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let there = Zeroizing::new(std::fs::read(path).map_err(io(path))?);
            if there.as_slice() == content {
                Ok(())
            } else {
                Err(KeysError::Exists(path.display().to_string()))
            }
        }
        Err(e) => Err(io(path)(e)),
    }
}

fn sync_dir(dir: &Path) -> Result<(), KeysError> {
    File::open(dir).and_then(|d| d.sync_all()).map_err(io(dir))
}

/// Removes the key files from `data` (a controller membership that ended): `pki/` and
/// `keys/platform.key`. The paths it removed.
pub fn remove(data: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut removed = Vec::new();
    let pki = data.join(PKI_DIR);
    match std::fs::remove_dir_all(&pki) {
        Ok(()) => removed.push(pki),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let platform = data.join(PLATFORM_KEY);
    match std::fs::remove_file(&platform) {
        Ok(()) => removed.push(platform),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn answer(ca: &Ca, platform: &PlatformKey) -> torngat_proto::v1::ControllerSecrets {
        torngat_proto::v1::ControllerSecrets {
            ca_key_pem: ca.key_pem().as_bytes().to_vec(),
            platform_key: platform.encode().as_bytes().to_vec(),
        }
    }

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    /// The keys are checked against the node's CA certificate and the store's platform key id,
    /// written where and as the first controller keeps them (0600, a 0700 directory), and read
    /// back as held, with their ids. A write done again finds the same files; another key is never
    /// written over one. Nothing is written when a check fails.
    #[test]
    fn the_keys_are_checked_then_written_as_on_the_first_controller() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let ca = Ca::generate().unwrap();
        let platform = PlatformKey::generate().unwrap();
        assert!(held(d, ca.cert_pem()).unwrap().is_none());
        // Another CA's key; another platform key than the store's.
        let other = Ca::generate().unwrap();
        let s = Secrets::take(answer(&other, &platform)).unwrap();
        assert!(matches!(
            install(d, ca.cert_pem(), &s, platform.id()),
            Err(KeysError::OtherCa)
        ));
        let s = Secrets::take(answer(&ca, &platform)).unwrap();
        assert!(matches!(
            install(d, ca.cert_pem(), &s, &"00".repeat(16)),
            Err(KeysError::OtherPlatformKey)
        ));
        assert!(!d.join(PKI_DIR).exists() && !d.join("keys").exists());
        // Taken.
        let ids = install(d, ca.cert_pem(), &s, platform.id()).unwrap();
        assert_eq!(ids.platform_key_id, platform.id());
        assert_eq!(ids.ca_sha256, torngat_pki::hex_sha256(ca.cert_der()));
        assert_eq!(ids.validate(), Ok(()));
        for f in key_files(d) {
            assert_eq!(mode(&f), 0o600, "{}", f.display());
        }
        assert_eq!(mode(&d.join(PKI_DIR)), 0o700);
        assert_eq!(mode(&d.join("keys")), 0o700);
        assert_eq!(Ca::load(&d.join(PKI_DIR)).unwrap().hash(), ca.hash());
        assert_eq!(
            PlatformKey::load(&d.join(PLATFORM_KEY))
                .unwrap()
                .unwrap()
                .id(),
            platform.id()
        );
        assert_eq!(held(d, ca.cert_pem()).unwrap(), Some(ids.clone()));
        // Done again: the same.
        assert_eq!(install(d, ca.cert_pem(), &s, platform.id()).unwrap(), ids);
        // Another key over them: refused, the files as they were.
        let before: Vec<Vec<u8>> = key_files(d)
            .iter()
            .map(|f| std::fs::read(f).unwrap())
            .collect();
        let another = PlatformKey::generate().unwrap();
        let s2 = Secrets::take(answer(&ca, &another)).unwrap();
        assert!(matches!(
            install(d, ca.cert_pem(), &s2, another.id()),
            Err(KeysError::Exists(_))
        ));
        let after: Vec<Vec<u8>> = key_files(d)
            .iter()
            .map(|f| std::fs::read(f).unwrap())
            .collect();
        assert_eq!(before, after);
        // Held against another CA certificate: refused.
        assert!(matches!(held(d, other.cert_pem()), Err(KeysError::OtherCa)));
        // One file alone: an error, not "none".
        std::fs::remove_file(d.join(PLATFORM_KEY)).unwrap();
        assert!(held(d, ca.cert_pem()).is_err());
        assert_eq!(remove(d).unwrap().len(), 1);
        assert!(held(d, ca.cert_pem()).unwrap().is_none());
    }

    /// What the node holds of the keys never shows: the `Debug` of what it took, and its errors.
    #[test]
    fn the_keys_never_show_on_the_node() {
        let ca = Ca::generate().unwrap();
        let platform = PlatformKey::generate().unwrap();
        let s = Secrets::take(answer(&ca, &platform)).unwrap();
        let shown = [
            format!("{s:?}"),
            format!("{:?}", answer(&ca, &platform)),
            format!("{}", KeysError::OtherCa),
            format!("{}", KeysError::OtherPlatformKey),
        ];
        let secret = platform.encode();
        let pem = ca.key_pem();
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        for s in &shown {
            assert!(!s.contains(secret.as_str()), "{s}");
            assert!(!s.contains(&body[..24]), "{s}");
        }
        assert!(matches!(
            Secrets::take(torngat_proto::v1::ControllerSecrets {
                ca_key_pem: vec![0xff, 0xfe],
                platform_key: Vec::new(),
            }),
            Err(KeysError::Malformed)
        ));
    }
}
