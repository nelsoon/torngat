//! The keys a leader needs (the cluster CA's key and the platform key), on a node whose member
//! record is a controller's that does not vote yet: asked of the leader once
//! (`GetControllerSecrets`, [`fetch`]), checked, and written where and as the first controller
//! keeps them ([`install`], all or nothing, after [`prepare`] did everything that can fail before
//! the one delivery); then their ids are reported in the node's status ([`held`],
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

use crate::{AgentConfig, AgentError, to_leader};

/// Where the first controller keeps the CA (`ca.pem`, `ca.key`), under the state directory.
pub const PKI_DIR: &str = "pki";
/// Where the first controller keeps the platform key, under the state directory.
pub const PLATFORM_KEY: &str = "keys/platform.key";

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
    let answer = to_leader(cfg, |mut client| async move {
        Ok(client
            .get_controller_secrets(torngat_proto::v1::ControllerSecretsRequest {
                api_version: torngat_proto::API_VERSION.into(),
            })
            .await?
            .into_inner())
    })
    .await?;
    Ok(Secrets::take(answer)?)
}

#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    #[error(transparent)]
    Agent(#[from] AgentError),
    #[error(transparent)]
    Keys(#[from] KeysError),
}

/// The ids of `ca_pem` (a CA certificate, PEM) and `platform`, as the node reports them.
fn ids(ca_pem: &str, platform: &PlatformKey) -> Result<ControllerKeys, KeysError> {
    let der = torngat_pki::pem_certs(ca_pem.as_bytes())
        .ok()
        .and_then(|c| c.into_iter().next())
        .ok_or(KeysError::OtherCa)?;
    Ok(ControllerKeys {
        ca_sha256: torngat_pki::hex_sha256(&der),
        platform_key_id: platform.id().to_owned(),
    })
}

/// The files the keys are kept in, in the order they are put in place: `pki/ca.pem`,
/// `pki/ca.key`, `keys/platform.key`.
fn files(data: &Path) -> [PathBuf; 3] {
    let pki = data.join(PKI_DIR);
    [
        pki.join("ca.pem"),
        pki.join("ca.key"),
        data.join(PLATFORM_KEY),
    ]
}

/// Where a file of [`files`] is written before it is put in place.
fn temporary(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".new");
    PathBuf::from(name)
}

/// The two directories the keys are kept in.
fn dirs(data: &Path) -> [PathBuf; 2] {
    [data.join(PKI_DIR), data.join("keys")]
}

/// Brings a write that a crash cut short to one of its two ends, without reading what the
/// temporary files hold: none of the files in place (the temporary files removed), or all of them.
/// [`install`] puts a file in place only once every temporary file is complete and synced, so
/// when any file is in place every missing one still has its complete temporary file.
pub fn recover(data: &Path) -> Result<(), KeysError> {
    let files = files(data);
    if !files.iter().any(|f| temporary(f).exists()) {
        return Ok(());
    }
    if files.iter().any(|f| f.exists()) {
        for f in files.iter().filter(|f| !f.exists()) {
            std::fs::hard_link(temporary(f), f).map_err(io(f))?;
        }
        sync_dirs(data)?;
    }
    for f in &files {
        let t = temporary(f);
        match std::fs::remove_file(&t) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io(&t)(e)),
        }
    }
    sync_dirs(data)
}

/// Everything that can fail before the keys are asked for, which happens once: a write cut short
/// brought to an end ([`recover`]), the two directories there (0700), writable and taking hard
/// links, and no file of the keys in place (they are never written over).
pub fn prepare(data: &Path) -> Result<(), KeysError> {
    recover(data)?;
    for dir in dirs(data) {
        private_dir(&dir)?;
        // A file can be made there, and linked (what `install` does once the keys are given).
        let probe = dir.join(".write-check");
        let linked = dir.join(".link-check");
        for p in [&probe, &linked] {
            let _ = std::fs::remove_file(p);
        }
        File::create(&probe).map_err(io(&probe))?;
        let link = std::fs::hard_link(&probe, &linked).map_err(io(&linked));
        let _ = std::fs::remove_file(&linked);
        std::fs::remove_file(&probe).map_err(io(&probe))?;
        link?;
    }
    if let Some(f) = files(data).iter().find(|f| f.exists()) {
        return Err(KeysError::Exists(f.display().to_string()));
    }
    Ok(())
}

/// Checks `secrets` and writes them into `data`, which [`prepare`] made ready: the CA's key must be
/// the key of `ca_pem` (this node's CA certificate, `identity/ca.pem`: their public keys equal),
/// the platform key's id must be `platform_key_id` (as the store records it). All or nothing: each
/// file is written under a temporary name (0600, synced), the directories synced, then each is put
/// in place by a link that never replaces a file, the directories synced, and the temporary names
/// removed; a crash anywhere is brought to an end by [`recover`]. The ids of what it now holds.
pub fn install(
    data: &Path,
    ca_pem: &str,
    secrets: &Secrets,
    platform_key_id: &str,
) -> Result<ControllerKeys, KeysError> {
    Ca::from_pem(ca_pem, &secrets.ca_key_pem).map_err(|_| KeysError::OtherCa)?;
    let platform =
        PlatformKey::decode(&secrets.platform_key).map_err(|_| KeysError::BadPlatformKey)?;
    if platform.id() != platform_key_id {
        return Err(KeysError::OtherPlatformKey);
    }
    let ids = ids(ca_pem, &platform)?;
    let files = files(data);
    let platform_text = platform.encode();
    let contents: [&[u8]; 3] = [
        ca_pem.as_bytes(),
        secrets.ca_key_pem.as_bytes(),
        platform_text.as_bytes(),
    ];
    for (f, content) in files.iter().zip(contents) {
        write_new(&temporary(f), content)?;
    }
    sync_dirs(data)?;
    for f in &files {
        std::fs::hard_link(temporary(f), f).map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => KeysError::Exists(f.display().to_string()),
            _ => io(f)(e),
        })?;
    }
    sync_dirs(data)?;
    for f in &files {
        let t = temporary(f);
        std::fs::remove_file(&t).map_err(io(&t))?;
    }
    sync_dirs(data)?;
    Ok(ids)
}

/// The ids of the keys `data` holds, if it holds them all: `pki/ca.pem` must be `ca_pem` (this
/// node's CA certificate; the key was checked against it when it was written), and the platform
/// key is read for its id. The CA's key is not read. `None` if it holds none of the files; an error
/// if it holds some only (which a crash does not leave: [`recover`]), or another CA certificate.
pub fn held(data: &Path, ca_pem: &str) -> Result<Option<ControllerKeys>, KeysError> {
    let [ca_cert, ca_key, platform_key] = files(data);
    match (ca_cert.exists(), ca_key.exists(), platform_key.exists()) {
        (false, false, false) => return Ok(None),
        (true, true, true) => {}
        _ => {
            return Err(KeysError::Read(
                data.display().to_string(),
                "it holds one of the CA key and the platform key, not both".into(),
            ));
        }
    }
    if std::fs::read(&ca_cert).map_err(io(&ca_cert))? != ca_pem.as_bytes() {
        return Err(KeysError::OtherCa);
    }
    let platform = PlatformKey::load(&platform_key)
        .map_err(|e| read_err(&platform_key, e))?
        .ok_or_else(|| KeysError::Read(platform_key.display().to_string(), "missing".into()))?;
    ids(ca_pem, &platform).map(Some)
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

/// Writes `content` to a new file at `path` (0600, synced); never over a file.
fn write_new(path: &Path, content: &[u8]) -> Result<(), KeysError> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(io(path))?;
    f.write_all(content).map_err(io(path))?;
    f.sync_all().map_err(io(path))
}

fn sync_dirs(data: &Path) -> Result<(), KeysError> {
    for dir in dirs(data) {
        File::open(&dir)
            .and_then(|d| d.sync_all())
            .map_err(io(&dir))?;
    }
    Ok(())
}

/// Removes the key files from `data` (a controller membership that ended): `pki/` and
/// `keys/platform.key`, with what a write cut short left. The paths it removed.
pub fn remove(data: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut removed = Vec::new();
    let platform = data.join(PLATFORM_KEY);
    for path in [data.join(PKI_DIR), platform.clone(), temporary(&platform)] {
        let gone = if path.is_dir() {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        };
        match gone {
            Ok(()) => removed.extend([path]),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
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
    /// back as held, with their ids. Nothing is written when a check fails; once they are in
    /// place, another write (of the same keys or of others) is refused before anything is asked
    /// (`prepare`) and by `install` itself, the files as they were.
    #[test]
    fn the_keys_are_checked_then_written_as_on_the_first_controller() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let ca = Ca::generate().unwrap();
        let platform = PlatformKey::generate().unwrap();
        assert!(held(d, ca.cert_pem()).unwrap().is_none());
        prepare(d).unwrap();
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
        assert_eq!(std::fs::read_dir(d.join(PKI_DIR)).unwrap().count(), 0);
        assert_eq!(std::fs::read_dir(d.join("keys")).unwrap().count(), 0);
        // Taken.
        let ids = install(d, ca.cert_pem(), &s, platform.id()).unwrap();
        assert_eq!(ids.platform_key_id, platform.id());
        assert_eq!(ids.ca_sha256, torngat_pki::hex_sha256(ca.cert_der()));
        assert_eq!(ids.validate(), Ok(()));
        for f in files(d) {
            assert_eq!(mode(&f), 0o600, "{}", f.display());
            assert!(!temporary(&f).exists());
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
        // Written again, the same keys or others: refused, the files as they were.
        let before: Vec<Vec<u8>> = files(d).iter().map(|f| std::fs::read(f).unwrap()).collect();
        assert!(matches!(prepare(d), Err(KeysError::Exists(_))));
        let another = PlatformKey::generate().unwrap();
        for (key, s) in [
            (&platform, s),
            (&another, Secrets::take(answer(&ca, &another)).unwrap()),
        ] {
            let e = install(d, ca.cert_pem(), &s, key.id()).unwrap_err();
            assert!(matches!(e, KeysError::Exists(_)), "{e}");
            recover(d).unwrap();
        }
        let after: Vec<Vec<u8>> = files(d).iter().map(|f| std::fs::read(f).unwrap()).collect();
        assert_eq!(before, after);
        // Held against another CA certificate: refused.
        assert!(matches!(held(d, other.cert_pem()), Err(KeysError::OtherCa)));
        // Some files alone (only by hand: a crash does not leave it): an error, not "none".
        std::fs::remove_file(d.join(PLATFORM_KEY)).unwrap();
        assert!(held(d, ca.cert_pem()).is_err());
        assert_eq!(remove(d).unwrap().len(), 1);
        assert!(held(d, ca.cert_pem()).unwrap().is_none());
    }

    /// A crash at any point of a write leaves, once `recover` ran, none of the files in place or
    /// all of them, and no temporary file: cut while the temporary files were written (none in
    /// place: all removed), and after one, two or three were put in place (all of them then).
    #[test]
    fn a_write_cut_short_ends_with_none_or_all_of_the_keys() {
        let ca = Ca::generate().unwrap();
        let platform = PlatformKey::generate().unwrap();
        let contents = |ca: &Ca| -> [Vec<u8>; 3] {
            [
                ca.cert_pem().as_bytes().to_vec(),
                ca.key_pem().as_bytes().to_vec(),
                platform.encode().as_bytes().to_vec(),
            ]
        };
        // Cut while writing the temporary files: the first two written, the third half.
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        prepare(d).unwrap();
        let fs = files(d);
        let c = contents(&ca);
        write_new(&temporary(&fs[0]), &c[0]).unwrap();
        write_new(&temporary(&fs[1]), &c[1]).unwrap();
        write_new(&temporary(&fs[2]), &c[2][..10]).unwrap();
        recover(d).unwrap();
        for f in &fs {
            assert!(!f.exists() && !temporary(f).exists(), "{}", f.display());
        }
        assert!(held(d, ca.cert_pem()).unwrap().is_none());
        prepare(d).unwrap();
        // Cut after `placed` files were put in place, every temporary file complete.
        for placed in 1..=3 {
            let data = tempfile::tempdir().unwrap();
            let d = data.path();
            prepare(d).unwrap();
            let fs = files(d);
            for (f, content) in fs.iter().zip(&c) {
                write_new(&temporary(f), content).unwrap();
            }
            for f in &fs[..placed] {
                std::fs::hard_link(temporary(f), f).unwrap();
            }
            recover(d).unwrap();
            for (f, content) in fs.iter().zip(&c) {
                assert_eq!(&std::fs::read(f).unwrap(), content, "{placed}");
                assert!(!temporary(f).exists());
            }
            assert!(held(d, ca.cert_pem()).unwrap().is_some());
        }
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
