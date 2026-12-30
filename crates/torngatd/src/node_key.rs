//! Where this node's private key lives: a file, or the TPM.

use std::path::Path;

use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use torngat_agent::NodeKey;

use crate::{Res, replace_private};

pub use torngat_agent::DEFAULT_TPM_TCTI as DEFAULT_TCTI;

/// The attestation key's blob, in `identity/`.
#[cfg(feature = "tpm")]
pub const AK_FILE: &str = "ak.tpmkey";

/// Recorded in `node.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum KeyConfig {
    /// `identity/node.key`, PKCS#8 PEM (lower assurance).
    #[default]
    File,
    /// `identity/node.tpmkey`: a blob only this TPM can load; beside it, once joined with boot
    /// attestation, `identity/ak.tpmkey`, the attestation key's (the same protections).
    Tpm { tcti: String },
}

impl std::fmt::Display for KeyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyConfig::File => f.write_str("file"),
            KeyConfig::Tpm { tcti } => write!(f, "TPM ({tcti})"),
        }
    }
}

/// Where to keep the node key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TpmMode {
    /// Use the TPM if there is one.
    Auto,
    /// Require a TPM.
    On,
    /// Keep the key in a file.
    Off,
}

#[cfg(feature = "tpm")]
fn tpm_available(tcti: &str) -> bool {
    torngat_agent::tpm::available(tcti)
}

#[cfg(not(feature = "tpm"))]
fn tpm_available(_tcti: &str) -> bool {
    false
}

pub fn choose(mode: TpmMode, tcti: &str) -> Res<KeyConfig> {
    match mode {
        TpmMode::Off => Ok(KeyConfig::File),
        TpmMode::Auto if !tpm_available(tcti) => Ok(KeyConfig::File),
        TpmMode::Auto | TpmMode::On => {
            if !cfg!(feature = "tpm") {
                return Err("this torngatd was built without TPM support".into());
            }
            if !tpm_available(tcti) {
                return Err(format!("no TPM answers at {tcti}").into());
            }
            Ok(KeyConfig::Tpm {
                tcti: tcti.to_owned(),
            })
        }
    }
}

/// For a controller's own key, under the cluster's policy.
pub fn for_controller(required: bool, tcti: &str) -> Res<KeyConfig> {
    if !required {
        return choose(TpmMode::Auto, tcti);
    }
    choose(TpmMode::On, tcti).map_err(|e| {
        format!("{e}; this cluster requires TPMs (at init, --tpm optional allows file keys)").into()
    })
}

/// When [`create_or_resume`] saves a new TPM key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaveTpmKey {
    /// At once: `init` and `restore`, which enroll the key themselves.
    Now,
    /// By the join, once the controller has accepted to begin it and before it enrolls the key
    /// ([`torngat_agent::tpm::TpmKey::with_unsaved_blob`]): a join refused for the root disk's
    /// state, or stopped before, leaves no key on a disk that is not sealed.
    AtJoin,
}

/// Loads the key in `ident`, or creates it; says whether it already existed. A new file key is
/// saved at once, a new TPM key as `save` says. A key saved before the join enrolls it lets a join
/// whose answer was lost simply be re-run with the same key.
pub fn create_or_resume(ident: &Path, cfg: &KeyConfig, save: SaveTpmKey) -> Res<(NodeKey, bool)> {
    #[cfg(not(feature = "tpm"))]
    let _ = save;
    match cfg {
        KeyConfig::File => {
            let path = ident.join("node.key");
            // An unreadable key (e.g. a crash while writing it) cannot have joined: replace it.
            let existing = std::fs::read_to_string(&path)
                .ok()
                .filter(|pem| torngat_pki::ca::parse_node_key(pem).is_ok());
            Ok(match existing {
                Some(pem) => (NodeKey::File(pem.into_bytes()), true),
                None => {
                    let pem = torngat_pki::ca::node_key()?.serialize_pem();
                    replace_private(&path, pem.as_bytes())?;
                    (NodeKey::File(pem.into_bytes()), false)
                }
            })
        }
        #[cfg(feature = "tpm")]
        KeyConfig::Tpm { tcti } => {
            use torngat_agent::tpm::TpmKey;
            let path = ident.join("node.tpmkey");
            // The attestation key a join makes is kept beside the node key.
            let ak = ident.join(AK_FILE);
            // Only a missing or damaged blob means "no key yet"; a TPM error is reported, so a
            // transient failure never replaces a key that may already be enrolled.
            match std::fs::read(&path) {
                Ok(b) => match TpmKey::load(tcti, &b) {
                    Ok(k) => return Ok((NodeKey::Tpm(k.with_ak_file(ak)), true)),
                    Err(torngat_agent::tpm::TpmError::BadBlob) => {}
                    Err(e) => {
                        return Err(format!(
                            "{}: the TPM refused the saved key ({e}); if this TPM was cleared or replaced, delete this file and join again with a new token and a new node name",
                            path.display()
                        )
                        .into());
                    }
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("{}: {e}", path.display()).into()),
            }
            let (k, blob) = TpmKey::create(tcti)?;
            let k = match save {
                SaveTpmKey::Now => {
                    replace_private(&path, &blob)?;
                    k
                }
                SaveTpmKey::AtJoin => k.with_unsaved_blob(path, blob),
            };
            Ok((NodeKey::Tpm(k.with_ak_file(ak)), false))
        }
        #[cfg(not(feature = "tpm"))]
        KeyConfig::Tpm { .. } => Err("this torngatd was built without TPM support".into()),
    }
}

/// Loads the key for `run`.
pub fn load(ident: &Path, cfg: &KeyConfig) -> Res<NodeKey> {
    let read = |p: &Path| std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()));
    match cfg {
        KeyConfig::File => Ok(NodeKey::File(read(&ident.join("node.key"))?)),
        #[cfg(feature = "tpm")]
        KeyConfig::Tpm { tcti } => {
            let path = ident.join("node.tpmkey");
            // In a helper process: this one starts many programs, and would hand them the TPM.
            // The same program even once updated on disk.
            let exe = Path::new("/proc/self/exe");
            let key = torngat_agent::tpm_helper::TpmHelper::start(exe, tcti, &read(&path)?)
                .map_err(|e| {
                    // Not the key's fault: keep it.
                    if let torngat_agent::tpm::TpmError::Helper(_) = e {
                        return format!("{}: cannot use the node key: {e}", path.display());
                    }
                    // Keys made before the storage root key was created noDA were wrapped under a
                    // different root key and no longer load.
                    format!(
                        "{}: the TPM refused the node key ({e}); if the key was created before TPM \
                     keys were made noDA (development builds before 0.0.1's power-loss fix) or \
                     the TPM was cleared, delete this file and join again with a new token and a \
                     new node name",
                        path.display()
                    )
                })?;
            // The attestation key of the join, for boot attestation: a node joined before it has none,
            // and one that is refused still runs (it cannot prove its boot, and says so).
            match std::fs::read(ident.join(AK_FILE)) {
                Ok(ak) => {
                    if let Err(e) = key.load_ak(&ak) {
                        tracing::warn!(file = %ident.join(AK_FILE).display(), error = %e,
                            "the TPM refused the attestation key: this node cannot prove its \
                             boot until it joins again");
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => tracing::warn!(file = %ident.join(AK_FILE).display(), error = %e,
                    "cannot read the attestation key"),
            }
            Ok(NodeKey::TpmHelper(std::sync::Arc::new(key)))
        }
        #[cfg(not(feature = "tpm"))]
        KeyConfig::Tpm { .. } => Err("this torngatd was built without TPM support".into()),
    }
}

/// The attestation key that `init` and `restore` make for the TPM node key saved in `ident`
/// (#441), as a join makes one: in the same TPM, under the same storage root key, saved beside the
/// node key (`identity/ak.tpmkey`, mode 0600, replaced whole) before anything of it is sent. The
/// TPM stays open while this lives, closed when it is dropped.
#[cfg(feature = "tpm")]
pub struct NewAk {
    /// With an endorsement certificate: the join's attestation, its endorsement key loaded
    /// (flushed when it is dropped, before the key).
    attestation: Option<torngat_agent::tpm::Attestation>,
    /// The node key, holding the attestation key in its TPM context.
    _key: torngat_agent::tpm::TpmKey,
}

#[cfg(feature = "tpm")]
impl NewAk {
    /// Makes and saves the attestation key; with it what the controller half checks.
    pub fn make(ident: &Path, tcti: &str) -> Res<(Self, crate::offline::wire::AkMade)> {
        // Read first, in its own TPM session: some TPM transports take one client at a time.
        let has_cert = ek_certificate(tcti)
            .map_err(|e| format!("{e}; {AFTER_THE_KEY}"))?
            .is_some();
        let path = ident.join("node.tpmkey");
        let blob = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let key = torngat_agent::tpm::TpmKey::load(tcti, &blob)?;
        let node_key_public = key.public_marshalled()?;
        let (attestation, ak_public, ak_blob, ek_cert) = if has_cert {
            // The third read, `attest`'s own: refused as the second is.
            let a = key.attest().map_err(|e| match e {
                torngat_agent::tpm::TpmError::EkCertificate(read) => {
                    format!("{}; {AFTER_THE_KEY}", unreadable(tcti, &read)).into()
                }
                e => Box::<dyn std::error::Error + Send + Sync>::from(e),
            })?;
            let (public, blob, cert) = (a.ak_public.clone(), a.ak_blob.clone(), a.ek_cert.clone());
            (Some(a), public, blob, Some(cert))
        } else {
            let (public, blob) = key.make_ak()?;
            (None, public, blob, None)
        };
        replace_private(&ident.join(AK_FILE), &ak_blob)?;
        let made = crate::offline::wire::AkMade {
            ak_public,
            node_key_public,
            ek_cert,
        };
        Ok((
            Self {
                attestation,
                _key: key,
            },
            made,
        ))
    }

    /// Answers the join's challenge: activates the credential and certifies the node key.
    pub fn answer(
        &self,
        c: &crate::offline::wire::AkChallenge,
    ) -> Res<crate::offline::wire::AkAnswer> {
        let a = self
            .attestation
            .as_ref()
            .ok_or("a challenge for an attestation key made without an endorsement certificate")?;
        let ans = a.answer(&c.id_object, &c.encrypted_secret, &c.nonce)?;
        Ok(crate::offline::wire::AkAnswer {
            activated_secret: ans.activated_secret,
            certify_attest: ans.certify_attest,
            certify_signature: ans.certify_signature,
        })
    }
}

/// How [`ek_certificate`] reads the TPM's endorsement certificate.
#[cfg(feature = "tpm")]
type EkRead = fn(&str) -> Result<Option<Vec<u8>>, torngat_agent::tpm::TpmError>;

#[cfg(all(test, feature = "tpm"))]
thread_local! {
    /// Tests: the read [`ek_certificate`] makes on this thread in place of the TPM's.
    static EK_READ: std::cell::Cell<Option<EkRead>> = const { std::cell::Cell::new(None) };
}

/// Tests: while it lives, [`ek_certificate`] on this thread reads with its function, not the TPM.
#[cfg(all(test, feature = "tpm"))]
pub(crate) struct EkReadAs(Option<EkRead>);

#[cfg(all(test, feature = "tpm"))]
impl EkReadAs {
    /// A read that fails.
    pub(crate) fn failed() -> Self {
        Self::new(|_| {
            Err(torngat_agent::tpm::TpmError::Other(
                "the read failed (test)".into(),
            ))
        })
    }

    /// A TPM that has no endorsement certificate.
    pub(crate) fn absent() -> Self {
        Self::new(|_| Ok(None))
    }

    /// A certificate read whole that is not one (not DER).
    pub(crate) fn malformed() -> Self {
        Self::new(|_| Ok(Some(b"not a certificate".to_vec())))
    }

    fn new(read: EkRead) -> Self {
        Self(EK_READ.replace(Some(read)))
    }
}

#[cfg(all(test, feature = "tpm"))]
impl Drop for EkReadAs {
    fn drop(&mut self) {
        EK_READ.set(self.0);
    }
}

/// The TPM's RSA 2048 endorsement certificate (DER), `None` only if the TPM has none. A failed
/// read refuses: it is never taken as no certificate, whose attestation key `init` and `restore`
/// take on the operator's word (owner's decisions Q348 b and Q354 a).
#[cfg(feature = "tpm")]
pub fn ek_certificate(tcti: &str) -> Res<Option<Vec<u8>>> {
    let read: EkRead = torngat_agent::tpm::ek_certificate_if_any;
    #[cfg(test)]
    let read = EK_READ.get().unwrap_or(read);
    read(tcti).map_err(|e| unreadable(tcti, &e).into())
}

/// Why `init` or `restore` refuses when the endorsement certificate of the TPM at `tcti` cannot be
/// read (`e`, the read's error).
#[cfg(feature = "tpm")]
fn unreadable(tcti: &str, e: &torngat_agent::tpm::TpmError) -> String {
    format!(
        "cannot read the endorsement certificate of the TPM at {tcti} ({e}): refused, not taken as \
         no certificate"
    )
}

/// The advice of a refusal of `init` or `restore` after the node's key is made.
#[cfg(feature = "tpm")]
const AFTER_THE_KEY: &str = "remove the two directories the next run names and run it again, and if it persists check the \
     TPM";

/// Without TPM support there is no TPM to read.
#[cfg(not(feature = "tpm"))]
pub fn ek_certificate(tcti: &str) -> Res<Option<Vec<u8>>> {
    let _ = tcti;
    Err("this torngatd was built without TPM support".into())
}

/// SHA-256 of the TPM's endorsement key, to pin on a join token.
pub fn ek_pin(tcti: &str) -> Res<String> {
    let cert = ek_certificate(tcti)?.ok_or("this TPM has no endorsement certificate")?;
    Ok(torngat_attest::ek_pin(&cert)?)
}
