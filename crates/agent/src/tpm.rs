//! TPM-held node keys (feature `tpm`).
//!
//! The node key is an ECDSA P-256 signing key created inside the TPM under the standard storage
//! root key (re-derived from its template on every start, so nothing persistent is left in the
//! TPM). It is fixed-TPM and fixed-parent: the TPM never lets it out. On disk there is only the
//! key blob, wrapped by the TPM and useless anywhere else.
//!
//! No authorization values are used: access is controlled by who may open the TPM device. The
//! storage root key and the node key are also created noDA, because a TPM counts an unclean
//! shutdown after a key was used as a failed authorization, and a few power cuts would otherwise
//! lock the node out of its key.
//!
//! The same TPM proves all this to the controller at join (see `torngat-attest`): an attestation
//! key (AK), whose credential the endorsement key activates, certifies the node key. The AK is
//! made under the same storage root key as the node key and kept (its blob beside the node key's,
//! `identity/ak.tpmkey`), so that the node can later quote what it booted with it: PCR 7 and PCR
//! 11 of the SHA-256 bank over the controller's nonce, with its boot event log ([`TpmKey::quote`]).

use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex, PoisonError};

use tss_esapi::Context;
use tss_esapi::abstraction::{ek, nv};
use tss_esapi::attributes::{ObjectAttributesBuilder, SessionAttributesBuilder};
use tss_esapi::constants::tss::{TPM2_RH_NULL, TPM2_ST_HASHCHECK};
use tss_esapi::constants::{CapabilityType, SessionType};
use tss_esapi::handles::{
    AuthHandle, KeyHandle, NvIndexTpmHandle, ObjectHandle, SessionHandle, TpmHandle,
};
use tss_esapi::interface_types::algorithm::{
    AsymmetricAlgorithm, HashingAlgorithm, PublicAlgorithm,
};
use tss_esapi::interface_types::ecc::EccCurve;
use tss_esapi::interface_types::resource_handles::{Hierarchy, NvAuth};
use tss_esapi::interface_types::session_handles::{AuthSession, PolicySession};
use tss_esapi::structures::{
    Auth, CapabilityData, Data, Digest, EccPoint, EccScheme, EncryptedSecret, HashScheme,
    HashcheckTicket, IdObject, KeyDerivationFunctionScheme, PcrSelectionList, PcrSlot, Private,
    Public, PublicBuilder, PublicEccParametersBuilder, Signature, SignatureScheme,
    SymmetricDefinition, SymmetricDefinitionObject,
};
use tss_esapi::tcti_ldr::TctiNameConf;
use tss_esapi::traits::{Marshall, UnMarshall};
use tss_esapi::tss2_esys::TPMT_TK_HASHCHECK;

#[cfg(feature = "tpm-test-util")]
pub mod test_util;

#[derive(Debug, thiserror::Error)]
pub enum TpmError {
    #[error("tpm: {0}")]
    Tss(#[from] tss_esapi::Error),
    #[error("tpm: {0}")]
    Other(String),
    /// The saved key blob is damaged (not a TPM refusal).
    #[error("malformed key blob")]
    BadBlob,
    /// The helper process holding the key could not be started or talked to (not the TPM's
    /// answer): it is started again.
    #[error("tpm helper: {0}")]
    Helper(String),
    /// [`TpmKey::attest`] could not read the endorsement certificate (why): refused, never taken
    /// as no certificate.
    #[error("cannot read the endorsement certificate ({0})")]
    EkCertificate(Box<TpmError>),
}

/// A CSR (DER) for a key that signs elsewhere (the TPM).
pub(crate) fn csr_of(key: &impl rcgen::SigningKey) -> Result<Vec<u8>, TpmError> {
    let p = rcgen::CertificateParams::new(Vec::<String>::new()).map_err(other)?;
    Ok(p.serialize_request(key).map_err(other)?.der().to_vec())
}

fn other(e: impl std::fmt::Display) -> TpmError {
    TpmError::Other(e.to_string())
}

fn open(tcti: &str) -> Result<Context, TpmError> {
    Ok(Context::new(TctiNameConf::from_str(tcti)?)?)
}

/// Whether a TPM answers at `tcti`.
pub fn available(tcti: &str) -> bool {
    open(tcti).is_ok()
}

/// The TPM's RSA 2048 endorsement key certificate (DER), as stored by its manufacturer.
pub fn ek_certificate(tcti: &str) -> Result<Vec<u8>, TpmError> {
    let mut ctx = open(tcti)?;
    Ok(ek::retrieve_ek_pubcert(
        &mut ctx,
        AsymmetricAlgorithm::Rsa.try_into()?,
    )?)
}

/// [`TpmKey::attest`]'s read of the endorsement certificate, in its TPM context `ctx`.
fn attest_ek_certificate(ctx: &mut Context) -> Result<Vec<u8>, TpmError> {
    #[cfg(feature = "tpm-test-util")]
    if test_util::EK_READ_FAILS.get() {
        return Err(other("the read failed (test)"));
    }
    Ok(ek::retrieve_ek_pubcert(
        ctx,
        AsymmetricAlgorithm::Rsa.try_into()?,
    )?)
}

/// The NV index of the RSA 2048 endorsement key certificate (TCG EK Credential Profile for TPM
/// Family 2.0, the one [`ek_certificate`] reads).
const EK_CERT_RSA_2048: u32 = 0x01c0_0002;

/// [`ek_certificate`], `None` only if the TPM has none (it does not define its NV index, which
/// the TPM is asked). A certificate the TPM has but that cannot be read is an error, never `None`
/// (owner's decisions Q348 b and Q354 a).
pub fn ek_certificate_if_any(tcti: &str) -> Result<Option<Vec<u8>>, TpmError> {
    nv_if_defined(&mut open(tcti)?, EK_CERT_RSA_2048)
}

/// The data of the NV index `index`, `None` if the TPM does not define it (`TPM2_GetCapability`,
/// not a guess from a failed read); read whole as [`ek::retrieve_ek_pubcert`] reads it, and an
/// error if it cannot be.
fn nv_if_defined(ctx: &mut Context, index: u32) -> Result<Option<Vec<u8>>, TpmError> {
    let nv_handle = NvIndexTpmHandle::new(index)?;
    let handle = TpmHandle::NvIndex(nv_handle);
    let (data, more) = ctx.get_capability(CapabilityType::Handles, index, 1)?;
    let CapabilityData::Handles(listed) = data else {
        return Err(other("the TPM did not list its NV indexes as handles"));
    };
    if !defines(&listed, more, handle)? {
        return Ok(None);
    }
    let object = ctx.execute_without_session(|c| c.tr_from_tpm_public(handle))?;
    Ok(Some(ctx.execute_with_nullauth_session(|c| {
        nv::read_full(c, NvAuth::NvIndex(object.into()), nv_handle)
    })?))
}

/// Whether the TPM's answer to `TPM2_GetCapability` (handles from `handle` on, `more`: it has
/// more to list) shows `handle` defined. An empty list that says there is more answers nothing:
/// refused, never taken as an absence.
fn defines(listed: &[TpmHandle], more: bool, handle: TpmHandle) -> Result<bool, TpmError> {
    if listed.is_empty() && more {
        return Err(other(
            "the TPM listed none of its NV indexes, yet said it has more: refused",
        ));
    }
    Ok(listed.contains(&handle))
}

fn srk(ctx: &mut Context) -> Result<KeyHandle, TpmError> {
    // noDA: see node_key_template.
    let attrs = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_sensitive_data_origin(true)
        .with_user_with_auth(true)
        .with_no_da(true)
        .with_restricted(true)
        .with_decrypt(true)
        .build()?;
    let public = PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::Ecc)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attrs)
        .with_ecc_parameters(
            PublicEccParametersBuilder::new_restricted_decryption_key(
                SymmetricDefinitionObject::AES_128_CFB,
                EccCurve::NistP256,
            )
            .build()?,
        )
        .with_ecc_unique_identifier(EccPoint::default())
        .build()?;
    Ok(ctx
        .execute_with_nullauth_session(|c| {
            c.create_primary(Hierarchy::Owner, public, None, None, None, None)
        })?
        .key_handle)
}

/// The node key's authorization value: none. Access to the TPM device is the boundary
/// (`docs/SECURITY-NOTES.md`).
const NODE_KEY_AUTH: Option<Auth> = None;

/// The node key: an ECDSA P-256 signing key, fixed to this TPM and its parent, made inside it, used
/// with an empty authorization value and no policy: no PCR binds it to what the machine booted
/// (`docs/SECURITY-NOTES.md` says why). Pinned by `the_node_key_template_is_pinned`.
fn node_key_template() -> Result<Public, TpmError> {
    // noDA: the key has no auth value, so dictionary-attack protection guards nothing. Without
    // it, every power loss after the key was used counts as a failed authorization, and a few
    // power cuts in a row put the TPM in lockout: the node can no longer use its key until
    // the lockout times out or is cleared with the lockout auth.
    let attrs = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_sensitive_data_origin(true)
        .with_user_with_auth(true)
        .with_no_da(true)
        .with_sign_encrypt(true)
        .build()?;
    Ok(PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::Ecc)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attrs)
        .with_ecc_parameters(
            PublicEccParametersBuilder::new()
                .with_ecc_scheme(EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha256)))
                .with_curve(EccCurve::NistP256)
                .with_is_signing_key(true)
                .with_restricted(false)
                .with_key_derivation_function_scheme(KeyDerivationFunctionScheme::Null)
                .build()?,
        )
        .with_ecc_unique_identifier(EccPoint::default())
        .build()?)
}

/// The attestation key: an ECDSA P-256 key that signs only structures the TPM makes itself
/// (restricted: quotes, certifications), fixed to this TPM and its parent, made inside it, with
/// no authorization value, noDA (as the node key) and no policy. Made under the storage root key,
/// so that it loads again without the endorsement hierarchy. The controller checks these
/// attributes at join (`torngat_attest::begin`). Pinned by `the_attestation_key_template_is_pinned`.
fn ak_template() -> Result<Public, TpmError> {
    let attrs = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_sensitive_data_origin(true)
        .with_user_with_auth(true)
        .with_no_da(true)
        .with_restricted(true)
        .with_sign_encrypt(true)
        .build()?;
    Ok(PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::Ecc)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(attrs)
        .with_ecc_parameters(
            PublicEccParametersBuilder::new()
                .with_symmetric(SymmetricDefinitionObject::Null)
                .with_ecc_scheme(EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha256)))
                .with_curve(EccCurve::NistP256)
                .with_is_signing_key(true)
                .with_restricted(true)
                .with_key_derivation_function_scheme(KeyDerivationFunctionScheme::Null)
                .build()?,
        )
        .with_ecc_unique_identifier(EccPoint::default())
        .build()?)
}

/// What a node sends to prove its boot ([`TpmKey::quote`]).
#[derive(Clone)]
pub struct BootQuote {
    /// Marshalled `TPMS_ATTEST` and `TPMT_SIGNATURE` of `TPM2_Quote`.
    pub quote: Vec<u8>,
    pub signature: Vec<u8>,
    /// PCR 7 and PCR 11 (SHA-256 bank), read with the quote.
    pub pcr7: [u8; 32],
    pub pcr11: [u8; 32],
    /// Marshalled `TPMT_PUBLIC` of the attestation key that signed it.
    pub ak_public: Vec<u8>,
}

impl std::fmt::Debug for BootQuote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BootQuote")
            .field("quote", &self.quote.len())
            .finish_non_exhaustive()
    }
}

/// The boot event log at `path`, for a proof: at most one byte more than the controller takes (so
/// that it can say the log is too large), empty when there is none (no TPM log, as in a virtual
/// machine without one) or it cannot be read.
pub fn read_event_log(path: &Path) -> Vec<u8> {
    use std::io::Read as _;
    let limit = torngat_attest::boot::MAX_LOG_BYTES as u64 + 1;
    let mut out = Vec::new();
    match std::fs::File::open(path).and_then(|f| f.take(limit).read_to_end(&mut out)) {
        Ok(_) => out,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "cannot read the boot event log");
            Vec::new()
        }
    }
}

/// PCR 7 and PCR 11 of the SHA-256 bank.
fn quoted_pcrs() -> Result<PcrSelectionList, TpmError> {
    Ok(PcrSelectionList::builder()
        .with_selection(HashingAlgorithm::Sha256, &[PcrSlot::Slot7, PcrSlot::Slot11])
        .build()?)
}

/// The TPM's PCR update counter, PCR 7 and PCR 11.
fn read_pcrs(ctx: &mut Context) -> Result<(u32, [u8; 32], [u8; 32]), TpmError> {
    let selection = quoted_pcrs()?;
    let (counter, _, digests) = ctx.execute_without_session(|c| c.pcr_read(selection))?;
    let to32 = |d: &Digest| <[u8; 32]>::try_from(d.value()).map_err(|_| other("PCR value size"));
    match digests.value() {
        [pcr7, pcr11] => Ok((counter, to32(pcr7)?, to32(pcr11)?)),
        _ => Err(other("the TPM did not read PCR 7 and PCR 11")),
    }
}

/// `TPM2_Quote` of PCR 7 and PCR 11 by `ak` over `nonce`, with the PCR values read around it:
/// done again (three times at most) if the PCRs changed meanwhile (the update counter moved).
fn quote_with(
    ctx: &mut Context,
    ak: KeyHandle,
    ak_public: &[u8],
    nonce: &[u8],
) -> Result<BootQuote, TpmError> {
    for _ in 0..3 {
        let (before, pcr7, pcr11) = read_pcrs(ctx)?;
        let selection = quoted_pcrs()?;
        let qualifying = Data::try_from(nonce.to_vec())?;
        let (attest, sig) = ctx.execute_with_session(Some(AuthSession::Password), |c| {
            c.quote(ak, qualifying, SignatureScheme::Null, selection)
        })?;
        let (after, _, _) = read_pcrs(ctx)?;
        if before == after {
            return Ok(BootQuote {
                quote: attest.marshall()?,
                signature: sig.marshall()?,
                pcr7,
                pcr11,
                ak_public: ak_public.to_vec(),
            });
        }
    }
    Err(other("the PCRs kept changing while they were quoted"))
}

fn pad32(b: &[u8]) -> Result<[u8; 32], TpmError> {
    if b.len() > 32 {
        return Err(other("coordinate too long"));
    }
    let mut out = [0u8; 32];
    out[32 - b.len()..].copy_from_slice(b);
    Ok(out)
}

struct Inner {
    ctx: Context,
    key: KeyHandle,
    /// The attestation key, once made or loaded, and its marshalled `TPMT_PUBLIC`.
    ak: Option<(KeyHandle, Vec<u8>)>,
}

impl Inner {
    /// Makes an attestation key under the storage root key and keeps it loaded (replacing one
    /// loaded before); its blob, to save.
    fn create_ak(&mut self) -> Result<Vec<u8>, TpmError> {
        self.flush_ak();
        let template = ak_template()?;
        let ctx = &mut self.ctx;
        let parent = srk(ctx)?;
        let made = (|| {
            let created = ctx.execute_with_nullauth_session(|c| {
                c.create(parent, template, None, None, None, None)
            })?;
            let blob = encode_blob(&created.out_public, &created.out_private)?;
            let public = created.out_public.marshall()?;
            let ak = ctx.execute_with_nullauth_session(|c| {
                c.load(parent, created.out_private, created.out_public)
            })?;
            Ok::<_, TpmError>((ak, public, blob))
        })();
        let flushed = ctx.flush_context(parent.into());
        let (ak, public, blob) = made?;
        flushed?;
        self.ak = Some((ak, public));
        Ok(blob)
    }

    /// Loads an attestation key blob made by [`Inner::create_ak`] (replacing one loaded before).
    fn load_ak(&mut self, blob: &[u8]) -> Result<(), TpmError> {
        let (public, private) = decode_blob(blob)?;
        let marshalled = public.marshall()?;
        self.flush_ak();
        let ctx = &mut self.ctx;
        let parent = srk(ctx)?;
        let ak = ctx.execute_with_nullauth_session(|c| c.load(parent, private, public));
        let flushed = ctx.flush_context(parent.into());
        let ak = ak?;
        flushed?;
        self.ak = Some((ak, marshalled));
        Ok(())
    }

    /// A TPM has few object slots: an attestation key no longer used leaves it.
    fn flush_ak(&mut self) {
        if let Some((ak, _)) = self.ak.take() {
            let _ = self.ctx.flush_context(ak.into());
        }
    }

    fn quote(&mut self, nonce: &[u8]) -> Result<BootQuote, TpmError> {
        let (ak, public) = self
            .ak
            .clone()
            .ok_or_else(|| other("no attestation key: join again to make one"))?;
        quote_with(&mut self.ctx, ak, &public, nonce)
    }
}

/// A loaded TPM node key. Cheap to clone; signing is serialized on one TPM context.
#[derive(Clone)]
pub struct TpmKey {
    inner: Arc<Mutex<Inner>>,
    tcti: String,
    public: Public,
    /// Uncompressed SEC1 point.
    point: Vec<u8>,
    /// Where the attestation key made at join is saved, if it is ([`TpmKey::with_ak_file`]).
    ak_file: Option<PathBuf>,
    /// A new key's blob, and where a join saves it ([`TpmKey::with_unsaved_blob`]). Boxed: rarely
    /// there, and the key stays small in [`crate::NodeKey`].
    unsaved: Option<Box<(PathBuf, Vec<u8>)>>,
    /// Where the boot event log is read from ([`crate::BOOT_EVENT_LOG`] unless set).
    event_log: PathBuf,
}

impl std::fmt::Debug for TpmKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TpmKey")
            .field("tcti", &self.tcti)
            .finish_non_exhaustive()
    }
}

/// Uncompressed SEC1 point of an ECC P-256 key, via the same parser the controller uses.
pub(crate) fn point_of(public: &Public) -> Result<Vec<u8>, TpmError> {
    let k = torngat_attest::wire::EccPublic::parse(&public.marshall()?).map_err(other)?;
    let mut p = vec![0x04];
    p.extend_from_slice(&k.x);
    p.extend_from_slice(&k.y);
    Ok(p)
}

fn encode_blob(public: &Public, private: &Private) -> Result<Vec<u8>, TpmError> {
    let pubb = public.marshall()?;
    let privb = private.value();
    let mut v = Vec::with_capacity(4 + pubb.len() + privb.len());
    for part in [pubb.as_slice(), privb] {
        v.extend_from_slice(&u16::try_from(part.len()).map_err(other)?.to_be_bytes());
        v.extend_from_slice(part);
    }
    Ok(v)
}

fn decode_blob(b: &[u8]) -> Result<(Public, Private), TpmError> {
    let bad = || TpmError::BadBlob;
    let take = |b: &[u8]| -> Result<(Vec<u8>, usize), TpmError> {
        let n = usize::from(u16::from_be_bytes([
            *b.first().ok_or_else(bad)?,
            *b.get(1).ok_or_else(bad)?,
        ]));
        Ok((b.get(2..2 + n).ok_or_else(bad)?.to_vec(), 2 + n))
    };
    let (pubb, n1) = take(b)?;
    let (privb, n2) = take(&b[n1..])?;
    if n1 + n2 != b.len() {
        return Err(bad());
    }
    Ok((
        Public::unmarshall(&pubb).map_err(|_| TpmError::BadBlob)?,
        Private::try_from(privb).map_err(|_| TpmError::BadBlob)?,
    ))
}

impl TpmKey {
    /// Creates a new node key in the TPM at `tcti`. Returns the key and its blob to save.
    pub fn create(tcti: &str) -> Result<(Self, Vec<u8>), TpmError> {
        let mut ctx = open(tcti)?;
        let parent = srk(&mut ctx)?;
        // The SRK handle is flushed on every path, whether or not the inner calls succeed.
        let inner = (|| {
            let template = node_key_template()?;
            let created = ctx.execute_with_nullauth_session(|c| {
                c.create(parent, template, NODE_KEY_AUTH, None, None, None)
            })?;
            let blob = encode_blob(&created.out_public, &created.out_private)?;
            let key = ctx.execute_with_nullauth_session(|c| {
                c.load(parent, created.out_private, created.out_public.clone())
            })?;
            Ok::<_, TpmError>((key, blob, created.out_public))
        })();
        let flushed = ctx.flush_context(parent.into());
        let (key, blob, public) = inner?;
        flushed?;
        Ok((Self::wrap(ctx, key, tcti, public)?, blob))
    }

    /// Loads a key blob made by [`TpmKey::create`] on this TPM.
    pub fn load(tcti: &str, blob: &[u8]) -> Result<Self, TpmError> {
        let (public, private) = decode_blob(blob)?;
        let mut ctx = open(tcti)?;
        let parent = srk(&mut ctx)?;
        let key = ctx.execute_with_nullauth_session(|c| c.load(parent, private, public.clone()));
        let flushed = ctx.flush_context(parent.into());
        let key = key?;
        flushed?;
        Self::wrap(ctx, key, tcti, public)
    }

    fn wrap(ctx: Context, key: KeyHandle, tcti: &str, public: Public) -> Result<Self, TpmError> {
        Ok(Self {
            point: point_of(&public)?,
            inner: Arc::new(Mutex::new(Inner { ctx, key, ak: None })),
            tcti: tcti.to_owned(),
            public,
            ak_file: None,
            unsaved: None,
            event_log: PathBuf::from(crate::BOOT_EVENT_LOG),
        })
    }

    /// Saves the attestation key a join makes to `path` (the node key's protections: mode 0600,
    /// replaced whole), before the join's answer is sent: a join whose answer is lost and that is
    /// resumed keeps the key the controller recorded.
    pub fn with_ak_file(mut self, path: PathBuf) -> Self {
        self.ak_file = Some(path);
        self
    }

    pub(crate) fn ak_file(&self) -> Option<&Path> {
        self.ak_file.as_deref()
    }

    /// A key [`TpmKey::create`] has just made, whose `blob` is not saved yet: a join saves it to
    /// `path` (as [`TpmKey::with_ak_file`]) only once the controller has accepted to begin it
    /// (`BeginTpmJoin`, which checks the root disk), and before it asks to enroll it
    /// (`FinishTpmJoin`). A join that stops before leaves no file.
    pub fn with_unsaved_blob(mut self, path: PathBuf, blob: Vec<u8>) -> Self {
        self.unsaved = Some(Box::new((path, blob)));
        self
    }

    pub(crate) fn unsaved_blob(&self) -> Option<(&Path, &[u8])> {
        self.unsaved
            .as_deref()
            .map(|(p, b)| (p.as_path(), b.as_slice()))
    }

    /// Reads the boot event log from `path` rather than [`crate::BOOT_EVENT_LOG`].
    pub fn with_event_log(mut self, path: PathBuf) -> Self {
        self.event_log = path;
        self
    }

    pub fn event_log(&self) -> &Path {
        &self.event_log
    }

    /// Loads the attestation key saved at join (its blob).
    pub fn load_ak(&self, blob: &[u8]) -> Result<(), TpmError> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .load_ak(blob)
    }

    /// Quotes PCR 7 and PCR 11 with the attestation key over `nonce` (the boot event log is the
    /// caller's to read: [`read_event_log`]).
    pub fn quote(&self, nonce: &[u8]) -> Result<BootQuote, TpmError> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .quote(nonce)
    }

    /// The key's public part as the TPM describes it (marshalled `TPMT_PUBLIC`).
    pub fn public_marshalled(&self) -> Result<Vec<u8>, TpmError> {
        Ok(self.public.marshall()?)
    }

    /// Signs SHA-256(`msg`); returns a DER ECDSA signature.
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, TpmError> {
        use sha2::Digest as _;
        let digest = Digest::try_from(sha2::Sha256::digest(msg).to_vec())?;
        let ticket = HashcheckTicket::try_from(TPMT_TK_HASHCHECK {
            tag: TPM2_ST_HASHCHECK,
            hierarchy: TPM2_RH_NULL,
            digest: Default::default(),
        })?;
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let key = g.key;
        let sig = g.ctx.execute_with_nullauth_session(|c| {
            c.sign(key, digest, SignatureScheme::Null, ticket)
        })?;
        let Signature::EcDsa(s) = sig else {
            return Err(other("unexpected signature type"));
        };
        let sig = p256::ecdsa::Signature::from_scalars(
            pad32(s.signature_r().value())?,
            pad32(s.signature_s().value())?,
        )
        .map_err(other)?;
        Ok(sig.to_der().as_bytes().to_vec())
    }

    /// A CSR (DER) for this key.
    pub fn csr(&self) -> Result<Vec<u8>, TpmError> {
        csr_of(self)
    }

    /// Attests this key for a join: reads the EK certificate, makes a new attestation key (kept
    /// loaded in this key's TPM context, replacing any other) and loads the EK.
    pub fn attest(&self) -> Result<Attestation, TpmError> {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let ek_cert =
            attest_ek_certificate(&mut g.ctx).map_err(|e| TpmError::EkCertificate(Box::new(e)))?;
        let ak_blob = g.create_ak()?;
        let ak_public =
            g.ak.as_ref()
                .map(|(_, p)| p.clone())
                .ok_or_else(|| other("no attestation key"))?;
        let ek = ek::create_ek_object(&mut g.ctx, AsymmetricAlgorithm::Rsa, None)?;
        Ok(Attestation {
            key: self.clone(),
            ek,
            ek_cert,
            ak_public,
            ak_blob,
        })
    }

    /// Makes a new attestation key as [`TpmKey::attest`] does (kept loaded in this key's TPM
    /// context, replacing any other), without the endorsement key: for a TPM that has no
    /// endorsement certificate, whose key `torngatd init` and `restore` take on the operator's
    /// word. Its marshalled `TPMT_PUBLIC` and its blob, to keep beside the node key's.
    pub fn make_ak(&self) -> Result<(Vec<u8>, Vec<u8>), TpmError> {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let blob = g.create_ak()?;
        let public =
            g.ak.as_ref()
                .map(|(_, p)| p.clone())
                .ok_or_else(|| other("no attestation key"))?;
        Ok((public, blob))
    }
}

/// An attestation in progress: the EK stays loaded until it is dropped (the attestation key stays
/// loaded in the key's TPM context after it).
pub struct Attestation {
    key: TpmKey,
    ek: KeyHandle,
    pub ek_cert: Vec<u8>,
    /// Marshalled `TPMT_PUBLIC` of the attestation key.
    pub ak_public: Vec<u8>,
    /// The attestation key's blob, to keep beside the node key's.
    pub ak_blob: Vec<u8>,
}

impl std::fmt::Debug for Attestation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Attestation")
    }
}

/// The node's answer to a challenge.
#[derive(Debug)]
pub struct Answer {
    pub activated_secret: Vec<u8>,
    /// Marshalled `TPMS_ATTEST` and `TPMT_SIGNATURE` of the AK certifying the node key.
    pub certify_attest: Vec<u8>,
    pub certify_signature: Vec<u8>,
    /// The AK's quote of the boot over the same nonce, or why the TPM could not make one.
    pub boot: Result<BootQuote, String>,
}

impl Attestation {
    /// Activates the controller's credential and certifies the node key over `nonce`.
    pub fn answer(
        &self,
        id_object: &[u8],
        encrypted_secret: &[u8],
        nonce: &[u8],
    ) -> Result<Answer, TpmError> {
        let mut g = self
            .key
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let key = g.key;
        let (ak, _) = g.ak.clone().ok_or_else(|| other("no attestation key"))?;
        let ctx = &mut g.ctx;

        // Sessions are always flushed, whatever fails: a TPM has few session slots.
        let mut sessions = Vec::new();
        let secret = activate(ctx, &mut sessions, ak, self.ek, id_object, encrypted_secret);
        ctx.clear_sessions();
        for sess in sessions {
            let _ = ctx.flush_context(SessionHandle::from(sess).into());
        }
        let secret = secret?;

        let (attest, sig) = ctx.execute_with_sessions(
            (
                Some(tss_esapi::interface_types::session_handles::AuthSession::Password),
                Some(tss_esapi::interface_types::session_handles::AuthSession::Password),
                None,
            ),
            |c| {
                c.certify(
                    ObjectHandle::from(key),
                    ak,
                    Data::try_from(nonce.to_vec())?,
                    SignatureScheme::Null,
                )
            },
        )?;
        let boot = g
            .quote(nonce)
            .inspect_err(|e| tracing::warn!(error = %e, "cannot quote the boot for the join"))
            .map_err(|e| e.to_string());
        Ok(Answer {
            activated_secret: secret.value().to_vec(),
            certify_attest: attest.marshall()?,
            certify_signature: sig.marshall()?,
            boot,
        })
    }
}

/// TPM2_ActivateCredential: the AK needs a plain HMAC session, the EK a policy session satisfied
/// by PolicySecret on the endorsement hierarchy (its default policy). Started sessions are pushed
/// to `sessions` for the caller to flush.
fn activate(
    ctx: &mut Context,
    sessions: &mut Vec<tss_esapi::interface_types::session_handles::AuthSession>,
    ak: KeyHandle,
    ek: KeyHandle,
    id_object: &[u8],
    encrypted_secret: &[u8],
) -> Result<Digest, TpmError> {
    let (attrs, mask) = SessionAttributesBuilder::new().build();
    let mut start = |ctx: &mut Context, kind| -> Result<_, TpmError> {
        let sess = ctx
            .start_auth_session(
                None,
                None,
                None,
                kind,
                SymmetricDefinition::AES_128_CFB,
                HashingAlgorithm::Sha256,
            )?
            .ok_or_else(|| other("no session"))?;
        sessions.push(sess);
        ctx.tr_sess_set_attributes(sess, attrs, mask)?;
        Ok(sess)
    };
    let hmac = start(ctx, SessionType::Hmac)?;
    let policy = start(ctx, SessionType::Policy)?;
    ctx.execute_with_session(Some(hmac), |c| {
        c.policy_secret(
            PolicySession::try_from(policy)?,
            AuthHandle::Endorsement,
            Default::default(),
            Default::default(),
            Default::default(),
            None,
        )
    })?;
    ctx.set_sessions((Some(hmac), Some(policy), None));
    Ok(ctx.activate_credential(
        ak,
        ek,
        IdObject::try_from(id_object.to_vec())?,
        EncryptedSecret::try_from(encrypted_secret.to_vec())?,
    )?)
}

impl Drop for Attestation {
    fn drop(&mut self) {
        let mut g = self
            .key
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let _ = g.ctx.flush_context(self.ek.into());
    }
}

impl rcgen::PublicKeyData for TpmKey {
    fn der_bytes(&self) -> &[u8] {
        &self.point
    }
    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

impl rcgen::SigningKey for TpmKey {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        TpmKey::sign(self, msg).map_err(|_| rcgen::Error::RemoteKeyError)
    }
}

/// What signs with the node key: the TPM in this process, or a helper process holding it. Its
/// public key is the TPM key's.
pub trait Sign: rcgen::PublicKeyData + Send + Sync + std::fmt::Debug {
    /// Signs SHA-256(`msg`); returns a DER ECDSA signature.
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, TpmError>;
}

impl Sign for TpmKey {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, TpmError> {
        TpmKey::sign(self, msg)
    }
}

/// The key as a rustls signing key: for client authentication (the node's control connection),
/// and for a member's peer certificate, as client and as server (`torngat_pki::PeerCert`). It
/// signs in the TPM; the private key never leaves it.
#[derive(Debug)]
pub struct TlsKey(pub Arc<dyn Sign>);

impl rustls::sign::SigningKey for TlsKey {
    fn choose_scheme(
        &self,
        offered: &[rustls::SignatureScheme],
    ) -> Option<Box<dyn rustls::sign::Signer>> {
        offered
            .contains(&rustls::SignatureScheme::ECDSA_NISTP256_SHA256)
            .then(|| Box::new(TlsSigner(self.0.clone())) as Box<dyn rustls::sign::Signer>)
    }

    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        rustls::SignatureAlgorithm::ECDSA
    }

    /// So that a certificate can be checked against the key before it is presented.
    fn public_key(&self) -> Option<rustls::pki_types::SubjectPublicKeyInfoDer<'_>> {
        Some(self.0.subject_public_key_info().into())
    }
}

#[derive(Debug)]
struct TlsSigner(Arc<dyn Sign>);

impl rustls::sign::Signer for TlsSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        self.0
            .sign(message)
            .map_err(|e| rustls::Error::General(e.to_string()))
    }

    fn scheme(&self) -> rustls::SignatureScheme {
        rustls::SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;

    /// The TPM's answer whether it defines an NV index: listed, it does; a list without it, it
    /// does not; an empty list that says there is more refuses, never an absence.
    #[test]
    fn an_empty_answer_with_more_to_come_is_not_an_absence() {
        let at = |i: u32| TpmHandle::NvIndex(NvIndexTpmHandle::new(i).unwrap());
        let ek = at(EK_CERT_RSA_2048);
        assert!(defines(&[ek], false, ek).unwrap());
        assert!(defines(&[ek], true, ek).unwrap());
        assert!(!defines(&[at(EK_CERT_RSA_2048 + 1)], true, ek).unwrap());
        assert!(!defines(&[], false, ek).unwrap());
        assert!(defines(&[], true, ek).is_err());
    }

    /// The node key's settings are a security decision (`docs/SECURITY-NOTES.md`, node identity):
    /// signing only, fixed to the TPM and to its parent, made inside it, usable with its (empty)
    /// authorization value and not counted for dictionary attacks, no policy (so no PCR binding),
    /// ECDSA P-256 with SHA-256. Changing one must be deliberate: this test says so.
    #[test]
    fn the_node_key_template_is_pinned() {
        let Public::Ecc {
            object_attributes: a,
            name_hashing_algorithm,
            auth_policy,
            parameters,
            unique,
        } = node_key_template().unwrap()
        else {
            panic!("the node key is not an ECC key");
        };
        // Exactly these attributes: fixedTPM 1, fixedParent 4, sensitiveDataOrigin 5,
        // userWithAuth 6, noDA 10, sign 18; none else (no adminWithPolicy, restricted, decrypt,
        // stClear, encryptedDuplication).
        let bits = |b: &[u32]| b.iter().map(|i| 1u32 << i).sum::<u32>();
        assert_eq!(u32::from(a), bits(&[1, 4, 5, 6, 10, 18]));
        assert!(auth_policy.value().is_empty(), "the node key has a policy");
        assert_eq!(
            NODE_KEY_AUTH, None,
            "the node key has an authorization value"
        );
        assert_eq!(name_hashing_algorithm, HashingAlgorithm::Sha256);
        assert_eq!(
            parameters,
            tss_esapi::structures::PublicEccParameters::new(
                SymmetricDefinitionObject::Null,
                EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha256)),
                EccCurve::NistP256,
                KeyDerivationFunctionScheme::Null,
            )
        );
        assert_eq!(unique, EccPoint::default());
    }

    /// The attestation key's settings are a security decision (`docs/SECURITY-NOTES.md`, boot
    /// attestation): restricted signing only (it signs only what the TPM makes: quotes,
    /// certifications), fixed to the TPM and its parent, made inside it, no authorization value,
    /// noDA, no policy, ECDSA P-256 with SHA-256. Changing one must be deliberate.
    #[test]
    fn the_attestation_key_template_is_pinned() {
        let Public::Ecc {
            object_attributes: a,
            name_hashing_algorithm,
            auth_policy,
            parameters,
            unique,
        } = ak_template().unwrap()
        else {
            panic!("the attestation key is not an ECC key");
        };
        // fixedTPM 1, fixedParent 4, sensitiveDataOrigin 5, userWithAuth 6, noDA 10,
        // restricted 16, sign 18; none else (no decrypt, adminWithPolicy, stClear).
        let bits = |b: &[u32]| b.iter().map(|i| 1u32 << i).sum::<u32>();
        assert_eq!(u32::from(a), bits(&[1, 4, 5, 6, 10, 16, 18]));
        assert!(
            auth_policy.value().is_empty(),
            "the attestation key has a policy"
        );
        assert_eq!(name_hashing_algorithm, HashingAlgorithm::Sha256);
        assert_eq!(
            parameters,
            tss_esapi::structures::PublicEccParameters::new(
                SymmetricDefinitionObject::Null,
                EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha256)),
                EccCurve::NistP256,
                KeyDerivationFunctionScheme::Null,
            )
        );
        assert_eq!(unique, EccPoint::default());
        // And the controller takes it as an attestation key.
        let public = ak_template().unwrap().marshall().unwrap();
        let parsed = torngat_attest::wire::EccPublic::parse(&public).unwrap();
        use torngat_attest::wire::attr;
        assert!(parsed.has(
            attr::RESTRICTED
                | attr::SIGN
                | attr::FIXED_TPM
                | attr::FIXED_PARENT
                | attr::SENSITIVE_DATA_ORIGIN
        ));
    }
}
