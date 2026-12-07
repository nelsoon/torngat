//! Joining a cluster: from a join token to a node certificate.
//!
//! 1. Parse the token: id, secret and the pin (SHA-256) of the cluster CA.
//! 2. Open a TLS connection to the controller's join endpoint and accept it only if the chain
//!    contains a CA matching the pin **and** the controller certificate verifies against that CA
//!    for `controller.torngat`. Nothing is sent on this connection; it only discovers the CA.
//! 3. Call `Join` over a normally verified TLS connection (trusting that CA alone) with the token
//!    and a CSR for a fresh key. The secret therefore only ever goes to the pinned cluster.
//!
//! [`renew_with_token`]: a node already enrolled, whose certificate may have expired, calls
//! `RenewWithToken` on the same endpoint, trusting the CA it already has.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tonic::transport::Channel;
use torngat_api::Name;
use torngat_pki::{CONTROLLER_NAME, CaHash, JoinToken, RenewalToken};
use torngat_proto::API_VERSION;
use torngat_proto::v1::join_client::JoinClient;
use torngat_proto::v1::{JoinRequest, RenewWithTokenRequest, ResumeJoinRequest};

use crate::blocking;
use crate::inventory::DiskProtection;
#[cfg(feature = "tpm")]
use torngat_proto::v1::{BootQuote, RootDisk, TpmJoinAnswer, TpmJoinRequest};

const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, thiserror::Error)]
pub enum JoinError {
    #[error("malformed join token")]
    BadToken,
    #[error("cannot reach the controller: {0}")]
    Connect(String),
    #[error("the controller's CA does not match the join token")]
    CaMismatch,
    #[error("join refused: {0}")]
    Refused(String),
    /// The controller refused to begin the join, with a failed precondition, of a node whose root
    /// file system is not sealed ([`DiskProtection`]): the join does not go on, and nothing
    /// was enrolled. The controller's refusal carries no marker besides that code (and its message,
    /// which is text for the operator), so this is the code together with the node's own state.
    #[error("join refused: {0}")]
    RootDiskRefused(String),
    #[error("controller returned an unusable certificate")]
    BadCertificate,
    #[error("the controller's certificate cannot be used: {0}")]
    Unusable(String),
    #[error("key: {0}")]
    Key(String),
    #[error("{0}")]
    Tpm(String),
}

/// Credentials obtained by joining (the key stays where it was).
pub struct Enrolled {
    pub ca_pem: String,
    /// Node certificate followed by the CA.
    pub cert_chain_pem: String,
}

impl std::fmt::Debug for Enrolled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Enrolled(<redacted>)")
    }
}

/// Accepts a server only if its chain holds the pinned CA and verifies against it. Remembers the
/// CA it found.
#[derive(Debug)]
struct PinnedCa {
    pin: CaHash,
    provider: Arc<rustls::crypto::CryptoProvider>,
    found: Mutex<Option<CertificateDer<'static>>>,
    /// Set when the presented chain held no CA matching the pin.
    mismatch: AtomicBool,
}

impl ServerCertVerifier for PinnedCa {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let ca = intermediates
            .iter()
            .find(|c| self.pin.matches(c.as_ref()))
            .ok_or_else(|| {
                self.mismatch.store(true, Ordering::SeqCst);
                rustls::Error::General("CA pin mismatch".into())
            })?;
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(ca.clone().into_owned())
            .map_err(|_| rustls::Error::General("pinned CA is unusable".into()))?;
        let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            self.provider.clone(),
        )
        .build()
        .map_err(|e| rustls::Error::General(e.to_string()))?;
        let ok = inner.verify_server_cert(end_entity, &[], server_name, ocsp, now)?;
        *self.found.lock().unwrap_or_else(PoisonError::into_inner) = Some(ca.clone().into_owned());
        Ok(ok)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Finds the cluster CA behind `addr` (`host:port` of the join endpoint), checked against `pin`.
pub async fn discover_ca(addr: &str, pin: CaHash) -> Result<CertificateDer<'static>, JoinError> {
    let provider = torngat_pki::tls::provider();
    let verifier = Arc::new(PinnedCa {
        pin,
        provider: provider.clone(),
        found: Mutex::new(None),
        mismatch: AtomicBool::new(false),
    });
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| JoinError::Connect(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    let name = ServerName::try_from(CONTROLLER_NAME).map_err(|_| JoinError::BadCertificate)?;
    let handshake = async {
        let tcp = crate::dial(addr).await?;
        tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await
    };
    let res = tokio::time::timeout(TIMEOUT, handshake)
        .await
        .map_err(|_| JoinError::Connect("timed out".into()))?;
    let found = verifier
        .found
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take();
    if verifier.mismatch.load(Ordering::SeqCst) {
        return Err(JoinError::CaMismatch);
    }
    match (res, found) {
        (Ok(_), Some(ca)) => Ok(ca),
        (Err(e), _) => Err(JoinError::Connect(e.to_string())),
        (Ok(_), None) => Err(JoinError::CaMismatch),
    }
}

/// A verified channel to the join endpoint, trusting only the pinned CA.
async fn join_channel(addr: &str, pin: CaHash) -> Result<(JoinClient<Channel>, String), JoinError> {
    let ca_der = discover_ca(addr, pin).await?;
    let ca_pem = pem::encode(&pem::Pem::new("CERTIFICATE", ca_der.to_vec()));
    Ok((channel_trusting(addr, ca_pem.as_bytes()).await?, ca_pem))
}

/// A channel to the join endpoint at `addr`, trusting only the CA certificate(s) in `ca_pem`. TLS
/// is done here, with the workspace's provider (`torngat_pki::tls`), as tonic's own TLS did it
/// (ALPN `h2` required, certificates that do not parse left out), so tonic sees plain HTTP/2.
async fn channel_trusting(addr: &str, ca_pem: &[u8]) -> Result<JoinClient<Channel>, JoinError> {
    let tls = trusting(ca_pem)?;
    let addr = addr.to_owned();
    let connector = tower::service_fn(move |_: tonic::codegen::http::Uri| {
        let (tls, addr) = (tls.clone(), addr.clone());
        async move {
            let tcp = crate::dial(&addr).await?;
            let name = ServerName::try_from(CONTROLLER_NAME).map_err(std::io::Error::other)?;
            let stream = tls.connect(name, tcp).await?;
            if stream.get_ref().1.alpn_protocol() != Some(b"h2") {
                return Err(std::io::Error::other("HTTP/2 was not negotiated"));
            }
            Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(stream))
        }
    });
    let channel = tonic::transport::Endpoint::from_static("http://join.invalid")
        .connect_timeout(TIMEOUT)
        .timeout(TIMEOUT)
        .connect_with_connector(connector)
        .await
        .map_err(|e| JoinError::Connect(e.to_string()))?;
    Ok(JoinClient::new(channel))
}

/// TLS to the join endpoint, trusting only the CA certificate(s) in `ca_pem`, for
/// [`CONTROLLER_NAME`], with ALPN `h2`.
fn trusting(ca_pem: &[u8]) -> Result<tokio_rustls::TlsConnector, JoinError> {
    use rustls::pki_types::pem::PemObject;
    let certs = CertificateDer::pem_slice_iter(ca_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| JoinError::Connect(format!("CA certificate: {e}")))?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add_parsable_certificates(certs);
    let mut config = rustls::ClientConfig::builder_with_provider(torngat_pki::tls::provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| JoinError::Connect(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
}

fn refused(s: tonic::Status) -> JoinError {
    JoinError::Refused(s.message().to_owned())
}

/// The returned certificate must be for the key in our CSR.
fn check_chain(chain_pem: &str, csr: &[u8]) -> Result<(), JoinError> {
    let leaf = pem::parse_many(chain_pem)
        .ok()
        .and_then(|v| v.into_iter().next())
        .ok_or(JoinError::BadCertificate)?;
    let spki = torngat_pki::spki_sha256(leaf.contents()).map_err(|_| JoinError::BadCertificate)?;
    let ours = torngat_pki::ca::csr_spki_sha256(csr).map_err(|e| JoinError::Key(e.to_string()))?;
    if torngat_pki::digest_eq(&spki, &ours) {
        Ok(())
    } else {
        Err(JoinError::BadCertificate)
    }
}

/// Joins the cluster whose join endpoint is `addr` (`host:port`), as `node`, with `key`.
///
/// Persist the key before calling. If an earlier call may have gone through but its answer was
/// lost, pass `resume: true`: the node first asks for a fresh certificate for its enrolled key
/// (no token needed shortly after enrolling), and only enrolls if there is none.
///
/// File keys enroll with `Join`; TPM keys prove themselves with `BeginTpmJoin`/`FinishTpmJoin`,
/// and say how the host's root file system is protected (`root`, from
/// [`crate::inventory::disk_protection`]): while the cluster requires TPMs, the controller refuses
/// one that is not sealed.
pub async fn join(
    addr: &str,
    token: &str,
    node: &Name,
    key: &crate::NodeKey,
    resume: bool,
    root: DiskProtection,
) -> Result<Enrolled, JoinError> {
    // Only a TPM join says it: the controller refuses file keys while it requires TPMs.
    #[cfg(not(feature = "tpm"))]
    let _ = root;
    let (token, pin) = JoinToken::parse(token).map_err(|_| JoinError::BadToken)?;
    let (mut client, ca_pem) = join_channel(addr, pin).await?;
    let csr = blocking(|| key.csr()).map_err(JoinError::Key)?;
    let done = |chain: String| -> Result<Enrolled, JoinError> {
        check_chain(&chain, &csr)?;
        Ok(Enrolled {
            ca_pem: ca_pem.clone(),
            cert_chain_pem: chain,
        })
    };

    if resume {
        match client
            .resume_join(ResumeJoinRequest {
                api_version: API_VERSION.into(),
                node_name: node.to_string(),
                csr_der: csr.clone(),
            })
            .await
        {
            Ok(r) => return done(r.into_inner().cert_chain_pem),
            // Nothing to resume (or a controller without ResumeJoin): enroll normally.
            Err(s) if matches!(s.code(), tonic::Code::NotFound | tonic::Code::Unimplemented) => {}
            Err(s) => return Err(refused(s)),
        }
    }

    let chain = match key {
        crate::NodeKey::File(_) => {
            client
                .join(JoinRequest {
                    api_version: API_VERSION.into(),
                    token_id: token.id().into(),
                    token_secret: token.secret().to_vec(),
                    node_name: node.to_string(),
                    csr_der: csr.clone(),
                })
                .await
                .map_err(refused)?
                .into_inner()
                .cert_chain_pem
        }
        #[cfg(feature = "tpm")]
        crate::NodeKey::Tpm(k) => tpm_join(&mut client, &token, node, k, &csr, root).await?,
        // Joining attests the key with the TPM itself: done with a key loaded here (`join` runs
        // no other programs), never through the helper of `run`.
        #[cfg(feature = "tpm")]
        crate::NodeKey::TpmHelper(_) => {
            return Err(JoinError::Tpm(
                "a join needs the TPM in this process".into(),
            ));
        }
    };
    done(chain)
}

/// A renewed certificate, checked and kept.
#[derive(Debug)]
pub struct Renewed {
    /// When it expires.
    pub not_after: time::OffsetDateTime,
    /// False if the certificate file already held one that expires as late or later, which is
    /// kept ([`crate::replace_certificate_apart`]).
    pub written: bool,
}

/// Asks the controller whose join endpoint is `addr` (`host:port`) for a new certificate with a
/// renewal token made for this node, also when its certificate (`cfg.cert_pem`) has expired: the
/// endpoint needs no client certificate. Trusts only the node's CA (`cfg.ca_pem`). The answer is
/// used only if the agent would use it ([`crate::usable`]: this node's key and name, signed by its
/// CA, valid now, expiring later than the current one, which may have expired), and is written to
/// `cfg.cert_path` ([`crate::replace_certificate_apart`]). A running agent takes it from there at its
/// next connection.
pub async fn renew_with_token(
    addr: &str,
    cfg: &crate::AgentConfig,
    token: &RenewalToken,
) -> Result<Renewed, JoinError> {
    let path = cfg
        .cert_path
        .as_ref()
        .ok_or_else(|| JoinError::Key("no certificate file to write".into()))?;
    let mut client = channel_trusting(addr, &cfg.ca_pem).await?;
    // Slow for a TPM key.
    let csr = blocking(|| cfg.key.csr()).map_err(JoinError::Key)?;
    let chain = client
        .renew_with_token(RenewWithTokenRequest {
            api_version: API_VERSION.into(),
            token: token.encode().to_string(),
            csr_der: csr,
        })
        .await
        .map_err(refused)?
        .into_inner()
        .cert_chain_pem;
    crate::usable(
        cfg,
        &cfg.cert_pem,
        chain.as_bytes(),
        time::OffsetDateTime::now_utc(),
    )
    .map_err(JoinError::Unusable)?;
    let not_after = crate::validity_of(chain.as_bytes())
        .ok_or(JoinError::BadCertificate)?
        .not_after;
    // Another process than the running agent: a temp file of its own.
    let written = crate::replace_certificate_apart(path, chain.as_bytes())
        .map_err(|e| JoinError::Unusable(format!("{}: {e}", path.display())))?;
    Ok(Renewed { not_after, written })
}

/// How a TPM join states the host's root file system.
#[cfg(feature = "tpm")]
fn root_disk(d: DiskProtection) -> RootDisk {
    match d {
        DiskProtection::NoMarker => RootDisk::NoMarker,
        DiskProtection::Provisional => RootDisk::Provisional,
        DiskProtection::Unprotected => RootDisk::Unprotected,
    }
}

#[cfg(feature = "tpm")]
async fn tpm_join(
    client: &mut JoinClient<Channel>,
    token: &JoinToken,
    node: &Name,
    key: &crate::tpm::TpmKey,
    csr: &[u8],
    root: DiskProtection,
) -> Result<String, JoinError> {
    let tpm = |e: crate::tpm::TpmError| JoinError::Tpm(e.to_string());
    let (att, node_key_public) =
        blocking(|| Ok::<_, crate::tpm::TpmError>((key.attest()?, key.public_marshalled()?)))
            .map_err(tpm)?;
    let ch = client
        .begin_tpm_join(TpmJoinRequest {
            api_version: API_VERSION.into(),
            token_id: token.id().into(),
            token_secret: token.secret().to_vec(),
            node_name: node.to_string(),
            csr_der: csr.to_vec(),
            ek_cert_der: att.ek_cert.clone(),
            ak_public: att.ak_public.clone(),
            node_key_public,
            root_disk: root_disk(root) as i32,
        })
        .await;
    let ch = match ch {
        Ok(c) => c.into_inner(),
        Err(s) => {
            blocking(|| drop(att)); // flushing the EK talks to the TPM
            return Err(
                if s.code() == tonic::Code::FailedPrecondition && root != DiskProtection::NoMarker {
                    JoinError::RootDiskRefused(s.message().to_owned())
                } else {
                    refused(s)
                },
            );
        }
    };
    let att_blob = att.ak_blob.clone();
    let ans = blocking(|| {
        let ans = att.answer(&ch.id_object, &ch.encrypted_secret, &ch.nonce);
        drop(att); // flushes the EK from the TPM; the AK stays loaded with the node key
        ans
    })
    .map_err(tpm)?;
    // The boot proof, by the attestation key over the challenge's nonce: the controller records
    // that key, so it is saved first (a resumed join keeps it). Without a quote, nothing is sent
    // and the key is not kept: the controller records none.
    let (boot, not_quoted) = match ans.boot {
        Ok(q) => {
            if let Some(path) = key.ak_file() {
                crate::replace_private(path, &att_blob)
                    .map_err(|e| JoinError::Key(format!("{}: {e}", path.display())))?;
            }
            let quote = BootQuote {
                quote: q.quote,
                signature: q.signature,
                pcr7: q.pcr7.to_vec(),
                pcr11: q.pcr11.to_vec(),
                event_log: blocking(|| crate::tpm::read_event_log(key.event_log())),
                ak_public: Vec::new(),
            };
            (Some(quote), None)
        }
        Err(e) => (None, Some(e)),
    };
    Ok(client
        .finish_tpm_join(TpmJoinAnswer {
            challenge_id: ch.challenge_id,
            activated_secret: ans.activated_secret,
            certify_attest: ans.certify_attest,
            certify_signature: ans.certify_signature,
            boot,
        })
        .await
        // A refusal says what this node could not do itself: the controller only sees no proof.
        .map_err(|s| match &not_quoted {
            Some(e) => JoinError::Refused(format!(
                "{} (this node could not quote its boot: {e})",
                s.message()
            )),
            None => refused(s),
        })?
        .into_inner()
        .cert_chain_pem)
}
