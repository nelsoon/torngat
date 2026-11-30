//! The controller's own certificates, which it signs itself (it holds the CA).
//!
//! - Its server certificate (`pki/controller.pem`, for `pki/controller.key`): renewed for the same
//!   key once two thirds of its lifetime have passed, or once it has expired: when `run` starts,
//!   and then every [`CHECK_EVERY`] while it serves. The endpoints present the new one from their
//!   next handshake on.
//! - Its node's certificate (`identity/node.pem`): if it has expired, `run` re-signs it for the key
//!   the node is enrolled with before the node's agent starts.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use time::OffsetDateTime;
use torngat_pki::{Ca, LEAF_LIFETIME, Validity, renew_due};
use zeroize::Zeroizing;

use crate::{Res, replace_private};

/// How often a running controller checks whether its certificate is due for renewal.
pub(crate) const CHECK_EVERY: Duration = Duration::from_secs(3600);

/// The controller's server certificate chain (PEM) and its key (PEM).
pub(crate) struct ControllerCert {
    pub chain_pem: Vec<u8>,
    pub key_pem: Zeroizing<String>,
}

impl ControllerCert {
    fn validity(&self) -> Res<Validity> {
        let leaf = torngat_pki::pem_certs(&self.chain_pem)?
            .into_iter()
            .next()
            .ok_or("controller.pem: no certificate")?;
        Ok(Validity::of(&leaf)?)
    }

    /// Reads it from `pki` and renews it first if it is due.
    pub fn load(pki: &Path, ca: &Ca, now: OffsetDateTime) -> Res<Self> {
        let read = |n: &str| {
            std::fs::read(pki.join(n)).map_err(|e| format!("{}: {e}", pki.join(n).display()))
        };
        let mut cert = Self {
            chain_pem: read("controller.pem")?,
            key_pem: Zeroizing::new(String::from_utf8(read("controller.key")?)?),
        };
        cert.renew_if_due(pki, ca, now)?;
        Ok(cert)
    }

    /// Renews it for the same key if it is due at `now`, and writes it to `pki`. Whether it did.
    pub fn renew_if_due(&mut self, pki: &Path, ca: &Ca, now: OffsetDateTime) -> Res<bool> {
        if !renew_due(&self.validity()?, now) {
            return Ok(false);
        }
        let issued =
            ca.reissue_controller(&self.key_pem, Validity::starting(now, LEAF_LIFETIME))?;
        replace_private(&pki.join("controller.pem"), issued.chain_pem.as_bytes())?;
        self.chain_pem = issued.chain_pem.into_bytes();
        tracing::info!(not_after = %issued.not_after, "controller certificate renewed");
        Ok(true)
    }
}

/// Keeps `cert` renewed, and `slot` presenting it, forever.
pub(crate) async fn keep_renewed(
    pki: std::path::PathBuf,
    ca: Arc<Ca>,
    mut cert: ControllerCert,
    slot: Arc<torngat_controller::CertSlot>,
) {
    loop {
        tokio::time::sleep(CHECK_EVERY).await;
        let renewed = cert
            .renew_if_due(&pki, &ca, OffsetDateTime::now_utc())
            .and_then(|renewed| {
                if renewed {
                    slot.replace(&cert.chain_pem, cert.key_pem.as_bytes())?;
                }
                Ok(())
            });
        // The current one stays in use; tried again at the next check.
        if let Err(e) = renewed {
            tracing::warn!(error = %e, "cannot renew the controller certificate");
        }
    }
}

/// Re-signs this controller node's own certificate (`node.pem` in `ident`) if it has expired, for
/// the key it is enrolled with. The certificate to use.
pub(crate) async fn node_cert(
    store: &torngat_store::Store,
    ca: &Ca,
    name: &torngat_api::Name,
    ident: &Path,
    cfg: &torngat_agent::AgentConfig,
) -> Res<Vec<u8>> {
    let leaf = torngat_pki::pem_certs(&cfg.cert_pem)?
        .into_iter()
        .next()
        .ok_or("node.pem: no certificate")?;
    let now = OffsetDateTime::now_utc();
    if Validity::of(&leaf)?.contains(now) {
        return Ok(cfg.cert_pem.clone());
    }
    // Slow for a TPM key.
    let csr = torngat_agent::blocking(|| cfg.key.csr())?;
    let issued = torngat_controller::identity::resign_expired(store, ca, name, &leaf, &csr, now)
        .await?
        .ok_or("node certificate expired meanwhile")?;
    replace_private(&ident.join("node.pem"), issued.chain_pem.as_bytes())?;
    tracing::info!(node = %name, not_after = %issued.not_after, "expired node certificate re-signed");
    Ok(issued.chain_pem.into_bytes())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn write(pki: &Path, ca: &Ca, v: Validity) -> String {
        let first = ca.issue_controller().unwrap();
        let key = first.key_pem.unwrap();
        let issued = ca.reissue_controller(&key, v).unwrap();
        std::fs::write(pki.join("controller.pem"), &issued.chain_pem).unwrap();
        std::fs::write(pki.join("controller.key"), &key).unwrap();
        torngat_pki::spki_sha256(&issued.cert_der).unwrap()
    }

    fn leaf(chain: &[u8]) -> Vec<u8> {
        torngat_pki::pem_certs(chain).unwrap().remove(0)
    }

    #[test]
    fn an_expired_controller_certificate_is_renewed_for_its_key_at_load() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::generate().unwrap();
        let now = OffsetDateTime::now_utc();
        let day = time::Duration::days(1);
        let spki = write(
            dir.path(),
            &ca,
            Validity {
                not_before: now - day * 2,
                not_after: now - day,
            },
        );
        let cert = ControllerCert::load(dir.path(), &ca, now).unwrap();
        let l = leaf(&cert.chain_pem);
        assert!(Validity::of(&l).unwrap().contains(now));
        assert_eq!(torngat_pki::spki_sha256(&l).unwrap(), spki, "same key");
        let on_disk = std::fs::read(dir.path().join("controller.pem")).unwrap();
        assert_eq!(on_disk, cert.chain_pem, "written");
        // The endpoints can present it.
        torngat_controller::CertSlot::from_pem(&cert.chain_pem, cert.key_pem.as_bytes()).unwrap();
    }

    #[test]
    fn the_controller_certificate_is_renewed_at_two_thirds_only() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::generate().unwrap();
        // Certificates hold whole seconds.
        let start = OffsetDateTime::from_unix_timestamp(OffsetDateTime::now_utc().unix_timestamp())
            .unwrap();
        let v = Validity::starting(start, LEAF_LIFETIME);
        write(dir.path(), &ca, v);
        let before = std::fs::read(dir.path().join("controller.pem")).unwrap();
        let mut cert = ControllerCert::load(dir.path(), &ca, start).unwrap();
        assert_eq!(cert.chain_pem, before, "not due");
        let early = start + LEAF_LIFETIME / 2;
        assert!(!cert.renew_if_due(dir.path(), &ca, early).unwrap());
        let due = start + LEAF_LIFETIME * 2 / 3;
        assert!(cert.renew_if_due(dir.path(), &ca, due).unwrap());
        let renewed = Validity::of(&leaf(&cert.chain_pem)).unwrap();
        assert_eq!(renewed, Validity::starting(due, LEAF_LIFETIME));
        assert!(!cert.renew_if_due(dir.path(), &ca, due).unwrap(), "once");
    }
}
