//! The controller's own certificates, which it signs itself (it holds the CA).
//!
//! - Its server certificate (`pki/controller.pem`, for `pki/controller.key`): renewed for the same
//!   key once two thirds of its lifetime have passed (or once expired), when `run` starts and then
//!   every [`CHECK_EVERY`] ([`Renewer`]). The endpoints present the new one from their next
//!   handshake on. At start, a failed renewal is fatal only once the certificate has expired.
//! - Its node's certificate (`identity/node.pem`): its agent renews it over its connection like
//!   any node's (`RenewCertificate`). Here too, for the key the node is enrolled with, when it is
//!   due or has expired, at start and at each check: an expired certificate cannot ask over the
//!   connection, which refuses it, so a failed re-sign at start is tried again without a restart.
//!   The agent takes a certificate renewed here from the file before asking itself.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use time::OffsetDateTime;
use torngat_pki::{Ca, LEAF_LIFETIME, Validity, renew_due};
use zeroize::Zeroizing;

use crate::{Res, replace_private};

/// How often a running controller checks whether its certificates are due for renewal.
pub(crate) const CHECK_EVERY: Duration = Duration::from_secs(3600);

/// The leaf (DER) of a PEM chain.
fn leaf(chain_pem: &[u8]) -> Res<Vec<u8>> {
    Ok(torngat_pki::pem_certs(chain_pem)?
        .into_iter()
        .next()
        .ok_or("no certificate")?)
}

fn validity(chain_pem: &[u8]) -> Res<Validity> {
    Ok(Validity::of(&leaf(chain_pem)?)?)
}

/// The controller's server certificate chain (PEM) as its endpoints present it, and its key (PEM).
pub(crate) struct ControllerCert {
    pub chain_pem: Vec<u8>,
    pub key_pem: Zeroizing<String>,
}

impl ControllerCert {
    /// Reads it from `pki` and renews it first if it is due. A renewal that fails leaves the
    /// current certificate in use while it is valid (with a warning), and fails once it expired.
    pub fn load(pki: &Path, ca: &Ca, now: OffsetDateTime) -> Res<Self> {
        let read = |n: &str| {
            std::fs::read(pki.join(n)).map_err(|e| format!("{}: {e}", pki.join(n).display()))
        };
        let mut cert = Self {
            chain_pem: read("controller.pem")?,
            key_pem: Zeroizing::new(String::from_utf8(read("controller.key")?)?),
        };
        let current = validity(&cert.chain_pem)?;
        if renew_due(&current, now) {
            match cert.renewed(pki, ca, now) {
                Ok(chain) => cert.chain_pem = chain,
                Err(e) if current.contains(now) => {
                    tracing::warn!(error = %e, not_after = %current.not_after,
                        "cannot renew the controller certificate: the current one stays in use");
                }
                Err(e) => return Err(format!("the controller certificate expired: {e}").into()),
            }
        }
        Ok(cert)
    }

    /// A new certificate for the same key from `now`, written to `pki`.
    fn renewed(&self, pki: &Path, ca: &Ca, now: OffsetDateTime) -> Res<Vec<u8>> {
        let issued =
            ca.reissue_controller(&self.key_pem, Validity::starting(now, LEAF_LIFETIME))?;
        replace_private(&pki.join("controller.pem"), issued.chain_pem.as_bytes())?;
        tracing::info!(not_after = %issued.not_after, "controller certificate renewed");
        Ok(issued.chain_pem.into_bytes())
    }
}

/// Keeps the controller's certificate and its node's renewed.
pub(crate) struct Renewer {
    pub pki: PathBuf,
    pub ident: PathBuf,
    pub ca: Arc<Ca>,
    pub cert: ControllerCert,
    pub store: torngat_store::Store,
    pub node: torngat_api::Name,
    pub key: torngat_agent::NodeKey,
}

impl Renewer {
    /// Renews the server certificate if it is due at `now`, and hands it to `present`. It counts
    /// as current only once `present` took it: a failure is tried again at the next check.
    /// Whether it renewed it.
    pub fn controller(
        &mut self,
        now: OffsetDateTime,
        present: impl FnOnce(&[u8], &[u8]) -> Res<()>,
    ) -> Res<bool> {
        if !renew_due(&validity(&self.cert.chain_pem)?, now) {
            return Ok(false);
        }
        let chain = self.cert.renewed(&self.pki, &self.ca, now)?;
        present(&chain, self.cert.key_pem.as_bytes())?;
        self.cert.chain_pem = chain;
        Ok(true)
    }

    /// Re-signs this node's certificate (`node.pem`) if it is due at `now` (or expired), for the
    /// key it is enrolled with. Whether it did.
    pub async fn node(&self, now: OffsetDateTime) -> Res<bool> {
        let path = self.ident.join("node.pem");
        let current = leaf(&std::fs::read(&path)?)?;
        if !renew_due(&Validity::of(&current)?, now) {
            return Ok(false);
        }
        // Slow for a TPM key.
        let csr = torngat_agent::blocking(|| self.key.csr())?;
        let issued = torngat_controller::identity::resign_due(
            &self.store,
            &self.ca,
            &self.node,
            &current,
            &csr,
            now,
        )
        .await?
        .ok_or("node certificate not due")?;
        // The agent may have written a later one meanwhile: that one stays.
        let written = torngat_agent::replace_certificate(&path, issued.chain_pem.as_bytes())
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if written {
            tracing::info!(node = %self.node, not_after = %issued.not_after, "node certificate renewed");
        }
        Ok(written)
    }

    /// Both at `now`; failures are logged, and tried again at the next check.
    pub async fn check(&mut self, now: OffsetDateTime, slot: &torngat_controller::CertSlot) {
        let present = |chain: &[u8], key: &[u8]| Ok(slot.replace(chain, key)?);
        if let Err(e) = self.controller(now, present) {
            tracing::warn!(error = %e, "cannot renew the controller certificate");
        }
        if let Err(e) = self.node(now).await {
            tracing::warn!(node = %self.node, error = %e, "cannot renew the node certificate");
        }
    }

    /// Checks every [`CHECK_EVERY`], forever.
    pub async fn run(mut self, slot: Arc<torngat_controller::CertSlot>) {
        loop {
            tokio::time::sleep(CHECK_EVERY).await;
            self.check(OffsetDateTime::now_utc(), &slot).await;
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use torngat_api::Name;

    fn write(pki: &Path, ca: &Ca, v: Validity) -> String {
        let first = ca.issue_controller().unwrap();
        let key = first.key_pem.unwrap();
        let issued = ca.reissue_controller(&key, v).unwrap();
        std::fs::write(pki.join("controller.pem"), &issued.chain_pem).unwrap();
        std::fs::write(pki.join("controller.key"), &key).unwrap();
        torngat_pki::spki_sha256(&issued.cert_der).unwrap()
    }

    /// Makes writing `controller.pem` fail (its temp file cannot be made).
    fn block_writes(pki: &Path) {
        std::fs::create_dir(pki.join("controller.pem.tmp")).unwrap();
    }

    /// Whole seconds, as certificates hold.
    fn now() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(OffsetDateTime::now_utc().unix_timestamp()).unwrap()
    }

    const DAY: time::Duration = time::Duration::days(1);

    fn expired(now: OffsetDateTime) -> Validity {
        Validity {
            not_before: now - DAY * 2,
            not_after: now - DAY,
        }
    }

    /// Past two thirds, still valid.
    fn late(now: OffsetDateTime) -> Validity {
        Validity {
            not_before: now - DAY * 3,
            not_after: now + DAY,
        }
    }

    #[test]
    fn an_expired_controller_certificate_is_renewed_for_its_key_at_load() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::generate().unwrap();
        let now = now();
        let spki = write(dir.path(), &ca, expired(now));
        let cert = ControllerCert::load(dir.path(), &ca, now).unwrap();
        let l = leaf(&cert.chain_pem).unwrap();
        assert!(Validity::of(&l).unwrap().contains(now));
        assert_eq!(torngat_pki::spki_sha256(&l).unwrap(), spki, "same key");
        let on_disk = std::fs::read(dir.path().join("controller.pem")).unwrap();
        assert_eq!(on_disk, cert.chain_pem, "written");
        // The endpoints can present it.
        torngat_controller::CertSlot::from_pem(&cert.chain_pem, cert.key_pem.as_bytes()).unwrap();
    }

    #[test]
    fn a_failed_renewal_at_load_is_fatal_only_once_expired() {
        let ca = Ca::generate().unwrap();
        let now = now();
        // Still valid: the current one is used.
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), &ca, late(now));
        let before = std::fs::read(dir.path().join("controller.pem")).unwrap();
        block_writes(dir.path());
        let cert = ControllerCert::load(dir.path(), &ca, now).unwrap();
        assert_eq!(cert.chain_pem, before);
        // Expired: refused.
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), &ca, expired(now));
        block_writes(dir.path());
        assert!(ControllerCert::load(dir.path(), &ca, now).is_err());
    }

    async fn renewer(dir: &Path, ca: Arc<Ca>, controller: Validity, node: Validity) -> Renewer {
        let pki = dir.join("pki");
        let ident = dir.join("identity");
        std::fs::create_dir(&pki).unwrap();
        std::fs::create_dir(&ident).unwrap();
        write(&pki, &ca, controller);
        let store = crate::open_store(dir, crate::Cluster::New).await.unwrap();
        let name = Name::new("c1").unwrap();
        let key = torngat_pki::ca::node_key().unwrap();
        let csr = torngat_pki::ca::node_csr(&key).unwrap();
        let issued = ca.sign_node_csr_with(&csr, &name, node).unwrap();
        let identity = issued.identity(torngat_pki::KeyStorage::File).unwrap();
        torngat_controller::identity::enroll(&store, &name, &identity)
            .await
            .unwrap();
        std::fs::write(ident.join("node.pem"), &issued.chain_pem).unwrap();
        Renewer {
            cert: ControllerCert::load(&pki, &ca, controller.not_before).unwrap(),
            pki,
            ident,
            ca,
            store,
            node: name,
            key: torngat_agent::NodeKey::File(key.serialize_pem().into_bytes()),
        }
    }

    #[tokio::test]
    async fn the_controller_certificate_is_renewed_at_two_thirds_and_retried_until_presented() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Arc::new(Ca::generate().unwrap());
        let start = now();
        let v = Validity::starting(start, LEAF_LIFETIME);
        let mut r = renewer(dir.path(), ca, v, v).await;
        let before = r.cert.chain_pem.clone();
        let ok = |_: &[u8], _: &[u8]| Ok(());
        assert!(!r.controller(start + LEAF_LIFETIME / 2, ok).unwrap());
        assert_eq!(r.cert.chain_pem, before, "not due");
        let due = start + LEAF_LIFETIME * 2 / 3;
        // Presenting it fails: not taken as current, so tried again.
        let refused = |_: &[u8], _: &[u8]| Err("refused".into());
        assert!(r.controller(due, refused).is_err());
        assert_eq!(r.cert.chain_pem, before);
        let presented = std::cell::RefCell::new(Vec::new());
        let take = |c: &[u8], _: &[u8]| {
            presented.replace(c.to_vec());
            Ok(())
        };
        assert!(r.controller(due, take).unwrap());
        assert_eq!(*presented.borrow(), r.cert.chain_pem);
        assert_eq!(
            validity(&r.cert.chain_pem).unwrap(),
            Validity::starting(due, LEAF_LIFETIME)
        );
        assert!(!r.controller(due, ok).unwrap(), "once");
        r.store.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn the_controller_node_certificate_is_renewed_at_two_thirds_for_its_key() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Arc::new(Ca::generate().unwrap());
        let start = now();
        let v = Validity::starting(start, LEAF_LIFETIME);
        let r = renewer(dir.path(), ca, v, late(start)).await;
        let path = r.ident.join("node.pem");
        let before = leaf(&std::fs::read(&path).unwrap()).unwrap();
        assert!(r.node(start).await.unwrap());
        let after = leaf(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(
            Validity::of(&after).unwrap(),
            Validity::starting(start, LEAF_LIFETIME)
        );
        assert_eq!(
            torngat_pki::spki_sha256(&after).unwrap(),
            torngat_pki::spki_sha256(&before).unwrap(),
            "same key"
        );
        // Not due any more.
        assert!(!r.node(start).await.unwrap());
        // Past a year without a renewal in between, it is renewed again.
        let year = start + LEAF_LIFETIME + DAY;
        assert!(r.node(year).await.unwrap());
        let last = leaf(&std::fs::read(&path).unwrap()).unwrap();
        assert!(Validity::of(&last).unwrap().contains(year));
        r.store.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn each_check_renews_both_and_retries_a_failed_node_re_sign() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Arc::new(Ca::generate().unwrap());
        let now = now();
        let mut r = renewer(dir.path(), ca, late(now), expired(now)).await;
        let slot =
            torngat_controller::CertSlot::from_pem(&r.cert.chain_pem, r.cert.key_pem.as_bytes())
                .unwrap();
        // The node's certificate cannot be written this time (as after a failure at start).
        let node_pem = r.ident.join("node.pem");
        let blocked = r.ident.join("node.pem.tmp");
        std::fs::create_dir(&blocked).unwrap();
        r.check(now, &slot).await;
        assert!(
            slot.validity().contains(now + DAY * 2),
            "controller renewed"
        );
        let held = leaf(&std::fs::read(&node_pem).unwrap()).unwrap();
        assert!(!Validity::of(&held).unwrap().contains(now), "not yet");
        // The next check tries again, without a restart.
        std::fs::remove_dir(&blocked).unwrap();
        r.check(now, &slot).await;
        let held = leaf(&std::fs::read(&node_pem).unwrap()).unwrap();
        assert!(Validity::of(&held).unwrap().contains(now), "node re-signed");
        r.store.shutdown().await.unwrap();
    }
}
