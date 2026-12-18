//! The controller's own certificates, which it signs itself (it holds the CA).
//!
//! - Its server certificates ([`ServerCert`]): the control and join endpoints' (`pki/controller.pem`,
//!   for `pki/controller.key`) and the API's, which both of the API's listeners present
//!   (`pki/api.pem`, for `pki/api.key`). Each is renewed for the same key once two thirds of its lifetime have passed
//!   (or once expired), when `run` starts and then every [`CHECK_EVERY`] ([`Renewer`]). The
//!   endpoints present the new one from their next handshake on. At start, a failed renewal is
//!   fatal only once the certificate has expired.
//! - Its node's certificate (`identity/node.pem`): its agent renews it over its connection like
//!   any node's (`RenewCertificate`). Here too, for the key the node is enrolled with, when it is
//!   due or has expired, at start and at each check: an expired certificate cannot ask over the
//!   connection, which refuses it, so a failed re-sign at start is tried again without a restart.
//!   The controller program never opens the node's identity (#144 step 1, S1-6): it asks the
//!   agent for a request of the node key and the chain held (`node_csr`), and hands it the chain
//!   it signed (`node_certificate`), which the agent takes under its own rule and reads from the
//!   file before asking itself ([`NodeCerts`]).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use time::OffsetDateTime;
use torngat_controller::CertSlot;
use torngat_pki::{Ca, LEAF_LIFETIME, ServerRole, Validity, renew_due};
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

/// The files of a server certificate in `pki/`: the chain, then the key.
pub(crate) fn files(role: ServerRole) -> (&'static str, &'static str) {
    match role {
        ServerRole::Controller => ("controller.pem", "controller.key"),
        ServerRole::Api => ("api.pem", "api.key"),
    }
}

/// Makes a server certificate for `role` with a new key, and writes both into `pki` (0600; never
/// over an existing file): by `init`, `restore`, and `run` for a missing API pair.
pub(crate) fn issue(pki: &Path, ca: &Ca, role: ServerRole) -> Res<()> {
    let issued = ca.issue_server(role)?;
    let (chain, key) = files(role);
    crate::write_private(&pki.join(chain), issued.chain_pem.as_bytes())?;
    crate::write_private(
        &pki.join(key),
        issued.key_pem.as_deref().unwrap_or_default().as_bytes(),
    )
}

/// One of the controller's server certificate chains (PEM) as its endpoints present it, and its key
/// (PEM).
pub(crate) struct ServerCert {
    pub role: ServerRole,
    pub chain_pem: Vec<u8>,
    pub key_pem: Zeroizing<String>,
}

impl ServerCert {
    /// Reads it from `pki` and renews it first if it is due. A renewal that fails leaves the
    /// current certificate in use while it is valid (with a warning), and fails once it expired.
    /// A missing or unreadable file is an error that names it.
    pub fn load(pki: &Path, role: ServerRole, ca: &Ca, now: OffsetDateTime) -> Res<Self> {
        let read = |n: &str| {
            std::fs::read(pki.join(n)).map_err(|e| format!("{}: {e}", pki.join(n).display()))
        };
        let (chain, key) = files(role);
        let mut cert = Self {
            role,
            chain_pem: read(chain)?,
            key_pem: Zeroizing::new(
                String::from_utf8(read(key)?)
                    .map_err(|_| format!("{}: not a PEM key", pki.join(key).display()))?,
            ),
        };
        let current =
            validity(&cert.chain_pem).map_err(|e| format!("{}: {e}", pki.join(chain).display()))?;
        if renew_due(&current, now) {
            match cert.renewed(pki, ca, now) {
                Ok(chain) => cert.chain_pem = chain,
                Err(e) if current.contains(now) => {
                    tracing::warn!(error = %e, not_after = %current.not_after,
                        "cannot renew the {} certificate: the current one stays in use", label(role));
                }
                Err(e) => {
                    return Err(format!("the {} certificate expired: {e}", label(role)).into());
                }
            }
        }
        Ok(cert)
    }

    /// [`ServerCert::load`], after making the pair with the CA as `init` does if both files are
    /// absent (a controller set up before the API had TLS). One without the other is an error
    /// that names both.
    pub fn load_or_issue(pki: &Path, role: ServerRole, ca: &Ca, now: OffsetDateTime) -> Res<Self> {
        let (chain, key) = files(role);
        let there = |n: &str| {
            pki.join(n)
                .try_exists()
                .map_err(|e| format!("{}: {e}", pki.join(n).display()))
        };
        match (there(chain)?, there(key)?) {
            (true, true) => {}
            (false, false) => {
                issue(pki, ca, role)?;
                tracing::info!(
                    name = role.dns_name(),
                    "no {} certificate: made one with the cluster CA",
                    label(role)
                );
            }
            (has_chain, _) => {
                let (present, missing) = if has_chain {
                    (chain, key)
                } else {
                    (key, chain)
                };
                return Err(format!(
                    "pki/{present} is there without pki/{missing}: remove pki/{present} for a new pair to be made at start"
                )
                .into());
            }
        }
        Self::load(pki, role, ca, now)
    }

    /// A slot presenting it. Refused if the key is not the certificate's.
    pub fn slot(&self) -> Res<Arc<CertSlot>> {
        let slot = CertSlot::from_pem(&self.chain_pem, self.key_pem.as_bytes()).map_err(|e| {
            let (chain, key) = files(self.role);
            format!("pki/{chain}, pki/{key}: {e}")
        })?;
        Ok(Arc::new(slot))
    }

    /// A new certificate for the same key from `now`, written to `pki`.
    fn renewed(&self, pki: &Path, ca: &Ca, now: OffsetDateTime) -> Res<Vec<u8>> {
        let issued = ca.reissue_server(
            self.role,
            &self.key_pem,
            Validity::starting(now, LEAF_LIFETIME),
        )?;
        replace_private(&pki.join(files(self.role).0), issued.chain_pem.as_bytes())?;
        tracing::info!(not_after = %issued.not_after, "{} certificate renewed", label(self.role));
        Ok(issued.chain_pem.into_bytes())
    }

    /// Renews it if it is due at `now`, and hands it to `present`. It counts as current only once
    /// `present` took it: a failure is tried again at the next check. Whether it renewed it.
    pub fn renew(
        &mut self,
        pki: &Path,
        ca: &Ca,
        now: OffsetDateTime,
        present: impl FnOnce(&[u8], &[u8]) -> Res<()>,
    ) -> Res<bool> {
        if !renew_due(&validity(&self.chain_pem)?, now) {
            return Ok(false);
        }
        let chain = self.renewed(pki, ca, now)?;
        present(&chain, self.key_pem.as_bytes())?;
        self.chain_pem = chain;
        Ok(true)
    }
}

/// How the logs name a server certificate.
fn label(role: ServerRole) -> &'static str {
    match role {
        ServerRole::Controller => "controller",
        ServerRole::Api => "API",
    }
}

/// Where its node's certificate is held, and its key.
pub(crate) enum NodeCerts {
    /// The agent's, asked over its socket.
    Agent(Arc<crate::program::Agent>),
    /// The file and the key, held here (tests of the renewal rule).
    #[cfg(test)]
    File {
        path: PathBuf,
        key: Box<torngat_agent::NodeKey>,
    },
}

impl NodeCerts {
    /// The leaf (DER) of the node's certificate held now, and a request (DER) of its key, made
    /// only when `due` says the leaf is due.
    async fn held(&self, due: impl Fn(&[u8]) -> Res<bool>) -> Res<(Vec<u8>, Option<Vec<u8>>)> {
        match self {
            Self::Agent(agent) => {
                // The chain first; the request (a TPM signature) only when due, with the chain it
                // was made beside (the agent may have taken another meanwhile).
                let current = leaf(agent.node_chain().await?.as_bytes())?;
                if !due(&current)? {
                    return Ok((current, None));
                }
                let (csr, chain) = agent.node_csr().await?;
                let current = leaf(chain.as_bytes())?;
                let csr = due(&current)?.then_some(csr);
                Ok((current, csr))
            }
            #[cfg(test)]
            Self::File { path, key } => {
                let current = leaf(&std::fs::read(path)?)?;
                // Slow for a TPM key.
                let csr = match due(&current)? {
                    true => Some(torngat_agent::blocking(|| key.csr())?),
                    false => None,
                };
                Ok((current, csr))
            }
        }
    }

    /// Gives `pem` to the node: whether it was taken (a later one held stays).
    async fn take(&self, pem: &str) -> Res<bool> {
        match self {
            Self::Agent(agent) => Ok(matches!(
                agent.node_certificate(pem).await?,
                torngat_local::message::Outcome::Taken
            )),
            #[cfg(test)]
            Self::File { path, .. } => Ok(torngat_agent::replace_certificate(path, pem.as_bytes())
                .map_err(|e| format!("{}: {e}", path.display()))?),
        }
    }
}

/// Keeps the controller's certificates and its node's renewed.
pub(crate) struct Renewer {
    pub pki: PathBuf,
    pub ca: Arc<Ca>,
    /// The control and join endpoints', and the slot they present it from.
    pub cert: ServerCert,
    pub slot: Arc<CertSlot>,
    /// The API's, and the slot both of its listeners present it from.
    pub api: (ServerCert, Arc<CertSlot>),
    pub store: torngat_store::Store,
    pub node: torngat_api::Name,
    pub node_certs: NodeCerts,
}

impl Renewer {
    /// Re-signs this node's certificate (`node.pem`) if it is due at `now` (or expired), for the
    /// key it is enrolled with. Whether it did.
    pub async fn node(&self, now: OffsetDateTime) -> Res<bool> {
        let due = |c: &[u8]| Ok(renew_due(&Validity::of(c)?, now));
        let (current, Some(csr)) = self.node_certs.held(due).await? else {
            return Ok(false);
        };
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
        let written = self.node_certs.take(&issued.chain_pem).await?;
        if written {
            tracing::info!(node = %self.node, not_after = %issued.not_after, "node certificate renewed");
        }
        Ok(written)
    }

    /// All of them at `now`; failures are logged, and tried again at the next check.
    pub async fn check(&mut self, now: OffsetDateTime) {
        let renew = |cert: &mut ServerCert, slot: &CertSlot| {
            let present = |chain: &[u8], key: &[u8]| Ok(slot.replace(chain, key)?);
            if let Err(e) = cert.renew(&self.pki, &self.ca, now, present) {
                tracing::warn!(error = %e, "cannot renew the {} certificate", label(cert.role));
            }
        };
        renew(&mut self.cert, &self.slot);
        let (cert, slot) = &mut self.api;
        renew(cert, slot);
        if let Err(e) = self.node(now).await {
            tracing::warn!(node = %self.node, error = %e, "cannot renew the node certificate");
        }
    }

    /// Checks every [`CHECK_EVERY`], forever.
    pub async fn run(mut self) {
        loop {
            tokio::time::sleep(CHECK_EVERY).await;
            self.check(OffsetDateTime::now_utc()).await;
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use torngat_api::Name;

    /// The node's key is asked for a request (a TPM signature each) only once its certificate is
    /// due: a check that finds it not due reads the chain alone.
    #[tokio::test]
    async fn the_node_s_key_signs_a_request_only_when_its_certificate_is_due() {
        use crate::program::tests as p;
        let dir = tempfile::tempdir().unwrap();
        let (args, fake) = p::against_fake(dir.path(), Some(p::held(true, false))).await;
        let ca = Ca::generate().unwrap();
        let key = torngat_pki::ca::node_key().unwrap();
        let csr = torngat_pki::ca::node_csr(&key).unwrap();
        let chain = ca
            .sign_node_csr(&csr, &Name::new("n1").unwrap())
            .unwrap()
            .chain_pem;
        *fake.node.lock().unwrap() = Some((
            torngat_local::message::Chain::try_from(chain).unwrap(),
            torngat_local::message::Csr::try_from(torngat_pki::csr_pem(&csr)).unwrap(),
        ));
        let certs = NodeCerts::Agent(p::connected(&args).await);
        let asked = || fake.node_csrs.load(std::sync::atomic::Ordering::SeqCst);
        let (_, request) = certs.held(|_| Ok(false)).await.unwrap();
        assert!(request.is_none());
        assert_eq!(asked(), 0, "not due: no request of the key");
        let (_, request) = certs.held(|_| Ok(true)).await.unwrap();
        assert_eq!(request, Some(csr));
        assert_eq!(asked(), 1);
    }

    fn write(pki: &Path, ca: &Ca, v: Validity) -> String {
        write_server(pki, ca, ServerRole::Controller, v)
    }

    fn write_server(pki: &Path, ca: &Ca, role: ServerRole, v: Validity) -> String {
        let first = ca.issue_server(role).unwrap();
        let key = first.key_pem.unwrap();
        let issued = ca.reissue_server(role, &key, v).unwrap();
        let (chain, key_file) = files(role);
        std::fs::write(pki.join(chain), &issued.chain_pem).unwrap();
        std::fs::write(pki.join(key_file), &key).unwrap();
        torngat_pki::spki_sha256(&issued.cert_der).unwrap()
    }

    fn load(pki: &Path, ca: &Ca, now: OffsetDateTime) -> Res<ServerCert> {
        ServerCert::load(pki, ServerRole::Controller, ca, now)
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
        let cert = load(dir.path(), &ca, now).unwrap();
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
        let cert = load(dir.path(), &ca, now).unwrap();
        assert_eq!(cert.chain_pem, before);
        // Expired: refused.
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), &ca, expired(now));
        block_writes(dir.path());
        assert!(load(dir.path(), &ca, now).is_err());
    }

    async fn renewer(dir: &Path, ca: Arc<Ca>, controller: Validity, node: Validity) -> Renewer {
        let pki = dir.join("pki");
        let ident = dir.join("identity");
        std::fs::create_dir(&pki).unwrap();
        std::fs::create_dir(&ident).unwrap();
        write(&pki, &ca, controller);
        let store = crate::open_store(dir, crate::Cluster::New, 1)
            .await
            .unwrap();
        let name = Name::new("c1").unwrap();
        let key = torngat_pki::ca::node_key().unwrap();
        let csr = torngat_pki::ca::node_csr(&key).unwrap();
        let issued = ca.sign_node_csr_with(&csr, &name, node).unwrap();
        let identity = issued
            .identity(torngat_pki::KeyStorage::File, uuid::Uuid::now_v7())
            .unwrap();
        torngat_controller::identity::enroll(&store, &name, &identity)
            .await
            .unwrap();
        std::fs::write(ident.join("node.pem"), &issued.chain_pem).unwrap();
        let cert = load(&pki, &ca, controller.not_before).unwrap();
        write_server(&pki, &ca, ServerRole::Api, controller);
        let api = ServerCert::load(&pki, ServerRole::Api, &ca, controller.not_before).unwrap();
        let api_slot = api.slot().unwrap();
        Renewer {
            slot: cert.slot().unwrap(),
            cert,
            api: (api, api_slot),
            pki,
            ca,
            store,
            node: name,
            node_certs: NodeCerts::File {
                path: ident.join("node.pem"),
                key: Box::new(torngat_agent::NodeKey::File(
                    key.serialize_pem().into_bytes(),
                )),
            },
        }
    }

    fn renew_controller(
        r: &mut Renewer,
        now: OffsetDateTime,
        present: impl FnOnce(&[u8], &[u8]) -> Res<()>,
    ) -> Res<bool> {
        r.cert.renew(&r.pki, &r.ca, now, present)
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
        assert!(!renew_controller(&mut r, start + LEAF_LIFETIME / 2, ok).unwrap());
        assert_eq!(r.cert.chain_pem, before, "not due");
        let due = start + LEAF_LIFETIME * 2 / 3;
        // Presenting it fails: not taken as current, so tried again.
        let refused = |_: &[u8], _: &[u8]| Err("refused".into());
        assert!(renew_controller(&mut r, due, refused).is_err());
        assert_eq!(r.cert.chain_pem, before);
        let presented = std::cell::RefCell::new(Vec::new());
        let take = |c: &[u8], _: &[u8]| {
            presented.replace(c.to_vec());
            Ok(())
        };
        assert!(renew_controller(&mut r, due, take).unwrap());
        assert_eq!(*presented.borrow(), r.cert.chain_pem);
        assert_eq!(
            validity(&r.cert.chain_pem).unwrap(),
            Validity::starting(due, LEAF_LIFETIME)
        );
        assert!(!renew_controller(&mut r, due, ok).unwrap(), "once");
        r.store.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn the_controller_node_certificate_is_renewed_at_two_thirds_for_its_key() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Arc::new(Ca::generate().unwrap());
        let start = now();
        let v = Validity::starting(start, LEAF_LIFETIME);
        let r = renewer(dir.path(), ca, v, late(start)).await;
        let path = dir.path().join("identity").join("node.pem");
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
    async fn each_check_renews_all_and_retries_a_failed_node_re_sign() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Arc::new(Ca::generate().unwrap());
        let now = now();
        let mut r = renewer(dir.path(), ca.clone(), late(now), expired(now)).await;
        // The API's, as `run` loads it.
        let api_spki = write_server(&r.pki, &ca, ServerRole::Api, late(now));
        let api = ServerCert::load(&r.pki, ServerRole::Api, &ca, now - DAY * 2).unwrap();
        let api_slot = api.slot().unwrap();
        r.api = (api, api_slot.clone());
        let slot = r.slot.clone();
        // The node's certificate cannot be written this time (as after a failure at start).
        let ident = dir.path().join("identity");
        let node_pem = ident.join("node.pem");
        let blocked = ident.join("node.pem.tmp");
        std::fs::create_dir(&blocked).unwrap();
        r.check(now).await;
        assert!(
            slot.validity().contains(now + DAY * 2),
            "controller renewed"
        );
        assert!(api_slot.validity().contains(now + DAY * 2), "API renewed");
        // For its own key, under its own name, written where `run` reads it.
        let api_leaf = leaf(&std::fs::read(r.pki.join("api.pem")).unwrap()).unwrap();
        assert_eq!(Validity::of(&api_leaf).unwrap(), api_slot.validity());
        assert_eq!(torngat_pki::spki_sha256(&api_leaf).unwrap(), api_spki);
        assert_eq!(
            torngat_pki::subject(&api_leaf).unwrap(),
            torngat_pki::subject(&ca.issue_server(ServerRole::Api).unwrap().cert_der).unwrap()
        );
        let held = leaf(&std::fs::read(&node_pem).unwrap()).unwrap();
        assert!(!Validity::of(&held).unwrap().contains(now), "not yet");
        // The next check tries again, without a restart.
        std::fs::remove_dir(&blocked).unwrap();
        r.check(now).await;
        let held = leaf(&std::fs::read(&node_pem).unwrap()).unwrap();
        assert!(Validity::of(&held).unwrap().contains(now), "node re-signed");
        r.store.shutdown().await.unwrap();
    }

    #[test]
    fn a_missing_api_pair_is_made_at_start_as_init_makes_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::generate().unwrap();
        let now = now();
        let made = ServerCert::load_or_issue(dir.path(), ServerRole::Api, &ca, now).unwrap();
        let slot = made.slot().unwrap();
        assert!(slot.validity().contains(now));
        let leaf_der = leaf(&made.chain_pem).unwrap();
        // What `init` writes (`issue`, the same function): an `issue_server(Api)` certificate.
        let reference = ca.issue_server(ServerRole::Api).unwrap().cert_der;
        assert_eq!(
            torngat_pki::subject(&leaf_der).unwrap(),
            torngat_pki::subject(&reference).unwrap()
        );
        assert!(torngat_pki::issued_by(&leaf_der, ca.cert_der()));
        for f in ["api.pem", "api.key"] {
            let mode = std::fs::metadata(dir.path().join(f))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{f}");
        }
        // Next start: the same pair, not a new one.
        let again = ServerCert::load_or_issue(dir.path(), ServerRole::Api, &ca, now).unwrap();
        assert_eq!(again.chain_pem, made.chain_pem);
    }

    #[test]
    fn half_an_api_pair_is_refused() {
        let ca = Ca::generate().unwrap();
        let now = now();
        for keep in ["api.pem", "api.key"] {
            let dir = tempfile::tempdir().unwrap();
            write_server(dir.path(), &ca, ServerRole::Api, late(now));
            let gone = if keep == "api.pem" {
                "api.key"
            } else {
                "api.pem"
            };
            std::fs::remove_file(dir.path().join(gone)).unwrap();
            let e = ServerCert::load_or_issue(dir.path(), ServerRole::Api, &ca, now)
                .err()
                .unwrap()
                .to_string();
            assert!(e.contains(keep) && e.contains(gone), "{e}");
            assert!(!dir.path().join(gone).exists(), "nothing made");
        }
    }

    #[test]
    fn a_missing_or_bad_api_certificate_is_an_error_that_names_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::generate().unwrap();
        let now = now();
        let e = ServerCert::load(dir.path(), ServerRole::Api, &ca, now)
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("api.pem"), "{e}");
        std::fs::write(dir.path().join("api.pem"), "junk").unwrap();
        std::fs::write(dir.path().join("api.key"), "junk").unwrap();
        let e = ServerCert::load(dir.path(), ServerRole::Api, &ca, now)
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("api.pem"), "{e}");
        // A key that is not the certificate's.
        write_server(dir.path(), &ca, ServerRole::Api, late(now));
        let other = ca.issue_server(ServerRole::Api).unwrap().key_pem.unwrap();
        std::fs::write(dir.path().join("api.key"), other).unwrap();
        let cert = ServerCert::load(dir.path(), ServerRole::Api, &ca, now - DAY * 2).unwrap();
        let e = cert.slot().err().unwrap().to_string();
        assert!(e.contains("api.pem") && !e.contains("PRIVATE"), "{e}");
    }

    /// An asking function that signs as `Server.Certificate` does, with a copy of `ca`, at `now`
    /// (`None`: at the time of each call), and records what it is asked.
    fn signing(ca: &Ca, now: Option<OffsetDateTime>) -> (Asker, Asked) {
        let ca = Arc::new(Ca::from_pem(ca.cert_pem(), &ca.key_pem()).unwrap());
        let asked = Asked::default();
        let seen = asked.clone();
        let der = ca.cert_der().to_vec();
        let ask: Ask = Arc::new(move |role, csr: Vec<u8>| {
            seen.lock().unwrap().push((role, csr.clone()));
            let at = now.unwrap_or_else(OffsetDateTime::now_utc);
            let r = torngat_controller::signing::server_certificate(&ca, role, &csr, at);
            Box::pin(async move { r })
        });
        (Asker::new(der, ask), asked)
    }

    /// What an asking function was asked: each role and CSR.
    type Asked = Arc<std::sync::Mutex<Vec<(ServerRole, Vec<u8>)>>>;

    /// An answer of the operation.
    type Answer = Result<torngat_seam::Certificate, torngat_seam::OpError>;

    /// An asking function that answers `answer` to every request (and checks answers against
    /// `ca`).
    fn answering(
        ca: &Ca,
        answer: impl Fn(ServerRole, &[u8]) -> Answer + Send + Sync + 'static,
    ) -> Asker {
        let ask: Ask = Arc::new(move |role, csr: Vec<u8>| {
            let r = answer(role, &csr);
            Box::pin(async move { r })
        });
        Asker::new(ca.cert_der().to_vec(), ask)
    }

    fn refusing(ca: &Ca) -> Asker {
        answering(ca, |_, _| {
            Err(torngat_seam::OpError::Unimplemented(
                "this controller does not sign server certificates".into(),
            ))
        })
    }

    /// `issued` as the operation answers it.
    fn answer(issued: torngat_pki::Issued) -> Answer {
        Ok(torngat_seam::Certificate {
            chain_pem: issued.chain_pem,
            not_after: issued.not_after,
        })
    }

    /// `src` without its comments, line by line: a line that starts with `//`, and the end of a
    /// line from ` // `.
    fn uncommented(src: &str) -> String {
        src.lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .map(|l| l.split(" // ").next().unwrap_or_default())
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// What of the CA `code` names: its type as a word, a method of it that signs or makes a
    /// server certificate, or the store.
    fn names_a_signer(code: &str) -> Vec<&'static str> {
        let ident = |c: char| c.is_alphanumeric() || c == '_';
        let word = |what: &str| {
            code.match_indices(what).any(|(i, _)| {
                !code[..i].chars().next_back().is_some_and(ident)
                    && !code[i + what.len()..].chars().next().is_some_and(ident)
            })
        };
        [
            ("Ca", true),
            ("issue_server", false),
            ("reissue_server", false),
            ("sign_", false),
            ("torngat_store", false),
        ]
        .into_iter()
        .filter(|(what, is_word)| {
            if *is_word {
                word(what)
            } else {
                code.contains(what)
            }
        })
        .map(|(what, _)| what)
        .collect()
    }

    /// #144 Q364 c: the serving half of the server certificates (this file without its comments
    /// and its tests) names no CA, none of the CA's methods that sign, and no store: it asks
    /// `Server.Certificate`. A source check: a CA reached under another name would pass it.
    #[test]
    fn the_server_certificates_serving_half_names_no_ca() {
        let src = include_str!("certs.rs");
        let code = &src[..src.find("#[cfg(test)]\nmod tests").unwrap()];
        let named = names_a_signer(&uncommented(code));
        assert!(named.is_empty(), "certs.rs names {named:?}");
        // The matcher on its own strings.
        assert_eq!(
            names_a_signer(
                "use torngat_pki::{Ca, X}; a.reissue_server(); b.sign_server_csr(); \
                 torngat_store::Store"
            ),
            [
                "Ca",
                "issue_server",
                "reissue_server",
                "sign_",
                "torngat_store"
            ]
        );
        assert!(names_a_signer("CaHash; Cargo; ca_der; resign; CertSlot").is_empty());
        assert_eq!(uncommented("a // Ca\n// Ca\n  /// Ca\nb"), "a\nb");
    }

    /// #144 Q364 c: a pair that is not due asks nothing, at start and at a check.
    #[tokio::test]
    async fn a_certificate_not_due_asks_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Arc::new(Ca::generate().unwrap());
        let now = now();
        let v = Validity::starting(now, LEAF_LIFETIME);
        let mut r = renewer(dir.path(), ca.clone(), v, v).await;
        let (asker, asked) = signing(&ca, None);
        for role in [ServerRole::Controller, ServerRole::Api] {
            ServerCert::load_or_issue(&r.pki, role, &asker, now)
                .await
                .unwrap();
        }
        r.asker = asker;
        r.check(now).await;
        r.check(now + LEAF_LIFETIME / 2).await;
        assert!(asked.lock().unwrap().is_empty(), "asked");
        r.own.store.shutdown().await.unwrap();
    }

    /// #144 Q364 c: a missing pair is made from a key made here, which never leaves: what is asked
    /// is a CSR of it, one per role; the key written is the one the CSR was made of, and the
    /// certificate's; both files 0600. When the operation refuses, nothing is written: the next
    /// start makes another key.
    #[tokio::test]
    async fn a_missing_pair_is_made_from_a_key_that_never_leaves() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::generate().unwrap();
        let now = now();
        let (asker, asked) = signing(&ca, None);
        for role in [ServerRole::Controller, ServerRole::Api] {
            let made = ServerCert::load_or_issue(dir.path(), role, &asker, now)
                .await
                .unwrap();
            made.slot().unwrap();
            let (chain, key) = files(role);
            let key_pem = std::fs::read_to_string(dir.path().join(key)).unwrap();
            let (r, csr) = asked.lock().unwrap().last().cloned().unwrap();
            assert_eq!(r, role);
            assert_eq!(
                torngat_pki::ca::csr_spki_der(&csr).unwrap(),
                torngat_pki::ca::node_key_spki(&key_pem).unwrap(),
                "the CSR of the key written"
            );
            // No part of the private key is in what was asked: its scalar (PKCS #8, the
            // ECPrivateKey's version 1 then its 32 bytes).
            let secret = torngat_pki::ca::parse_node_key(&key_pem)
                .unwrap()
                .serialized_der()
                .to_vec();
            let scalar = secret
                .windows(5)
                .position(|w| w == [0x02, 0x01, 0x01, 0x04, 0x20])
                .map(|i| secret[i + 5..i + 37].to_vec())
                .unwrap();
            assert!(!csr.windows(32).any(|w| w == scalar.as_slice()));
            assert!(!String::from_utf8_lossy(&csr).contains("PRIVATE"));
            let l = leaf(&made.chain_pem).unwrap();
            assert_eq!(
                torngat_pki::spki_der(&l).unwrap(),
                torngat_pki::ca::node_key_spki(&key_pem).unwrap()
            );
            for f in [chain, key] {
                let mode = std::fs::metadata(dir.path().join(f))
                    .unwrap()
                    .permissions()
                    .mode();
                assert_eq!(mode & 0o777, 0o600, "{f}");
            }
        }
        assert_eq!(asked.lock().unwrap().len(), 2, "one request per role");
        // Refused: neither file is written.
        let dir = tempfile::tempdir().unwrap();
        for role in [ServerRole::Controller, ServerRole::Api] {
            let e = ServerCert::load_or_issue(dir.path(), role, &refusing(&ca), now)
                .await
                .err()
                .unwrap()
                .to_string();
            assert!(e.contains("does not sign server certificates"), "{e}");
            let (chain, key) = files(role);
            assert!(!dir.path().join(chain).exists(), "{chain}");
            assert!(!dir.path().join(key).exists(), "{key}");
        }
    }

    /// #144 Q364 c: when the operation refuses, a certificate past two thirds of its life stays in
    /// use, and an expired one stops the start (the operation's refusal, not the disk's).
    #[tokio::test]
    async fn a_refused_renewal_keeps_the_current_certificate_until_it_expires() {
        let ca = Ca::generate().unwrap();
        let now = now();
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), &ca, late(now));
        let before = std::fs::read(dir.path().join("controller.pem")).unwrap();
        let cert = ServerCert::load(dir.path(), ServerRole::Controller, &refusing(&ca), now)
            .await
            .unwrap();
        assert_eq!(cert.chain_pem, before);
        assert_eq!(
            std::fs::read(dir.path().join("controller.pem")).unwrap(),
            before
        );
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), &ca, expired(now));
        let e = ServerCert::load(dir.path(), ServerRole::Controller, &refusing(&ca), now)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("expired"), "{e}");
    }

    /// #144 Q364 c: an answer for another key, of another CA, or not valid now is neither written
    /// nor presented: the file and the slot stay as they were, at start and at a check.
    #[tokio::test]
    async fn an_answer_that_is_not_for_its_key_is_neither_written_nor_presented() {
        let ca = Arc::new(Ca::generate().unwrap());
        let other_ca = Arc::new(Ca::generate().unwrap());
        let now = now();
        let at = move |t| Validity::starting(t, LEAF_LIFETIME);
        let another_key = {
            let ca = ca.clone();
            answering(&ca.clone(), move |role, _| {
                let key = torngat_pki::ca::node_key().unwrap();
                let csr = torngat_pki::ca::node_csr(&key).unwrap();
                answer(ca.sign_server_csr(role, &csr, at(now)).unwrap())
            })
        };
        let another_ca = answering(&ca, move |role, csr| {
            answer(other_ca.sign_server_csr(role, csr, at(now)).unwrap())
        });
        let expired_answer = {
            let ca = ca.clone();
            answering(&ca.clone(), move |role, csr| {
                let then = now - LEAF_LIFETIME * 2;
                answer(ca.sign_server_csr(role, csr, at(then)).unwrap())
            })
        };
        for (what, asker) in [
            ("another key", another_key),
            ("another CA", another_ca),
            ("expired", expired_answer),
        ] {
            let dir = tempfile::tempdir().unwrap();
            write(dir.path(), &ca, late(now));
            let on_disk = || std::fs::read(dir.path().join("controller.pem")).unwrap();
            let before = on_disk();
            // At start: kept, as after a failed renewal.
            let mut cert = ServerCert::load(dir.path(), ServerRole::Controller, &asker, now)
                .await
                .unwrap();
            assert_eq!(cert.chain_pem, before, "{what}");
            assert_eq!(on_disk(), before, "{what}");
            // At a check: not presented.
            let slot = cert.slot().unwrap();
            let held = slot.validity();
            let present = |c: &[u8], k: &[u8]| Ok(slot.replace(c, k)?);
            let r = cert.renew(dir.path(), &asker, now, present).await;
            assert!(r.is_err(), "{what}");
            assert_eq!(slot.validity(), held, "{what}");
            assert_eq!(cert.chain_pem, before, "{what}");
            assert_eq!(on_disk(), before, "{what}");
        }
    }
}
