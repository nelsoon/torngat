//! The controller's own server certificates, their serving half (#144 Q364 c): the control and
//! join endpoints' (`controller.pem`, for `controller.key`), the operators' API's, for its two
//! listeners (`platform-api.pem`, for `platform-api.key`, #571), and the customers' API's, for its two
//! (`api.pem`, for `api.key`): each in the `tls/` of the directory of the program that serves with it
//! ([`crate::serve`], [`crate::platform`], [`crate::tenant`]; [`ServerCert`]). A controller that stood down makes
//! the first pair in its own directory, for its pointing endpoint (`crate::run_void`).
//!
//! This half makes and keeps their keys and names no CA: it asks the controller program for each
//! certificate through `Server.Certificate`, with a CSR of the key ([`Asker`]), and checks the
//! answer's leaf before it writes or presents it (the key asked for, the cluster CA, exactly one
//! subject-alternative-name entry that is a DNS name equal to the role's, valid now; the chain
//! after the leaf is taken as it comes).
//! A missing pair is made at start: the key in memory, then the chain written, then the key. Each
//! is renewed for the same key once two thirds of its lifetime have passed (or once expired),
//! when `run` starts and then every [`CHECK_EVERY`] ([`Renewer`]). The endpoints present the new
//! one from their next handshake on. At start, a failed renewal is fatal only once the
//! certificate has expired.
//!
//! The node's own certificate is not this half's: the controller program re-signs it with the CA
//! it holds, in a task of its own (`crate::own_certs::OwnNode`, #144 S2-6a).

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use time::OffsetDateTime;
use torngat_controller::CertSlot;
use torngat_pki::{ServerRole, Validity, renew_due};
use torngat_seam::{Certificate, OpError};
use zeroize::Zeroizing;

use crate::{Res, replace_private};

/// How often a running controller checks whether its certificates are due for renewal.
pub(crate) const CHECK_EVERY: Duration = Duration::from_secs(3600);

/// The leaf (DER) of a PEM chain.
pub(crate) fn leaf(chain_pem: &[u8]) -> Res<Vec<u8>> {
    Ok(torngat_pki::pem_certs(chain_pem)?
        .into_iter()
        .next()
        .ok_or("no certificate")?)
}

fn validity(chain_pem: &[u8]) -> Res<Validity> {
    Ok(Validity::of(&leaf(chain_pem)?)?)
}

/// The files of a server certificate in their directory: the chain, then the key. The operators'
/// are not called `platform`: that is the cluster's platform key's name (`keys/platform.key`).
pub(crate) const fn files(role: ServerRole) -> (&'static str, &'static str) {
    match role {
        ServerRole::Controller => ("controller.pem", "controller.key"),
        ServerRole::Api => ("api.pem", "api.key"),
        ServerRole::Platform => ("platform-api.pem", "platform-api.key"),
    }
}

/// How an error names `file` in `dir`: with the directory's own name (`tls/api.key`).
fn named(dir: &Path, file: &str) -> String {
    let dir = dir.file_name().unwrap_or_default();
    Path::new(dir).join(file).display().to_string()
}

/// Removes from `dir` each pair whose chain another CA than the cluster's (`cluster_der`) signed,
/// with a warning: a pair of the cluster this node was in before it was set up again. A chain that
/// is not there or cannot be read is left ([`ServerCert::load`] says so). The key goes first: a
/// removal cut between the two is finished at the next start.
pub(crate) fn drop_other_clusters(dir: &Path, cluster_der: &[u8]) -> Res<()> {
    for role in [
        ServerRole::Controller,
        ServerRole::Api,
        ServerRole::Platform,
    ] {
        let (chain, key) = files(role);
        let Ok(held) = std::fs::read(dir.join(chain)) else {
            continue;
        };
        if leaf(&held).map_or(true, |l| torngat_pki::issued_by(&l, cluster_der)) {
            continue;
        }
        tracing::warn!(chain = %dir.join(chain).display(),
            "the {} certificate is of another cluster's CA: removed with its key", label(role));
        crate::remove_if_any(&dir.join(key))?;
        crate::remove_if_any(&dir.join(chain))?;
    }
    Ok(())
}

/// Removes `role`'s pair from `dir`, one that its program no longer serves with, and says so. The key
/// goes first: a removal cut between the two is finished at the next start.
pub(crate) fn remove(dir: &Path, role: ServerRole) -> Res<()> {
    let (chain, key) = files(role);
    let mut any = false;
    for f in [key, chain] {
        any |= crate::remove_if_any(&dir.join(f))?;
        // A write cut in the middle.
        any |= crate::remove_if_any(&dir.join(format!("{f}.tmp")))?;
    }
    if any {
        std::fs::File::open(dir)?.sync_all()?;
        tracing::info!(dir = %dir.display(),
            "the {} certificate and its key are removed: another program has its own", label(role));
    }
    Ok(())
}

/// Asks the chain missing for `role`'s key in `dir`, if there is one without it: a first start cut
/// between the two writes of [`make`], or, for the operators' API, a member that does not run the
/// services, which writes its key before the leader answers ([`crate::standby_api`]), and was given
/// them in between. Both there, or no key: nothing.
pub(crate) async fn finish(
    dir: &Path,
    role: ServerRole,
    asker: &Asker,
    now: OffsetDateTime,
) -> Res<()> {
    let (chain, key) = files(role);
    let (chain, key) = (dir.join(chain), dir.join(key));
    if chain.try_exists()? || !key.try_exists()? {
        return Ok(());
    }
    let key_pem = crate::promotion::key(&key)?;
    let (chain_pem, _) = asker.certificate(role, &key_pem, now).await?;
    replace_private(&chain, &chain_pem)?;
    tracing::info!("{} certificate made for the key held", label(role));
    Ok(())
}

/// `Server.Certificate` for a role and a CSR (DER), as this half asks it.
pub(crate) type Ask = Arc<
    dyn Fn(
            ServerRole,
            Vec<u8>,
        ) -> Pin<Box<dyn Future<Output = Result<Certificate, OpError>> + Send>>
        + Send
        + Sync,
>;

/// How this half gets a certificate: it asks, and checks the answer against the cluster CA's
/// certificate (DER).
pub(crate) struct Asker {
    ask: Ask,
    ca_der: Vec<u8>,
}

impl Asker {
    pub fn new(ca_der: Vec<u8>, ask: Ask) -> Self {
        Self { ask, ca_der }
    }

    /// `Server.Certificate` on `seam`, the controller's handle, which `with_ca` gave the
    /// operations.
    pub fn on_handle(seam: torngat_seam::Seam, ca_der: Vec<u8>) -> Self {
        Self::new(
            ca_der,
            Arc::new(move |role, csr| {
                let seam = seam.clone();
                Box::pin(async move { seam.server_certificate(role, csr).await })
            }),
        )
    }

    /// A certificate for `role` and the key `key_pem`, from a CSR of it: the chain (PEM) and its
    /// leaf's validity, once the leaf is for that key, of the cluster CA and valid at `now`.
    /// Anything else is an error, and nothing of the answer is kept.
    async fn certificate(
        &self,
        role: ServerRole,
        key_pem: &str,
        now: OffsetDateTime,
    ) -> Res<(Vec<u8>, Validity)> {
        let (_, key) = files(role);
        let csr = crate::promotion::csr(key_pem).map_err(|e| format!("{key}: {e}"))?;
        let key = torngat_pki::ca::csr_spki_der(&csr)?;
        let chain = (self.ask)(role, csr).await?.chain_pem.into_bytes();
        let l = leaf(&chain)?;
        let v = Validity::of(&l)?;
        if torngat_pki::spki_der(&l)? != key {
            return Err("the certificate signed is not for the key asked for".into());
        }
        if !torngat_pki::issued_by(&l, &self.ca_der) {
            return Err("the certificate signed is not of the cluster CA".into());
        }
        if !for_role_alone(&l, role)? {
            return Err(format!(
                "the certificate signed is not for {} alone",
                role.dns_name()
            )
            .into());
        }
        if !v.contains(now) {
            return Err(format!(
                "the certificate signed is not valid now ({} to {})",
                v.not_before, v.not_after
            )
            .into());
        }
        Ok((chain, v))
    }
}

/// Whether a certificate (DER) names `role` and nothing else: its subject alternative name holds
/// exactly one entry, a DNS name equal to the role's. Any other entry (an IP address, a URI, an
/// email address, a second name) refuses it; so does a name only in the subject.
fn for_role_alone(cert_der: &[u8], role: ServerRole) -> Res<bool> {
    use x509_parser::extensions::GeneralName;
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|_| "the certificate signed does not parse")?;
    let san = cert
        .subject_alternative_name()
        .map_err(|_| "the certificate signed has a bad subject alternative name")?;
    Ok(match san.map(|s| s.value.general_names.as_slice()) {
        Some([GeneralName::DNSName(name)]) => *name == role.dns_name(),
        _ => false,
    })
}

/// Makes a pair for `role` in `dir`, as `init` does but for who makes the key: a new key, here and
/// in memory only until the answer holds; then the key is written, then the chain (0600), each
/// through a temporary file: a start cut anywhere leaves nothing, the key alone, which the next
/// one asks a chain for ([`finish`]), or the pair, and never half a file.
async fn make(dir: &Path, role: ServerRole, asker: &Asker, now: OffsetDateTime) -> Res<()> {
    let key_pem = Zeroizing::new(torngat_pki::ca::node_key()?.serialize_pem());
    let (chain_pem, _) = asker.certificate(role, &key_pem, now).await?;
    let (chain, key) = files(role);
    replace_private(&dir.join(key), key_pem.as_bytes())?;
    replace_private(&dir.join(chain), &chain_pem)
}

/// One of the controller's server certificate chains (PEM) as its endpoints present it, and its key
/// (PEM).
pub(crate) struct ServerCert {
    pub role: ServerRole,
    pub chain_pem: Vec<u8>,
    pub key_pem: Zeroizing<String>,
}

impl ServerCert {
    /// Reads it from `dir` and renews it first if it is due. A renewal that fails leaves the
    /// current certificate in use while it is valid (with a warning), and fails once it expired.
    /// A missing or unreadable file is an error that names it.
    pub async fn load(
        dir: &Path,
        role: ServerRole,
        asker: &Asker,
        now: OffsetDateTime,
    ) -> Res<Self> {
        let read = |n: &str| {
            std::fs::read(dir.join(n)).map_err(|e| format!("{}: {e}", dir.join(n).display()))
        };
        let (chain, key) = files(role);
        let mut cert = Self {
            role,
            chain_pem: read(chain)?,
            key_pem: Zeroizing::new(
                String::from_utf8(read(key)?)
                    .map_err(|_| format!("{}: not a PEM key", dir.join(key).display()))?,
            ),
        };
        let current =
            validity(&cert.chain_pem).map_err(|e| format!("{}: {e}", dir.join(chain).display()))?;
        if renew_due(&current, now) {
            match cert.renewed(dir, asker, now).await {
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

    /// [`ServerCert::load`], after making the pair ([`make`]) if both files are absent (a voter's
    /// first start, or a pair an operator removed). One without the other is an error that names
    /// both.
    pub async fn load_or_issue(
        dir: &Path,
        role: ServerRole,
        asker: &Asker,
        now: OffsetDateTime,
    ) -> Res<Self> {
        let (chain, key) = files(role);
        let there = |n: &str| {
            dir.join(n)
                .try_exists()
                .map_err(|e| format!("{}: {e}", dir.join(n).display()))
        };
        match (there(chain)?, there(key)?) {
            (true, true) => {}
            (false, false) => {
                make(dir, role, asker, now).await?;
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
                let (present, missing) = (named(dir, present), named(dir, missing));
                return Err(format!(
                    "{present} is there without {missing}: remove {present} for a new pair to be made at start"
                )
                .into());
            }
        }
        Self::load(dir, role, asker, now).await
    }

    /// A slot presenting it. Refused if the key is not the certificate's.
    pub fn slot(&self) -> Res<Arc<CertSlot>> {
        let (chain, key) = files(self.role);
        let slot = CertSlot::from_pem(&self.chain_pem, self.key_pem.as_bytes())
            .map_err(|e| format!("{chain}, {key}: {e}"))?;
        Ok(Arc::new(slot))
    }

    /// A new certificate for the same key from `now`, written to `dir`.
    async fn renewed(&self, dir: &Path, asker: &Asker, now: OffsetDateTime) -> Res<Vec<u8>> {
        let (chain, v) = asker.certificate(self.role, &self.key_pem, now).await?;
        replace_private(&dir.join(files(self.role).0), &chain)?;
        tracing::info!(not_after = %v.not_after, "{} certificate renewed", label(self.role));
        Ok(chain)
    }

    /// Renews it if it is due at `now`, and hands it to `present`. It counts as current only once
    /// `present` took it: a failure is tried again at the next check. Whether it renewed it.
    pub async fn renew(
        &mut self,
        dir: &Path,
        asker: &Asker,
        now: OffsetDateTime,
        present: impl FnOnce(&[u8], &[u8]) -> Res<()>,
    ) -> Res<bool> {
        if !renew_due(&validity(&self.chain_pem)?, now) {
            return Ok(false);
        }
        let chain = self.renewed(dir, asker, now).await?;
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
        ServerRole::Platform => "operators' API",
    }
}

/// Keeps a program's server certificates renewed.
pub(crate) struct Renewer {
    /// Where the pairs are.
    pub dir: PathBuf,
    /// How the server certificates are asked for.
    pub asker: Asker,
    /// Each with the slot its listeners present it from.
    pub certs: Vec<(ServerCert, Arc<CertSlot>)>,
}

impl Renewer {
    /// Each at `now`; failures are logged, and tried again at the next check.
    pub async fn check(&mut self, now: OffsetDateTime) {
        for (cert, slot) in &mut self.certs {
            renew(cert, slot, &self.dir, &self.asker, now).await;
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

/// [`ServerCert::renew`] at a check, into `slot`; a failure is logged.
async fn renew(
    cert: &mut ServerCert,
    slot: &CertSlot,
    dir: &Path,
    asker: &Asker,
    now: OffsetDateTime,
) {
    let present = |chain: &[u8], key: &[u8]| Ok(slot.replace(chain, key)?);
    if let Err(e) = cert.renew(dir, asker, now, present).await {
        tracing::warn!(error = %e, "cannot renew the {} certificate", label(cert.role));
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const ROLES: [ServerRole; 3] = [
        ServerRole::Controller,
        ServerRole::Api,
        ServerRole::Platform,
    ];
    use crate::own_certs::{NodeCerts, OwnNode};
    use torngat_api::Name;
    use torngat_pki::{Ca, LEAF_LIFETIME};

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

    async fn load(pki: &Path, ca: &Ca, now: OffsetDateTime) -> Res<ServerCert> {
        ServerCert::load(pki, ServerRole::Controller, &by(ca, now), now).await
    }

    /// `Server.Certificate` as the controller program answers it, with `ca`, at `now`.
    fn by(ca: &Ca, now: OffsetDateTime) -> Asker {
        signing(ca, Some(now)).0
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

    #[tokio::test]
    async fn an_expired_controller_certificate_is_renewed_for_its_key_at_load() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::generate().unwrap();
        let now = now();
        let spki = write(dir.path(), &ca, expired(now));
        let cert = load(dir.path(), &ca, now).await.unwrap();
        let l = leaf(&cert.chain_pem).unwrap();
        assert!(Validity::of(&l).unwrap().contains(now));
        assert_eq!(torngat_pki::spki_sha256(&l).unwrap(), spki, "same key");
        let on_disk = std::fs::read(dir.path().join("controller.pem")).unwrap();
        assert_eq!(on_disk, cert.chain_pem, "written");
        // The endpoints can present it.
        torngat_controller::CertSlot::from_pem(&cert.chain_pem, cert.key_pem.as_bytes()).unwrap();
    }

    #[tokio::test]
    async fn a_failed_renewal_at_load_is_fatal_only_once_expired() {
        let ca = Ca::generate().unwrap();
        let now = now();
        // Still valid: the current one is used.
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), &ca, late(now));
        let before = std::fs::read(dir.path().join("controller.pem")).unwrap();
        block_writes(dir.path());
        let cert = load(dir.path(), &ca, now).await.unwrap();
        assert_eq!(cert.chain_pem, before);
        // Expired: refused.
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), &ca, expired(now));
        block_writes(dir.path());
        assert!(load(dir.path(), &ca, now).await.is_err());
    }

    /// The server certificates' renewer, and the node the controller program re-signs apart from
    /// it (#144 S2-6a), as `start_services` makes them.
    async fn renewer(
        dir: &Path,
        ca: Arc<Ca>,
        controller: Validity,
        node: Validity,
    ) -> (Renewer, OwnNode) {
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
        let cert = load(&pki, &ca, controller.not_before).await.unwrap();
        let slot = cert.slot().unwrap();
        let mut certs = vec![(cert, slot)];
        for role in [ServerRole::Api, ServerRole::Platform] {
            certs.push(api_pair(&pki, &ca, role, controller, controller.not_before).await);
        }
        let renewer = Renewer {
            certs,
            dir: pki,
            asker: signing(&ca, None).0,
        };
        let own = OwnNode {
            ca,
            store,
            node: name,
            node_certs: NodeCerts::File {
                path: ident.join("node.pem"),
                key: Box::new(torngat_agent::NodeKey::File(
                    key.serialize_pem().into_bytes(),
                )),
            },
        };
        (renewer, own)
    }

    /// The pair of `role`, valid as `v`, written in `dir` and loaded at `at`, as `run` loads it.
    async fn api_pair(
        dir: &Path,
        ca: &Ca,
        role: ServerRole,
        v: Validity,
        at: OffsetDateTime,
    ) -> (ServerCert, Arc<CertSlot>) {
        write_server(dir, ca, role, v);
        let cert = ServerCert::load(dir, role, &by(ca, at), at).await.unwrap();
        let slot = cert.slot().unwrap();
        (cert, slot)
    }

    async fn renew_controller(
        r: &mut Renewer,
        ca: &Ca,
        now: OffsetDateTime,
        present: impl FnOnce(&[u8], &[u8]) -> Res<()>,
    ) -> Res<bool> {
        let cert = &mut r.certs[0].0;
        cert.renew(&r.dir, &by(ca, now), now, present).await
    }

    #[tokio::test]
    async fn the_controller_certificate_is_renewed_at_two_thirds_and_retried_until_presented() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Arc::new(Ca::generate().unwrap());
        let start = now();
        let v = Validity::starting(start, LEAF_LIFETIME);
        let (mut r, own) = renewer(dir.path(), ca, v, v).await;
        let before = r.certs[0].0.chain_pem.clone();
        let ok = |_: &[u8], _: &[u8]| Ok(());
        assert!(
            !renew_controller(&mut r, &own.ca, start + LEAF_LIFETIME / 2, ok)
                .await
                .unwrap()
        );
        assert_eq!(r.certs[0].0.chain_pem, before, "not due");
        let due = start + LEAF_LIFETIME * 2 / 3;
        // Presenting it fails: not taken as current, so tried again.
        let refused = |_: &[u8], _: &[u8]| Err("refused".into());
        assert!(
            renew_controller(&mut r, &own.ca, due, refused)
                .await
                .is_err()
        );
        assert_eq!(r.certs[0].0.chain_pem, before);
        let presented = std::cell::RefCell::new(Vec::new());
        let take = |c: &[u8], _: &[u8]| {
            presented.replace(c.to_vec());
            Ok(())
        };
        assert!(renew_controller(&mut r, &own.ca, due, take).await.unwrap());
        assert_eq!(*presented.borrow(), r.certs[0].0.chain_pem);
        assert_eq!(
            validity(&r.certs[0].0.chain_pem).unwrap(),
            Validity::starting(due, LEAF_LIFETIME)
        );
        assert!(
            !renew_controller(&mut r, &own.ca, due, ok).await.unwrap(),
            "once"
        );
        own.store.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn the_controller_node_certificate_is_renewed_at_two_thirds_for_its_key() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Arc::new(Ca::generate().unwrap());
        let start = now();
        let v = Validity::starting(start, LEAF_LIFETIME);
        let (_, own) = renewer(dir.path(), ca, v, late(start)).await;
        let path = dir.path().join("identity").join("node.pem");
        let before = leaf(&std::fs::read(&path).unwrap()).unwrap();
        assert!(own.node(start).await.unwrap());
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
        assert!(!own.node(start).await.unwrap());
        // Past a year without a renewal in between, it is renewed again.
        let year = start + LEAF_LIFETIME + DAY;
        assert!(own.node(year).await.unwrap());
        let last = leaf(&std::fs::read(&path).unwrap()).unwrap();
        assert!(Validity::of(&last).unwrap().contains(year));
        own.store.shutdown().await.unwrap();
    }

    /// Each check renews every server certificate (the renewer's) and the node's (the controller
    /// program's own task since #144 S2-6a, checked at the same times), and a node re-sign that
    /// failed is tried again at the next check, without a restart.
    #[tokio::test]
    async fn each_check_renews_all_and_retries_a_failed_node_re_sign() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Arc::new(Ca::generate().unwrap());
        let now = now();
        let (mut r, own) = renewer(dir.path(), ca.clone(), late(now), expired(now)).await;
        // The APIs', as `run` loads them.
        r.certs.truncate(1);
        for role in [ServerRole::Api, ServerRole::Platform] {
            let pair = api_pair(&r.dir, &ca, role, late(now), now - DAY * 2).await;
            r.certs.push(pair);
        }
        let apis = [&r.certs[1], &r.certs[2]].map(|(cert, slot)| {
            let spki = torngat_pki::spki_sha256(&leaf(&cert.chain_pem).unwrap()).unwrap();
            (cert.role, slot.clone(), spki)
        });
        let slot = r.certs[0].1.clone();
        // The node's certificate cannot be written this time (as after a failure at start).
        let ident = dir.path().join("identity");
        let node_pem = ident.join("node.pem");
        let blocked = ident.join("node.pem.tmp");
        std::fs::create_dir(&blocked).unwrap();
        r.check(now).await;
        own.check(now).await;
        assert!(
            slot.validity().contains(now + DAY * 2),
            "controller renewed"
        );
        for (role, slot, spki) in apis {
            assert!(slot.validity().contains(now + DAY * 2), "{role:?} renewed");
            // For its own key, under its own name, written where `run` reads it.
            let held = leaf(&std::fs::read(r.dir.join(files(role).0)).unwrap()).unwrap();
            assert_eq!(Validity::of(&held).unwrap(), slot.validity());
            assert_eq!(torngat_pki::spki_sha256(&held).unwrap(), spki);
            assert_eq!(
                torngat_pki::subject(&held).unwrap(),
                torngat_pki::subject(&ca.issue_server(role).unwrap().cert_der).unwrap()
            );
        }
        let held = leaf(&std::fs::read(&node_pem).unwrap()).unwrap();
        assert!(!Validity::of(&held).unwrap().contains(now), "not yet");
        // The next check tries again, without a restart.
        std::fs::remove_dir(&blocked).unwrap();
        r.check(now).await;
        own.check(now).await;
        let held = leaf(&std::fs::read(&node_pem).unwrap()).unwrap();
        assert!(Validity::of(&held).unwrap().contains(now), "node re-signed");
        own.store.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn a_missing_api_pair_is_made_at_start_as_init_makes_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::generate().unwrap();
        let now = now();
        let made = ServerCert::load_or_issue(dir.path(), ServerRole::Api, &by(&ca, now), now)
            .await
            .unwrap();
        let slot = made.slot().unwrap();
        assert!(slot.validity().contains(now));
        let leaf_der = leaf(&made.chain_pem).unwrap();
        // What `init` wrote before #144 S2-6e: an `issue_server(Api)` certificate.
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
        let again = ServerCert::load_or_issue(dir.path(), ServerRole::Api, &by(&ca, now), now)
            .await
            .unwrap();
        assert_eq!(again.chain_pem, made.chain_pem);
    }

    #[tokio::test]
    async fn half_an_api_pair_is_refused() {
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
            let e = ServerCert::load_or_issue(dir.path(), ServerRole::Api, &by(&ca, now), now)
                .await
                .err()
                .unwrap()
                .to_string();
            assert!(e.contains(keep) && e.contains(gone), "{e}");
            assert!(!dir.path().join(gone).exists(), "nothing made");
        }
    }

    #[tokio::test]
    async fn a_missing_or_bad_api_certificate_is_an_error_that_names_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Ca::generate().unwrap();
        let now = now();
        let e = ServerCert::load(dir.path(), ServerRole::Api, &by(&ca, now), now)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("api.pem"), "{e}");
        std::fs::write(dir.path().join("api.pem"), "junk").unwrap();
        std::fs::write(dir.path().join("api.key"), "junk").unwrap();
        let e = ServerCert::load(dir.path(), ServerRole::Api, &by(&ca, now), now)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("api.pem"), "{e}");
        // A key that is not the certificate's.
        write_server(dir.path(), &ca, ServerRole::Api, late(now));
        let other = ca.issue_server(ServerRole::Api).unwrap().key_pem.unwrap();
        std::fs::write(dir.path().join("api.key"), other).unwrap();
        let cert = ServerCert::load(
            dir.path(),
            ServerRole::Api,
            &by(&ca, now - DAY * 2),
            now - DAY * 2,
        )
        .await
        .unwrap();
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

    /// N8 (#144 S2-6e): pairs of the cluster a node was in before it was set up again are removed
    /// at the serving program's start, chain and key; a pair of this cluster, a chain that cannot
    /// be read and a key without a chain stay. A removal cut after the key is finished.
    #[test]
    fn a_pair_of_another_cluster_is_removed() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let (ours, other) = (Ca::generate().unwrap(), Ca::generate().unwrap());
        write_server(
            d,
            &other,
            ServerRole::Platform,
            Validity::starting(now(), LEAF_LIFETIME),
        );
        write_server(
            d,
            &ours,
            ServerRole::Controller,
            Validity::starting(now(), LEAF_LIFETIME),
        );
        write_server(
            d,
            &other,
            ServerRole::Api,
            Validity::starting(now(), LEAF_LIFETIME),
        );
        drop_other_clusters(d, ours.cert_der()).unwrap();
        let there = |f: &str| d.join(f).exists();
        assert!(!there("api.pem") && !there("api.key"), "of another cluster");
        assert!(!there("platform-api.pem") && !there("platform-api.key"));
        assert!(there("controller.pem") && there("controller.key"), "ours");

        write_server(
            d,
            &other,
            ServerRole::Api,
            Validity::starting(now(), LEAF_LIFETIME),
        );
        std::fs::remove_file(d.join("api.key")).unwrap();
        drop_other_clusters(d, ours.cert_der()).unwrap();
        assert!(!there("api.pem"), "a removal cut short");

        for f in ["api.key", "controller.pem"] {
            std::fs::write(d.join(f), "not a certificate").unwrap();
        }
        drop_other_clusters(d, ours.cert_der()).unwrap();
        assert!(
            ["api.key", "controller.pem", "controller.key"]
                .iter()
                .all(|f| there(f))
        );
    }

    /// #144 S2-6e: a first start cut between the two files of a pair, or a member without the
    /// services that is given them between its API key's write and the leader's answer, holds a key
    /// without a chain: the chain is asked for that key, once, and the pair then loads; a refusal
    /// writes nothing. A chain without its key stays refused (`half_an_api_pair_is_refused`).
    #[tokio::test]
    async fn a_key_without_its_chain_is_finished_for_that_key() {
        for role in ROLES {
            finishes(role).await;
        }
    }

    async fn finishes(role: ServerRole) {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path();
        let (chain, key_file) = files(role);
        let ca = Ca::generate().unwrap();
        let (asker, asked) = signing(&ca, Some(now()));
        finish(d, role, &asker, now()).await.unwrap();
        assert!(asked.lock().unwrap().is_empty(), "asked with no key");
        // Damaged or empty: refused, the file named and nothing of it shown, and left as it is.
        for damaged in ["", "-----BEGIN damaged-text"] {
            std::fs::write(d.join(key_file), damaged).unwrap();
            let e = finish(d, role, &asker, now())
                .await
                .unwrap_err()
                .to_string();
            assert!(e.contains(&d.join(key_file).display().to_string()), "{e}");
            assert!(!e.contains("damaged-text"), "{e}");
            assert_eq!(std::fs::read_to_string(d.join(key_file)).unwrap(), damaged);
        }
        assert!(asked.lock().unwrap().is_empty(), "asked for a damaged key");
        let key = ca.issue_server(role).unwrap().key_pem.unwrap();
        std::fs::write(d.join(key_file), &key).unwrap();
        assert!(finish(d, role, &refusing(&ca), now()).await.is_err());
        assert!(!d.join(chain).exists());
        for _ in 0..2 {
            finish(d, role, &asker, now()).await.unwrap();
        }
        assert_eq!(asked.lock().unwrap().len(), 1);
        assert_eq!(std::fs::read(d.join(key_file)).unwrap(), key.as_bytes());
        ServerCert::load(d, role, &asker, now()).await.unwrap();
        std::fs::remove_file(d.join(key_file)).unwrap();
        finish(d, role, &asker, now()).await.unwrap();
        assert!(!d.join(key_file).exists(), "a key made for a chain");
    }

    /// #144 S2-6e, review round 1: a first start cut at any point of a pair's making is finished by
    /// the next one. A write that fails (a directory in its temporary file's place) stands for the
    /// cut: of the key, nothing is there; of the chain, the key alone, and the next start asks a
    /// chain for that key. Temporary files a cut left, half written, are replaced.
    #[tokio::test]
    async fn a_pair_cut_while_it_is_made_is_finished_at_the_next_start() {
        let ca = Ca::generate().unwrap();
        for role in ROLES {
            let dir = tempfile::tempdir().unwrap();
            let d = dir.path();
            let (chain, key) = files(role);
            let (asker, _) = signing(&ca, Some(now()));
            let start = async || {
                finish(d, role, &asker, now()).await?;
                ServerCert::load_or_issue(d, role, &asker, now()).await
            };
            let tmp = |f: &str| d.join(format!("{f}.tmp"));
            std::fs::create_dir(tmp(key)).unwrap();
            assert!(start().await.is_err());
            assert!(!d.join(key).exists() && !d.join(chain).exists());
            std::fs::remove_dir(tmp(key)).unwrap();
            std::fs::create_dir(tmp(chain)).unwrap();
            assert!(start().await.is_err());
            assert!(!d.join(chain).exists(), "a chain before its key");
            let held = std::fs::read_to_string(d.join(key)).unwrap();
            std::fs::remove_dir(tmp(chain)).unwrap();
            for f in [key, chain] {
                std::fs::write(tmp(f), "-----BEGIN").unwrap();
            }
            let made = start().await.unwrap();
            assert_eq!(*made.key_pem, held, "another key");
            made.slot().unwrap();
        }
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
        let (mut r, own) = renewer(dir.path(), ca.clone(), v, v).await;
        let (asker, asked) = signing(&ca, None);
        for role in ROLES {
            ServerCert::load_or_issue(&r.dir, role, &asker, now)
                .await
                .unwrap();
        }
        r.asker = asker;
        r.check(now).await;
        r.check(now + LEAF_LIFETIME / 2).await;
        assert!(asked.lock().unwrap().is_empty(), "asked");
        own.store.shutdown().await.unwrap();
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
        for role in ROLES {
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
        assert_eq!(asked.lock().unwrap().len(), 3, "one request per role");
        // Refused: neither file is written.
        let dir = tempfile::tempdir().unwrap();
        for role in ROLES {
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

    /// #144 Q364 c: an answer for another key, of another CA, not valid now, or for the other
    /// role (the same key and CA, the other name) is neither written nor presented: the file and
    /// the slot stay as they were, at start and at a check.
    #[tokio::test]
    async fn an_answer_that_is_not_for_its_key_is_neither_written_nor_presented() {
        let ca = Arc::new(Ca::generate().unwrap());
        let other_ca = Arc::new(Ca::generate().unwrap());
        let now = now();
        let at = move |t| Validity::starting(t, LEAF_LIFETIME);
        let signer = ca.clone();
        let another_key = answering(&ca, move |role, _| {
            let key = torngat_pki::ca::node_key().unwrap();
            let csr = torngat_pki::ca::node_csr(&key).unwrap();
            answer(signer.sign_server_csr(role, &csr, at(now)).unwrap())
        });
        let another_ca = answering(&ca, move |role, csr| {
            answer(other_ca.sign_server_csr(role, csr, at(now)).unwrap())
        });
        let signer = ca.clone();
        let expired_answer = answering(&ca, move |role, csr| {
            let then = now - LEAF_LIFETIME * 2;
            answer(signer.sign_server_csr(role, csr, at(then)).unwrap())
        });
        let signer = ca.clone();
        let other_role = answering(&ca, move |role, csr| {
            let other = match role {
                ServerRole::Controller => ServerRole::Api,
                ServerRole::Api | ServerRole::Platform => ServerRole::Controller,
            };
            answer(signer.sign_server_csr(other, csr, at(now)).unwrap())
        });
        for (what, asker) in [
            ("another key", another_key),
            ("another CA", another_ca),
            ("expired", expired_answer),
            ("the other role", other_role),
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

    /// #144 Q364 c: an answer names its role and nothing else: one entry in its subject
    /// alternative name, a DNS name, the role's. Refused: no such entry (none, or the name only in
    /// the subject), an extra DNS name, an extra IP address, the other role's name.
    #[test]
    fn an_answer_names_its_role_and_nothing_else() {
        use rcgen::{CertificateParams, DnType, KeyPair, SanType};
        let key = KeyPair::generate().unwrap();
        let cert = |sans: Vec<SanType>, cn: Option<&str>| {
            let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
            p.subject_alt_names = sans;
            if let Some(cn) = cn {
                p.distinguished_name.push(DnType::CommonName, cn);
            }
            p.self_signed(&key).unwrap().der().to_vec()
        };
        let dns = |n: &str| SanType::DnsName(n.try_into().unwrap());
        let ip = SanType::IpAddress("192.0.2.1".parse().unwrap());
        for role in ROLES {
            let name = role.dns_name();
            let other = match role {
                ServerRole::Controller => ServerRole::Api.dns_name(),
                ServerRole::Api | ServerRole::Platform => ServerRole::Controller.dns_name(),
            };
            assert!(for_role_alone(&cert(vec![dns(name)], Some(name)), role).unwrap());
            for (what, der) in [
                ("an empty SAN", cert(Vec::new(), None)),
                ("the name only in the subject", cert(Vec::new(), Some(name))),
                (
                    "an extra DNS name",
                    cert(vec![dns(name), dns("x.torngat")], Some(name)),
                ),
                (
                    "an extra IP address",
                    cert(vec![dns(name), ip.clone()], Some(name)),
                ),
                ("the other role", cert(vec![dns(other)], Some(other))),
            ] {
                assert!(!for_role_alone(&der, role).unwrap(), "{role:?}: {what}");
            }
        }
    }
}
