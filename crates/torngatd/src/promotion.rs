//! This node as a controller member that does not vote yet (an administrator gave it the role
//! `controller`; its record is a learner): once its copy of the store has data, its controller
//! certificate (`<node>.controller.torngat`, for a key made here, `member/controller.key`, which
//! never leaves the node), then the keys a leader needs, once, asked on the member's own peer
//! connection to the leader (`torngat_peer::keys::take`, authenticated with its member key: the
//! node's agent is not on their path; #144, S1-4), checked and written by
//! `torngat_controller::key_files`, and their ids reported in its status, which the leader compares
//! with its own before it marks the record `ready`.
//!
//! An attempt that fails waits before the next: [`FIRST_WAIT`] (one minute), doubling up to
//! [`LONGEST_WAIT`]. Each attempt the leader takes makes it prove this node's boot, and the
//! leader's store of nonces is shared by every proof: no tight loop.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use time::OffsetDateTime;
use torngat_store::NodeId;
use zeroize::Zeroizing;

use torngat_pki::ServerRole;

use crate::{Res, certs};

/// The wait after an attempt that failed: then doubled, up to [`LONGEST_WAIT`].
pub(crate) const FIRST_WAIT: Duration = Duration::from_secs(60);
/// The longest wait between two attempts.
pub(crate) const LONGEST_WAIT: Duration = Duration::from_secs(16 * 60);
/// Once it holds the keys and a certificate: how often the certificate is looked at for renewal.
const LOOK_EVERY: Duration = Duration::from_secs(3600);
/// How long the leader may take to answer for the keys: it proves this node's boot during the call
/// (up to 10 s for the node's answer), with linearizable reads and a write around it.
const TAKE_WAIT: Duration = Duration::from_secs(30);

/// The controller certificate's key (PEM, 0600) and chain (PEM), in the member directory: wiped
/// with the membership.
const CERT_KEY: &str = "controller.key";
const CERT_CHAIN: &str = "controller.pem";

/// Where an attempt got.
#[derive(Debug, PartialEq, Eq)]
enum Step {
    /// The store has no data yet: not a learner the leader can check.
    NoData,
    /// It holds the keys and a valid certificate.
    Done,
}

/// The loop of the module's documentation, for ever (the standby that runs it stops it). The
/// controller program asks its controller certificate through the node's agent (`agent`) and
/// reports the ids of the keys it holds to it (`reports`).
pub(crate) async fn run(
    data: PathBuf,
    agent: Arc<crate::program::Agent>,
    wired: Arc<torngat_peer::Wired>,
    reports: crate::program::Reports,
) {
    let mut wait = FIRST_WAIT;
    let mut last: Option<String> = None;
    let mut known = None;
    loop {
        let pause = match attempt(&data, &agent, &wired, &reports, &mut known).await {
            Ok(Step::Done) => {
                wait = FIRST_WAIT;
                last = None;
                LOOK_EVERY
            }
            Ok(Step::NoData) => FIRST_WAIT,
            Err(e) => {
                // Each new reason once: a refusal that stays is not logged at every attempt.
                let why = e.to_string();
                if last.as_deref() != Some(why.as_str()) {
                    tracing::warn!(error = %why,
                        "controller member: the controller certificate or the keys a leader \
                         needs are not held yet (tried again)");
                    last = Some(why);
                }
                let w = wait;
                wait = (wait * 2).min(LONGEST_WAIT);
                w
            }
        };
        tokio::time::sleep(pause).await;
    }
}

/// One attempt: the certificate if it has none valid for long, then the keys if it holds none.
/// `known`: the ids of the keys it holds, once read or written (the platform key is read from its
/// file once per start, not at each attempt). Everything that can fail is done before the keys are
/// asked for (they are given once): a write cut short brought to an end, the directories ready and
/// empty, the store's platform key id read.
async fn attempt(
    data: &Path,
    agent: &crate::program::Agent,
    wired: &torngat_peer::Wired,
    reports: &crate::program::Reports,
    known: &mut Option<torngat_api::node::ControllerKeys>,
) -> Res<Step> {
    use torngat_controller::key_files as keys;
    let ca_pem = agent.ca_pem();
    if known.is_none() {
        *known = held_at_start(data, ca_pem)?;
        reports.held_keys(known.clone());
    }
    if !torngat_peer::knows_voters(&wired.store).await? {
        return Ok(Step::NoData);
    }
    certificate(data, agent, wired.store.id()).await?;
    if known.is_none() {
        keys::prepare(data)?;
        let id = platform_key_id(wired).await?;
        let answer = torngat_peer::keys::take(&wired.dialer, &wired.store, TAKE_WAIT).await?;
        let secrets = keys::Secrets::take(answer)?;
        let ids = keys::install(data, ca_pem, &secrets, &id)?;
        tracing::warn!(ca_sha256 = %ids.ca_sha256, platform_key_id = %ids.platform_key_id,
            "controller member: holds the cluster CA's key and the platform key");
        reports.held_keys(Some(ids.clone()));
        *known = Some(ids);
    }
    Ok(Step::Done)
}

/// The ids of the keys this node holds, as it reports them from a start: a write cut short brought
/// to one of its ends first (none of the files, or all of them), then only what is in place. Keys
/// given and never written (the leader marked the record, then the answer was lost or this process
/// stopped before the write) are never reported: the record stays a `learner` (P1 of #144's step 1).
fn held_at_start(data: &Path, ca_pem: &str) -> Res<Option<torngat_api::node::ControllerKeys>> {
    torngat_controller::key_files::recover(data)?;
    Ok(torngat_controller::key_files::held(data, ca_pem)?)
}

/// The id of the platform key as the store records it, read on this replica behind the leader's
/// read index (a linearizable read).
async fn platform_key_id(wired: &torngat_peer::Wired) -> Res<String> {
    let deadline = tokio::time::Instant::now() + torngat_store::READ_TIMEOUT;
    let read = torngat_peer::read::ReadIndexClient::new(wired.dialer.clone(), wired.store.clone())
        .read(deadline)
        .await?;
    let v = read
        .get(&torngat_controller::keys::platform_key()?)?
        .ok_or("the store records no platform key")?;
    let rec: torngat_controller::volume_keys::PlatformKeyRecord = serde_json::from_slice(&v.value)?;
    Ok(rec.id)
}

/// Its controller certificate, kept in the member directory: asked for (with a CSR for its key,
/// made once and kept) through the agent when there is none, or once two thirds of its life have
/// passed.
async fn certificate(data: &Path, agent: &crate::program::Agent, id: NodeId) -> Res<()> {
    let dir = data.join("member");
    let chain = dir.join(CERT_CHAIN);
    if let Ok(pem) = std::fs::read(&chain)
        && let Some(leaf) = torngat_pki::pem_certs(&pem)?.first()
        && !torngat_pki::renew_due(&torngat_pki::Validity::of(leaf)?, OffsetDateTime::now_utc())
    {
        return Ok(());
    }
    crate::private_dir(&dir)?;
    let csr = csr(&key(&dir.join(CERT_KEY))?)?;
    let ours = torngat_pki::ca::csr_spki_sha256(&csr)?;
    // The call issues a peer certificate too, for the member key (the one pinned): not kept here.
    let peer_csr = crate::member_key::MemberKey::load(data, id)?.csr()?;
    let chain_pem = agent.controller_certificate(&csr, &peer_csr).await?;
    // Ours: for this key.
    let leaf = torngat_pki::pem_certs(chain_pem.as_bytes())?
        .into_iter()
        .next()
        .ok_or("an empty controller certificate chain")?;
    if !torngat_pki::digest_eq(&torngat_pki::spki_sha256(&leaf)?, &ours) {
        return Err("the controller certificate is not for this node's controller key".into());
    }
    crate::replace_private(&chain, chain_pem.as_bytes())?;

    tracing::info!("controller member: controller certificate written");
    Ok(())
}

/// On a node whose serving program serves with its own certificates (it said so,
/// `Serving.State`; the caller's condition): removes the certificates a leader issued it while it
/// did not run the services, each file if it is there: the controller certificate and its key
/// (`member/controller.*`), and the API certificate and its key of a release before #144 S2-6e
/// (`member/api.*`). The member directory is synced after. The files removed.
pub(crate) fn remove_leader_issued(data: &Path) -> Res<Vec<PathBuf>> {
    let dir = data.join("member");
    let mut removed = Vec::new();
    for file in [
        CERT_CHAIN,
        CERT_KEY,
        certs::files(ServerRole::Api).0,
        certs::files(ServerRole::Api).1,
    ] {
        let p = dir.join(file);
        if crate::remove_if_any(&p)? {
            tracing::warn!(path = %p.display(),
                "removed a certificate's file a leader issued (this node signs its own)");
            removed.push(p);
        }
    }
    if !removed.is_empty() {
        std::fs::File::open(&dir)
            .and_then(|f| f.sync_all())
            .map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    Ok(removed)
}

/// A member certificate's key at `path` (PEM: the controller certificate's, the API's): read, or
/// made and written (0600) once, through a temp file synced and renamed, so that a crash leaves
/// either no key or a whole one, never a part that no later start could read (a temp file left
/// by a cut write is replaced). One task makes each path's key (the promotion's for the
/// controller's, the API task's for the API's): a second writer of the same path would replace
/// the key silently, and a certificate issued for the first would no longer match it.
pub(crate) fn key(path: &Path) -> Res<Zeroizing<String>> {
    match std::fs::read_to_string(path) {
        Ok(pem) => {
            let pem = Zeroizing::new(pem);
            torngat_pki::ca::parse_node_key(&pem)
                .map_err(|e| format!("{}: {e}", path.display()))?;
            Ok(pem)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let pem = Zeroizing::new(torngat_pki::ca::node_key()?.serialize_pem());
            crate::replace_private(path, pem.as_bytes())?;
            Ok(pem)
        }
        Err(e) => Err(format!("{}: {e}", path.display()).into()),
    }
}

/// A CSR (DER) for the key in `pem`.
pub(crate) fn csr(pem: &str) -> Res<Vec<u8>> {
    Ok(torngat_pki::ca::node_csr(
        &torngat_pki::ca::parse_node_key(pem)?,
    )?)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    /// The waits between attempts start at one minute, never shorter.
    #[test]
    fn attempts_wait_at_least_a_minute() {
        assert!(FIRST_WAIT >= Duration::from_secs(60));
        assert!(LONGEST_WAIT >= FIRST_WAIT);
    }

    /// P1 (#144 step 1, S1-4): keys given and never written are never reported. Nothing written
    /// (the answer lost, or this process stopped before the write), or a write cut before any file
    /// was put in place (some temporary files, one of them short): nothing reported, and the
    /// temporary files are gone. Written whole: their ids.
    #[test]
    fn keys_never_written_are_never_reported() {
        use torngat_controller::key_files::{PKI_DIR, PLATFORM_KEY, prepare};
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let ca = torngat_pki::Ca::generate().unwrap();
        let platform = torngat_keys::PlatformKey::generate().unwrap();
        assert_eq!(held_at_start(d, ca.cert_pem()).unwrap(), None);
        prepare(d).unwrap();
        assert_eq!(held_at_start(d, ca.cert_pem()).unwrap(), None);
        // Cut while the temporary files were written.
        std::fs::write(d.join(PKI_DIR).join("ca.pem.new"), ca.cert_pem()).unwrap();
        std::fs::write(d.join(PKI_DIR).join("ca.key.new"), &ca.key_pem()[..10]).unwrap();
        assert_eq!(held_at_start(d, ca.cert_pem()).unwrap(), None);
        for dir in [d.join(PKI_DIR), d.join("keys")] {
            assert_eq!(
                std::fs::read_dir(&dir).unwrap().count(),
                0,
                "{}",
                dir.display()
            );
        }
        // Every file in place: reported, with their ids.
        crate::write_private(&d.join(PKI_DIR).join("ca.pem"), ca.cert_pem().as_bytes()).unwrap();
        crate::write_private(&d.join(PKI_DIR).join("ca.key"), ca.key_pem().as_bytes()).unwrap();
        crate::write_private(&d.join(PLATFORM_KEY), platform.encode().as_bytes()).unwrap();
        let ids = held_at_start(d, ca.cert_pem()).unwrap().unwrap();
        assert_eq!(
            (ids.ca_sha256, ids.platform_key_id),
            (
                torngat_pki::hex_sha256(ca.cert_der()),
                platform.id().to_owned()
            )
        );
    }

    /// The controller certificate's key is made once, 0600, and read back the same.
    #[test]
    fn the_controller_key_is_made_once_and_kept() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CERT_KEY);
        let a = key(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let b = key(&path).unwrap();
        assert_eq!(a, b);
        let spki = |pem: &str| torngat_pki::ca::csr_spki_sha256(&csr(pem).unwrap()).unwrap();
        assert_eq!(spki(&a), spki(&b));
    }

    /// A write of a member certificate's key cut short leaves its temp file (`<key>.tmp`, possibly
    /// half written), never a partial key: the next start makes a whole key, readable, 0600, and
    /// leaves no temp file. For the controller certificate's key and the API's.
    #[test]
    fn a_key_write_cut_short_leaves_no_partial_key() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        for name in [CERT_KEY, crate::standby_api::KEY] {
            let path = dir.path().join(name);
            let tmp = dir.path().join(format!("{name}.tmp"));
            std::fs::write(&tmp, "-----BEGIN PRIVATE KEY-----\nMIGH").unwrap();
            let pem = key(&path).unwrap();
            torngat_pki::ca::parse_node_key(&pem).unwrap();
            assert_eq!(std::fs::read_to_string(&path).unwrap(), *pem, "{name}");
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{name}");
            assert!(
                !tmp.exists(),
                "{name}: the temp file of a cut write is left"
            );
            assert_eq!(key(&path).unwrap(), pem, "{name}: made again");
        }
    }

    /// Once its serving program serves with certificates of its own (the caller's condition since
    /// #144 S2-6e: `the_desk_and_the_report_follow_the_serving_program` in `main.rs`; before, its
    /// own pair in `pki/`), a controller removes the controller certificate and key a leader
    /// issued it. Removed again after a removal cut short (one file left), and a call with
    /// nothing to remove changes nothing (the first controller, which never had them).
    #[test]
    fn the_leader_issued_controller_certificate_goes_once_the_node_signs_its_own() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        for dir in ["member", "pki"] {
            crate::private_dir(&d.join(dir)).unwrap();
        }
        let issued = [
            d.join("member").join(CERT_CHAIN),
            d.join("member").join(CERT_KEY),
        ];
        for p in &issued {
            std::fs::write(p, "leader-issued").unwrap();
        }
        // The member directory's other files stay, and `pki/`'s.
        let kept = [
            "pki/controller.pem",
            "pki/controller.key",
            "member/peer.pem",
        ];
        for f in kept {
            std::fs::write(d.join(f), "kept").unwrap();
        }
        assert_eq!(remove_leader_issued(d).unwrap(), issued.to_vec());
        assert!(issued.iter().all(|p| !p.exists()));
        for kept in kept {
            assert!(d.join(kept).exists(), "{kept}");
        }
        // Nothing left: nothing to do. A removal cut short: the rest goes.
        assert!(remove_leader_issued(d).unwrap().is_empty());
        std::fs::write(&issued[1], "leader-issued").unwrap();
        assert_eq!(remove_leader_issued(d).unwrap(), vec![issued[1].clone()]);
        // A node with no member directory at all.
        let first = tempfile::tempdir().unwrap();
        assert!(remove_leader_issued(first.path()).unwrap().is_empty());
    }

    /// #144 8c, cases 18 and 19: the API certificate and key a leader issued a member without the
    /// services in a release before #144 S2-6e (`member/api.*`) go with the controller pair, and
    /// alone when that pair is not there. A removal cut between the two files ends at the next
    /// call.
    #[test]
    fn the_leader_issued_api_certificate_goes_once_the_node_signs_its_own() {
        let (chain, key) = certs::files(ServerRole::Api);
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        crate::private_dir(&d.join("member")).unwrap();
        let member = |f: &str| d.join("member").join(f);
        let controller = [member(CERT_CHAIN), member(CERT_KEY)];
        let api = [member(chain), member(key)];
        for p in controller.iter().chain(&api) {
            std::fs::write(p, "leader-issued").unwrap();
        }
        let gone = remove_leader_issued(d).unwrap();
        assert_eq!(gone, [controller.to_vec(), api.to_vec()].concat());
        assert!(gone.iter().all(|p| !p.exists()));
        for p in &api {
            std::fs::write(p, "leader-issued").unwrap();
        }
        assert_eq!(remove_leader_issued(d).unwrap(), api.to_vec());
        // A removal cut short: the rest goes.
        std::fs::write(&api[1], "leader-issued").unwrap();
        assert_eq!(remove_leader_issued(d).unwrap(), vec![api[1].clone()]);
        assert!(remove_leader_issued(d).unwrap().is_empty());
    }
}
