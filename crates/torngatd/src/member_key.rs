//! This member's own peer key (#144 step 1, S1-3): `member/peer-<id>.key`, an ECDSA P-256 key
//! (PKCS#8 PEM, 0600, in the 0700 member directory) that the controller side makes for itself and
//! that never leaves it. Its peer certificates are for it, never for the node key; the leader pins
//! its hash for the member's Raft id at the first issuance (`torngat_members::peerkeys`).
//!
//! - Same algorithm and parameters as the node's file key and the controller certificate's key
//!   (`torngat_pki::ca::node_key`): no new primitive.
//! - **One key per member id** (S1-6b): its file is named for the Raft id it was made for, and
//!   only that id's file is ever read. A later membership of the node (a new id) makes a key of
//!   its own: one key is never pinned for two ids.
//! - Made once, the first time a membership needs it (a join, `init`, `restore`), written durably
//!   (a temp file, synced, renamed, the directory synced) before any CSR for it leaves the node:
//!   a pinned key is never lost to a crash or a power cut. A first start cut short asks again
//!   with the same key (the leader may have pinned it already): nothing removes it while its
//!   membership is the node's.
//! - Removed with its membership: every wipe of the controller's directory removes the member
//!   directory whole (the end of a membership, what one left at the agent's start, `torngatd
//!   member reset`).
//! - Held in memory in a zeroize-on-drop buffer; its `Debug` shows nothing of it; it is never
//!   logged, nor named in an error.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use torngat_store::NodeId;
use zeroize::Zeroizing;

use crate::Res;

/// The file of member `id`'s key, in the member directory.
pub(crate) fn file(id: NodeId) -> String {
    format!("peer-{id}.key")
}

/// This member's peer key, read from its file.
#[derive(Clone)]
pub(crate) struct MemberKey {
    pem: Arc<Zeroizing<String>>,
    /// Its public key (DER SubjectPublicKeyInfo).
    spki: Vec<u8>,
}

impl std::fmt::Debug for MemberKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MemberKey(<redacted>)")
    }
}

/// Where member `id`'s key is kept in the controller's directory `data`.
pub(crate) fn path(data: &Path, id: NodeId) -> PathBuf {
    data.join(crate::member::MEMBER_DIR).join(file(id))
}

impl MemberKey {
    fn from_pem(pem: Zeroizing<String>) -> Res<Self> {
        let spki = torngat_pki::ca::node_key_spki(&pem)
            .map_err(|_| "the member key: not a P-256 key in PKCS#8 PEM")?;
        Ok(Self {
            pem: Arc::new(pem),
            spki,
        })
    }

    /// Member `id`'s key in `data`'s member directory; an error if there is none (a controller
    /// set up by an earlier release: set it up again).
    pub(crate) fn load(data: &Path, id: NodeId) -> Res<Self> {
        let path = path(data, id);
        match std::fs::read_to_string(&path) {
            Ok(pem) => Self::from_pem(Zeroizing::new(pem)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(format!(
                "{}: this member has no peer key of its own (set up by an earlier release, which \
                 this one does not run: set it up again)",
                path.display()
            )
            .into()),
            Err(e) => Err(format!("{}: {e}", path.display()).into()),
        }
    }

    /// Member `id`'s key in `data`'s member directory, made and written durably first if there is
    /// none.
    pub(crate) fn load_or_make(data: &Path, id: NodeId) -> Res<Self> {
        let path = path(data, id);
        match std::fs::read_to_string(&path) {
            Ok(pem) => return Self::from_pem(Zeroizing::new(pem)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", path.display()).into()),
        }
        if let Some(dir) = path.parent() {
            crate::private_dir(dir)?;
        }
        let pem = Zeroizing::new(torngat_pki::ca::node_key()?.serialize_pem());
        // A temp file, synced, renamed over, the directory synced: whole or not there.
        crate::replace_private(&path, pem.as_bytes())?;
        tracing::info!(member = id, "made this member's own peer key");
        Self::from_pem(pem)
    }

    /// Its public key (DER SubjectPublicKeyInfo).
    pub(crate) fn spki(&self) -> &[u8] {
        &self.spki
    }

    /// The SHA-256 (lowercase hex) of its public key: what the leader pins.
    pub(crate) fn spki_sha256(&self) -> String {
        torngat_pki::hex_sha256(&self.spki)
    }

    /// A CSR (DER) signed by it: what the leader signs a peer certificate from.
    pub(crate) fn csr(&self) -> Res<Vec<u8>> {
        Ok(torngat_pki::ca::node_csr(
            &torngat_pki::ca::parse_node_key(&self.pem)?,
        )?)
    }

    /// The key as rustls signs with it, for its peer certificate (`torngat_pki::PeerCert`).
    pub(crate) fn tls_key(&self) -> Res<Arc<dyn rustls::sign::SigningKey>> {
        use rustls::pki_types::PrivateKeyDer;
        use rustls::pki_types::pem::PemObject;
        let der = PrivateKeyDer::from_pem_slice(self.pem.as_bytes())
            .map_err(|_| "the member key: not a key in PEM")?;
        Ok(torngat_pki::tls::provider()
            .key_provider
            .load_private_key(der)?)
    }
}

#[cfg(test)]
impl MemberKey {
    /// A new key, in memory only (a test's member).
    pub(crate) fn generate() -> Self {
        #![allow(clippy::unwrap_used)]
        Self::from_pem(Zeroizing::new(
            torngat_pki::ca::node_key().unwrap().serialize_pem(),
        ))
        .unwrap()
    }

    /// Writes it as member `id`'s key in `data`, as [`MemberKey::load_or_make`] would have made
    /// it.
    pub(crate) fn write_to(&self, data: &Path, id: NodeId) {
        #![allow(clippy::unwrap_used)]
        crate::private_dir(&data.join(crate::member::MEMBER_DIR)).unwrap();
        crate::replace_private(&path(data, id), self.pem.as_bytes()).unwrap();
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    /// The member key is made once, whole and durable (0600, in a 0700 directory), read back the
    /// same, never written over; its CSR and its TLS key are for it; nothing of it shows in
    /// `Debug` (W1, #144: the member key is written durably).
    #[test]
    fn the_member_key_is_made_once_durably_and_kept() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        assert!(MemberKey::load(d.path(), 5).is_err(), "none yet");
        let a = MemberKey::load_or_make(d.path(), 5).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path(d.path(), 5)), 0o600);
        assert_eq!(mode(path(d.path(), 5).parent().unwrap()), 0o700);
        // No temp file left beside it.
        let names: Vec<_> = std::fs::read_dir(path(d.path(), 5).parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from(file(5))]);
        let pem = std::fs::read(path(d.path(), 5)).unwrap();
        let b = MemberKey::load_or_make(d.path(), 5).unwrap();
        let c = MemberKey::load(d.path(), 5).unwrap();
        assert_eq!(
            std::fs::read(path(d.path(), 5)).unwrap(),
            pem,
            "not written over"
        );
        assert_eq!(a.spki(), b.spki());
        assert_eq!(a.spki(), c.spki());
        assert_eq!(
            torngat_pki::ca::csr_spki_sha256(&a.csr().unwrap()).unwrap(),
            a.spki_sha256()
        );
        assert!(a.tls_key().is_ok());
        let shown = format!("{a:?}");
        assert_eq!(shown, "MemberKey(<redacted>)");
        assert!(!shown.contains("PRIVATE"));
        // A file that is not a P-256 key is refused, and its content is not in the error.
        std::fs::write(path(d.path(), 5), "-----BEGIN PRIVATE KEY-----\nAAAA\n").unwrap();
        let e = MemberKey::load_or_make(d.path(), 5)
            .unwrap_err()
            .to_string();
        assert!(!e.contains("AAAA"), "{e}");
    }

    /// S1-6b: a key is for one member id. Another id of the same node never reads it: it has none
    /// until one is made for it, and that one is another key, in another file.
    #[test]
    fn a_member_key_serves_one_member_id_only() {
        let d = tempfile::tempdir().unwrap();
        let five = MemberKey::load_or_make(d.path(), 5).unwrap();
        assert!(
            MemberKey::load(d.path(), 6).is_err(),
            "member 6 has no key yet"
        );
        let six = MemberKey::load_or_make(d.path(), 6).unwrap();
        assert_ne!(five.spki(), six.spki());
        assert_ne!(path(d.path(), 5), path(d.path(), 6));
        assert_eq!(MemberKey::load(d.path(), 5).unwrap().spki(), five.spki());
        assert_eq!(MemberKey::load(d.path(), 6).unwrap().spki(), six.spki());
    }
}
