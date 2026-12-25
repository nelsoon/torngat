//! The controller program's own copy of its membership (#144 step 1, S1-6b; owner's decision
//! Q7 a, 2026-12-10): `member/membership.json` in its directory, written by the program alone,
//! from the first `hello` that names a current membership, before it opens anything of it.
//!
//! - **Its use:** a program started again while the agent's socket is down runs on it, without
//!   waiting for the agent (spec R-d). When a `hello` comes, it must name the same node, member id
//!   and cluster (otherwise refused: nothing opened, nothing wiped); its kind, address and whether
//!   it runs the controller's services are taken from that `hello` (a promotion, an address
//!   correction, a switch), and the first leader named (`bootstrap`) is never brought back once
//!   gone. An end is never acted on from the copy: only a `hello` that says it ends the program.
//! - **The cluster CA,** pinned from that first `hello` and kept across restarts: a later answer
//!   that names another is refused ([`torngat_local::client::ClientError::CaChanged`]).
//! - **The evidence that the membership ended** ([`Evidence`]), written durably before the program
//!   tells the agent it may end it (`leave_allowed`, `left`). The wipe (`torngatd controller-wipe`)
//!   empties the directory only with it, or with no copy at all (the program never ran there) and
//!   no store; the copy goes last, so that a wipe cut short is finished by the next one. Once
//!   recorded, the evidence is never taken back: each kind is a fact no later state undoes, but
//!   for a standby re-added under the same id (`meeting::Seen`), and for a `records` written by an
//!   earlier version, whose guard read the membership before what it had seen (#139): that one can
//!   be false, cannot be told from a true one, and stays until the membership ends or is reset.
//! - **One update at a time** in the process ([`UPDATE`]): each reads the copy, changes it and
//!   writes it whole under one lock, so that two never lose each other's change.
//!
//! Version 1, with a known answer (`the_membership_copy_known_answer`). Written whole and durably
//! (a temp file, synced, renamed, the directory synced). It holds no secret: names, ids, the
//! cluster CA's certificate.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use torngat_api::Name;
use torngat_local::message::{Certificate, Membership};
use torngat_store::NodeId;

use crate::Res;
use crate::member::{self, MemberConfig};

/// The copy's file, in the member directory.
pub(crate) const FILE: &str = "membership.json";
/// Its format version.
pub(crate) const VERSION: u32 = 1;

/// The program's own copy of its membership.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Kept {
    pub version: u32,
    /// The node's name.
    pub node: Name,
    /// The cluster CA's certificate (PEM), pinned from the first `hello`: never replaced.
    pub ca: String,
    /// The member section, in `node.json`'s form (its own version included).
    pub member: MemberConfig,
    /// Whether it runs the controller's services.
    pub services: bool,
    /// The program's own evidence that this membership ended, once it has it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<Evidence>,
}

/// The program's own evidence that its membership ended: what lets its directory be emptied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Evidence {
    /// Its replica, at a read behind the leader's read index, holds its record `removing` or
    /// `removed`, or holds it out of the committed membership after it held it in it.
    Records,
    /// The leader refuses its key as the key of a removed member.
    Refused,
    /// It answered `left` to a controller recovered alone (`torngatd recover-store`), on that
    /// controller's authenticated peer call.
    Left,
}

/// Where the copy is kept in the controller's directory `data`.
pub(crate) fn path(data: &Path) -> PathBuf {
    data.join(member::MEMBER_DIR).join(FILE)
}

/// A refusal to empty the directory: no evidence that its membership ended. `torngatd` ends with
/// [`crate::EXIT_NO_EVIDENCE`] on it.
#[derive(Debug)]
pub(crate) enum NoEvidence {
    /// The copy of member `.0` records no end.
    Copy(NodeId),
    /// A store with something in it, at `.0`, and no copy.
    Store(PathBuf),
}

impl std::fmt::Display for NoEvidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Copy(id) => write!(
                f,
                "member {id}: this controller program has no evidence of its own that its \
                 membership ended (its record removed on its copy of the store, the leader \
                 refusing it as removed, or its `left` to a controller recovered alone): nothing \
                 is wiped. If the membership is over for good, `torngatd member reset` clears it"
            ),
            Self::Store(store) => write!(
                f,
                "{}: a store, and no copy of its membership: this controller program has no \
                 evidence that its membership ended, nothing is wiped. If the membership is over \
                 for good, `torngatd member reset` clears it",
                store.display()
            ),
        }
    }
}

impl std::error::Error for NoEvidence {}

impl Kept {
    /// The copy of what `hello` named: `m` and its section.
    pub(crate) fn of(m: &Membership, section: MemberConfig) -> Self {
        Self {
            version: VERSION,
            node: m.node.clone(),
            ca: m.ca.as_str().to_owned(),
            member: section,
            services: m.services,
            ended: None,
        }
    }

    /// The copy in `data`, if there is one. One that does not read, or of another version, is
    /// refused: the program does not start on it.
    pub(crate) fn read(data: &Path) -> Res<Option<Self>> {
        let path = path(data);
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("{}: {e}", path.display()).into()),
        };
        let kept: Self = serde_json::from_slice(&bytes)
            .map_err(|e| format!("{}: not a membership copy: {e}", path.display()))?;
        if kept.version != VERSION || kept.member.version != member::VERSION {
            return Err(format!(
                "{}: a membership copy of version {} (section {}), which this release does not \
                 read",
                path.display(),
                kept.version,
                kept.member.version
            )
            .into());
        }
        kept.member.uid()?;
        kept.ca()?;
        Ok(Some(kept))
    }

    /// Writes it in `data`, whole and durably, under [`UPDATE`].
    pub(crate) fn write(&self, data: &Path) -> Res<()> {
        let _one = UPDATE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.write_held(data)
    }

    /// [`Kept::write`] with [`UPDATE`] held by the caller.
    fn write_held(&self, data: &Path) -> Res<()> {
        crate::private_dir(&data.join(member::MEMBER_DIR))?;
        crate::replace_private(&path(data), &serde_json::to_vec(self)?)
    }

    /// The cluster CA it pinned.
    pub(crate) fn ca(&self) -> Res<Certificate> {
        Ok(Certificate::try_from(self.ca.clone())?)
    }

    /// The copy once a `hello` named `m` with `section`: the same node, member id and cluster, or
    /// refused (the CA is checked by the client, which pinned this copy's). Its kind, address and
    /// services are the `hello`'s; its first leader stays only while both name one.
    pub(crate) fn taking(&self, m: &Membership, section: MemberConfig) -> Res<Self> {
        if m.node != self.node
            || section.id != self.member.id
            || section.cluster != self.member.cluster
        {
            return Err(format!(
                "the agent names member {} of cluster {} on node {}, not this program's own \
                 member {} of cluster {} on node {}: refused, nothing opened and nothing wiped",
                section.id, section.cluster, m.node, self.member.id, self.member.cluster, self.node
            )
            .into());
        }
        let bootstrap = self
            .member
            .bootstrap
            .as_ref()
            .and(section.bootstrap.clone());
        Ok(Self {
            member: MemberConfig {
                bootstrap,
                ..section
            },
            services: m.services,
            ..self.clone()
        })
    }
}

/// One update of the copy at a time in this process (S1-6b fix round 1): the program's tasks
/// that change it (the end's record, the first leader's removal) each read it, change it and
/// write it whole under this lock; the start's write (a `hello` taken), before any of them runs,
/// takes it too.
static UPDATE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Changes the copy in `data` with `change` under [`UPDATE`]: written when `change` gives one
/// that differs from what was read. Nothing without a copy.
fn update(data: &Path, change: impl FnOnce(&Kept) -> Res<Option<Kept>>) -> Res<()> {
    let _one = UPDATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(kept) = Kept::read(data)? else {
        return Ok(());
    };
    match change(&kept)? {
        Some(changed) if changed != kept => changed.write_held(data),
        _ => Ok(()),
    }
}

/// Records `why` as the evidence that member `id`'s membership ended, in the copy in `data`
/// (written durably before the caller tells the agent). Nothing to record without a copy (the
/// wipe needs no evidence then); a copy of another member is refused. Evidence already recorded
/// stays as it is.
pub(crate) fn record_end(data: &Path, id: NodeId, why: Evidence) -> Res<()> {
    update(data, |kept| {
        if kept.member.id != id {
            return Err(format!(
                "the end of member {id} is not this program's to record (member {})",
                kept.member.id
            )
            .into());
        }
        if kept.ended.is_some() {
            return Ok(None);
        }
        tracing::warn!(member = id, evidence = ?why, "this membership ended: recorded");
        Ok(Some(Kept {
            ended: Some(why),
            ..kept.clone()
        }))
    })
}

/// Removes the first leader from the copy in `data`, once member `id`'s store has applied its own
/// addition (as the agent does in `node.json`): never taken again, the agent away or not.
pub(crate) fn clear_bootstrap(data: &Path, id: NodeId) -> Res<()> {
    update(data, |kept| {
        Ok((kept.member.id == id).then(|| {
            let mut kept = kept.clone();
            kept.member.bootstrap = None;
            kept
        }))
    })
}

/// Whether the copy in `data` is member `id`'s and records the evidence that its membership ended.
/// A copy that cannot be read records nothing here.
pub(crate) fn ended(data: &Path, id: NodeId) -> bool {
    matches!(Kept::read(data), Ok(Some(k)) if k.member.id == id && k.ended.is_some())
}

/// Whether the directory `data` may be emptied: a copy that holds the evidence of its end
/// ([`NoEvidence`] otherwise), or no copy (the program never ran there) and no store with
/// anything in it (a copy lost while a store stays is no evidence: refused).
pub(crate) fn wipe_allowed(data: &Path) -> Res<()> {
    match Kept::read(data)? {
        Some(k) if k.ended.is_none() => Err(Box::new(NoEvidence::Copy(k.member.id))),
        Some(_) => Ok(()),
        None => {
            let store = member::store_dir(data);
            let empty = match std::fs::read_dir(&store) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
                Err(e) => return Err(format!("{}: {e}", store.display()).into()),
                Ok(mut entries) => entries.next().is_none(),
            };
            if empty {
                return Ok(());
            }
            Err(Box::new(NoEvidence::Store(store)))
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use torngat_api::node::{MemberKind, MemberLeader};
    use torngat_store::ClusterUid;

    /// The CA's PEM as the copy carries it: text. Its form is checked when the copy is read
    /// (`the_copy_is_written_durably_and_another_version_is_refused`), not by the known answer.
    const CA: &str = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";

    /// The copy of member 5 (a standby) of node `s2`, with a CA of the test's own.
    pub(crate) fn sample(ca_pem: &str) -> Kept {
        Kept {
            version: VERSION,
            node: Name::new("s2").unwrap(),
            ca: ca_pem.to_owned(),
            member: MemberConfig {
                kind: MemberKind::NonVoting,
                address: Some("192.0.2.2:7445".parse().unwrap()),
                bootstrap: Some(MemberLeader {
                    id: 1,
                    node: Name::new("ctl").unwrap(),
                    address: "192.0.2.1:7445".parse().unwrap(),
                    spki_sha256: "ab".repeat(32),
                }),
                ..MemberConfig::controller(5, ClusterUid::from_bytes([0x11; 16]))
            },
            services: false,
            ended: None,
        }
    }

    fn ca_pem() -> String {
        torngat_pki::Ca::generate().unwrap().cert_pem().to_string()
    }

    /// The at-rest form of version 1, byte for byte: a known answer, only ever added to. Unknown
    /// fields and other versions are refused.
    #[test]
    fn the_membership_copy_known_answer() {
        let mut k = sample(CA);
        let json = serde_json::to_string(&k).unwrap();
        let want = concat!(
            r#"{"version":1,"node":"s2","#,
            r#""ca":"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n","#,
            r#""member":{"version":1,"id":5,"cluster":"11111111111111111111111111111111","#,
            r#""kind":"non_voting","address":"192.0.2.2:7445","#,
            r#""bootstrap":{"id":1,"node":"ctl","address":"192.0.2.1:7445","#,
            r#""spki_sha256":"abababababababababababababababababababababababababababababababab"}},"#,
            r#""services":false}"#
        );
        assert_eq!(json, want);
        assert_eq!(serde_json::from_str::<Kept>(&json).unwrap(), k);
        for (evidence, word) in [
            (Evidence::Records, "records"),
            (Evidence::Refused, "refused"),
            (Evidence::Left, "left"),
        ] {
            k.ended = Some(evidence);
            let json = serde_json::to_string(&k).unwrap();
            assert!(
                json.ends_with(&format!(r#""services":false,"ended":"{word}"}}"#)),
                "{json}"
            );
            assert_eq!(serde_json::from_str::<Kept>(&json).unwrap(), k);
        }
        assert!(serde_json::from_str::<Kept>(&want.replace("}}", r#"},"x":1}"#)).is_err());
    }

    /// The copy is written whole (0600, in the 0700 member directory, no temp file left) and read
    /// back; one of another version, of its section's, or that does not parse is refused; none is
    /// `None`.
    #[test]
    fn the_copy_is_written_durably_and_another_version_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        assert_eq!(Kept::read(d.path()).unwrap(), None);
        let k = sample(&ca_pem());
        k.write(d.path()).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path(d.path())), 0o600);
        assert_eq!(mode(path(d.path()).parent().unwrap()), 0o700);
        let names: Vec<_> = std::fs::read_dir(path(d.path()).parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from(FILE)]);
        assert_eq!(Kept::read(d.path()).unwrap(), Some(k.clone()));
        for broken in [
            Kept {
                version: 2,
                ..k.clone()
            },
            Kept {
                member: MemberConfig {
                    version: 2,
                    ..k.member.clone()
                },
                ..k.clone()
            },
            Kept {
                ca: "not a certificate".into(),
                ..k.clone()
            },
        ] {
            std::fs::write(path(d.path()), serde_json::to_vec(&broken).unwrap()).unwrap();
            assert!(Kept::read(d.path()).is_err(), "{broken:?}");
        }
        std::fs::write(path(d.path()), b"{").unwrap();
        assert!(Kept::read(d.path()).is_err());
    }

    /// A `hello` that names another node, member id or cluster is refused; its kind, address and
    /// services are taken; the first leader is never brought back once gone (nor kept once the
    /// agent removed it); the evidence and the CA stay.
    #[test]
    fn a_hello_is_taken_only_for_the_copy_s_own_membership() {
        let ca = ca_pem();
        let mut k = sample(&ca);
        k.ended = Some(Evidence::Records);
        let m = Membership {
            node: k.node.clone(),
            ca: Certificate::try_from(ca_pem()).unwrap(),
            member: None,
            services: true,
            end: false,
        };
        let section = MemberConfig {
            kind: MemberKind::Controller,
            address: Some("192.0.2.9:7445".parse().unwrap()),
            ..k.member.clone()
        };
        let taken = k.taking(&m, section.clone()).unwrap();
        assert_eq!(taken.member, section);
        assert!(taken.services);
        assert_eq!((taken.ca.as_str(), taken.ended), (ca.as_str(), k.ended));
        let gone = MemberConfig {
            bootstrap: None,
            ..section.clone()
        };
        assert_eq!(k.taking(&m, gone.clone()).unwrap().member.bootstrap, None);
        let cleared = Kept {
            member: MemberConfig {
                bootstrap: None,
                ..k.member.clone()
            },
            ..k.clone()
        };
        assert_eq!(
            cleared
                .taking(&m, section.clone())
                .unwrap()
                .member
                .bootstrap,
            None,
            "brought back"
        );
        for other in [
            MemberConfig {
                id: 6,
                ..section.clone()
            },
            MemberConfig {
                cluster: "22".repeat(16),
                ..section.clone()
            },
        ] {
            let e = k.taking(&m, other).unwrap_err().to_string();
            assert!(e.contains("refused"), "{e}");
        }
        let elsewhere = Membership {
            node: Name::new("s3").unwrap(),
            ..m
        };
        assert!(k.taking(&elsewhere, section).is_err());
    }

    /// The evidence is recorded once, for the copy's own member only, durably; the first leader is
    /// cleared for its member only; the wipe is allowed with no copy or with the evidence, and
    /// refused otherwise.
    #[test]
    fn the_wipe_needs_the_copy_s_evidence() {
        let d = tempfile::tempdir().unwrap();
        wipe_allowed(d.path()).unwrap();
        record_end(d.path(), 5, Evidence::Left).unwrap();
        assert_eq!(Kept::read(d.path()).unwrap(), None, "nothing made");
        sample(&ca_pem()).write(d.path()).unwrap();
        let e = wipe_allowed(d.path()).unwrap_err();
        assert!(e.is::<NoEvidence>(), "{e}");
        assert!(record_end(d.path(), 6, Evidence::Records).is_err());
        clear_bootstrap(d.path(), 6).unwrap();
        assert!(
            Kept::read(d.path())
                .unwrap()
                .unwrap()
                .member
                .bootstrap
                .is_some()
        );
        clear_bootstrap(d.path(), 5).unwrap();
        assert!(
            Kept::read(d.path())
                .unwrap()
                .unwrap()
                .member
                .bootstrap
                .is_none()
        );
        assert!(wipe_allowed(d.path()).is_err());
        record_end(d.path(), 5, Evidence::Refused).unwrap();
        record_end(d.path(), 5, Evidence::Left).unwrap();
        assert_eq!(
            Kept::read(d.path()).unwrap().unwrap().ended,
            Some(Evidence::Refused),
            "the first kept"
        );
        wipe_allowed(d.path()).unwrap();
    }

    /// S1-6b fix round 1: with no copy, the wipe is refused while the store holds anything (a
    /// copy lost beside a store is no evidence); an empty or missing store lets it go.
    #[test]
    fn without_a_copy_the_wipe_is_refused_beside_a_store() {
        let d = tempfile::tempdir().unwrap();
        let store = member::store_dir(d.path());
        std::fs::create_dir_all(&store).unwrap();
        wipe_allowed(d.path()).unwrap();
        std::fs::write(store.join("cluster"), b"x").unwrap();
        let e = wipe_allowed(d.path()).unwrap_err();
        assert!(e.to_string().contains("no copy"), "{e}");
        assert!(e.to_string().contains("member reset"), "{e}");
    }

    /// S1-6b fix round 1: two updates of the copy at once (the end's record and the first
    /// leader's removal, from two tasks) both stay: neither writes over the other's change.
    #[test]
    fn two_updates_of_the_copy_at_once_both_stay() {
        let d = tempfile::tempdir().unwrap();
        let pem = ca_pem();
        for round in 0..40 {
            sample(&pem).write(d.path()).unwrap();
            let both = std::sync::Barrier::new(2);
            std::thread::scope(|s| {
                s.spawn(|| {
                    both.wait();
                    clear_bootstrap(d.path(), 5).unwrap();
                });
                s.spawn(|| {
                    both.wait();
                    record_end(d.path(), 5, Evidence::Records).unwrap();
                });
            });
            let k = Kept::read(d.path()).unwrap().unwrap();
            assert_eq!(
                (k.member.bootstrap.is_none(), k.ended),
                (true, Some(Evidence::Records)),
                "round {round}: a change lost"
            );
        }
    }
}
