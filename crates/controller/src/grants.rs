//! Which node may open a volume: the grants in its status (`torngat_api::storage::Grant`).
//!
//! One order each way, on every kind of storage:
//! - to open: the grant is stored at the next epoch; the node reads it, asks for the key with that
//!   epoch, opens the volume and reports it (`open`);
//! - to end: the grant is marked `ending`; the node reads that, closes the volume, detaches it and
//!   reports both; only then is the grant removed, and the volume may be granted again.
//!
//! So nothing is granted elsewhere before the node that had it said that it holds nothing. There is
//! no time limit: a node that does not answer keeps what it was granted. No storage refuses a node
//! for an older epoch: the epoch and the use tell this program, and the node, which grant
//! a report, a key request or an open volume belongs to.

use torngat_api::storage::{Grant, Volume, VolumePhase, VolumeStatus, VolumeUse};
use torngat_seam::{Seam, View};
use uuid::Uuid;

use crate::disks::changed;
use crate::keys;
use crate::scheduler::ScheduleError;
use crate::storage::modify;

/// What becomes of a volume's grants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Wanted {
    /// It is used on the node `node_uid`.
    On { node_uid: Uuid, used_for: VolumeUse },
    /// Nothing uses it.
    Nothing,
}

/// Brings the grants in `s` towards `wanted`, by one step; whether that changed anything. A volume
/// that is not released is not granted to another use, nor elsewhere.
pub(crate) fn settle(s: &mut VolumeStatus, wanted: Wanted) -> bool {
    let is_wanted = |g: &Grant| {
        let (node_uid, used_for) = (g.node_uid, g.used_for);
        wanted == Wanted::On { node_uid, used_for }
    };
    let mut changed = false;
    for g in s.grants.iter_mut().filter(|g| !g.ending && !is_wanted(g)) {
        g.ending = true;
        changed = true;
    }
    let Wanted::On { node_uid, used_for } = wanted else {
        return changed;
    };
    if !s.is_released() {
        return changed;
    }
    s.epoch = s.epoch.saturating_add(1);
    s.grants.push(Grant {
        node_uid,
        mode: used_for.mode(),
        epoch: s.epoch,
        used_for,
        open: false,
        ending: false,
    });
    true
}

/// The most volumes whose grants one pass changes, so that a backlog holds up neither the rest of the
/// pass nor the passes after it: the next one takes more.
const PASS_CAP: usize = 256;

/// The changes of grants of one pass.
pub(crate) struct Settling<'a> {
    seam: &'a Seam,
    view: View,
    left: usize,
}

impl<'a> Settling<'a> {
    pub(crate) fn new(seam: &'a Seam) -> Self {
        Self {
            seam,
            view: seam.view(),
            left: PASS_CAP,
        }
    }

    /// [`settle`] on the stored record of `v` ([`settle_volume`]), while this pass may still change some
    /// and its replica takes itself for the leader. Returns how many it changed.
    pub(crate) async fn settle(
        &mut self,
        v: &Volume,
        wanted: Wanted,
    ) -> Result<usize, ScheduleError> {
        if self.left == 0 || !self.view.believes_leader() {
            return Ok(0);
        }
        let changed = settle_volume(self.seam, v, wanted).await?;
        self.left = self.left.saturating_sub(changed);
        Ok(changed)
    }
}

/// [`settle`] on the stored record of `v`, unless it changed its user since `v` was read, or is being
/// deleted: its node closes it then, and there is nothing to grant. Returns how many it changed.
async fn settle_volume(seam: &Seam, v: &Volume, wanted: Wanted) -> Result<usize, ScheduleError> {
    let step = |v: &mut Volume| {
        v.metadata.delete_time.is_none()
            && matches!(v.status.phase, VolumePhase::Placed | VolumePhase::Ready)
            && settle(&mut v.status, wanted)
    };
    if !step(&mut v.clone()) {
        return Ok(0);
    }
    let key = keys::volume(&v.metadata.scope, &v.metadata.name)?;
    let as_read = (v.metadata.uid, v.status.attached_to);
    let written = modify(seam, &key, |cur: &mut Volume| {
        if (cur.metadata.uid, cur.status.attached_to) != as_read || !step(cur) {
            return false;
        }
        if let Err(e) = cur.status.validate() {
            tracing::error!(volume = %cur.metadata.uid, error = %e, "a volume's grants are left as they are");
            return false;
        }
        cur.metadata.etag = None;
        true
    });
    changed(written.await)
}

/// What a node reported of a volume and its grant.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Reported {
    /// The node that reports.
    pub node_uid: Uuid,
    /// The grant that it read: its epoch, and what it is for. 0 and `None`: it read none.
    pub epoch: u64,
    pub used_for: Option<VolumeUse>,
    /// It has the volume open under that grant.
    pub open: bool,
    /// It read the grant as ending, and holds nothing of the volume.
    pub released: bool,
}

/// Takes `r` into `s`. `false`: it speaks of a grant that the volume does not have, so nothing is
/// taken from it. The number alone does not decide: after a restore it may come a second time, for
/// another use.
pub(crate) fn report(s: &mut VolumeStatus, r: &Reported) -> bool {
    let at = s
        .grants
        .iter()
        .position(|g| (g.node_uid, g.epoch, Some(g.used_for)) == (r.node_uid, r.epoch, r.used_for));
    let Some(at) = at else {
        // One that has nothing open and gives nothing back says nothing of a grant.
        return !r.open && !r.released;
    };
    let grant = &mut s.grants[at];
    grant.open = r.open;
    if r.released && !r.open && grant.ending {
        s.grants.remove(at);
    }
    true
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use torngat_api::storage::VolumeMode;

    const NODE: Uuid = Uuid::from_u128(1);
    const OTHER_NODE: Uuid = Uuid::from_u128(2);
    const A: Uuid = Uuid::from_u128(10);
    const B: Uuid = Uuid::from_u128(11);

    fn on(node_uid: Uuid, instance: Uuid) -> Wanted {
        Wanted::On {
            node_uid,
            used_for: VolumeUse::Instance(instance),
        }
    }

    /// What node `node_uid` reports of the grant at `epoch` for `used_for`.
    fn says(node_uid: Uuid, epoch: u64, used_for: Uuid, open: bool, released: bool) -> Reported {
        Reported {
            node_uid,
            epoch,
            used_for: Some(VolumeUse::Instance(used_for)),
            open,
            released,
        }
    }

    /// A report of a node that read no grant.
    fn says_none(open: bool) -> Reported {
        Reported {
            node_uid: NODE,
            epoch: 0,
            used_for: None,
            open,
            released: false,
        }
    }

    fn settled(s: &mut VolumeStatus, wanted: Wanted) -> bool {
        let changed = settle(s, wanted);
        assert_eq!(s.validate(), Ok(()));
        changed
    }

    fn reported(s: &mut VolumeStatus, r: Reported) -> bool {
        let taken = report(s, &r);
        assert_eq!(s.validate(), Ok(()));
        taken
    }

    #[test]
    fn nothing_is_granted_elsewhere_before_the_first_node_closed() {
        let mut s = VolumeStatus::default();
        assert!(settled(&mut s, on(NODE, A)));
        assert!(!settled(&mut s, on(NODE, A)), "it has it");
        assert_eq!((s.epoch, s.grants.len()), (1, 1));
        assert!(reported(&mut s, says(NODE, 1, A, true, false)));
        // Wanted for B, also on another node: the first grant ends, and that is all that happens,
        // however often it is asked.
        for elsewhere in [on(OTHER_NODE, B), on(NODE, B), on(OTHER_NODE, A)] {
            settled(&mut s, elsewhere);
            assert_eq!(s.grants.len(), 1);
            assert!(s.grants[0].ending && s.grants[0].node_uid == NODE && s.is_open());
        }
        // Closed by a pass that had not read that it ends: it may still open it again.
        reported(&mut s, says(NODE, 1, A, false, false));
        assert!(!s.is_open());
        assert!(!settled(&mut s, on(OTHER_NODE, B)));
        assert!(!s.is_released());
        // Read as ending, closed and detached: granted at the next epoch.
        reported(&mut s, says(NODE, 1, A, false, true));
        assert!(s.is_released());
        assert!(settled(&mut s, on(OTHER_NODE, B)));
        let g = &s.grants[0];
        assert_eq!((g.node_uid, g.epoch, s.epoch), (OTHER_NODE, 2, 2));
        assert_eq!(g.used_for, VolumeUse::Instance(B));
    }

    /// A grant that did not end is not given back by a node that says so.
    #[test]
    fn a_grant_that_is_not_ending_is_not_removed() {
        let mut s = VolumeStatus::default();
        settled(&mut s, on(NODE, A));
        reported(&mut s, says(NODE, 1, A, false, true));
        assert_eq!(s.grants.len(), 1);
    }

    #[test]
    fn a_report_without_a_grant_changes_nothing() {
        let mut s = VolumeStatus::default();
        assert!(!reported(&mut s, says(NODE, 1, A, true, false)));
        assert!(!reported(&mut s, says_none(true)));
        assert_eq!(s, VolumeStatus::default());
        settled(&mut s, on(NODE, A));
        reported(&mut s, says(NODE, 1, A, true, false));
        settled(&mut s, Wanted::Nothing);
        let stood = s.clone();
        for (what, r) in [
            ("an epoch before", says(NODE, 0, A, false, true)),
            ("an epoch to come", says(NODE, 2, A, false, true)),
            ("another node", says(OTHER_NODE, 1, A, false, true)),
            ("another use", says(NODE, 1, B, false, true)),
            ("no grant", says_none(true)),
        ] {
            assert!(!reported(&mut s, r), "{what}");
            assert_eq!(s, stood, "{what}");
        }
        // Nothing open and nothing claimed: nothing to tell about, and nothing taken.
        assert!(reported(&mut s, says_none(false)));
        assert_eq!(s, stood);
    }

    /// A store restored from a backup counts the epochs again from an older value, so a grant may
    /// have the number of one that was given before the restore. What a node says of the older one is
    /// not taken for it: neither that it is open nor that it was given back.
    #[test]
    fn a_report_of_before_a_restore_is_not_taken_for_the_grant_of_the_same_epoch() {
        let backup = VolumeStatus::default();
        let mut s = backup.clone();
        settled(&mut s, on(NODE, A));
        reported(&mut s, says(NODE, 1, A, true, false));
        // Restored, and granted to B at the same number.
        let mut s = backup;
        settled(&mut s, on(NODE, B));
        assert_eq!(s.epoch, 1);
        assert!(!reported(&mut s, says(NODE, 1, A, true, false)));
        assert!(!s.is_open());
        settled(&mut s, Wanted::Nothing);
        assert!(!reported(&mut s, says(NODE, 1, A, false, true)));
        assert!(!s.is_released());
    }

    /// What a node says of one use is not taken for another of the same uid: the import of an image
    /// that it gives back is not the reading of that image.
    #[test]
    fn a_report_is_of_the_grant_s_whole_use() {
        let mut s = VolumeStatus::default();
        let node_uid = NODE;
        let used_for = VolumeUse::Read(A);
        settled(&mut s, Wanted::On { node_uid, used_for });
        settled(&mut s, Wanted::Nothing);
        let gives_back = |used_for| Reported {
            used_for: Some(used_for),
            ..says(NODE, 1, A, false, true)
        };
        assert!(!reported(&mut s, gives_back(VolumeUse::Import(A))));
        assert!(!s.is_released());
        assert!(reported(&mut s, gives_back(used_for)) && s.is_released());
    }

    /// One pass changes the grants of no more volumes than its cap, and the next goes on.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pass_changes_a_bounded_number_of_grants() {
        let (_dir, store) = crate::node_index::tests::store().await;
        let seam = Seam::scheduling(store.clone());
        let key = |i: usize| {
            let name = torngat_api::Name::new(format!("v{i}")).unwrap();
            keys::volume(&torngat_api::Scope::Platform, &name).unwrap()
        };
        for i in 0..4 {
            let v = serde_json::json!({
                "metadata": {"name": format!("v{i}"), "scope": {"kind": "platform"},
                             "uid": Uuid::now_v7(), "generation": 1},
                "spec": {"volume_type": "fast", "size_gib": 1},
                "status": {"phase": "ready"},
            });
            let value = serde_json::to_vec(&v).unwrap();
            let put = store.put(key(i), value, torngat_store::Precondition::None);
            put.await.unwrap();
        }
        let pass = async |left| {
            let mut settling = Settling {
                left,
                ..Settling::new(&seam)
            };
            let mut count = 0;
            for i in 0..4 {
                let v = store.get(&key(i)).await.unwrap().unwrap();
                let v: Volume = serde_json::from_slice(&v.value).unwrap();
                count += settling.settle(&v, on(NODE, A)).await.unwrap();
            }
            count
        };
        assert_eq!(pass(2).await, 2);
        assert_eq!(pass(1).await, 1, "the next ones");
        store.shutdown().await.unwrap();
    }

    /// A replica that does not take itself for the leader changes no grant; the one that leads does.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn only_the_leader_changes_grants() {
        use crate::node_index::tests::{settled_leader, three};
        let (_dirs, stores) = three().await;
        let leader = settled_leader(&stores, None).await;
        let name = torngat_api::Name::new("v").unwrap();
        let v: Volume = serde_json::from_value(serde_json::json!({
            "metadata": {"name": "v", "scope": {"kind": "platform"}, "uid": A, "generation": 1},
            "spec": {"volume_type": "fast", "size_gib": 1},
            "status": {"phase": "ready"},
        }))
        .unwrap();
        let key = keys::volume(&torngat_api::Scope::Platform, &name).unwrap();
        let value = serde_json::to_vec(&v).unwrap();
        let put = leader.put(key, value, torngat_store::Precondition::None);
        put.await.unwrap();
        let changed = async |s: &torngat_store::Store| {
            let seam = Seam::scheduling(s.clone());
            Settling::new(&seam).settle(&v, on(NODE, A)).await.ok()
        };
        for s in stores.iter().filter(|s| s.id() != leader.id()) {
            assert_eq!(changed(s).await, Some(0));
        }
        assert_eq!(changed(&leader).await, Some(1));
        for s in &stores {
            s.shutdown().await.unwrap();
        }
    }

    #[test]
    fn an_image_is_read_to_fill_and_written_to_import() {
        let mut s = VolumeStatus::default();
        let of = |used_for| Wanted::On {
            node_uid: NODE,
            used_for,
        };
        settled(&mut s, of(VolumeUse::Import(A)));
        assert_eq!(s.grants[0].mode, VolumeMode::Writer);
        // The same image, now read: the import's grant ends first.
        settled(&mut s, of(VolumeUse::Read(A)));
        assert!(s.grants.len() == 1 && s.grants[0].ending);
        let given_back = Reported {
            used_for: Some(VolumeUse::Import(A)),
            ..says(NODE, 1, A, false, true)
        };
        reported(&mut s, given_back);
        settled(&mut s, of(VolumeUse::Read(A)));
        assert_eq!((s.grants[0].mode, s.epoch), (VolumeMode::Reader, 2));
    }
}
