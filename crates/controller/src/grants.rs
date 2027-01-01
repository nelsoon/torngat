//! Which node may open a volume: the grants in its status (`torngat_api::storage::Grant`).
//!
//! One order each way, on every kind of storage:
//! - to open: the grant is stored at the next epoch; the node reads it, asks for the key with that
//!   epoch, opens the volume and reports it (`held`);
//! - to end: the grant is marked `ending`; the node reads that, closes the volume, detaches it and
//!   reports both; only then is the grant removed, and the volume may be granted again.
//!
//! So nothing is granted elsewhere before the node that had it said that it holds nothing. There is
//! no time limit: a node that does not answer keeps what it was granted. No storage refuses a node
//! for an older epoch: the epoch and the uid of the use tell this program, and the node, which grant
//! a report, a key request or an open volume belongs to.

use torngat_api::storage::{Grant, Held, Volume, VolumePhase, VolumeStatus, VolumeUse};
use torngat_store::Kv;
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
    // Open since before the grants, for this use: an open volume never changed its use, and its pool
    // is on this node. So its node gets the grant that it would have had.
    let before = s.open && s.grants.is_empty();
    if !s.is_released() && !before {
        return changed;
    }
    s.epoch = s.epoch.saturating_add(1);
    let grant = Grant {
        node_uid,
        mode: used_for.mode(),
        epoch: s.epoch,
        used_for,
        ending: false,
    };
    if before {
        s.open = false;
        s.held = vec![Held::under(&grant)];
    }
    s.grants.push(grant);
    true
}

/// [`settle`] on the stored record of `v`, unless it changed its user since `v` was read, or is being
/// deleted: its node closes it then, and there is nothing to grant. Returns how many it changed.
pub(crate) async fn settle_volume(
    kv: &impl Kv,
    v: &Volume,
    wanted: Wanted,
) -> Result<usize, ScheduleError> {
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
    let written = modify(kv, &key, |cur: &mut Volume| {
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
    /// The grant that it read: its epoch, and the uid of what it is for. 0 and `None`: it read none.
    pub epoch: u64,
    pub used_for: Option<Uuid>,
    /// It has the volume open under that grant.
    pub open: bool,
    /// It read the grant as ending, and holds nothing of the volume.
    pub released: bool,
}

/// Takes `r` into `s`. `false`: it speaks of a grant that the volume does not have, so nothing is
/// taken from it. The number alone does not decide: after a restore it may come a second time, for
/// another use.
pub(crate) fn report(s: &mut VolumeStatus, r: &Reported) -> bool {
    let at = s.grants.iter().position(|g| {
        (g.node_uid, g.epoch, Some(g.used_for.uid())) == (r.node_uid, r.epoch, r.used_for)
    });
    let Some(at) = at else {
        let read_none = (r.epoch, r.used_for) == (0, None);
        if read_none && !r.open {
            s.open = false;
        }
        // One that read none and has nothing open says nothing of a grant.
        return read_none && !r.open && !r.released;
    };
    let under = Held::under(&s.grants[at]);
    if r.open {
        if !s.held.contains(&under) {
            s.held.push(under);
        }
        return true;
    }
    s.held.retain(|h| *h != under);
    if r.released && s.grants[at].ending {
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
            used_for: Some(used_for),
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

    fn open_before_grants() -> VolumeStatus {
        serde_json::from_str(r#"{"open": true}"#).unwrap()
    }

    /// A volume open since before the grants: its use goes on under a grant, without being closed;
    /// without a use, its node's closed report ends it. Neither stays for ever.
    #[test]
    fn a_volume_open_before_the_grants_gets_its_grant_or_is_closed() {
        let mut s = open_before_grants();
        assert!(settled(&mut s, on(NODE, A)));
        assert!(s.is_held_under(&s.grants[0]) && s.epoch == 1);
        assert!(!settled(&mut s, on(NODE, A)));
        // And ends as any other: a report of before the grant is not taken for it.
        settled(&mut s, Wanted::Nothing);
        reported(&mut s, says_none(false));
        assert!(!s.is_released());
        reported(&mut s, says(NODE, 1, A, false, true));
        assert!(s.is_released());

        let mut s = open_before_grants();
        assert!(!settled(&mut s, Wanted::Nothing));
        assert!(!reported(&mut s, says_none(true)) && s.is_open());
        assert!(reported(&mut s, says_none(false)));
        assert!(s.is_released());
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
        settled(&mut s, of(VolumeUse::Fill(A)));
        assert!(s.grants.len() == 1 && s.grants[0].ending);
        reported(&mut s, says(NODE, 1, A, false, true));
        settled(&mut s, of(VolumeUse::Fill(A)));
        assert_eq!((s.grants[0].mode, s.epoch), (VolumeMode::Reader, 2));
    }
}
