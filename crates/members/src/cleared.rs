//! The cleared mark of a member record (role removal, RR-1): `platform/raft/cleared/<id>`, which
//! says that the cluster stopped waiting for member `<id>`'s node to finish removing that
//! membership, how and when.
//!
//! A small JSON value with a format version, `{"version":1,"how":"reported","time":"<rfc3339>"}`,
//! and for an administrator's act (`forced`, `forgotten`) optionally `"by"`: the fingerprint of the
//! administrator's key, as the API writes it (`torngatk1-sha256:<64 lowercase hex>`,
//! [`torngat_pki::admin::AdminFingerprint`], #141). **Version 2** is the same with a `by` that is
//! no key's but a person's ([`Author`], #557), and is written for those alone. A value of another
//! version or shape (an unknown field, an unknown `how`, a `by` that is empty, of another form or
//! of the other version's, or on a mark no administrator made) is refused, never read as something
//! else.
//!
//! The rules:
//!
//! 1. **Only for a member record that ended** ([`mark`]): the record is read first, and a mark is
//!    written only for one `removed`, or one `removing` when a restore writes it (`restore`). A
//!    removed record never changes again, and one `removing` only becomes `removed`, so what was
//!    read still holds when the mark is written.
//! 2. **Written once**: with "absent" as the precondition. A second write for an id reads the
//!    first mark and changes nothing; nothing here changes or deletes a mark.
//! 3. **A mark that cannot be read decides nothing** ([`crate::Members::cleared`] gives an error
//!    for it): a reader takes it neither as a mark nor as its absence.
//! 4. **It says nothing about keys.** It records that the cluster stopped waiting, not what the
//!    node holds: a mark `forced` or `forgotten` is written while the node may still hold its
//!    copy of the store and, for a controller, the cluster CA's key and the platform key.
//!
//! Who writes one (role removal, RR-3 and RR-4): the leader's removal pass
//! (`torngat_controller::removals`, `reported` and `never_joined`, from the stored facts and the
//! node's own report), `restore` (`restore`, for each record of the backup that has none), and an
//! administrator's force or forget through the API ([`end_wait`]: `forced`, `forgotten`, with the
//! key the API connection's client proved). Who reads one: the member gate
//! ([`crate::admit::gate`], [`crate::create`]), which makes no new member for a node while a
//! removed record of it has none, and what the API shows of a removal
//! ([`crate::removal::shown`]).

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::node::{MemberKind, MemberState};
use torngat_pki::admin::AdminFingerprint;
use torngat_store::{Condition, Key, KeyError, NodeId, Prefix, Store};

use crate::proved::{self, PutError};
use crate::{ATTEMPTS, FormatError, MemberError, bad_form, decode, format_error, record_key};

/// The format version of a mark, of an administrator key or of nobody.
pub const MARK_VERSION: u32 = 1;

/// The format version of a mark by a person.
pub const MARK_VERSION_PERSON: u32 = 2;

/// What a mark is called in an error.
pub(crate) const WHAT: crate::Form = crate::Form::ClearedMark;

/// The mark of member `id`: `platform/raft/cleared/<id>`.
pub fn mark_key(id: NodeId) -> Result<Key, KeyError> {
    Key::new("platform", ["raft", "cleared", &id.to_string()])
}

/// Every mark: `platform/raft/cleared`.
pub fn marks_prefix() -> Result<Prefix, KeyError> {
    Prefix::new("platform", ["raft", "cleared"])
}

/// The Raft id in a mark's key, if `key` is one.
pub fn mark_id_of(key: &Key) -> Option<NodeId> {
    crate::decimal_id(key.as_str().strip_prefix("platform/raft/cleared/")?)
}

/// What ended the wait.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum How {
    /// The node reported that it cleared that membership.
    Reported,
    /// The record never got a peer key pinned and the node reports holding nothing.
    NeverJoined,
    /// An administrator's `torngat member forget`.
    Forgotten,
    /// An administrator's forced removal.
    Forced,
    /// `torngatd restore`: the restored cluster has a new uid, so no node can report the old ids.
    Restore,
}

impl How {
    /// Whether an administrator ended the wait (`forced`, `forgotten`), not the node's report or
    /// the store's own facts.
    pub fn by_administrator(self) -> bool {
        matches!(self, How::Forced | How::Forgotten)
    }

    /// Its name, as it is stored and shown (`torngat_api::node::HOW_REPORTED`, ...).
    pub fn token(self) -> &'static str {
        use torngat_api::node as n;
        match self {
            How::Reported => n::HOW_REPORTED,
            How::NeverJoined => n::HOW_NEVER_JOINED,
            How::Forgotten => n::HOW_FORGOTTEN,
            How::Forced => n::HOW_FORCED,
            How::Restore => n::HOW_RESTORE,
        }
    }
}

/// `t` as RFC 3339, or as `time` writes it when that cannot be done.
pub(crate) fn rfc3339(t: OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| t.to_string())
}

/// A cleared mark: how the wait ended, when (the writer's clock), and for an administrator's act
/// who asked it, if known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mark {
    pub how: How,
    pub time: OffsetDateTime,
    /// Who forced or forgot it; `None` for any other mark.
    pub by: Option<Author>,
}

impl Mark {
    /// A mark that names nobody.
    pub fn new(how: How, time: OffsetDateTime) -> Self {
        Mark {
            how,
            time,
            by: None,
        }
    }

    fn well_formed(&self) -> bool {
        // Only an administrator's act names one.
        self.by.is_none() || self.how.by_administrator()
    }

    fn version(&self) -> u32 {
        if self.by.as_ref().is_some_and(Author::is_person) {
            MARK_VERSION_PERSON
        } else {
            MARK_VERSION
        }
    }
}

/// The stored form of a [`Mark`].
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MarkValue {
    version: u32,
    how: How,
    #[serde(with = "time::serde::rfc3339")]
    time: OffsetDateTime,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    by: Option<author::Stored>,
}

/// The stored form of `m`; an error for a mark that names an administrator for an act that is not
/// one.
pub fn encode_mark(m: &Mark) -> Result<Vec<u8>, FormatError> {
    if !m.well_formed() {
        return Err(FormatError);
    }
    serde_json::to_vec(&MarkValue {
        version: m.version(),
        how: m.how,
        time: m.time,
        by: m.by.as_ref().map(Into::into),
    })
    .map_err(|_| FormatError)
}

/// The mark a stored value holds.
pub fn decode_mark(value: &[u8]) -> Result<Mark, FormatError> {
    let v: MarkValue = serde_json::from_slice(value).map_err(|_| FormatError)?;
    let m = Mark {
        how: v.how,
        time: v.time,
        by: v.by.map(Author::try_from).transpose()?,
    };
    (v.version == m.version() && m.well_formed())
        .then_some(m)
        .ok_or(FormatError)
}

/// Writes `m` as member `id`'s mark, once member `id`'s record has ended: refused, writing
/// nothing, without a record ([`MemberError::NoRecord`]), for one that cannot be read, and for one
/// not `removed` ([`MemberError::NotEnded`]; one `removing` is taken only for a mark `restore`).
/// Unless a mark is there: then that one is kept, unchanged, and returned (whoever wrote it,
/// however it says the wait ended). By compare-and-swap with "absent" as the precondition, so two
/// writers at once leave one mark: the one that loses reads the winner's. A mark there that cannot
/// be read is an error, and nothing is written over it. Returns the mark stored, and whether this
/// call wrote it.
pub async fn mark(store: &Store, id: NodeId, m: &Mark) -> Result<(Mark, bool), MemberError> {
    mark_while(store, id, m, &[]).await
}

/// [`mark`], written while `proof`, what a request was decided from, holds.
async fn mark_while(
    store: &Store,
    id: NodeId,
    m: &Mark,
    proof: &[Condition],
) -> Result<(Mark, bool), MemberError> {
    let key = mark_key(id)?;
    let value = encode_mark(m).map_err(bad_form(WHAT, key.as_str()))?;
    let rkey = record_key(id)?;
    let record = store.get(&rkey).await?.ok_or(MemberError::NoRecord(id))?;
    let state = decode(&record.value)
        .map_err(format_error(rkey.as_str()))?
        .state;
    let ended =
        state == MemberState::Removed || (state == MemberState::Removing && m.how == How::Restore);
    if !ended {
        return Err(MemberError::NotEnded { id, state });
    }
    for _ in 0..ATTEMPTS {
        if let Some(v) = store.get(&key).await? {
            let stored = decode_mark(&v.value).map_err(bad_form(WHAT, key.as_str()))?;
            return Ok((stored, false));
        }
        match proved::put(store, key.clone(), value.clone(), None, proof).await {
            Ok(()) => return Ok((m.clone(), true)),
            // Another writer was first: its mark is read at the next attempt.
            Err(PutError::Changed) => {}
            Err(PutError::ProofMoved) => return Err(MemberError::ProofMoved),
            Err(PutError::Store(e)) => return Err(e.into()),
        }
    }
    Err(MemberError::Contended)
}

/// How far ahead of the controller's clock a node's stored report may be stamped for an
/// administrator to end a wait of it ([`end_wait`], owner's decision Q127 b): 5 minutes, the clock
/// skew the PKI tolerates between nodes when a certificate starts being valid.
pub const REPORT_AHEAD_LIMIT: time::Duration = time::Duration::minutes(5);

/// Whether a report stored at `reported` is stamped more than [`REPORT_AHEAD_LIMIT`] ahead of
/// `now`.
fn far_ahead(reported: OffsetDateTime, now: OffsetDateTime) -> bool {
    reported > now.saturating_add(REPORT_AHEAD_LIMIT)
}

/// The time of an administrator's mark (owner's decision Q119 c): `now`, or just after `reported`
/// (when the node's report was stored, [`report_time`], read by [`end_wait`] before it writes the
/// mark) if `now` is not after it. The member gate believes a report that holds nothing only if it
/// was stored after such a mark ([`crate::admit::gate`]); with this, a report stored before
/// [`end_wait`] read it never looks later than the mark, whatever the clocks of the leaders that
/// stamped them. A report the leader stores while the mark is being written may count as after
/// it: a live report of about the time of the force, which is safe. A guard behind keeping the
/// controllers' clocks right (#380): it should change nothing on a cluster whose clocks agree.
pub fn after_report(now: OffsetDateTime, reported: Option<OffsetDateTime>) -> OffsetDateTime {
    match reported {
        Some(r) if r >= now => r.saturating_add(time::Duration::MICROSECOND),
        _ => now,
    }
}

/// Node `node`'s record: the key of `torngat_controller::keys::node`, which depends on this crate
/// (tied by `report_time_reads_the_node_record_register_writes`, `crates/controller/tests`).
fn node_key(node: &Name) -> Result<Key, KeyError> {
    Key::new("platform", ["nodes", node.as_str()])
}

/// Clears node `node`'s stored report time (`status.membership_time`) by compare-and-swap if it
/// is stamped more than [`REPORT_AHEAD_LIMIT`] ahead of `now`, its update time set to `now`; the
/// rest of the record is kept as it is. Returns the time cleared: `None` without a record or with
/// no such time (a registration meanwhile stamps one that is not ahead, which is kept). A record
/// that does not decode is refused, and nothing is written over it. Written while `proof` holds.
async fn clear_report_time(
    store: &Store,
    node: &Name,
    now: OffsetDateTime,
    proof: &[Condition],
) -> Result<Option<OffsetDateTime>, MemberError> {
    let key = node_key(node)?;
    let unreadable = |_| bad_form(crate::Form::NodeRecord, key.as_str())(FormatError);
    for _ in 0..ATTEMPTS {
        let Some(v) = store.get(&key).await? else {
            return Ok(None);
        };
        let mut record: serde_json::Value = serde_json::from_slice(&v.value).map_err(unreadable)?;
        let Some(status) = record.get_mut("status").and_then(|s| s.as_object_mut()) else {
            return Ok(None);
        };
        let Some(ahead) = status
            .get("membership_time")
            .and_then(|t| t.as_str())
            .and_then(|t| {
                OffsetDateTime::parse(t, &time::format_description::well_known::Rfc3339).ok()
            })
            .filter(|t| far_ahead(*t, now))
        else {
            return Ok(None);
        };
        status.remove("membership_time");
        if let Some(meta) = record.get_mut("metadata").and_then(|m| m.as_object_mut()) {
            meta.insert("update_time".into(), rfc3339(now).into());
        }
        let value = serde_json::to_vec(&record).map_err(unreadable)?;
        match proved::put(store, key.clone(), value, Some(v.revision), proof).await {
            Ok(()) => return Ok(Some(ahead)),
            // Written meanwhile (a registration): read again.
            Err(PutError::Changed) => {}
            Err(PutError::ProofMoved) => return Err(MemberError::ProofMoved),
            Err(PutError::Store(e)) => return Err(e.into()),
        }
    }
    Err(MemberError::Contended)
}

/// When node `node`'s membership report was stored (`status.membership_time`), read from its node
/// record: `None` when the record is absent, has no such time, or does not decode (the gate does
/// not admit a node whose record does not decode). A store error is an error.
pub async fn report_time(
    store: &Store,
    node: &Name,
) -> Result<Option<OffsetDateTime>, MemberError> {
    /// The one field read of the node record.
    #[derive(Deserialize, Default)]
    struct Status {
        #[serde(default, with = "time::serde::rfc3339::option")]
        membership_time: Option<OffsetDateTime>,
    }
    #[derive(Deserialize)]
    struct NodeRecord {
        #[serde(default)]
        status: Status,
    }
    Ok(store.get(&node_key(node)?).await?.and_then(|v| {
        serde_json::from_slice::<NodeRecord>(&v.value)
            .ok()
            .and_then(|n| n.status.membership_time)
    }))
}

/// An administrator ends the wait for member `id` of `node` (role removal, RR-4): `how` is
/// [`How::Forced`] (`torngat node force-remove`; `kind`, the kind of member the forced role makes)
/// or [`How::Forgotten`] (`torngat member forget`; `kind` `None`), `by` the administrator's key.
/// The one function of both commands: it writes member `id`'s cleared mark ([`mark`]) and nothing
/// else. Nothing is sent to the node, nothing is erased there.
///
/// Refused, writing nothing, from one view of the members ([`crate::read`]): while a member record
/// cannot be read (it could be the node's); for an id without a record
/// ([`MemberError::NoRecord`]), of another node ([`MemberError::OtherNode`]) or, for a force, of
/// another kind ([`MemberError::OtherRole`]); once the wait ended ([`MemberError::AlreadyEnded`],
/// with the mark there, whoever wrote it and whatever the record's state, a restore's on a record
/// left `removing` included: also when another writer, the leader's removal pass, wrote it first,
/// so that an answer never claims an end another writer's mark stands for); for a record not
/// `removed` ([`MemberError::NotEnded`]: one `removing` is the reconciler's to move on); while the
/// node holds a current record ([`MemberError::StillMember`], owner's decision Q82 a). A mark
/// there that cannot be read is an error, and nothing is written over it. What was read still
/// holds when the mark is written: a removed record never changes, and no current record of the
/// node can be made while that one has no mark ([`crate::create`]). The mark's time is `now`, or
/// just after the node's report if the clock is behind it ([`after_report`]); refused
/// ([`MemberError::ReportAhead`]) while that report is stamped more than [`REPORT_AHEAD_LIMIT`]
/// ahead of `now` (with [`Ending::drop_report_time`], [`end_wait_as`] may have cleared that time
/// before a refusal or a failed mark: the node is then refused until it reports again, and a
/// retry works). Returns the record and the mark written.
pub async fn end_wait(
    store: &Store,
    node: &Name,
    id: NodeId,
    how: How,
    kind: Option<MemberKind>,
    by: Option<Author>,
    now: OffsetDateTime,
) -> Result<(crate::Record, Mark), MemberError> {
    let ending = Ending {
        how,
        kind,
        by,
        now,
        drop_report_time: false,
    };
    end_wait_as(store, node, id, ending, &[]).await
}

/// An administrator's end of a wait, as [`end_wait_as`] takes it: [`end_wait`]'s arguments, and
/// whether to clear the node's stored report time first.
#[derive(Debug, Clone)]
pub struct Ending {
    pub how: How,
    pub kind: Option<MemberKind>,
    pub by: Option<Author>,
    pub now: OffsetDateTime,
    /// Clear the node's stored report time (`status.membership_time`) before the mark is written,
    /// if it is stamped more than [`REPORT_AHEAD_LIMIT`] ahead of `now` (owner's decision Q140 c:
    /// `--drop-report-time`): the way out of [`MemberError::ReportAhead`] for a node that cannot
    /// report again (one that is off, whose time a leader with a clock far ahead stamped). The
    /// mark is then dated `now`, and the member gate refuses the node until it reports again (a
    /// report without a time is not believed after such a mark). A time not that far ahead is
    /// kept, and the flag changes nothing.
    pub drop_report_time: bool,
}

/// [`end_wait`], with [`Ending::drop_report_time`]. The time is cleared only if it is stamped
/// more than [`REPORT_AHEAD_LIMIT`] ahead of `now` (otherwise the flag changes nothing: the mark is
/// dated by [`after_report`] as without it), after every refusal of [`end_wait`] but that one, and
/// before the mark is written (order reasoned, not tested): while it is cleared and the record has
/// no mark, the gate's first half refuses the node; once the mark is written, the report has no
/// time and the second half refuses it. The other order would leave a moment in which the
/// far-ahead report reads as later than the mark, and is believed. The time is read again after
/// the clear: only a registration stored after that re-read and before the mark is written can
/// count as after the mark (a live report from about the time of the act, as in
/// [`after_report`]); one stored before the re-read is dated before the mark, or refused as ahead.
/// A refusal after the clear, or a mark that fails to be written, leaves the time cleared: the
/// node is refused until it reports again, and a retry works. The time cleared is logged with
/// `by`.
///
/// Each of the two writes is made only while `proof`, what the request was decided from, holds
/// ([`MemberError::ProofMoved`]): the mark, which ends the wait, is never written for someone who
/// lost the right to it after the clear. What is left then is the state above.
pub async fn end_wait_as(
    store: &Store,
    node: &Name,
    id: NodeId,
    ending: Ending,
    proof: &[Condition],
) -> Result<(crate::Record, Mark), MemberError> {
    let Ending {
        how,
        kind,
        by,
        now,
        drop_report_time,
    } = ending;
    if !how.by_administrator() {
        return Err(bad_form(WHAT, mark_key(id)?.as_str())(FormatError));
    }
    let members = crate::read(store).await?;
    // An error while a record cannot be read: it could be this node's current one.
    let current = members.current(node)?;
    let record = members
        .records()
        .find_map(|(i, r)| (i == id).then_some(r))
        .ok_or(MemberError::NoRecord(id))?;
    if &record.node != node {
        return Err(MemberError::OtherNode {
            node: node.clone(),
            id,
        });
    }
    if let Some(k) = kind.filter(|k| *k != record.kind) {
        return Err(MemberError::OtherRole {
            id,
            kind: record.kind,
            role: k.role(),
        });
    }
    let ended = |m: &Mark| MemberError::AlreadyEnded {
        id,
        how: m.how,
        time: m.time,
    };
    // A mark there ends it, whatever the record's state (a restore marks a record it leaves
    // `removing`): named before the state.
    if let Some(stored) = members.cleared(id)? {
        return Err(ended(stored));
    }
    // A record still `removing` is current itself: named as such before the current record.
    if record.state != MemberState::Removed {
        return Err(MemberError::NotEnded {
            id,
            state: record.state,
        });
    }
    if let Some((cid, _, _)) = current {
        return Err(MemberError::StillMember {
            node: node.clone(),
            id: cid,
        });
    }
    let record = record.clone();
    let ahead = |r: &OffsetDateTime| far_ahead(*r, now);
    let mut reported = report_time(store, node).await?;
    if drop_report_time && reported.as_ref().is_some_and(ahead) {
        if let Some(dropped) = clear_report_time(store, node, now, proof).await? {
            tracing::info!(node = %node, member = id, dropped = %rfc3339(dropped),
                by = %by.as_ref().map_or_else(|| "-".to_owned(), |b| b.to_string()),
                "an administrator dropped the node's report time, stamped far ahead");
        }
        reported = report_time(store, node).await?;
    }
    if let Some(r) = reported.filter(ahead) {
        return Err(MemberError::ReportAhead {
            node: node.clone(),
            reported: r,
            now,
        });
    }
    let time = after_report(now, reported);
    match mark_while(store, id, &Mark { how, time, by }, proof).await? {
        (stored, true) => Ok((record, stored)),
        (stored, false) => Err(ended(&stored)),
    }
}
