#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use prost::Message;
use torngat_proto::seam::{self, v1};
use torngat_store::key::MAX_KEY_LEN;
use torngat_store::{
    Condition, Event, FailedCondition, Key, MAX_CONDITIONS, MAX_OPERATIONS, MAX_TRANSACTION_BYTES,
    MAX_VALUE_LEN, Operation, Precondition, Prefix, QuotaOver, ReadSet, SetBound, SetRead,
    StoreError, TRANSACTION_VERSION, Transaction, Unconfirmed, Versioned,
};

use super::{Wire, WireError, prefixes};
use crate::OpError;

fn key(k: &str) -> Key {
    Key::try_from(k.to_owned()).expect("key")
}

/// There and back, through the bytes.
fn round<T: Wire>(t: T) -> T
where
    T::Message: Message + Default,
{
    let bytes = t.to_wire().encode_to_vec();
    T::from_wire(T::Message::decode(&bytes[..]).expect("decodes")).expect("converts")
}

/// One of each variant of `StoreError`; the match fails to compile when a variant is added.
fn store_errors() -> Vec<StoreError> {
    let all = vec![
        StoreError::ValueTooLarge,
        StoreError::PreconditionFailed { current: Some(3) },
        StoreError::PreconditionFailed { current: None },
        StoreError::ConditionFailed {
            failed: vec![
                FailedCondition {
                    position: 0,
                    current: None,
                },
                FailedCondition {
                    position: 15,
                    current: Some(9),
                },
            ],
        },
        StoreError::InvalidTransaction("a transaction with no operation".into()),
        StoreError::TransactionTooLarge,
        StoreError::NotLeader { leader: Some(2) },
        StoreError::NotLeader { leader: None },
        StoreError::WatchLagged,
        StoreError::Closed,
        StoreError::Unavailable,
        StoreError::Raft("raft stopped".into()),
        StoreError::Io(std::io::Error::from(std::io::ErrorKind::NotFound)),
        StoreError::Refused("Serving may not write keys/x".into()),
        StoreError::SetTooLarge(SetBound::Keys),
        StoreError::SetTooLarge(SetBound::Prefixes),
        StoreError::SetTooLarge(SetBound::Rows),
        StoreError::SetTooLarge(SetBound::Bytes),
        StoreError::UidNotIssued,
        StoreError::QuotaExceeded(vec![QuotaOver {
            name: "vcpus".into(),
            layer: "organization".into(),
            of: "orgs/acme".into(),
            limit: 40,
            asked: 8,
        }]),
        StoreError::QuotaUnreadable {
            layer: "project".into(),
            of: "orgs/acme/projects/web".into(),
        },
        StoreError::QuotaBusy,
    ];
    for e in &all {
        match e {
            StoreError::ValueTooLarge
            | StoreError::PreconditionFailed { .. }
            | StoreError::ConditionFailed { .. }
            | StoreError::InvalidTransaction(_)
            | StoreError::TransactionTooLarge
            | StoreError::NotLeader { .. }
            | StoreError::WatchLagged
            | StoreError::Closed
            | StoreError::Unavailable
            | StoreError::Raft(_)
            | StoreError::Io(_)
            | StoreError::Refused(_)
            | StoreError::SetTooLarge(_)
            | StoreError::UidNotIssued
            | StoreError::QuotaExceeded(_)
            | StoreError::QuotaUnreadable { .. }
            | StoreError::QuotaBusy => {}
        }
    }
    all
}

/// Each comes back as the same variant with the same text: the codes and messages a node or an
/// API client gets are the ones it got in one process.
#[test]
fn every_store_error_crosses_as_itself() {
    for e in store_errors() {
        let (text, debug) = (e.to_string(), format!("{e:?}"));
        let back = round(e);
        assert_eq!(back.to_string(), text);
        if !matches!(back, StoreError::Io(_)) {
            assert_eq!(format!("{back:?}"), debug);
        }
    }
    assert!(matches!(
        round(StoreError::Io(std::io::Error::other("disk"))),
        StoreError::Io(_)
    ));
}

#[test]
fn every_failed_confirmation_crosses_as_itself() {
    let all = [
        Unconfirmed::NotLeader { leader: Some(1) },
        Unconfirmed::NotLeader { leader: None },
        Unconfirmed::Stopped("fatal".into()),
        Unconfirmed::Closed,
        Unconfirmed::QuorumLate,
        Unconfirmed::ApplyLate,
    ];
    for u in all {
        match &u {
            Unconfirmed::NotLeader { .. }
            | Unconfirmed::Stopped(_)
            | Unconfirmed::Closed
            | Unconfirmed::QuorumLate
            | Unconfirmed::ApplyLate => {}
        }
        assert_eq!(round(u.clone()), u);
    }
}

#[test]
fn every_operation_error_crosses_as_itself() {
    let all = vec![
        OpError::Refused("r".into()),
        OpError::Holds(crate::on_node::HOLDS.to_vec()),
        OpError::Conflict("c".into()),
        OpError::Denied("d".into()),
        OpError::Invalid("i".into()),
        OpError::Unavailable("u".into()),
        OpError::Unimplemented("this controller does not enroll nodes".into()),
        OpError::Exists("e".into()),
        OpError::NotFound("n".into()),
        OpError::Exhausted("x".into()),
        OpError::Member(torngat_members::MemberError::Contended),
        OpError::Store(StoreError::NotLeader { leader: Some(4) }),
        OpError::Internal("encoding".into()),
        OpError::Lost("the volume's key is lost".into()),
        OpError::ProofMoved,
    ];
    for e in all {
        match &e {
            OpError::Refused(_)
            | OpError::Holds(_)
            | OpError::Conflict(_)
            | OpError::Denied(_)
            | OpError::Invalid(_)
            | OpError::Unavailable(_)
            | OpError::Unimplemented(_)
            | OpError::Exists(_)
            | OpError::NotFound(_)
            | OpError::Exhausted(_)
            | OpError::Member(_)
            | OpError::Store(_)
            | OpError::Internal(_)
            | OpError::Lost(_)
            | OpError::ProofMoved => {}
        }
        let (text, debug) = (e.to_string(), format!("{e:?}"));
        let back = round(e);
        assert_eq!((back.to_string(), format!("{back:?}")), (text, debug));
    }
}

/// One of each refusal of the member records (`MemberError::is_refusal`), with its fields: the
/// match has no wildcard, so a new variant does not compile until it is sorted here.
fn member_refusals() -> Vec<torngat_members::MemberError> {
    use torngat_api::node::{MemberKind, MemberState, Role};
    use torngat_members::{Form, MemberError, cleared::How, removal::NotAStep};
    let node = || torngat_api::Name::new("n1").expect("name");
    let at = |s: i64, ns: i64| {
        time::OffsetDateTime::from_unix_timestamp_nanos(
            i128::from(s) * 1_000_000_000 + i128::from(ns),
        )
        .expect("a time")
    };
    let mut all = vec![
        MemberError::AlreadyMember {
            node: node(),
            id: 2,
        },
        MemberError::NoCounter,
        MemberError::NoRecord(3),
        MemberError::Removed(4),
        MemberError::Contended,
        MemberError::BadAddress,
        MemberError::NotMember(node()),
        MemberError::Controller(5),
        MemberError::KeysSent(6),
        MemberError::OtherKey(u64::MAX),
        MemberError::Removal(NotAStep {
            key: "platform/removals/n1/compute".into(),
        }),
        MemberError::NotCleared {
            node: node(),
            id: 7,
        },
        MemberError::OtherNode {
            node: node(),
            id: 8,
        },
        MemberError::StillMember {
            node: node(),
            id: 9,
        },
        MemberError::ReportAhead {
            node: node(),
            reported: at(1_900_000_000, 123_456_789),
            now: at(1_800_000_000, 0),
        },
        MemberError::NoRemovalRecord("storage".into()),
    ];
    for state in [
        MemberState::Adding,
        MemberState::Learner,
        MemberState::Ready,
        MemberState::Voter,
        MemberState::Removing,
        MemberState::Removed,
    ] {
        all.extend([
            MemberError::State { id: 10, state },
            MemberError::AddressFixed { id: 11, state },
            MemberError::NotEnded { id: 12, state },
        ]);
    }
    all.extend(
        [Form::ClearedMark, Form::RemovalRecord, Form::NodeRecord].map(|what| {
            MemberError::BadForm {
                what,
                key: "platform/raft/cleared/3".into(),
            }
        }),
    );
    for kind in [MemberKind::Controller, MemberKind::NonVoting] {
        all.extend(Role::ALL.map(|role| MemberError::OtherRole { id: 13, kind, role }));
    }
    all.extend(
        [
            How::Reported,
            How::NeverJoined,
            How::Forgotten,
            How::Forced,
            How::Restore,
        ]
        .map(|how| MemberError::AlreadyEnded {
            id: 14,
            how,
            time: at(-1, 999_999_999),
        }),
    );
    for e in &all {
        match e {
            MemberError::AlreadyMember { .. }
            | MemberError::NoCounter
            | MemberError::NoRecord(_)
            | MemberError::Removed(_)
            | MemberError::State { .. }
            | MemberError::Contended
            | MemberError::AddressFixed { .. }
            | MemberError::BadAddress
            | MemberError::NotMember(_)
            | MemberError::Controller(_)
            | MemberError::KeysSent(_)
            | MemberError::OtherKey(_)
            | MemberError::Removal(_)
            | MemberError::BadForm { .. }
            | MemberError::NotEnded { .. }
            | MemberError::NotCleared { .. }
            | MemberError::OtherNode { .. }
            | MemberError::OtherRole { .. }
            | MemberError::StillMember { .. }
            | MemberError::ReportAhead { .. }
            | MemberError::AlreadyEnded { .. }
            | MemberError::NoRemovalRecord(_) => assert!(e.is_refusal(), "{e:?}"),
            MemberError::Format { .. }
            | MemberError::Duplicate(_)
            | MemberError::NoPeerAddress
            | MemberError::Restore(_)
            | MemberError::Recover(_)
            | MemberError::Key(_)
            | MemberError::ProofMoved
            | MemberError::Store(_) => panic!("not a refusal: {e:?}"),
        }
    }
    all
}

/// #144: every refusal of the member records comes back as the same variant, with the same
/// fields and the same text (`Contended` among them: a refusal, as in one process).
#[test]
fn every_member_refusal_crosses_as_itself() {
    for e in member_refusals() {
        let e = OpError::Member(e);
        let (text, debug) = (e.to_string(), format!("{e:?}"));
        let back = round(e);
        assert!(matches!(back, OpError::Member(_)), "{back:?}");
        assert_eq!((back.to_string(), format!("{back:?}")), (text, debug));
    }
}

/// #144: an `OpError::Member` that holds a member error that is no refusal (which the
/// operations never give: their conversion sorts it out first) crosses as that conversion gives
/// it: the store's error as `OpError::Store`, the rest as `OpError::Internal` with its text.
#[test]
fn a_member_error_that_is_no_refusal_crosses_as_the_conversion_gives_it() {
    use torngat_members::{FormatError, MemberError};
    let all = || {
        vec![
            MemberError::Format {
                key: "platform/raft/members/2".into(),
                error: FormatError,
            },
            MemberError::Duplicate(torngat_api::Name::new("n1").expect("name")),
            MemberError::NoPeerAddress,
            MemberError::Restore("r".into()),
            MemberError::Recover("r".into()),
            MemberError::Key(Key::new("platform", ["a/b"]).expect_err("not a key")),
            MemberError::Store(StoreError::Unavailable),
        ]
    };
    for (e, same) in all().into_iter().zip(all()) {
        assert!(!e.is_refusal(), "{e:?}");
        let back = round(OpError::Member(e));
        assert_eq!(format!("{back:?}"), format!("{:?}", OpError::from(same)));
    }
}

/// #144: a time crosses as the same instant, written in UTC: an offset it had is not carried.
#[test]
fn a_time_crosses_as_the_same_instant_in_utc() {
    let offset = time::UtcOffset::from_hms(-5, 0, 0).expect("offset");
    for nanos in [0, -1, 1_900_000_000_123_456_789] {
        let t = time::OffsetDateTime::from_unix_timestamp_nanos(nanos)
            .expect("a time")
            .to_offset(offset);
        let back = round(t);
        assert_eq!(back, t, "the same instant");
        assert_eq!(back.offset(), time::UtcOffset::UTC);
        assert_eq!(back, t.to_offset(time::UtcOffset::UTC));
    }
}

/// #144: a member record's refusal this version cannot read is refused, never defaulted: a state,
/// a kind, a role, a record's form or how a wait ended that it does not know (the unstated 0
/// among them), a time left unset or of more nanoseconds than a second has, a node's name that is
/// not one (not echoed).
#[test]
fn a_member_refusal_this_version_cannot_read_is_refused() {
    use v1::member_failure::Kind as M;
    let time = |nanos| {
        Some(v1::Time {
            unix_seconds: 1,
            nanos,
        })
    };
    let in_state = |state| v1::MemberInState { id: 2, state };
    let mut wrong = vec![
        M::State(in_state(0)),
        M::AddressFixed(in_state(7)),
        M::NotEnded(in_state(-1)),
        M::BadForm(v1::BadForm {
            what: 0,
            key: "k".into(),
        }),
        M::NotMember("Secret-Name".into()),
        M::StillMember(v1::NodeMember {
            node: String::new(),
            id: 2,
        }),
        M::ReportAhead(v1::ReportAhead {
            node: "n1".into(),
            reported: None,
            now: time(0),
        }),
        M::ReportAhead(v1::ReportAhead {
            node: "n1".into(),
            reported: time(0),
            now: time(1_000_000_000),
        }),
        M::AlreadyEnded(v1::AlreadyEnded {
            id: 2,
            how: 0,
            time: time(0),
        }),
        M::AlreadyEnded(v1::AlreadyEnded {
            id: 2,
            how: 1,
            time: None,
        }),
    ];
    for (kind, role) in [(0, 1), (3, 1), (1, 0), (1, 6)] {
        wrong.push(M::OtherRole(v1::OtherRole { id: 2, kind, role }));
    }
    for kind in wrong {
        let failure = v1::OpFailure {
            kind: Some(v1::op_failure::Kind::Member(v1::MemberFailure {
                kind: Some(kind.clone()),
            })),
        };
        let e = OpError::from_wire(failure).expect_err("refused");
        assert!(!format!("{e} {e:?}").contains("ecret"), "{kind:?}: {e}");
    }
}

/// What keeps a node comes back only as one of the names `on_node` gives, each of which is
/// listed: `on_node.rs` gives no name but by its constants.
#[test]
fn what_keeps_a_node_crosses_only_as_a_name_on_node_gives() {
    let wire = v1::OpFailure {
        kind: Some(v1::op_failure::Kind::Holds(v1::Holds {
            what: vec!["instances".into(), "a name of its own".into()],
        })),
    };
    assert!(OpError::from_wire(wire).is_err());
    let source: String = include_str!("../on_node.rs")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    for given in [concat!("push", "(\""), "Err(\""] {
        assert!(
            !source.contains(given),
            "on_node.rs gives a name by {given}"
        );
    }
}

#[test]
fn the_store_s_types_cross_as_themselves() {
    for p in [
        Precondition::None,
        Precondition::Absent,
        Precondition::Revision(u64::MAX),
    ] {
        assert_eq!(round(p), p);
    }
    let v = Versioned {
        revision: 7,
        value: vec![0, 1, 255],
    };
    assert_eq!(round(v.clone()), v);
    assert_eq!(round((key("compute/a"), v.clone())), (key("compute/a"), v));
    assert_eq!(round(key("platform/nodes/n1")), key("platform/nodes/n1"));
    let p = Prefix::new("platform", ["nodes"]).expect("prefix");
    assert_eq!(round(p.clone()), p);
    let id = uuid::Uuid::new_v4();
    assert_eq!(round(id), id);
    let uid = torngat_store::ClusterUid::from_bytes([7; 16]);
    assert!(round(uid) == uid);
    let group = vec![
        Event {
            key: key("compute/a"),
            revision: 12,
            value: Some(Arc::new(vec![1])),
        },
        Event {
            key: key("compute/b"),
            revision: 12,
            value: None,
        },
    ];
    let back = round(group.clone());
    assert_eq!(format!("{back:?}"), format!("{group:?}"));
    assert_eq!(back[0].value, group[0].value);
    for role in [
        torngat_pki::ServerRole::Controller,
        torngat_pki::ServerRole::Api,
        torngat_pki::ServerRole::Platform,
    ] {
        assert_eq!(
            torngat_pki::ServerRole::from_wire(role.to_wire()).expect("role"),
            role
        );
    }
}

/// A transaction at every limit of its version crosses whole, and its message fits its bound;
/// one over a limit crosses too, for the store to refuse with its own error.
#[test]
fn a_transaction_at_its_limits_crosses_whole() {
    let k = |i: usize| key(&format!("compute/{}/{i:02}", "k".repeat(40)));
    let value_len = (MAX_TRANSACTION_BYTES - 2 * MAX_OPERATIONS * k(0).as_str().len()) / 16;
    // A literal, not the store's constructor: only the files the store's tests pin make one
    // (`a_transaction_entry_is_made_only_where_allowed`).
    let txn = Transaction {
        version: TRANSACTION_VERSION,
        conditions: (0..MAX_CONDITIONS)
            .map(|i| Condition::Revision {
                key: k(i),
                revision: u64::MAX,
            })
            .collect(),
        operations: (0..MAX_OPERATIONS)
            .map(|i| Operation::Put {
                key: k(i),
                value: vec![0xff; value_len],
            })
            .collect(),
    };
    txn.check().expect("at its limits");
    assert_eq!(round(txn.clone()), txn);
    let request = v1::TransactRequest {
        transaction: Some(txn.to_wire()),
    };
    let bound = seam::max_bytes::<v1::TransactRequest>().expect("bound");
    assert!(request.encoded_len() <= bound, "{}", request.encoded_len());

    let over = Transaction {
        version: TRANSACTION_VERSION + 1,
        conditions: vec![],
        operations: vec![],
    };
    assert_eq!(round(over.clone()), over);
}

/// The bounds of the messages that carry stored values hold the store's largest: a value at
/// `MAX_VALUE_LEN` under the longest key, a page of rows, a watch's group, a transaction.
#[test]
fn the_store_s_largest_messages_fit_their_bounds() {
    assert_eq!(seam::MAX_STORED_BYTES, MAX_VALUE_LEN);
    assert_eq!(seam::MAX_STORED_BYTES, MAX_TRANSACTION_BYTES);
    // A key of `MAX_KEY_LEN` bytes, in segments of at most 63.
    let mut longest = String::from("compute");
    while longest.len() < MAX_KEY_LEN {
        let room = (MAX_KEY_LEN - longest.len() - 1).min(63);
        longest = format!("{longest}/{}", "k".repeat(room));
    }
    assert_eq!(longest.len(), MAX_KEY_LEN);
    let value = vec![0xff; MAX_VALUE_LEN];
    let put = v1::PutRequest {
        key: longest.clone(),
        value: value.clone(),
        precondition: Some(Precondition::Revision(u64::MAX).to_wire()),
    };
    assert!(put.encoded_len() <= seam::max_bytes::<v1::PutRequest>().expect("bound"));
    let row = (
        key(&longest),
        Versioned {
            revision: u64::MAX,
            value: value.clone(),
        },
    )
        .to_wire();
    let get = v1::GetAnswer {
        answer: Some(v1::get_answer::Answer::Found(row.value.clone().expect("v"))),
    };
    assert!(get.encoded_len() <= seam::max_bytes::<v1::GetAnswer>().expect("bound"));
    // A page whose rows, each with its field's tag and length, are exactly `MAX_PAGE_BYTES`:
    // the largest rows, and a last one made to fill what is left.
    let in_page = |r: &v1::Row| prost::encoding::message::encoded_len(1, r);
    let mut rows = vec![row.clone(); seam::MAX_PAGE_BYTES / in_page(&row)];
    let left = seam::MAX_PAGE_BYTES - rows.iter().map(in_page).sum::<usize>();
    let mut last = row;
    last.value.as_mut().expect("v").value.truncate(left);
    while in_page(&last) > left {
        last.value.as_mut().expect("v").value.pop();
    }
    assert_eq!(in_page(&last), left, "a row that fills what is left");
    rows.push(last);
    assert_eq!(
        rows.iter().map(in_page).sum::<usize>(),
        seam::MAX_PAGE_BYTES
    );
    let page = v1::RowsPage {
        rows,
        last: true,
        index: Some(u64::MAX),
        failed: None,
        more: Some(true),
    };
    assert!(page.encoded_len() <= seam::max_bytes::<v1::RowsPage>().expect("bound"));
    let group = v1::WatchMessage {
        message: Some(v1::watch_message::Message::Group(v1::Group {
            revision: u64::MAX,
            events: vec![v1::Event {
                key: longest,
                value: Some(value),
            }],
        })),
    };
    assert!(group.encoded_len() <= seam::max_bytes::<v1::WatchMessage>().expect("bound"));
}

/// Whether more follows is said on the last page of a listing within a bound, and there only: on no
/// other page, and in no answer that was not asked for it.
#[test]
fn whether_more_follows_is_on_the_last_page() {
    let value = Versioned {
        revision: 1,
        value: vec![7; MAX_VALUE_LEN],
    };
    let rows: Vec<_> = (0..5)
        .map(|i| (key(&format!("compute/{i}")), value.clone()))
        .collect();
    assert!(
        super::pages(rows.clone(), None)
            .iter()
            .all(|p| p.more.is_none())
    );
    for rows in [rows, vec![]] {
        for more in [true, false] {
            let rows = rows.clone();
            let pages = super::listed_pages(torngat_store::Listed { rows, more });
            let (last, others) = pages.split_last().expect("a page");
            assert!(last.last && last.more == Some(more));
            assert!(others.iter().all(|p| !p.last && p.more.is_none()));
        }
    }
}

#[test]
fn more_than_the_most_prefixes_are_refused() {
    let at: Vec<String> = (0..seam::MAX_PREFIXES)
        .map(|i| format!("compute/p{i}"))
        .collect();
    assert_eq!(prefixes(at.clone()).expect("at the bound").len(), 64);
    let mut over = at;
    over.push("compute/one-more".into());
    assert!(prefixes(over).is_err());
}

/// Limits cross as themselves, one that is left out too; a name that is none, one named twice and one
/// without its limit are refused.
#[test]
fn limits_cross_as_themselves_or_are_refused() {
    use torngat_api::quota::{QuotaLimit, QuotaLimits, QuotaName};
    let limits = QuotaLimits {
        instances: Some(QuotaLimit::At(0)),
        projects: Some(QuotaLimit::UNLIMITED),
        ..Default::default()
    };
    let used = crate::QuotaUse {
        unreadable: 3,
        ..Default::default()
    };
    let quota = crate::Quota {
        used,
        limits,
        in_force: QuotaLimits::new(|name| Some(QuotaLimit::At(name.as_str().len() as u64))),
    };
    assert_eq!(round(quota.clone()), quota);
    let one = limits.to_wire().remove(0);
    let nameless = v1::QuotaLimit {
        name: "cpus".into(),
        ..one.clone()
    };
    let empty = v1::QuotaLimit {
        limit: None,
        ..one.clone()
    };
    for bad in [vec![nameless], vec![one.clone(), one], vec![empty]] {
        assert!(QuotaLimits::from_wire(bad.clone()).is_err(), "{bad:?}");
    }
    assert_eq!(limits.get(QuotaName::Vcpus), None);
}

/// What is not a key, a prefix, an id or a group is refused, never cut down or defaulted.
#[test]
fn what_is_not_one_is_refused() {
    for k in ["", "Compute/a", "compute//a", "compute/../a", "compute/a/"] {
        assert!(Key::from_wire(k.into()).is_err(), "{k:?}");
        assert!(Prefix::from_wire(k.into()).is_err(), "{k:?}");
    }
    assert!(uuid::Uuid::from_wire(vec![0; 15]).is_err());
    assert!(torngat_store::ClusterUid::from_wire(vec![0; 17]).is_err());
    let empty = v1::Group {
        revision: 1,
        events: vec![],
    };
    assert!(Vec::<Event>::from_wire(empty).is_err());
    let row = v1::Row {
        key: "compute/a".into(),
        value: None,
    };
    assert!(<(Key, Versioned)>::from_wire(row).is_err());
}

/// A kind this version does not know, or a `oneof` left unset, is refused (H6: a fourth server
/// role is not taken as one of the three).
#[test]
fn an_unknown_kind_is_refused() {
    for role in [0, 4, -1] {
        assert!(torngat_pki::ServerRole::from_wire(role).is_err(), "{role}");
    }
    let refused = |r: Result<(), WireError>| assert!(r.is_err());
    refused(Precondition::from_wire(v1::Precondition::default()).map(drop));
    refused(
        Condition::from_wire(v1::Condition {
            key: "compute/a".into(),
            kind: None,
        })
        .map(drop),
    );
    refused(
        Operation::from_wire(v1::Operation {
            key: "compute/a".into(),
            kind: None,
        })
        .map(drop),
    );
    refused(StoreError::from_wire(v1::StoreFailure::default()).map(drop));
    refused(Unconfirmed::from_wire(v1::UnconfirmedFailure::default()).map(drop));
    refused(OpError::from_wire(v1::OpFailure::default()).map(drop));
    refused(
        OpError::from_wire(v1::OpFailure {
            kind: Some(v1::op_failure::Kind::Member(v1::MemberFailure::default())),
        })
        .map(drop),
    );
    // A newer peer's variant arrives as an unknown field: skipped, so the `oneof` is unset.
    // Field 99, a varint (its tag, 99 << 3, as a varint: 0x98 0x06), of value 1.
    let newer = [0x98, 0x06, 0x01];
    let failure = v1::StoreFailure::decode(&newer[..]).expect("unknown fields are skipped");
    refused(StoreError::from_wire(failure).map(drop));
}

/// A refusal names no value: the text of a key or a prefix that is not one does not echo it.
#[test]
fn a_refused_key_is_not_echoed() {
    for k in ["compute/Secret-Value", "Secret-Value/a", "compute/se cret"] {
        for e in [
            Key::from_wire(k.into()).expect_err("not a key"),
            Prefix::from_wire(k.into()).expect_err("not a prefix"),
        ] {
            let shown = format!("{e} {e:?}");
            assert!(!shown.contains("ecret"), "{shown}");
        }
    }
}

/// An unset message field is refused, never taken as its default: a `Put` or a `Delete` without
/// its precondition, a `Transact` without its transaction. Only through [`super::required`]: the
/// request messages have no conversion of their own yet, so S2-5b's conversions of `Put`,
/// `Delete` and `Transact` must take these fields by `required` (docs/SECURITY-NOTES.md).
#[test]
fn an_unset_field_is_refused() {
    let put = v1::PutRequest {
        key: "compute/a".into(),
        value: vec![1],
        precondition: None,
    };
    assert!(super::required::<Precondition>(put.precondition, "a precondition").is_err());
    let delete = v1::DeleteRequest {
        key: "compute/a".into(),
        precondition: None,
    };
    assert!(super::required::<Precondition>(delete.precondition, "a precondition").is_err());
    let request = v1::TransactRequest { transaction: None };
    assert!(super::required::<Transaction>(request.transaction, "a transaction").is_err());
    // Set, each converts.
    let set = Some(Precondition::Absent.to_wire());
    assert_eq!(
        super::required::<Precondition>(set, "a precondition"),
        Ok(Precondition::Absent)
    );
}

/// A group is one log entry's changes: a list of several revisions, or none, is not sent as one
/// (it becomes a group every receiver refuses), and a `Holds` that names nothing is refused (the
/// operation never gives one).
#[test]
fn a_group_of_several_revisions_and_an_empty_holds_are_refused() {
    let event = |revision| Event {
        key: key("compute/a"),
        revision,
        value: None,
    };
    for events in [vec![event(3), event(4)], vec![]] {
        assert!(Vec::<Event>::from_wire(events.to_wire()).is_err());
    }
    let holds = v1::OpFailure {
        kind: Some(v1::op_failure::Kind::Holds(v1::Holds { what: vec![] })),
    };
    assert!(OpError::from_wire(holds).is_err());
}

/// A read or a watch of the most prefixes, each of the store's longest key, fits its request's
/// bound: `ReadPrefixes`, `Watch`'s subscription and `ReadBehindLeader`.
#[test]
fn the_most_prefixes_of_the_longest_key_fit_their_bounds() {
    assert_eq!(seam::MAX_KEY_BYTES, MAX_KEY_LEN);
    let longest = |i: usize| {
        let mut p = format!("compute/{i:02}");
        while p.len() < MAX_KEY_LEN {
            let room = (MAX_KEY_LEN - p.len() - 1).min(63);
            p = format!("{p}/{}", "k".repeat(room));
        }
        p
    };
    let all: Vec<String> = (0..seam::MAX_PREFIXES).map(longest).collect();
    assert!(all.iter().all(|p| p.len() == MAX_KEY_LEN));
    assert_eq!(
        prefixes(all.clone()).expect("prefixes").len(),
        seam::MAX_PREFIXES
    );
    let read = v1::PrefixesRequest {
        prefixes: all.clone(),
    };
    assert!(read.encoded_len() <= seam::max_bytes::<v1::PrefixesRequest>().expect("bound"));
    let watch = v1::WatchRequest {
        request: Some(v1::watch_request::Request::Subscribe(read)),
    };
    assert!(watch.encoded_len() <= seam::max_bytes::<v1::WatchRequest>().expect("bound"));
    let behind = v1::ReadBehindLeaderRequest {
        prefixes: all,
        within_ms: u64::MAX,
    };
    assert!(
        behind.encoded_len() <= seam::max_bytes::<v1::ReadBehindLeaderRequest>().expect("bound")
    );
}

/// `ReadSet` at its bounds (#556 R3-5b): the bounds are the store's; the largest request and an
/// answer of the most rows, the most bytes and the longest numbers fit theirs, so that no set the
/// store reads is lost to a message's bound.
#[test]
fn the_largest_set_fits_its_bounds() {
    use torngat_store::{MAX_SET_BYTES, MAX_SET_KEYS, MAX_SET_PREFIXES, MAX_SET_ROWS};
    assert_eq!(
        (
            seam::MAX_SET_KEYS,
            seam::MAX_SET_PREFIXES,
            seam::MAX_SET_ROWS,
            seam::MAX_SET_BYTES
        ),
        (MAX_SET_KEYS, MAX_SET_PREFIXES, MAX_SET_ROWS, MAX_SET_BYTES)
    );
    let request = v1::ReadSetRequest {
        keys: vec!["k".repeat(MAX_KEY_LEN); MAX_SET_KEYS],
        prefixes: vec!["p".repeat(MAX_KEY_LEN); MAX_SET_PREFIXES],
        within_ms: u64::MAX,
    };
    assert!(request.encoded_len() <= seam::max_bytes::<v1::ReadSetRequest>().expect("bound"));

    let rows = MAX_SET_KEYS + MAX_SET_PREFIXES * MAX_SET_ROWS;
    let path = "compute/a";
    let each = MAX_SET_BYTES / rows - path.len();
    let found = |len: usize| Versioned {
        revision: u64::MAX,
        value: vec![1; len],
    };
    let mut read = SetRead {
        keys: vec![Some(found(each)); MAX_SET_KEYS],
        prefixes: vec![vec![(key(path), found(each)); MAX_SET_ROWS]; MAX_SET_PREFIXES],
        index: u64::MAX,
    };
    // What the division left, so that the bytes are the bound's exactly.
    read.keys[0] = Some(found(each + MAX_SET_BYTES % rows));
    let answer = v1::ReadSetAnswer {
        answer: Some(v1::read_set_answer::Answer::Read(super::set_read_to_wire(
            read,
        ))),
    };
    assert!(answer.encoded_len() > MAX_SET_BYTES);
    assert!(answer.encoded_len() <= seam::max_bytes::<v1::ReadSetAnswer>().expect("bound"));
}

/// A set's answer comes back whole and in order, an absent key as absent; one with another number
/// of keys or prefixes than were asked, a key whose state is not said, or a bound this version
/// does not know is refused, never read as absent or empty.
#[test]
fn a_set_s_answer_is_whole_or_refused() {
    let asked = ReadSet::new(
        vec![key("compute/a"), key("compute/b")],
        vec![Prefix::from(&key("compute/p"))],
    )
    .expect("set");
    let found = Versioned {
        revision: 4,
        value: vec![1],
    };
    let read = SetRead {
        keys: vec![None, Some(found.clone())],
        prefixes: vec![vec![(key("compute/p/1"), found)]],
        index: 9,
    };
    let sent = super::set_read_to_wire(read.clone());
    let back = |m: v1::SetRead| super::set_read_from_wire(m, &asked);
    assert_eq!(back(sent.clone()).expect("whole"), read);
    let mut fewer = sent.clone();
    fewer.keys.truncate(1);
    assert!(back(fewer).is_err());
    let mut without = sent.clone();
    without.prefixes.clear();
    assert!(back(without).is_err());
    let mut more = sent.clone();
    more.prefixes.extend([v1::PrefixRows::default()]);
    assert!(back(more).is_err());
    let mut unsaid = sent;
    unsaid.keys[0] = v1::KeyState { state: None };
    assert!(back(unsaid).is_err());
    for bound in [0, 5] {
        let failed = v1::StoreFailure {
            kind: Some(v1::store_failure::Kind::SetTooLarge(bound)),
        };
        assert!(StoreError::from_wire(failed).is_err(), "{bound}");
    }
}

/// The operations' arguments and answers on the wire (#144 S2-5c).
mod operations {
    use std::net::SocketAddr;

    use time::OffsetDateTime;
    use torngat_api::{Name, Scope};
    use torngat_pki::{RenewalTokenRecord, ServerRole};
    use uuid::Uuid;

    use super::*;
    use crate::SealedBackup;
    use crate::wire::{BackupFirst, backup_first, backup_parts};
    use crate::{
        BootQuote, Certificate, Challenge, FileKeyJoin, FirstCertificates, Proof, Secret,
        TpmAnswer, TpmJoin, VolumeKeyAnswer,
    };

    fn n(s: &str) -> Name {
        Name::new(s).unwrap()
    }

    fn at(seconds: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(seconds).unwrap()
    }

    const PEER: Option<SocketAddr> = Some(SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 7)),
        7445,
    ));

    fn scopes() -> Vec<Scope> {
        vec![
            Scope::Platform,
            Scope::Organization { org: n("o") },
            Scope::Project {
                org: n("o"),
                project: n("p"),
            },
        ]
    }

    fn certificate() -> Certificate {
        Certificate {
            chain_pem: "-----BEGIN CERTIFICATE-----".into(),
            not_after: at(2_000_000_000),
        }
    }

    /// `make()` there and back is `make()`, as `Debug` shows them (the answers are not `PartialEq`).
    fn same<T: Wire + std::fmt::Debug>(make: impl Fn() -> T)
    where
        T::Message: Message + Default,
    {
        assert_eq!(format!("{:?}", round(make())), format!("{:?}", make()));
    }

    /// Every operation's arguments come back as they went, a node's secret among them.
    #[test]
    fn every_operation_s_arguments_cross_as_themselves() {
        let uid = Uuid::now_v7();
        for scope in scopes() {
            let volume = (scope, n("v"), uid);
            assert_eq!(round(volume.clone()), volume);
            assert_eq!(
                round((n("n1"), uid, volume.clone(), 7)),
                (n("n1"), uid, volume, 7)
            );
        }
        let record = RenewalTokenRecord {
            secret_sha256: "ab".repeat(32),
            create_time: at(1),
            expire_time: at(2),
        };
        let key = |k: &str| torngat_store::Key::new("platform", [k]).unwrap();
        let proof = Proof::new(vec![
            Condition::Absent { key: key("a") },
            Condition::Revision {
                key: key("b"),
                revision: 7,
            },
        ]);
        let (node, back, rests) = round((n("n1"), record.clone(), proof.clone()));
        assert_eq!(
            (node, back.secret_sha256, back.create_time, back.expire_time),
            (n("n1"), record.secret_sha256, at(1), at(2))
        );
        assert_eq!(rests, proof);
        assert_eq!(round((true, proof.clone())), (true, proof));
        assert_eq!(
            round((n("n1"), uid, vec![1, 2])),
            (n("n1"), uid, vec![1, 2])
        );
        assert_eq!(
            round((n("n1"), vec![1], vec![2], vec![])),
            (n("n1"), vec![1], vec![2], vec![])
        );
        for peer in [PEER, None] {
            assert_eq!(round((n("n1"), vec![3], peer)), (n("n1"), vec![3], peer));
            let (token, csr, back) = round((Secret::new(b"tok".to_vec()), vec![4], peer));
            assert_eq!((token.expose(), csr, back), (&b"tok"[..], vec![4], peer));
            let join = round(FileKeyJoin {
                node: n("n2"),
                token_id: "t1".into(),
                token_secret: Secret::new(b"s1".to_vec()),
                csr_der: vec![5],
                peer,
            });
            assert_eq!(join.token_secret.expose(), b"s1");
            assert_eq!(
                (join.node, join.token_id, join.csr_der, join.peer),
                (n("n2"), "t1".into(), vec![5], peer)
            );
        }
        for role in [
            ServerRole::Controller,
            ServerRole::Api,
            ServerRole::Platform,
        ] {
            let (back, csr) = round((role, vec![6]));
            assert_eq!((format!("{back:?}"), csr), (format!("{role:?}"), vec![6]));
        }
        let join = round(TpmJoin {
            node: n("n3"),
            token_id: "t2".into(),
            token_secret: Secret::new(b"s2".to_vec()),
            csr_der: vec![1],
            ek_cert_der: vec![2],
            ak_public: vec![3],
            node_key_public: vec![4],
            root_disk: -3,
        });
        assert_eq!(join.token_secret.expose(), b"s2");
        assert_eq!(
            (
                join.node,
                join.token_id,
                join.csr_der,
                join.ek_cert_der,
                join.ak_public,
                join.node_key_public,
                join.root_disk
            ),
            (n("n3"), "t2".into(), vec![1], vec![2], vec![3], vec![4], -3)
        );
        for boot in [true, false] {
            let answer = round(TpmAnswer {
                challenge_id: "c".into(),
                activated_secret: Secret::new(b"a".to_vec()),
                certify_attest: vec![1],
                certify_signature: vec![2],
                boot: boot.then(|| BootQuote {
                    quote: vec![3],
                    signature: vec![4],
                    pcr7: vec![5],
                    pcr11: vec![6],
                    event_log: vec![7],
                }),
                peer: PEER,
            });
            assert_eq!(answer.activated_secret.expose(), b"a");
            let quote = answer
                .boot
                .map(|b| (b.quote, b.signature, b.pcr7, b.pcr11, b.event_log));
            assert_eq!(
                (
                    answer.challenge_id,
                    answer.certify_attest,
                    answer.certify_signature,
                    answer.peer,
                    quote
                ),
                (
                    "c".into(),
                    vec![1],
                    vec![2],
                    PEER,
                    boot.then(|| (vec![3], vec![4], vec![5], vec![6], vec![7]))
                )
            );
        }
    }

    /// Every operation's answer comes back as itself: what it gives, or its error (each error as
    /// `every_operation_error_crosses_as_itself` has them).
    #[test]
    fn every_operation_s_answer_crosses_as_itself() {
        let refused = || OpError::Refused("no".into());
        same::<Result<(), OpError>>(|| Ok(()));
        same::<Result<(), OpError>>(|| Err(refused()));
        same::<Result<bool, OpError>>(|| Ok(true));
        same::<Result<bool, OpError>>(|| Ok(false));
        same::<Result<bool, OpError>>(|| Err(refused()));
        same::<Result<Certificate, OpError>>(|| Ok(certificate()));
        same::<Result<Certificate, OpError>>(|| Err(refused()));
        for controller in [true, false] {
            same::<Result<FirstCertificates, OpError>>(|| {
                Ok(FirstCertificates {
                    member: 7,
                    peer: certificate(),
                    controller: controller.then(certificate),
                })
            });
        }
        same::<Result<FirstCertificates, OpError>>(|| Err(refused()));
        let challenge = round::<Result<Challenge, OpError>>(Ok(Challenge {
            challenge_id: "c".into(),
            id_object: vec![1],
            encrypted_secret: vec![2],
            nonce: vec![3],
        }))
        .unwrap();
        assert_eq!(
            (
                challenge.challenge_id,
                challenge.id_object,
                challenge.encrypted_secret,
                challenge.nonce
            ),
            ("c".into(), vec![1], vec![2], vec![3])
        );
        same::<Result<Challenge, OpError>>(|| Err(refused()));
        let key = torngat_keys::Secret::generate().unwrap();
        let bytes = *key.expose();
        let back = round(VolumeKeyAnswer {
            writes: 2,
            key: Ok(key),
        });
        assert_eq!((back.writes, *back.key.unwrap().expose()), (2, bytes));
        for writes in 0..=2 {
            same(|| VolumeKeyAnswer {
                writes,
                key: Err(OpError::Lost("gone".into())),
            });
        }
    }

    /// A volume whose scope is unset is refused, never read as the platform's scope
    /// (docs/SECURITY-NOTES.md, the seam's contract), alone or inside `Volume.Key`'s request; so is a
    /// scope whose kind is unset, and a key request without its volume.
    #[test]
    fn a_volume_whose_scope_is_unset_is_refused() {
        let volume = v1::VolumeRequest {
            scope: None,
            name: "v".into(),
            uid: Uuid::now_v7().as_bytes().to_vec(),
        };
        assert!(<(Scope, Name, Uuid)>::from_wire(volume.clone()).is_err());
        let asked = |volume| v1::VolumeKeyRequest {
            node: "n1".into(),
            caller: Uuid::now_v7().as_bytes().to_vec(),
            volume,
            epoch: 1,
        };
        assert!(
            <(Name, Uuid, (Scope, Name, Uuid), u64)>::from_wire(asked(Some(volume.clone())))
                .is_err()
        );
        assert!(<(Name, Uuid, (Scope, Name, Uuid), u64)>::from_wire(asked(None)).is_err());
        let unset_kind = v1::VolumeRequest {
            scope: Some(v1::Scope { kind: None }),
            ..volume.clone()
        };
        assert!(<(Scope, Name, Uuid)>::from_wire(unset_kind).is_err());
        // Set, it is the scope sent.
        let platform = v1::VolumeRequest {
            scope: Some(Scope::Platform.to_wire()),
            ..volume
        };
        assert_eq!(
            <(Scope, Name, Uuid)>::from_wire(platform).unwrap().0,
            Scope::Platform
        );
    }

    /// What is not one is refused: a peer that is not an address, a name that is not one, a time or
    /// a certificate left unset, a server role not known, a count of writes above 2, a key that is
    /// not 32 bytes, an answer left unset.
    #[test]
    fn an_operation_s_message_that_does_not_convert_is_refused() {
        type Resume = (Name, Vec<u8>, Option<SocketAddr>);
        let join = |peer: &str, node: &str| v1::JoinResumeRequest {
            node: node.into(),
            csr_der: vec![],
            peer: Some(peer.into()),
        };
        assert!(Resume::from_wire(join("10.0.0.7:1", "n1")).is_ok());
        assert!(Resume::from_wire(join("not-an-address", "n1")).is_err());
        assert!(Resume::from_wire(join("10.0.0.7:1", "N/1")).is_err());
        let token = v1::RenewalTokenRequest {
            node: "n1".into(),
            secret_sha256: String::new(),
            create_time: None,
            expire_time: Some(at(1).to_wire()),
            proof: Some(v1::Proof::default()),
        };
        type Token = (Name, RenewalTokenRecord, Proof);
        assert!(Token::from_wire(token.clone()).is_err());
        // Without its proof, which is never taken for an empty one.
        let whole = |proof| v1::RenewalTokenRequest {
            create_time: Some(at(1).to_wire()),
            proof,
            ..token.clone()
        };
        assert!(Token::from_wire(whole(Some(v1::Proof::default()))).is_ok());
        assert!(Token::from_wire(whole(None)).is_err());
        let hold = v1::LevelHoldRequest {
            hold: true,
            proof: None,
        };
        assert!(<(bool, Proof)>::from_wire(hold).is_err());
        assert!(Certificate::from_wire(v1::Certificate::default()).is_err());
        assert!(FirstCertificates::from_wire(v1::FirstCertificates::default()).is_err());
        let role = v1::ServerCertificateRequest {
            role: 4,
            csr_der: vec![],
        };
        assert!(<(ServerRole, Vec<u8>)>::from_wire(role).is_err());
        let key = |writes, bytes: usize| v1::VolumeKeyAnswer {
            writes,
            answer: Some(v1::volume_key_answer::Answer::Key(vec![1; bytes])),
        };
        assert!(VolumeKeyAnswer::from_wire(key(2, 32)).is_ok());
        assert!(VolumeKeyAnswer::from_wire(key(3, 32)).is_err());
        assert!(VolumeKeyAnswer::from_wire(key(257, 32)).is_err());
        assert!(VolumeKeyAnswer::from_wire(key(1, 31)).is_err());
        assert!(VolumeKeyAnswer::from_wire(key(1, 33)).is_err());
        assert!(VolumeKeyAnswer::from_wire(v1::VolumeKeyAnswer::default()).is_err());
        assert!(<Result<(), OpError>>::from_wire(v1::OpAnswer::default()).is_err());
        assert!(
            <Result<Certificate, OpError>>::from_wire(v1::CertificateAnswer::default()).is_err()
        );
    }

    /// The parts of `Backup.Make`'s stream add up to the backup, in chunks of at most 1 MiB; a chunk
    /// past the announced length, a stream that ends short of it, a chunk first or a part left unset
    /// is refused: a backup crosses whole or not at all.
    #[test]
    fn a_backup_s_parts_add_up_to_its_length() {
        let chunk = torngat_proto::seam::MAX_BACKUP_CHUNK;
        let sealed: Vec<u8> = (0..chunk * 2 + 17).map(|i| i as u8).collect();
        let parts: Vec<_> = backup_parts(Ok(Some(SealedBackup::new(sealed.clone())))).collect();
        assert_eq!(parts.len(), 4);
        let assemble = |parts: Vec<v1::BackupPart>| {
            let mut parts = parts.into_iter();
            let BackupFirst::Follows(mut a) = backup_first(parts.next().unwrap())? else {
                panic!("a backup follows");
            };
            for p in parts {
                a.push(p)?;
            }
            a.finish()
        };
        assert_eq!(assemble(parts.clone()).unwrap().into_bytes(), sealed);
        let extra = v1::BackupPart {
            part: Some(v1::backup_part::Part::Chunk(vec![0])),
        };
        let mut longer = parts.clone();
        longer.push(extra.clone());
        assert!(assemble(longer).is_err());
        // Refused when it comes, not gathered and refused at the end.
        let BackupFirst::Follows(mut a) = backup_first(parts[0].clone()).unwrap() else {
            panic!("a backup follows");
        };
        for p in &parts[1..] {
            a.push(p.clone()).unwrap();
        }
        assert!(a.push(extra).is_err());
        let mut shorter = parts.clone();
        shorter.pop();
        assert!(assemble(shorter).is_err());
        assert!(backup_first(parts[1].clone()).is_err());
        assert!(backup_first(v1::BackupPart::default()).is_err());
        let mut unset = parts;
        unset.insert(2, v1::BackupPart::default());
        assert!(assemble(unset).is_err());
        let none: Vec<_> = backup_parts(Ok(None)).collect();
        assert_eq!(none.len(), 1);
        assert!(matches!(
            backup_first(none[0].clone()),
            Ok(BackupFirst::Done(Ok(None)))
        ));
        let refused: Vec<_> =
            backup_parts(Err(OpError::Conflict(crate::BACKUP_BUSY.into()))).collect();
        assert_eq!(refused.len(), 1);
        let Ok(BackupFirst::Done(Err(e))) = backup_first(refused[0].clone()) else {
            panic!("a refusal");
        };
        assert_eq!(
            format!("{e:?}"),
            format!("Conflict({:?})", crate::BACKUP_BUSY)
        );
    }

    /// A sealed backup, the first part that announces one and the chunks gathered show only their
    /// name in `Debug`, as `BackupPart` does: no byte of the backup and no length.
    #[test]
    fn a_backup_shows_only_its_name() {
        let sealed = SealedBackup::new(vec![0xab; 40]);
        assert_eq!(format!("{sealed:?}"), "SealedBackup(<redacted>)");
        assert_eq!(
            format!("{:?}", Some(sealed.clone())),
            "Some(SealedBackup(<redacted>))"
        );
        let mut parts = backup_parts(Ok(Some(sealed)));
        let first = backup_first(parts.next().unwrap()).unwrap();
        assert_eq!(format!("{first:?}"), "BackupFirst(<redacted>)");
        let BackupFirst::Follows(mut a) = first else {
            panic!("a backup follows");
        };
        a.push(parts.next().unwrap()).unwrap();
        assert_eq!(format!("{a:?}"), "BackupAssembly(<redacted>)");
        let done = backup_first(backup_parts(Ok(None)).next().unwrap()).unwrap();
        assert_eq!(format!("{done:?}"), "BackupFirst(<redacted>)");
    }
}

// ---- The eight of S2-3c (#144 S2-5d) ----

mod members {
    use std::net::SocketAddr;

    use time::OffsetDateTime;
    use torngat_api::Name;
    use torngat_api::node::{MemberKind, MemberState};
    use torngat_members::Record;
    use torngat_members::cleared::{How, Mark};
    use torngat_members::level::{Level, Stored};
    use torngat_pki::admin::AdminFingerprint;

    use super::*;
    use crate::{AdminKey, AdminKeys, EndWait, Proof};

    fn n(s: &str) -> Name {
        Name::new(s).expect("name")
    }

    fn at(seconds: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp_nanos(i128::from(seconds) * 1_000_000_000 + 7)
            .expect("time")
    }

    fn record(address: Option<SocketAddr>, keys_sent: Option<OffsetDateTime>) -> Record {
        Record {
            node: n("n1"),
            kind: MemberKind::Controller,
            state: MemberState::Voter,
            address,
            spki_sha256: "cd".repeat(32),
            since: at(1_700_000_000),
            keys_sent,
        }
    }

    fn key(name: &str, b: u8) -> AdminKey {
        AdminKey {
            name: n(name),
            fingerprint: AdminFingerprint([b; 32]),
        }
    }

    /// A person of the platform, as an act's author.
    fn person() -> torngat_members::Author {
        let label = r#"user:platform/corp/"ann""#.to_owned();
        torngat_members::Author::person(label, uuid::Uuid::from_u128(7)).expect("author")
    }

    const HOWS: [How; 5] = [
        How::Reported,
        How::NeverJoined,
        How::Forgotten,
        How::Forced,
        How::Restore,
    ];

    /// Spec test 5: every argument and answer of the eight crosses as itself: a record with and
    /// without an address and `keys_sent`, a mark with and without `by`, every end with each kind
    /// and none, one key and four, a stored level, and each answer, done or refused.
    #[test]
    fn every_member_operation_s_arguments_and_answers_cross_as_themselves() {
        let absent = || Condition::Absent {
            key: super::key("a"),
        };
        let proof = || Proof::new(vec![absent()]);
        let address: SocketAddr = "10.0.0.5:7445".parse().expect("address");
        for r in [
            record(None, None),
            record(Some(address), Some(at(1_800_000_000))),
            record(Some("[fd00::1]:7445".parse().expect("v6")), None),
        ] {
            assert_eq!(round(r.clone()), r);
            assert_eq!(round((7u64, r.clone())), (7, r.clone()));
            let ok = || -> Result<Record, OpError> { Ok(r.clone()) };
            assert_eq!(format!("{:?}", round(ok())), format!("{:?}", ok()));
        }
        for how in HOWS {
            let mut mark = Mark::new(how, at(1_750_000_000));
            assert_eq!(round(mark.clone()), mark);
            if how.by_administrator() {
                for by in [AdminFingerprint([9; 32]).into(), person()] {
                    mark.by = Some(by);
                    assert_eq!(round(mark.clone()), mark);
                }
            }
            let ended = (record(None, None), mark);
            assert_eq!(round(ended.clone()), ended);
            for kind in [
                None,
                Some(MemberKind::Controller),
                Some(MemberKind::NonVoting),
            ] {
                for (by, drop_report_time) in [
                    (None, false),
                    (Some(AdminFingerprint([4; 32]).into()), true),
                    (Some(person()), false),
                ] {
                    let ending = EndWait {
                        how,
                        kind,
                        by,
                        drop_report_time,
                    };
                    let sent = (n("n2"), 5u64, ending.clone(), proof());
                    let (node, id, back, held) = round(sent);
                    assert_eq!((node, id), (n("n2"), 5));
                    assert_eq!(held.conditions(), proof().conditions());
                    assert_eq!(format!("{back:?}"), format!("{ending:?}"));
                }
            }
        }
        for keys in [
            AdminKeys::one(n("admin"), AdminFingerprint([1; 32])),
            AdminKeys::new(vec![key("a", 1), key("b", 2), key("c", 3), key("d", 4)]).expect("four"),
        ] {
            assert_eq!(round((keys.clone(), 11u64)), (keys, 11));
        }
        for kind in [MemberKind::Controller, MemberKind::NonVoting] {
            assert_eq!(round((n("n3"), kind, proof())), (n("n3"), kind, proof()));
            assert_eq!(round((4u64, kind, proof())), (4, kind, proof()));
        }
        assert_eq!(round((4u64, address, proof())), (4, address, proof()));
        assert_eq!(round((4u64, proof())), (4, proof()));
        for (year, release, hold) in [(2026, 1, false), (0, 999, true), (9999, 1, true)] {
            let s = Stored {
                level: Level::new(year, release).expect("level"),
                hold,
            };
            assert_eq!(round(s), s);
            let ok = || -> Result<Stored, OpError> { Ok(s) };
            assert_eq!(format!("{:?}", round(ok())), format!("{:?}", ok()));
        }
        let ids =
            || -> [Result<u64, OpError>; 2] { [Ok(12), Err(OpError::Conflict("changed".into()))] };
        for (id, back) in ids().into_iter().zip(ids().map(round)) {
            assert_eq!(format!("{back:?}"), format!("{id:?}"));
        }
        let refused = || -> Result<(Record, Mark), OpError> {
            Err(OpError::Member(torngat_members::MemberError::NotEnded {
                id: 3,
                state: MemberState::Removing,
            }))
        };
        assert_eq!(
            format!("{:?}", round(refused())),
            format!("{:?}", refused())
        );
    }

    /// Whether `m` is refused as a `T`.
    fn refused_as<T: Wire>(m: T::Message) -> bool {
        T::from_wire(m).is_err()
    }

    /// Spec test 6: what does not convert is refused, never cut down or defaulted: a kind, a
    /// state or a how left unstated or unknown, an address that is no socket address, a
    /// fingerprint that is not 32 bytes, an administrator's key on a mark that is no
    /// administrator's, a year or a release out of range, a list of keys the format refuses (none,
    /// five, a name or a fingerprint twice), a time unset, an answer unset, a name that is not one.
    #[test]
    fn a_member_operation_s_message_that_does_not_convert_is_refused() {
        let time = |nanos| {
            Some(v1::Time {
                unix_seconds: 1,
                nanos,
            })
        };
        let unproved = || Some(v1::Proof::default());
        // Requests.
        for (node, kind) in [("n1", 0), ("n1", 3), ("Not A Name", 1)] {
            let m = v1::MemberCreateRequest {
                node: node.into(),
                kind,
                proof: unproved(),
            };
            assert!(refused_as::<(Name, MemberKind, Proof)>(m), "{node} {kind}");
        }
        for kind in [0, -1, 3] {
            let proof = unproved();
            let m = v1::MemberKindRequest { id: 1, kind, proof };
            assert!(refused_as::<(u64, MemberKind, Proof)>(m));
        }
        // Without the field, which is never taken for no condition.
        for proof in [unproved(), None] {
            let ok = proof.is_some();
            let m = v1::MemberCreateRequest {
                node: "n1".into(),
                kind: 1,
                proof: proof.clone(),
            };
            assert_eq!(<(Name, MemberKind, Proof)>::from_wire(m).is_ok(), ok);
            let m = v1::MemberKindRequest {
                id: 1,
                kind: 1,
                proof: proof.clone(),
            };
            assert_eq!(<(u64, MemberKind, Proof)>::from_wire(m).is_ok(), ok);
            let m = v1::MemberAddressRequest {
                id: 1,
                address: "10.0.0.1:7445".into(),
                proof: proof.clone(),
            };
            assert_eq!(<(u64, SocketAddr, Proof)>::from_wire(m).is_ok(), ok);
            let m = v1::MemberRequest { id: 1, proof };
            assert_eq!(<(u64, Proof)>::from_wire(m).is_ok(), ok);
        }
        for address in ["", "10.0.0.1", "x:7445", "10.0.0.1:99999"] {
            let m = v1::MemberAddressRequest {
                id: 1,
                address: address.into(),
                proof: unproved(),
            };
            assert!(refused_as::<(u64, SocketAddr, Proof)>(m), "{address}");
        }
        let end = v1::MemberEndWaitRequest {
            node: "n1".into(),
            id: 2,
            how: 3,
            kind: None,
            by_sha256: None,
            drop_report_time: false,
            by_person: None,
            proof: Some(v1::Proof::default()),
        };
        let named = |label: &str, uid| {
            let label = label.into();
            Some(v1::PersonAuthor { label, uid })
        };
        type End = (Name, u64, EndWait, crate::Proof);
        assert!(End::from_wire(end.clone()).is_ok());
        let renew = |proof| v1::MemberRenewRequest {
            node: "n1".into(),
            proof,
        };
        assert!(<(Name, crate::Proof)>::from_wire(renew(end.proof.clone())).is_ok());
        assert!(refused_as::<(Name, crate::Proof)>(renew(None)));
        for wrong in [
            v1::MemberEndWaitRequest {
                proof: None,
                ..end.clone()
            },
            v1::MemberEndWaitRequest {
                how: 0,
                ..end.clone()
            },
            v1::MemberEndWaitRequest {
                how: 6,
                ..end.clone()
            },
            v1::MemberEndWaitRequest {
                kind: Some(0),
                ..end.clone()
            },
            v1::MemberEndWaitRequest {
                by_sha256: Some(vec![1; 31]),
                ..end.clone()
            },
            v1::MemberEndWaitRequest {
                by_sha256: Some(vec![1; 33]),
                ..end.clone()
            },
            v1::MemberEndWaitRequest {
                by_sha256: Some(vec![1; 32]),
                by_person: named("user:a", vec![1; 16]),
                ..end.clone()
            },
            v1::MemberEndWaitRequest {
                by_person: named("a", vec![1; 16]),
                ..end.clone()
            },
            v1::MemberEndWaitRequest {
                by_person: named("user:a", vec![1; 15]),
                ..end.clone()
            },
            v1::MemberEndWaitRequest {
                by_person: named("user:a", vec![0; 16]),
                ..end.clone()
            },
        ] {
            assert!(refused_as::<End>(wrong.clone()), "{wrong:?}");
        }
        let admin = |name: &str, b: u8| v1::AdminKey {
            name: name.into(),
            sha256: vec![b; 32],
        };
        for keys in [
            vec![],
            (1..=5).map(|i| admin(&format!("k{i}"), i)).collect(),
            vec![admin("a", 1), admin("a", 2)],
            vec![admin("a", 1), admin("b", 1)],
            vec![v1::AdminKey {
                name: "a".into(),
                sha256: vec![1; 31],
            }],
            vec![admin("Not A Name", 1)],
        ] {
            let m = v1::AdminKeysReplaceRequest { keys, revision: 1 };
            assert!(refused_as::<(AdminKeys, u64)>(m.clone()), "{m:?}");
        }
        // Answers.
        let good = record(Some("10.0.0.5:7445".parse().expect("address")), None).to_wire();
        for wrong in [
            v1::MemberRecord {
                kind: 0,
                ..good.clone()
            },
            v1::MemberRecord {
                state: 0,
                ..good.clone()
            },
            v1::MemberRecord {
                state: 7,
                ..good.clone()
            },
            v1::MemberRecord {
                address: Some("10.0.0.5".into()),
                ..good.clone()
            },
            v1::MemberRecord {
                since: None,
                ..good.clone()
            },
            v1::MemberRecord {
                keys_sent: time(1_000_000_000),
                ..good.clone()
            },
            v1::MemberRecord {
                node: String::new(),
                ..good.clone()
            },
        ] {
            assert!(refused_as::<Record>(wrong.clone()), "{wrong:?}");
        }
        let mark = v1::ClearedMark {
            how: 4,
            time: time(0),
            by_sha256: Some(vec![2; 32]),
            by_person: None,
        };
        assert!(Mark::from_wire(mark.clone()).is_ok());
        for wrong in [
            v1::ClearedMark {
                how: 0,
                ..mark.clone()
            },
            v1::ClearedMark {
                how: 9,
                ..mark.clone()
            },
            v1::ClearedMark {
                time: None,
                ..mark.clone()
            },
            v1::ClearedMark {
                by_sha256: Some(vec![2; 16]),
                ..mark.clone()
            },
            // An administrator's key on the node's own report, on a never-joined end, on a
            // restore's.
            v1::ClearedMark {
                how: 1,
                ..mark.clone()
            },
            v1::ClearedMark {
                how: 2,
                ..mark.clone()
            },
            v1::ClearedMark {
                how: 5,
                ..mark.clone()
            },
        ] {
            assert!(refused_as::<Mark>(wrong.clone()), "{wrong:?}");
        }
        for (year, release) in [
            (10_000, 1),
            (70_000, 1),
            (2026, 0),
            (2026, 1_000),
            (2026, 65_537),
        ] {
            let m = v1::LevelStored {
                year,
                release,
                hold: false,
            };
            assert!(refused_as::<Stored>(m), "{year}.{release}");
        }
        assert!(refused_as::<Result<u64, OpError>>(v1::MemberIdAnswer {
            answer: None
        }));
        assert!(refused_as::<Result<Record, OpError>>(
            v1::MemberRecordAnswer { answer: None }
        ));
        assert!(refused_as::<Result<(u64, Record), OpError>>(
            v1::MemberRenewAnswer {
                answer: Some(v1::member_renew_answer::Answer::Renewed(
                    v1::MemberRenewed {
                        id: 1,
                        record: None,
                    }
                )),
            }
        ));
        assert!(refused_as::<Result<(Record, Mark), OpError>>(
            v1::MemberEndWaitAnswer {
                answer: Some(v1::member_end_wait_answer::Answer::Ended(
                    v1::MemberWaitEnded {
                        record: Some(good.clone()),
                        mark: None,
                    }
                )),
            }
        ));
        assert!(refused_as::<Result<Stored, OpError>>(v1::LevelAnswer {
            answer: None
        }));
    }
}
