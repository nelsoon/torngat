#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use prost::Message;
use torngat_proto::seam::{self, v1};
use torngat_store::key::MAX_KEY_LEN;
use torngat_store::{
    Condition, Event, FailedCondition, Key, MAX_CONDITIONS, MAX_OPERATIONS, MAX_TRANSACTION_BYTES,
    MAX_VALUE_LEN, Operation, Precondition, Prefix, StoreError, TRANSACTION_VERSION, Transaction,
    Unconfirmed, Versioned,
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
            | StoreError::Refused(_) => {}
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
            | OpError::Lost(_) => {}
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

/// A kind this version does not know, or a `oneof` left unset, is refused (H6: a third server
/// role is not taken as one of the two).
#[test]
fn an_unknown_kind_is_refused() {
    for role in [0, 3, -1] {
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
