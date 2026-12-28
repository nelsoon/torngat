//! Access for a time, as it is stored: eligibilities, and requests.

use serde_json::{Value, json};
use time::OffsetDateTime;
use torngat_api::access::{AccessError, EndCause, EndedAccess, MAX_APPROVERS, Member};
use torngat_api::iam::{Identity, MAX_PRINCIPAL_ID_LEN, Node, RoleOwner};
use torngat_api::identity::Groups;
use torngat_iam::{
    AccessDamage, AccessRequestRecord, EligibilityRecord, MAX_ACCESS_REQUEST_RECORD_LEN,
    MAX_ELIGIBILITY_RECORD_LEN, Misread,
};
use uuid::Uuid;

use crate::world::{folder, name, person, role, uid};

const ID: &str = "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b";

/// Eligibilities as stored, version 1: for a predefined role on the organization, with two approvers;
/// for a custom role on a project, for a group; and on a folder, which no request names yet. Only ever
/// added to.
const ELIGIBLE: [&str; 3] = [
    r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","node":{"kind":"organization","org":"acme"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","spec":{"role":"admin","principal":{"kind":"user","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"ann"},"max_seconds":3600,"approvers":[{"kind":"user","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"bob"},{"kind":"group","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"leads"}]},"create_time":"2026-12-28T10:00:00Z","created_by":"laptop"}"#,
    r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","node":{"kind":"project","org":"acme","project":"web"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","spec":{"role":"billing","role_owner":"organization","role_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6e","principal":{"kind":"group","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"ops"},"max_seconds":86400,"approvers":[{"kind":"user","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"bob"}]},"create_time":"2026-12-28T10:00:00Z","created_by":"laptop"}"#,
    r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","node":{"kind":"folder","org":"acme","folder":"eng"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","spec":{"role":"editor","principal":{"kind":"user","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"ann"},"max_seconds":300,"approvers":[{"kind":"group","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"leads"}]},"create_time":"2026-12-28T10:00:00Z","created_by":"laptop"}"#,
];

/// Requests as stored, version 1: a member's that waits; the same, approved for less and ended by
/// somebody; one that nobody answered; and one of support, given less. Only ever added to.
const REQUESTS: [&str; 4] = [
    r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","org_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","request_time":"2026-12-28T10:00:00Z","kind":"member","asker":{"kind":"user","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"ann"},"eligibility":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6e","reason":"the disk is full","reference":"T-12","asked":{"role":"admin","node":{"kind":"organization","org":"acme"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","seconds":3600},"answer_by":"2026-12-29T10:00:00Z"}"#,
    r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","org_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","request_time":"2026-12-28T10:00:00Z","kind":"member","asker":{"kind":"user","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"ann"},"eligibility":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6e","reason":"the disk is full","asked":{"role":"billing","role_owner":"organization","role_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a71","node":{"kind":"organization","org":"acme"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","seconds":3600},"answer_by":"2026-12-29T10:00:00Z","approved":{"by":"bob","time":"2026-12-28T10:05:00Z","role":"billing","node":{"kind":"project","org":"acme","project":"web"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6f","seconds":1800,"until":"2026-12-28T10:35:00Z","binding":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a70"},"ended":{"cause":"ended","by":"ann","time":"2026-12-28T10:20:00Z"}}"#,
    r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","org_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","request_time":"2026-12-28T10:00:00Z","kind":"member","asker":{"kind":"user","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"ann"},"eligibility":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6e","reason":"the disk is full","asked":{"role":"editor","node":{"kind":"folder","org":"acme","folder":"eng"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a70","seconds":3600},"answer_by":"2026-12-29T10:00:00Z","ended":{"cause":"unanswered","time":"2026-12-29T10:00:00Z"}}"#,
    r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","org_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","request_time":"2026-12-28T10:00:00Z","kind":"support","asker":{"kind":"admin_key","label":"laptop","fingerprint":"torngatk1-sha256:0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f"},"reason":"your ticket","asked":{"role":"editor","node":{"kind":"project","org":"acme","project":"web"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6f","seconds":3600},"answer_by":"2027-01-01T10:00:00Z","approved":{"by":"bob","time":"2026-12-28T10:05:00Z","role":"viewer","node":{"kind":"project","org":"acme","project":"web"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6f","seconds":3600,"until":"2026-12-28T11:05:00Z","binding":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a70"}}"#,
];

fn eligibility(value: &str) -> Result<EligibilityRecord, AccessDamage> {
    EligibilityRecord::decode("acme", ID, value.as_bytes())
}

fn request(value: &str) -> Result<AccessRequestRecord, AccessDamage> {
    AccessRequestRecord::decode("acme", ID, value.as_bytes())
}

/// `known` with `value` at `at`; with `None`, without what is there.
fn changed(known: &str, at: &str, value: Option<Value>) -> String {
    let mut other: Value = serde_json::from_str(known).unwrap();
    if let (Some(there), Some(value)) = (other.pointer_mut(at), &value) {
        *there = value.clone();
        return other.to_string();
    }
    let (parent, field) = at.rsplit_once('/').unwrap();
    let parent = other.pointer_mut(parent).unwrap();
    let parent = parent.as_object_mut().unwrap();
    match value {
        Some(value) => assert_eq!(parent.insert(field.to_owned(), value), None),
        None => assert!(parent.remove(field).is_some()),
    }
    other.to_string()
}

#[test]
fn the_stored_eligibility_known_answer() {
    for known in ELIGIBLE {
        let read = eligibility(known).unwrap();
        assert_eq!(read.encode().unwrap(), known.as_bytes());
    }
    let [organization, project, on_folder] = ELIGIBLE.map(|k| eligibility(k).unwrap());
    assert_eq!(organization.spec.approvers.len(), 2);
    assert_eq!(project.spec.role_owner, Some(RoleOwner::Organization));
    assert_eq!(on_folder.node, folder("acme", "eng"));
}

#[test]
fn the_stored_request_known_answer() {
    for known in REQUESTS {
        let read = request(known).unwrap();
        assert_eq!(read.encode().unwrap(), known.as_bytes());
    }
}

/// A record is read whole or refused: another version, a field that is not known, is `null` or in
/// another form, and one of another key. What is not read is not written either.
#[test]
fn a_record_of_access_is_read_whole_or_refused() {
    let unreadable = AccessDamage::Misread(Misread::Unreadable);
    let of = |value: &str, is_request| {
        if is_request {
            request(value).map(|_| ())
        } else {
            eligibility(value).map(|_| ())
        }
    };
    for (known, is_request) in [(ELIGIBLE[0], false), (REQUESTS[1], true)] {
        for (at, value) in [
            ("/v", Some(json!(2))),
            ("/v", None),
            ("/uid", Some(json!(null))),
            ("/until", Some(json!("2027-01-01T00:00:00Z"))),
        ] {
            let other = changed(known, at, value);
            assert_eq!(of(&other, is_request), Err(unreadable), "{other}");
        }
        let whole: Value = serde_json::from_str(known).unwrap();
        let fields: Vec<_> = whole.as_object().unwrap().values().collect();
        for other in [json!(fields), json!({}), json!(null)] {
            assert_eq!(of(&other.to_string(), is_request), Err(unreadable));
        }
        let moved = changed(known, "/uid", Some(json!(uid(7))));
        assert_eq!(of(&moved, is_request), Err(AccessDamage::Elsewhere));
    }
    for at in ["/node/folder", "/spec/until", "/spec/principal/until"] {
        let other = changed(ELIGIBLE[0], at, Some(json!("eng")));
        assert_eq!(eligibility(&other), Err(unreadable), "{other}");
    }
    for at in [
        "/asker/until",
        "/asked/until",
        "/approved/until2",
        "/ended/until",
    ] {
        let other = changed(REQUESTS[1], at, Some(json!("eng")));
        assert_eq!(request(&other), Err(unreadable), "{other}");
    }
    let elsewhere = EligibilityRecord::decode("other", ID, ELIGIBLE[0].as_bytes());
    assert_eq!(elsewhere, Err(AccessDamage::Elsewhere));
    let elsewhere = AccessRequestRecord::decode("other", ID, REQUESTS[0].as_bytes());
    assert_eq!(elsewhere, Err(AccessDamage::Elsewhere));

    // A record at its bound is read, and one byte more is not.
    let too_long = Err(AccessDamage::Misread(Misread::TooLong));
    let padded = |known: &str, len: usize| format!("{known:<len$}");
    let (max, known) = (MAX_ELIGIBILITY_RECORD_LEN, ELIGIBLE[0]);
    assert!(eligibility(&padded(known, max)).is_ok());
    assert_eq!(eligibility(&padded(known, max + 1)), too_long);
    let (max, known) = (MAX_ACCESS_REQUEST_RECORD_LEN, REQUESTS[0]);
    assert!(request(&padded(known, max)).is_ok());
    assert!(matches!(
        request(&padded(known, max + 1)),
        Err(AccessDamage::Misread(Misread::TooLong))
    ));
}

/// What no request can ask for is not read, and not written: an eligibility without an approver, of a
/// guest, or without the uid of a provider, would let in somebody that nobody named.
#[test]
fn an_eligibility_that_nobody_could_make_is_refused() {
    let out_of_bounds = AccessDamage::OutOfBounds;
    let guest = json!({"kind": "user", "organization": "partner", "organization_uid": uid(8),
        "provider": "corp", "provider_uid": uid(9), "id": "eve"});
    for (at, value, want) in [
        (
            "/spec/approvers",
            Some(json!([])),
            out_of_bounds(AccessError::ApproverCount),
        ),
        (
            "/spec/approvers/0",
            Some(guest.clone()),
            out_of_bounds(AccessError::Guest),
        ),
        (
            "/spec/principal",
            Some(guest),
            out_of_bounds(AccessError::Guest),
        ),
        (
            "/spec/max_seconds",
            Some(json!(86_401)),
            out_of_bounds(AccessError::Seconds),
        ),
        (
            "/node",
            Some(json!({"kind": "platform"})),
            out_of_bounds(AccessError::Node),
        ),
        ("/node_uid", Some(json!(uid(0))), AccessDamage::Uid),
        ("/uid", Some(json!(uid(0))), AccessDamage::Uid),
        ("/spec/principal/provider_uid", None, AccessDamage::Uid),
        ("/spec/approvers/1/provider_uid", None, AccessDamage::Uid),
        (
            "/spec/approvers/1/provider_uid",
            Some(json!(uid(0))),
            AccessDamage::Uid,
        ),
        // The uid of a role that has none, and none of a role that has one.
        ("/spec/role_uid", Some(json!(uid(9))), AccessDamage::Uid),
        (
            "/spec/role_owner",
            Some(json!("organization")),
            AccessDamage::Uid,
        ),
    ] {
        let other = changed(ELIGIBLE[0], at, value);
        assert_eq!(eligibility(&other), Err(want), "{other}");
        let record: EligibilityRecord = serde_json::from_str(&other).unwrap();
        assert_eq!(record.encode(), Err(want), "{other}");
    }
}

/// Never more than was asked: not longer, in no other place, no other role; and a member asks by an
/// eligibility, support by none.
#[test]
fn a_request_that_nobody_could_make_is_refused() {
    let [waits, approved, _, support] = REQUESTS;
    let project = |org: &str| json!({"kind": "project", "org": org, "project": "web"});
    let words = |e| AccessDamage::OutOfBounds(e);
    for (known, at, value, want) in [
        (
            waits,
            "/reason",
            Some(json!("")),
            words(AccessError::Reason),
        ),
        (
            waits,
            "/reference",
            Some(json!("a\u{202E}")),
            words(AccessError::Reference),
        ),
        (
            waits,
            "/asked/seconds",
            Some(json!(1)),
            words(AccessError::Seconds),
        ),
        (waits, "/org_uid", Some(json!(uid(0))), AccessDamage::Uid),
        (
            waits,
            "/asked/role_uid",
            Some(json!(uid(9))),
            AccessDamage::Uid,
        ),
        (waits, "/eligibility", None, AccessDamage::Asker),
        (waits, "/kind", Some(json!("support")), AccessDamage::Asker),
        (waits, "/kind", Some(json!("other")), AccessDamage::Asker),
        (waits, "/asker/provider_uid", None, AccessDamage::Asker),
        (support, "/kind", Some(json!("member")), AccessDamage::Asker),
        (
            support,
            "/eligibility",
            Some(json!(uid(9))),
            AccessDamage::Asker,
        ),
        (
            support,
            "/asked/role",
            Some(json!("admin")),
            AccessDamage::Asker,
        ),
        (
            support,
            "/asker/fingerprint",
            Some(json!("0f")),
            AccessDamage::Asker,
        ),
        (
            approved,
            "/approved/role",
            Some(json!("viewer")),
            AccessDamage::Approved,
        ),
        (
            approved,
            "/approved/seconds",
            Some(json!(3601)),
            AccessDamage::Approved,
        ),
        (
            approved,
            "/approved/until",
            Some(json!("2026-12-28T10:35:01Z")),
            AccessDamage::Approved,
        ),
        (
            approved,
            "/approved/node",
            Some(project("other")),
            AccessDamage::Approved,
        ),
        // The place that was asked, of another uid.
        (
            approved,
            "/approved/node",
            Some(json!({"kind": "organization", "org": "acme"})),
            AccessDamage::Approved,
        ),
        (
            approved,
            "/approved/binding",
            Some(json!(uid(0))),
            AccessDamage::Approved,
        ),
        // Support asked for a project alone.
        (
            support,
            "/approved/node",
            Some(json!({"kind": "organization", "org": "acme"})),
            AccessDamage::Approved,
        ),
        (
            support,
            "/approved/role",
            Some(json!("admin")),
            AccessDamage::Approved,
        ),
        // Who did it is said exactly when somebody did, and what was approved is not refused.
        (approved, "/ended/by", None, AccessDamage::Ended),
        (
            approved,
            "/ended/cause",
            Some(json!("expired")),
            AccessDamage::Ended,
        ),
        (
            approved,
            "/ended/cause",
            Some(json!("refused")),
            AccessDamage::Ended,
        ),
        (
            approved,
            "/ended/cause",
            Some(json!("other")),
            AccessDamage::Ended,
        ),
        (approved, "/approved", None, AccessDamage::Ended),
    ] {
        let other = changed(known, at, value);
        assert_eq!(request(&other), Err(want), "{other}");
        let record: AccessRequestRecord = serde_json::from_str(&other).unwrap();
        assert_eq!(record.encode(), Err(want), "{other}");
    }
    // A word of a later release is not taken for one of today, and not lost either.
    for (known, at) in [(waits, "/kind"), (approved, "/ended/cause")] {
        let other = changed(known, at, Some(json!("later")));
        let unreadable = AccessDamage::Misread(Misread::Unreadable);
        assert_eq!(request(&other), Err(unreadable), "{other}");
    }
}

/// Whoever is named, by whoever has the longest name: with every character that JSON escapes too.
#[test]
fn the_longest_record_of_access_fits() {
    let long = "n".repeat(63);
    let quoted = |n: u128| format!("{n}{}", "\"".repeat(MAX_PRINCIPAL_ID_LEN - 1));
    let who = |n: u128| Identity {
        organization: None,
        organization_uid: None,
        provider: name(&long),
        provider_uid: Some(Uuid::max()),
        id: quoted(n),
    };
    let author = person(1, &quoted(1), Groups::NotStated).author() + &long + &long;
    let node = Node::Project {
        org: name(&long),
        project: name(&long),
    };
    let time = OffsetDateTime::from_unix_timestamp_nanos(1_798_000_000_123_456_789).unwrap();

    let mut longest = eligibility(ELIGIBLE[1]).unwrap();
    longest.node = node.clone();
    longest.create_time = time;
    longest.created_by = author.clone();
    longest.spec.role = role(&long);
    longest.spec.principal = Member::Group(who(0));
    let approvers = 0..u128::try_from(MAX_APPROVERS).unwrap();
    longest.spec.approvers = approvers.map(|n| Member::Group(who(n))).collect();
    let value = longest.encode().unwrap();
    assert_eq!(EligibilityRecord::decode(&long, ID, &value), Ok(longest));

    let mut longest = request(REQUESTS[1]).unwrap();
    longest.asker = torngat_api::access::Asker::User(who(0));
    longest.reason = "\"".repeat(500);
    longest.reference = Some("\"".repeat(64));
    longest.asked.role = role(&long);
    longest.asked.node = node.clone();
    let approved = longest.approved.as_mut().unwrap();
    approved.until += time - approved.time;
    approved.time = time;
    approved.by = author.clone();
    approved.role = role(&long);
    approved.node = node;
    approved.node_uid = longest.asked.node_uid;
    longest.ended = Some(EndedAccess {
        cause: EndCause::BindingRemoved,
        by: Some(author),
        time,
    });
    let value = longest.encode().unwrap();
    assert_eq!(AccessRequestRecord::decode(&long, ID, &value), Ok(longest));
}
