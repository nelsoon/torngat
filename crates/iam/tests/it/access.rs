//! Access for a time, as it is stored: eligibilities, and requests.

use serde_json::{Value, json};
use time::OffsetDateTime;
use torngat_api::access::{
    AccessError, AccessRequestKind, Actor, EndCause, EndedAccess, MAX_APPROVERS, Member,
};
use torngat_api::iam::{AccountOwner, Identity, MAX_PRINCIPAL_ID_LEN, Node, RoleName, RoleOwner};
use torngat_api::identity::Groups;
use torngat_iam::{
    AccessDamage, AccessRequestRecord, Account, EligibilityRecord, MAX_ACCESS_AUTHOR_LEN,
    MAX_ACCESS_REQUEST_RECORD_LEN, MAX_ELIGIBILITY_RECORD_LEN, Misread, Owner, Person, PersonOwner,
    Principal, Subject, User, Who, actor,
};
use uuid::Uuid;

use crate::world::{folder, name, person, role, uid};

const ID: &str = "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b";

/// Eligibilities as stored, version 1: for a predefined role on the organization, with two approvers;
/// for a custom role on a project, for a group; and on a folder. Only ever added to.
const ELIGIBLE: [&str; 3] = [
    r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","node":{"kind":"organization","org":"acme"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","spec":{"role":"admin","principal":{"kind":"user","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"ann"},"max_seconds":3600,"approvers":[{"kind":"user","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"bob"},{"kind":"group","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"leads"}]},"create_time":"2026-12-28T10:00:00Z","created_by":"laptop"}"#,
    r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","node":{"kind":"project","org":"acme","project":"web"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","spec":{"role":"billing","role_owner":"organization","role_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6e","principal":{"kind":"group","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"ops"},"max_seconds":86400,"approvers":[{"kind":"user","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"bob"}]},"create_time":"2026-12-28T10:00:00Z","created_by":"laptop"}"#,
    r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","node":{"kind":"folder","org":"acme","folder":"eng"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","spec":{"role":"editor","principal":{"kind":"user","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"ann"},"max_seconds":300,"approvers":[{"kind":"group","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"leads"}]},"create_time":"2026-12-28T10:00:00Z","created_by":"laptop"}"#,
];

/// Requests as stored, version 1: a member's that waits; the same, approved for less and ended by
/// somebody; one that nobody answered; one of support, given less; one that who asked cancelled, and one that
/// was denied. Only ever added to.
const REQUESTS: [&str; 6] = [
    r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","org_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","request_time":"2026-12-28T10:00:00Z","kind":"member","asker":{"kind":"user","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"ann"},"eligibility":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6e","reason":"the disk is full","reference":"T-12","asked":{"role":"admin","node":{"kind":"organization","org":"acme"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","seconds":3600},"answer_by":"2026-12-29T10:00:00Z"}"#,
    r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","org_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","request_time":"2026-12-28T10:00:00Z","kind":"member","asker":{"kind":"user","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"ann"},"eligibility":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6e","reason":"the disk is full","asked":{"role":"billing","role_owner":"organization","role_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a71","node":{"kind":"organization","org":"acme"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","seconds":3600},"answer_by":"2026-12-29T10:00:00Z","approved":{"by":"bob","who":{"kind":"user","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"bob"},"time":"2026-12-28T10:05:00Z","role":"billing","node":{"kind":"project","org":"acme","project":"web"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6f","seconds":1800,"until":"2026-12-28T10:35:00Z","binding":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a70"},"ended":{"cause":"ended","by":"ann","who":{"kind":"user","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"ann"},"time":"2026-12-28T10:20:00Z"}}"#,
    r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","org_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","request_time":"2026-12-28T10:00:00Z","kind":"member","asker":{"kind":"user","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"ann"},"eligibility":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6e","reason":"the disk is full","asked":{"role":"editor","node":{"kind":"folder","org":"acme","folder":"eng"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a70","seconds":3600},"answer_by":"2026-12-29T10:00:00Z","ended":{"cause":"unanswered","time":"2026-12-29T10:00:00Z"}}"#,
    r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","org_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","request_time":"2026-12-28T10:00:00Z","kind":"support","asker":{"kind":"admin_key","label":"laptop","fingerprint":"torngatk1-sha256:0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f"},"reason":"your ticket","asked":{"role":"editor","node":{"kind":"project","org":"acme","project":"web"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6f","seconds":3600},"answer_by":"2027-01-01T10:00:00Z","approved":{"by":"bob","who":{"kind":"user","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"bob"},"time":"2026-12-28T10:05:00Z","role":"viewer","node":{"kind":"project","org":"acme","project":"web"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6f","seconds":3600,"until":"2026-12-28T11:05:00Z","binding":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a70"}}"#,
    r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","org_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","request_time":"2026-12-28T10:00:00Z","kind":"member","asker":{"kind":"user","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"ann"},"eligibility":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6e","reason":"the disk is full","reference":"T-12","asked":{"role":"admin","node":{"kind":"organization","org":"acme"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","seconds":3600},"answer_by":"2026-12-29T10:00:00Z","ended":{"cause":"cancelled","by":"ann","who":{"kind":"user","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"ann"},"time":"2026-12-28T10:20:00Z"}}"#,
    r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","org_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","request_time":"2026-12-28T10:00:00Z","kind":"member","asker":{"kind":"user","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"ann"},"eligibility":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6e","reason":"the disk is full","reference":"T-12","asked":{"role":"admin","node":{"kind":"organization","org":"acme"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","seconds":3600},"answer_by":"2026-12-29T10:00:00Z","ended":{"cause":"denied","by":"bob","who":{"kind":"user","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"bob"},"time":"2026-12-28T10:20:00Z"}}"#,
];

fn eligibility(value: &str) -> Result<EligibilityRecord, AccessDamage> {
    EligibilityRecord::decode("acme", ID, value.as_bytes())
}

/// Read from the key of its kind.
fn request(value: &str) -> Result<AccessRequestRecord, AccessDamage> {
    let support = value.contains(r#""kind":"support""#);
    let kind = match support {
        true => AccessRequestKind::Support,
        false => AccessRequestKind::Member,
    };
    AccessRequestRecord::decode("acme", kind, ID, value.as_bytes())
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
        "/approved/who/until",
        "/ended/who/until",
        "/approved/until2",
        "/ended/until",
    ] {
        let other = changed(REQUESTS[1], at, Some(json!("eng")));
        assert_eq!(request(&other), Err(unreadable), "{other}");
    }
    let elsewhere = EligibilityRecord::decode("other", ID, ELIGIBLE[0].as_bytes());
    assert_eq!(elsewhere, Err(AccessDamage::Elsewhere));
    let (member, support) = (AccessRequestKind::Member, AccessRequestKind::Support);
    for (org, kind, known) in [
        ("other", member, REQUESTS[0]),
        // Under the key of the other kind: the operators' program writes support's alone.
        ("acme", support, REQUESTS[0]),
        ("acme", member, REQUESTS[3]),
    ] {
        let elsewhere = AccessRequestRecord::decode(org, kind, ID, known.as_bytes());
        assert_eq!(elsewhere, Err(AccessDamage::Elsewhere));
    }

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
    let [waits, approved, _, support, ..] = REQUESTS;
    let project = |org: &str| json!({"kind": "project", "org": org, "project": "web"});
    let db = json!({"kind": "project", "org": "acme", "project": "db"});
    let key = json!({"kind": "admin_key", "label": "laptop",
        "fingerprint": format!("torngatk1-sha256:{}", "0f".repeat(32))});
    let guest = json!({"kind": "user", "organization": "partner", "organization_uid": uid(8),
        "provider": "corp", "provider_uid": uid(9), "id": "eve"});
    // Longer than was asked, to the end that this makes.
    let longer = changed(
        approved,
        "/approved/until",
        Some(json!("2026-12-28T11:05:01Z")),
    );
    let bot = json!({"kind": "service_account", "account": "ci", "account_uid": uid(18),
        "owner": {"kind": "organization", "org": "acme"}});
    let refused = changed(approved, "/ended/cause", Some(json!("denied")));
    let refused = changed(&refused, "/approved", None);
    assert!(request(&refused).is_ok());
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
        // The organization itself has one uid.
        (waits, "/org_uid", Some(json!(uid(9))), AccessDamage::Uid),
        (
            waits,
            "/answer_by",
            Some(json!("2026-12-28T10:00:00Z")),
            AccessDamage::AnswerBy,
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
            &longer,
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
        // Nobody approves what they asked for.
        (
            approved,
            "/approved/who/id",
            Some(json!("ann")),
            AccessDamage::Approved,
        ),
        // Who approved is somebody of the organization, told from any other for good.
        (
            approved,
            "/approved/who/provider_uid",
            None,
            AccessDamage::Approved,
        ),
        (
            approved,
            "/approved/who",
            Some(guest.clone()),
            AccessDamage::Approved,
        ),
        (
            approved,
            "/approved/who",
            Some(key.clone()),
            AccessDamage::Approved,
        ),
        (
            approved,
            "/approved/who",
            Some(bot.clone()),
            AccessDamage::Approved,
        ),
        (support, "/approved/node", Some(db), AccessDamage::Approved),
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
        // Whatever is said of who approved leaves room for how it ends.
        (
            support,
            "/approved/by",
            Some(json!("x".repeat(MAX_ACCESS_AUTHOR_LEN + 1))),
            AccessDamage::Approved,
        ),
        (
            support,
            "/approved/by",
            Some(json!("bob\u{202E}")),
            AccessDamage::Approved,
        ),
        (
            support,
            "/approved/who/id",
            Some(json!("x".repeat(MAX_PRINCIPAL_ID_LEN + 1))),
            AccessDamage::Approved,
        ),
        (
            approved,
            "/ended/by",
            Some(json!("x".repeat(MAX_ACCESS_AUTHOR_LEN + 1))),
            AccessDamage::Ended,
        ),
        (
            approved,
            "/ended/who/id",
            Some(json!("x".repeat(MAX_PRINCIPAL_ID_LEN + 1))),
            AccessDamage::Ended,
        ),
        // Who did it is said exactly when somebody did, and what was approved is not refused.
        (approved, "/ended/by", None, AccessDamage::Ended),
        (approved, "/ended/who", None, AccessDamage::Ended),
        (&refused, "/ended/who", Some(guest), AccessDamage::Ended),
        (&refused, "/ended/who", Some(key), AccessDamage::Ended),
        (&refused, "/ended/who", Some(bot), AccessDamage::Ended),
        (
            approved,
            "/ended/cause",
            Some(json!("expired")),
            AccessDamage::Ended,
        ),
        (
            approved,
            "/ended/cause",
            Some(json!("denied")),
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

/// The emergency account answers support alone, and ends what either was given; a service account of the
/// organization, a guest and an administrator's key end. Each by what tells it from any other.
#[test]
fn a_request_says_who_approved_and_who_ended_it() {
    let [_, approved, _, support, ..] = REQUESTS;
    let emergency = json!({"kind": "emergency_account"});
    let key = |digits: usize| {
        json!({"kind": "admin_key", "label": "laptop",
        "fingerprint": format!("torngatk1-sha256:{}", "0".repeat(digits))})
    };
    let bot = |uid: Uuid, org: &str| {
        json!({"kind": "service_account", "account": "ci", "account_uid": uid,
        "owner": {"kind": "project", "org": org, "project": "web"}})
    };
    let guest = |of: Uuid| {
        json!({"kind": "user", "organization": "partner", "organization_uid": of,
            "provider": "corp", "provider_uid": uid(9), "id": "eve"})
    };
    let refused = |known: &str| {
        let end = json!({"cause": "denied", "by": "x", "who": emergency.clone(),
            "time": "2026-12-28T10:20:00Z"});
        changed(&changed(known, "/approved", None), "/ended", Some(end))
    };
    let of_support = changed(support, "/approved/who", Some(emergency.clone()));
    let by = request(&of_support).unwrap().approved.unwrap().who;
    assert_eq!(by, Actor::EmergencyAccount {});
    assert!(request(&refused(support)).is_ok());
    let of_member = changed(approved, "/approved/who", Some(emergency.clone()));
    assert_eq!(request(&of_member), Err(AccessDamage::Approved));
    assert_eq!(request(&refused(approved)), Err(AccessDamage::Ended));
    for (who, is_read) in [
        (emergency, true),
        (key(64), true),
        (key(63), false),
        (bot(uid(18), "acme"), true),
        (bot(uid(18), "partner"), false),
        (guest(uid(8)), true),
        (guest(uid(0)), false),
        (bot(uid(0), "acme"), false),
    ] {
        let other = changed(approved, "/ended/who", Some(who));
        assert_eq!(request(&other).is_ok(), is_read, "{other}");
    }
}

/// An eligibility lets somebody ask for its own place, of the uid that it had, and for one that can be in it:
/// of a folder for any folder or project of the organization, as only the tree says which are in it.
#[test]
fn an_eligibility_lets_ask_for_what_can_be_in_its_place() {
    let organization = json!({"kind": "organization", "org": "acme"});
    let folder = |org: &str, name: &str| json!({"kind": "folder", "org": org, "folder": name});
    let project = |org: &str| json!({"kind": "project", "org": org, "project": "web"});
    let [_, _, eligible] = ELIGIBLE;
    let [_, _, asked, ..] = REQUESTS;
    let (eng, ops) = (folder("acme", "eng"), folder("acme", "ops"));
    for (on, wants, is_let) in [
        (&eng, &ops, true),
        (&eng, &project("acme"), true),
        (&eng, &organization, false),
        (&organization, &eng, true),
        (&project("acme"), &eng, false),
    ] {
        let eligible = eligibility(&changed(eligible, "/node", Some(on.clone()))).unwrap();
        let mut asked = changed(asked, "/asked/node", Some(wants.clone()));
        asked = changed(&asked, "/asked/seconds", Some(json!(300)));
        if *wants == organization {
            let uid: Value = serde_json::from_str(&asked).unwrap();
            asked = changed(&asked, "/asked/node_uid", Some(uid["org_uid"].clone()));
        }
        let asked = request(&asked).unwrap();
        assert_eq!(eligible.lets(&asked), is_let, "{wants} of {on}");
    }
    let eligible = eligibility(eligible).unwrap();
    let mut wants = request(&changed(asked, "/asked/seconds", Some(json!(300)))).unwrap();
    // The folder itself, but of another uid.
    assert!(!eligible.lets(&wants));
    wants.asked.node_uid = eligible.node_uid;
    assert!(eligible.lets(&wants));
    for of_other in [folder("other", "ops"), project("other")] {
        wants.asked.node = serde_json::from_value(of_other).unwrap();
        assert!(!eligible.lets(&wants));
    }
}

/// A folder of the organization is a lesser place than the organization, or than a folder: whether it is in
/// that folder a record does not say.
#[test]
fn a_request_is_approved_for_a_folder_too() {
    let [_, approved, ..] = REQUESTS;
    let eng = json!({"kind": "folder", "org": "acme", "folder": "eng"});
    let ops = json!({"kind": "folder", "org": "acme", "folder": "ops"});
    let of_other = json!({"kind": "folder", "org": "other", "folder": "eng"});
    let organization = json!({"kind": "organization", "org": "acme"});
    let project = json!({"kind": "project", "org": "acme", "project": "web"});
    // Of a predefined role, which every kind of place has.
    let known = ["/asked/role_owner", "/asked/role_uid"]
        .into_iter()
        .fold(approved.replace("billing", "editor"), |k, at| {
            changed(&k, at, None)
        });
    for (asked, to, is_read) in [
        (&organization, &eng, true),
        (&eng, &ops, true),
        (&eng, &project, true),
        (&organization, &of_other, false),
        (&eng, &organization, false),
        (&project, &eng, false),
    ] {
        let other = changed(&known, "/asked/node", Some(asked.clone()));
        let other = changed(&other, "/approved/node", Some(to.clone()));
        let want = if is_read {
            Ok(())
        } else {
            Err(AccessDamage::Approved)
        };
        assert_eq!(request(&other).map(|_| ()), want, "{other}");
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
    longest.asker = Actor::User(who(0));
    longest.reason = "\"".repeat(500);
    longest.reference = Some("\"".repeat(64));
    longest.asked.role = role(&long);
    longest.asked.node = node.clone();
    let approved = longest.approved.as_mut().unwrap();
    approved.until += time - approved.time;
    approved.time = time;
    approved.by = author.clone();
    approved.who = Actor::User(who(1));
    approved.role = role(&long);
    approved.node = node;
    approved.node_uid = longest.asked.node_uid;
    longest.ended = Some(EndedAccess {
        cause: EndCause::BindingRemoved,
        by: Some(author),
        who: Some(Actor::User(who(2))),
        time,
    });
    let value = longest.encode().unwrap();
    let read = AccessRequestRecord::decode(&long, longest.kind, ID, &value);
    assert_eq!(read, Ok(longest));
}

/// Who somebody is in a request's record: each kind of caller is its own kind there, and is found again by
/// its uids. The emergency account, a person to the rest of the code, never is one; nor is a guest somebody
/// of the organization.
#[test]
fn who_somebody_is_in_a_request() {
    let here = Uuid::from_u128(1);
    let person = |org: (&str, u128), emergency: bool| Person {
        owner: PersonOwner::Organization {
            name: name(org.0),
            uid: Uuid::from_u128(org.1),
        },
        provider: name("corp"),
        provider_uid: Uuid::from_u128(7),
        subject: Subject::new("ann").unwrap(),
        groups: Groups::NotStated,
        groups_are_names: false,
        until: OffsetDateTime::UNIX_EPOCH,
        emergency,
    };
    let ann = json!({"kind": "user", "provider": "corp", "provider_uid": Uuid::from_u128(7), "id": "ann"});
    let mut guest = ann.clone();
    guest["organization"] = json!("partner");
    guest["organization_uid"] = json!(Uuid::from_u128(2));
    let fingerprint = torngat_pki::admin::AdminFingerprint([5; 32]);
    let account = Account {
        owner: AccountOwner::Organization { org: name("acme") },
        owner_uid: Some(here),
        name: name("bot"),
        uid: Uuid::from_u128(9),
        acting_for: None,
    };
    let bot = json!({"kind": "service_account", "account": "bot", "account_uid": Uuid::from_u128(9),
        "owner": {"kind": "organization", "org": "acme"}});
    let key = json!({"kind": "admin_key", "label": "ops", "fingerprint": fingerprint.to_string()});
    let user = |by: &Principal| match by {
        Principal::User(p) => Who::User(User {
            owner: Owner::Organization(here),
            provider_uid: p.provider_uid,
            id: p.subject.as_str().into(),
            groups: Groups::NotStated,
            emergency: p.emergency,
        }),
        Principal::ServiceAccount { account, .. } => Who::Account(account.clone()),
        Principal::AdminKey { .. } => Who::Key,
        Principal::Support { .. } => Who::Support,
    };
    let known: Vec<_> = [
        (Principal::User(person(("acme", 1), false)), ann),
        (Principal::User(person(("partner", 2), false)), guest),
        (
            Principal::User(person(("acme", 1), true)),
            json!({"kind": "emergency_account"}),
        ),
        (
            Principal::ServiceAccount {
                account,
                key: name("ci"),
            },
            bot,
        ),
        (
            Principal::AdminKey {
                name: name("ops"),
                fingerprint,
            },
            key,
        ),
    ]
    .into_iter()
    .map(|(by, want)| {
        let is = actor(&by, here).unwrap();
        assert_eq!(json!(is), want);
        (by, is)
    })
    .collect();
    let mut platform = person(("acme", 1), false);
    platform.owner = PersonOwner::Platform;
    assert_eq!(actor(&Principal::User(platform), here), None);

    // Of what each ended, nobody else is told: a guest and a person of one provider uid cannot be.
    let mut record = request(REQUESTS[0]).unwrap();
    record.asker = Actor::User(Identity {
        id: "somebody else".into(),
        ..match &known[0].1 {
            Actor::User(who) => who.clone(),
            _ => unreachable!(),
        }
    });
    let ended = |who: &Actor| {
        let mut record = record.clone();
        record.ended = Some(EndedAccess {
            cause: EndCause::Cancelled,
            by: Some("x".into()),
            who: Some(who.clone()),
            time: record.request_time,
        });
        record
    };
    for (i, (_, one)) in known.iter().enumerate() {
        for (j, (by, _)) in known.iter().enumerate() {
            // The key's holder reads all of them by another rule. Both persons are of one provider here.
            let same = i == j && i != 4 || (i, j) == (0, 1) || (i, j) == (1, 0);
            assert_eq!(ended(one).is_of(&user(by)), same, "{i} {j}");
        }
        assert!(!record.is_of(&user(&known[i].0)), "{i}");
    }
}

/// A request is over once somebody ended it, or from the moment that its time is: that of the answer, or
/// that of what was approved.
#[test]
fn when_a_request_is_over() {
    let second = time::Duration::SECOND;
    let waits = request(REQUESTS[0]).unwrap();
    assert_eq!(waits.over(waits.answer_by - second), None);
    let unanswered = waits.over(waits.answer_by).unwrap();
    assert_eq!(
        (unanswered.cause, unanswered.time, unanswered.by),
        (EndCause::Unanswered, waits.answer_by, None)
    );
    let ended = request(REQUESTS[1]).unwrap();
    assert_eq!(ended.over(ended.request_time), ended.ended);
    let mut runs = ended;
    runs.ended = None;
    let until = runs.approved.as_ref().unwrap().until;
    assert_eq!(runs.over(until - second), None);
    let expired = runs.over(until).unwrap();
    assert_eq!((expired.cause, expired.time), (EndCause::Expired, until));
}

/// Two say the same by whom they let ask, for which role and where, each by its uid: not by who
/// approves, how long it is for, who made it or when.
#[test]
fn which_eligibilities_say_the_same() {
    let known = eligibility(ELIGIBLE[1]).unwrap();
    let with = |change: fn(&mut EligibilityRecord)| {
        let mut other = known.clone();
        change(&mut other);
        known.lets_as(&other)
    };
    assert!(with(|r| {
        r.uid = Uuid::from_u128(1);
        r.created_by = "another".into();
        r.create_time += time::Duration::HOUR;
        r.spec.max_seconds = 300;
        r.spec.approvers.truncate(1);
        r.spec.approvers[0].identity_mut().id = "another".into();
    }));
    let differs: [fn(&mut EligibilityRecord); 6] = [
        |r| r.node_uid = Uuid::from_u128(1),
        |r| r.spec.role = RoleName::new("another").unwrap(),
        |r| r.spec.role_owner = None,
        |r| r.spec.role_uid = Some(Uuid::from_u128(1)),
        |r| r.spec.principal.identity_mut().id = "another".into(),
        |r| r.spec.principal.identity_mut().provider_uid = Some(Uuid::from_u128(1)),
    ];
    for (i, change) in differs.into_iter().enumerate() {
        assert!(!with(change), "{i}");
    }
}

/// An eligibility names a person by the uid of their provider and their identifier there, and whoever
/// states a group of it. Nobody else: not who states no groups, the administrator's key, a service
/// account, or the emergency account.
#[test]
fn whom_an_eligibility_names() {
    let known = eligibility(ELIGIBLE[0]).unwrap();
    let corp = known.spec.principal.identity().provider_uid.unwrap();
    let stated = |groups: &[&str]| Groups::Stated(groups.iter().map(|g| (*g).into()).collect());
    for (provider_uid, id, groups, named) in [
        (corp, "ann", Groups::NotStated, true),
        (corp, "bob", stated(&[]), true),
        (corp, "x", stated(&["dev", "leads"]), true),
        (corp, "x", stated(&["dev"]), false),
        (corp, "x", Groups::NotStated, false),
        (corp, "leads", stated(&["ann"]), false),
        (Uuid::from_u128(8), "ann", stated(&["leads"]), false),
    ] {
        let mut who = User {
            owner: Owner::Organization(Uuid::from_u128(1)),
            provider_uid,
            id: id.into(),
            groups,
            emergency: false,
        };
        assert_eq!(known.names(&Who::User(who.clone())), named, "{who:?}");
        // The first of them alone may ask, and the others alone approve.
        let asks = named && who.id == "ann";
        assert_eq!(known.lets_ask(&Who::User(who.clone())), asks, "{who:?}");
        let approves = named && !asks;
        assert_eq!(known.lets_approve(&Who::User(who.clone())), approves);
        who.emergency = true;
        assert!(!known.names(&Who::User(who)));
    }
    assert!(!known.names(&Who::Key));
}
