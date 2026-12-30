//! Who a local user is: the record, its acts, the place of a name, and the code for a uid that is known.

use serde_json::{Value, json};
use uuid::Uuid;

use crate::testing::*;
use crate::{
    Account, CodeKind, CodeRecord, EnrolmentCode, Found, Group, MAX_DISPLAY_NAME, MAX_GROUPS,
    MAX_RECORD_LEN, Refused, User, What,
};

const UID: Uuid = Uuid::from_u128(0x0c);

fn marie() -> User {
    User::new(ORG, UID, "marie", "Marie Tremblay", "admin", now()).unwrap()
}

/// `user` with the value `to` at `at`, as another hand would write it.
fn with(user: &User, at: &str, to: Value) -> Vec<u8> {
    let mut v = serde_json::to_value(user).unwrap();
    v[at] = to;
    serde_json::to_vec(&v).unwrap()
}

/// Known answers: only ever added.
#[test]
fn a_local_user_known_answer() {
    const NEW: &str = r#"{"version":1,"organization":"00000000-0000-0000-0000-00000000000a","uid":"00000000-0000-0000-0000-00000000000c","name":"marie","display_name":"Marie Tremblay","disabled":false,"generation":1,"groups":[],"create_time":"2027-01-15T08:00:00Z","created_by":"admin"}"#;
    const LATER: &str = r#"{"version":1,"organization":"00000000-0000-0000-0000-00000000000a","uid":"00000000-0000-0000-0000-00000000000c","name":"marie-2","display_name":"","disabled":true,"generation":7,"groups":["00000000-0000-0000-0000-000000000001","00000000-0000-0000-0000-000000000002"],"create_time":"2027-01-15T08:00:00Z","created_by":"admin"}"#;
    const AT_NAME: &str = r#"{"version":1,"uid":"00000000-0000-0000-0000-00000000000c"}"#;
    assert_eq!(marie().encode().unwrap(), NEW.as_bytes());
    for known in [NEW, LATER] {
        let read = User::decode(ORG, UID, known.as_bytes()).unwrap();
        assert_eq!(read.encode().unwrap(), known.as_bytes());
        assert_eq!(read.at_name().unwrap(), AT_NAME.as_bytes());
    }
    let read = User::decode(ORG, UID, LATER.as_bytes()).unwrap();
    assert_eq!((read.uid(), read.name()), (UID, "marie-2"));
    assert_eq!((read.display_name(), read.created_by()), ("", "admin"));
    assert_eq!((read.is_disabled(), read.generation()), (true, 7));
    assert_eq!(read.groups(), [1, 2].map(Uuid::from_u128));
    assert_eq!(read.create_time(), now());
    assert_eq!(User::uid_at_name(AT_NAME.as_bytes()), Some(UID));
}

#[test]
fn a_user_record_of_another_or_that_does_not_hold_together_is_none() {
    let user = marie();
    let stored = user.encode().unwrap();
    assert!(User::decode(ORG, UID, &stored) == Some(user.clone()));
    let other = Uuid::from_u128(9);
    assert!(User::decode(other, UID, &stored).is_none());
    assert!(User::decode(ORG, other, &stored).is_none());

    let read = |at: &str, to: Value| User::decode(ORG, UID, &with(&user, at, to)).is_some();
    let groups = |n: usize| -> Vec<Uuid> { (0..n as u128).map(Uuid::from_u128).collect() };
    assert!(read("groups", json!(groups(MAX_GROUPS))));
    for (at, to) in [
        ("version", json!(2)),
        ("name", json!("Marie")),
        ("display_name", json!("a\nb")),
        ("generation", json!(0)),
        ("disabled", json!(null)),
        ("groups", json!(groups(MAX_GROUPS + 1))),
        ("groups", json!([UID, UID])),
        ("groups", json!([UID, ORG])),
        ("more", json!(1)),
    ] {
        assert!(!read(at, to.clone()), "{at}: {to}");
    }
    // Of one that lacks a field, nothing is assumed.
    let whole = serde_json::to_value(&user).unwrap();
    for at in whole.as_object().unwrap().keys() {
        let mut less = whole.clone();
        less.as_object_mut().unwrap().remove(at);
        let value = serde_json::to_vec(&less).unwrap();
        assert!(User::decode(ORG, UID, &value).is_none(), "{at}");
    }

    for damaged in [
        r#"{}"#,
        r#"{"version":2,"uid":"00000000-0000-0000-0000-00000000000c"}"#,
        r#"{"version":1,"uid":"marie"}"#,
        r#"{"version":1,"uid":"00000000-0000-0000-0000-00000000000c","name":"marie"}"#,
        r#""00000000-0000-0000-0000-00000000000c""#,
    ] {
        assert_eq!(User::uid_at_name(damaged.as_bytes()), None, "{damaged}");
    }
}

#[test]
fn a_user_is_created_whole_or_not() {
    let new = |name: &str, display_name: &str| {
        User::new(ORG, UID, name, display_name, "admin", now()).err()
    };
    let longest = "é".repeat(MAX_DISPLAY_NAME / 2);
    assert_eq!(new("m", ""), None);
    assert_eq!(new("m", &longest), None);
    for shown in [&format!("{longest}e"), "a\u{7f}b"] {
        assert_eq!(new("m", shown), Some(Refused::Malformed));
        let renamed = marie().renamed("marie", shown).err();
        assert_eq!(renamed, Some(Refused::Malformed));
    }
    for name in ["", "marie@acme"] {
        assert_eq!(new(name, ""), Some(Refused::Malformed));
        let renamed = marie().renamed(name, "").err();
        assert_eq!(renamed, Some(Refused::Malformed));
    }
    // What would not be read again is not stored.
    let by = "a".repeat(MAX_RECORD_LEN);
    let user = User::new(ORG, UID, "marie", "", &by, now()).unwrap();
    assert_eq!(user.encode().err(), Some(Refused::Unusable));
}

/// Every session of the user is of an earlier generation once they are disabled or signed out, and stays
/// so: nothing gives a number back but after the highest.
#[test]
fn a_user_s_sessions_end_with_a_new_generation() {
    let user = marie();
    assert_eq!((user.generation(), user.is_disabled()), (1, false));
    let disabled = user.disabled().unwrap();
    assert_eq!((disabled.generation(), disabled.is_disabled()), (2, true));
    let enabled = disabled.enabled().unwrap();
    assert_eq!((enabled.generation(), enabled.is_disabled()), (2, false));
    // One who is disabled is signed out too, by a new code or a passkey that is taken away.
    let out = disabled.signed_out();
    assert_eq!((out.generation(), out.is_disabled()), (3, true));
    assert_eq!(enabled.signed_out().generation(), 3);

    // Another name ends nothing.
    let renamed = enabled.renamed("marie-2", "Marie").unwrap().unwrap();
    assert_eq!(
        (renamed.name(), renamed.display_name()),
        ("marie-2", "Marie")
    );
    assert_eq!((renamed.generation(), renamed.uid()), (2, UID));
    assert_eq!(renamed.at_name(), user.at_name());

    // The highest number, which another hand wrote: the acts still do what they say.
    let highest = with(&user, "generation", json!(u64::MAX));
    let highest = User::decode(ORG, UID, &highest).unwrap();
    let after = highest.disabled().unwrap();
    assert_eq!((after.generation(), after.is_disabled()), (1, true));
    let stored = after.encode().unwrap();
    assert!(User::decode(ORG, UID, &stored).is_some());
}

/// So that whoever repeats a call writes nothing by it.
#[test]
fn an_act_that_changes_nothing_says_so() {
    let user = marie();
    assert!(user.enabled().is_none());
    let same = user.renamed("marie", "Marie Tremblay");
    assert!(same.unwrap().is_none());
    let disabled = user.disabled().unwrap();
    assert!(disabled.disabled().is_none());
    for (name, shown) in [("marie", "Marie"), ("marie-2", "Marie Tremblay")] {
        assert!(user.renamed(name, shown).unwrap().is_some());
    }
}

/// A user's codes are for the user's uid from the first, whatever is stored of the account, and a reset
/// closes the account at once.
#[test]
fn a_user_s_code_is_for_the_user_s_uid() {
    let made = |kind| {
        let made = CodeRecord::for_account(ORG, UID, kind, EnrolmentCode::DEFAULT_TTL, now());
        made.unwrap()
    };
    let key = passkey(&site(), &Device::es256());
    let used = |(code, record): &(EnrolmentCode, CodeRecord), account: &Found| {
        record.enrolled(code, account, key.clone(), "blue key", now())
    };
    let first = made(CodeKind::First);
    let who = (first.1).takes(&first.0, &Found::Nothing, now()).unwrap();
    assert_eq!((who.organization, who.account), (ORG, UID));
    let (account, what) = used(&first, &Found::Nothing).unwrap();
    assert_eq!((account.uid(), what.what()), (UID, What::Made));
    assert!(account.passkeys(Some(&first.1)).is_ok());

    let reset = made(CodeKind::Recovery);
    let refused = account.passkeys(Some(&reset.1)).err();
    assert_eq!(refused, Some(Refused::Blocked));
    // One who never enrolled, one who did, and one whose account cannot be read.
    for found in [Found::Nothing, Found::Account(account), Found::Unreadable] {
        assert_eq!(
            used(&first, &found).is_ok(),
            matches!(found, Found::Nothing)
        );
        let (account, what) = used(&reset, &found).unwrap();
        assert_eq!((account.uid(), what.what()), (UID, What::Recovered));
        assert!(account.passkeys(Some(&reset.1)).is_ok());
    }
    let too_long = EnrolmentCode::MAX_TTL + time::Duration::SECOND;
    let refused = CodeRecord::for_account(ORG, UID, CodeKind::First, too_long, now());
    assert_eq!(refused.err(), Some(Refused::Unusable));
}

/// At a user's place an account and a code count as that user's alone: neither another user's nor the
/// emergency account's, all of one organization, lets anybody in there.
#[test]
fn an_account_and_a_code_at_a_user_s_place_are_that_user_s_or_none() {
    let key = passkey(&site(), &Device::es256());
    let for_user = |uid| {
        let kind = CodeKind::First;
        CodeRecord::for_account(ORG, uid, kind, EnrolmentCode::DEFAULT_TTL, now()).unwrap()
    };
    let emergency = CodeRecord::first(ORG, EnrolmentCode::DEFAULT_TTL, now()).unwrap();
    for (whose, (code, record), is_theirs) in [
        ("their own", for_user(UID), true),
        ("another user's", for_user(Uuid::from_u128(9)), false),
        ("the emergency account's", emergency, false),
    ] {
        let enrolled = record.enrolled(&code, &Found::Nothing, key.clone(), "blue key", now());
        let (account, code) = (
            enrolled.unwrap().0.encode().unwrap(),
            record.encode().unwrap(),
        );
        assert!(Account::decode(ORG, &account).is_some(), "{whose}");
        assert!(CodeRecord::decode(ORG, &code).is_some(), "{whose}");
        let read = Account::decode_of(ORG, UID, &account);
        assert_eq!(read.is_some(), is_theirs, "{whose}");
        let read = Found::decode_of(ORG, UID, Some(&account));
        assert_eq!(matches!(read, Found::Account(_)), is_theirs, "{whose}");
        assert_eq!(matches!(read, Found::Unreadable), !is_theirs, "{whose}");
        let read = CodeRecord::decode_of(ORG, UID, &code);
        assert_eq!(read.is_some(), is_theirs, "{whose}");
        // Nor is it one of another organization.
        let other = Uuid::from_u128(9);
        assert!(Account::decode_of(other, UID, &account).is_none());
        assert!(CodeRecord::decode_of(other, UID, &code).is_none());
    }
}

#[test]
fn a_user_shows_nothing_in_debug() {
    assert_eq!(format!("{:?}", marie()), "User { .. }");
    assert_eq!(format!("{:?}", ops()), "Group { .. }");
}

fn ops() -> Group {
    Group::new(ORG, UID, "ops", "Operations", "admin", now()).unwrap()
}

/// Known answers: only ever added.
#[test]
fn a_group_of_local_users_known_answer() {
    const NEW: &str = r#"{"version":1,"organization":"00000000-0000-0000-0000-00000000000a","uid":"00000000-0000-0000-0000-00000000000c","name":"ops","display_name":"Operations","create_time":"2027-01-15T08:00:00Z","created_by":"admin"}"#;
    const AT_NAME: &str = r#"{"version":1,"uid":"00000000-0000-0000-0000-00000000000c"}"#;
    assert_eq!(ops().encode().unwrap(), NEW.as_bytes());
    assert_eq!(ops().at_name().unwrap(), AT_NAME.as_bytes());
    assert_eq!(Group::uid_at_name(AT_NAME.as_bytes()), Some(UID));
    let read = Group::decode(ORG, UID, NEW.as_bytes()).unwrap();
    assert_eq!((read.uid(), read.name()), (UID, "ops"));
    let shown = (read.display_name(), read.created_by());
    assert_eq!(shown, ("Operations", "admin"));
    assert_eq!(read.create_time(), now());
}

#[test]
fn a_group_record_of_another_or_that_does_not_hold_together_is_none() {
    let stored = serde_json::to_value(ops()).unwrap();
    let read = |org: Uuid, uid: Uuid, v: &Value| {
        Group::decode(org, uid, &serde_json::to_vec(v).unwrap()).is_some()
    };
    assert!(read(ORG, UID, &stored));
    let other = Uuid::from_u128(9);
    assert!(!read(other, UID, &stored) && !read(ORG, other, &stored));
    for (at, to) in [
        ("version", json!(2)),
        ("name", json!("Ops")),
        ("display_name", json!("a\nb")),
        ("more", json!(1)),
    ] {
        let mut v = stored.clone();
        v[at] = to;
        assert!(!read(ORG, UID, &v), "{at}");
    }
    for at in stored.as_object().unwrap().keys() {
        let mut less = stored.clone();
        less.as_object_mut().unwrap().remove(at);
        assert!(!read(ORG, UID, &less), "{at}");
    }
    let by = "a".repeat(MAX_RECORD_LEN);
    let long = Group::new(ORG, UID, "ops", "", &by, now()).unwrap();
    assert_eq!(long.encode().err(), Some(Refused::Unusable));
    let named = |name: &str, shown: &str| ops().renamed(name, shown);
    assert!(named("ops", "Operations").unwrap().is_none());
    assert_eq!(named("Ops", "").err(), Some(Refused::Malformed));
    let after = named("ops-2", "Operations").unwrap().unwrap();
    assert_eq!((after.name(), after.uid()), ("ops-2", UID));
}

/// Who is put into a group, or taken out, is signed out, and who was where the act leaves them is not.
#[test]
fn a_change_of_a_user_s_groups_ends_their_sessions() {
    let group = |n: u128| Uuid::from_u128(n);
    let user = marie();
    assert!(user.removed_from(group(5)).is_none());
    let one = user.added_to(group(5)).unwrap().unwrap();
    assert_eq!((one.groups(), one.generation()), (&[group(5)][..], 2));
    assert!(one.added_to(group(5)).unwrap().is_none());
    // In their order, whichever came first, as the record is read only so.
    let two = one.added_to(group(3)).unwrap().unwrap();
    assert_eq!(
        (two.groups(), two.generation()),
        (&[3, 5].map(group)[..], 3)
    );
    assert!(User::decode(ORG, UID, &two.encode().unwrap()) == Some(two.clone()));
    let left = two.removed_from(group(5)).unwrap();
    assert_eq!((left.groups(), left.generation()), (&[group(3)][..], 4));
    // One who is disabled stays so.
    let off = left.disabled().unwrap().added_to(group(7)).unwrap();
    assert!(off.unwrap().is_disabled());

    let mut most = user;
    for n in 0..MAX_GROUPS as u128 {
        most = most.added_to(group(2 * n)).unwrap().unwrap();
    }
    assert!(most.added_to(group(2)).unwrap().is_none());
    assert_eq!(most.added_to(group(1)).err(), Some(Refused::Full));
    assert!(User::decode(ORG, UID, &most.encode().unwrap()).is_some());
}
