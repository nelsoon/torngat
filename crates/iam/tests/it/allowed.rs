//! Another organization that a service account may act in, as it is stored.

use serde_json::{Value, json};
use torngat_api::iam::MAX_PRINCIPAL_ID_LEN;
use torngat_api::identity::Groups;
use torngat_iam::{MAX_ALLOWED_RECORD_LEN, Misread, StoredAllowed};

use crate::world::{name, person};

/// The record of `app` and `partner` as stored, version 1. Only ever added to.
const KNOWN: &str = r#"{"v":1,"account":"app","organization":"partner","account_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","reference":"00112233445566778899aabbccddeeff","reference_time":"2026-12-27T10:00:00Z","reference_by":"laptop"}"#;

fn read(value: &str) -> Option<StoredAllowed> {
    StoredAllowed::decode("app", "partner", value.as_bytes())
}

#[test]
fn the_stored_allowed_organization_known_answer() {
    let known = read(KNOWN).unwrap();
    assert_eq!(known.account, name("app"));
    assert_eq!(known.organization, name("partner"));
    assert_eq!(known.reference.as_str(), "00112233445566778899aabbccddeeff");
    assert_eq!(known.encode().unwrap(), KNOWN.as_bytes());
}

/// A record is read whole or not at all: another version, a field that is not known, is left out or is
/// `null`, another form, the record of another account or of another organization.
#[test]
fn an_allowed_organization_is_read_whole_or_not_at_all() {
    let known: Value = serde_json::from_str(KNOWN).unwrap();
    for (field, value) in [
        ("v", json!(2)),
        ("account", json!("other")),
        ("organization", json!("Partner")),
        ("account_uid", json!("00000000-0000-0000-0000-000000000000")),
        ("reference", json!(null)),
        ("reference", json!("00112233445566778899AABBCCDDEEFF")),
        ("reference", json!("00112233445566778899aabbccddee")),
        ("until", json!("2027-01-01T00:00:00Z")),
    ] {
        let mut other = known.clone();
        other[field] = value;
        assert_eq!(read(&other.to_string()), None, "{other}");
    }
    let fields: Vec<_> = known.as_object().unwrap().keys().cloned().collect();
    for field in fields {
        let mut other = known.clone();
        other.as_object_mut().unwrap().remove(&field);
        assert_eq!(read(&other.to_string()), None, "{field}");
    }
    let in_order: Vec<_> = known.as_object().unwrap().values().collect();
    for other in [json!(in_order), json!({}), json!(null)] {
        assert_eq!(read(&other.to_string()), None, "{other}");
    }
    for (account, organization) in [("other", "partner"), ("app", "other")] {
        let read = StoredAllowed::decode(account, organization, KNOWN.as_bytes());
        assert_eq!(read, None, "{account} {organization}");
    }

    // A record at its bound is read, and one byte more is not.
    let padded = |len: usize| format!("{KNOWN:<len$}");
    assert!(read(&padded(MAX_ALLOWED_RECORD_LEN)).is_some());
    assert_eq!(read(&padded(MAX_ALLOWED_RECORD_LEN + 1)), None);
}

/// Whoever has the longest name can allow the account with the longest into the organization with the
/// longest.
#[test]
fn the_longest_allowed_organization_fits_its_record() {
    let mut longest = read(KNOWN).unwrap();
    longest.account = name(&"a".repeat(63));
    longest.organization = name(&"n".repeat(63));
    // Escaped, a quote takes two bytes in JSON; the names of the person's organization and provider are
    // longest too.
    let who = person(1, &"\"".repeat(MAX_PRINCIPAL_ID_LEN), Groups::NotStated);
    longest.reference_by = who.author() + &"n".repeat(126);
    longest.reference_time += time::Duration::nanoseconds(123_456_789);
    let value = longest.encode().unwrap();
    let back = StoredAllowed::decode(
        longest.account.as_str(),
        longest.organization.as_str(),
        &value,
    );
    assert_eq!(back, Some(longest.clone()));
    longest.reference_by += &"a".repeat(MAX_ALLOWED_RECORD_LEN);
    assert_eq!(longest.encode(), Err(Misread::TooLong));
}
