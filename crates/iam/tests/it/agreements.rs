//! What an organization says of another, as it is stored.

use serde_json::{Value, json};
use torngat_api::iam::MAX_PRINCIPAL_ID_LEN;
use torngat_api::identity::Groups;
use torngat_iam::{AgreementDamage, MAX_AGREEMENT_RECORD_LEN, Misread, StoredAgreement};

use crate::world::{name, person};

/// The record of `partner` as stored, version 1. Only ever added to.
const KNOWN: &str = r#"{"v":1,"organization":"partner","lets_in":true,"lets_out":false,"update_time":"2026-12-26T10:00:00Z","updated_by":"laptop"}"#;

fn read(value: &str) -> Result<StoredAgreement, AgreementDamage> {
    StoredAgreement::decode("partner", value.as_bytes())
}

#[test]
fn the_stored_agreement_known_answer() {
    let known = read(KNOWN).unwrap();
    assert_eq!(known.organization, name("partner"));
    assert!(known.lets_in && !known.lets_out);
    assert_eq!(known.encode().unwrap(), KNOWN.as_bytes());
}

/// A record is read whole or refused, never read as one that lets in, or lets out: another version, a
/// field that is not known, is left out or is `null`, another form, the record of another name.
#[test]
fn an_agreement_is_read_whole_or_refused() {
    let unreadable = Err(AgreementDamage::Misread(Misread::Unreadable));
    let known: Value = serde_json::from_str(KNOWN).unwrap();
    for (field, value) in [
        ("v", json!(2)),
        ("lets_in", json!(null)),
        ("lets_out", json!("yes")),
        ("organization", json!("Partner")),
        ("until", json!("2027-01-01T00:00:00Z")),
    ] {
        let mut other = known.clone();
        other[field] = value;
        assert_eq!(read(&other.to_string()), unreadable, "{other}");
    }
    for field in ["v", "organization", "lets_in", "lets_out", "updated_by"] {
        let mut other = known.clone();
        other.as_object_mut().unwrap().remove(field);
        assert_eq!(read(&other.to_string()), unreadable, "{field}");
    }
    let fields: Vec<_> = known.as_object().unwrap().values().collect();
    for other in [json!(fields), json!({}), json!(null)] {
        assert_eq!(read(&other.to_string()), unreadable, "{other}");
    }
    let elsewhere = StoredAgreement::decode("other", KNOWN.as_bytes());
    assert_eq!(elsewhere, Err(AgreementDamage::AnotherName));

    // A record at its bound is read, and one byte more is not.
    let padded = |len: usize| format!("{KNOWN:<len$}");
    assert!(read(&padded(MAX_AGREEMENT_RECORD_LEN)).is_ok());
    let over = read(&padded(MAX_AGREEMENT_RECORD_LEN + 1));
    assert_eq!(over, Err(AgreementDamage::Misread(Misread::TooLong)));
}

/// Whoever has the longest name can say it of the organization with the longest.
#[test]
fn the_longest_agreement_fits_its_record() {
    let mut longest = read(KNOWN).unwrap();
    longest.organization = name(&"n".repeat(63));
    // Escaped, a quote takes two bytes in JSON; the names of the person's organization and provider are
    // longest too.
    let who = person(1, &"\"".repeat(MAX_PRINCIPAL_ID_LEN), Groups::NotStated);
    longest.updated_by = who.author() + &"n".repeat(126);
    longest.update_time += time::Duration::nanoseconds(123_456_789);
    let value = longest.encode().unwrap();
    let back = StoredAgreement::decode(longest.organization.as_str(), &value);
    assert_eq!(back, Ok(longest.clone()));
    longest.updated_by += &"a".repeat(MAX_AGREEMENT_RECORD_LEN);
    let over = Err(AgreementDamage::Misread(Misread::TooLong));
    assert_eq!(longest.encode(), over);
}
