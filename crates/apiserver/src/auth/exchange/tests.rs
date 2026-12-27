#![allow(clippy::unwrap_used)]

use super::*;

/// The person's own sessions that ended are in the part looked at too, one time in 256: they are not
/// removed, and not counted, a second time.
#[test]
fn a_person_s_own_sessions_are_not_among_the_others() {
    let person = Person {
        owner: PersonOwner::Platform,
        provider: Name::new("idp").unwrap(),
        provider_uid: uuid::Uuid::from_u128(7),
        subject: torngat_iam::Subject::new("ann").unwrap(),
        groups: torngat_api::identity::Groups::NotStated,
        groups_are_names: true,
        until: OffsetDateTime::UNIX_EPOCH,
        emergency: false,
    };
    let org = Name::new("acme").unwrap();
    let record = Stamp {
        key: Key::new("iam", ["orgs", "acme", "providers", "idp"]).unwrap(),
        revision: Some(1),
    };
    let by = SignedInNow {
        person: &person,
        org: &org,
        uid: uuid::Uuid::from_u128(8),
        record: &record,
        vouched: Vouched {
            issued: OffsetDateTime::UNIX_EPOCH,
            generation: 1,
            by: SignedInBy::Program,
        },
    };
    let holder = Holder::person(person.provider_uid, "ann");
    let (part, rest) = holder.parts();
    let own = sessions_under(&org, &[part, rest]).unwrap();
    // One that cannot be read lets nobody in, so it is over.
    let row = |rest: &str, n: usize| {
        let id = format!("{n:032x}");
        let path = ["orgs", "acme", "sessions", part, rest, &id];
        let v = Versioned {
            value: b"{}".to_vec(),
            revision: 1,
        };
        (Key::new("iam", path).unwrap(), v)
    };
    let other = "0".repeat(62);
    let rows = || vec![row(rest, 1), row(&other, 2), row(rest, 3)];
    let now = OffsetDateTime::UNIX_EPOCH;
    let found = ended_of(&by, rows(), Some(&own), now);
    assert_eq!(found, [row(&other, 2).0]);
    assert_eq!(ended_of(&by, rows(), None, now).len(), 3);
    let many = (0..20).map(|n| row(&other, n)).collect();
    assert_eq!(ended_of(&by, many, Some(&own), now).len(), REMOVED);
}
