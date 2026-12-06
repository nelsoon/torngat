//! The Secure Boot state read from a log's PCR 7 events, as a verifier of a node's boot reads it:
//! the fixtures, and logs changed from them (Secure Boot off, an event the model does not know, a
//! variable logged twice, an event whose digest is not its data's).

#![allow(clippy::unwrap_used)]

use torngat_boottrust::efivar::{
    EFI_GLOBAL_VARIABLE, SignatureType, parse_variable_data, variable_data,
};
use torngat_boottrust::eventlog::{
    self, EV_EFI_VARIABLE_AUTHORITY, EV_EFI_VARIABLE_DRIVER_CONFIG, Event,
};
use torngat_boottrust::state::secure_boot_state;
use torngat_boottrust::{Error, trust};

const SEALED: &[u8] = include_bytes!("fixtures/eventlog-sealed.bin");
const B1: &[u8] = include_bytes!("fixtures/eventlog-e2-b1.bin");

fn sha256(b: &[u8]) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(b).into()
}

/// The PCR 7 events of a fixture.
fn pcr7(log: &[u8]) -> Vec<Event> {
    eventlog::parse(log)
        .unwrap()
        .events()
        .iter()
        .filter(|e| e.pcr == 7)
        .cloned()
        .collect()
}

fn state_of(events: &[Event]) -> Result<torngat_boottrust::state::SecureBootState, Error> {
    secure_boot_state(&eventlog::parse(&eventlog::encode(events)).unwrap())
}

#[test]
fn the_fixtures_show_secure_boot_on_with_their_lists_and_authorities() {
    for (log, authorities) in [(SEALED, 1), (B1, 2)] {
        let s = secure_boot_state(&eventlog::parse(log).unwrap()).unwrap();
        assert!(s.enabled);
        for lists in [&s.pk, &s.kek, &s.db] {
            assert!(
                lists
                    .iter()
                    .any(|l| l.signature_type == SignatureType::X509 && !l.entries.is_empty())
            );
        }
        assert_eq!(s.authorities.len(), authorities);
        // Every image was verified by a certificate of db.
        let db: Vec<_> = s.db.iter().flat_map(|l| &l.entries).collect();
        for a in &s.authorities {
            assert!(db.iter().any(|e| e.owner == a.owner && e.data == a.data));
            trust::tbs_sha256(&a.data).unwrap();
        }
    }
}

#[test]
fn secure_boot_off_is_read_as_off() {
    let mut events = pcr7(SEALED);
    let sb = events
        .iter_mut()
        .find(|e| {
            e.event_type == EV_EFI_VARIABLE_DRIVER_CONFIG
                && parse_variable_data(&e.data).unwrap().name == "SecureBoot"
        })
        .unwrap();
    sb.data = variable_data(EFI_GLOBAL_VARIABLE, "SecureBoot", &[0]);
    sb.sha256 = sha256(&sb.data);
    assert!(!state_of(&events).unwrap().enabled);
    // A value that is neither: refused.
    let sb = events
        .iter_mut()
        .find(|e| {
            e.event_type == EV_EFI_VARIABLE_DRIVER_CONFIG
                && parse_variable_data(&e.data).unwrap().name == "SecureBoot"
        })
        .unwrap();
    sb.data = variable_data(EFI_GLOBAL_VARIABLE, "SecureBoot", &[2]);
    sb.sha256 = sha256(&sb.data);
    assert!(state_of(&events).is_err());
}

#[test]
fn what_the_model_does_not_know_is_refused() {
    let events = pcr7(SEALED);
    assert!(state_of(&events).unwrap().enabled);
    // An event type outside the model.
    let mut other = events.clone();
    other.push(Event {
        pcr: 7,
        event_type: 0x8000_0007,
        sha256: sha256(b"x"),
        data: b"x".to_vec(),
    });
    assert_eq!(state_of(&other), Err(Error::UnsupportedEvent(0x8000_0007)));
    // A variable logged twice.
    let mut twice = events.clone();
    let db = twice
        .iter()
        .find(|e| {
            e.event_type == EV_EFI_VARIABLE_DRIVER_CONFIG
                && parse_variable_data(&e.data).unwrap().name == "db"
        })
        .unwrap()
        .clone();
    twice.push(db);
    assert!(matches!(state_of(&twice), Err(Error::Inconsistent(_))));
    // A Secure Boot variable measured after the separator (after the firmware handed over):
    // refused. An authority event may come on either side.
    let mut late = events.clone();
    let at = late
        .iter()
        .position(|e| {
            e.event_type == EV_EFI_VARIABLE_DRIVER_CONFIG
                && parse_variable_data(&e.data).unwrap().name == "db"
        })
        .unwrap();
    let db = late.remove(at);
    late.extend([db]);
    assert_eq!(
        state_of(&late),
        Err(Error::Inconsistent(
            "PCR 7: a Secure Boot variable logged after the separator"
        ))
    );
    let mut early = events.clone();
    let at = early
        .iter()
        .position(|e| e.event_type == EV_EFI_VARIABLE_AUTHORITY)
        .unwrap();
    let authority = early.remove(at);
    early.insert(0, authority);
    assert!(state_of(&early).unwrap().enabled);
    // An authority whose digest is not its data's: what is read would not be what was extended.
    let mut forged = events.clone();
    let a = forged
        .iter_mut()
        .find(|e| e.event_type == EV_EFI_VARIABLE_AUTHORITY)
        .unwrap();
    a.sha256 = [7; 32];
    assert_eq!(state_of(&forged), Err(Error::DigestForm("db authority")));
    // No PCR 7 event at all.
    assert!(state_of(&[]).is_err());
}
