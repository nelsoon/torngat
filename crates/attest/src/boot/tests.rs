//! Boot attestations built here (a software AK signing `TPMS_ATTEST` structures marshalled as a TPM does)
//! around the boot event logs of `torngat-boottrust`'s fixtures: each check of [`check`] and each
//! reason, in order. A quote by a real (software) TPM: `crates/agent/tests/tpm.rs`.

#![allow(clippy::unwrap_used)]

use torngat_boottrust::efivar::{
    EFI_GLOBAL_VARIABLE, EFI_IMAGE_SECURITY_DATABASE, parse_variable_data, variable_data,
};
use torngat_boottrust::eventlog::{self, EV_EFI_VARIABLE_AUTHORITY, EV_EFI_VARIABLE_DRIVER_CONFIG};

use super::*;
use crate::testing::{BOOT_LOG as SEALED, SELECT_7_11, SoftAk, policy_of, quote_attest};

const B1: &[u8] = include_bytes!("../../../boottrust/tests/fixtures/eventlog-e2-b1.bin");
const NONCE: [u8; 32] = [0x5a; 32];
const PCR11: [u8; 32] = [0xbb; 32];

fn new_key() -> SoftAk {
    SoftAk::new()
}

/// The AK as the controller parses it.
fn ak_of(k: &SoftAk) -> EccPublic {
    EccPublic::parse(k.public()).unwrap()
}

/// A node's proof: `k` quotes `selections` over `nonce`, with `pcr7` (what its TPM holds) and
/// [`PCR11`]; it sends `log`.
struct Proof {
    quote: Vec<u8>,
    signature: Vec<u8>,
    pcr7: Vec<u8>,
    pcr11: Vec<u8>,
    log: Vec<u8>,
}

impl Proof {
    fn new(k: &SoftAk, nonce: &[u8], selections: &[(u16, &[u8])], log: &[u8]) -> Self {
        let pcr7 = eventlog::parse(log).map(|l| l.replay(7)).unwrap_or([0; 32]);
        let quote = quote_attest(nonce, selections, &pcr_digest(&pcr7, &PCR11));
        Self {
            signature: k.sign(&quote),
            quote,
            pcr7: pcr7.to_vec(),
            pcr11: PCR11.to_vec(),
            log: log.to_vec(),
        }
    }

    fn of(k: &SoftAk, log: &[u8]) -> Self {
        Self::new(k, &NONCE, &[(TPM_ALG_SHA256, SELECT_7_11)], log)
    }

    fn evidence(&self) -> Evidence<'_> {
        Evidence {
            quote: &self.quote,
            signature: &self.signature,
            pcr7: &self.pcr7,
            pcr11: &self.pcr11,
            log: &self.log,
        }
    }
}

fn reason(r: Result<Quoted, Refusal>) -> BootReason {
    r.unwrap_err().reason
}

/// A log of the fixture's events with `f` applied to each PCR 7 event, its digest recomputed so
/// that it is logged as the SHA-256 of its data.
fn changed(log: &[u8], f: impl Fn(&mut eventlog::Event)) -> Vec<u8> {
    let events: Vec<_> = eventlog::parse(log)
        .unwrap()
        .events()
        .iter()
        .cloned()
        .map(|mut e| {
            if e.pcr == 7 {
                f(&mut e);
                e.sha256 = Sha256::digest(&e.data).into();
            }
            e
        })
        .collect();
    eventlog::encode(&events)
}

#[test]
fn a_proof_of_an_accepted_boot_passes_with_its_pcr_values() {
    let k = new_key();
    for log in [SEALED, B1] {
        let p = Proof::of(&k, log);
        let q = check(&ak_of(&k), &NONCE, &p.evidence(), &policy_of(log)).unwrap();
        assert_eq!(q.pcr7, eventlog::parse(log).unwrap().replay(7));
        assert_eq!(q.pcr11, PCR11);
        // The TPM's counters in the quote are kept as they came.
        assert_eq!((q.reset_count, q.restart_count, q.safe), (3, 5, true));
    }
    // The fixtures' own PCR 7, as the spike measured it on the next boot.
    let q = check(
        &ak_of(&k),
        &NONCE,
        &Proof::of(&k, SEALED).evidence(),
        &policy_of(SEALED),
    )
    .unwrap();
    assert!(torngat_pki::hex(&q.pcr7).starts_with("78b692cb"));
}

#[test]
fn the_quote_is_checked_first_each_failure_with_its_reason() {
    let (k, other) = (new_key(), new_key());
    let policy = policy_of(SEALED);
    let ak = ak_of(&k);
    let ok = Proof::of(&k, SEALED);
    // Signed by another key (another TPM's AK).
    let by_other = Proof::of(&other, SEALED);
    assert_eq!(
        reason(check(&ak, &NONCE, &by_other.evidence(), &policy)),
        BootReason::Signature
    );
    // A signature changed by one bit.
    let mut bad = Proof::of(&k, SEALED);
    let last = bad.signature.len() - 1;
    bad.signature[last] ^= 1;
    assert_eq!(
        reason(check(&ak, &NONCE, &bad.evidence(), &policy)),
        BootReason::Signature
    );
    // Another nonce: an answer to another request, or an old one.
    assert_eq!(
        reason(check(&ak, &[0x11; 32], &ok.evidence(), &policy)),
        BootReason::Nonce
    );
    // PCR selections other than exactly PCR 7 and PCR 11 of the SHA-256 bank.
    for selections in [
        vec![(TPM_ALG_SHA256, &[0x80, 0x00, 0x00][..])],
        vec![(TPM_ALG_SHA256, &[0x80, 0x18, 0x00][..])],
        vec![(TPM_ALG_SHA256, &[0x80][..])],
        vec![(0x0004, SELECT_7_11)],
        vec![(TPM_ALG_SHA256, SELECT_7_11), (0x0004, SELECT_7_11)],
        vec![],
    ] {
        let p = Proof::new(&k, &NONCE, &selections, SEALED);
        assert_eq!(
            reason(check(&ak, &NONCE, &p.evidence(), &policy)),
            BootReason::PcrSelection,
            "{selections:?}"
        );
    }
    // A selection with trailing zero bytes (a TPM with more PCRs) is the same selection.
    let p = Proof::new(&k, &NONCE, &[(TPM_ALG_SHA256, &[0x80, 0x08, 0, 0])], SEALED);
    check(&ak, &NONCE, &p.evidence(), &policy).unwrap();
    // Not a quote: a certification, a truncated quote, one too large.
    let mut not_quote = Proof::of(&k, SEALED);
    not_quote.quote = crate::testing::certify_attest(&NONCE, b"\x00\x0bname");
    not_quote.signature = k.sign(&not_quote.quote);
    assert_eq!(
        reason(check(&ak, &NONCE, &not_quote.evidence(), &policy)),
        BootReason::MalformedQuote
    );
    let mut cut = Proof::of(&k, SEALED);
    cut.quote.truncate(cut.quote.len() - 1);
    assert_eq!(
        reason(check(&ak, &NONCE, &cut.evidence(), &policy)),
        BootReason::MalformedQuote
    );
    let mut big = Proof::of(&k, SEALED);
    big.quote = vec![0; MAX_QUOTE_BYTES + 1];
    assert_eq!(
        reason(check(&ak, &NONCE, &big.evidence(), &policy)),
        BootReason::MalformedQuote
    );
}

#[test]
fn the_log_must_replay_to_the_quoted_pcr_7() {
    let k = new_key();
    let ak = ak_of(&k);
    let policy = policy_of(SEALED);
    // The TPM quoted the sealed boot; the node sends another log (that of another boot).
    let mut other_log = Proof::of(&k, SEALED);
    other_log.log = B1.to_vec();
    let r = check(&ak, &NONCE, &other_log.evidence(), &policy).unwrap_err();
    assert_eq!(r.reason, BootReason::LogMismatch);
    // The stated values are the quoted ones: shown.
    assert_eq!(
        r.quoted.map(|q| q.pcr7),
        Some(eventlog::parse(SEALED).unwrap().replay(7))
    );
    // A stated PCR 11 that is not the TPM's: the digest does not match, nothing is vouched for.
    let mut pcr11 = Proof::of(&k, SEALED);
    pcr11.pcr11 = vec![0xcc; 32];
    assert_eq!(
        check(&ak, &NONCE, &pcr11.evidence(), &policy).unwrap_err(),
        Refusal {
            reason: BootReason::DigestMismatch,
            quoted: None
        }
    );
    let mut short = Proof::of(&k, SEALED);
    short.pcr7.truncate(31);
    assert_eq!(
        reason(check(&ak, &NONCE, &short.evidence(), &policy)),
        BootReason::DigestMismatch
    );
    // No log, a log that does not parse.
    let mut none = Proof::of(&k, SEALED);
    none.log.clear();
    assert_eq!(
        reason(check(&ak, &NONCE, &none.evidence(), &policy)),
        BootReason::NoLog
    );
    let mut junk = Proof::of(&k, SEALED);
    junk.log = vec![1; 100];
    assert_eq!(
        reason(check(&ak, &NONCE, &junk.evidence(), &policy)),
        BootReason::MalformedLog
    );
}

#[test]
fn an_oversized_log_or_too_many_events_are_refused_before_heavy_work() {
    let k = new_key();
    let ak = ak_of(&k);
    let policy = policy_of(SEALED);
    // Over 1 MiB: refused on its length, before parsing.
    let mut big = Proof::of(&k, SEALED);
    big.log = vec![0xff; MAX_LOG_BYTES + 1];
    assert_eq!(
        reason(check(&ak, &NONCE, &big.evidence(), &policy)),
        BootReason::LogTooLarge
    );
    // More events than boottrust takes, within 1 MiB: refused at the count, before a replay.
    let tiny = eventlog::Event {
        pcr: 23,
        event_type: 1,
        sha256: [0; 32],
        data: vec![],
    };
    let many = eventlog::encode(&vec![tiny; eventlog::MAX_EVENTS + 1]);
    assert!(many.len() <= MAX_LOG_BYTES, "{}", many.len());
    let mut p = Proof::of(&k, SEALED);
    p.log = many;
    assert_eq!(
        reason(check(&ak, &NONCE, &p.evidence(), &policy)),
        BootReason::LogTooLarge
    );
}

#[test]
fn the_secure_boot_state_is_judged_against_the_policy() {
    let k = new_key();
    let ak = ak_of(&k);
    let policy = policy_of(SEALED);
    let proof = |log: &[u8]| Proof::of(&k, log);
    let is = |name: &str| {
        let name = name.to_owned();
        move |e: &eventlog::Event| {
            e.event_type == EV_EFI_VARIABLE_DRIVER_CONFIG
                && parse_variable_data(&e.data).unwrap().name == name
        }
    };

    // Secure Boot off.
    let sb = is("SecureBoot");
    let off = changed(SEALED, |e| {
        if sb(e) {
            e.data = variable_data(EFI_GLOBAL_VARIABLE, "SecureBoot", &[0]);
        }
    });
    let r = check(&ak, &NONCE, &proof(&off).evidence(), &policy).unwrap_err();
    assert_eq!(r.reason, BootReason::SecureBootOff);
    assert!(r.quoted.is_some(), "the quote vouches for the values");

    // A certificate in db that the policy does not accept (a foreign key in db).
    let mut no_db = policy.clone();
    let first = no_db.db.iter().next().unwrap().clone();
    no_db.db.remove(&first);
    assert_eq!(
        reason(check(&ak, &NONCE, &proof(SEALED).evidence(), &no_db)),
        BootReason::ForeignDb
    );
    // The same for PK and KEK.
    let mut no_pk = policy.clone();
    no_pk.pk.clear();
    assert_eq!(
        reason(check(&ak, &NONCE, &proof(SEALED).evidence(), &no_pk)),
        BootReason::ForeignPk
    );
    let mut no_kek = policy.clone();
    no_kek.kek.clear();
    assert_eq!(
        reason(check(&ak, &NONCE, &proof(SEALED).evidence(), &no_kek)),
        BootReason::ForeignKek
    );
    // A db entry that is not a certificate (an image hash): not accepted, whatever the policy.
    let db = is("db");
    let with_hash = changed(SEALED, |e| {
        if db(e) {
            let v = parse_variable_data(&e.data).unwrap();
            let mut lists = v.data.to_vec();
            lists.extend_from_slice(&sha256_list(&[0x42; 32]));
            e.data = variable_data(EFI_IMAGE_SECURITY_DATABASE, "db", &lists);
        }
    });
    assert_eq!(
        reason(check(&ak, &NONCE, &proof(&with_hash).evidence(), &policy)),
        BootReason::ForeignDb
    );

    // A component accepted by a signer in db that is not accepted for boot: the b1 boot's UKI
    // was verified by certificate B, which the policy of the sealed boot does not accept.
    let mut b1_policy = policy_of(B1);
    let b1 = signers_of(B1).unwrap();
    let sealed = signers_of(SEALED).unwrap();
    b1_policy.boot = sealed.boot.clone();
    assert!(!b1.boot.is_subset(&sealed.boot));
    assert_eq!(
        reason(check(&ak, &NONCE, &proof(B1).evidence(), &b1_policy)),
        BootReason::ForeignSigner
    );
    // An authority event for an entry that is not in the measured db.
    let forged = changed(SEALED, |e| {
        if e.event_type == EV_EFI_VARIABLE_AUTHORITY {
            let v = parse_variable_data(&e.data).unwrap();
            let mut entry = v.data.to_vec();
            let last = entry.len() - 1;
            entry[last] ^= 1;
            e.data = variable_data(EFI_IMAGE_SECURITY_DATABASE, "db", &entry);
        }
    });
    assert_eq!(
        reason(check(&ak, &NONCE, &proof(&forged).evidence(), &policy)),
        BootReason::UnsupportedLog
    );
    // No image verified at all.
    let unverified = eventlog::encode(
        &eventlog::parse(SEALED)
            .unwrap()
            .events()
            .iter()
            .filter(|e| e.event_type != EV_EFI_VARIABLE_AUTHORITY)
            .cloned()
            .collect::<Vec<_>>(),
    );
    assert_eq!(
        reason(check(&ak, &NONCE, &proof(&unverified).evidence(), &policy)),
        BootReason::UnsupportedLog
    );
    // The default policy of a cluster without one accepts nothing.
    let missing = BootPolicy::missing(&torngat_pki::TpmPolicy { required: true });
    assert_eq!(
        reason(check(&ak, &NONCE, &proof(SEALED).evidence(), &missing)),
        BootReason::ForeignPk
    );
}

/// One `EFI_SIGNATURE_LIST` of type `EFI_CERT_SHA256` with one entry.
fn sha256_list(hash: &[u8; 32]) -> Vec<u8> {
    const EFI_CERT_SHA256: torngat_boottrust::Guid = uuid_like([
        0xc1, 0xc4, 0x16, 0x26, 0x50, 0x4c, 0x40, 0x92, 0xac, 0xa9, 0x41, 0xf9, 0x36, 0x93, 0x43,
        0x28,
    ]);
    let mut l = EFI_CERT_SHA256.to_bytes_le().to_vec();
    l.extend_from_slice(&(28u32 + 16 + 32).to_le_bytes());
    l.extend_from_slice(&0u32.to_le_bytes());
    l.extend_from_slice(&(16u32 + 32).to_le_bytes());
    l.extend_from_slice(&[0; 16]);
    l.extend_from_slice(hash);
    l
}

const fn uuid_like(b: [u8; 16]) -> torngat_boottrust::Guid {
    torngat_boottrust::Guid::from_bytes(b)
}

#[test]
fn signers_of_a_log_are_those_its_boot_used() {
    let s = signers_of(SEALED).unwrap();
    assert!(!s.pk.is_empty() && !s.kek.is_empty() && !s.db.is_empty());
    assert_eq!(s.boot.len(), 1);
    assert!(s.boot.is_subset(&s.db), "a boot signer is a db certificate");
    assert_eq!(signers_of(B1).unwrap().boot.len(), 2);
    // Every certificate has its subject, for people.
    for h in s.pk.iter().chain(&s.kek).chain(&s.db).chain(&s.boot) {
        assert!(s.subjects[h].contains("CN="), "{h}: {}", s.subjects[h]);
    }
    let sb = |e: &eventlog::Event| {
        e.event_type == EV_EFI_VARIABLE_DRIVER_CONFIG
            && parse_variable_data(&e.data).unwrap().name == "SecureBoot"
    };
    let off = changed(SEALED, |e| {
        if sb(e) {
            e.data = variable_data(EFI_GLOBAL_VARIABLE, "SecureBoot", &[0]);
        }
    });
    assert_eq!(signers_of(&off), Err(BootReason::SecureBootOff));
    assert_eq!(signers_of(b"junk"), Err(BootReason::MalformedLog));
    assert_eq!(
        signers_of(&vec![0; MAX_LOG_BYTES + 1]),
        Err(BootReason::LogTooLarge)
    );
}

/// A subject is shown bounded, its control and hidden characters escaped.
#[test]
fn a_subject_is_shown_bounded_and_escaped() {
    let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name.push(
        rcgen::DnType::CommonName,
        format!("evil\u{1b}[2J\u{202e}{}", "x".repeat(300)),
    );
    let key = rcgen::KeyPair::generate().unwrap();
    let der = p.self_signed(&key).unwrap().der().to_vec();
    let shown = subject_text(&der);
    assert!(!shown.chars().any(torngat_api::is_hidden), "{shown}");
    assert!(
        shown.contains("\\u{1b}") && shown.ends_with("..."),
        "{shown}"
    );
    assert!(shown.chars().count() <= MAX_SUBJECT_CHARS + 20, "{shown}");
    assert_eq!(subject_text(b"junk"), "(not a certificate)");
}

#[test]
fn a_nonce_is_taken_once_and_only_while_fresh() {
    let nonces = Nonces::default();
    let t0 = Instant::now();
    let a = nonces.issue(t0).unwrap().unwrap();
    let b = nonces.issue(t0).unwrap().unwrap();
    assert_ne!(a, b);
    // Replayed: the second answer with the same nonce is refused.
    assert!(nonces.redeem(&a, t0 + Duration::from_secs(1)));
    assert!(!nonces.redeem(&a, t0 + Duration::from_secs(1)));
    // Stale: older than two minutes.
    assert!(!nonces.redeem(&b, t0 + NONCE_TTL));
    // One never issued.
    assert!(!nonces.redeem(&[0; 32], t0));
    // Bounded: no more than MAX_NONCES outstanding; expired ones make room.
    for _ in 0..MAX_NONCES {
        assert!(nonces.issue(t0).unwrap().is_some());
    }
    assert_eq!(nonces.issue(t0).unwrap(), None);
    assert!(nonces.issue(t0 + NONCE_TTL).unwrap().is_some());
}

#[test]
fn the_ak_digest_is_that_of_its_tpm_name() {
    let k = new_key();
    assert_eq!(ak_sha256(k.public()), ak_sha256_of(&ak_of(&k)));
    assert_eq!(ak_sha256(k.public()).len(), 64);
}
