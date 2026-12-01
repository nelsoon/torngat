//! Malformed input returns an error and never panics: every cut point of each fixture, and
//! deterministic random byte changes (a fixed seed, so a failure reproduces).

#![allow(clippy::unwrap_used)]

use torngat_boottrust::efivar::{self, EFI_IMAGE_SECURITY_DATABASE};
use torngat_boottrust::eventlog::{self, EV_EFI_VARIABLE_DRIVER_CONFIG};
use torngat_boottrust::predict::{self, Changes};
use torngat_boottrust::{pe, policy, trust};

const LOGS: [&[u8]; 5] = [
    include_bytes!("fixtures/eventlog-sealed.bin"),
    include_bytes!("fixtures/eventlog-e2-a.bin"),
    include_bytes!("fixtures/eventlog-e2-b1.bin"),
    include_bytes!("fixtures/eventlog-e3-x509.bin"),
    include_bytes!("fixtures/eventlog-e4-pk.bin"),
];
const TOKENS: &[u8] = include_bytes!("fixtures/luks-tokens.json");
const PCR_A: &[u8] = include_bytes!("fixtures/pcr-a.pub.der");
const SIGNED_EFI: &[u8] = include_bytes!("fixtures/signed.efi");
const SIGNER: &[u8] = include_bytes!("fixtures/signer.der");

/// xorshift64: deterministic, no dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    /// A copy of `input` with 1 to 4 bytes changed, sometimes to a boundary value of a length
    /// field (0, 0xFF), and sometimes cut.
    fn mutate(&mut self, input: &[u8]) -> Vec<u8> {
        let mut out = input.to_vec();
        for _ in 0..=self.below(4) {
            let at = self.below(out.len());
            out[at] = match self.below(3) {
                0 => 0,
                1 => 0xFF,
                _ => self.next() as u8,
            };
        }
        if self.below(4) == 0 {
            out.truncate(self.below(out.len()));
        }
        out
    }
}

/// A log cut anywhere parses only at an event boundary, and then to a prefix of the full log's
/// events; everywhere else it is an error.
#[test]
fn every_cut_of_every_log_is_a_prefix_or_an_error() {
    for bytes in LOGS {
        let full = eventlog::parse(bytes).unwrap();
        let mut ok = 0;
        for cut in 0..bytes.len() {
            if let Ok(part) = eventlog::parse(&bytes[..cut]) {
                ok += 1;
                assert_eq!(part.events(), &full.events()[..part.events().len()]);
            }
        }
        assert_eq!(
            ok,
            full.events().len(),
            "one parsable cut per event boundary before the end"
        );
    }
}

#[test]
fn random_changes_to_logs_never_panic_and_prediction_still_checks_its_events() {
    let mut rng = Rng(0x5EED_0116);
    // A valid db (the e2-a log's), so that prediction gets past its input checks.
    let db = eventlog::parse(LOGS[1])
        .unwrap()
        .events()
        .iter()
        .filter(|e| e.event_type == EV_EFI_VARIABLE_DRIVER_CONFIG)
        .map(|e| efivar::parse_variable_data(&e.data).unwrap())
        .find(|v| v.name == "db")
        .unwrap()
        .data
        .to_vec();
    for bytes in LOGS {
        for _ in 0..2000 {
            let m = rng.mutate(bytes);
            if let Ok(log) = eventlog::parse(&m) {
                log.replay(7);
                log.replay(0);
                let changes = Changes {
                    db: Some(db.clone()),
                    ..Changes::default()
                };
                let _ = predict::pcr7(&log, &changes);
            }
        }
    }
}

/// A variable event whose digest is not the SHA-256 of its data cannot be predicted.
#[test]
fn prediction_refuses_an_event_measured_another_way() {
    let mut bytes = LOGS[0].to_vec();
    let log = eventlog::parse(&bytes).unwrap();
    let db = log
        .events()
        .iter()
        .find(|e| {
            e.event_type == EV_EFI_VARIABLE_DRIVER_CONFIG
                && efivar::parse_variable_data(&e.data).unwrap().guid == EFI_IMAGE_SECURITY_DATABASE
        })
        .unwrap();
    let at = bytes.windows(32).position(|w| w == db.sha256).unwrap();
    bytes[at] ^= 1;
    let changes = Changes {
        db: Some(Vec::new()),
        ..Changes::default()
    };
    assert_eq!(
        predict::pcr7(&eventlog::parse(&bytes).unwrap(), &changes),
        Err(torngat_boottrust::Error::DigestForm("db"))
    );
}

#[test]
fn signature_lists_and_auth_payloads_never_panic() {
    let log = eventlog::parse(LOGS[1]).unwrap();
    let mut rng = Rng(0x0E51);
    for e in log
        .events()
        .iter()
        .filter(|e| e.event_type == EV_EFI_VARIABLE_DRIVER_CONFIG)
    {
        let v = efivar::parse_variable_data(&e.data).unwrap();
        if v.data.len() < 28 {
            continue; // SecureBoot
        }
        efivar::parse_esl(v.data).unwrap();
        for cut in 0..v.data.len() {
            assert!(
                efivar::parse_esl(&v.data[..cut]).is_err() || cut == 0 || ends_a_list(v.data, cut)
            );
            let _ = efivar::auth_payload(&v.data[..cut]);
        }
        for _ in 0..2000 {
            let m = rng.mutate(v.data);
            let _ = efivar::parse_esl(&m);
            let _ = efivar::auth_payload(&m);
            let _ = trust::firmware_accepts(&m, &m, SIGNER);
        }
        for cut in 0..e.data.len() {
            assert!(efivar::parse_variable_data(&e.data[..cut]).is_err());
        }
    }
}

/// True when `cut` falls just after one of the signature lists in `data`.
fn ends_a_list(data: &[u8], cut: usize) -> bool {
    let mut at = 0;
    while at < data.len() {
        at += u32::from_le_bytes(data[at + 16..at + 20].try_into().unwrap()) as usize;
        if at == cut {
            return true;
        }
    }
    false
}

#[test]
fn pe_images_never_panic() {
    for cut in 0..SIGNED_EFI.len() {
        let _ = pe::signer(&SIGNED_EFI[..cut]);
    }
    let mut rng = Rng(0x00E5);
    for _ in 0..5000 {
        let _ = pe::signer(&rng.mutate(SIGNED_EFI));
    }
    // A certificate table that runs past the end of the file.
    let mut bad = SIGNED_EFI.to_vec();
    let pe_at = u32::from_le_bytes(bad[0x3C..0x40].try_into().unwrap()) as usize;
    let size_at = pe_at + 24 + 112 + 8 * 4 + 4;
    bad[size_at..size_at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(pe::signer(&bad).is_err());
}

#[test]
fn certificates_and_keys_never_panic() {
    let mut rng = Rng(0xCE27);
    for cut in 0..SIGNER.len() {
        assert!(trust::tbs_sha256(&SIGNER[..cut]).is_err());
    }
    for cut in 0..PCR_A.len() {
        assert!(policy::digest(&PCR_A[..cut], &[0; 32]).is_err());
    }
    for _ in 0..5000 {
        let _ = trust::tbs_sha256(&rng.mutate(SIGNER));
        let _ = policy::digest(&rng.mutate(PCR_A), &[0; 32]);
    }
}

#[test]
fn luks_metadata_never_panics() {
    let mut rng = Rng(0x1u64 << 40 | 0x1C5);
    for cut in 0..TOKENS.len() {
        let _ = policy::match_slots(&TOKENS[..cut], &[PCR_A], &[[0; 32]]);
    }
    for _ in 0..3000 {
        let _ = policy::match_slots(&rng.mutate(TOKENS), &[PCR_A], &[[0; 32]]);
    }
    // A malformed token is reported as such and does not stop a good one.
    let good = r#""9":{"type":"systemd-tpm2","keyslots":["3"],"tpm2-policy-hash":"0000000000000000000000000000000000000000000000000000000000000000"}"#;
    for (id, bad) in [
        (
            "0",
            r#"{"type":"systemd-tpm2","keyslots":[1],"tpm2-policy-hash":""}"#,
        ),
        (
            "x",
            r#"{"type":"systemd-tpm2","keyslots":["1"],"tpm2-policy-hash":"00"}"#,
        ),
        (
            "0",
            r#"{"type":"systemd-tpm2","keyslots":["1"],"tpm2-policy-hash":"zz"}"#,
        ),
        (
            "0",
            r#"{"type":"systemd-tpm2","keyslots":["one"],"tpm2-policy-hash":"0000000000000000000000000000000000000000000000000000000000000000"}"#,
        ),
        (
            "0",
            r#"{"type":"systemd-tpm2","keyslots":["1"],"tpm2-policy-hash":"0000000000000000000000000000000000000000000000000000000000000000","tpm2_pubkey":"not base64!"}"#,
        ),
        (
            "0",
            r#"{"type":"systemd-tpm2","keyslots":["1"],"tpm2-policy-hash":"0000000000000000000000000000000000000000000000000000000000000000","tpm2_pubkey":"aGVsbG8="}"#,
        ),
    ] {
        let json = format!(r#"{{"tokens":{{"{id}":{bad},{good}}}}}"#);
        let tokens = policy::match_slots(json.as_bytes(), &[PCR_A], &[[0; 32]]).unwrap();
        assert_eq!(tokens.len(), 2, "{bad}");
        assert!(
            tokens.contains(&policy::Token::Malformed {
                id: id.to_string(),
                // The keyslots are reported when they can be read: [1] and ["one"] cannot.
                keyslots: if bad.contains(r#""keyslots":["1"]"#) {
                    vec![1]
                } else {
                    Vec::new()
                },
            }),
            "{bad}"
        );
        assert!(
            tokens
                .iter()
                .any(|t| matches!(t, policy::Token::Slot(s) if s.token == 9 && s.keyslots == [3])),
            "{bad}"
        );
    }
    // A document that is not LUKS2 metadata is an error.
    for bad in [&br#"{"tokens":[]}"#[..], b"not json", b"{}"] {
        assert!(policy::match_slots(bad, &[PCR_A], &[[0; 32]]).is_err());
    }
    assert!(policy::match_slots(&vec![b' '; policy::MAX_JSON_SIZE + 1], &[], &[]).is_err());
}
