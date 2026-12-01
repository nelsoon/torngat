//! Known-answer vectors from the issue #116 spike (virtual firmware: OVMF with swtpm). The
//! expected PCR 7 values are the ones the TPM reported on the next boot. Only ever add vectors;
//! never edit or delete one. Fixture provenance: `tests/fixtures/README.md`.

#![allow(clippy::unwrap_used, clippy::panic)]

use torngat_boottrust::efivar::{
    EFI_GLOBAL_VARIABLE, EFI_IMAGE_SECURITY_DATABASE, parse_esl, parse_variable_data,
};
use torngat_boottrust::eventlog::{
    self, EV_EFI_VARIABLE_AUTHORITY, EV_EFI_VARIABLE_DRIVER_CONFIG, Log,
};
use torngat_boottrust::predict::{self, Authority, BootChain, Changes};
use torngat_boottrust::{Guid, pe, policy, trust};

const SEALED: &[u8] = include_bytes!("fixtures/eventlog-sealed.bin");
const E2_A: &[u8] = include_bytes!("fixtures/eventlog-e2-a.bin");
const E2_B1: &[u8] = include_bytes!("fixtures/eventlog-e2-b1.bin");
const E3_X509: &[u8] = include_bytes!("fixtures/eventlog-e3-x509.bin");
const E4_PK: &[u8] = include_bytes!("fixtures/eventlog-e4-pk.bin");
const TOKENS: &[u8] = include_bytes!("fixtures/luks-tokens.json");
const PCR_A: &[u8] = include_bytes!("fixtures/pcr-a.pub.der");
const PCR_B: &[u8] = include_bytes!("fixtures/pcr-b.pub.der");
const SIGNED_EFI: &[u8] = include_bytes!("fixtures/signed.efi");
const SIGNER: &[u8] = include_bytes!("fixtures/signer.der");

/// PCR 7 values the spike recorded (`exp2a.log`, `exp2b.log`, `exp3.log`, `exp4.log`).
const S0: &str = "78B692CBADC6E9812CCA703E5035AA6C10A2CBCBB07E97AA0BAD01A353773A31";
const C777: &str = "C77787D9594496E9DD49C403B35B34DF6C1064240D033FC50D0B71AC7B9BC150";
const B1: &str = "2115E1D6A07569BB4A18F3F08AAB66450CA3F20E8DDD0747179F5C4C828B8AB9";
const B2: &str = "842C3E852919F83413CF8E0145E97297BADBD886BC83D1933525392D53C1CC0B";
const B3: &str = "A45DAF5188D9E12671ED0CAB46AF813557EEA7EF9943060AC1FFB793DB178D9A";
const X509: &str = "42652E136B01BB5E2848C9CCA94F4A104554B2207EC68807306FAC5AE2DC5A0B";
const TBS: &str = "BB39E3535C85DA7EA63BBF810BFF0C69A4C573819F4666220734B30760800694";
const PK: &str = "1FD426020FAE9343B9AEE49BD582EA4D120B0AC1F39D95A7CB6F408287AEA279";
/// The SHA-256 of certificate A's TBSCertificate (`x509sha256-esl.py`, `exp3.log`).
const A_TBS: &str = "3f7f55976458090fc543349eeb600cb384a74d1ac21281bb79f6653a8ed19bc0";

const OWNER: Guid = uuid::uuid!("7a3f2c1e-5d0b-4f6a-9c38-1b2e4d6f8a90");
const EFI_CERT_X509_SHA256: Guid = uuid::uuid!("3bd2a492-96c0-4079-b420-fcf98ef103ed");
const EFI_CERT_X509: Guid = uuid::uuid!("a5c059a1-94e4-4aa7-87b5-ab155c2bf072");

fn hex(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect()
}

fn unhex(s: &str) -> [u8; 32] {
    let mut out = [0; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn log(bytes: &[u8]) -> Log {
    eventlog::parse(bytes).unwrap()
}

/// The contents of a Secure Boot variable as the log measured them.
fn variable(log: &Log, guid: Guid, name: &str) -> Vec<u8> {
    log.events()
        .iter()
        .filter(|e| e.pcr == 7 && e.event_type == EV_EFI_VARIABLE_DRIVER_CONFIG)
        .map(|e| parse_variable_data(&e.data).unwrap())
        .find(|v| v.guid == guid && v.name == name)
        .unwrap()
        .data
        .to_vec()
}

/// The db authority entries the log shows, in order.
fn authorities(log: &Log) -> Vec<Authority> {
    log.events()
        .iter()
        .filter(|e| e.pcr == 7 && e.event_type == EV_EFI_VARIABLE_AUTHORITY)
        .map(|e| {
            let v = parse_variable_data(&e.data).unwrap();
            assert_eq!(
                (v.guid, v.name.as_str()),
                (EFI_IMAGE_SECURITY_DATABASE, "db")
            );
            Authority {
                owner: Guid::from_slice_le(&v.data[..16]).unwrap(),
                data: v.data[16..].to_vec(),
            }
        })
        .collect()
}

/// Certificates A (the development image signer) and B (the second signer), from the log of a
/// boot whose loader was signed by A and UKI by B.
fn certs_a_b() -> (Authority, Authority) {
    let mut a = authorities(&log(E2_B1));
    assert_eq!(a.len(), 2);
    let b = a.pop().unwrap();
    (a.pop().unwrap(), b)
}

fn esl(signature_type: Guid, owner: Guid, data: &[u8]) -> Vec<u8> {
    let mut out = signature_type.to_bytes_le().to_vec();
    out.extend_from_slice(&((28 + 16 + data.len()) as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&((16 + data.len()) as u32).to_le_bytes());
    out.extend_from_slice(&owner.to_bytes_le());
    out.extend_from_slice(data);
    out
}

#[test]
fn replay_reproduces_the_recorded_pcr7_of_each_log() {
    for (name, bytes, want) in [
        ("sealed", SEALED, S0),
        ("e2 a", E2_A, C777),
        ("e2 b1", E2_B1, B1),
        ("e3 x509", E3_X509, X509),
        ("e4 pk", E4_PK, PK),
    ] {
        assert_eq!(hex(&log(bytes).replay(7)), want, "{name}");
    }
}

#[test]
fn predict_with_no_change_is_the_replay() {
    for bytes in [SEALED, E2_A, E2_B1, E3_X509, E4_PK] {
        let l = log(bytes);
        assert_eq!(predict::pcr7(&l, &Changes::default()).unwrap(), l.replay(7));
    }
}

/// exp2a: a certificate appended to db.
#[test]
fn predict_db_append() {
    let changes = Changes {
        db: Some(variable(&log(E2_A), EFI_IMAGE_SECURITY_DATABASE, "db")),
        ..Changes::default()
    };
    assert_eq!(hex(&predict::pcr7(&log(SEALED), &changes).unwrap()), C777);
}

/// exp2b: loader and UKI signed by other db entries (b1: A then B; b2: B then A; b3: B only).
#[test]
fn predict_signer_changes() {
    let (a, b) = certs_a_b();
    let before = log(E2_A);
    for (order, want) in [
        (vec![a.clone(), b.clone()], B1),
        (vec![b.clone(), a.clone()], B2),
        (vec![b.clone()], B3),
        (vec![b.clone(), b.clone()], B3), // one image signer measured once
    ] {
        let changes = Changes {
            boot_chain: Some(BootChain {
                old: vec![a.clone()],
                new: order,
            }),
            ..Changes::default()
        };
        assert_eq!(hex(&predict::pcr7(&before, &changes).unwrap()), want);
    }
}

/// exp3: certificate A appended to dbx as an X.509 entry (from state b3), and as the SHA-256 of
/// its TBSCertificate. The spike predicted both from the b3 log, which is not a fixture; the b1
/// log plus B as the only authority is the same state.
#[test]
fn predict_dbx_append() {
    let (a, b) = certs_a_b();
    let x509_dbx = variable(&log(E3_X509), EFI_IMAGE_SECURITY_DATABASE, "dbx");
    let changes = Changes {
        dbx: Some(x509_dbx),
        boot_chain: Some(BootChain {
            old: vec![a.clone(), b.clone()],
            new: vec![b],
        }),
        ..Changes::default()
    };
    assert_eq!(hex(&predict::pcr7(&log(E2_B1), &changes).unwrap()), X509);

    assert_eq!(trust::tbs_sha256(&a.data).unwrap(), unhex(A_TBS));
    let mut tbs_entry = trust::tbs_sha256(&a.data).unwrap().to_vec();
    tbs_entry.extend_from_slice(&[0; 16]); // revocation time zero
    let mut tbs_dbx = variable(&log(SEALED), EFI_IMAGE_SECURITY_DATABASE, "dbx");
    tbs_dbx.extend(esl(EFI_CERT_X509_SHA256, OWNER, &tbs_entry));
    assert_eq!(tbs_dbx.len(), 168, "the size the spike's log showed");
    let changes = Changes {
        dbx: Some(tbs_dbx),
        ..Changes::default()
    };
    assert_eq!(hex(&predict::pcr7(&log(E3_X509), &changes).unwrap()), TBS);
}

/// exp4: PK and KEK replaced (a master handover). The spike predicted this from the log before
/// the PK replacement, which is not a fixture: here every variable and the authority are
/// replaced in a log of another state (the db append's), which must give the same value.
#[test]
fn predict_pk_and_kek_change_from_another_state() {
    let after = log(E4_PK);
    let changes = Changes {
        pk: Some(variable(&after, EFI_GLOBAL_VARIABLE, "PK")),
        kek: Some(variable(&after, EFI_GLOBAL_VARIABLE, "KEK")),
        db: Some(variable(&after, EFI_IMAGE_SECURITY_DATABASE, "db")),
        dbx: Some(variable(&after, EFI_IMAGE_SECURITY_DATABASE, "dbx")),
        boot_chain: Some(BootChain {
            old: authorities(&log(E2_A)),
            new: authorities(&after),
        }),
    };
    assert_eq!(hex(&predict::pcr7(&log(E2_A), &changes).unwrap()), PK);
}

#[test]
fn predict_refuses_a_missing_event_or_an_empty_authority_list() {
    // A log with no PCR 7 events at all: none of its variables or authorities can be replaced.
    let spec_len = 32 + u32::from_le_bytes(SEALED[28..32].try_into().unwrap()) as usize;
    let bare = eventlog::parse(&SEALED[..spec_len]).unwrap();
    assert!(bare.events().is_empty());
    let db = Changes {
        db: Some(Vec::new()),
        ..Changes::default()
    };
    assert_eq!(
        predict::pcr7(&bare, &db),
        Err(torngat_boottrust::Error::NoEvent("db"))
    );
    // A boot chain entry the log does not show (B: the sealed boot used only A). The bare log
    // is refused earlier, for having no SecureBoot, PK, KEK, db, dbx or separator event.
    let (a, b) = certs_a_b();
    let auth = Changes {
        boot_chain: Some(BootChain {
            old: vec![b],
            new: vec![a.clone()],
        }),
        ..Changes::default()
    };
    assert!(predict::pcr7(&bare, &auth).is_err());
    assert_eq!(
        predict::pcr7(&log(SEALED), &auth),
        Err(torngat_boottrust::Error::Inconsistent(
            "an old boot chain entry is not logged once"
        ))
    );
    let empty = Changes {
        boot_chain: Some(BootChain {
            old: vec![a],
            new: Vec::new(),
        }),
        ..Changes::default()
    };
    assert_eq!(
        predict::pcr7(&log(SEALED), &empty),
        Err(torngat_boottrust::Error::Inconsistent(
            "a boot chain without authorities"
        ))
    );
}

#[test]
fn the_variables_in_the_logs_parse_as_signature_lists() {
    let l = log(E2_A);
    let db = parse_esl(&variable(&l, EFI_IMAGE_SECURITY_DATABASE, "db")).unwrap();
    assert_eq!(
        db.iter().map(|l| l.entries.len()).sum::<usize>(),
        4,
        "two vendor certificates, A and B"
    );
    let dbx = parse_esl(&variable(&l, EFI_IMAGE_SECURITY_DATABASE, "dbx")).unwrap();
    assert_eq!(dbx.len(), 1);
    let kek = parse_esl(&variable(&l, EFI_GLOBAL_VARIABLE, "KEK")).unwrap();
    assert_eq!(kek.len(), 3);
}

/// A token systemd 259 enrolled (swtpm, `--tpm2-public-key` plus literal PCR values), public
/// fields only: its policy hash for policy key A and PCR 7 = S0.
#[test]
fn policy_digest_matches_a_systemd_token() {
    assert_eq!(
        hex(&policy::digest(PCR_A, &unhex(S0)).unwrap()),
        "8C4284CC0EDF662967D01859DAF302D6CEFA4B20310DBBE0F029BE78DB53148A"
    );
}

/// The readable tokens; every fixture token is readable.
fn readable(tokens: Vec<policy::Token>) -> Vec<policy::Slot> {
    tokens
        .into_iter()
        .map(|t| match t {
            policy::Token::Slot(s) => s,
            policy::Token::Malformed { id, .. } => panic!("token {id} malformed"),
        })
        .collect()
}

#[test]
fn match_slots_finds_each_tokens_key_and_state() {
    let candidates = [unhex(S0), unhex(C777), unhex(B1), unhex(B2)];
    let slots = readable(policy::match_slots(TOKENS, &[PCR_A, PCR_B], &candidates).unwrap());
    let found: Vec<_> = slots
        .iter()
        .map(|s| (s.token, s.keyslots.clone(), s.key, s.state))
        .collect();
    assert_eq!(
        found,
        [
            (0, vec![1], Some(0), Some(0)), // key A, S0
            (1, vec![2], Some(1), Some(1)), // key B, C777
            (2, vec![3], Some(0), Some(2)), // key A, B1
            (3, vec![4], None, None),       // PCR 7 only, no policy key: not our shape
        ],
        "the recovery token (4) is left out"
    );
    // Without key B, token 1 is unknown; without its PCR 7 value, token 2's state is.
    let slots = readable(policy::match_slots(TOKENS, &[PCR_A], &candidates[..2]).unwrap());
    let found: Vec<_> = slots.iter().map(|s| (s.token, s.key, s.state)).collect();
    assert_eq!(
        found,
        [
            (0, Some(0), Some(0)),
            (1, None, None),
            (2, Some(0), None),
            (3, None, None)
        ]
    );
}

#[test]
fn pe_signer_is_the_signing_certificate() {
    assert_eq!(pe::signer(SIGNED_EFI).unwrap(), Some(SIGNER.to_vec()));
}

#[test]
fn pe_without_a_certificate_table_has_no_signer() {
    let mut unsigned = SIGNED_EFI.to_vec();
    let pe = u32::from_le_bytes(unsigned[0x3C..0x40].try_into().unwrap()) as usize;
    let security = pe + 24 + 112 + 8 * 4; // PE32+: the security directory entry
    unsigned[security..security + 8].fill(0);
    assert_eq!(pe::signer(&unsigned).unwrap(), None);
}

#[test]
fn firmware_accepts_follows_db_and_dbx() {
    let db = esl(EFI_CERT_X509, OWNER, SIGNER);
    assert!(trust::firmware_accepts(&db, &[], SIGNER).unwrap());
    assert!(
        !trust::firmware_accepts(&[], &[], SIGNER).unwrap(),
        "not in db"
    );
    let x509_dbx = esl(EFI_CERT_X509, OWNER, SIGNER);
    assert!(
        !trust::firmware_accepts(&db, &x509_dbx, SIGNER).unwrap(),
        "certificate in dbx"
    );
    let mut tbs = trust::tbs_sha256(SIGNER).unwrap().to_vec();
    tbs.extend_from_slice(&[0; 16]);
    let tbs_dbx = esl(EFI_CERT_X509_SHA256, OWNER, &tbs);
    assert!(
        !trust::firmware_accepts(&db, &tbs_dbx, SIGNER).unwrap(),
        "TBS hash in dbx"
    );
}

/// The spike's exp3: after A was added to dbx, A-signed images were refused and B-signed ones
/// booted.
#[test]
fn firmware_accepts_on_the_spike_lists() {
    let (a, b) = certs_a_b();
    let l = log(E3_X509);
    let db = variable(&l, EFI_IMAGE_SECURITY_DATABASE, "db");
    let dbx = variable(&l, EFI_IMAGE_SECURITY_DATABASE, "dbx");
    assert!(!trust::firmware_accepts(&db, &dbx, &a.data).unwrap());
    assert!(trust::firmware_accepts(&db, &dbx, &b.data).unwrap());
    let before = variable(&log(E2_A), EFI_IMAGE_SECURITY_DATABASE, "dbx");
    assert!(trust::firmware_accepts(&db, &before, &a.data).unwrap());
}

#[test]
fn pe32_signer_is_the_signing_certificate() {
    let image = include_bytes!("fixtures/signed-pe32.efi");
    let pe = u32::from_le_bytes(image[0x3C..0x40].try_into().unwrap()) as usize;
    assert_eq!(
        &image[pe + 24..pe + 26],
        &[0x0B, 0x01],
        "the fixture is PE32 (0x10B)"
    );
    assert_eq!(pe::signer(image).unwrap(), Some(SIGNER.to_vec()));
}
