//! #441: the controller half's checks of the attestation key `init` and `restore` record. Without
//! an endorsement certificate, with a software attestation key; with one, the software TPM
//! (`scripts/swtpm.sh`), the node half's own code making the key and answering.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};

use torngat_attest::testing::{SoftAk, ecc_public};
use torngat_attest::wire::attr;
use zeroize::Zeroizing;

use super::*;
use crate::offline::wire::{AkAnswer, AkMade};

/// A controller half's talk with its node half, played here: the attestation key it sends, and
/// how it answers the challenge (counted).
struct Fake<'a> {
    made: Option<AkMade>,
    answer: Box<dyn FnMut(AkChallenge) -> Res<AkAnswer> + 'a>,
    challenges: usize,
}

impl<'a> Fake<'a> {
    fn new(made: AkMade, answer: impl FnMut(AkChallenge) -> Res<AkAnswer> + 'a) -> Self {
        Self {
            made: Some(made),
            answer: Box::new(answer),
            challenges: 0,
        }
    }

    /// Sends `made`; a challenge is not expected.
    fn unchallenged(made: AkMade) -> Self {
        Self::new(made, |_| {
            panic!("a challenge without an endorsement certificate")
        })
    }
}

impl Talk for Fake<'_> {
    fn out(&mut self, _: &str) -> Res<()> {
        Err("not asked here".into())
    }
    fn say(&mut self, _: &str) -> Res<()> {
        Err("not asked here".into())
    }
    fn ask(&mut self, _: &str) -> Res<Zeroizing<String>> {
        Err("not asked here".into())
    }
    fn backup(&mut self) -> Res<(torngat_keys::RecoveryCode, Vec<u8>)> {
        Err("not asked here".into())
    }
    fn node_key(&mut self, _: bool) -> Res<KeyMade> {
        Err("not asked here".into())
    }
    fn check_key(&mut self, _: bool) -> Res<()> {
        Err("not asked here".into())
    }
    fn later(&mut self, _: &str) -> Res<()> {
        Err("not asked here".into())
    }
    fn attestation_key(&mut self) -> Res<AkMade> {
        self.made
            .take()
            .ok_or_else(|| "the attestation key asked twice".into())
    }
    fn challenge(&mut self, c: AkChallenge) -> Res<AkAnswer> {
        self.challenges += 1;
        (self.answer)(c)
    }
}

/// A node key in software, as a node half would describe a TPM key of the shape it makes: its
/// `KeyMade` (storage `storage`, no endorsement key) and its marshalled `TPMT_PUBLIC`.
fn node_key(storage: KeyStorage) -> (KeyMade, Vec<u8>) {
    let key = torngat_pki::ca::node_key().unwrap();
    // The uncompressed point: 0x04, x, y.
    let raw = key.public_key_raw();
    let public = ecc_public(
        attr::SIGN | attr::FIXED_TPM | attr::FIXED_PARENT | attr::SENSITIVE_DATA_ORIGIN,
        false,
        raw[1..33].try_into().unwrap(),
        raw[33..65].try_into().unwrap(),
    );
    let made = KeyMade {
        csr: torngat_pki::ca::node_csr(&key).unwrap(),
        storage,
        ek_sha256: None,
    };
    (made, public)
}

/// Q328 a: a TPM without an endorsement certificate. Its attestation key is taken on the
/// operator's word, its shape checked as a join checks it, and recorded; no challenge is sent. A
/// file key has none, and none is asked for.
#[test]
fn without_an_endorsement_certificate_the_key_is_taken_on_the_operator_s_word() {
    let (key, node_public) = node_key(KeyStorage::Tpm);
    let ak = SoftAk::new();
    let mut talk = Fake::unchallenged(AkMade {
        ak_public: ak.public().to_vec(),
        node_key_public: node_public,
        ek_cert: None,
    });
    let taken = take(&mut talk, &key, &[]).unwrap();
    assert_eq!(
        taken,
        Some(OwnAk {
            ak_sha256: torngat_attest::boot::ak_sha256(ak.public()),
            proof: AkProof::OperatorWord,
        })
    );
    assert_eq!(talk.challenges, 0);
    // A file key: nothing is asked (the fake would give its key once more).
    let (file, node_public) = node_key(KeyStorage::File);
    let mut talk = Fake::unchallenged(AkMade {
        ak_public: ak.public().to_vec(),
        node_key_public: node_public,
        ek_cert: None,
    });
    assert_eq!(take(&mut talk, &file, &[]).unwrap(), None);
    assert!(
        talk.made.is_some(),
        "a file key's attestation key was asked for"
    );
}

/// Without an endorsement certificate, what a join refuses of the keys is refused too, with the
/// join's reason (and never what was sent): an attestation key that is not restricted, a node key
/// that is not the CSR's. And a TPM that showed an endorsement certificate for the node key and
/// none now is refused rather than taken on the operator's word.
#[test]
fn without_an_endorsement_certificate_the_join_s_checks_of_the_keys_still_refuse() {
    let (key, node_public) = node_key(KeyStorage::Tpm);
    let ak = SoftAk::new();
    let p = torngat_attest::wire::EccPublic::parse(ak.public()).unwrap();
    let loose = ecc_public(
        attr::SIGN | attr::FIXED_TPM | attr::FIXED_PARENT | attr::SENSITIVE_DATA_ORIGIN,
        true,
        &p.x,
        &p.y,
    );
    let (_, other_node) = node_key(KeyStorage::Tpm);
    for (ak_public, node_key_public, reason) in [
        (loose, node_public.clone(), "attestation key attributes"),
        (
            ak.public().to_vec(),
            other_node,
            "the CSR is not for the TPM key",
        ),
    ] {
        let mut talk = Fake::unchallenged(AkMade {
            ak_public,
            node_key_public,
            ek_cert: None,
        });
        let e = take(&mut talk, &key, &[]).unwrap_err().to_string();
        assert_eq!(
            e,
            format!("the attestation key of this node's TPM: attestation check failed: {reason}")
        );
    }
    let read_before = KeyMade {
        ek_sha256: Some("ee".repeat(32)),
        ..key
    };
    let mut talk = Fake::unchallenged(AkMade {
        ak_public: ak.public().to_vec(),
        node_key_public: node_public,
        ek_cert: None,
    });
    let e = take(&mut talk, &read_before, &[]).unwrap_err().to_string();
    assert_eq!(e, NOT_THE_SAME);
}

/// The log lines of this thread, at every level, while it is held.
#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Logs {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Logs {
    type Writer = Logs;
    fn make_writer(&'a self) -> Logs {
        self.clone()
    }
}

impl Logs {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

/// How `bytes` could show in a log or a message: as Rust shows a byte vector, in hex.
fn shown(bytes: &[u8]) -> [String; 2] {
    [format!("{bytes:?}"), torngat_pki::hex(bytes)]
}

/// Q327 a, with the software TPM, which has an endorsement certificate: the node half's own code
/// makes the attestation key beside a TPM node key and answers the join's challenge, and the
/// controller half proves it by the join's code. With the vendor root that signed the certificate,
/// the proof is the vendor's; without it, or with another root, the certificate is taken on the
/// operator's word, and the activation still proves the key lives in the TPM of that endorsement
/// key. An answer that does not activate is refused, as is an endorsement certificate other than
/// the one read for the node key. Nothing logged on this thread, nor any refusal, shows the
/// activated credential or the attestation key's blob.
#[cfg(feature = "tpm")]
#[test]
fn with_an_endorsement_certificate_the_key_is_proven_by_the_join_s_challenge() {
    let _tpm = crate::tests::TPM.blocking_lock();
    let Some(tcti) = crate::tpm_env::tcti_or_skip() else {
        return;
    };
    let logs = Logs::default();
    // With one subscriber in the process, `tracing` asks only the thread that first reaches a log line
    // whether the line is wanted, and keeps the answer for all. With two it asks both (#139).
    let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    let _logged = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(logs.clone())
            .finish(),
    );
    // Reached first on another test's thread, without a subscriber, as any line of the code may be:
    // a line lost so could show a secret that this test then misses.
    let known = || tracing::info!("the logs of this test are read");
    std::thread::spawn(known).join().unwrap();
    known();
    let vendor = std::env::var("TORNGAT_TEST_EK_CA").expect("TORNGAT_TEST_EK_CA");
    let vendor = torngat_pki::pem_certs(&std::fs::read(vendor).unwrap()).unwrap();
    let other = vec![torngat_pki::Ca::generate().unwrap().cert_der().to_vec()];
    let dir = tempfile::tempdir().unwrap();
    let ident = dir.path().join("identity");
    crate::private_dir(&ident).unwrap();
    let cfg = crate::node_key::KeyConfig::Tpm { tcti: tcti.clone() };
    let (node, _) =
        crate::node_key::create_or_resume(&ident, &cfg, crate::node_key::SaveTpmKey::Now).unwrap();
    let key = KeyMade {
        csr: node.csr().unwrap(),
        storage: KeyStorage::Tpm,
        ek_sha256: None,
    };
    drop(node); // closed: the node half's key is made apart from its attestation key
    let pin = crate::node_key::ek_pin(&tcti).unwrap();
    let key = KeyMade {
        ek_sha256: Some(pin),
        ..key
    };
    // What crossed: the activated credentials and the attestation keys' blobs.
    let mut secrets: Vec<Vec<u8>> = Vec::new();
    // Each run: the node half's attestation key, answered (`tamper` changes the credential).
    let mut run = |key: &KeyMade, anchors: &[Vec<u8>], tamper: bool| {
        let (ak, made) = crate::node_key::NewAk::make(&ident, &tcti).unwrap();
        assert!(
            made.ek_cert.is_some(),
            "the software TPM has an endorsement certificate"
        );
        let ak_public = made.ak_public.clone();
        let mut sent = Vec::new();
        let mut talk = Fake::new(made, |c| {
            let mut a = ak.answer(&c)?;
            sent.push(a.activated_secret.clone());
            if tamper {
                a.activated_secret[0] ^= 1;
            }
            Ok(a)
        });
        let taken = take(&mut talk, key, anchors);
        let challenges = talk.challenges;
        drop(talk);
        drop(ak); // the TPM closed
        secrets.extend(sent);
        secrets.push(std::fs::read(ident.join(crate::node_key::AK_FILE)).unwrap());
        (taken, challenges, ak_public)
    };
    for (anchors, proof) in [
        (&vendor, AkProof::Vendor),
        (&Vec::new(), AkProof::ThisTpm),
        (&other, AkProof::ThisTpm),
    ] {
        let (taken, challenges, ak_public) = run(&key, anchors, false);
        assert_eq!(
            taken.unwrap(),
            Some(OwnAk {
                ak_sha256: torngat_attest::boot::ak_sha256(&ak_public),
                proof,
            })
        );
        assert_eq!(challenges, 1);
    }
    let mut refusals = Vec::new();
    let (taken, challenges, _) = run(&key, &vendor, true);
    let e = taken.unwrap_err().to_string();
    assert_eq!(
        (e.as_str(), challenges),
        (
            "the attestation key of this node's TPM: attestation check failed: credential \
             activation",
            1
        )
    );
    refusals.push(e);
    let elsewhere = KeyMade {
        ek_sha256: Some("ee".repeat(32)),
        ..key.clone()
    };
    let unread = KeyMade {
        ek_sha256: None,
        ..key
    };
    for other_read in [elsewhere, unread] {
        let (taken, challenges, _) = run(&other_read, &vendor, false);
        let e = taken.unwrap_err().to_string();
        assert_eq!((e.as_str(), challenges), (NOT_THE_SAME, 0));
        refusals.push(e);
    }

    let logged = logs.text();
    assert!(
        logged.contains("the logs of this test are read"),
        "{logged}"
    );
    assert!(secrets.len() >= 6);
    for s in &secrets {
        for text in shown(s) {
            assert!(!logged.contains(&text), "logged: {text}");
            for r in &refusals {
                assert!(!r.contains(&text), "in a refusal: {text}");
            }
        }
    }
}
