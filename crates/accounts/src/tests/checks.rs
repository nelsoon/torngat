//! What is accepted, and that each part of an answer, changed alone, refuses it for its own reason.

use std::sync::{Arc, Mutex};

use serde_json::json;
use uuid::Uuid;

use crate::testing::*;
use crate::{Asked, Enrolling, LIFETIME, Passkeys, Refused, SignInAnswer};

#[test]
fn what_a_browser_is_asked_for() {
    let s = site();
    let first = passkey(&s, &Device::es256());
    let asked = s.begin_enrolment(&who(), "ann", std::slice::from_ref(&first), now());
    let options = asked.unwrap().options;
    let o = &options["publicKey"];
    assert_eq!(options.as_object().unwrap().len(), 1, "{options}");
    assert_eq!(o["attestation"], "none");
    assert_eq!(
        o["authenticatorSelection"],
        json!({"residentKey": "required", "requireResidentKey": true, "userVerification": "required"})
    );
    let algorithms = o["pubKeyCredParams"].as_array().unwrap().iter();
    let algorithms: Vec<_> = algorithms.map(|p| p["alg"].as_i64().unwrap()).collect();
    assert_eq!(algorithms, [-7, -257], "ES256 is preferred");
    assert_eq!(
        bytes(&o["excludeCredentials"][0], "id"),
        first.credential_id
    );
    assert_eq!(bytes(&o["user"], "id"), who().account.as_bytes());
    assert_eq!(
        (&o["rp"]["id"], &o["timeout"]),
        (&json!(NAME), &json!(60_000))
    );
    assert!(o.get("extensions").is_none_or(|e| e.is_null()));

    let options = s.begin_sign_in(ORG, now()).unwrap().options;
    let o = &options["publicKey"];
    assert_eq!(o["allowCredentials"], json!([]), "it names no credential");
    assert_eq!(o["userVerification"], "required");
    assert_eq!((&o["rpId"], &o["timeout"]), (&json!(NAME), &json!(60_000)));
    assert!(options.get("mediation").is_none_or(|m| m.is_null()));
    assert!(o.get("extensions").is_none_or(|e| e.is_null()));
}

#[test]
fn both_algorithms_enrol_and_sign_in() {
    let s = site();
    for mut d in [Device::es256(), Device::rs256()] {
        let mut stored = passkey(&s, &d);
        for counter in [0, 0, 1, 7] {
            d.counter = counter;
            stored = sign_in(&s, &d, &[stored], as_sent).unwrap();
            assert_eq!(stored.counter, counter);
        }
    }
}

/// An answer that was given for a sign-in starts no enrolment, nor the reverse.
#[test]
fn a_proof_is_no_sign_in_and_a_sign_in_no_proof() {
    let s = site();
    let d = Device::es256();
    let has = [passkey(&s, &d)];
    let account = who().account;
    let (proof, sign_in) = (s.begin_proof(ORG, now()), s.begin_sign_in(ORG, now()));
    for (asked, proves) in [(proof.unwrap(), true), (sign_in.unwrap(), false)] {
        let answer = d.signed(&asked);
        let as_a_proof = || s.finish_proof(ORG, &asked.sealed, &answer, account, &has, now());
        let as_a_sign_in = || answered(&s, &asked.sealed, &answer, &has);
        let refused = match proves {
            true => as_a_sign_in(),
            false => as_a_proof(),
        };
        assert_eq!(refused.err(), Some(Refused::Challenge), "{proves}");
        let other = s.finish_proof(Uuid::nil(), &asked.sealed, &answer, account, &has, now());
        assert_eq!(other.err(), Some(Refused::Challenge), "{proves}");
        assert!(if proves { as_a_proof() } else { as_a_sign_in() }.is_ok());
    }
}

/// Nor does an answer for a browser's sign-in, or for a proof, sign a program in, nor the reverse.
#[test]
fn an_answer_for_the_browser_is_no_good_for_a_program() {
    let s = site();
    let d = Device::es256();
    let has = [passkey(&s, &d)];
    let asked = [
        s.begin_sign_in(ORG, now()).unwrap(),
        s.begin_proof(ORG, now()).unwrap(),
        s.begin_program(ORG, [7; 32], now()).unwrap(),
    ];
    let elsewhere = s.is_asked(Uuid::nil(), &asked[2].sealed, now());
    assert_eq!(elsewhere, Err(Refused::Challenge));
    for (given, asked) in asked.iter().enumerate() {
        assert_eq!(s.is_asked(ORG, &asked.sealed, now()), Ok(()));
        let (answer, account) = (d.signed(asked), who().account);
        let ends = |as_a: usize| {
            let check = [
                Passkeys::finish_sign_in,
                Passkeys::finish_proof,
                Passkeys::finish_program,
            ][as_a];
            check(&s, ORG, &asked.sealed, &answer, account, &has, now()).err()
        };
        for other in (0..3).filter(|n| *n != given) {
            assert_eq!(ends(other), Some(Refused::Challenge), "{given} as {other}");
        }
        assert_eq!(ends(given), None);
        assert_eq!(ends(given), Some(Refused::Challenge), "twice");
    }
}

/// What an account enrols by itself is for the passkeys it had when it began, and no code's.
#[test]
fn an_enrolment_by_the_account_ends_with_any_change_of_it() {
    let s = site();
    let d = Device::es256();
    let itself = |changes| Enrolling {
        changes: Some(changes),
        ..who()
    };
    let asked = s.begin_enrolment(&itself(1), "ann", &[], now()).unwrap();
    let answer = d.enrolled(&asked);
    let of_a_user = Enrolling {
        generation: Some(1),
        ..itself(1)
    };
    for other in [itself(2), who(), of_a_user] {
        let next = s.enrol(&other, &asked.sealed, &answer, now());
        assert_eq!(next.err(), Some(Refused::Challenge));
    }
    let next = s.enrol(&itself(1), &asked.sealed, &answer, now()).unwrap();
    for sealed in [&asked.sealed, &next.sealed] {
        assert_eq!(s.enrols_by_itself(sealed, now()), Ok(who().account));
        let late = s.enrols_by_itself(sealed, now() + LIFETIME);
        assert_eq!(late, Err(Refused::AskAgain));
    }
    let with_a_code = s.begin_enrolment(&who(), "ann", &[], now());
    for asked in [
        with_a_code,
        s.begin_sign_in(ORG, now()),
        s.begin_proof(ORG, now()),
    ] {
        let held = s.enrols_by_itself(&asked.unwrap().sealed, now());
        assert_eq!(held, Err(Refused::Challenge), "no other shows it");
    }
    let confirmed = |who: &Enrolling| s.confirm(who, &next.sealed, &d.signed(&next), now());
    assert_eq!(confirmed(&itself(2)).err(), Some(Refused::Challenge));
    assert!(confirmed(&itself(1)).is_ok());
}

#[test]
fn an_enrolment_counts_after_one_sign_in() {
    let s = site();
    let d = Device::es256();
    let asked = enrol(&s, &d, &[]).unwrap();
    assert_eq!(asked.options["publicKey"]["allowCredentials"], json!([]));
    // Another device, and one that names another passkey.
    let mut other = Device::es256();
    let confirm = |d: &Device| {
        s.confirm(&who(), &asked.sealed, &d.signed(&asked), now())
            .err()
    };
    assert_eq!(confirm(&other), Some(Refused::Signature));
    other.id = vec![1];
    assert_eq!(confirm(&other), Some(Refused::NotTheAccounts));
    // The enrolment's own answer is no sign-in, and its challenge none for one.
    let first = s.begin_enrolment(&who(), "ann", &[], now()).unwrap();
    let r = s.confirm(&who(), &first.sealed, &d.signed(&first), now());
    assert_eq!(r.err(), Some(Refused::Challenge));
    let r = answered(&s, &asked.sealed, &d.signed(&asked), &[]);
    assert_eq!(r.err(), Some(Refused::Challenge));
    // The failures above did not use the challenge up.
    assert_eq!(confirm(&d), None);
}

#[test]
fn a_challenge_is_ours_whole_and_in_time() {
    let s = site();
    let d = Device::es256();
    let has = [passkey(&s, &d)];
    let asked = s.begin_sign_in(ORG, now()).unwrap();
    let answer = d.signed(&asked);
    let at = |sealed: &str, org, seconds| {
        let when = now() + time::Duration::seconds(seconds);
        let r = s.finish_sign_in(org, sealed, &answer, who().account, &has, when);
        r.err()
    };
    let end = LIFETIME.whole_seconds();
    assert_eq!(at(&asked.sealed, ORG, end), Some(Refused::AskAgain));
    assert_eq!(
        at(&asked.sealed, who().account, 0),
        Some(Refused::Challenge)
    );
    let changed = (0..asked.sealed.len()).step_by(7).map(|i| {
        let other = if asked.sealed[i..].starts_with('A') {
            "B"
        } else {
            "A"
        };
        [&asked.sealed[..i], other, &asked.sealed[i + 1..]].concat()
    });
    let (body, _) = asked.sealed.split_once('.').unwrap();
    for text in changed.chain([body.into(), format!("{body}.")]) {
        let r = at(&text, ORG, 0);
        assert!(
            matches!(r, Some(Refused::AskAgain | Refused::Malformed)),
            "{r:?}"
        );
    }
    // Another start of the program has another key.
    let r = answered(&site(), &asked.sealed, &answer, &has);
    assert_eq!(r.err(), Some(Refused::AskAgain));
    // An answer to another challenge than the sealed one.
    let other = s.begin_sign_in(ORG, now()).unwrap();
    assert_eq!(at(&other.sealed, ORG, 0), Some(Refused::Challenge));
    assert_eq!(at(&asked.sealed, ORG, end - 1), None);

    // An enrolment's is for one organization, account and code.
    let asked = s.begin_enrolment(&who(), "ann", &[], now()).unwrap();
    let others: [fn(&mut Enrolling); 4] = [
        |w| w.organization = Uuid::from_u128(1),
        |w| w.account = Uuid::from_u128(1),
        |w| w.code = None,
        |w| w.code = Some("0011223344556677".into()),
    ];
    for edit in others {
        let mut other = who();
        edit(&mut other);
        let r = s.enrol(&other, &asked.sealed, &d.enrolled(&asked), now());
        assert_eq!(r.err(), Some(Refused::Challenge));
    }
}

#[test]
fn a_used_challenge_is_refused() {
    let s = site();
    let d = Device::es256();
    let asked = s.begin_enrolment(&who(), "ann", &[], now()).unwrap();
    let enrol = || s.enrol(&who(), &asked.sealed, &d.enrolled(&asked), now());
    let confirm = enrol().unwrap();
    assert_eq!(enrol().err(), Some(Refused::Challenge));
    let answer = d.signed(&confirm);
    let has = [s.confirm(&who(), &confirm.sealed, &answer, now()).unwrap()];
    let again = s.confirm(&who(), &confirm.sealed, &answer, now());
    assert_eq!(again.err(), Some(Refused::Challenge));
    let asked = s.begin_sign_in(ORG, now()).unwrap();
    let sign_in = || answered(&s, &asked.sealed, &d.signed(&asked), &has);
    assert!(sign_in().is_ok());
    assert_eq!(sign_in().err(), Some(Refused::Challenge));
}

/// Two requests that read the clock before and after a challenge's end, in the other order, or a clock
/// that is set back.
#[test]
fn a_used_challenge_is_refused_after_a_later_request() {
    let s = site();
    let d = Device::es256();
    let has = [passkey(&s, &d)];
    let at = |asked: &Asked, when| {
        let answer = d.signed(asked);
        s.finish_sign_in(ORG, &asked.sealed, &answer, who().account, &has, when)
            .err()
    };
    let used = s.begin_sign_in(ORG, now()).unwrap();
    assert_eq!(at(&used, now()), None);
    for later in [LIFETIME, LIFETIME * 2 - time::Duration::SECOND] {
        let later = now() + later;
        assert_eq!(at(&s.begin_sign_in(ORG, later).unwrap(), later), None);
        assert_eq!(at(&used, now()), Some(Refused::Challenge));
    }
}

#[test]
fn challenges_cost_no_memory() {
    let s = site();
    let d = Device::es256();
    let has = [passkey(&s, &d)];
    for _ in 0..2_000 {
        s.begin_sign_in(ORG, now()).unwrap();
    }
    assert_eq!(s.seal.used(), 2, "the two steps of the enrolment");
    let later = now() + LIFETIME * 2;
    let asked = s.begin_sign_in(ORG, later).unwrap();
    let answer = d.signed(&asked);
    s.finish_sign_in(ORG, &asked.sealed, &answer, who().account, &has, later)
        .unwrap();
    assert_eq!(
        s.seal.used(),
        1,
        "an id is kept for one more life after its challenge's end"
    );
}

type Edit = fn(&mut Device);

/// The steps that a sign-in and an enrolment have in common, each with what fails it.
const STEPS: [(&str, Refused, Edit); 11] = [
    // Ours.
    ("origin, a slash more", Refused::Origin, |d| {
        d.client = |t| t.replace("internal\"", "internal/\"")
    }),
    ("origin, upper case", Refused::Origin, |d| {
        d.client = |t| t.replace("signin", "SIGNIN")
    }),
    ("in a frame", Refused::Framed, |d| {
        d.client = |t| t.replace("false", "true")
    }),
    ("in a frame of", Refused::Framed, |d| {
        d.client = |t| t.replace("false}", "false,\"topOrigin\":\"https://x\"}")
    }),
    ("client data too long", Refused::Malformed, |d| {
        d.client = |t| t + &" ".repeat(1024)
    }),
    // The library's.
    ("type", Refused::Challenge, |d| {
        d.client = |t| match t.contains("webauthn.get") {
            true => t.replace("webauthn.get", "webauthn.create"),
            false => t.replace("webauthn.create", "webauthn.get"),
        }
    }),
    ("challenge", Refused::Challenge, |d| {
        d.client = |t| t.replace("\",\"origin", "AAAA\",\"origin")
    }),
    ("the hash of the site's name", Refused::Origin, |d| {
        d.name = "cloud.internal"
    }),
    ("touched", Refused::NotVerified, |d| d.flags = VERIFIED),
    ("verified", Refused::NotVerified, |d| d.flags = TOUCHED),
    ("backed up, not eligible", Refused::Backup, |d| {
        d.flags |= BACKED_UP
    }),
];

#[test]
fn each_step_refuses_a_sign_in_and_an_enrolment() {
    let s = site();
    for (step, why, edit) in STEPS {
        let mut d = Device::es256();
        let has = [passkey(&s, &d)];
        edit(&mut d);
        assert_eq!(sign_in(&s, &d, &has, as_sent).err(), Some(why), "{step}");
        assert_eq!(enrol(&s, &d, &[]).err(), Some(why), "{step}");
    }
}

#[test]
fn a_signature_must_hold() {
    let s = site();
    for d in [Device::es256(), Device::rs256()] {
        let has = [passkey(&s, &d)];
        let refused = |edit: fn(&mut SignInAnswer)| sign_in(&s, &d, &has, edit).err();
        let bit = refused(|a| *a.signature.last_mut().unwrap() ^= 1);
        assert_eq!(bit, Some(Refused::Signature));
        let counter = refused(|a| a.authenticator_data[36] ^= 1);
        assert_eq!(counter, Some(Refused::Signature));
        assert_eq!(
            refused(|a| a.signature = vec![1; 1025]),
            Some(Refused::Malformed)
        );
        let other = refused(|a| a.user_handle = vec![1; 16]);
        assert_eq!(other, Some(Refused::NotTheAccounts));
        assert_eq!(refused(as_sent), None);
    }
}

#[test]
fn only_a_new_passkey_of_an_algorithm_asked_for_is_enrolled() {
    let s = site();
    let refused = |d: &Device, has: &[_]| enrol(&s, d, has).err();
    assert_eq!(refused(&Device::es384(), &[]), Some(Refused::NotAsked));
    let mut d = Device::es256();
    let known = passkey(&s, &d);
    assert_eq!(refused(&d, &[known]), Some(Refused::NotAsked));
    d.id = vec![7; 1024];
    assert_eq!(refused(&d, &[]), Some(Refused::Malformed));
    // Exponent 3, which the library takes.
    let mut d = Device::rs256();
    let end = d.cose.len();
    d.cose[end - 3..].copy_from_slice(&[0, 0, 3]);
    assert_eq!(refused(&d, &[]), Some(Refused::Malformed));
    // A point that is not on the curve.
    let mut d = Device::es256();
    *d.cose.last_mut().unwrap() ^= 1;
    assert_eq!(refused(&d, &[]), Some(Refused::Malformed));
}

/// One byte more is refused, of an answer that holds otherwise.
#[test]
fn an_answer_is_bounded() {
    let s = site();
    let mut d = Device::es256();
    let has = [passkey(&s, &d)];
    let data = |size| {
        let longer = |a: &mut SignInAnswer| {
            a.authenticator_data.resize(size, 0);
            a.signature = d.sign_data(&a.authenticator_data, &a.client_data_json);
        };
        sign_in(&s, &d, &has, longer).err()
    };
    assert_eq!((data(512), data(513)), (None, Some(Refused::Malformed)));

    let asked = s.begin_enrolment(&who(), "ann", &[], now()).unwrap();
    // A statement of that many zeros, which nobody reads.
    let mut object = |zeros: usize| {
        d.statement = cbor_bytes(&vec![0; zeros]);
        let answer = d.enrolled(&asked);
        let size = answer.attestation_object.len();
        (size, s.enrol(&who(), &asked.sealed, &answer, now()).err())
    };
    let rest = object(4096).0 - 4096;
    assert_eq!(object(4097 - rest), (4097, Some(Refused::Malformed)));
    assert_eq!(object(4096 - rest), (4096, None));
}

#[test]
fn an_attestation_nobody_asked_for_is_not_read() {
    let s = site();
    // A `packed` statement whose certificate is one byte of nothing.
    let statement = b"\xa3\x63alg\x26\x63sig\x41\x00\x63x5c\x81\x41\x00".to_vec();
    for fmt in ["packed", "tpm", "fido-u2f", "apple", "unheard-of"] {
        let mut d = Device::es256();
        (d.fmt, d.statement) = (fmt, statement.clone());
        passkey(&s, &d);
    }
}

#[test]
fn a_counter_that_goes_back_refuses_and_switches_nothing_off() {
    let s = site();
    let mut d = Device::es256();
    d.counter = 9;
    let asked = enrol(&s, &d, &[]).unwrap();
    let confirm = |d: &Device| s.confirm(&who(), &asked.sealed, &d.signed(&asked), now());
    assert_eq!(confirm(&d).err(), Some(Refused::CounterBack));
    d.counter = 10;
    let has = [confirm(&d).unwrap()];
    for counter in [9, 10, 0] {
        d.counter = counter;
        assert_eq!(
            sign_in(&s, &d, &has, as_sent).err(),
            Some(Refused::CounterBack)
        );
    }
    d.counter = 11;
    // The reason is kept for a signature that holds.
    let forged = sign_in(&s, &Device::es256(), &has, as_sent);
    assert_eq!(forged.err(), Some(Refused::Signature));
    assert_eq!(sign_in(&s, &d, &has, as_sent).unwrap().counter, 11);
}

#[test]
fn synced_passkeys_are_taken_and_known_as_such() {
    let s = site();
    let mut d = Device::es256();
    d.flags |= ELIGIBLE;
    let stored = passkey(&s, &d);
    assert!(stored.backup_eligible && !stored.backed_up);
    d.flags |= BACKED_UP;
    let stored = sign_in(&s, &d, &[stored], as_sent).unwrap();
    assert!(stored.backup_eligible && stored.backed_up);
    d.flags = TOUCHED | VERIFIED;
    let r = sign_in(&s, &d, &[stored], as_sent);
    assert_eq!(r.err(), Some(Refused::Backup), "eligible no more");
}

#[test]
fn a_site_is_one_name_and_one_origin() {
    for (name, origin) in [
        ("192.0.2.1", "https://192.0.2.1"),
        ("cloud.internal", ORIGIN),
        (NAME, "http://signin.cloud.internal"),
        (NAME, "https://other.internal"),
        (NAME, "https://signin.cloud.internal/"),
        (NAME, "https://signin.cloud.internal:443"),
        (NAME, "https://SIGNIN.cloud.internal"),
        (NAME, "https://user@signin.cloud.internal"),
        ("", "https://"),
    ] {
        let r = Passkeys::new(name, origin);
        assert_eq!(r.err(), Some(Refused::Unusable), "{name} {origin}");
    }
    assert!(Passkeys::new(NAME, "https://signin.cloud.internal:8443").is_ok());
}

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn nothing_of_an_answer_reaches_the_log_at_trace() {
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::level_filters::LevelFilter::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        let s = site();
        let d = Device::es256();
        let has = [passkey(&s, &d)];
        sign_in(&s, &d, &has, as_sent).unwrap();
        for (_, _, edit) in STEPS {
            let mut d = Device::es256();
            edit(&mut d);
            assert!(enrol(&s, &d, &[]).is_err());
            assert!(sign_in(&s, &d, &has, as_sent).is_err());
        }
        // The library writes these bytes as an error when nothing keeps it from the log.
        let garbage = |a: &mut SignInAnswer| a.authenticator_data = vec![0xab; 60];
        assert!(sign_in(&s, &d, &has, garbage).is_err());
        let code = crate::EnrolmentCode::generate().unwrap();
        let asked = s.begin_sign_in(ORG, now()).unwrap();
        let shown = format!(
            "{code:?} {s:?} {:?} {:?} {:?} {asked:?} {:?}",
            has[0],
            who(),
            d.signed(&asked),
            d.enrolled(&asked)
        );
        assert_eq!(
            shown,
            "EnrolmentCode { .. } Passkeys { .. } Passkey { .. } Enrolling { .. } \
             SignInAnswer { .. } Asked { .. } EnrolmentAnswer { .. }"
        );
        tracing::trace!("the log works");
    });
    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(text.contains("the log works"));
}
