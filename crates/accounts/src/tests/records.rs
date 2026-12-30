//! The two records and how they answer each other.

use aws_lc_rs::digest::{SHA256, digest};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::testing::*;
use crate::{
    Account, CodeKind, CodeRecord, EnrolmentCode, Found, LIFETIME, MAX_LABEL, MAX_PASSKEYS,
    Passkey, Refused, Use, What,
};

const DAY: Duration = EnrolmentCode::DEFAULT_TTL;

fn after(seconds: i64) -> OffsetDateTime {
    now() + Duration::seconds(seconds)
}

/// A device whose passkey no other has, and that passkey. It holds in any site's check.
fn device(n: u8) -> (Device, Passkey) {
    let mut d = Device::es256();
    d.id = vec![n; 16];
    let passkey = passkey(&site(), &d);
    (d, passkey)
}

/// What is stored: the newest code, and the account.
struct Stored {
    code: CodeRecord,
    account: Option<Account>,
}

impl Stored {
    fn new() -> (EnrolmentCode, Self) {
        let (code, record) = CodeRecord::first(ORG, DAY, now()).unwrap();
        let account = None;
        let stored = Self {
            code: record,
            account,
        };
        (code, stored)
    }

    fn found(&self) -> Found {
        self.account.clone().map_or(Found::Nothing, Found::Account)
    }

    fn recover(&mut self) -> EnrolmentCode {
        let made = CodeRecord::recovery(ORG, Some(&self.code), &self.found(), DAY, now());
        let (code, record) = made.unwrap();
        self.code = record;
        code
    }

    fn enrol(&mut self, code: &EnrolmentCode, p: &Passkey) -> Result<What, Refused> {
        let account = self.found();
        let new = (self.code).enrolled(code, &account, p.clone(), "blue key", now());
        let (account, used) = new?;
        self.account = Some(account);
        Ok(used.what())
    }

    fn passkeys(&self) -> Result<Vec<Passkey>, Refused> {
        self.account.as_ref().unwrap().passkeys(Some(&self.code))
    }
}

#[test]
fn a_code_is_used_once_and_opens_the_account() {
    let (code, mut stored) = Stored::new();
    let ((_, first), (_, second)) = (device(1), device(2));
    assert_eq!(stored.enrol(&code, &first), Ok(What::Made));
    assert!(stored.passkeys() == Ok(vec![first.clone()]));
    assert_eq!(stored.enrol(&code, &second), Err(Refused::Code));
    // Nor by who read the store before the other's write.
    assert!(stored.passkeys() == Ok(vec![first]));

    let other = EnrolmentCode::generate().unwrap();
    let (code, stored) = Stored::new();
    let secret = "00".repeat(32);
    let guessed = EnrolmentCode::parse(&format!("torngate1.{}.{secret}", code.id())).unwrap();
    let takes = |code, seconds| {
        stored
            .code
            .takes(code, &Found::Nothing, after(seconds))
            .err()
    };
    assert_eq!(takes(&other, 0), Some(Refused::Code));
    assert_eq!(takes(&guessed, 0), Some(Refused::Code));
    assert_eq!(takes(&code, DAY.whole_seconds()), Some(Refused::Code));
    assert_eq!(takes(&code, DAY.whole_seconds() - 1), None);
    for lasts in [Duration::ZERO, EnrolmentCode::MAX_TTL + LIFETIME] {
        let made = CodeRecord::first(ORG, lasts, now());
        assert_eq!(made.err(), Some(Refused::Unusable));
    }
}

/// F15, F16: from the moment a recovery is asked, with nothing written to the account.
#[test]
fn a_recovery_blocks_at_once_until_its_code_is_used() {
    let (code, mut stored) = Stored::new();
    let ((_, stolen), (_, new)) = (device(1), device(2));
    stored.enrol(&code, &stolen).unwrap();
    let uid = stored.account.as_ref().unwrap().uid();

    let lost = stored.recover();
    assert_eq!(stored.code.kind(), CodeKind::Recovery);
    assert_eq!(stored.passkeys().err(), Some(Refused::Blocked));
    // A second one: the first code is dead, and so is the one that made the account.
    let newest = stored.recover();
    for old in [&code, &lost] {
        assert_eq!(stored.enrol(old, &new), Err(Refused::Code));
        assert_eq!(stored.passkeys().err(), Some(Refused::Blocked));
    }
    assert_eq!(stored.enrol(&newest, &new), Ok(What::Recovered));
    assert!(stored.passkeys() == Ok(vec![new.clone()]));
    assert_eq!(stored.account.as_ref().unwrap().uid(), uid);
    assert_eq!(stored.enrol(&newest, &new), Err(Refused::Code));

    // The account's record was lost: it is made again under the same uid.
    let code = stored.recover();
    stored.account = None;
    assert_eq!(stored.enrol(&code, &new), Ok(What::Recovered));
    assert_eq!(stored.account.unwrap().uid(), uid);
}

/// The account takes passkeys to its bound, each id and each name once, and gives one up by its name,
/// never the last. Each change is counted and ends what the account began to enrol before it.
#[test]
fn passkeys_are_added_and_removed_by_their_names() {
    let (code, mut stored) = Stored::new();
    let (_, first) = device(1);
    stored.enrol(&code, &first).unwrap();
    let mut account = stored.account.unwrap();
    let code = Some(&stored.code);
    let names = |a: &Account| -> Vec<String> { a.labels().map(|(l, ..)| l.to_owned()).collect() };
    let last = account.removed("blue key", now()).err();
    assert_eq!(last, Some(Refused::Last));
    for (n, label) in (2..).zip(["safe", "office", "vault"]) {
        let (_, new) = device(n);
        let refused = |p: &Passkey, l: &str| account.added(p.clone(), l, now()).err();
        assert_eq!(refused(&new, "blue key"), Some(Refused::NameTaken));
        assert_eq!(refused(&new, "a\nb"), Some(Refused::Malformed));
        assert_eq!(refused(&first, label), Some(Refused::NotAsked));
        let before = account.adds(code).unwrap();
        let (after, used) = account.added(new, label, now()).unwrap();
        assert_eq!(
            (used.what(), used.number()),
            (What::Added, account.changes())
        );
        assert_eq!(used.place().0, "changes");
        account = after;
        assert_ne!(account.adds(code).unwrap().changes, before.changes);
    }
    assert_eq!(names(&account), ["blue key", "safe", "office", "vault"]);
    assert_eq!(account.has_room(), Err(Refused::Full));
    let full = account.added(device(9).1, "more", now()).err();
    assert_eq!(full, Some(Refused::Full));
    // It is stored, and opens as before.
    let account = Account::decode(ORG, &account.encode().unwrap()).unwrap();
    assert_eq!(account.passkeys(code).unwrap().len(), MAX_PASSKEYS);

    let (account, used) = account.removed("blue key", now()).unwrap();
    assert_eq!((used.what(), used.number()), (What::Removed, 4));
    assert_eq!(names(&account), ["safe", "office", "vault"]);
    assert_eq!((account.changes(), account.uses()), (5, 0));
    assert!(!account.passkeys(code).unwrap().contains(&first));
    let gone = account.removed("blue key", now()).err();
    assert_eq!(gone, Some(Refused::NotTheAccounts));
    // One that waits for a recovery's code enrols nothing by itself.
    let there = Found::Account(account.clone());
    let made = CodeRecord::recovery(ORG, code, &there, DAY, now());
    let newer = made.unwrap().1;
    assert_eq!(account.adds(Some(&newer)).err(), Some(Refused::Blocked));
}

/// Either record may be damaged or gone: a recovery is still made and used, and nothing opens before.
#[test]
fn a_recovery_needs_one_record_at_most() {
    let (code, mut stored) = Stored::new();
    let key = device(1).1;
    stored.enrol(&code, &key).unwrap();
    let uid = stored.account.as_ref().unwrap().uid();
    let account = stored.account.as_ref().unwrap().encode().unwrap();
    let newest = stored.code.encode().unwrap();
    let damaged = &b"{}"[..];
    let places = [None, Some(damaged)];
    for (record, at) in places
        .map(|r| (r, Some(&account[..])))
        .into_iter()
        .chain(places.map(|a| (Some(&newest[..]), a)))
        .chain([(None, Some(damaged)), (Some(damaged), Some(damaged))])
    {
        let known = record.and_then(|r| CodeRecord::decode(ORG, r));
        let found = || Found::decode(ORG, at);
        if let Found::Account(a) = found() {
            assert_eq!(a.passkeys(known.as_ref()).err(), Some(Refused::Blocked));
        }
        let made = CodeRecord::recovery(ORG, known.as_ref(), &found(), DAY, now());
        let (code, record) = made.unwrap();
        let new = record.enrolled(&code, &found(), key.clone(), "blue key", now());
        let (new, used) = new.unwrap();
        assert_eq!(used.what(), What::Recovered);
        assert!(new.passkeys(Some(&record)).is_ok());
        assert_eq!(new.uid() == uid, known.is_some() || at == Some(&account));
    }
    // Where there never was an account, its code makes one, of a new uid.
    let made = CodeRecord::recovery(ORG, None, &Found::Nothing, DAY, now());
    let (code, record) = made.unwrap();
    let (new, _) = record
        .enrolled(&code, &Found::Nothing, key, "blue key", now())
        .unwrap();
    assert!(new.passkeys(Some(&record)).is_ok());
    assert_ne!(new.uid(), uid);
}

/// What cannot be read is not nothing: a first code does not go over it. A recovery's does, and as
/// nothing says then that it was used, again until its end.
#[test]
fn a_first_code_is_refused_over_an_account_that_cannot_be_read() {
    let (first, stored) = Stored::new();
    let found = Found::decode(ORG, Some(b"{}"));
    let refused = stored.code.takes(&first, &found, now());
    assert_eq!(refused.err(), Some(Refused::Code));
    let made = CodeRecord::recovery(ORG, Some(&stored.code), &found, DAY, now());
    let (code, record) = made.unwrap();
    assert!(record.takes(&code, &found, now()).is_ok());
    let end = after(DAY.whole_seconds());
    assert_eq!(record.takes(&code, &found, end).err(), Some(Refused::Code));
}

/// Q799 b: whoever can write the account, and read all, opens it by nothing they have. Only the use of
/// the code shows them its answer.
#[test]
fn who_writes_the_account_alone_cannot_lift_a_block() {
    let (code, mut stored) = Stored::new();
    let (_, theirs) = device(1);
    stored.enrol(&code, &theirs).unwrap();
    let old = stored.code.clone();
    let code = stored.recover();
    let account = serde_json::to_value(stored.account.as_ref().unwrap()).unwrap();
    let record = serde_json::to_value(&stored.code).unwrap();
    let old = serde_json::to_value(&old).unwrap();
    for answer in [&record["lock"], &record["code"], &old["lock"], &json!("")] {
        let mut forged = account.clone();
        forged["answer"] = answer.clone();
        stored.account = Some(serde_json::from_value(forged).unwrap());
        assert_eq!(stored.passkeys().err(), Some(Refused::Blocked), "{answer}");
    }
    let mut forged = account;
    forged["answer"] = json!(*code.answer());
    stored.account = Some(serde_json::from_value(forged).unwrap());
    assert!(stored.passkeys().is_ok(), "the code's answer opens it");
}

/// A code record that is not there, of another organization of the name, or of another account.
#[test]
fn an_account_is_open_by_its_own_code_record_alone() {
    let (code, mut stored) = Stored::new();
    stored.enrol(&code, &device(1).1).unwrap();
    let account = stored.account.as_ref().unwrap();
    let blocked = |c: Option<&CodeRecord>| account.passkeys(c).err() == Some(Refused::Blocked);
    assert!(!blocked(Some(&stored.code)));
    assert!(blocked(None));
    let value = serde_json::to_value(&stored.code).unwrap();
    for of in ["organization", "account"] {
        let mut other = value.clone();
        other[of] = json!(Uuid::from_u128(9));
        assert!(
            blocked(Some(&serde_json::from_value(other).unwrap())),
            "{of}"
        );
    }
    // One made again under the name reads neither record.
    let (made_again, code) = (Uuid::from_u128(9), stored.code.encode().unwrap());
    assert!(CodeRecord::decode(made_again, &code).is_none());
    assert!(Account::decode(made_again, &account.encode().unwrap()).is_none());
    assert!(CodeRecord::decode(ORG, &code).unwrap() == stored.code);
    assert!(Account::decode(ORG, &account.encode().unwrap()).unwrap() == *account);
    // A first code does not go over an account that is there.
    let (code, record) = CodeRecord::first(ORG, DAY, now()).unwrap();
    let takes = record.takes(&code, &stored.found(), now());
    assert_eq!(takes.err(), Some(Refused::Code));
}

/// The whole of it with a device: both steps by the code, then a sign-in.
#[test]
fn a_code_leads_to_a_sign_in() {
    let s = site();
    let (code, record) = CodeRecord::first(ORG, DAY, now()).unwrap();
    let who = record.takes(&code, &Found::Nothing, now()).unwrap();
    let mut d = Device::es256();
    d.account = who.account.as_bytes().to_vec();
    let asked = s.begin_enrolment(&who, "ann", &[], now()).unwrap();
    let asked = s.enrol(&who, &asked.sealed, &d.enrolled(&asked), now());
    let asked = asked.unwrap();
    let new = s.confirm(&who, &asked.sealed, &d.signed(&asked), now());
    let (account, _) = record
        .enrolled(&code, &Found::Nothing, new.unwrap(), "blue key", now())
        .unwrap();
    d.counter = 5;
    let (asked, has) = (s.begin_sign_in(ORG, now()), account.passkeys(Some(&record)));
    let (asked, has) = (asked.unwrap(), has.unwrap());
    let answer = d.signed(&asked);
    let done = s.finish_sign_in(ORG, &asked.sealed, &answer, account.uid(), &has, now());
    let (account, used) = account.signed_in(done.unwrap(), after(5)).unwrap();
    assert_eq!((used.what(), used.number()), (What::SignIn, 0));
    let stored = serde_json::to_value(&account).unwrap();
    let its = account.passkeys(Some(&record)).unwrap().remove(0);
    let (_, proof) = account.proved(its, now()).unwrap();
    assert_eq!((proof.what(), proof.number()), (What::Proved, 1));
    assert_eq!(proof.place().0, "signins");
    assert_eq!(stored["passkeys"][0]["passkey"]["counter"], 5);
    assert_eq!(
        stored["passkeys"][0]["last_use_time"],
        "2027-01-15T08:00:05Z"
    );
    let refused = account.signed_in(device(9).1, now());
    assert_eq!(refused.err(), Some(Refused::NotTheAccounts));
}

fn hash(secret: &str) -> [u8; 32] {
    let hash = digest(&SHA256, secret.as_bytes());
    hash.as_ref().try_into().unwrap()
}

/// The account, as [`opened`] makes it, right after its device was shown for the program with `secret`; and
/// that program's code.
fn shown_for(secret: &str) -> (crate::Passkeys, CodeRecord, Account, String) {
    shown_by(None, secret)
}

/// The same of the account of a local user of this `generation`.
fn shown_by(
    generation: Option<u64>,
    secret: &str,
) -> (crate::Passkeys, CodeRecord, Account, String) {
    let (s, mut d) = (site(), Device::es256());
    let (record, account) = opened(&s, &mut d, ORG, now());
    let asked = s.begin_program(ORG, hash(secret), now()).unwrap();
    let has = account.passkeys(Some(&record)).unwrap();
    let answer = d.signed(&asked);
    let shown = s.finish_program(ORG, &asked.sealed, &answer, account.uid(), &has, now());
    let (account, used) = account.proved(shown.unwrap(), now()).unwrap();
    assert_eq!((used.what(), used.number()), (What::Proved, 0));
    let newest = Some(&record);
    let code = s.code_for(&asked.sealed, &account, newest, &d.id, generation, now());
    (s, record, account, code.unwrap())
}

/// A local user's is over once their generation is another: they were signed out, disabled or reset.
#[test]
fn a_program_s_code_is_of_one_generation() {
    let (s, record, account, code) = shown_by(Some(3), "ours");
    let of = s.redeemed(ORG, &code, "ours", now()).unwrap();
    let told = |generation| {
        let used = account.redeemed(&of, Some(&record), generation, now());
        used.err()
    };
    for other in [Some(2), Some(4), None] {
        assert_eq!(told(other), Some(Refused::Code), "{other:?}");
    }
    assert_eq!(told(Some(3)), None);
}

/// The code of a program holds with its secret alone, at its organization, until its end.
#[test]
fn a_program_s_code_holds_with_its_secret_alone() {
    let (s, _, _, code) = shown_for("ours");
    let held = |org, code: &str, secret: &str, seconds| {
        s.redeemed(org, code, secret, after(seconds)).err()
    };
    let end = LIFETIME.whole_seconds();
    assert_eq!(held(ORG, &code, "ours", end - 1), None);
    assert_eq!(held(ORG, &code, "ours", end), Some(Refused::AskAgain));
    assert_eq!(held(ORG, &code, "theirs", 0), Some(Refused::Code));
    assert_eq!(held(ORG, &code, "", 0), Some(Refused::Code));
    let other = held(Uuid::nil(), &code, "ours", 0);
    assert_eq!(other, Some(Refused::Challenge));
    let elsewhere = site().redeemed(ORG, &code, "ours", now()).err();
    assert_eq!(elsewhere, Some(Refused::AskAgain), "another program");
    // What a passkey is asked with is no code, for this program neither.
    let asked = s.begin_program(ORG, hash("ours"), now()).unwrap();
    let sign_in = s.begin_sign_in(ORG, now()).unwrap();
    for sealed in [asked.sealed, sign_in.sealed] {
        assert_eq!(held(ORG, &sealed, "ours", 0), Some(Refused::Challenge));
    }
}

/// By the account's record alone: nothing else remembers that a code was used. Whatever is done with the
/// account ends it, and what the code's record says of a recovery.
#[test]
fn a_program_s_code_does_once_and_not_after_a_change() {
    let (s, record, account, code) = shown_for("ours");
    let its = || s.redeemed(ORG, &code, "ours", now()).unwrap();
    assert_eq!(its().account(), account.uid(), "whose it is, to be read by");
    let code = Some(&record);
    let (once, used) = account.redeemed(&its(), code, None, after(1)).unwrap();
    assert_eq!((used.what(), used.number()), (What::SignIn, 1));
    let used = |account: &Account, code| account.redeemed(&its(), code, None, now()).err();
    assert_eq!(used(&once, code), Some(Refused::Code), "twice");

    let (_, other) = device(9);
    let mine = account.passkeys(code).unwrap().remove(0);
    let more = account.added(other.clone(), "safe", now()).unwrap().0;
    let gone = more.removed("blue key", now()).unwrap().0;
    let signed_in = account.signed_in(mine, now()).unwrap().0;
    for changed in [more, gone, signed_in] {
        assert_eq!(used(&changed, code), Some(Refused::Code));
    }
    let found = Found::Account(account.clone());
    let newer = CodeRecord::recovery(ORG, code, &found, DAY, now());
    let newer = newer.unwrap().1;
    assert_eq!(used(&account, Some(&newer)), Some(Refused::Blocked));
    assert_eq!(used(&account, None), Some(Refused::Blocked));
    assert_eq!(used(&account, code), None);
}

/// F10. The places of each kind are used in turn, those of the changes apart.
#[test]
fn sign_ins_do_not_wash_a_key_change_away() {
    let (code, mut stored) = Stored::new();
    let (_, key) = device(1);
    stored.enrol(&code, &key).unwrap();
    let mut kept = std::collections::BTreeMap::new();
    let mut sign_in = |stored: &mut Stored| {
        for _ in 0..300 {
            let account = stored.account.take().unwrap();
            let (account, used) = account.signed_in(key.clone(), now()).unwrap();
            stored.account = Some(account);
            kept.insert(used.place(), used.number());
        }
    };
    sign_in(&mut stored);
    let code = stored.recover();
    let account = stored.found();
    let (account, change) = (stored.code)
        .enrolled(&code, &account, key.clone(), "blue key", now())
        .unwrap();
    stored.account = Some(account);
    sign_in(&mut stored);
    assert_eq!(change.place(), ("changes", "001".to_owned()));
    assert_eq!(kept.len(), 256);
    assert_eq!(kept.values().min(), Some(&(600 - 256)));
    let account = serde_json::to_value(stored.account.as_ref().unwrap()).unwrap();
    assert_eq!(
        (&account["sign_ins"], &account["changes"]),
        (&json!(600), &json!(2))
    );
}

/// F11. The same answer can be sent again until its challenge ends: one record for all of them.
#[test]
fn a_counter_that_went_back_is_recorded_once_in_a_while() {
    let (code, mut stored) = Stored::new();
    let (d, key) = device(1);
    stored.enrol(&code, &key).unwrap();
    let account = stored.account.take().unwrap();
    assert!(account.counter_back(b"another", now()).is_none());
    let (account, used) = account.counter_back(&d.id, now()).unwrap();
    assert_eq!(
        (used.what(), used.place().0),
        (What::CounterBack, "signins")
    );
    let end = LIFETIME.whole_seconds();
    assert!(account.counter_back(&d.id, after(end - 1)).is_none());
    assert_eq!(
        account.counter_back(&d.id, after(end)).unwrap().1.number(),
        1
    );
    // Whatever time is stored.
    let mut last = serde_json::to_value(&account).unwrap();
    last["counter_back_time"] = json!("9999-12-31T23:59:59Z");
    let last: Account = serde_json::from_value(last).unwrap();
    assert!(last.counter_back(&d.id, now()).is_none());
    // The passkey stays.
    assert!(account.passkeys(Some(&stored.code)) == Ok(vec![key]));
}

/// Known answers: only ever added.
#[test]
fn the_records_known_answers() {
    const KEY: &str = r#"{"version":1,"credential_id":"AQI","key":{"algorithm":"ES256","x":"YP7UuiVanTHJYet0xjVtaMBJuJI7Yfps5mliLmDyn7Y","y":"eQP-EAi4vJmkGunpVii8ZPLxsgwtfp9Rd6PClNRGIpk"},"counter":4,"backup_eligible":true,"backed_up":false}"#;
    const CODE: &str = r#"{"version":1,"organization":"00000000-0000-0000-0000-00000000000a","account":"00000000-0000-0000-0000-00000000000b","kind":"recovery","code":"0011223344556677","lock":"b477624674bd0de2085b798e85e717ae36be0bb82de4e6c1adc480655701cf76","create_time":"2027-01-15T08:00:00Z","expire_time":"2027-01-16T08:00:00Z"}"#;
    const USE: &str = r#"{"version":1,"number":257,"time":"2027-01-15T08:00:00Z","what":"sign_in","label":"blue key"}"#;
    let account = format!(
        r#"{{"version":1,"organization":"00000000-0000-0000-0000-00000000000a","uid":"00000000-0000-0000-0000-00000000000b","answer":"630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd","passkeys":[{{"label":"blue key","enrol_time":"2027-01-15T08:00:00Z","last_use_time":null,"passkey":{KEY}}}],"sign_ins":257,"changes":1,"counter_back_time":"2027-01-15T08:00:00Z"}}"#
    );
    let code = CodeRecord::decode(ORG, CODE.as_bytes()).unwrap();
    let read = Account::decode(ORG, account.as_bytes()).unwrap();
    let used = Use::decode(USE.as_bytes()).unwrap();
    assert_eq!(code.encode().unwrap(), CODE.as_bytes());
    assert_eq!(read.encode().unwrap(), account.as_bytes());
    assert_eq!(used.encode().unwrap(), USE.as_bytes());
    assert_eq!(used.place(), ("signins", "001".to_owned()));
    let proof = USE.replace("sign_in", "proved");
    let read_proof = Use::decode(proof.as_bytes()).unwrap();
    assert_eq!(read_proof.what(), What::Proved);
    assert_eq!(read_proof.encode().unwrap(), proof.as_bytes());
    assert_eq!(read.passkeys(Some(&code)).unwrap().len(), 1);
}

#[test]
fn a_record_that_does_not_hold_together_is_none() {
    let (code, mut stored) = Stored::new();
    stored.enrol(&code, &device(1).1).unwrap();
    let account = serde_json::to_value(stored.account.as_ref().unwrap()).unwrap();
    let read = |v: &Value| Account::decode(ORG, v.to_string().as_bytes()).is_some();
    let held = |n: usize| -> Vec<Value> {
        let one = |i| {
            let mut one = account["passkeys"][0].clone();
            one["label"] = json!("\"".repeat(MAX_LABEL));
            let id = crate::base64url::encode(vec![i as u8; 1023]);
            one["passkey"]["credential_id"] = json!(id);
            one["passkey"]["key"] =
                json!({"algorithm": "RS256", "n": "q6ur".repeat(85) + "qw", "e": "AQAB"});
            one
        };
        (0..n).map(one).collect()
    };
    let with = |at: &str, to: Value| {
        let mut v = account.clone();
        *v.pointer_mut(at).unwrap() = to;
        read(&v)
    };
    assert!(read(&account));
    assert!(
        with("/passkeys", json!(held(MAX_PASSKEYS))),
        "the largest there is"
    );
    assert!(!with("/passkeys", json!(held(MAX_PASSKEYS + 1))));
    assert!(!with("/passkeys", json!([])));
    assert!(!with("/passkeys", json!([held(1)[0], held(1)[0]])));
    assert!(!with("/version", json!(2)));
    for label in ["", "a\nb", &"a".repeat(MAX_LABEL + 1)] {
        assert!(!with("/passkeys/0/label", json!(label)));
        let (code, stored) = Stored::new();
        let new = (stored.code).enrolled(&code, &Found::Nothing, device(1).1, label, now());
        assert_eq!(new.err(), Some(Refused::Malformed));
    }
}
