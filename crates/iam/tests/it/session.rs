//! A stored session: its format, what is refused of it, and when it ends.

use time::{Duration, OffsetDateTime};
use torngat_api::Name;
use torngat_api::identity::Groups;
use torngat_iam::{
    EMERGENCY_SESSION_LIFE, MAX_SESSION_LIFE, MAX_SESSION_RECORD_LEN, NewSessionError, Owner,
    Person, PersonOwner, SessionCount, SessionDamage, SignIn, StoredSession, Subject,
};
use torngat_pki::{SessionId, SessionToken};
use uuid::Uuid;

const HOLDER: &str = "8affd3fbc3028d0e54b22a9e377e530f8e24ad7461e3917c01a5b7669f633a22";
const SECRET_SHA256: &str = "8c0cc17a04942cc4f8e0fe0b302606d3108860c126428ba2ceeb5f9ed41c2b05";
const ACME: &str = "00000000-0000-0000-0000-000000000001";
const OTHER: &str = "00000000-0000-0000-0000-000000000002";
const CORP: &str = "00000000-0000-0000-0000-000000000007";

/// The session of `ann`, as stored: a format, so what it has here never changes.
const STORED: &str = concat!(
    r#"{"v":1,"secret_sha256":"8c0cc17a04942cc4f8e0fe0b302606d3108860c126428ba2ceeb5f9ed41c2b05","#,
    r#""owner_uid":"00000000-0000-0000-0000-000000000001","principal":{"kind":"user","#,
    r#""owner":{"kind":"organization","org":"acme","uid":"00000000-0000-0000-0000-000000000001"},"#,
    r#""provider":"corp","provider_uid":"00000000-0000-0000-0000-000000000007","#,
    r#""provider_generation":3,"token_iat":"2026-12-23T10:00:00Z","#,
    r#""subject":"ann","groups":["dev"],"groups_are_names":true},"create_time":"2026-12-23T10:00:05Z","#,
    r#""expire_time":"2026-12-23T11:00:00Z","#,
    r#""client":"cli","bound_key":null,"ceiling":"none","acting_for":null}"#
);

fn token(secret: &str) -> SessionToken {
    let id = "05".repeat(16);
    SessionToken::parse(&format!("torngatu1.{HOLDER}.{id}.{}", secret.repeat(32))).unwrap()
}

fn id() -> SessionId {
    token("09").id().clone()
}

const HOME: Owner = Owner::Organization(Uuid::from_u128(1));

fn decode_at(owner: Owner, value: &str) -> Result<StoredSession, SessionDamage> {
    StoredSession::decode(owner, &id(), value.as_bytes())
}

fn decode(value: &str) -> Result<StoredSession, SessionDamage> {
    decode_at(HOME, value)
}

/// [`STORED`] with `from`, which it has, made `to`.
fn with(from: &str, to: &str) -> String {
    assert!(STORED.contains(from), "{from}");
    STORED.replace(from, to)
}

/// An operator's: no `owner_uid`, and a provider of the platform.
fn operator() -> String {
    with(&format!(r#""owner_uid":"{ACME}","#), "").replace(
        &format!(r#"{{"kind":"organization","org":"acme","uid":"{ACME}"}}"#),
        r#"{"kind":"platform"}"#,
    )
}

/// 2026-12-23T10:00:00Z and `seconds`.
fn at(seconds: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_798_020_000 + seconds).unwrap()
}

fn ann(groups: Groups) -> Person {
    Person {
        owner: PersonOwner::Organization {
            name: Name::new("acme").unwrap(),
            uid: Uuid::from_u128(1),
        },
        provider: Name::new("corp").unwrap(),
        provider_uid: Uuid::from_u128(7),
        subject: Subject::new("ann").unwrap(),
        groups,
        groups_are_names: true,
        until: at(3600),
        emergency: false,
    }
}

type Made = Result<(SessionToken, StoredSession), NewSessionError>;

fn make(person: &Person, now: OffsetDateTime) -> Made {
    make_as(person, "cli", None, now)
}

fn make_as(person: &Person, client: &str, lasts: Option<Duration>, now: OffsetDateTime) -> Made {
    let from = SignIn {
        person,
        token_iat: at(0),
        provider_generation: 3,
        lasts,
    };
    StoredSession::make(&from, Name::new(client).unwrap(), now)
}

/// At-rest formats: vectors are only ever added.
#[test]
fn the_session_record_known_answer() {
    let not_stated = with(r#"["dev"]"#, "null");
    let none = with(r#"["dev"]"#, "[]");
    for (owner, known) in [
        (HOME, STORED),
        (HOME, &not_stated),
        (HOME, &none),
        (Owner::Platform, &operator()),
    ] {
        let value = decode_at(owner, known).unwrap().encode().unwrap().unwrap();
        assert_eq!(String::from_utf8(value).unwrap(), known);
    }
    // What is made is that same record, but for its random secret.
    let (token, made) = make(&ann(Groups::Stated(vec!["dev".into()])), at(5)).unwrap();
    let value = made.encode().unwrap().unwrap();
    assert_eq!(StoredSession::decode(HOME, token.id(), &value), Ok(made));
    let value = String::from_utf8(value).unwrap();
    assert_eq!(value.replace(&token.secret_sha256(), SECRET_SHA256), STORED);

    for (count, known) in [
        (4096, r#"{"v":1,"sessions":4096}"#),
        // Above today's limit of an organization: it is still the count.
        (u32::MAX, r#"{"v":1,"sessions":4294967295}"#),
    ] {
        assert_eq!(SessionCount(count).encode().unwrap(), known.as_bytes());
        let read = SessionCount::decode(known.as_bytes());
        assert_eq!(read, Ok(SessionCount(count)));
    }
}

/// The caller of a session is the person who signed in, until its end.
#[test]
fn a_session_gives_back_its_person() {
    for groups in [Groups::NotStated, Groups::Stated(vec!["dev".into()])] {
        let (_, session) = make(&ann(groups.clone()), at(5)).unwrap();
        assert!(session.person() == Some(ann(groups)));
        assert_eq!(session.provider_generation(), 3);
        assert_eq!((session.token_iat(), session.create_time()), (at(0), at(5)));
        assert_eq!(session.client().as_str(), "cli");
    }
    let operator = decode_at(Owner::Platform, &operator()).unwrap();
    let ann = Person {
        owner: PersonOwner::Platform,
        ..ann(Groups::Stated(vec!["dev".into()]))
    };
    assert!(operator.person() == Some(ann.clone()));
    let (token, made) = make(&ann, at(5)).unwrap();
    let value = made.encode().unwrap().unwrap();
    let read = StoredSession::decode(Owner::Platform, token.id(), &value);
    assert_eq!(read, Ok(made));
}

/// It ends when the token did, to the moment, and none is made after that, or for longer than any
/// provider's token lasts.
#[test]
fn a_session_ends_when_its_token_does() {
    let mut person = ann(Groups::NotStated);
    let (_, session) = make(&person, at(3599)).unwrap();
    assert_eq!(session.expire_time(), person.until);
    assert!(!session.ended(at(3600) - Duration::NANOSECOND) && session.ended(at(3600)));
    let late = make(&person, at(3600)).unwrap_err();
    assert!(matches!(late, NewSessionError::Ended));
    person.until = at(0) + MAX_SESSION_LIFE;
    assert!(make(&person, at(5)).is_ok());
    person.until += Duration::SECOND;
    let long = make(&person, at(5)).unwrap_err();
    assert!(matches!(
        long,
        NewSessionError::Damage(SessionDamage::BadTimes)
    ));
}

/// One that lasts as long as it was told to is the same record: it ends then, before its token or after
/// it, and never later than a day from the token's issue. A token that has ended makes none.
#[test]
fn a_web_session_never_passes_a_day_from_its_token() {
    let person = ann(Groups::Stated(vec!["dev".into()]));
    let make = |lasts, now| make_as(&person, "web", Some(Duration::seconds(lasts)), now);
    let (token, made) = make(8 * 3600, at(5)).unwrap();
    let value = String::from_utf8(made.encode().unwrap().unwrap()).unwrap();
    // A format: vectors are only ever added.
    let known = with("23T11:00:00Z", "23T18:00:05Z").replace(r#""cli""#, r#""web""#);
    assert_eq!(value.replace(&token.secret_sha256(), SECRET_SHA256), known);
    assert_eq!(decode(&known).unwrap().expire_time(), at(8 * 3600 + 5));
    assert_eq!(made.person().unwrap().until, at(8 * 3600 + 5));

    let day = MAX_SESSION_LIFE.whole_seconds();
    for (lasts, now, end) in [(900, 5, 905), (day, 0, day), (day, 3599, day)] {
        let (_, session) = make(lasts, at(now)).unwrap();
        assert_eq!(session.expire_time(), at(end), "{lasts} {now}");
    }
    let late = make(day, at(3600)).unwrap_err();
    assert!(matches!(late, NewSessionError::Ended));
}

#[test]
fn a_stored_session_is_proved_by_its_token_alone() {
    let session = decode(STORED).unwrap();
    assert!(token("09").proves(Some(session.secret_sha256())));
    assert!(!token("08").proves(Some(session.secret_sha256())));
}

/// Each of these would give its holder more than it says if it were passed over.
#[test]
fn a_session_with_a_field_that_nothing_enforces_is_refused() {
    let own = format!(r#""org":"acme","uid":"{ACME}""#);
    let guest = format!(r#""org":"other","uid":"{OTHER}""#);
    for (from, to, field) in [
        (r#""bound_key":null"#, r#""bound_key":"ab""#, "bound_key"),
        (r#""bound_key":null"#, r#""bound_key":{}"#, "bound_key"),
        (r#""ceiling":"none""#, r#""ceiling":"read""#, "ceiling"),
        (r#""ceiling":"none""#, r#""ceiling":null"#, "ceiling"),
        (r#""acting_for":null"#, r#""acting_for":{}"#, "acting_for"),
        (&own, &guest, "principal's owner"),
    ] {
        let refused = decode(&with(from, to));
        assert_eq!(refused, Err(SessionDamage::NotEnforced(field)), "{to}");
    }
}

/// The visit of `ann` at `other`, as stored: a format, so what it has here never changes.
const VISIT: &str = concat!(
    r#"{"v":1,"secret_sha256":"8c0cc17a04942cc4f8e0fe0b302606d3108860c126428ba2ceeb5f9ed41c2b05","#,
    r#""owner_uid":"00000000-0000-0000-0000-000000000002","principal":{"kind":"user","#,
    r#""owner":{"kind":"organization","org":"acme","uid":"00000000-0000-0000-0000-000000000001"},"#,
    r#""provider":"corp","provider_uid":"00000000-0000-0000-0000-000000000007","#,
    r#""provider_generation":3,"token_iat":"2026-12-23T10:00:00Z","#,
    r#""subject":"ann","groups":["dev"],"groups_are_names":true},"create_time":"2026-12-23T10:00:10Z","#,
    r#""expire_time":"2026-12-23T11:00:00Z","#,
    r#""client":"cli","bound_key":null,"ceiling":"none","acting_for":null,"#,
    r#""home_session":"05050505050505050505050505050505"}"#
);

fn visit_at(at: u128, home: &str, value: &str) -> Result<StoredSession, SessionDamage> {
    let home = Name::new(home).unwrap();
    StoredSession::decode_visit(Uuid::from_u128(at), &home, &id(), value.as_bytes())
}

/// A visit is the person that the session at home is, at another organization, and names that session.
#[test]
fn the_visit_record_known_answer() {
    let read = visit_at(2, "acme", VISIT).unwrap();
    assert_eq!(read.encode().unwrap().unwrap(), VISIT.as_bytes());
    assert_eq!(read.home(), Some(id()));

    let home = decode(STORED).unwrap();
    let make = |lasts, now| home.visit(&id(), Uuid::from_u128(2), lasts, now);
    let (token, made) = make(None, at(10)).unwrap();
    assert_eq!(token.id().holder(), id().holder());
    assert_ne!(token.id(), &id());
    let value = String::from_utf8(made.encode().unwrap().unwrap()).unwrap();
    assert_eq!(value.replace(&token.secret_sha256(), SECRET_SHA256), VISIT);
    assert!(made.person() == home.person() && home.home().is_none());
    // It lasts what it is told to, and never longer than the one at home.
    for (lasts, end) in [(900, 910), (3590, 3600), (86_400, 3600)] {
        let (_, visit) = make(Some(Duration::seconds(lasts)), at(10)).unwrap();
        assert_eq!(visit.expire_time(), at(end), "{lasts}");
    }
    let late = make(None, at(3600)).unwrap_err();
    assert!(matches!(late, NewSessionError::Ended));
}

/// Nobody goes on from a visit to a third organization, nor visits their own; and neither an operator
/// nor the emergency account visits.
#[test]
fn a_visit_is_made_of_a_person_s_session_at_home_alone() {
    let visit = visit_at(2, "acme", VISIT).unwrap();
    let home = decode(STORED).unwrap();
    let operator = decode_at(Owner::Platform, &operator()).unwrap();
    let (acme, web) = (Name::new("acme").unwrap(), Name::new("web").unwrap());
    let [uid, account] = [1, 7].map(Uuid::from_u128);
    let emergency =
        StoredSession::make_emergency(&acme, uid, account, "0011223344556677", web, at(5));
    let (token, emergency) = emergency.unwrap();
    for (session, id, to) in [
        (&visit, &id(), 3),
        (&visit, &id(), 1),
        (&home, &id(), 1),
        (&operator, &id(), 2),
        (&emergency, token.id(), 2),
    ] {
        let refused = session.visit(id, Uuid::from_u128(to), None, at(10));
        assert!(matches!(refused, Err(NewSessionError::NoVisitor)), "{to}");
    }
}

/// A visit is never read as a session at home, a session at home never as a visit, and a visit only at
/// the organization it is at and below the name of the one its person comes from.
#[test]
fn a_visit_is_read_only_as_one_and_in_its_place() {
    use SessionDamage::{AnotherOwner, BadIdentity, NotEnforced, Unreadable};
    let other = Owner::Organization(Uuid::from_u128(2));
    assert_eq!(decode_at(other, VISIT), Err(AnotherOwner));
    assert_eq!(decode(VISIT), Err(AnotherOwner));
    assert_eq!(visit_at(1, "acme", STORED), Err(AnotherOwner));
    assert_eq!(visit_at(3, "acme", VISIT), Err(AnotherOwner));
    assert_eq!(visit_at(2, "corp", VISIT), Err(AnotherOwner));

    let with = |from: &str, to: &str| {
        assert!(VISIT.contains(from), "{from}");
        visit_at(2, "acme", &VISIT.replace(from, to)).err()
    };
    let home = r#","home_session":"05050505050505050505050505050505""#;
    // Without the session at home nothing would say that it ended.
    assert_eq!(with(home, ""), Some(NotEnforced("principal's owner")));
    assert_eq!(with(home, r#","home_session":null"#), Some(Unreadable));
    assert_eq!(with(home, r#","home_session":"05""#), Some(BadIdentity));
    let nil = Uuid::nil().to_string();
    assert_eq!(with(ACME, &nil), Some(BadIdentity));
    // One that is at home and says it is a visit is neither.
    let own = STORED.replace(
        r#""acting_for":null"#,
        &format!(r#""acting_for":null{home}"#),
    );
    assert_eq!(decode(&own), Err(BadIdentity));
    assert_eq!(visit_at(1, "acme", &own), Err(BadIdentity));
    let platform = format!(r#"{{"kind":"organization","org":"acme","uid":"{ACME}"}}"#);
    let refused = with(&platform, r#"{"kind":"platform"}"#);
    assert_eq!(refused, Some(BadIdentity));
    let shown = format!("{:?}", visit_at(2, "acme", VISIT).unwrap());
    assert!(!shown.contains("0505") && !shown.contains("ann"));
}

/// A session is nobody's at another organization, at one made again under the name, and across to
/// the platform and back.
#[test]
fn a_session_is_read_only_for_its_own_owner() {
    let another = Owner::Organization(Uuid::from_u128(2));
    let operator = operator();
    for (owner, value) in [
        (another, STORED),
        (Owner::Platform, STORED),
        (HOME, &operator),
    ] {
        let refused = decode_at(owner, value);
        assert_eq!(refused, Err(SessionDamage::AnotherOwner), "{owner:?}");
    }
}

/// V21: one that is damaged or of a later version gives nothing, and the line for the log has
/// nothing of it.
#[test]
fn a_damaged_session_is_nobody_s_and_is_told_without_its_content() {
    use SessionDamage::{AnotherHolder, AnotherOwner, BadIdentity, BadTimes, TooLong, Unreadable};
    let nil = Uuid::nil().to_string();
    let null_owner = operator().replace(r#""v":1"#, r#""v":1,"owner_uid":null"#);
    let generation = r#""provider_generation":3"#;
    let issued = r#""token_iat":"2026-12-23T10:00:00Z""#;
    // As far ahead as a provider's clock can be.
    assert!(decode(&with(issued, r#""token_iat":"2026-12-23T10:01:05Z""#)).is_ok());
    let none = Owner::Organization(Uuid::nil());
    assert_eq!(decode_at(none, &with(ACME, &nil)), Err(BadIdentity));
    for (value, why) in [
        (String::new(), Unreadable),
        ("null".into(), Unreadable),
        (format!("[{STORED}]"), Unreadable),
        (STORED[..STORED.len() - 1].to_owned(), Unreadable),
        (with(r#""v":1"#, r#""v":2"#), Unreadable),
        (with(r#""v":1,"#, ""), Unreadable),
        (with(r#""v":1"#, r#""v":1,"more":1"#), Unreadable),
        (with(r#""org":"acme""#, r#""org":"acme","x":1"#), Unreadable),
        (with(r#""kind":"user""#, r#""kind":"robot""#), Unreadable),
        (
            with(r#""kind":"user""#, r#""kind":"user","x":1"#),
            Unreadable,
        ),
        (
            operator().replace(r#""platform""#, r#""platform","x":1"#),
            Unreadable,
        ),
        (with(r#""client":"cli""#, r#""client":"C L I""#), Unreadable),
        // What says nothing is never read as "none".
        (with(&format!("{generation},"), ""), Unreadable),
        (with(r#""groups":["dev"],"#, ""), Unreadable),
        (with(r#""bound_key":null,"#, ""), Unreadable),
        (with(r#""ceiling":"none","#, ""), Unreadable),
        (with(r#","acting_for":null"#, ""), Unreadable),
        (null_owner, Unreadable),
        (with("dev", &"a".repeat(MAX_SESSION_RECORD_LEN)), TooLong),
        (with(generation, r#""provider_generation":0"#), BadIdentity),
        (with(ACME, &nil), AnotherOwner),
        (with(CORP, &nil), BadIdentity),
        (with(SECRET_SHA256, &SECRET_SHA256[1..]), BadIdentity),
        (with(r#""ann""#, r#""a\nb""#), BadIdentity),
        (with(r#""ann""#, r#""bob""#), AnotherHolder),
        (with("23T11:00:00Z", "24T10:00:01Z"), BadTimes),
        (with("T11:00:00Z", "T10:00:05Z"), BadTimes),
        (
            with(issued, r#""token_iat":"2030-12-23T10:00:00Z""#),
            BadTimes,
        ),
        (
            with(issued, r#""token_iat":"2026-12-23T10:01:06Z""#),
            BadTimes,
        ),
    ] {
        let refused = decode(&value).unwrap_err();
        assert_eq!(refused, why, "{value}");
        let line = refused.to_string();
        for content in ["ann", "bob", "acme", "dev", "robot", &SECRET_SHA256[1..]] {
            assert!(!line.contains(content), "{line}");
        }
    }
    let shown = format!("{:?}", decode(STORED).unwrap());
    for content in ["ann", "dev", SECRET_SHA256] {
        assert!(!shown.contains(content), "{shown}");
    }
}

/// The emergency account's, as stored: a format, so what it has here never changes.
const EMERGENCY: &str = concat!(
    r#"{"v":1,"secret_sha256":"8c0cc17a04942cc4f8e0fe0b302606d3108860c126428ba2ceeb5f9ed41c2b05","#,
    r#""owner_uid":"00000000-0000-0000-0000-000000000001","principal":{"kind":"emergency","#,
    r#""org":"acme","uid":"00000000-0000-0000-0000-000000000001","#,
    r#""account":"00000000-0000-0000-0000-000000000007","code":"0011223344556677","#,
    r#""id":"05050505050505050505050505050505"},"#,
    r#""create_time":"2026-12-23T10:00:05Z","expire_time":"2026-12-23T11:00:05Z","#,
    r#""client":"web","bound_key":null,"ceiling":"none","acting_for":null}"#
);

/// It is the organization's own by the holder in its key, lasts an hour, and gives a person with the
/// mark, whom no provider vouches for.
#[test]
fn the_emergency_session_known_answer() {
    let acme = Name::new("acme").unwrap();
    let [home, account] = [1, 7].map(Uuid::from_u128);
    let make = |account, code| {
        let client = Name::new("web").unwrap();
        StoredSession::make_emergency(&acme, home, account, code, client, at(5))
    };
    let code = "0011223344556677";
    let (token, made) = make(account, code).unwrap();
    let decode = |v: &str| StoredSession::decode(HOME, token.id(), v.as_bytes());
    let value = String::from_utf8(made.encode().unwrap().unwrap()).unwrap();
    let value = value.replace(&token.secret_sha256(), SECRET_SHA256);
    assert_eq!(value.replace(token.id().id(), &"05".repeat(16)), EMERGENCY);
    // Another session of the account has the same place, so the id is checked: it is what the log says.
    assert_eq!(decode(EMERGENCY).err(), Some(SessionDamage::AnotherHolder));
    let known = token
        .encode()
        .replacen(token.id().id(), &"05".repeat(16), 1);
    let token = SessionToken::parse(&known).unwrap();
    let decode = |v: &str| StoredSession::decode(HOME, token.id(), v.as_bytes());
    let read = decode(EMERGENCY).unwrap();
    assert_eq!(read.encode().unwrap().unwrap(), EMERGENCY.as_bytes());

    assert_eq!(read.expire_time() - at(5), EMERGENCY_SESSION_LIFE);
    assert_eq!(read.answered_code(), Some(code));
    // What would let it in as somebody whom a provider vouches for.
    assert_eq!(read.provider_generation(), 0);
    let who = read.person().unwrap();
    assert!(who.emergency);
    assert_eq!((who.provider_uid, who.until), (account, read.expire_time()));
    let owner = PersonOwner::Organization {
        name: acme.clone(),
        uid: home,
    };
    assert_eq!(who.owner, owner);
    let ann = decode_at(HOME, STORED).unwrap();
    assert!(!ann.person().unwrap().emergency && ann.answered_code().is_none());

    use SessionDamage::{AnotherHolder, AnotherOwner, BadIdentity, BadTimes, Unreadable};
    let with = |from: &str, to: &str| {
        assert!(EMERGENCY.contains(from), "{from}");
        decode(&EMERGENCY.replace(from, to)).err()
    };
    let nil = Uuid::nil().to_string();
    assert_eq!(with(CORP, &nil), Some(BadIdentity));
    assert_eq!(with(code, "00"), Some(BadIdentity));
    assert_eq!(with(ACME, OTHER), Some(AnotherOwner));
    assert_eq!(
        with(r#""org":"acme""#, r#""org":"other""#),
        Some(AnotherHolder)
    );
    assert_eq!(with("T11:00:05Z", "T11:00:06Z"), Some(BadTimes));
    assert_eq!(with(r#""code""#, r#""x":1,"code""#), Some(Unreadable));
    // Under a person's key, or a person's under its key.
    assert_eq!(decode_at(HOME, EMERGENCY), Err(AnotherHolder));
    assert_eq!(decode(STORED), Err(AnotherHolder));
    assert!(make(Uuid::nil(), code).is_err() && make(account, "").is_err());
}

/// A session is written up to the length it is read at; the groups of the longest token fit.
#[test]
fn a_session_is_written_only_as_long_as_it_is_read() {
    let session = |len| {
        let person = ann(Groups::Stated(vec!["g".repeat(len)]));
        let (token, session) = make(&person, at(5)).unwrap();
        let value = session.encode().unwrap()?;
        assert_eq!(StoredSession::decode(HOME, token.id(), &value), Ok(session));
        Some(value.len())
    };
    assert!(session(16 << 10).is_some());
    let room = MAX_SESSION_RECORD_LEN - session(0).unwrap();
    assert_eq!(session(room), Some(MAX_SESSION_RECORD_LEN));
    assert_eq!(session(room + 1), None);
}

/// V26, as far as the type goes: a damaged count is not a small one.
#[test]
fn a_damaged_session_count_is_not_read() {
    for value in [
        "",
        "[1,2]",
        r#"{"v":2,"sessions":2}"#,
        r#"{"sessions":2}"#,
        r#"{"v":1}"#,
        r#"{"v":1,"sessions":-1}"#,
        r#"{"v":1,"sessions":4294967296}"#,
        r#"{"v":1,"live":2}"#,
    ] {
        let read = SessionCount::decode(value.as_bytes());
        assert_eq!(read, Err(SessionDamage::Unreadable), "{value}");
    }
}
