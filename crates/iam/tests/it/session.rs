//! A stored session: its format, what is refused of it, and when it ends.

use time::{Duration, OffsetDateTime};
use torngat_api::Name;
use torngat_api::external::ExternalId;
use torngat_api::iam::AccountOwner;
use torngat_api::identity::Groups;
use torngat_iam::{
    Account, ActingFor, Impersonation, MAX_SESSION_LIFE, MAX_SESSION_RECORD_LEN, NewSessionError,
    NotRenewed, Owner, Person, PersonOwner, SERVICE_SESSION_LIFE, SUPER_ADMIN_SESSION_LIFE,
    SessionCount, SessionDamage, SignIn, StoredSession, Subject,
};
use torngat_pki::admin::AdminFingerprint;
use torngat_pki::{Holder, SessionId, SessionToken};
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
        super_admin: false,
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
        renewable: false,
    };
    StoredSession::make(&from, Name::new(client).unwrap(), now)
}

const EIGHT_HOURS: i64 = 8 * 3600;

/// The token of `person` that their provider issued at `iat`, for a session of a program that lasts eight
/// hours.
fn renewable(person: &Person, iat: i64) -> SignIn<'_> {
    SignIn {
        person,
        token_iat: at(iat),
        provider_generation: 3,
        lasts: Some(Duration::seconds(EIGHT_HOURS)),
        renewable: true,
    }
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

/// One that lasts as long as it was told to is the same record: it ends that long after its token's issue,
/// before the token or after it, and never later than a day from it. A token that has ended makes none, nor
/// one that was issued that long ago.
#[test]
fn a_web_session_never_passes_a_day_from_its_token() {
    let person = ann(Groups::Stated(vec!["dev".into()]));
    let make = |lasts, now| make_as(&person, "web", Some(Duration::seconds(lasts)), now);
    let (token, made) = make(8 * 3600 + 5, at(5)).unwrap();
    let value = String::from_utf8(made.encode().unwrap().unwrap()).unwrap();
    // A format: vectors are only ever added.
    let known = with("23T11:00:00Z", "23T18:00:05Z").replace(r#""cli""#, r#""web""#);
    assert_eq!(value.replace(&token.secret_sha256(), SECRET_SHA256), known);
    assert_eq!(decode(&known).unwrap().expire_time(), at(8 * 3600 + 5));
    assert_eq!(made.person().unwrap().until, at(8 * 3600 + 5));

    let day = MAX_SESSION_LIFE.whole_seconds();
    // Also of a provider whose clock is a minute ahead: from its making then.
    let cases = [
        (900, 5, 900),
        (900, -60, 840),
        (day, 0, day),
        (day, 3599, day),
        (2 * day, 5, day),
    ];
    for (lasts, now, end) in cases {
        let (_, session) = make(lasts, at(now)).unwrap();
        assert_eq!(session.expire_time(), at(end), "{lasts} {now}");
    }
    for (lasts, now) in [(day, 3600), (900, 900)] {
        let late = make(lasts, at(now)).unwrap_err();
        assert!(matches!(late, NewSessionError::Ended), "{lasts} {now}");
    }
}

/// The program's session of `ann`, which is renewed, as stored: a format, so what it has here never
/// changes.
fn stored_renewable() -> String {
    with("23T11:00:00Z", "23T18:00:05Z").replace(
        r#""acting_for":null"#,
        r#""acting_for":null,"vouched_until":"2026-12-23T11:00:00Z""#,
    )
}

/// A program's session has two ends: the token's, after which it lets nobody in, and its own.
#[test]
fn the_renewable_session_record_known_answer() {
    let known = stored_renewable();
    let read = decode(&known).unwrap();
    assert_eq!(read.encode().unwrap().unwrap(), known.as_bytes());

    let mut person = ann(Groups::Stated(vec!["dev".into()]));
    let make = |person: &Person, now| {
        let cli = Name::new("cli").unwrap();
        StoredSession::make(&renewable(person, 0), cli, now)
    };
    // What is made is that record, but for its random secret and its end, which counts from the token's issue.
    let (token, made) = make(&person, at(5)).unwrap();
    let value = String::from_utf8(made.encode().unwrap().unwrap()).unwrap();
    let from_issue = known.replace("23T18:00:05Z", "23T18:00:00Z");
    assert_eq!(
        value.replace(&token.secret_sha256(), SECRET_SHA256),
        from_issue
    );

    assert_eq!(
        (read.until(), read.person().unwrap().until),
        (at(3600), at(3600))
    );
    let whole = at(EIGHT_HOURS + 5);
    assert_eq!(
        (read.expire_time(), read.renewable_until()),
        (whole, Some(whole))
    );
    let a_moment = Duration::NANOSECOND;
    assert!(!read.ended(at(3600) - a_moment) && read.ended(at(3600)));
    assert!(!read.is_over(whole - a_moment) && read.is_over(whole));
    // One that nobody renews has one end.
    let own = decode(STORED).unwrap();
    assert_eq!((own.until(), own.renewable_until()), (at(3600), None));
    assert!(own.ended(at(3600)) && own.is_over(at(3600)));

    // A token that lasts longer than the session does not make it longer.
    person.until = at(20 * 3600);
    let end = at(EIGHT_HOURS);
    let (_, made) = make(&person, at(5)).unwrap();
    assert_eq!((made.until(), made.expire_time()), (end, end));
    let late = make(&ann(Groups::NotStated), at(3600)).unwrap_err();
    assert!(matches!(late, NewSessionError::Ended));
    // The same token later makes none that ends later, and none once that end has passed.
    let (_, again) = make(&person, end - a_moment).unwrap();
    assert_eq!(again.expire_time(), end);
    let late = make(&person, end).unwrap_err();
    assert!(matches!(late, NewSessionError::Ended));
    // By a provider whose clock is ahead it is no longer than it should be.
    let (_, ahead) = make(&person, at(-50)).unwrap();
    assert_eq!(ahead.expire_time(), at(EIGHT_HOURS - 50));
}

/// A renewal moves how long the provider vouches, and takes the groups of the new token. The session's
/// end, its secret and all else stay, however often it is renewed.
#[test]
fn a_renewal_moves_no_session_s_end() {
    let session = decode(&stored_renewable()).unwrap();
    let mut person = ann(Groups::Stated(vec!["ops".into()]));
    person.until = at(3500 + 3600);
    // Also once the first token ended.
    for now in [3500, 5000] {
        let renewed = session.renewed(&id(), &renewable(&person, 3500), at(now));
        let value = renewed.unwrap().encode().unwrap().unwrap();
        let known = stored_renewable()
            .replace("23T10:00:00Z", "23T10:58:20Z")
            .replace("23T11:00:00Z", "23T11:58:20Z")
            .replace("dev", "ops");
        assert_eq!(String::from_utf8(value).unwrap(), known, "{now}");
    }
    let mut last = session;
    for hour in 1..8 {
        let iat = hour * 3600 - 60;
        person.until = at(iat + 7200);
        last = last
            .renewed(&id(), &renewable(&person, iat), at(iat))
            .unwrap();
        assert_eq!(last.expire_time(), at(EIGHT_HOURS + 5), "{hour}");
        assert_eq!(
            last.until(),
            at((iat + 7200).min(EIGHT_HOURS + 5)),
            "{hour}"
        );
        assert_eq!(last.create_time(), at(5));
    }
    let over = last.renewed(&id(), &renewable(&person, EIGHT_HOURS), at(EIGHT_HOURS + 5));
    assert_eq!(over, Err(NotRenewed::Ended));
}

/// What renews a session is a token of the same person, under the same settings of the provider, that has
/// not ended and is not older than the last: the groups of before do not come back. The same one again
/// is the same renewal.
#[test]
fn a_session_is_renewed_by_its_own_person_alone() {
    let session = decode(&stored_renewable()).unwrap();
    let person = ann(Groups::NotStated);
    let of = |person: &Person, iat, generation, now| {
        let from = SignIn {
            provider_generation: generation,
            ..renewable(person, iat)
        };
        session.renewed(&id(), &from, at(now))
    };
    assert!(of(&person, 0, 3, 10).is_ok());
    let another = |change: fn(&mut Person)| {
        let mut person = person.clone();
        change(&mut person);
        of(&person, 0, 3, 10)
    };
    let bob = another(|p| p.subject = Subject::new("bob").unwrap());
    assert_eq!(bob, Err(NotRenewed::AnotherPerson));
    let elsewhere = another(|p| p.provider_uid = Uuid::from_u128(8));
    assert_eq!(elsewhere, Err(NotRenewed::AnotherPerson));
    assert_eq!(of(&person, 0, 4, 10), Err(NotRenewed::Ended));
    assert_eq!(of(&person, -1, 3, 10), Err(NotRenewed::OlderToken));
    assert_eq!(of(&person, 0, 3, 3600), Err(NotRenewed::TokenEnded));
    // Of a provider whose clock is ahead, near the end.
    let mut last = person.clone();
    last.until = at(EIGHT_HOURS + 3600);
    let whole = EIGHT_HOURS + 5;
    assert!(of(&last, whole - 1, 3, whole - 10).is_ok());
    for iat in [whole, whole + 40] {
        let refused = of(&last, iat, 3, whole - 10);
        assert_eq!(refused, Err(NotRenewed::Ended), "{iat}");
    }

    let web = decode(STORED).unwrap();
    let switch = switch_at(2, "acme", SWITCH).unwrap();
    let (acme, cli) = (Name::new("acme").unwrap(), Name::new("cli").unwrap());
    let [uid, account] = [1, 7].map(Uuid::from_u128);
    let emergency =
        StoredSession::make_super_admin(&acme, uid, account, "0011223344556677", cli, at(5));
    let (token, emergency) = emergency.unwrap();
    for (other, id) in [(web, &id()), (switch, &id()), (emergency, token.id())] {
        let refused = other.renewed(id, &renewable(&person, 0), at(10));
        assert_eq!(refused, Err(NotRenewed::NotOne));
    }
}

/// A switch ends no later than the provider vouches at the moment it is made: a renewal at home does not
/// move that, and the next switch has the new end. It is renewed by nothing.
#[test]
fn a_switch_ends_when_its_home_would_have_unrenewed() {
    let home = decode(&stored_renewable()).unwrap();
    let make =
        |home: &StoredSession, lasts, now| home.visit(&id(), Uuid::from_u128(2), lasts, at(now));
    let (token, switch) = make(&home, None, 10).unwrap();
    let value = String::from_utf8(switch.encode().unwrap().unwrap()).unwrap();
    assert_eq!(value.replace(&token.secret_sha256(), SECRET_SHA256), SWITCH);
    let ended = make(&home, None, 3600).unwrap_err();
    assert!(matches!(ended, NewSessionError::Ended));

    let mut person = ann(Groups::NotStated);
    person.until = at(7000);
    let renewed = home.renewed(&id(), &renewable(&person, 3400), at(3400));
    let renewed = renewed.unwrap();
    let (_, next) = make(&renewed, None, 3700).unwrap();
    assert_eq!(
        (next.expire_time(), next.renewable_until()),
        (at(7000), None)
    );
    let (_, short) = make(&renewed, Some(Duration::seconds(900)), 3700).unwrap();
    assert_eq!(short.expire_time(), at(4600));
}

/// Bounds of what a store may say of a session that is renewed: a day in all, and what one token can
/// vouch for.
#[test]
fn a_renewable_session_with_impossible_times_is_refused() {
    use SessionDamage::{BadTimes, Unreadable};
    let known = stored_renewable();
    let with = |from: &str, to: &str| {
        assert!(known.contains(from), "{from}");
        decode(&known.replace(from, to))
    };
    let vouched = r#""vouched_until":"2026-12-23T11:00:00Z""#;
    let until = |time: &str| with(vouched, &format!(r#""vouched_until":"2026-12-{time}Z""#));
    assert!(until("23T18:00:05").is_ok());
    assert_eq!(until("23T18:00:06"), Err(BadTimes), "after its end");
    assert_eq!(until("23T10:00:05"), Err(BadTimes), "as it begins");
    assert_eq!(until("23T09:00:00"), Err(BadTimes));
    assert!(with("23T18:00:05Z", "24T10:00:05Z").is_ok());
    assert_eq!(with("23T18:00:05Z", "24T10:00:06Z"), Err(BadTimes));
    // The last renewal's token: no older than a day before the end it gives, and issued before that.
    let issued = r#""token_iat":"2026-12-23T10:00:00Z""#;
    let iat = |time: &str| with(issued, &format!(r#""token_iat":"2026-12-{time}Z""#));
    assert!(iat("22T11:00:00").is_ok() && iat("23T10:59:59").is_ok());
    assert_eq!(iat("22T10:59:59"), Err(BadTimes));
    assert_eq!(iat("23T11:00:00"), Err(BadTimes));
    let null = with(vouched, r#""vouched_until":null"#);
    assert_eq!(null, Err(Unreadable));
    let switch = known.replace(
        vouched,
        &format!(r#"{vouched},"home_session":"{}""#, "05".repeat(16)),
    );
    let switch = switch.replacen(ACME, OTHER, 1);
    assert_eq!(switch_at(2, "acme", &switch), Err(BadTimes));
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

/// The switch of `ann` at `other`, as stored: a format, so what it has here never changes.
const SWITCH: &str = concat!(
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

fn switch_at(at: u128, home: &str, value: &str) -> Result<StoredSession, SessionDamage> {
    let home = Name::new(home).unwrap();
    StoredSession::decode_switch(Uuid::from_u128(at), &home, &id(), value.as_bytes())
}

/// A switch is the person that the session at home is, at another organization, and names that session.
#[test]
fn the_switch_record_known_answer() {
    let read = switch_at(2, "acme", SWITCH).unwrap();
    assert_eq!(read.encode().unwrap().unwrap(), SWITCH.as_bytes());
    assert_eq!(read.home(), Some(id()));

    let home = decode(STORED).unwrap();
    let make = |lasts, now| home.visit(&id(), Uuid::from_u128(2), lasts, now);
    let (token, made) = make(None, at(10)).unwrap();
    assert_eq!(token.id().holder(), id().holder());
    assert_ne!(token.id(), &id());
    let value = String::from_utf8(made.encode().unwrap().unwrap()).unwrap();
    assert_eq!(value.replace(&token.secret_sha256(), SECRET_SHA256), SWITCH);
    assert!(made.person() == home.person() && home.home().is_none());
    // It lasts what it is told to, and never longer than the one at home.
    for (lasts, end) in [(900, 910), (3590, 3600), (86_400, 3600)] {
        let (_, switch) = make(Some(Duration::seconds(lasts)), at(10)).unwrap();
        assert_eq!(switch.expire_time(), at(end), "{lasts}");
    }
    let late = make(None, at(3600)).unwrap_err();
    assert!(matches!(late, NewSessionError::Ended));
}

/// Nobody goes on from a switch to a third organization, nor switches their own; and neither an operator
/// nor the super admin switches.
#[test]
fn a_switch_is_made_of_a_person_s_session_at_home_alone() {
    let switch = switch_at(2, "acme", SWITCH).unwrap();
    let home = decode(STORED).unwrap();
    let operator = decode_at(Owner::Platform, &operator()).unwrap();
    let (acme, web) = (Name::new("acme").unwrap(), Name::new("web").unwrap());
    let [uid, account] = [1, 7].map(Uuid::from_u128);
    let emergency =
        StoredSession::make_super_admin(&acme, uid, account, "0011223344556677", web, at(5));
    let (token, emergency) = emergency.unwrap();
    for (session, id, to) in [
        (&switch, &id(), 3),
        (&switch, &id(), 1),
        (&home, &id(), 1),
        (&operator, &id(), 2),
        (&emergency, token.id(), 2),
    ] {
        let refused = session.visit(id, Uuid::from_u128(to), None, at(10));
        assert!(matches!(refused, Err(NewSessionError::NoVisitor)), "{to}");
    }
}

/// A switch is never read as a session at home, a session at home never as a switch, and a switch only at
/// the organization it is at and below the name of the one its person comes from.
#[test]
fn a_switch_is_read_only_as_one_and_in_its_place() {
    use SessionDamage::{AnotherOwner, BadIdentity, NotEnforced, Unreadable};
    let other = Owner::Organization(Uuid::from_u128(2));
    assert_eq!(decode_at(other, SWITCH), Err(AnotherOwner));
    assert_eq!(decode(SWITCH), Err(AnotherOwner));
    assert_eq!(switch_at(1, "acme", STORED), Err(AnotherOwner));
    assert_eq!(switch_at(3, "acme", SWITCH), Err(AnotherOwner));
    assert_eq!(switch_at(2, "corp", SWITCH), Err(AnotherOwner));

    let with = |from: &str, to: &str| {
        assert!(SWITCH.contains(from), "{from}");
        switch_at(2, "acme", &SWITCH.replace(from, to)).err()
    };
    let home = r#","home_session":"05050505050505050505050505050505""#;
    // Without the session at home nothing would say that it ended.
    assert_eq!(with(home, ""), Some(NotEnforced("principal's owner")));
    assert_eq!(with(home, r#","home_session":null"#), Some(Unreadable));
    assert_eq!(with(home, r#","home_session":"05""#), Some(BadIdentity));
    let nil = Uuid::nil().to_string();
    assert_eq!(with(ACME, &nil), Some(BadIdentity));
    // One that is at home and says it is a switch is neither.
    let own = STORED.replace(
        r#""acting_for":null"#,
        &format!(r#""acting_for":null{home}"#),
    );
    assert_eq!(decode(&own), Err(BadIdentity));
    assert_eq!(switch_at(1, "acme", &own), Err(BadIdentity));
    let platform = format!(r#"{{"kind":"organization","org":"acme","uid":"{ACME}"}}"#);
    let refused = with(&platform, r#"{"kind":"platform"}"#);
    assert_eq!(refused, Some(BadIdentity));
    let shown = format!("{:?}", switch_at(2, "acme", SWITCH).unwrap());
    assert!(!shown.contains("0505") && !shown.contains("ann"));
}

/// The switch of `prog` of `partner` at `acme`, as `app`: a format, so what it has here never changes.
const SERVICE: &str = concat!(
    r#"{"v":1,"secret_sha256":"8c0cc17a04942cc4f8e0fe0b302606d3108860c126428ba2ceeb5f9ed41c2b05","#,
    r#""owner_uid":"00000000-0000-0000-0000-000000000001","principal":{"kind":"service_account","#,
    r#""org":"acme","account":"app","account_uid":"00000000-0000-0000-0000-000000000007"},"#,
    r#""create_time":"2026-12-23T10:00:05Z","expire_time":"2026-12-23T11:00:05Z","client":"cli","#,
    r#""bound_key":"torngatk1-sha256:0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f","#,
    r#""ceiling":"none","acting_for":{"account":"prog","#,
    r#""account_uid":"00000000-0000-0000-0000-000000000008","key":"ci","organization":"partner","#,
    r#""organization_uid":"00000000-0000-0000-0000-000000000002","#,
    r#""reference":"00112233445566778899aabbccddeeff"}}"#
);

fn service() -> Impersonation {
    let name = |s| Name::new(s).unwrap();
    let app = Account {
        owner: AccountOwner::Organization { org: name("acme") },
        owner_uid: Some(Uuid::from_u128(1)),
        name: name("app"),
        uid: Uuid::from_u128(7),
        acting_for: Some(ActingFor {
            organization: name("partner"),
            organization_uid: Uuid::from_u128(2),
            account: name("prog"),
            account_uid: Uuid::from_u128(8),
        }),
    };
    let key = format!("torngatk1-sha256:{}", "0f".repeat(32));
    Impersonation {
        account: app,
        reference: ExternalId::new("00112233445566778899aabbccddeeff").unwrap(),
        key: AdminFingerprint::parse(&key).unwrap(),
        key_name: name("ci"),
    }
}

fn service_at(at: u128, home: &str, value: &str) -> Result<StoredSession, SessionDamage> {
    let id = Holder::service(Uuid::from_u128(8), Uuid::from_u128(7)).session(&"05".repeat(16));
    let home = Name::new(home).unwrap();
    StoredSession::decode_switch(Uuid::from_u128(at), &home, &id.unwrap(), value.as_bytes())
}

/// What an impersonation says is what it was made of; it is no person's, and lasts an hour, or as long as
/// the key when that is less.
#[test]
fn the_impersonation_record_known_answer() {
    let read = service_at(1, "partner", SERVICE).unwrap();
    assert_eq!(read.encode().unwrap().unwrap(), SERVICE.as_bytes());
    assert_eq!(read.service(), Some(service()));

    let make = |ends, now| {
        let cli = Name::new("cli").unwrap();
        StoredSession::make_service(&service(), ends, cli, now)
    };
    let (token, made) = make(at(86_400), at(5)).unwrap();
    let value = String::from_utf8(made.encode().unwrap().unwrap()).unwrap();
    assert_eq!(
        value.replace(&token.secret_sha256(), SECRET_SHA256),
        SERVICE
    );
    assert!(made.person().is_none() && made.home().is_none() && made.answered_code().is_none());
    assert_eq!(made.provider_generation(), 0);
    assert_eq!(SERVICE_SESSION_LIFE, Duration::hours(1));
    let (_, short) = make(at(65), at(5)).unwrap();
    assert_eq!(short.expire_time(), at(65));
    for now in [65, 66] {
        let ended = make(at(65), at(now)).unwrap_err();
        assert!(matches!(ended, NewSessionError::Ended), "{now}");
    }
    let shown = format!("{:?}", service_at(1, "partner", SERVICE).unwrap());
    assert!(!shown.contains("0505") && !shown.contains("prog"));
}

/// None is made where no service of another organization acts, nor for an account that is not an
/// organization's own.
#[test]
fn a_impersonation_is_made_of_two_organizations_alone() {
    let name = |s| Name::new(s).unwrap();
    let make = |change: &dyn Fn(&mut Account)| {
        let mut of = service();
        change(&mut of.account);
        StoredSession::make_service(&of, at(3600), name("cli"), at(5)).err()
    };
    assert!(make(&|_| ()).is_none());
    let nobody = make(&|a| a.acting_for = None);
    assert!(matches!(nobody, Some(NewSessionError::NoVisitor)));
    let of_project = make(&|a| {
        let (org, project) = (name("acme"), name("web"));
        a.owner = AccountOwner::Project { org, project };
    });
    assert!(matches!(of_project, Some(NewSessionError::NoVisitor)));
    let of_platform = make(&|a| {
        a.owner = AccountOwner::Platform {};
        a.owner_uid = None;
    });
    assert!(matches!(of_platform, Some(NewSessionError::NoVisitor)));
    let own = make(&|a| a.acting_for.as_mut().unwrap().organization_uid = Uuid::from_u128(1));
    let bad = NewSessionError::Damage(SessionDamage::BadService);
    assert_eq!(own.map(|e| e.to_string()), Some(bad.to_string()));
    // Nor for a browser: its cookie carries no service.
    let web = StoredSession::make_service(&service(), at(3600), name("web"), at(5)).err();
    assert_eq!(web.map(|e| e.to_string()), Some(bad.to_string()));
}

/// It is read as a switch alone, in its place, and whole: whatever it does not say, or says otherwise than
/// the server writes it, makes it nobody's. What narrows it is still refused.
#[test]
fn a_impersonation_is_read_whole_or_not_at_all() {
    use SessionDamage::{
        AnotherHolder, AnotherOwner, BadIdentity, BadService, BadTimes, NotEnforced, Unreadable,
    };
    let holder = Holder::service(Uuid::from_u128(8), Uuid::from_u128(7));
    let its = holder.session(&"05".repeat(16)).unwrap();
    // Never as the session of anybody at home, in either organization.
    for owner in [1, 2] {
        let owner = Owner::Organization(Uuid::from_u128(owner));
        let read = StoredSession::decode(owner, &its, SERVICE.as_bytes());
        assert_eq!(read, Err(AnotherOwner));
    }
    assert_eq!(service_at(2, "partner", SERVICE), Err(AnotherOwner));
    assert_eq!(service_at(1, "acme", SERVICE), Err(AnotherOwner));
    // Under the holder of another, `ann`.
    assert_eq!(switch_at(1, "partner", SERVICE), Err(AnotherHolder));

    let with = |from: &str, to: &str| {
        assert!(SERVICE.contains(from), "{from}");
        service_at(1, "partner", &SERVICE.replace(from, to)).err()
    };
    let nil = Uuid::nil().to_string();
    let (app, prog) = (
        r#""account_uid":"00000000-0000-0000-0000-000000000007""#,
        r#""account_uid":"00000000-0000-0000-0000-000000000008""#,
    );
    let key = "torngatk1-sha256:0f";
    for (from, to, want) in [
        (key, "torngatk1-sha256:0F", BadService),
        (key, "sha256:0f", BadService),
        (OTHER, ACME, BadService),
        (OTHER, &*nil, BadService),
        (r#""partner""#, r#""acme""#, BadService),
        (
            r#""account":"prog""#,
            r#""account":"prog","until":1"#,
            BadService,
        ),
        (r#""account":"prog","#, "", BadService),
        (r#""key":"ci","#, "", BadService),
        (r#""key":"ci""#, r#""key":"C I""#, BadService),
        (r#""client":"cli""#, r#""client":"web""#, BadService),
        (r#""reference":"00"#, r#""reference":"zz"#, BadService),
        (prog, &app.replace('7', "9"), AnotherHolder),
        (app, &app.replace('7', "9"), AnotherHolder),
        (
            r#""account":"app""#,
            r#""account":"app","key":"ci""#,
            Unreadable,
        ),
        (
            r#""ceiling":"none""#,
            r#""ceiling":"read""#,
            NotEnforced("ceiling"),
        ),
        ("T11:00:05Z", "T11:00:06Z", BadTimes),
        (
            r#"ddeeff"}}"#,
            r#"ddeeff"},"home_session":"05050505050505050505050505050505"}"#,
            BadIdentity,
        ),
        // It is not renewed.
        (
            r#"ddeeff"}}"#,
            r#"ddeeff"},"vouched_until":"2026-12-23T10:30:00Z"}"#,
            BadTimes,
        ),
    ] {
        assert_eq!(with(from, to), Some(want), "{from} {to}");
    }
    // One of the two alone, and all of it as an array.
    let (head, _) = SERVICE.split_once(r#""acting_for""#).unwrap();
    let array =
        format!(r#"["partner","{OTHER}","prog","{ACME}","ci","00112233445566778899aabbccddeeff"]"#);
    for acting_for in ["null", "{}", &array] {
        let value = format!(r#"{head}"acting_for":{acting_for}}}"#);
        assert_eq!(service_at(1, "partner", &value), Err(BadService));
    }
    let bound = format!(r#""torngatk1-sha256:{}""#, "0f".repeat(32));
    assert_eq!(with(&bound, "null"), Some(BadService));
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

/// The super admin's, as stored: a format, so what it has here never changes.
const SUPER_ADMIN: &str = concat!(
    r#"{"v":1,"secret_sha256":"8c0cc17a04942cc4f8e0fe0b302606d3108860c126428ba2ceeb5f9ed41c2b05","#,
    r#""owner_uid":"00000000-0000-0000-0000-000000000001","principal":{"kind":"emergency","#,
    r#""org":"acme","uid":"00000000-0000-0000-0000-000000000001","#,
    r#""account":"00000000-0000-0000-0000-000000000007","code":"0011223344556677","#,
    r#""id":"05050505050505050505050505050505"},"#,
    r#""create_time":"2026-12-23T10:00:05Z","expire_time":"2026-12-23T11:00:05Z","#,
    r#""client":"web","bound_key":null,"ceiling":"none","acting_for":null}"#
);

/// What `value` is under its key.
fn super_admin_at(value: &str) -> Result<StoredSession, SessionDamage> {
    let holder = Holder::super_admin(&Name::new("acme").unwrap());
    let id = holder.session(&"05".repeat(16)).unwrap();
    StoredSession::decode(HOME, &id, value.as_bytes())
}

/// It is the organization's own by the holder in its key, lasts an hour, and gives a person with the
/// mark, whom no provider vouches for.
#[test]
fn the_super_admin_session_known_answer() {
    let acme = Name::new("acme").unwrap();
    let [home, account] = [1, 7].map(Uuid::from_u128);
    let make = |account, code| {
        let client = Name::new("web").unwrap();
        StoredSession::make_super_admin(&acme, home, account, code, client, at(5))
    };
    let code = "0011223344556677";
    let (token, made) = make(account, code).unwrap();
    let decode = |v: &str| StoredSession::decode(HOME, token.id(), v.as_bytes());
    let value = String::from_utf8(made.encode().unwrap().unwrap()).unwrap();
    let value = value.replace(&token.secret_sha256(), SECRET_SHA256);
    assert_eq!(
        value.replace(token.id().id(), &"05".repeat(16)),
        SUPER_ADMIN
    );
    // Another session of the account has the same place, so the id is checked: it is what the log says.
    assert_eq!(
        decode(SUPER_ADMIN).err(),
        Some(SessionDamage::AnotherHolder)
    );
    let known = token
        .encode()
        .replacen(token.id().id(), &"05".repeat(16), 1);
    let token = SessionToken::parse(&known).unwrap();
    let decode = |v: &str| StoredSession::decode(HOME, token.id(), v.as_bytes());
    let read = decode(SUPER_ADMIN).unwrap();
    assert_eq!(read.encode().unwrap().unwrap(), SUPER_ADMIN.as_bytes());

    assert_eq!(read.expire_time() - at(5), SUPER_ADMIN_SESSION_LIFE);
    assert_eq!(read.answered_code(), Some(code));
    // What would let it in as somebody whom a provider vouches for.
    assert_eq!(read.provider_generation(), 0);
    let who = read.person().unwrap();
    assert!(who.super_admin);
    assert_eq!((who.provider_uid, who.until), (account, read.expire_time()));
    let owner = PersonOwner::Organization {
        name: acme.clone(),
        uid: home,
    };
    assert_eq!(who.owner, owner);
    let ann = decode_at(HOME, STORED).unwrap();
    assert!(!ann.person().unwrap().super_admin && ann.answered_code().is_none());

    use SessionDamage::{AnotherHolder, AnotherOwner, BadIdentity, BadTimes, Unreadable};
    let with = |from: &str, to: &str| {
        assert!(SUPER_ADMIN.contains(from), "{from}");
        decode(&SUPER_ADMIN.replace(from, to)).err()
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
    assert_eq!(decode_at(HOME, SUPER_ADMIN), Err(AnotherHolder));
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

/// What an answered sign-in of a browser stores of its binding, in its three steps. A format of its own
/// version in the record: what it has here never changes.
const OFFERED: &str = concat!(
    r#"{"v":1,"kind":"browser","#,
    r#""offer_sha256":"dc4bf80c77473d130fa0de86ba4018fe98bb214005e6a5891d12ba91446f9e81","#,
    r#""offer_until":"2026-12-23T10:01:05Z"}"#
);
const REGISTERED: &str = concat!(
    r#"{"v":1,"kind":"browser","#,
    r#""offer_sha256":"dc4bf80c77473d130fa0de86ba4018fe98bb214005e6a5891d12ba91446f9e81","#,
    r#""offer_until":"2026-12-23T10:01:05Z","#,
    r#""key":"0707070707070707070707070707070707070707070707070707070707070707"#,
    r#"0707070707070707070707070707070707070707070707070707070707070707","#,
    r#""pass_secret":"0909090909090909090909090909090909090909090909090909090909090909"}"#
);
const BOUND: &str = concat!(
    r#"{"v":1,"kind":"browser","#,
    r#""offer_sha256":"dc4bf80c77473d130fa0de86ba4018fe98bb214005e6a5891d12ba91446f9e81","#,
    r#""offer_until":"2026-12-23T10:01:05Z","#,
    r#""key":"0707070707070707070707070707070707070707070707070707070707070707"#,
    r#"0707070707070707070707070707070707070707070707070707070707070707","#,
    r#""pass_secret":"0909090909090909090909090909090909090909090909090909090909090909","#,
    r#""bound_time":"2026-12-23T10:00:07Z"}"#
);

const OFFER_SHA256: &str = "dc4bf80c77473d130fa0de86ba4018fe98bb214005e6a5891d12ba91446f9e81";

/// [`STORED`], of the web interface, bound to `browser`.
fn web(browser: &str) -> String {
    let bound = with(r#""bound_key":null"#, &format!(r#""bound_key":{browser}"#));
    bound.replace(r#""client":"cli""#, r#""client":"web""#)
}

/// At-rest formats: vectors are only ever added.
#[test]
fn the_bound_session_known_answer() {
    for browser in [OFFERED, REGISTERED, BOUND] {
        let session = decode(&web(browser)).unwrap();
        let written = session.encode().unwrap().unwrap();
        assert_eq!(String::from_utf8(written).unwrap(), web(browser));
    }
}

#[test]
fn a_session_passes_through_its_three_states_and_never_back() {
    let (key, secret) = ([7; 64], [9; 32]);
    let text = |s: &StoredSession| String::from_utf8(s.encode().unwrap().unwrap()).unwrap();
    let plain = decode(&web("null")).unwrap();
    assert!(plain.browser().is_none());
    assert!(plain.registered(&id(), &key, &secret).is_none());
    assert!(plain.bound(&id(), at(7)).is_none());

    let offered = plain.offered(&id(), OFFER_SHA256, at(65)).unwrap();
    assert_eq!(text(&offered), web(OFFERED));
    assert!(offered.bound(&id(), at(7)).is_none(), "it has no key");

    let registered = offered.registered(&id(), &key, &secret).unwrap();
    assert_eq!(text(&registered), web(REGISTERED));
    let browser = registered.browser().unwrap();
    assert_eq!(browser.key(), Some(key));
    assert_eq!(browser.pass_secret().as_deref(), Some(&secret));
    assert_eq!(browser.bound_time(), None);
    assert!(registered.registered(&id(), &[8; 64], &secret).is_none());

    let bound = registered.bound(&id(), at(7)).unwrap();
    assert_eq!(text(&bound), web(BOUND));
    assert_eq!(bound.browser().unwrap().bound_time(), Some(at(7)));
    assert!(bound.registered(&id(), &[8; 64], &secret).is_none());
    assert!(bound.bound(&id(), at(8)).is_none());
}

/// Nothing else is taken for a binding, so that a session is never let in as one that is not bound.
#[test]
fn a_binding_that_is_not_whole_is_refused() {
    let key = r#""key":"#;
    let bad = |from: &str, to: &str| {
        assert!(BOUND.contains(from), "{from}");
        BOUND.replace(from, to)
    };
    let array = format!(r#"[1,"browser","{OFFER_SHA256}","2026-12-23T10:01:05Z"]"#);
    for browser in [
        bad(r#""v":1"#, r#""v":2"#),
        bad(r#""v":1,"#, ""),
        bad("browser", "device"),
        bad(OFFER_SHA256, "ab"),
        bad(&OFFER_SHA256[..8], "DC4BF80C"),
        bad(key, r#""another":1,"key":"#),
        bad(&"07".repeat(64), &"07".repeat(63)),
        bad(&"09".repeat(32), "09"),
        bad(&format!(r#"{key}"{}","#, "07".repeat(64)), ""),
        bad(&format!(r#""pass_secret":"{}","#, "09".repeat(32)), ""),
        bad(&format!(r#""{}""#, "09".repeat(32)), "null"),
        bad(r#""2026-12-23T10:00:07Z""#, "null"),
        OFFERED.replace('}', r#","bound_time":"2026-12-23T10:00:07Z"}"#),
        array,
    ] {
        let refused = decode(&web(&browser));
        let why = SessionDamage::NotEnforced("bound_key");
        assert_eq!(refused.err(), Some(why), "{browser}");
    }
}

/// The record `text`, bound to a browser.
fn bind(text: &str) -> String {
    assert!(text.contains(r#""bound_key":null"#));
    text.replace(r#""bound_key":null"#, &format!(r#""bound_key":{BOUND}"#))
}

/// The record `text` as of the web interface.
fn of_a_browser(text: &str) -> String {
    text.replace(r#""client":"cli""#, r#""client":"web""#)
}

/// In the web interface a person's session at an organization is, a guest's, and the super admin's.
/// None of the command line is, nor an operator's or a service's.
#[test]
fn no_other_session_is_bound_to_a_browser() {
    let why = Some(SessionDamage::NotEnforced("bound_key"));
    assert!(decode(&bind(&web("null"))).is_ok());
    assert_eq!(decode(&bind(STORED)).err(), why, "of the command line");
    let program = SUPER_ADMIN.replace(r#""client":"web""#, r#""client":"cli""#);
    for (what, there) in [
        (
            "a switch of the command line",
            switch_at(2, "acme", &bind(SWITCH)),
        ),
        (
            "the account's of the command line",
            super_admin_at(&bind(&program)),
        ),
    ] {
        assert_eq!(there.err(), why, "{what}");
    }
    let operator = decode_at(Owner::Platform, &bind(&of_a_browser(&operator())));
    assert_eq!(operator.err(), why);
    let key =
        r#""torngatk1-sha256:0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f""#;
    assert!(SERVICE.contains(key));
    let service = SERVICE.replace(key, BOUND);
    for service in [of_a_browser(&service), service] {
        let refused = service_at(1, "partner", &service).err();
        assert_eq!(refused, Some(SessionDamage::BadService));
    }
}

/// The binding of a guest's session and of the super admin's, as a person's at home.
#[test]
fn a_switch_and_the_super_admin_session_are_bound_as_any() {
    let switch = switch_at(2, "acme", &bind(&of_a_browser(SWITCH))).unwrap();
    let account = super_admin_at(&bind(SUPER_ADMIN)).unwrap();
    for bound in [switch, account] {
        let browser = bound.browser().unwrap();
        assert_eq!(browser.key(), Some([7; 64]));
        assert_eq!(browser.bound_time(), Some(at(7)));
    }
}

/// A switch has a key of its own: nothing of the session at home's is in it, and it begins as any.
#[test]
fn a_switch_is_not_bound_as_the_session_at_home_is() {
    let home = decode(&web(BOUND)).unwrap();
    let switch = home.visit(&id(), Uuid::from_u128(2), None, at(10));
    let (_, switch) = switch.unwrap();
    assert!(switch.browser().is_none());
    let written = String::from_utf8(switch.encode().unwrap().unwrap()).unwrap();
    assert!(written.contains(r#""bound_key":null"#), "{written}");
}

#[test]
fn a_bound_session_shows_nothing_of_its_binding() {
    let session = decode(&web(BOUND)).unwrap();
    let shown = format!("{session:?} {:?}", session.browser());
    for part in ["0909", "0707", &OFFER_SHA256[..8]] {
        assert!(!shown.contains(part), "{shown}");
    }
}
