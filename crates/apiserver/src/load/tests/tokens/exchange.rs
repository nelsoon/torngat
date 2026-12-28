//! The exchange of a provider's token for a session (`crate::auth::exchange`).

use tokio::sync::Semaphore;
use torngat_api::iam::ACCOUNT_KEY_ROLE;
use torngat_api::session::ORGANIZATION_SESSIONS_FULL;
use torngat_api::tenancy::{State as Life, StateKey};
use torngat_iam::{PersonOwner, SessionCount, StoredSession, Subject};
use torngat_members::leader::{Current, Leader};
use torngat_pki::{SessionId, SessionToken};
use torngat_store::{Leadership, NodeId, Prefix, Transaction, Versioned};

use super::*;
use crate::auth::exchange::{
    ARRIVING, ARRIVING_IN_ORGANIZATION, AT_ONCE, AT_ONCE_IN_ORGANIZATION, KEPT_FOR_ROLES,
    MAX_SESSIONS, MAX_SESSIONS_PER_PERSON, Places,
};
use crate::body_time::{BODY_TIME, SIGN_IN_BODY_TIME};

pub(super) const COUNT_KEY: &str = "iam/orgs/acme/sessioncount";

impl SignedIn {
    /// The token of a new session of `subject`, who has one place each time.
    async fn session(&self, subject: &str) -> SessionToken {
        SessionToken::parse(&self.signed(subject).await).unwrap()
    }

    /// The sessions stored for `acme`, by key.
    pub(super) async fn rows(&self) -> Vec<(Key, Versioned)> {
        let all = Prefix::new("iam", ["orgs", "acme", "sessions"]).unwrap();
        let (rows, _) = self.e.store.read_prefixes(&[all]).await.unwrap();
        rows
    }

    async fn count(&self) -> Option<u32> {
        let v = self.e.store.get(&at(COUNT_KEY)).await.unwrap()?;
        Some(SessionCount::decode(&v.value).unwrap().0)
    }

    /// The count says how many there are: how many.
    pub(super) async fn exact(&self) -> usize {
        let rows = self.rows().await.len();
        assert_eq!(self.count().await, Some(rows as u32));
        rows
    }

    async fn set_count(&self, count: u32) {
        let value = SessionCount(count).encode().unwrap();
        self.e.put_raw(COUNT_KEY, value).await;
    }

    async fn store_rows(&self, rows: Vec<(String, Vec<u8>)>) {
        for some in rows.chunks(16) {
            let some = some.iter().map(|(key, value)| Operation::Put {
                key: at(key),
                value: value.clone(),
            });
            let txn = Transaction::new(Vec::new(), some.collect());
            self.e.store.transact(txn).await.unwrap();
        }
    }

    /// A session of `subject` made `ago` that lasts for `lasts`, as stored.
    fn made(&self, subject: &str, ago: Duration, lasts: Duration) -> (String, Vec<u8>) {
        let (token, value) = self.made_with_token(subject, ago, lasts);
        (key_of(token.id()), value)
    }

    /// The same, with its token in place of its key.
    pub(super) fn made_with_token(
        &self,
        subject: &str,
        ago: Duration,
        lasts: Duration,
    ) -> (SessionToken, Vec<u8>) {
        let from = now() - ago;
        let person = torngat_iam::Person {
            owner: PersonOwner::Organization {
                name: acme(),
                uid: self.e.acme,
            },
            provider: Name::new("idp").unwrap(),
            provider_uid: IDP,
            subject: Subject::new(subject).unwrap(),
            groups: torngat_api::identity::Groups::NotStated,
            groups_are_names: true,
            until: from + lasts,
            emergency: false,
        };
        let sign_in = torngat_iam::SignIn {
            person: &person,
            token_iat: from,
            provider_generation: 1,
            lasts: None,
            renewable: false,
        };
        let client = Name::new("cli").unwrap();
        let (token, session) = StoredSession::make(&sign_in, client, from).unwrap();
        (token, session.encode().unwrap().unwrap())
    }
}

fn key_of(id: &SessionId) -> String {
    let org = acme();
    let (keyspace, path) = torngat_iam::session_path(&org, id);
    format!("{keyspace}/{}", path.join("/"))
}

/// The keys of a value, each with those below it.
fn fields(v: &Value) -> Vec<String> {
    let of = v.as_object().into_iter().flatten();
    of.flat_map(|(name, v)| {
        let below = fields(v).into_iter().map(move |b| format!("{name}.{b}"));
        std::iter::once(name.clone()).chain(below)
    })
    .collect()
}

/// N2, N4: a person whom a provider vouches for gets a session with no role at all: its secret is told
/// once, the hash alone is stored, and it lets them in until the token ends, and can be renewed for eight
/// hours.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_provider_token_is_exchanged_for_a_session() {
    let s = SignedIn::new().await;
    let ann = s.token("ann");
    let (status, head, v) = s.exchange(&ann).await;
    assert_eq!(status, 201, "{v}");
    assert_eq!(head["cache-control"], "no-store");
    let mut told = fields(&v);
    told.sort();
    let want = [
        "session",
        "session.client",
        "session.create_time",
        "session.expire_time",
        "session.expires_in",
        "session.id",
        "session.renewable_for",
        "session.renewable_until",
        "token",
        "who",
        "who.groups",
        "who.groups_are_names",
        "who.kind",
        "who.organization",
        "who.provider",
        "who.provider_uid",
        "who.subject",
        "who.until",
    ];
    assert_eq!(told, want);
    assert_eq!(
        (&v["who"]["subject"], &v["who"]["kind"]),
        (&json!("ann"), &json!("user"))
    );
    assert_eq!(v["session"]["client"], "cli");

    let text = v["token"].as_str().unwrap();
    let token = SessionToken::parse(text).unwrap();
    let rows = s.rows().await;
    assert_eq!(rows.len(), 1);
    let (key, stored) = &rows[0];
    assert_eq!(key.as_str(), key_of(token.id()));
    assert_eq!(v["session"]["id"], token.id().id());
    let owner = torngat_iam::Owner::Organization(s.e.acme);
    let session = StoredSession::decode(owner, token.id(), &stored.value).unwrap();
    assert!(token.proves(Some(session.secret_sha256())));
    let secret = text.rsplit('.').next().unwrap();
    let value = std::str::from_utf8(&stored.value).unwrap();
    assert!(!value.contains(secret) && !value.contains(&ann));
    assert!(!value.contains(SECRET) && !value.contains(NONCE));
    // Ten minutes from the token's own beginning.
    let left = v["session"]["expires_in"].as_u64().unwrap();
    assert!((590..=600).contains(&left), "{left}");
    let lasts = session.until() - session.token_iat();
    assert_eq!(lasts, time::Duration::seconds(600));
    let whole = session.expire_time() - session.token_iat();
    assert_eq!(whole, time::Duration::hours(8));
    let left = v["session"]["renewable_for"].as_u64().unwrap();
    assert!((28_790..=28_800).contains(&left), "{left}");
    assert_eq!(session.provider_generation(), 1);
    assert_eq!(s.exact().await, 1);
    // The token says that it is good for days: the provider's record, that it is for an hour.
    let now = now().unix_timestamp();
    let (status, _, v) = s
        .exchange(&s.token_with(json!({"exp": now + 300_000})))
        .await;
    assert_eq!(status, 201);
    let left = v["session"]["expires_in"].as_u64().unwrap();
    assert!(left <= 3600, "{left}");
    s.end().await;
}

/// A freeze of their organization keeps nobody from signing in, however far it goes: they get a session,
/// which reads, and changes nothing until the freeze is lifted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frozen_customer_signs_in() {
    let s = SignedIn::with_network().await;
    for level in LEVELS {
        let freeze = s.e.freeze_to(&org(), level).await;
        let ann = s.signed("ann").await;
        let was = s.e.values().await;
        assert_eq!(s.get(NETWORK, &ann).await.0, 200, "{level}");
        let (status, v) = s.change_network(&ann).await;
        assert_eq!((status, reason(&v)), (403, &json!("FROZEN")), "{level}");
        assert_eq!(s.e.values().await, was, "{level}");
        s.e.lift(&freeze).await;
        assert_eq!(s.change_network(&ann).await.0, 200, "{level}");
    }
    s.end().await;
}

/// Only a provider's token makes a session: not another session, nor nothing, nor a request that asks
/// for something else; and a key is told that it needs none. Nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_makes_no_session() {
    let s = SignedIn::new().await;
    let session = s.session("ann").await;
    let mut without = exchange("");
    without.headers_mut().remove(header::AUTHORIZATION);
    let (status, _, nothing) = s.send(without).await;
    assert_eq!(status, 401);
    let (status, _, v) = s.exchange(&session.encode()).await;
    assert_eq!((status.as_u16(), v), (401, nothing));
    let mut by_key = exchange("");
    by_key.extensions_mut().insert(testing::admin());
    let (status, _, v) = s.send(by_key).await;
    assert_eq!(status, 400, "{v}");
    let said = v["error"]["message"].as_str().unwrap();
    assert!(said.contains("needs no session"), "{said}");
    for asked in [
        json!({}),
        json!({"grant": "account_key", "client": "cli"}),
        json!({"grant": "account_key", "client": "cli", "secret": SECRET}),
        json!({"grant": "provider_token", "client": "cli", "secret": SECRET, "home": "acme"}),
        json!({"grant": "provider_token", "client": "not a name", "secret": SECRET}),
    ] {
        let told = s
            .send(request("POST", SESSIONS, &s.token("ann"), asked))
            .await;
        assert_eq!(told.0, 400, "{}", told.2);
    }
    // Its body is strict as every create's is, and what was sent is not repeated.
    let known = format!(r#""grant": "provider_token", "client": "cli", "secret": "{SECRET}""#);
    for more in ["uid", "etag", "metadata", "status", "client", "s3cret"] {
        let mut asked = exchange(&s.token("ann"));
        *asked.body_mut() = format!(r#"{{{known}, "{more}": "s3cret"}}"#).into();
        let (status, _, v) = s.send(asked).await;
        assert_eq!(status, 400, "{more}: {v}");
        assert!(!v.to_string().contains("s3cret"), "{v}");
    }
    assert_eq!(s.exact().await, 1);
    // What they all have in common is right by itself.
    let mut asked = exchange(&s.token("ann"));
    *asked.body_mut() = format!("{{{known}}}").into();
    let (status, _, v) = s.send(asked).await;
    assert_eq!(status, 201, "{v}");
    assert_eq!(s.exact().await, 2);
    s.end().await;
}

/// N4: the gate takes a token for a minute after its end, and the exchange does not: the session would
/// be over when it is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_in_its_leeway_makes_no_session() {
    let s = SignedIn::new().await;
    let ends = now().unix_timestamp() - 5;
    let late = s.token_with(json!({"iat": ends - 60, "exp": ends}));
    let presented = SignIn::new(s.keys.clone()).presented(taken(&late), acme());
    let still = presented.check(&s.e.st.seam, false).await;
    assert!(still.is_ok(), "it is in its leeway: {still:?}");
    let (status, _, v) = s.exchange(&late).await;
    assert_eq!(
        (status.as_u16(), reason(&v)),
        (401, &json!("TOKEN_EXPIRED"))
    );
    assert!(s.rows().await.is_empty());
    s.end().await;
}

/// N7: a person has at most eight sessions: one more ends the oldest, and those that ended go first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_ninth_session_ends_the_oldest() {
    let s = SignedIn::new().await;
    assert_eq!(MAX_SESSIONS_PER_PERSON, 8);
    let other = s.session("bob").await;
    let mut made = Vec::new();
    for _ in 0..8 {
        made.push(key_of(s.session("ann").await.id()));
    }
    assert_eq!(s.exact().await, 9);
    let ninth = key_of(s.session("ann").await.id());
    assert_eq!(s.exact().await, 9);
    let there: Vec<String> = s
        .rows()
        .await
        .iter()
        .map(|(k, _)| k.as_str().into())
        .collect();
    assert!(!there.contains(&made[0]), "the oldest is ended");
    let mut kept = made[1..].iter().chain([&ninth]);
    assert!(kept.all(|k| there.contains(k)) && there.contains(&key_of(other.id())));
    s.end().await;
}

/// V1: a session that nobody holds, as its answer was lost, is counted until a later exchange removes it:
/// of the same person each that ended, of others at most five of those in the part looked at. One
/// that has not ended stays, and one that cannot be read is nobody's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_session_is_removed_by_a_later_exchange() {
    let s = SignedIn::new().await;
    let live = s.session("bob").await;
    let (long_ago, lasted) = (Duration::from_secs(3600), Duration::from_secs(600));
    let lost: Vec<_> = (0..3).map(|_| s.made("ann", long_ago, lasted)).collect();
    s.store_rows(lost.clone()).await;
    s.set_count(4).await;
    s.session("ann").await;
    assert_eq!(s.exact().await, 2, "bob's, and ann's new one");

    // Seven in each of the 256 parts, whichever is looked at.
    let of = |part: u8, n: u8| {
        let key = format!("iam/orgs/acme/sessions/{part:02x}/{:062x}/{n:032x}", 0);
        (key, b"{}".to_vec())
    };
    let all = (0..=255).flat_map(|part| (0..7).map(move |n| of(part, n)));
    s.store_rows(all.collect()).await;
    s.set_count(2 + 7 * 256).await;
    s.session("ann").await;
    assert_eq!(s.exact().await, 3 + 7 * 256 - 5);
    s.session("ann").await;
    let there = s.rows().await;
    assert!(there.iter().any(|(k, _)| k.as_str() == key_of(live.id())));
    s.exact().await;
    s.end().await;
}

/// N7: past 3,840 sessions only people with a role on the organization itself get one: a role on a
/// project of it is none, and nobody's place is kept once all are taken. Waiting does not help, and the
/// answer says what does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strangers_cannot_fill_the_administrators_places() {
    let s = SignedIn::new().await;
    assert_eq!((MAX_SESSIONS, KEPT_FOR_ROLES), (4096, 256));
    s.e.grant(&web(), "admin", "ann").await;
    s.e.grant(&org(), "viewer", "eve").await;
    let full = async |who: &str| {
        let (status, head, v) = s.exchange(&s.token(who)).await;
        assert_eq!(status, 429, "{who}: {v}");
        assert_eq!(reason(&v), ORGANIZATION_SESSIONS_FULL);
        assert!(head.get("retry-after").is_none());
        let said = v["error"]["message"].as_str().unwrap();
        assert!(said.contains("sign out elsewhere, or ask its administrator"));
    };
    s.set_count(3839).await;
    s.session("stranger").await;
    assert_eq!(s.count().await, Some(3840));
    for nobody in ["stranger", "ann"] {
        full(nobody).await;
    }
    s.session("eve").await;
    assert_eq!(s.count().await, Some(3841));
    s.set_count(4095).await;
    s.session("eve").await;
    full("eve").await;
    assert_eq!(s.count().await, Some(4096));
    s.end().await;
}

/// N7: a role that the organization made for itself keeps a place as a predefined one does, when it
/// reads the organization.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_organization_s_own_role_keeps_a_place_too() {
    let s = SignedIn::new().await;
    s.e.role("reader", 1, &["tenancy.organizations.get"]).await;
    s.e.role("nets", 2, &["network.networks.list"]).await;
    s.e.give_own(ACME, "reader", "bob").await;
    s.e.give_own(ACME, "nets", "cora").await;
    s.set_count(3840).await;
    let (status, _, v) = s.exchange(&s.token("cora")).await;
    assert_eq!(status, 429, "{v}");
    s.session("bob").await;
    assert_eq!(s.count().await, Some(3841));
    s.end().await;
}

/// N7: a deny rule takes no kept place from who has a role, though it takes the reading that shows the
/// role; and one that cannot be read does not keep out the administrator who deletes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deny_rule_takes_no_kept_place() {
    let s = SignedIn::new().await;
    s.e.grant(&org(), "admin", "ada").await;
    s.set_count(3840).await;
    let mut rule = s.e.rule_on(&org(), "reads").await;
    rule["spec"]["principals"] = json!([{"kind": "users"}]);
    rule["spec"]["permissions"] = json!(["tenancy.organizations.get"]);
    s.e.put_rule("reads", rule.to_string().into_bytes()).await;
    s.session("ada").await;
    s.e.put_rule("damaged", b"x".to_vec()).await;
    s.session("ada").await;
    assert_eq!(s.exchange(&s.token("bob")).await.0, 429);
    assert_eq!(s.count().await, Some(3842));
    s.end().await;
}

/// Sessions that ended and fill the organization leave although nobody gets in with the exchange that
/// finds them: somebody without a role on it is told to come again while they go, and then gets in. A
/// session that still lets somebody in is not among them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ended_sessions_do_not_keep_an_organization_full() {
    let s = SignedIn::new().await;
    let (long_ago, lasted) = (Duration::from_secs(3600), Duration::from_secs(600));
    // Fifteen in each of the 256 parts, so that each try finds five, and sixty more.
    let (mut parts, mut ended) = (std::collections::HashMap::new(), Vec::new());
    for n in 0.. {
        let one = s.made(&format!("p{n}"), long_ago, lasted);
        let part = one.0.split('/').nth(4).unwrap().to_owned();
        let there: &mut usize = parts.entry(part).or_default();
        if *there < 15 || ended.len() >= 256 * 15 {
            *there += 1;
            ended.push(one);
        }
        if ended.len() == 3900 {
            break;
        }
    }
    let live: Vec<_> = (0..7)
        .map(|_| s.made("ann", Duration::ZERO, lasted))
        .collect();
    ended.extend(live.clone());
    s.store_rows(ended).await;
    s.set_count(3907).await;
    let ann = s.token("ann");
    let (status, head, v) = s.exchange(&ann).await;
    assert_eq!(
        (status.as_u16(), &head["retry-after"]),
        (503, &"1".parse().unwrap()),
        "{v}"
    );
    assert_eq!(s.exact().await, 3907 - 5 * 5, "five at each of five tries");
    let there = s.rows().await;
    let is_there = |(key, _): &(String, _)| there.iter().any(|(k, _)| k.as_str() == key);
    assert!(live.iter().all(is_there));

    let mut tries = 0;
    while s.exchange(&ann).await.0 != 201 {
        tries += 1;
        assert!(tries < 10);
    }
    assert!(s.exact().await <= 3840);
    s.end().await;
}

/// N7: a few that ended among many that did not are looked for past the one part, before anybody is
/// told that the organization is full.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_few_ended_sessions_are_found_in_a_full_organization() {
    let s = SignedIn::new().await;
    let (long_ago, lasted) = (Duration::from_secs(3600), Duration::from_secs(600));
    // 700 are fewer than one exchange looks at, wherever it begins.
    let mut there: Vec<_> = (0..697)
        .map(|n| s.made(&format!("p{n}"), Duration::ZERO, lasted))
        .collect();
    there.extend((0..3).map(|n| s.made(&format!("q{n}"), long_ago, lasted)));
    s.store_rows(there).await;
    s.set_count(3842).await;
    s.session("ann").await;
    assert_eq!(s.count().await, Some(3840), "three went and one came");
    assert_eq!(s.rows().await.len(), 698);
    assert_eq!(s.exchange(&s.token("bob")).await.0, 429);
    s.end().await;
}

/// #559: who has a role on the organization under a condition gets one of the last places while it is
/// true. Without an answer they are not told that they have none, but to come again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_under_a_condition_has_the_last_places_while_it_is_true() {
    let mut s = SignedIn::new().await;
    let socket = s.e._dir.path().join("formulas");
    let program = crate::testing::FormulaProgram::start(socket, |r| {
        Some(json!([match r["formulas"][0].as_str().unwrap() {
            "yes" => json!({"value": true}),
            "no" => json!({"value": false}),
            _ => json!({"failed": "other"}),
        }]))
    });
    s.e.st.formulas = program.formulas();
    s.app = customers(&s.e.st, &s.keys);
    for (n, (text, want)) in [("no", 429), ("none", 503), ("yes", 201)]
        .into_iter()
        .enumerate()
    {
        let id = Uuid::now_v7();
        let mut viewer = grant(id, &org(), Some(s.e.acme), "viewer", text);
        viewer["condition"] = json!({
            "title": "", "formula": {"env": "condition/1", "text": text, "tags": []},
        });
        s.e.put_given(&org(), id, viewer).await;
        s.set_count(3840).await;
        let (status, _, v) = s.exchange(&s.token(text)).await;
        assert_eq!(status, want, "{text}: {v}");
        assert_eq!(program.asked().len(), n + 1);
    }
    s.end().await;
}

/// N7: somebody with eight sessions gets a ninth in a full organization, as it takes the place of
/// their oldest; and nobody's sign-in is told to the operators as a refused request.
#[tokio::test]
async fn a_ninth_session_takes_no_place_and_a_sign_in_is_no_refusal() {
    let s = SignedIn::new().await;
    for _ in 0..8 {
        s.session("ann").await;
    }
    for full in [3840, MAX_SESSIONS] {
        s.set_count(full).await;
        s.session("ann").await;
        assert_eq!((s.count().await, s.rows().await.len()), (Some(full), 8));
    }
    s.set_count(3840).await;
    assert_eq!(s.exchange(&s.token("bob")).await.0, 429);
    assert_eq!(s.e.st.places.denials(), 0);
    let ann = s.session("ann").await.encode();
    assert_eq!(s.get(NETWORKS, &ann).await.0, 403);
    assert_eq!(s.e.st.places.denials(), 1, "a refused request is counted");
    s.end().await;
}

/// Every predefined role on an organization reads it, which is what the exchange takes for a role there,
/// but the one for service accounts' keys: who has it alone ends no session.
#[test]
fn every_role_on_an_organization_reads_it() {
    let catalogue = torngat_iam::Catalogue::predefined();
    let on = torngat_api::iam::NodeKind::Organization;
    let roles: Vec<_> = catalogue.roles().iter().filter(|r| r.is_for(on)).collect();
    assert!(roles.len() >= 3);
    for role in roles {
        let reads = Permission::TenancyOrganizationsGet;
        let reads = role.permissions.contains(&reads);
        assert_eq!(reads, role.name.as_str() != ACCOUNT_KEY_ROLE, "{role:?}");
    }
}

/// N7, V14: a hundred exchanges at once: each is made, or told to come again; the count is exact.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exchanges_at_once_keep_the_count_exact() {
    let s = SignedIn::new().await;
    let asked = (0..100).map(|n| {
        let token = s.token(&format!("p{}", n % 20));
        let s = &s;
        async move { s.exchange(&token).await }
    });
    let mut made = 0;
    for (status, head, v) in futures_util::future::join_all(asked).await {
        match status.as_u16() {
            201 => made += 1,
            other => {
                assert_eq!(other, 503, "{v}");
                assert_eq!(head["retry-after"], "1");
            }
        }
    }
    assert!(made >= 1);
    let there = s.exact().await;
    assert!(there <= made, "{there} of {made}");
    s.end().await;
}

/// V26b, V26: a count that is missing, damaged or too small is made from the sessions there are, more
/// than one page of them, by the next exchange.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missing_count_is_made_from_the_rows() {
    let s = SignedIn::new().await;
    let (ago, lasts) = (Duration::ZERO, Duration::from_secs(600));
    let live = (0..230).map(|n| s.made(&format!("p{n}"), ago, lasts));
    s.store_rows(live.collect()).await;
    assert_eq!(s.count().await, None);
    s.session("ann").await;
    assert_eq!(s.exact().await, 231);
    for damaged in [
        &b"{}"[..],
        b"",
        br#"{"v":2,"sessions":3}"#,
        br#"{"v":1,"sessions":-1}"#,
    ] {
        s.e.put_raw(COUNT_KEY, damaged.to_vec()).await;
        s.session("ann").await;
        s.exact().await;
    }
    // Three that ended are to go, and the count says that there are two in all.
    let ended = (0..3).map(|_| s.made("dan", Duration::from_secs(3600), lasts));
    s.store_rows(ended.collect()).await;
    s.set_count(2).await;
    s.session("dan").await;
    s.exact().await;
    s.end().await;
}

/// The read of a set with this key, done, then held until it is let go: what changes meanwhile is after it.
struct AfterRead(Arc<Held>, &'static str);

impl ReadIndexed for AfterRead {
    fn apply_read_index(&self, _: Instant) -> Answer<'_, u64> {
        Box::pin(async { Err("not asked here".into()) })
    }

    fn read_set(&self, set: ReadSet, _: Instant) -> Answer<'_, SetRead> {
        Box::pin(async move {
            let read = self.0.store.read_set(&set).await;
            if set.keys().contains(&at(self.1)) {
                self.0.entered.fetch_add(1, Ordering::SeqCst);
                self.0.go.acquire().await?.forget();
            }
            Ok(read?)
        })
    }
}

impl SignedIn {
    /// The state key of `acme` as its delete leaves it.
    fn state_gone(&self) -> Operation {
        let state = StateKey {
            uid: self.e.acme,
            state: Life::Gone(now()),
        };
        let (key, value) = (state_key(&org()).unwrap(), state.encode().unwrap());
        Operation::Put { key, value }
    }

    /// Marks `acme` as gone, with `and` in the same write; what else it has stays.
    pub(super) async fn gone(&self, and: Vec<Operation>) {
        self.at_once([vec![self.state_gone()], and].concat()).await;
    }

    /// Makes `writes` in one transaction, on no condition.
    pub(super) async fn at_once(&self, writes: Vec<Operation>) {
        let txn = Transaction::new(Vec::new(), writes);
        self.e.store.transact(txn).await.unwrap();
    }

    /// The same API, whose exchanges and sign-outs wait once they have read.
    pub(super) fn held_after_reading(&mut self) -> Arc<Held> {
        // Only the reads that an exchange and a sign-out write on have the count among their keys.
        let held = self.held_after_reading_of(COUNT_KEY);
        self.app = customers(&self.e.st, &self.keys);
        held
    }

    /// Has the state of an API wait once it has read `key`.
    pub(super) fn held_after_reading_of(&mut self, key: &'static str) -> Arc<Held> {
        let held = Held::new(&self.e.store);
        let after = Arc::new(AfterRead(held.clone(), key));
        self.e.st.seam = self.e.st.seam.clone().with_read_index(after);
        held
    }
}

/// V10: what stops a sign-in between the exchange's checks and its commit wins, and no session is made:
/// the provider stopped, or everybody signed out. Its record alone is enough for that: every writer of
/// one moves the organization's state key too, and the exchange does not lean on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_during_an_exchange_wins() {
    let mut s = SignedIn::new().await;
    s.session("ann").await;
    let held = s.held_after_reading();
    let ann = s.token("ann");
    let later = json!("2100-01-01T00:00:00Z");
    let stops = [
        ("disabled", json!(true), json!(false), json!(null)),
        ("tokens_not_before", later, json!(null), json!("SIGNED_OUT")),
    ];
    let stops = stops
        .into_iter()
        .flat_map(|stop| [(stop.clone(), true), (stop, false)]);
    for (n, ((field, value, off, why), alone)) in stops.enumerate() {
        let stop = async {
            held.until_entered(2 * n + 1).await;
            if alone {
                let mut record = s.record(&org(), IDP);
                record["spec"][field] = value;
                s.e.put(IDP_KEY, record).await;
            } else {
                s.change(|r| r["spec"][field] = value).await;
            }
            // This read, and that of the next try.
            held.go.add_permits(2);
        };
        let ((status, _, v), ()) = tokio::join!(s.exchange(&ann), stop);
        assert_eq!((status.as_u16(), reason(&v)), (401, &why), "{field}: {v}");
        assert_eq!(s.exact().await, 1, "{field}");
        s.change(|r| r["spec"][field] = off).await;
        tokio::time::sleep(crate::tokens::KEPT).await;
    }
    s.end().await;
}

/// An exchange is of one person from its first check to its commit: a provider made again meanwhile, with
/// the same settings, vouches for another one. No session is made; the next exchange makes one of the
/// person that the provider names now.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_exchange_is_of_one_person_to_its_commit() {
    let mut s = SignedIn::new().await;
    let again = Uuid::now_v7();
    // The keys of the later one are read already, so that nothing but who it is can refuse the token.
    s.e.put(IDP_KEY, s.record(&org(), again)).await;
    tokio::time::sleep(crate::tokens::KEPT).await;
    let _ = s.exchange(&s.token("bob")).await;
    s.keys.settled().await;
    s.exchanged(&s.token("bob")).await;
    s.e.put(IDP_KEY, s.record(&org(), IDP)).await;
    tokio::time::sleep(crate::tokens::KEPT).await;
    let _ = s.exchange(&s.token("bob")).await;
    s.keys.settled().await;
    s.exchanged(&s.token("bob")).await;
    let before = s.rows().await;

    let held = s.held_after_reading();
    let ann = s.token("ann");
    let made_again = async {
        held.until_entered(1).await;
        s.e.put(IDP_KEY, s.record(&org(), again)).await;
        held.go.add_permits(20);
    };
    let ((status, _, v), ()) = tokio::join!(s.exchange(&ann), made_again);
    assert_eq!((status.as_u16(), reason(&v)), (401, &json!(null)), "{v}");
    assert_eq!(s.rows().await.len(), before.len());
    tokio::time::sleep(crate::tokens::KEPT).await;
    s.exchanged(&ann).await;
    s.end().await;
}

/// V10: so does the end of what vouched: the provider deleted, by its record alone too, and the
/// organization gone, by its state alone. No session is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_exchange_ends_with_its_provider_and_its_organization() {
    let mut s = SignedIn::new().await;
    s.session("ann").await;
    let held = s.held_after_reading();
    let ann = s.token("ann");
    let state = state_key(&org()).unwrap();
    let get = async |key: &Key| s.e.store.get(key).await.unwrap().unwrap().value;
    let (was, provider) = (get(&state).await, get(&at(IDP_KEY)).await);
    let moved = Operation::Put {
        key: state.clone(),
        value: was.clone(),
    };
    let no_provider = || Operation::Delete { key: at(IDP_KEY) };
    let ends = [
        vec![no_provider()],
        vec![no_provider(), moved],
        vec![s.state_gone()],
    ];
    for (n, end) in ends.into_iter().enumerate() {
        let what = format!("{end:?}");
        let end = async {
            held.until_entered(2 * n + 1).await;
            let end = Transaction::new(Vec::new(), end);
            s.e.store.transact(end).await.unwrap();
            held.go.add_permits(2);
        };
        let ((status, _, v), ()) = tokio::join!(s.exchange(&ann), end);
        assert_eq!(status, 401, "{what}: {v}");
        assert_eq!(s.exact().await, 1, "{what}");
        s.e.put_raw(state.as_str(), was.clone()).await;
        s.e.put_raw(IDP_KEY, provider.clone()).await;
        tokio::time::sleep(crate::tokens::KEPT).await;
    }
    s.end().await;
}

/// Another organization under the name meanwhile, with the provider's record of the one before still
/// there: the token is checked again, that record vouches, and the session is of the organization that is
/// there, never of the one before, whose sessions go. A provider's record names its organization and not
/// its uid; no code leaves one to a later organization (the delete of one clears all it has in `iam`,
/// and a create clears what is left), so this is made here by hand.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_is_of_the_organization_at_its_commit() {
    let mut s = SignedIn::new().await;
    let before = s.session("ann").await;
    let held = s.held_after_reading();
    let ann = s.token("ann");
    let another = Uuid::now_v7();
    let meanwhile = async {
        held.until_entered(1).await;
        // By its state alone, which is enough to keep the first try from its commit.
        let state = StateKey {
            uid: another,
            state: Life::Active,
        };
        let key = state_key(&org()).unwrap();
        s.e.put_raw(key.as_str(), state.encode().unwrap()).await;
        held.go.add_permits(1);
        held.until_entered(2).await;
        // Its own record too, which says how long a session lasts.
        let key = crate::tenancy::record_key(&org()).unwrap();
        let mut record: Value = serde_json::from_slice(&s.e.raw(key.as_str()).await.value).unwrap();
        record["metadata"]["uid"] = json!(another);
        s.e.put(key.as_str(), record).await;
        held.go.add_permits(20);
    };
    let ((status, _, v), ()) = tokio::join!(s.exchange(&ann), meanwhile);
    assert_eq!(status, 201, "{v}");
    let token = SessionToken::parse(v["token"].as_str().unwrap()).unwrap();
    assert_eq!(s.exact().await, 1);
    let (key, stored) = &s.rows().await[0];
    assert_eq!(key.as_str(), key_of(token.id()));
    assert_ne!(key.as_str(), key_of(before.id()));
    let of = |uid| {
        StoredSession::decode(
            torngat_iam::Owner::Organization(uid),
            token.id(),
            &stored.value,
        )
    };
    assert!(of(another).is_ok() && of(s.e.acme).is_err());
    s.end().await;
}

/// The provider's settings changed meanwhile and still vouch for the person: the session is made under
/// the new ones, as it keeps their generation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_is_made_under_the_settings_at_its_commit() {
    let mut s = SignedIn::new().await;
    let held = s.held_after_reading();
    let ann = s.token("ann");
    let change = async {
        held.until_entered(1).await;
        let mut record = s.record(&org(), IDP);
        record["metadata"]["generation"] = json!(2);
        s.e.put(IDP_KEY, record).await;
        held.go.add_permits(20);
    };
    let ((status, _, v), ()) = tokio::join!(s.exchange(&ann), change);
    assert_eq!(status, 201, "{v}");
    let token = SessionToken::parse(v["token"].as_str().unwrap()).unwrap();
    let owner = torngat_iam::Owner::Organization(s.e.acme);
    let (_, stored) = &s.rows().await[0];
    let session = StoredSession::decode(owner, token.id(), &stored.value).unwrap();
    assert_eq!(session.provider_generation(), 2);
    s.end().await;
}

/// Whether somebody has a role is not told from an organization that changed since the rest was read:
/// it is tried again, and who got a role meanwhile gets in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_is_asked_of_the_organization_as_it_was_read() {
    let mut s = SignedIn::new().await;
    s.set_count(3840).await;
    let held = s.held_after_reading();
    let ann = s.token("ann");
    let meanwhile = async {
        held.until_entered(1).await;
        s.e.moves(&org(), Vec::new()).await;
        held.go.add_permits(1);
        held.until_entered(2).await;
        s.e.grant(&org(), "viewer", "ann").await;
        held.go.add_permits(20);
    };
    let ((status, _, v), ()) = tokio::join!(s.exchange(&ann), meanwhile);
    assert_eq!(status, 201, "without the second try it is 429: {v}");
    assert_eq!(held.entered.load(Ordering::SeqCst), 2);
    s.end().await;
}

/// Another change of the organization meanwhile, and an exchange that went before, only have it tried
/// again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_during_an_exchange_is_met_again() {
    let mut s = SignedIn::new().await;
    s.session("bob").await;
    let held = s.held_after_reading();
    let ann = s.token("ann");
    let meanwhile = async {
        held.until_entered(1).await;
        s.e.grant(&org(), "viewer", "bob").await;
        s.e.moves(&org(), Vec::new()).await;
        held.go.add_permits(1);
        held.until_entered(2).await;
        s.set_count(1).await;
        held.go.add_permits(20);
    };
    let ((status, _, v), ()) = tokio::join!(s.exchange(&ann), meanwhile);
    assert_eq!(status, 201, "{v}");
    assert_eq!(held.entered.load(Ordering::SeqCst), 3, "tried three times");
    assert_eq!(s.exact().await, 2);
    s.end().await;
}

/// At most four exchanges at once in one organization and 32 in the program: past either, `503` to come
/// again, and what the others hold is given back as each ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_organization_s_exchanges_leave_places_to_others() {
    assert_eq!((AT_ONCE_IN_ORGANIZATION, AT_ONCE), (4, 32));
    let places = Places::new(AT_ONCE_IN_ORGANIZATION, AT_ONCE);
    let org = |n: usize| Name::new(format!("org-{n}")).unwrap();
    let four = |n: usize| {
        (0..4)
            .map(|_| places.take(&org(n)).unwrap())
            .collect::<Vec<_>>()
    };
    let mut held = four(0);
    assert!(matches!(places.take(&org(0)), Err(ApiError::SignInBusy)));
    held.pop();
    held.push(places.take(&org(0)).unwrap());
    held.extend((1..8).flat_map(four));
    assert!(matches!(places.take(&org(8)), Err(ApiError::SignInBusy)));
    drop(held);
    assert_eq!((0..8).flat_map(four).count(), 32);

    let mut s = SignedIn::new().await;
    let session = s.signed("ann").await;
    let held = s.held_after_reading();
    let four = (0..4).map(|n| {
        let token = s.token(&format!("p{n}"));
        let s = &s;
        async move { s.exchange(&token).await.0 }
    });
    let fifth = async {
        held.until_entered(4).await;
        let (status, head, v) = s.exchange(&s.token("ann")).await;
        assert_eq!(
            (status.as_u16(), head["retry-after"].to_str().unwrap()),
            (503, "1")
        );
        assert_eq!(
            held.entered.load(Ordering::SeqCst),
            4,
            "nothing was read: {v}"
        );
        // The decisions of those who are signed in have their own.
        assert_eq!(s.get(NETWORKS, &session).await.0, 403);
        held.go.add_permits(1000);
    };
    let (made, ()) = tokio::join!(futures_util::future::join_all(four), fifth);
    let made = made.iter().filter(|s| **s == 201).count();
    assert!(made >= 1, "{made}");
    assert_eq!(
        s.session("ann").await.id().id().len(),
        32,
        "a place came back"
    );
    s.end().await;
}

/// A request to exchange `token` whose body never ends, and gives `read` a permit when it is first read.
fn stuck(token: &str, read: &Arc<Semaphore>) -> Request<Body> {
    let mut req = exchange(token);
    *req.body_mut() = endless(read);
    req
}

/// A body that never ends, and gives `read` a permit when it is first read.
pub(super) fn endless(read: &Arc<Semaphore>) -> Body {
    let read = read.clone();
    Body::from_stream(futures_util::stream::once(async move {
        read.add_permits(1);
        std::future::pending::<Result<axum::body::Bytes, std::io::Error>>().await
    }))
}

/// N7: the exchange is the one route whose body somebody without any role may send. Bodies that never
/// end hold 16 places of one organization at most, and 64 in all, of the 256 of the whole API: the
/// next is `503` while its body does not end, other routes go on, and each is ended after 5 seconds, with
/// its place.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_bodies_do_not_fill_the_api() {
    assert_eq!((ARRIVING_IN_ORGANIZATION, ARRIVING), (16, 64));
    let s = SignedIn::new().await;
    let read = Arc::new(Semaphore::new(0));
    let session = s.session("bob").await.encode();
    let ann = s.token("ann");
    let began = std::time::Instant::now();
    let bodies: Vec<_> = (0..ARRIVING_IN_ORGANIZATION)
        .map(|_| tokio::spawn(s.app.clone().oneshot(stuck(&ann, &read))))
        .collect();
    let all = read.acquire_many(ARRIVING_IN_ORGANIZATION as u32);
    all.await.unwrap().forget();
    let bob = s.token("bob");
    let (status, head, v) = s.send(stuck(&bob, &read)).await;
    assert_eq!(
        (status.as_u16(), &head["retry-after"]),
        (503, &"1".parse().unwrap()),
        "{v}"
    );
    assert_eq!(s.get(WHOAMI, &session).await.0, 200);
    for body in bodies {
        let answer = body.await.unwrap().unwrap();
        assert_eq!(answer.status(), StatusCode::REQUEST_TIMEOUT);
    }
    let took = began.elapsed();
    assert!(took >= SIGN_IN_BODY_TIME && took < BODY_TIME, "{took:?}");
    s.session("bob").await;
    s.end().await;
}

/// An exchange that takes too long gives its place back and is `503`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_exchange_holds_its_place_for_ten_seconds() {
    let mut s = SignedIn::new().await;
    let held = s.held_after_reading();
    let ann = s.token("ann");
    let began = std::time::Instant::now();
    // Each try reads for 2.2 seconds, well within the 3 of one read, and has to be made again: the
    // fifth and last is still reading when the time is over.
    let let_go = AtomicUsize::new(0);
    let slow = async {
        for n in 1..=5 {
            held.until_entered(n).await;
            let until = tokio::time::Instant::now() + Duration::from_millis(2200);
            s.e.moves(&org(), Vec::new()).await;
            tokio::time::sleep_until(until).await;
            let_go.fetch_add(1, Ordering::SeqCst);
            held.go.add_permits(1);
        }
        std::future::pending::<()>().await;
    };
    let (status, head, v) = tokio::select! {
        answer = s.exchange(&ann) => answer,
        () = slow => unreachable!(),
    };
    let took = began.elapsed();
    assert_eq!(
        (status.as_u16(), &head["retry-after"]),
        (503, &"1".parse().unwrap()),
        "{v}"
    );
    assert!(took >= Duration::from_secs(10), "{took:?}");
    assert!(let_go.load(Ordering::SeqCst) < 5, "cut, not out of tries");
    assert_eq!(s.rows().await.len(), 0);
    held.go.add_permits(1000);
    let four = (0..4).map(|n| s.token(&format!("p{n}")));
    for token in four.collect::<Vec<_>>() {
        assert_eq!(s.exchange(&token).await.0, 201);
    }
    s.end().await;
}

/// Nobody but a person whose token held, and whose body came, takes a place of the exchange: more bad
/// signatures at once than there are places, and as many bodies that never end, keep nobody out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bad_signatures_keep_nobody_out_of_the_exchange() {
    let s = SignedIn::new().await;
    let read = Arc::new(Semaphore::new(0));
    let bodies: Vec<_> = (0..AT_ONCE_IN_ORGANIZATION + 1)
        .map(|_| {
            let app = s.app.clone();
            tokio::spawn(app.oneshot(stuck(&s.token("ann"), &read)))
        })
        .collect();
    let all = read.acquire_many(bodies.len() as u32);
    all.await.unwrap().forget();
    let forged = s.token("eve");
    let (signed, _) = forged.rsplit_once('.').unwrap();
    let (_, signature) = s
        .token("bob")
        .rsplit_once('.')
        .map(|(a, b)| (a.to_owned(), b.to_owned()))
        .unwrap();
    let forged = format!("{signed}.{signature}");
    let bad = futures_util::future::join_all((0..2 * AT_ONCE).map(|_| s.exchange(&forged)));
    let carl = s.token("carl");
    let (bad, good) = tokio::join!(bad, s.exchange(&carl));
    assert!(bad.iter().all(|(status, ..)| *status == 401));
    assert_eq!(good.0, 201, "{}", good.2);
    for body in &bodies {
        assert!(!body.is_finished());
        body.abort();
    }
    assert_eq!(s.exact().await, 1);
    s.end().await;
}

/// A replica that sees another leader, or none.
pub(super) struct Sees(pub(super) Option<NodeId>);

impl Leadership for Sees {
    fn id(&self) -> NodeId {
        1
    }
    fn known_leader(&self) -> Option<NodeId> {
        self.0
    }
}

/// A copy that has applied all there is.
pub(super) struct Applied;

impl ReadIndexed for Applied {
    fn apply_read_index(&self, _: Instant) -> Answer<'_, u64> {
        Box::pin(async { Ok(1) })
    }
}

/// Where a bearer cannot be judged, off the leader, it is told to come again, `503` and never `401`,
/// which the CLI would take for "over": a good one as a bad one, at the exchange and on the routes about
/// one's own session, and none is counted. One without a
/// bearer, and a bearer on another route, are refused as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn off_the_leader_a_bearer_is_told_to_come_again() {
    let s = SignedIn::new().await;
    let peer = (
        Name::new("other").unwrap(),
        "192.0.2.7:7000".parse().unwrap(),
    );
    for (sees, peer) in [(Some(2), Some(peer)), (Some(2), None), (None, None)] {
        let mut st = s.e.st.clone();
        st.leader = Leader::new(
            Sees(sees),
            Arc::new({
                let peer = peer.clone();
                move |_| peer.clone()
            }),
        );
        st.current = Current::new(Sees(sees));
        assert!(st.current.read_from(Arc::new(Applied)));
        let app = customers(&st, &s.keys);
        let limited = Limited {
            limit: RefusalLimit::default(),
            source: Source::of([192, 0, 2, 1].into()),
        };
        let send = async |mut req: Request<Body>| {
            req.extensions_mut().insert(limited.clone());
            app.clone().oneshot(req).await.unwrap()
        };
        for token in [&*s.token("ann"), "x"] {
            for _ in 0..crate::auth::MAX_REFUSALS + 1 {
                for req in [
                    exchange(token),
                    request("GET", CURRENT, token, json!(null)),
                    request("DELETE", CURRENT, token, json!(null)),
                ] {
                    let told = send(req).await;
                    assert_eq!(told.status(), 503, "{sees:?} {peer:?}");
                    assert_eq!(told.headers()["retry-after"], "1");
                    assert!(told.headers().get("location").is_none());
                }
            }
        }
        if sees.is_some() {
            let mut without = exchange("");
            without.headers_mut().remove(header::AUTHORIZATION);
            assert_eq!(send(without).await.status(), 401);
            let other = request("GET", WHOAMI, "x", json!(null));
            assert_eq!(send(other).await.status(), 401);
            // Nor is one told so of an organization that the operators' side serves (#553).
            let mut system = exchange(&s.token("ann"));
            *system.uri_mut() = "/v1/orgs/system/sessions".parse().unwrap();
            assert_eq!(send(system).await.status(), 401);
        }
    }
    assert!(s.rows().await.is_empty());
    s.end().await;
}

/// What cannot be read refuses nobody for good: `503`, and never `401`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_exchange_that_cannot_read_is_told_to_come_again() {
    let mut s = SignedIn::new().await;
    /// Answers the reads of the gate, and not the exchange's own.
    struct NoCount(Store);
    impl ReadIndexed for NoCount {
        fn apply_read_index(&self, _: Instant) -> Answer<'_, u64> {
            Box::pin(async { Err("not asked here".into()) })
        }
        fn read_set(&self, set: ReadSet, _: Instant) -> Answer<'_, SetRead> {
            Box::pin(async move {
                match set.keys().contains(&at(COUNT_KEY)) {
                    true => Err("no answer".into()),
                    false => Ok(self.0.read_set(&set).await?),
                }
            })
        }
    }
    let none = Arc::new(NoCount(s.e.store.clone()));
    s.e.st.seam = s.e.st.seam.clone().with_read_index(none);
    s.app = customers(&s.e.st, &s.keys);
    let (status, head, v) = s.exchange(&s.token("ann")).await;
    assert_eq!(status, 503, "{v}");
    assert_eq!(head["retry-after"], "1");
    s.e.put_raw("iam/orgs/acme/providers/other", b"{}".to_vec())
        .await;
    tokio::time::sleep(crate::tokens::KEPT).await;
    assert_eq!(s.exchange(&s.token("ann")).await.0, 503);
    s.end().await;
}

/// N2: the log says who signed in, with what program and which session, and holds neither the
/// session's secret nor the provider's token; nor does a refusal.
#[tokio::test]
async fn a_session_secret_never_reaches_the_log_or_an_error() {
    let s = SignedIn::new().await;
    let ann = s.token("ann");
    let (_set, lines) = crate::places::tests::logged("");
    let (status, _, v) = s.exchange(&ann).await;
    assert_eq!(status, 201);
    let text = v["token"].as_str().unwrap().to_owned();
    let refused = s.exchange(&text).await.2.to_string();
    let all = lines().join("\n") + &refused;
    let id = v["session"]["id"].as_str().unwrap();
    let mut lines = lines().into_iter();
    let line = lines.find(|l| l.contains("a session was made")).unwrap();
    assert!(line.contains(id) && line.contains("ann") && line.contains("client=cli"));
    let secret = text.rsplit('.').next().unwrap();
    let hash = SessionToken::parse(&text).unwrap().secret_sha256();
    let signature = ann.rsplit('.').next().unwrap();
    for never in [secret, &hash, signature] {
        assert!(!all.contains(never), "{all}");
    }
    s.end().await;
}

/// N7: whoever writes or removes a session writes the organization's count with it. Read from the source:
/// the file that makes a session's key, or the prefix of an organization's sessions, is the exchange
/// alone, and each of its transactions that adds or removes one has a count: the other, a renewal's, writes
/// over the session that it read. What a deleted organization left goes all at once, its count too
/// (`tenancy/delete.rs`), on the condition that it is gone.
///
/// The one exception is the session of an organization's emergency account (`auth/emergency.rs`,
/// `emergency_session_path`). It is at one key, whose path is of the organization alone, so there is never
/// more than one, whatever the number of sign-ins (`there_is_never_more_than_one_emergency_session`): there is
/// nothing to count, and in the count it would take a place from the people, or be refused in a full
/// organization, which it must not be. That file names no other session.
///
/// The visits of another organization's people (#559) are counted apart, by the same code.
#[test]
fn every_writer_of_a_session_writes_the_count() {
    const NAMES: [&str; 6] = [
        "session_path(",
        "\"sessions\"",
        "sessioncount",
        "visit_path(",
        "visit_count_path(",
        "\"visits\"",
    ];
    let mut dirs = vec![std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..")];
    let (mut read, mut named) = (0, Vec::new());
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let apart = [
                "target",
                "cli",
                "tests",
                "tests.rs",
                "iam/src/session.rs",
                "iam/src/lib.rs",
            ];
            if apart.iter().any(|d| path.ends_with(d)) {
                continue;
            } else if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                read += 1;
                if NAMES.iter().any(|n| text.contains(n)) {
                    named.push(path);
                }
            }
        }
    }
    assert!(read > 100, "{read} files");
    named.sort();
    let known = [
        "apiserver/src/auth/emergency.rs",
        "apiserver/src/auth/exchange.rs",
        "apiserver/src/auth/session.rs",
        "apiserver/src/load/visitor.rs",
        "iam/src/emergency.rs",
        "torngatd/src/backup.rs",
    ];
    assert_eq!(named.len(), known.len(), "{named:?}");
    for (path, known) in named.iter().zip(known) {
        assert!(path.ends_with(known), "{path:?}");
    }
    let emergency = include_str!("../../../auth/emergency.rs");
    let where_it_is = include_str!("../../../../../iam/src/emergency.rs");
    for text in [emergency, where_it_is] {
        let others = text.replace("emergency_session_path(", "");
        for name in NAMES {
            assert!(!others.contains(name), "{name}");
        }
    }
    assert!(where_it_is.contains("fn emergency_session_path(org: &Name) ->"));
    let session = include_str!("../../../auth/session.rs");
    assert!(!session.contains("Transaction::new(") && !session.contains(".transact("));
    // It reads the session at home of a guest.
    let visitor = include_str!("../../visitor.rs");
    assert!(!visitor.contains("Transaction") && !visitor.contains(".transact("));
    let source = include_str!("../../../auth/exchange.rs");
    let count = |what| source.matches(what).count();
    assert_eq!((count("Transaction::new("), count(".transact(")), (2, 2));
    let body = |name: &str| {
        let after = source.split(&format!("async fn {name}(")).nth(1).unwrap();
        after.split("async fn ").next().unwrap()
    };
    let commit = body("commit");
    assert!(commit.contains("Transaction::new(") && commit.contains("key: count_key,"));
    // A renewal's one write is over the session that it read, and there are as many as before.
    let replace = body("replace");
    assert!(replace.contains("Transaction::new(conditions, vec![Operation::Put { key, value }])"));
    assert_eq!(replace.matches("Operation::").count(), 1);
    assert_eq!((count(".replace(&found, key"), count(".replace(")), (1, 1));
}
