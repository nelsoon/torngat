//! An organization's local users (#557): who is one, and what a role gives them. The provider's uid is the
//! organization's own.

use time::{Duration, OffsetDateTime};
use torngat_api::iam::{Identity, Origin, Principal as Grantee};
use torngat_api::identity::Groups;
use torngat_iam::{
    Answer, Catalogue, Give, Gives, LOCAL_PROVIDER, NewSessionError, Owner, Permission, Person,
    PersonOwner, Principal, Provider, Reach, SessionDamage, SignIn, StoredSession, Subject, User,
    Who, has_administrator, is_last_administrator, local_uid, may_give_this,
};
use uuid::Uuid;

use crate::world::{
    World, active, condition, name, of_org, org, principal, project, role, scope, uid,
};

const READ: Permission = Permission::ComputeInstancesGet;
const ACME: u128 = 1;
const CORP: u128 = 10;
const ANN: u128 = 100;
const BOB: u128 = 101;
const OPS: u128 = 200;

fn provider(id: u128) -> Provider {
    Provider {
        uid: uid(id),
        disabled: false,
    }
}

fn local(id: u128) -> User {
    User {
        owner: Owner::Organization(uid(ACME)),
        provider_uid: uid(ACME),
        id: uid(id).to_string(),
        groups: Groups::Stated(Vec::new()),
        super_admin: false,
    }
}

fn granted(id: u128) -> Grantee {
    principal(ACME, &uid(id).to_string())
}

/// `acme` with the project `web`, a provider and what stands for the one of its local users.
fn world() -> World {
    let acme = org("acme");
    World {
        nodes: vec![
            (acme.clone(), None, active(ACME)),
            (project("acme", "web"), None, active(4)),
        ],
        providers: vec![(acme.clone(), provider(CORP)), (acme, provider(ACME))],
        ..World::default()
    }
}

/// A local user is whoever has the organization's uid in the provider's place and, as identifier, a uid in
/// the form that their record is under. Nobody else is: not somebody of a provider, nobody of the
/// platform's, and not the super admin.
#[test]
fn who_is_a_local_user() {
    assert_eq!(local(ANN).local_uid(), Some(uid(ANN)));
    let changes: [fn(&mut User); 6] = [
        |u| u.provider_uid = uid(CORP),
        |u| u.owner = Owner::Organization(uid(2)),
        |u| u.owner = Owner::Platform,
        |u| u.super_admin = true,
        |u| u.id = "ann".into(),
        |u| u.id = Uuid::from_u128(0xabc).to_string().to_uppercase(),
    ];
    for (n, change) in changes.into_iter().enumerate() {
        let mut who = local(ANN);
        change(&mut who);
        assert_eq!(who.local_uid(), None, "{n}");
    }
    let simple = uid(1).simple().to_string();
    for other in ["", "{00000000-0000-0000-0000-000000000001}", &simple] {
        assert_eq!(local_uid(other), None, "{other}");
    }
}

/// A role gives a local user what it gives anybody of the organization, and nothing to somebody of a
/// provider with the same identifier.
#[test]
fn a_role_gives_a_local_user_what_it_says() {
    let (mut w, web) = (world(), project("acme", "web"));
    w.grant(1000, &web, "viewer", granted(ANN));
    let allows = |who: User| w.allows(&Who::User(who), READ, &web);
    assert!(allows(local(ANN)));
    assert!(!allows(local(BOB)));
    let mut of_corp = local(ANN);
    of_corp.provider_uid = uid(CORP);
    assert!(!allows(of_corp));
}

/// A local user who has `admin` by an approval gives it to others, not to themself: a request names them by
/// their uid, under the name that stands for their provider. Somebody of a provider with that identifier is
/// somebody else.
#[test]
fn a_local_user_with_an_approval_gives_themself_nothing() {
    let (mut w, acme) = (world(), org("acme"));
    w.grant(1000, &acme, "admin", granted(ANN));
    let given = w.bindings.last_mut().unwrap();
    (given.origin, given.request) = (Origin::Approval, Some(uid(1000)));
    given.condition = Some(condition("until"));
    let mut facts = w.facts(&acme);
    let until = condition("until").formula;
    facts.answers.insert(until, Answer::True);
    let ann = Person {
        owner: of_org("acme", ACME),
        provider: name(LOCAL_PROVIDER),
        provider_uid: uid(ACME),
        subject: Subject::new(&uid(ANN).to_string()).unwrap(),
        groups: Groups::Stated(Vec::new()),
        groups_are_names: false,
        until: OffsetDateTime::UNIX_EPOCH,
        super_admin: false,
    };
    let ann = Principal::User(ann);
    let gives = |provider: &str, id: u128| {
        let to = Grantee::User(Identity {
            organization: None,
            organization_uid: None,
            provider: name(provider),
            provider_uid: None,
            id: uid(id).to_string(),
        });
        let reach = Reach::of(&ann, &name("acme"), [&to]);
        let gives = Gives::Role(role("admin"), None, reach);
        let make = Permission::IamRoleBindingsCreate;
        let (catalogue, who) = (Catalogue::predefined(), (&ann).into());
        may_give_this(&catalogue, &facts, &who, make, &gives, scope(&acme)).unwrap()
    };
    let to_themself = gives(LOCAL_PROVIDER, ANN);
    assert!(
        matches!(to_themself, Give::OnlyForATime(_, Reach::Giver)),
        "{to_themself:?}"
    );
    assert_eq!(gives(LOCAL_PROVIDER, BOB), Give::Yes);
    assert_eq!(gives("corp", ANN), Give::Yes);
}

/// Whether a principal is one of these local users, and no group.
fn is_user_of(users: &[u128]) -> impl Fn(&Grantee) -> bool {
    move |to| users.iter().any(|n| *to == granted(*n))
}

/// The last administrator can be a local user, who counts while they are there and not disabled, or a group of
/// them, which counts while somebody in it does.
#[test]
fn a_local_user_who_does_not_sign_in_is_no_administrator() {
    let catalogue = Catalogue::predefined();
    let (acme, ann) = (org("acme"), uid(ANN).to_string());
    let last = |w: &World, signs_in: &[u128], id: u128| {
        let facts = w.facts(&acme);
        let there = is_user_of(signs_in);
        let id = uid(id).to_string();
        is_last_administrator(&catalogue, &facts.chain[0], &facts.providers, there, &id)
    };
    let mut w = world();
    w.grant(1000, &acme, "admin", granted(ANN));
    w.grant(
        1001,
        &acme,
        "admin",
        principal(ACME, &format!("group:{ann}")),
    );
    assert!(last(&w, &[ANN], 1000));
    assert!(!last(&w, &[ANN], 1001) && !last(&w, &[], 1000));
    w.grant(1002, &acme, "admin", granted(BOB));
    assert!(!last(&w, &[ANN, BOB], 1000) && !last(&w, &[ANN, BOB], 1002));
    assert!(last(&w, &[ANN], 1000) && last(&w, &[BOB], 1002));
    // While somebody in the group signs in, whoever that is, it is one beside her, and the last once she does not.
    let mut w = world();
    let ops = principal(ACME, &format!("group:{}", uid(OPS)));
    w.grant(1000, &acme, "admin", granted(ANN));
    w.grant(1001, &acme, "admin", ops.clone());
    let facts = w.facts(&acme);
    let last_with = |there: &[&Grantee], id: u128| {
        let there = |to: &Grantee| there.contains(&to);
        let (on, id) = (&facts.chain[0], uid(id).to_string());
        is_last_administrator(&catalogue, on, &facts.providers, there, &id)
    };
    let her = granted(ANN);
    assert!(!last_with(&[&her, &ops], 1000) && !last_with(&[&her, &ops], 1001));
    assert!(last_with(&[&ops], 1001) && !last_with(&[&ops], 1000));
    assert!(last_with(&[&her], 1000) && !last_with(&[], 1001));
    // Somebody of a provider counts whoever signs in here.
    let mut w = world();
    w.grant(1003, &acme, "admin", principal(CORP, &ann));
    assert!(last(&w, &[], 1003));
}

/// An organization has an administrator while somebody who counts has `admin` on it with no condition.
#[test]
fn who_administers_an_organization() {
    let catalogue = Catalogue::predefined();
    let acme = org("acme");
    let has = |w: &World, signs_in: &[u128]| {
        let facts = w.facts(&acme);
        let there = is_user_of(signs_in);
        has_administrator(&catalogue, &facts.chain[0], &facts.providers, there)
    };
    let mut w = world();
    assert!(!has(&w, &[ANN]));
    w.grant(1000, &acme, "editor", granted(ANN));
    w.grant(1001, &project("acme", "web"), "admin", granted(ANN));
    assert!(!has(&w, &[ANN]));
    w.grant(1002, &acme, "admin", granted(ANN));
    assert!(has(&w, &[ANN]) && has(&w, &[ANN, BOB]));
    assert!(!has(&w, &[]) && !has(&w, &[BOB]));
    let ann = uid(ANN).to_string();
    w.grant(1003, &acme, "admin", principal(CORP, &ann));
    assert!(has(&w, &[]));
}

/// A session is a local user's by all of the provider's name, its uid and their own, or by none: with a part
/// of it, it is nobody's. The platform's own organization has no local user.
#[test]
fn a_session_is_wholly_a_local_user_s_or_not_at_all() {
    let now = OffsetDateTime::UNIX_EPOCH + Duration::days(20_000);
    let of = |owner: PersonOwner, provider: &str, provider_uid: u128, subject: &str| {
        let person = Person {
            owner,
            provider: name(provider),
            provider_uid: uid(provider_uid),
            subject: Subject::new(subject).unwrap(),
            groups: Groups::Stated(Vec::new()),
            groups_are_names: false,
            until: now + Duration::hours(1),
            super_admin: false,
        };
        let from = SignIn {
            person: &person,
            token_iat: now,
            provider_generation: 1,
            lasts: None,
            renewable: false,
        };
        let (token, stored) = match StoredSession::make(&from, name("cli"), now) {
            Err(NewSessionError::Damage(why)) => return Err(why),
            made => made.unwrap(),
        };
        let value = String::from_utf8(stored.encode().unwrap().unwrap()).unwrap();
        Ok((token.id().clone(), value))
    };
    let acme = || of_org("acme", ACME);
    let (ann, bad) = (uid(ANN).to_string(), SessionDamage::BadIdentity);
    let refused = |made: Result<_, SessionDamage>| assert_eq!(made.err(), Some(bad));
    refused(of(acme(), LOCAL_PROVIDER, CORP, &ann));
    refused(of(acme(), "corp", ACME, &ann));
    refused(of(acme(), LOCAL_PROVIDER, ACME, "ann"));
    refused(of(of_org("system", ACME), LOCAL_PROVIDER, ACME, &ann));

    // Nor is one read that another hand stored so.
    let read = |id, value: &str| {
        let owner = Owner::Organization(uid(ACME));
        StoredSession::decode(owner, id, value.as_bytes()).err()
    };
    let (id, corps) = of(acme(), "corp", CORP, "ann").unwrap();
    assert_eq!(read(&id, &corps), None);
    let (id, local) = of(acme(), LOCAL_PROVIDER, ACME, &ann).unwrap();
    assert_eq!(read(&id, &local), None);
    for (from, to) in [
        (r#""provider":"local""#, r#""provider":"corp""#),
        (r#""org":"acme""#, r#""org":"system""#),
    ] {
        assert!(local.contains(from), "{from}");
        assert_eq!(read(&id, &local.replace(from, to)), Some(bad), "{to}");
    }
}
