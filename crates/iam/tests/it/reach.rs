//! Whether what somebody gives can come back to them ([`Reach`]).

use torngat_api::iam::{AccountOwner, AccountRef, Principal as Grantee};
use torngat_api::identity::Groups;
use torngat_iam::{PersonOwner, Principal, Reach};

use crate::world::{name, of_org, outsider, person, person_of, principal};

const CORP: u128 = 10;

fn staff() -> Groups {
    Groups::Stated(vec!["staff".to_owned()])
}

fn reach(by: &Principal, to: &[Grantee]) -> Reach {
    Reach::of(by, &name("acme"), to)
}

/// Whoever gives is named by their identifier or a group of theirs, at their own provider; the nearest of all
/// that are named counts.
#[test]
fn who_gives_is_known_among_those_named() {
    let ann = person(CORP, "ann", staff());
    let [me, bob] = ["ann", "bob"].map(|id| principal(CORP, id));
    let [mine, other] = ["group:staff", "group:other"].map(|id| principal(CORP, id));
    // A group named as she is, and a user named as her group is.
    let [group_ann, user_staff] = ["group:ann", "staff"].map(|id| principal(CORP, id));
    for (to, want) in [
        (vec![], Reach::Others),
        (vec![me.clone()], Reach::Giver),
        (vec![mine.clone()], Reach::Giver),
        (vec![bob.clone(), other.clone()], Reach::Others),
        (vec![group_ann, user_staff], Reach::Others),
        (vec![bob.clone(), me.clone()], Reach::Giver),
        (vec![mine, bob], Reach::Giver),
    ] {
        assert_eq!(reach(&ann, &to), want, "{to:?}");
    }
    // Compared byte for byte.
    assert_eq!(reach(&ann, &[principal(CORP, "Ann")]), Reach::Others);
}

/// Of somebody whose session does not state their groups, any group of their provider may be theirs.
#[test]
fn a_group_is_in_doubt_where_none_is_stated() {
    let ann = person(CORP, "ann", Groups::NotStated);
    let [me, bob, group] = ["ann", "bob", "group:other"].map(|id| principal(CORP, id));
    assert_eq!(
        reach(&ann, &[bob.clone(), group.clone()]),
        Reach::PerhapsGiver
    );
    assert_eq!(reach(&ann, &[group.clone(), me]), Reach::Giver);
    assert_eq!(reach(&ann, &[bob]), Reach::Others);
    let mut elsewhere = group;
    if let Grantee::Group(of) = &mut elsewhere {
        of.provider = name("other");
    }
    assert_eq!(reach(&ann, &[elsewhere]), Reach::Others);
}

/// The organization is a part of who somebody is: the same names in another one are another person.
#[test]
fn the_same_names_elsewhere_are_somebody_else() {
    let ann = person(CORP, "ann", staff());
    for who in ["ann", "group:staff"] {
        let theirs = outsider(("umbrella", 2), CORP, who);
        let guest = person_of(of_org("umbrella", 2), CORP, "ann", staff());
        assert_eq!(reach(&ann, std::slice::from_ref(&theirs)), Reach::Others);
        assert_eq!(reach(&guest, &[theirs]), Reach::Giver);
        assert_eq!(reach(&guest, &[principal(CORP, who)]), Reach::Others);
        let named = outsider(("acme", 1), CORP, who);
        assert_eq!(reach(&ann, &[named]), Reach::Giver);
        let operator = person_of(PersonOwner::Platform, CORP, "ann", staff());
        assert_eq!(reach(&operator, &[principal(CORP, who)]), Reach::Others);
    }
    let app = Grantee::ServiceAccount(AccountRef {
        owner: AccountOwner::Organization { org: name("acme") },
        account: name("ann"),
        account_uid: None,
    });
    assert_eq!(reach(&ann, &[app]), Reach::Others);
}
