//! `torngat access eligible`: who may ask for a role for a time, and who approves it.

use clap::Subcommand;
use serde_json::json;
use torngat_api::Name;
use torngat_api::access::{CreateEligibilityRequest, EligibilitySpec, Member, check_seconds};
use torngat_api::iam::{Node, Principal, RoleName, RoleOwner};

use crate::Cli;
use crate::access::{ADMIN, On, Where, parse_principal, parse_role};
use crate::common::{answer, encode, list_all, show_items};
use crate::http::Client;
use crate::output;
use crate::user::{Gets, warn_of_codes};
use crate::{group, user};

#[derive(Subcommand, Debug)]
pub(crate) enum EligibleCmd {
    /// Say who may ask for a role for a time, and who may approve it. Gives nothing by itself. You can
    /// only name a role of which you hold everything there
    Add {
        /// A role, as `torngat role list` names it
        #[arg(long, value_parser = parse_role)]
        role: RoleName,
        /// For a role that the organization made itself: `organization`
        #[arg(long, value_parser = ["organization"])]
        role_owner: Option<String>,
        /// The person who may ask: PROVIDER/ID, with the identifier exactly as the identity provider
        /// gives it; local/NAME for a local user of the organization, or their uid in the name's place
        #[arg(long, value_name = "PROVIDER/ID", value_parser = parse_user, required_unless_present = "group")]
        user: Option<Box<Member>>,
        /// The group whose people may ask, each for themself: PROVIDER/ID; local/NAME for a group
        /// of local users of the organization, or its uid in the name's place
        #[arg(long, value_name = "PROVIDER/ID", value_parser = parse_group, conflicts_with = "user")]
        group: Option<Box<Member>>,
        /// Who may approve: user:PROVIDER/ID or group:PROVIDER/ID, with user:local/NAME for a local
        /// user and group:local/NAME for a group of them; repeated, 1 to 8. Any one of them is enough,
        /// and they need no role
        #[arg(long = "approver", value_name = "WHO", value_parser = parse_member, required = true)]
        approvers: Vec<Member>,
        /// The longest that the role is given for at once, 5m to 24h
        #[arg(long, value_name = "TIME", value_parser = parse_time, default_value = "1h")]
        for_at_most: u32,
        #[command(flatten)]
        on: Where,
    },
    /// The eligibilities of the organization, those on its folders and projects too; without the permission for
    /// all, those that name you
    List {
        #[command(flatten)]
        on: On,
    },
    /// Remove one: nobody asks or approves by it any more. What was approved stays to its end
    Remove {
        /// The ID that `torngat access eligible list` shows
        #[arg(value_parser = clap::builder::NonEmptyStringValueParser::new())]
        id: String,
        #[command(flatten)]
        on: On,
    },
}

/// `user:PROVIDER/ID` or `group:PROVIDER/ID` of the organization itself.
fn parse_member(s: &str) -> Result<Member, &'static str> {
    const FORM: &str = "user:PROVIDER/ID or group:PROVIDER/ID, of the organization itself";
    let member = match parse_principal(s) {
        Ok(Principal::User(who)) => Member::User(who),
        Ok(Principal::Group(who)) => Member::Group(who),
        Ok(Principal::ServiceAccount(_) | Principal::PlatformSupport {}) | Err(_) => {
            return Err(FORM);
        }
    };
    if member.identity().organization.is_some() {
        return Err(FORM);
    }
    Ok(member)
}

fn parse_user(s: &str) -> Result<Box<Member>, &'static str> {
    parse_member(&format!("user:{s}"))
        .map(Box::new)
        .map_err(|_| "PROVIDER/ID")
}

fn parse_group(s: &str) -> Result<Box<Member>, &'static str> {
    parse_member(&format!("group:{s}"))
        .map(Box::new)
        .map_err(|_| "PROVIDER/ID")
}

/// A number of minutes or hours, `30m` or `8h`, in seconds: as long as a role can be asked for.
pub(crate) fn parse_time(s: &str) -> Result<u32, &'static str> {
    const FORM: &str = "a time in minutes or hours, such as 30m or 8h, from 5m to 24h";
    let (number, unit) = match (s.strip_suffix('m'), s.strip_suffix('h')) {
        (Some(number), _) => (number, 60),
        (_, Some(number)) => (number, 3600),
        _ => return Err(FORM),
    };
    if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
        return Err(FORM);
    }
    let number: u32 = number.parse().map_err(|_| FORM)?;
    let seconds = number.checked_mul(unit).ok_or(FORM)?;
    check_seconds(seconds).map(|()| seconds).map_err(|_| FORM)
}

/// What is said when one person alone approves: never a refusal.
fn note_of_one(approvers: &[Member]) -> Option<&'static str> {
    matches!(approvers, [Member::User(_)]).then_some(
        "note: One approver: when they are away, nobody can approve. Two are recommended.",
    )
}

/// The path of the eligibilities of the organization that `node` is, or is in.
fn collection(node: &Node) -> Result<String, String> {
    let org: &Name = node.org().ok_or("no organization is named")?;
    Ok(format!("/v1/orgs/{org}/eligibilities"))
}

pub(crate) async fn run(c: &Client, cli: &Cli, cmd: &EligibleCmd) -> Result<(), String> {
    match cmd {
        EligibleCmd::Add {
            role,
            role_owner,
            user: one,
            group: several,
            approvers,
            for_at_most,
            on,
        } => {
            let principal = one.as_ref().or(several.as_ref());
            let principal = principal.ok_or("give --user or --group")?;
            let node = on.node(cli)?;
            let path = collection(&node)?;
            let mut principal = Member::clone(principal);
            let mut approvers = approvers.clone();
            for member in std::iter::once(&mut principal).chain(&mut approvers) {
                match member {
                    Member::User(who) => user::by_uid(c, node.org(), who).await?,
                    Member::Group(who) => group::by_uid(c, node.org(), who).await?,
                }
            }
            let asked = CreateEligibilityRequest {
                node,
                spec: EligibilitySpec {
                    role: role.clone(),
                    role_owner: role_owner.as_ref().map(|_| RoleOwner::Organization),
                    role_uid: None,
                    principal,
                    max_seconds: *for_at_most,
                    approvers,
                },
            };
            asked.validate().map_err(|e| e.to_string())?;
            if let (ADMIN, None, Node::Organization { org }) =
                (role.as_str(), role_owner, &asked.node)
            {
                let asks = (&asked.spec.principal, "can become administrator");
                let approve = asked.spec.approvers.iter();
                let approve = approve.map(|m| (m, "can make somebody administrator"));
                let these: Vec<Gets<'_>> = std::iter::once(asks)
                    .chain(approve)
                    .map(|(m, gets)| (m.identity(), gets))
                    .collect();
                warn_of_codes(c, org, "eligibility", &these).await;
            }
            let body = json!(asked).to_string().into_bytes();
            answer(&c.request("POST", &path, Some(body)).await?);
            if let Some(note) = note_of_one(&asked.spec.approvers) {
                eprintln!("{note}");
            }
        }
        EligibleCmd::List { on } => {
            let all = list_all(c, &collection(&on.node(cli)?)?).await?;
            show_items(cli, all, &output::ELIGIBILITIES);
        }
        EligibleCmd::Remove { id, on } => {
            let path = format!("{}/{}", collection(&on.node(cli)?)?, encode(id));
            answer(&c.request("DELETE", &path, None).await?);
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn a_time_is_in_minutes_or_hours() {
        for (s, seconds) in [("5m", 300), ("1h", 3600), ("90m", 5400), ("24h", 86_400)] {
            assert_eq!(parse_time(s), Ok(seconds));
        }
        for bad in [
            "",
            "m",
            "1",
            "1d",
            "-1h",
            "+1h",
            "1.5h",
            "1h30m",
            "4294967295h",
            "4m",
            "25h",
        ] {
            assert!(parse_time(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn an_approver_is_a_person_or_a_group_of_the_organization() {
        let ann = parse_member("user:corp/ann").unwrap();
        assert_eq!(
            json!(ann),
            json!({"kind": "user", "provider": "corp", "id": "ann"})
        );
        let uid = "0f8c2f0e-6c1d-4a55-8a53-0d8f0c7f9b11";
        let local = parse_user(&format!("local/{uid}")).unwrap();
        assert_eq!(
            json!(local),
            json!({"kind": "user", "provider": "local", "id": uid})
        );
        assert!(matches!(
            parse_member("group:corp/ops"),
            Ok(Member::Group(_))
        ));
        for bad in [
            "corp/ann",
            "user:partner:corp/ann",
            "orgs/acme/serviceAccounts/bot",
        ] {
            assert!(parse_member(bad).is_err(), "{bad}");
        }
    }

    /// What is typed names one who may ask, one approver or more, and one place; the time is an hour unless
    /// it is given.
    #[test]
    fn what_makes_an_eligibility_is_typed() {
        let parsed = |args: &str| {
            let words = "torngat access eligible add --org acme --role admin".split(' ');
            let typed = <Cli as clap::Parser>::try_parse_from(words.chain(args.split(' ')));
            typed.map(|cli| match cli.command {
                crate::Command::Access(crate::access::AccessCmd::Eligible(add)) => add,
                other => panic!("{other:?}"),
            })
        };
        let EligibleCmd::Add {
            role,
            user,
            group,
            approvers,
            for_at_most,
            ..
        } = parsed("--user corp/ann --approver user:corp/bob --approver group:corp/ops").unwrap()
        else {
            panic!()
        };
        assert_eq!((role.as_str(), for_at_most), ("admin", 3600));
        assert_eq!(json!(user), json!(parse_user("corp/ann").unwrap()));
        assert!(group.is_none());
        let named = ["user:corp/bob", "group:corp/ops"].map(|w| parse_member(w).unwrap());
        assert_eq!(approvers, named);
        for good in [
            "--group corp/dev --approver user:corp/bob --for-at-most 30m",
            "--user corp/ann --approver user:corp/bob --role-owner organization",
        ] {
            assert!(parsed(good).is_ok(), "{good}");
        }
        for bad in [
            "--user corp/ann",
            "--approver user:corp/bob",
            "--user corp/ann --group corp/dev --approver user:corp/bob",
            "--user ann --approver user:corp/bob",
            "--user corp/ann --approver corp/bob",
            "--user corp/ann --approver user:corp/bob --for-at-most 1d",
            "--user corp/ann --approver user:corp/bob --role-owner platform",
        ] {
            assert!(parsed(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn an_eligibility_is_added_on_a_folder() {
        let words =
            "torngat access eligible add --role viewer --user corp/ann --approver user:corp/bob";
        let words = words.split(' ').chain(["--folder", "acme/eng"]);
        let cli = <Cli as clap::Parser>::try_parse_from(words).unwrap();
        let crate::Command::Access(crate::access::AccessCmd::Eligible(EligibleCmd::Add {
            on, ..
        })) = &cli.command
        else {
            panic!()
        };
        let node = on.node(&cli).unwrap();
        assert_eq!(
            json!(node),
            json!({"kind": "folder", "org": "acme", "folder": "eng"})
        );
        assert_eq!(collection(&node).unwrap(), "/v1/orgs/acme/eligibilities");
    }

    /// The hint is for one person alone: a group can have more, and two are what it recommends.
    #[test]
    fn one_person_who_approves_alone_is_told_of() {
        let who = |s: &[&str]| {
            s.iter()
                .map(|s| parse_member(s).unwrap())
                .collect::<Vec<_>>()
        };
        assert!(note_of_one(&who(&["user:corp/bob"])).is_some());
        assert!(note_of_one(&who(&["group:corp/ops"])).is_none());
        assert!(note_of_one(&who(&["user:corp/bob", "user:corp/carl"])).is_none());
    }
}
