//! `torngat access request`: a role for a time, by an eligibility.

use clap::{Args, Subcommand};
use serde_json::{Value, json};
use torngat_api::Name;
use torngat_api::access::{ApproveAccessRequest, CreateAccessRequest, SupportRole};
use torngat_api::iam::Node;
use uuid::Uuid;

use crate::Cli;
use crate::access::{On, Where};
use crate::common::{answer, encode, list_all, parse, show_items};
use crate::eligible::parse_time;
use crate::http::Client;
use crate::output;
use crate::support::parse_role;

#[derive(Subcommand, Debug)]
pub(crate) enum RequestCmd {
    /// Ask for a role for a time, by an eligibility that names you. It gives nothing until somebody whom
    /// the eligibility names approves
    Create(Ask),
    /// The requests of the organization; without the permission for all, those that you asked for or
    /// approve
    List {
        #[command(flatten)]
        on: On,
    },
    /// Give the role that was asked for, until its time is over: for the approvers that the eligibility
    /// names, and never for who asked. A request of the platform's support is approved by an `admin` of
    /// the organization. `--for`, `--folder`, `--project` and `--role` give less. It shows the request first, and
    /// approves nothing if that changed meanwhile.
    /// Who gets `admin` can give roles to others meanwhile, and those keep them
    Approve {
        /// The ID that `torngat access request list` shows
        #[arg(value_parser = clap::builder::NonEmptyStringValueParser::new())]
        id: String,
        /// How long the role is given, 5m to 24h; as long as was asked if left out
        #[arg(long = "for", value_name = "TIME", value_parser = parse_time)]
        seconds: Option<u32>,
        /// `viewer` where the platform's support asks for `editor`: it reads and changes nothing
        #[arg(long, value_parser = parse_role)]
        role: Option<SupportRole>,
        /// `--org` for all that was asked for; `--folder` or `--project` for that folder or project alone
        #[command(flatten)]
        on: Where,
    },
    /// Deny a request that is pending: for the approvers that the eligibility names, and of the platform's
    /// support for an `admin` of the organization
    Deny {
        /// The ID that `torngat access request list` shows
        #[arg(value_parser = clap::builder::NonEmptyStringValueParser::new())]
        id: String,
        #[command(flatten)]
        on: On,
    },
    /// End a role before its time: your own, one that you may approve, or as an `admin` any
    Revoke {
        /// The ID that `torngat access request list` shows
        #[arg(value_parser = clap::builder::NonEmptyStringValueParser::new())]
        id: String,
        #[command(flatten)]
        on: On,
    },
    /// Cancel a request that is pending: your own, one that you may approve, or as an `admin` any
    Cancel {
        /// The ID that `torngat access request list` shows
        #[arg(value_parser = clap::builder::NonEmptyStringValueParser::new())]
        id: String,
        #[command(flatten)]
        on: On,
    },
}

/// What is asked for.
#[derive(Args, Debug)]
pub(crate) struct Ask {
    /// The ID of an eligibility that names you, as `torngat access eligible list` shows it
    eligibility: Uuid,
    /// Why, for who approves
    #[arg(long)]
    reason: String,
    /// What it is about, a ticket's number for example
    #[arg(long)]
    reference: Option<String>,
    /// How long you need the role, 5m to 24h; the longest that the eligibility allows if left out
    #[arg(long = "for", value_name = "TIME", value_parser = parse_time)]
    seconds: Option<u32>,
    /// `--org` for all that the eligibility is on; `--folder` or `--project` for that folder or project alone
    #[command(flatten)]
    on: Where,
}

/// The path of the requests of the organization that `node` is, or is in.
fn collection(node: &Node) -> Result<String, String> {
    let org: &Name = node.org().ok_or("no organization is named")?;
    Ok(format!("/v1/orgs/{org}/accessRequests"))
}

impl Ask {
    fn body(&self, cli: &Cli) -> Result<CreateAccessRequest, String> {
        let asked = CreateAccessRequest {
            eligibility: self.eligibility,
            node: part(self.on.node(cli)?),
            seconds: self.seconds,
            reason: self.reason.clone(),
            reference: self.reference.clone(),
        };
        asked.validate().map_err(|e| e.to_string())?;
        Ok(asked)
    }
}

/// `on`, where it is less than all that is asked for: `--org` says only where that is recorded.
fn part(on: Node) -> Option<Node> {
    Some(on).filter(|on| !matches!(on, Node::Organization { .. }))
}

/// The path of what is done, `how`, to the request `id` of the organization that `node` is, or is in.
fn one(node: &Node, id: &str, how: &str) -> Result<String, String> {
    Ok(format!("{}/{}:{how}", collection(node)?, encode(id)))
}

/// What to know before a request is approved, on stderr: of support's for `editor`, what that lets them do.
fn tell(one: &Value) {
    if let (Some(id), Some(notice)) = (one["uid"].as_str(), one["notice"].as_str()) {
        eprintln!("{}: {}", output::one_line(id), output::one_line(notice));
    }
}

/// What is approved of the request that was `read`: that one, and no other that was written in its place since.
fn less(
    read: &Value,
    (seconds, role): (Option<u32>, Option<SupportRole>),
    on: Node,
) -> Result<ApproveAccessRequest, String> {
    let less = ApproveAccessRequest {
        node: part(on),
        seconds,
        role,
        etag: Some(
            serde_json::from_value(read["etag"].clone()).map_err(|_| "the request has no etag")?,
        ),
    };
    less.validate().map_err(|e| e.to_string())?;
    Ok(less)
}

pub(crate) async fn run(c: &Client, cli: &Cli, cmd: &RequestCmd) -> Result<(), String> {
    match cmd {
        RequestCmd::Create(ask) => {
            let body = json!(ask.body(cli)?).to_string().into_bytes();
            let path = collection(&ask.on.node(cli)?)?;
            answer(&c.request("POST", &path, Some(body)).await?);
        }
        RequestCmd::List { on } => {
            let all = list_all(c, &collection(&on.node(cli)?)?).await?;
            all.iter().for_each(tell);
            show_items(cli, all, &output::ACCESS_REQUESTS);
        }
        RequestCmd::Approve {
            id,
            seconds,
            role,
            on,
        } => {
            let on = on.node(cli)?;
            let one_read = format!("{}/{}", collection(&on)?, encode(id));
            let path = one(&on, id, "approve")?;
            let read = parse(&c.request("GET", &one_read, None).await?)?;
            let less = less(&read, (*seconds, *role), on)?;
            eprint!(
                "{}",
                output::render(&output::ACCESS_REQUESTS, std::slice::from_ref(&read))
            );
            tell(&read);
            let less = json!(less).to_string().into_bytes();
            answer(&c.request("POST", &path, Some(less)).await?);
        }
        RequestCmd::Deny { id, on } => {
            answer(
                &c.request("POST", &one(&on.node(cli)?, id, "deny")?, None)
                    .await?,
            );
        }
        RequestCmd::Revoke { id, on } => {
            answer(
                &c.request("POST", &one(&on.node(cli)?, id, "revoke")?, None)
                    .await?,
            );
        }
        RequestCmd::Cancel { id, on } => {
            answer(
                &c.request("POST", &one(&on.node(cli)?, id, "cancel")?, None)
                    .await?,
            );
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    /// What is typed is what is asked: on the whole of what the eligibility is on, or on a project.
    #[test]
    fn what_asks_for_a_role_is_typed() {
        const ID: &str = "0f8c2f0e-6c1d-4a55-8a53-0d8f0c7f9b11";
        let body = |args: &str| {
            let words = format!("torngat access request create {args} --reason full");
            let typed = <Cli as clap::Parser>::try_parse_from(words.split(' '));
            let mut cli = typed.map_err(|e| e.to_string())?;
            // As `main` says of it.
            cli.project_typed = args.contains("--project");
            use crate::access::AccessCmd;
            let crate::Command::Access(AccessCmd::Request(RequestCmd::Create(ask))) = &cli.command
            else {
                panic!("{:?}", cli.command);
            };
            ask.body(&cli).map(|b| json!(b))
        };
        assert_eq!(
            body(&format!("{ID} --org acme")).unwrap(),
            json!({"eligibility": ID, "reason": "full"})
        );
        let typed = format!("{ID} --project acme/web --for 30m --reference T-1");
        assert_eq!(
            body(&typed).unwrap(),
            json!({
                "eligibility": ID, "reason": "full", "reference": "T-1", "seconds": 1800,
                "node": {"kind": "project", "org": "acme", "project": "web"},
            })
        );
        assert_eq!(
            body(&format!("{ID} --folder acme/eng")).unwrap(),
            json!({
                "eligibility": ID, "reason": "full",
                "node": {"kind": "folder", "org": "acme", "folder": "eng"},
            })
        );
        for bad in [
            "--org acme".to_owned(),
            "viewer --org acme".to_owned(),
            format!("{ID} --org acme --folder acme/eng"),
            format!("{ID} --project acme/web --folder acme/eng"),
            format!("{ID} --folder eng"),
            format!("{ID} --org acme --for 1m"),
            format!("{ID} --org acme --for 25h"),
        ] {
            assert!(body(&bad).is_err(), "{bad}");
        }
    }

    /// Whoever approves gives all that was asked, or a shorter time or one project of it, of the request as it
    /// was read.
    #[test]
    fn what_is_approved_is_typed() {
        let body = |args: &str| {
            let words = format!("torngat access request approve r1 {args}");
            let typed = <Cli as clap::Parser>::try_parse_from(words.split(' '));
            let cli = typed.map_err(|e| e.to_string())?;
            use crate::access::AccessCmd;
            let crate::Command::Access(AccessCmd::Request(cmd)) = &cli.command else {
                panic!("{:?}", cli.command);
            };
            let RequestCmd::Approve {
                id,
                seconds,
                role,
                on,
            } = cmd
            else {
                panic!("{cmd:?}");
            };
            let on = on.node(&cli)?;
            let path = one(&on, id, "approve").unwrap();
            assert_eq!(path, "/v1/orgs/acme/accessRequests/r1:approve");
            let read = json!({"uid": "r1", "etag": "7"});
            assert!(less(&json!({}), (*seconds, *role), on.clone()).is_err());
            less(&read, (*seconds, *role), on).map(|b| json!(b))
        };
        assert_eq!(body("--org acme").unwrap(), json!({"etag": "7"}));
        let node = json!({"kind": "project", "org": "acme", "project": "web"});
        assert_eq!(
            body("--project acme/web --for 5m").unwrap(),
            json!({"seconds": 300, "node": node, "etag": "7"})
        );
        let node = json!({"kind": "folder", "org": "acme", "folder": "eng"});
        assert_eq!(
            body("--folder acme/eng").unwrap(),
            json!({"node": node, "etag": "7"})
        );
        assert_eq!(
            body("--org acme --role viewer").unwrap(),
            json!({"role": "viewer", "etag": "7"})
        );
        assert!(body("--org acme --for 1m").is_err());
        assert!(body("--org acme --role admin").is_err());
    }
}
