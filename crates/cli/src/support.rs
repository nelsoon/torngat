//! `torngat support`: an administrator asks an organization for access, which it approves or not. For the
//! operator.

use clap::{Args, Subcommand};
use serde_json::json;
use torngat_api::Name;
use torngat_api::access::{CreateSupportRequest, SupportRole};
use torngat_api::iam::Node;

use crate::common::{answer, encode, list_all, org_and_project, parse_name, show_items};
use crate::eligible::parse_time;
use crate::http::Client;
use crate::{Cli, output};

#[derive(Subcommand, Debug)]
pub(crate) enum SupportCmd {
    /// Ask an organization for access to it, or to one of its projects. It gives nothing until the
    /// organization approves; then every administrator's key has it, until its time is over
    Request(Ask),
    /// What support asked an organization for, and what became of it
    List {
        #[arg(value_parser = parse_name)]
        org: Name,
    },
    /// One request
    Show {
        #[arg(value_parser = parse_name)]
        org: Name,
        /// The ID that `torngat support list` shows
        #[arg(value_parser = clap::builder::NonEmptyStringValueParser::new())]
        id: String,
    },
    /// Take back a request that was not answered
    Cancel {
        #[arg(value_parser = parse_name)]
        org: Name,
        /// The ID that `torngat support list` shows
        #[arg(value_parser = clap::builder::NonEmptyStringValueParser::new())]
        id: String,
    },
    /// End an access before its time, for every administrator's key
    Revoke {
        #[arg(value_parser = parse_name)]
        org: Name,
        /// The ID that `torngat support list` shows
        #[arg(value_parser = clap::builder::NonEmptyStringValueParser::new())]
        id: String,
    },
}

/// What is asked for.
#[derive(Args, Debug)]
pub(crate) struct Ask {
    /// ORG for the organization and all its projects, or ORG/PROJECT
    #[arg(value_parser = parse_place)]
    place: Node,
    /// `viewer` reads; `editor` also changes and deletes
    #[arg(long, default_value = "viewer", value_parser = parse_role)]
    role: SupportRole,
    /// Why, for the organization, at most 500 bytes
    #[arg(long)]
    reason: String,
    /// What it is about, a ticket's number for example. The organization reads it too
    #[arg(long)]
    reference: Option<String>,
    /// How long the access is needed, 5m to 24h; an hour if left out
    #[arg(long = "for", value_name = "TIME", value_parser = parse_time)]
    seconds: Option<u32>,
}

fn parse_place(s: &str) -> Result<Node, &'static str> {
    if let Some((org, project)) = org_and_project(s) {
        return Ok(Node::Project { org, project });
    }
    let org = Name::new(s).map_err(|_| "ORG or ORG/PROJECT, with valid names")?;
    Ok(Node::Organization { org })
}

pub(crate) fn parse_role(s: &str) -> Result<SupportRole, &'static str> {
    let all = [SupportRole::Viewer, SupportRole::Editor];
    let named = all.into_iter().find(|r| r.as_str() == s);
    named.ok_or("viewer or editor")
}

fn collection(org: &Name) -> String {
    format!("/v1/platform/organizations/{org}/accessRequests")
}

impl Ask {
    /// The path of the organization's requests, and the body.
    fn sent(&self) -> Result<(String, CreateSupportRequest), String> {
        let asked = CreateSupportRequest {
            role: self.role,
            node: matches!(self.place, Node::Project { .. }).then(|| self.place.clone()),
            seconds: self.seconds,
            reason: self.reason.clone(),
            reference: self.reference.clone(),
        };
        asked.validate().map_err(|e| e.to_string())?;
        let org = self.place.org().ok_or("no organization is named")?;
        Ok((collection(org), asked))
    }
}

pub(crate) async fn run(c: &Client, cli: &Cli, cmd: &SupportCmd) -> Result<(), String> {
    let (method, path, body) = match cmd {
        SupportCmd::Request(ask) => {
            let (path, asked) = ask.sent()?;
            ("POST", path, Some(json!(asked).to_string().into_bytes()))
        }
        SupportCmd::List { org } => {
            let all = list_all(c, &collection(org)).await?;
            show_items(cli, all, &output::SUPPORT_REQUESTS);
            return Ok(());
        }
        SupportCmd::Show { org, id } => {
            ("GET", format!("{}/{}", collection(org), encode(id)), None)
        }
        SupportCmd::Cancel { org, id } => {
            let path = format!("{}/{}:cancel", collection(org), encode(id));
            ("POST", path, None)
        }
        SupportCmd::Revoke { org, id } => {
            let path = format!("{}/{}:revoke", collection(org), encode(id));
            ("POST", path, None)
        }
    };
    answer(&c.request(method, &path, body).await?);
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    /// What is typed is what is asked: on an organization or a project of it, to read if nothing else is said.
    #[test]
    fn what_support_asks_for_is_typed() {
        let asked = |args: &str| {
            let words = format!("torngat support request {args} --reason full");
            let typed = <Cli as clap::Parser>::try_parse_from(words.split(' '));
            let cli = typed.map_err(|e| e.to_string())?;
            let crate::Command::Support(SupportCmd::Request(ask)) = &cli.command else {
                panic!("{:?}", cli.command);
            };
            ask.sent().map(|(path, body)| {
                assert_eq!(path, "/v1/platform/organizations/acme/accessRequests");
                json!(body)
            })
        };
        let whole = json!({"role": "viewer", "reason": "full"});
        assert_eq!(asked("acme").unwrap(), whole);
        let typed = "acme/web --role editor --for 30m --reference T-1";
        assert_eq!(
            asked(typed).unwrap(),
            json!({
                "role": "editor", "reason": "full", "reference": "T-1", "seconds": 1800,
                "node": {"kind": "project", "org": "acme", "project": "web"},
            })
        );
        for bad in [
            "",
            "Acme",
            "acme/web/x",
            "acme --role admin",
            "acme --for 1m",
        ] {
            assert!(asked(bad).is_err(), "{bad}");
        }
    }
}
