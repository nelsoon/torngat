//! `torngat access request`: a role for a time, by an eligibility.

use clap::{Args, Subcommand};
use serde_json::json;
use torngat_api::Name;
use torngat_api::access::CreateAccessRequest;
use torngat_api::iam::Node;
use uuid::Uuid;

use crate::Cli;
use crate::access::On;
use crate::common::{answer, encode, list_all, show_items};
use crate::eligible::parse_time;
use crate::http::Client;
use crate::output;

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
    /// `--org` for all that the eligibility is on; `--project` for that project alone
    #[command(flatten)]
    on: On,
}

/// The path of the requests of the organization that `on` is, or is in.
fn collection(on: &On, cli: &Cli) -> Result<String, String> {
    let node = on.node(cli)?;
    let org: &Name = node.org().ok_or("no organization is named")?;
    Ok(format!("/v1/orgs/{org}/accessRequests"))
}

impl Ask {
    fn body(&self, cli: &Cli) -> Result<CreateAccessRequest, String> {
        let on = self.on.node(cli)?;
        let asked = CreateAccessRequest {
            eligibility: self.eligibility,
            // Of an eligibility on a project, `--org` says only where it is recorded.
            node: matches!(on, Node::Project { .. }).then_some(on),
            seconds: self.seconds,
            reason: self.reason.clone(),
            reference: self.reference.clone(),
        };
        asked.validate().map_err(|e| e.to_string())?;
        Ok(asked)
    }
}

pub(crate) async fn run(c: &Client, cli: &Cli, cmd: &RequestCmd) -> Result<(), String> {
    match cmd {
        RequestCmd::Create(ask) => {
            let body = json!(ask.body(cli)?).to_string().into_bytes();
            let path = collection(&ask.on, cli)?;
            answer(&c.request("POST", &path, Some(body)).await?);
        }
        RequestCmd::List { on } => {
            let all = list_all(c, &collection(on, cli)?).await?;
            show_items(cli, all, &output::ACCESS_REQUESTS);
        }
        RequestCmd::Cancel { id, on } => {
            let path = format!("{}/{}:cancel", collection(on, cli)?, encode(id));
            answer(&c.request("POST", &path, None).await?);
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
            let cli = typed.map_err(|e| e.to_string())?;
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
        for bad in [
            "--org acme".to_owned(),
            "viewer --org acme".to_owned(),
            format!("{ID} --org acme --for 1m"),
            format!("{ID} --org acme --for 25h"),
        ] {
            assert!(body(&bad).is_err(), "{bad}");
        }
    }
}
