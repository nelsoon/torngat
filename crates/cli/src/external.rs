//! `torngat external-org`: whose people an organization lets in, and to whom it lets its own out.
//!
//! An agreement is always named with the organization that says it, `ORG/OTHER`: a variable set for
//! something else does not choose it.

use clap::{ArgGroup, Args, Subcommand};
use serde_json::json;
use torngat_api::Name;
use torngat_api::external::PutExternalAgreementRequest;

use crate::Cli;
use crate::common::{answer, list_all, parse, parse_name, print_json, show_items};
use crate::http::Client;
use crate::output;

/// `ORG/OTHER`: what `ORG` says of `OTHER`.
#[derive(Debug, Clone)]
struct Between {
    org: Name,
    other: Name,
}

fn parse_between(s: &str) -> Result<Between, &'static str> {
    const FORM: &str = "ORG/OTHER, two names of organizations";
    let (org, other) = s.split_once('/').ok_or(FORM)?;
    Ok(Between {
        org: Name::new(org).map_err(|_| FORM)?,
        other: Name::new(other).map_err(|_| FORM)?,
    })
}

#[derive(Args, Debug)]
pub(crate) struct One {
    /// ORG/OTHER: what ORG says of OTHER
    #[arg(value_parser = parse_between)]
    name: Between,
}

impl One {
    fn path(&self) -> String {
        format!("{}/{}", collection(&self.name.org), self.name.other)
    }
}

fn collection(org: &Name) -> String {
    format!("/v1/orgs/{org}/externalOrganizations")
}

#[derive(Subcommand, Debug)]
pub(crate) enum ExternalCmd {
    /// What an organization says of others, and whether they agree (`agreed`, `waiting`)
    List {
        #[arg(long, value_parser = parse_name)]
        org: Name,
    },
    #[command(visible_alias = "show")]
    Get(One),
    /// Say it, in place of what was said before: what is not given here is not allowed any more. It
    /// counts once the administrator of the other organization says the other half: whoever gets that
    /// name, if nobody has it yet. While ORG is suspended nothing is set, only deleted
    #[command(group = ArgGroup::new("ways").required(true).multiple(true))]
    Set {
        #[command(flatten)]
        one: One,
        /// The people of OTHER may come into ORG, and its service accounts that you trust one
        /// by one: a role in ORG is what lets them do something
        #[arg(long = "inbound", group = "ways")]
        inbound_access: bool,
        /// The people of ORG may go to OTHER, and its service accounts
        #[arg(long = "outbound", group = "ways")]
        outbound_access: bool,
    },
    /// Take back all that ORG says of OTHER, both ways. Works while ORG is suspended too
    Delete(One),
}

pub(crate) async fn run(c: &Client, cli: &Cli, cmd: &ExternalCmd) -> Result<(), String> {
    if cli.project_typed {
        return Err("--project is not for this: an agreement is of the whole organization".into());
    }
    match cmd {
        ExternalCmd::List { org } => {
            let said = list_all(c, &collection(org)).await?;
            show_items(cli, said, &output::EXTERNAL);
        }
        ExternalCmd::Get(one) => {
            print_json(&parse(&c.request("GET", &one.path(), None).await?)?);
        }
        ExternalCmd::Set {
            one,
            inbound_access,
            outbound_access,
        } => {
            let asked = PutExternalAgreementRequest {
                inbound_access: *inbound_access,
                outbound_access: *outbound_access,
                etag: None,
            };
            let Between { org, other } = &one.name;
            asked
                .validate_between(org, other)
                .map_err(|e| e.to_string())?;
            let body = json!(asked).to_string().into_bytes();
            answer(&c.request("PUT", &one.path(), Some(body)).await?);
        }
        ExternalCmd::Delete(one) => {
            answer(&c.request("DELETE", &one.path(), None).await?);
        }
    }
    Ok(())
}
