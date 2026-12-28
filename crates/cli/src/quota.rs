//! `torngat quota`: what organizations hold, as a quota counts it. For the operator.

use clap::Subcommand;
use torngat_api::Name;

use crate::common::{list_all, parse, parse_name, print_json, show_items};
use crate::http::Client;
use crate::{Cli, output};

const QUOTAS: &str = "/v1/platform/quotas";

#[derive(Subcommand, Debug)]
pub(crate) enum QuotaCmd {
    /// What each organization holds
    List,
    /// What one organization holds
    Usage {
        #[arg(value_parser = parse_name)]
        org: Name,
        /// Count the organization's records again, not only what changed since they were counted
        #[arg(long)]
        recount: bool,
    },
}

pub(crate) async fn quota(c: &Client, cli: &Cli, cmd: &QuotaCmd) -> Result<(), String> {
    match cmd {
        QuotaCmd::List => {
            let quotas = list_all(c, QUOTAS).await?;
            let count =
                |of: fn(&serde_json::Value) -> bool| quotas.iter().filter(|q| of(q)).count();
            let unknown = count(|q| q["usage"].is_null());
            let unreadable = count(|q| q["usage"]["unreadable"].as_u64() > Some(0));
            show_items(cli, quotas, &output::QUOTAS);
            if unknown > 0 {
                eprintln!("{unknown} of them are still being counted (-): list them again.");
            }
            if unreadable > 0 {
                eprintln!(
                    "{unreadable} of them have records that the server cannot read: they may hold more \
                     than is shown. The controller's log names the records."
                );
            }
        }
        QuotaCmd::Usage { org, recount } => {
            let path = format!("{QUOTAS}/{org}?recount={recount}");
            print_json(&parse(&c.request("GET", &path, None).await?)?);
        }
    }
    Ok(())
}
