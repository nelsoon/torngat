//! `torngat quota`: what organizations hold, as a quota counts it. For the operator.

use clap::Subcommand;
use serde_json::Value;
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
            let warnings = warnings(&quotas);
            show_items(cli, quotas, &output::QUOTAS);
            for warning in warnings {
                eprintln!("{warning}");
            }
        }
        QuotaCmd::Usage { org, recount } => {
            let path = format!("{QUOTAS}/{org}?recount={recount}");
            print_json(&parse(&c.request("GET", &path, None).await?)?);
        }
    }
    Ok(())
}

/// What the table of `quotas` cannot say by itself.
fn warnings(quotas: &[Value]) -> Vec<String> {
    let count = |of: fn(&Value) -> bool| quotas.iter().filter(|q| of(q)).count();
    let mut warnings = Vec::new();
    let unknown = count(|q| q["usage"].is_null());
    if unknown > 0 {
        warnings.push(format!(
            "What {unknown} of them hold is not known now (-): list them again, and look in the \
             controller's log if it stays."
        ));
    }
    let unreadable = count(|q| q["usage"]["unreadable"].as_u64() > Some(0));
    if unreadable > 0 {
        warnings.push(format!(
            "{unreadable} of them have records that the server cannot read: they may hold more than is \
             shown. The controller's log names the records."
        ));
    }
    warnings
}

#[cfg(test)]
mod tests {
    #![allow(clippy::panic)]
    use serde_json::json;

    use super::*;

    #[test]
    fn a_table_with_what_is_not_known_or_not_read_says_so() {
        let counted = |unreadable: u64| json!({"usage": {"unreadable": unreadable}});
        let unknown = json!({"organization": "b"});
        assert!(warnings(&[counted(0)]).is_empty());
        let said = warnings(&[counted(0), unknown, counted(2), counted(1)]);
        let [unknown, unreadable] = said.as_slice() else {
            panic!("{said:?}");
        };
        assert!(
            unknown.starts_with("What 1 of them hold is not known now (-)"),
            "{unknown}"
        );
        assert!(
            unreadable.starts_with("2 of them have records that the server cannot read"),
            "{unreadable}"
        );
    }
}
