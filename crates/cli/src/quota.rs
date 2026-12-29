//! `torngat quota`: how much organizations may have, and what they hold. For the operator. And the limits
//! that an organization sets its own projects ([`ProjectLimits`]).

use clap::{Args, Subcommand};
use serde_json::{Value, json};
use torngat_api::Name;

use crate::common::{list_all, parse, parse_name, print_json, show_items};
use crate::http::Client;
use crate::settings::change_setting;
use crate::{Cli, output};

const QUOTAS: &str = "/v1/platform/quotas";
const DEFAULTS: &str = "/v1/platform/settings/quotas";

#[derive(Subcommand, Debug)]
pub(crate) enum QuotaCmd {
    /// What each organization holds, and the most that it may (used/limit)
    List,
    /// The limits of one organization, and what it holds
    Get {
        #[arg(value_parser = parse_name)]
        org: Name,
        /// Count the organization's records again, not only what changed since they were counted
        #[arg(long)]
        recount: bool,
    },
    /// Set limits of one organization; those not given stay. A limit below what it holds deletes and
    /// stops nothing: nothing more of it can be made
    Set {
        #[arg(value_parser = parse_name)]
        org: Name,
        #[command(flatten)]
        limits: Box<Limits>,
    },
    /// Give one organization the defaults again, for all its limits
    Reset {
        #[arg(value_parser = parse_name)]
        org: Name,
    },
    /// The limits of the organizations that have none of their own
    #[command(subcommand)]
    Defaults(DefaultsCmd),
}

#[derive(Subcommand, Debug)]
pub(crate) enum DefaultsCmd {
    /// Show them
    Get,
    /// Set some of them; those not given stay
    Set(Box<Limits>),
}

/// Each a number, "unlimited", or "default" to have no limit of its own.
#[derive(Args, Debug)]
#[group(required = true, multiple = true)]
pub(crate) struct Limits {
    /// Instances, running or not: a number, "unlimited" or "default", as each limit
    #[arg(long, value_name = "LIMIT", value_parser = limit)]
    instances: Option<Value>,
    /// vCPUs of the instances that run or are to run
    #[arg(long, value_name = "LIMIT", value_parser = limit)]
    vcpus: Option<Value>,
    /// Memory of the same instances, in MiB
    #[arg(long, value_name = "LIMIT", value_parser = limit)]
    memory_mib: Option<Value>,
    /// Volumes, but not the boot disk of an instance
    #[arg(long, value_name = "LIMIT", value_parser = limit)]
    volumes: Option<Value>,
    /// Size of all volumes and boot disks, in GiB
    #[arg(long, value_name = "LIMIT", value_parser = limit)]
    storage_gib: Option<Value>,
    /// Images
    #[arg(long, value_name = "LIMIT", value_parser = limit)]
    images: Option<Value>,
    /// Networks
    #[arg(long, value_name = "LIMIT", value_parser = limit)]
    networks: Option<Value>,
    /// Projects
    #[arg(long, value_name = "LIMIT", value_parser = limit)]
    projects: Option<Value>,
}

/// The limit that `said` is, as the API has it; null for "default".
fn limit(said: &str) -> Result<Value, String> {
    match said {
        "default" => Ok(Value::Null),
        "unlimited" => Ok(said.into()),
        number => match number.parse::<u64>() {
            Ok(most) => Ok(most.into()),
            Err(_) => Err("not a number, \"unlimited\" or \"default\"".into()),
        },
    }
}

/// Each a number, or "none".
#[derive(Args, Debug)]
#[group(required = true, multiple = true)]
pub(crate) struct ProjectLimits {
    /// Instances, running or not: a number, or "none", as each limit
    #[arg(long, value_name = "LIMIT", value_parser = project_limit)]
    instances: Option<Value>,
    /// vCPUs of the instances that run or are to run
    #[arg(long, value_name = "LIMIT", value_parser = project_limit)]
    vcpus: Option<Value>,
    /// Memory of the same instances, in MiB
    #[arg(long, value_name = "LIMIT", value_parser = project_limit)]
    memory_mib: Option<Value>,
    /// Volumes, but not the boot disk of an instance
    #[arg(long, value_name = "LIMIT", value_parser = project_limit)]
    volumes: Option<Value>,
    /// Size of all volumes and boot disks, in GiB
    #[arg(long, value_name = "LIMIT", value_parser = project_limit)]
    storage_gib: Option<Value>,
    /// Images
    #[arg(long, value_name = "LIMIT", value_parser = project_limit)]
    images: Option<Value>,
    /// Networks
    #[arg(long, value_name = "LIMIT", value_parser = project_limit)]
    networks: Option<Value>,
}

/// The limit that `said` is, as the API has it; null for "none".
fn project_limit(said: &str) -> Result<Value, String> {
    match said {
        "none" => Ok(Value::Null),
        number => match number.parse::<u64>() {
            Ok(most) => Ok(most.into()),
            Err(_) => Err("not a number, nor \"none\"".into()),
        },
    }
}

impl ProjectLimits {
    /// Sets them at `path`, the quota of one project.
    pub(crate) async fn set(&self, c: &Client, path: &str) -> Result<Value, String> {
        let given = [
            &self.instances,
            &self.vcpus,
            &self.memory_mib,
            &self.volumes,
            &self.storage_gib,
            &self.images,
            &self.networks,
        ];
        set(c, path, &given, "are none").await
    }
}

/// Sets the limits `given`, in the order of [`output::QUOTA_NAMES`], at `path`, on the condition that what
/// is there is still what is read here. `others`: what those not given are when what is there cannot be read.
async fn set(
    c: &Client,
    path: &str,
    given: &[&Option<Value>],
    others: &str,
) -> Result<Value, String> {
    change_setting(c, path, |now| {
        if now["unreadable"] == true {
            eprintln!("The limits that were set cannot be read: those not given now {others}.");
        }
        let mut limits = now["limits"].take();
        for (name, limit) in output::QUOTA_NAMES.into_iter().zip(given) {
            if let Some(limit) = limit {
                limits[name] = limit.clone();
            }
        }
        *now = json!({"limits": limits, "etag": now["etag"]});
        Ok(())
    })
    .await
}

impl Limits {
    /// Sets them at `path`: an organization's, or the defaults.
    async fn set(&self, c: &Client, path: &str) -> Result<Value, String> {
        let given = [
            &self.instances,
            &self.vcpus,
            &self.memory_mib,
            &self.volumes,
            &self.storage_gib,
            &self.images,
            &self.networks,
            &self.projects,
        ];
        let others = match path {
            DEFAULTS => "are the ones that the platform comes with",
            _ => "follow the defaults",
        };
        set(c, path, &given, others).await
    }
}

pub(crate) async fn quota(c: &Client, cli: &Cli, cmd: &QuotaCmd) -> Result<(), String> {
    let of = |org: &Name| format!("{QUOTAS}/{org}");
    let shown = match cmd {
        QuotaCmd::List => {
            let quotas = list_all(c, QUOTAS).await?;
            for warning in alarms(&quotas) {
                eprintln!("{warning}");
            }
            let warnings = warnings(&quotas);
            show_items(cli, quotas, &output::QUOTAS);
            for warning in warnings {
                eprintln!("{warning}");
            }
            return Ok(());
        }
        QuotaCmd::Get { org, recount } => {
            let path = format!("{}?recount={recount}", of(org));
            parse(&c.request("GET", &path, None).await?)?
        }
        QuotaCmd::Set { org, limits } => limits.set(c, &of(org)).await?,
        QuotaCmd::Reset { org } => parse(&c.request("DELETE", &of(org), None).await?)?,
        QuotaCmd::Defaults(DefaultsCmd::Get) => parse(&c.request("GET", DEFAULTS, None).await?)?,
        QuotaCmd::Defaults(DefaultsCmd::Set(limits)) => limits.set(c, DEFAULTS).await?,
    };
    print_json(&shown);
    Ok(())
}

/// What is said before the table: limits that cannot be read, which keep organizations from making more.
fn alarms(quotas: &[Value]) -> Vec<String> {
    let (own, others): (Vec<&Value>, Vec<&Value>) =
        quotas.iter().partition(|q| q["unreadable"] == true);
    let mut alarms = Vec::new();
    if !own.is_empty() {
        let names = own.iter().filter_map(|q| q["organization"].as_str());
        let names = names.collect::<Vec<_>>().join(", ");
        alarms.push(format!(
            "WARNING: the limits of {names} cannot be read, and nothing more can be made there. Set \
             them again (torngat quota set), or go back to the defaults (torngat quota reset)."
        ));
    }
    let lacks = |q: &&Value| output::QUOTA_NAMES.map(|name| q["in_force"][name].is_null());
    if others.iter().any(|q| lacks(q).contains(&true)) {
        alarms.push(
            "WARNING: the default limits cannot be read, and nothing more can be made of what follows \
             them (/?). Set them again: torngat quota defaults set."
                .into(),
        );
    }
    alarms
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
    let over = count(|q| q["over"].as_array().is_some_and(|names| !names.is_empty()));
    if over > 0 {
        warnings.push(format!(
            "{over} of them hold more than they may: nothing of it is deleted or stopped, and nothing \
             more of it can be made."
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
        let over = json!({"usage": {"unreadable": 0}, "over": ["vcpus"]});
        let said = warnings(&[counted(0), over]);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].starts_with("1 of them hold more than they may"));
    }

    /// Limits that cannot be read are said by whose they are: an organization's own, by its name, or the
    /// defaults, once.
    #[test]
    fn limits_that_cannot_be_read_are_said_first() {
        let all = output::QUOTA_NAMES.map(|name| (name.to_owned(), json!(1)));
        let all = Value::Object(all.into_iter().collect());
        let good = json!({"organization": "a", "in_force": all});
        let own = |org: &str| json!({"organization": org, "in_force": {}, "unreadable": true});
        let follows = json!({"organization": "d", "in_force": {"vcpus": 1}});
        assert!(alarms(std::slice::from_ref(&good)).is_empty());
        let said = alarms(&[good.clone(), own("b"), own("c")]);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].starts_with("WARNING: the limits of b, c cannot be read"));
        let said = alarms(&[good, follows.clone(), follows]);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].starts_with("WARNING: the default limits cannot be read"));
    }

    #[test]
    fn a_limit_is_a_number_or_one_of_two_words() {
        assert_eq!(limit("0"), Ok(json!(0)));
        assert_eq!(limit("unlimited"), Ok(json!("unlimited")));
        assert_eq!(limit("default"), Ok(Value::Null));
        for bad in ["", "-1", "1.5", "4k", "none"] {
            assert!(limit(bad).is_err(), "{bad}");
        }
    }
}
