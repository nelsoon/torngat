//! `torngat tag`: the tag keys of an organization and their values, and which are attached to the
//! organization or to a project.

use clap::{Args, Subcommand};
use serde_json::json;
use torngat_api::Name;

use crate::Cli;
use crate::access::On;
use crate::common::{
    answer, org_and_project, parse, parse_name, place, print_json, say_of_variable, show_list,
};
use crate::http::Client;
use crate::members::confirm;
use crate::output;
use crate::tenancy::parse_uuid;

/// `ORG/KEY`.
#[derive(Debug, Clone)]
pub(crate) struct KeyName {
    org: Name,
    key: Name,
}

impl KeyName {
    fn path(&self) -> String {
        format!("{}/{}", keys_of(&self.org), self.key)
    }
}

fn keys_of(org: &Name) -> String {
    format!("/v1/orgs/{org}/tagKeys")
}

fn parse_key(s: &str) -> Result<KeyName, &'static str> {
    // Two names, as ORG/PROJECT is.
    let (org, key) = org_and_project(s).ok_or("ORG/KEY, with valid names")?;
    Ok(KeyName { org, key })
}

/// `KEY=VALUE`.
pub(crate) fn parse_tag(s: &str) -> Result<(Name, Name), &'static str> {
    let names = |(key, value)| Some((Name::new(key).ok()?, Name::new(value).ok()?));
    let tag = s.split_once('=').and_then(names);
    tag.ok_or("KEY=VALUE, with valid names")
}

#[derive(Subcommand, Debug)]
pub(crate) enum TagCmd {
    /// The keys of an organization, with their values
    #[command(subcommand)]
    Key(KeyCmd),
    /// The values of a key
    #[command(subcommand)]
    Value(ValueCmd),
    /// The tags that count on the organization or the project: a project has its organization's too
    List {
        #[command(flatten)]
        on: On,
    },
    /// Attach a value of a key, in place of the one attached there of that key
    Attach {
        #[arg(value_name = "KEY=VALUE", value_parser = parse_tag)]
        tag: (Name, Name),
        #[command(flatten)]
        on: On,
    },
    /// Take a tag off
    Detach {
        #[command(flatten)]
        which: Which,
        /// Confirm --all without a terminal: the name of the organization or of the project again
        #[arg(long, value_parser = parse_name, conflicts_with_all = ["key", "key_uid"])]
        confirm: Option<Name>,
        #[command(flatten)]
        on: On,
    },
}

#[derive(Args, Debug)]
#[group(required = true, multiple = false)]
pub(crate) struct Which {
    /// The tag's key
    #[arg(value_parser = parse_name)]
    key: Option<Name>,
    /// The key's UID, as `torngat tag list` shows it for a key that is gone or cannot be read
    #[arg(long, value_name = "UID", value_parser = parse_uuid)]
    key_uid: Option<String>,
    /// All the tags attached there, also when they cannot be read. With --org the organization's own,
    /// not those of its projects. For the organization's emergency account and an
    /// administrator's key only
    #[arg(long)]
    all: bool,
}

#[derive(Subcommand, Debug)]
pub(crate) enum KeyCmd {
    List {
        #[arg(long, value_parser = parse_name)]
        org: Name,
    },
    #[command(visible_alias = "show")]
    Get {
        /// ORG/KEY
        #[arg(value_parser = parse_key)]
        key: KeyName,
    },
    /// Make a key, at most 16 in an organization
    Create {
        /// ORG/KEY
        #[arg(value_parser = parse_key)]
        key: KeyName,
        #[arg(long, default_value = "")]
        description: String,
        /// A value that it begins with. Several (at most 16): the option again, or commas
        #[arg(long = "value", value_delimiter = ',', value_parser = parse_name)]
        values: Vec<Name>,
    },
    /// Delete a key with its values. Refused while one of them is attached
    Delete {
        /// ORG/KEY
        #[arg(value_parser = parse_key)]
        key: KeyName,
    },
}

#[derive(Subcommand, Debug)]
pub(crate) enum ValueCmd {
    /// Add a value to a key, at most 16
    Create {
        /// ORG/KEY
        #[arg(value_parser = parse_key)]
        key: KeyName,
        #[arg(value_parser = parse_name)]
        value: Name,
        #[arg(long, default_value = "")]
        description: String,
    },
    /// Delete a value. Refused while it is attached
    Delete {
        /// ORG/KEY
        #[arg(value_parser = parse_key)]
        key: KeyName,
        #[arg(value_parser = parse_name)]
        value: Name,
    },
}

pub(crate) async fn run(c: &Client, cli: &Cli, cmd: &TagCmd) -> Result<(), String> {
    let done = match cmd {
        TagCmd::Key(cmd) => return key(c, cli, cmd).await,
        TagCmd::Value(ValueCmd::Create {
            key,
            value,
            description,
        }) => {
            let body = json!({"name": value, "description": description});
            let path = format!("{}/values", key.path());
            let body = body.to_string().into_bytes();
            c.request("POST", &path, Some(body)).await?
        }
        TagCmd::Value(ValueCmd::Delete { key, value }) => {
            let path = format!("{}/values/{value}", key.path());
            c.request("DELETE", &path, None).await?
        }
        TagCmd::List { on } => {
            let path = format!("{}/tagBindings", on.path(cli)?);
            return show_list(c, cli, &path, &output::TAGS).await;
        }
        TagCmd::Attach {
            tag: (key, value),
            on,
        } => {
            let node = on.path(cli)?;
            if on.of_variable(cli) {
                // It can take the place of another value of the key.
                say_of_variable(&format!("attaching {key}={value} to"), &node);
            }
            let path = format!("{node}/tagBindings");
            let body = json!({"key": key, "value": value}).to_string();
            c.request("POST", &path, Some(body.into_bytes())).await?
        }
        TagCmd::Detach { which, confirm, on } => {
            let node = if which.all {
                on.typed_path(cli)?
            } else {
                on.path(cli)?
            };
            let path = detach_path(which, &node, confirm.as_ref())?;
            if on.of_variable(cli) {
                say_of_variable("deleting", &path);
            }
            c.request("DELETE", &path, None).await?
        }
    };
    answer(&done);
    Ok(())
}

/// Where the delete of `which` of the tags on `on`, the path of an organization or a project, is
/// sent. All of them only once that is confirmed.
fn detach_path(which: &Which, on: &str, confirmed: Option<&Name>) -> Result<String, String> {
    if let Some(key) = &which.key {
        return Ok(format!("{on}/tagBindings/{key}"));
    }
    if let Some(uid) = &which.key_uid {
        return Ok(format!("{on}/tagBindings?key_uid={uid}"));
    }
    let what = if on.contains("/projects/") {
        "project"
    } else {
        "organization"
    };
    let name = on.rsplit('/').next().unwrap_or_default();
    let name = Name::new(name).map_err(|e| e.to_string())?;
    if confirmed.is_none() {
        eprintln!("this takes off all the tags of {}", place(on));
    }
    confirm((what, &name), confirmed)?;
    Ok(format!("{on}/tagBindings?all=true"))
}

async fn key(c: &Client, cli: &Cli, cmd: &KeyCmd) -> Result<(), String> {
    match cmd {
        KeyCmd::List { org } => show_list(c, cli, &keys_of(org), &output::TAG_KEYS).await?,
        KeyCmd::Get { key } => print_json(&parse(&c.request("GET", &key.path(), None).await?)?),
        KeyCmd::Create {
            key,
            description,
            values,
        } => {
            let values: Vec<_> = values.iter().map(|v| json!({ "name": v })).collect();
            let body = json!({"name": key.key, "description": description, "values": values});
            let body = body.to_string().into_bytes();
            answer(&c.request("POST", &keys_of(&key.org), Some(body)).await?);
        }
        KeyCmd::Delete { key } => answer(&c.request("DELETE", &key.path(), None).await?),
    }
    Ok(())
}
