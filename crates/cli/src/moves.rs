//! `torngat project move` and `torngat folder move` (#559). A move changes who has access, so the role
//! bindings that end or begin to count in what is moved are shown first, then it is confirmed.
//!
//! What is shown is for the person who moves, no check: the server decides on the move alone.

use clap::Args;
use serde_json::{Value, json};
use torngat_api::Name;

use crate::common::{answer, parse, parse_name};
use crate::http::Client;
use crate::members::confirm;
use crate::output;

/// Where it goes, and that this is meant.
#[derive(Args, Debug)]
pub(crate) struct To {
    #[command(flatten)]
    parent: Parent,
    /// Confirm without a terminal: the name of what is moved again
    #[arg(long, value_name = "NAME", value_parser = parse_name)]
    confirm: Option<Name>,
}

#[derive(Args, Debug)]
#[group(required = true, multiple = false)]
struct Parent {
    /// The folder to move it into
    #[arg(long, value_name = "FOLDER", value_parser = parse_name)]
    parent: Option<Name>,
    /// Move it out of its folder: directly under the organization
    #[arg(long)]
    no_parent: bool,
}

/// What `path` answers. `None`: the caller may not read it, which does not stop the move.
async fn read(c: &Client, path: &str) -> Result<Option<Value>, String> {
    match c.request("GET", path, None).await {
        Ok(read) => Ok(Some(parse(&read)?)),
        Err(e) if e.status == 403 => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// The folders that `read` is in, the nearest first. `None`: it does not say.
fn above(read: &Value) -> Option<Vec<Name>> {
    serde_json::from_value(read["status"]["ancestors"].clone()).ok()
}

/// The folders that something in `folder` is in, the nearest first.
async fn down_to(
    c: &Client,
    org: &Name,
    folder: Option<&Name>,
) -> Result<Option<Vec<Name>>, String> {
    let Some(folder) = folder else {
        return Ok(Some(Vec::new()));
    };
    let read = read(c, &format!("/v1/orgs/{org}/folders/{folder}")).await?;
    let mut all = read.as_ref().and_then(above);
    if let Some(all) = &mut all {
        all.insert(0, folder.clone());
    }
    Ok(all)
}

/// Shows the role bindings on these `folders` of `org` that count, under `heading`. Those of a folder that
/// may not be read are missed: its name is put into `hidden`. Whether any was shown.
async fn show(
    c: &Client,
    (org, folders): (&Name, &[&Name]),
    heading: &str,
    hidden: &mut Vec<String>,
) -> Result<bool, String> {
    let mut all = Vec::new();
    for folder in folders {
        let path = format!("/v1/orgs/{org}/folders/{folder}/policy");
        let Some(mut policy) = read(c, &path).await? else {
            hidden.push(format!("{org}/{folder}"));
            continue;
        };
        let Value::Array(mut bindings) = policy["bindings"].take() else {
            return Err("the answer has no role bindings".into());
        };
        // It has those above the folder too.
        let on = json!({"kind": "folder", "org": org, "folder": folder});
        bindings.retain(|b| b["metadata"]["node"] == on && b["status"]["applies"] != json!(false));
        all.append(&mut bindings);
    }
    if !all.is_empty() {
        eprint!(
            "{heading}\n{}",
            output::render(&output::ROLE_BINDINGS, &all)
        );
    }
    Ok(!all.is_empty())
}

/// Shows what the move of the `kind` `named` does to the access to it: the roles on the folders that it is
/// in before the move alone, and on those that it is in after it alone.
async fn preview(
    c: &Client,
    (kind, org, named): (&str, &Name, &Name),
    (before, after): (Option<Vec<Name>>, Option<Vec<Name>>),
) -> Result<(), String> {
    let (Some(before), Some(after)) = (before, after) else {
        eprintln!(
            "note: the roles that end or begin to count cannot be compared: you may not read where \
             {org}/{named} is, or where it goes"
        );
        return Ok(());
    };
    let mut hidden = Vec::new();
    let mut shown = false;
    for (these, others, what) in [
        (&before, &after, "no longer count in"),
        (&after, &before, "begin to count in"),
    ] {
        // A folder that is moved below itself, which is refused, has its own name there.
        let apart = |f: &&Name| !others.contains(f) && !(kind == "folder" && *f == named);
        let folders: Vec<_> = these.iter().filter(apart).collect();
        let heading = format!("These roles {what} {org}/{named}:");
        shown |= show(c, (org, &folders), &heading, &mut hidden).await?;
    }
    if !hidden.is_empty() {
        eprintln!(
            "note: more roles can end or begin to count: you may not list those on {}",
            hidden.join(", ")
        );
    } else if !shown {
        eprintln!("The same roles count in {org}/{named} after the move.");
    }
    Ok(())
}

/// Moves what the command line calls the `kind` `named` in `org`, at `path`, `to` another place.
pub(crate) async fn go(
    c: &Client,
    what: (&str, &Name, &Name),
    path: &str,
    to: &To,
) -> Result<(), String> {
    let (kind, org, named) = what;
    let folder = to.parent.parent.as_ref();
    let is = c.request("GET", path, None).await?;
    let read = parse(&is)?;
    if read["spec"]["parent"] == json!(folder) {
        eprintln!("The {kind} {org}/{named} is there already: nothing changes.");
        answer(&is);
        return Ok(());
    }
    let after = down_to(c, org, folder).await?;
    preview(c, what, (above(&read), after)).await?;
    confirm((kind, named), to.confirm.as_ref())?;
    // As it was read: what somebody else changed or moved meanwhile is not moved on what was shown.
    let body = json!({"parent": folder, "etag": read["metadata"]["etag"]});
    let body = body.to_string().into_bytes();
    answer(
        &c.request("POST", &format!("{path}:move"), Some(body))
            .await?,
    );
    Ok(())
}
