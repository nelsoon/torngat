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

/// The role bindings of one place: those that count there, and whether there can be more above it.
struct Counting {
    bindings: Vec<Value>,
    hidden: bool,
}

/// Reads what counts at `path`. What the caller may not read is hidden: it does not stop the move.
async fn counting(c: &Client, path: &str) -> Result<Counting, String> {
    let hidden = Counting {
        bindings: Vec::new(),
        hidden: true,
    };
    let mut policy = match c.request("GET", &format!("{path}/policy"), None).await {
        Ok(policy) => parse(&policy)?,
        Err(e) if e.status == 403 => return Ok(hidden),
        Err(e) => return Err(e.into()),
    };
    match policy["bindings"].take() {
        Value::Array(bindings) => Ok(Counting {
            bindings,
            hidden: policy["inherited_hidden"] == true,
        }),
        _ => Err("the answer has no role bindings".into()),
    }
}

/// Those of `these` that are not in `others`, but for those on `own`, which goes along.
fn only_in(these: &Counting, others: &Counting, own: &Value) -> Vec<Value> {
    let id = |b: &Value| b["metadata"]["uid"].clone();
    let goes = |b: &&Value| {
        b["metadata"]["node"] != *own && !others.bindings.iter().any(|o| id(o) == id(b))
    };
    these.bindings.iter().filter(goes).cloned().collect()
}

/// What the move does to the access to `named`, whose own place is `own`, as it is shown.
fn preview(named: &str, own: &Value, (here, there): (&Counting, &Counting)) -> String {
    let (ends, begins) = (only_in(here, there, own), only_in(there, here, own));
    let mut text = String::new();
    for (bindings, what) in [
        (&ends, "no longer count in"),
        (&begins, "begin to count in"),
    ] {
        if !bindings.is_empty() {
            text += &format!("These roles {what} {named}:\n");
            text += &output::render(&output::ROLE_BINDINGS, bindings);
        }
    }
    let hidden = here.hidden || there.hidden;
    if text.is_empty() && !hidden {
        text += &format!("The same roles count in {named} after the move.\n");
    }
    if hidden {
        text += "note: more roles can end or begin to count: you may not list those of every folder and of \
                 the organization\n";
    }
    text
}

/// Moves what the command line calls the `kind` `named` in `org`, at `path`, `to` another place.
pub(crate) async fn go(
    c: &Client,
    (kind, org, named): (&str, &Name, &Name),
    path: &str,
    to: &To,
) -> Result<(), String> {
    let folder = to.parent.parent.as_ref();
    let mut there = format!("/v1/orgs/{org}");
    if let Some(folder) = folder {
        there += &format!("/folders/{folder}");
    }
    let read = parse(&c.request("GET", path, None).await?)?;
    if read["spec"]["parent"] == json!(folder) {
        eprintln!("The {kind} {org}/{named} is there already: nothing changes.");
    } else {
        let own = json!({"kind": kind, "org": org, kind: named});
        let (here, there) = (counting(c, path).await?, counting(c, &there).await?);
        eprint!(
            "{}",
            preview(&format!("{org}/{named}"), &own, (&here, &there))
        );
        confirm((kind, named), to.confirm.as_ref())?;
    }
    // As it was read: what somebody else changed or moved meanwhile is not moved on what was shown.
    let body = json!({"parent": folder, "etag": read["metadata"]["etag"]});
    let body = body.to_string().into_bytes();
    answer(
        &c.request("POST", &format!("{path}:move"), Some(body))
            .await?,
    );
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn on(node: &Value, uid: &str) -> Value {
        json!({
            "metadata": {"uid": uid, "node": node},
            "spec": {"role": "viewer",
                "principal": {"kind": "user", "provider": "corp", "id": format!("u-{uid}")}},
            "status": {"applies": true},
        })
    }

    /// Shown are the roles of the folders that it leaves and of those it comes into: not those that count in
    /// both places, nor its own, which go along.
    #[test]
    fn a_preview_has_what_ends_and_what_begins() {
        let org = json!({"kind": "organization", "org": "acme"});
        let folder = |f: &str| json!({"kind": "folder", "org": "acme", "folder": f});
        let web = json!({"kind": "project", "org": "acme", "project": "web"});
        let counting = |bindings: &[Value], hidden| Counting {
            bindings: bindings.to_vec(),
            hidden,
        };
        let above = [on(&org, "1"), on(&folder("all"), "2")];
        let here = [&above[..], &[on(&folder("a"), "3"), on(&web, "4")]].concat();
        let there = [&above[..], &[on(&folder("b"), "5")]].concat();
        let (here, there) = (counting(&here, false), counting(&there, false));
        let shown = preview("acme/web", &web, (&here, &there));
        let (ends, begins) = shown.split_once("These roles begin to count in").unwrap();
        assert!(ends.starts_with("These roles no longer count in acme/web:\n"));
        assert!(ends.contains("u-3") && begins.contains("u-5"), "{shown}");
        for other in ["u-1", "u-2", "u-4"] {
            assert!(!shown.contains(other), "{shown}");
        }
        assert!(!shown.contains("note:"), "{shown}");

        let same = preview("acme/web", &web, (&here, &here));
        assert_eq!(same, "The same roles count in acme/web after the move.\n");
        // Never that nothing changes where something is not shown.
        let hidden = counting(&here.bindings, true);
        for both in [(&hidden, &here), (&here, &hidden)] {
            let shown = preview("acme/web", &web, both);
            assert!(shown.starts_with("note: more roles can"), "{shown}");
        }
    }
}
