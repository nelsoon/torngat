use std::io::Write;

use crate::common::{parse, parse_name, print, print_json};
use crate::http::Client;
use crate::output;
use crate::{Cli, Format};
use clap::Subcommand;
use serde_json::{Value, json};
use torngat_api::Name;

#[derive(Subcommand, Debug)]
pub(crate) enum MemberCmd {
    /// List the members of the store with their health, as the leader sees it: place in Raft,
    /// entries behind the leader, time since they last answered
    List {
        /// List instead the memberships whose removal ended (done by the node's report, forced or
        /// forgotten), with what the machine of a forced or forgotten one may still hold until it
        /// reports that membership cleared
        #[arg(long)]
        removed: bool,
    },
    /// Give a standby controller a fresh copy of the store: its membership ends and it becomes a
    /// member again under a new number; the node wipes its copy and takes a new one by itself
    Renew {
        #[arg(value_parser = parse_name)]
        node: Name,
    },
    /// Stop waiting for a node whose controller or standby-controller role was taken away and
    /// that never reported that membership cleared (it is gone, or cannot clear it). Nothing is
    /// erased on the node: it may still hold a copy of the store and its member keys, and a
    /// former controller the cluster CA's key and the platform key (not revoked); run `torngatd
    /// member reset` there, or wipe it. Shows what may remain and asks you to type the node's name
    Forget {
        #[arg(value_parser = parse_name)]
        node: Name,
        /// Confirm without a terminal: the node's name again
        #[arg(long, value_parser = parse_name)]
        confirm: Option<Name>,
        /// Clear the node's stored report time first, once the controllers' clocks are right:
        /// for a node whose report a leader with a clock far ahead stamped (refused otherwise).
        /// The node is then made a member only once it has reported again
        #[arg(long)]
        drop_report_time: bool,
    },
}

/// The removals of roles from nodes (`GET /v1/platform/roleRemovals`), those that are not over or
/// with `ended` those that ended. A server of a release without the list answers `404`: said so.
async fn removals(c: &Client, ended: bool) -> Result<Vec<Value>, String> {
    let path = if ended {
        "/v1/platform/roleRemovals?state=ended"
    } else {
        "/v1/platform/roleRemovals"
    };
    let body = c.request("GET", path, None).await.map_err(|e| {
        if e.status == 404 {
            "the controller runs a release without this command: update the controllers first"
                .to_string()
        } else {
            e.into()
        }
    })?;
    let v = parse(&body)?;
    Ok(v["removals"].as_array().cloned().unwrap_or_default())
}

/// `torngat node removals` and `torngat member list --removed`: the removals (of `node` if given,
/// those `keep` keeps), as a table with a line for each that has more to say, or as JSON.
pub(crate) async fn show_removals(
    c: &Client,
    cli: &Cli,
    node: Option<&Name>,
    ended: bool,
    keep: impl Fn(&Value) -> bool,
) -> Result<(), String> {
    let items: Vec<Value> = removals(c, ended)
        .await?
        .into_iter()
        .filter(|r| node.is_none_or(|n| r["node"] == n.as_str()) && keep(r))
        .collect();
    if cli.output == Some(Format::Json) {
        print_json(&json!({ "removals": items }));
        return Ok(());
    }
    let cols = if ended {
        &output::ENDED_REMOVALS
    } else {
        &output::REMOVALS
    };
    print(&output::render(cols, &items));
    for line in items.iter().filter_map(output::removal_line) {
        eprintln!("{line}");
    }
    Ok(())
}

/// The typed confirmation of an act that cannot be taken back (`force-remove`, `forget`, `org
/// delete`): the name of the `what` (a node, an organization), given with `flag` (`given`), or
/// typed at a prompt written to `out` and read from `input` when that is a terminal (`tty`).
/// Refused otherwise. `--confirm` takes only a name (key text pasted there by mistake is refused
/// by the parser, unprinted), and a wrong one is not repeated.
fn confirm_name(
    (what, name): (&str, &Name),
    given: Option<&Name>,
    flag: &str,
    tty: bool,
    input: &mut dyn std::io::BufRead,
    out: &mut dyn Write,
) -> Result<(), String> {
    let refused = |why: &str| Err(format!("not confirmed ({why}): nothing was done"));
    if let Some(g) = given {
        return if g == name {
            Ok(())
        } else {
            refused(&format!("--confirm does not name {what} {name}"))
        };
    }
    if !tty {
        return refused(&format!(
            "standard input is not a terminal: give {flag} to confirm without one"
        ));
    }
    write!(out, "Type the {what}'s name ({name}) to go on: ")
        .and_then(|()| out.flush())
        .map_err(|e| format!("cannot ask for the confirmation: {e}"))?;
    let mut line = String::new();
    input
        .read_line(&mut line)
        .map_err(|e| format!("cannot read the confirmation: {e}"))?;
    if line.trim_end_matches(['\n', '\r']) == name.as_str() {
        Ok(())
    } else {
        refused(&format!("the name typed is not the {what}'s"))
    }
}

/// [`confirm_name`] on standard input, its prompt on standard error.
pub(crate) fn confirm(
    named: (&str, &Name),
    given: Option<&Name>,
    flag: &str,
) -> Result<(), String> {
    use std::io::IsTerminal;
    let stdin = std::io::stdin();
    let tty = stdin.is_terminal();
    let (input, out) = (&mut stdin.lock(), &mut std::io::stderr());
    confirm_name(named, given, flag, tty, input, out)
}

fn confirm_node(node: &Name, given: Option<&Name>) -> Result<(), String> {
    confirm(("node", node), given, &format!("--confirm {node}"))
}

/// `torngat node force-remove <node> <role>` (`role` given) and `torngat member forget <node>`:
/// reads the removals that wait for the node (of that role), shows each with what its node reports
/// and what ending its wait does and may leave (owner's decision Q85 a), asks once for the typed
/// confirmation, then ends each, one call per member id it showed (owner's decision Q81 a), and
/// shows each answer again with what may remain. Not asked for, and named on stderr: a removal
/// whose mark cannot be read (nothing is decided from it) and one still `requested` (the
/// controller's to move on). Refused before anything is asked: nothing waits, the node holds a
/// current membership, or (force) the node does not exist. A wait that ended meanwhile is said and
/// the others go on (in `-o json`, listed as `already_ended`); after any other refusal, the
/// answers received are still shown (`-o json` too), with what is left. With `--drop-report-time`
/// each call asks the controller to clear the node's stored report time first (owner's decision
/// Q140 c).
pub(crate) async fn end_waits(
    c: &Client,
    cli: &Cli,
    node: &Name,
    role: Option<torngat_api::node::Role>,
    (confirm, drop_report_time): (Option<&Name>, bool),
) -> Result<(), String> {
    let what = role.map_or("a member role", |r| r.name());
    let mine: Vec<Value> = removals(c, false)
        .await?
        .into_iter()
        .filter(|r| {
            r["node"] == node.as_str()
                && r["member"].is_u64()
                && role.is_none_or(|ro| r["role"] == ro.name())
        })
        .collect();
    // A mark that cannot be read: said, never asked for.
    let (unreadable, readable): (Vec<Value>, Vec<Value>) =
        mine.into_iter().partition(|r| r.get("error").is_some());
    for r in &unreadable {
        eprintln!("{}", output::removal_line(r).unwrap_or_default());
    }
    let (waiting, requested): (Vec<Value>, Vec<Value>) = readable
        .into_iter()
        .partition(|r| r["state"] == "in_progress" || r["state"] == "failed");
    let still = |r: &Value| {
        format!(
            "member {} of node {node} is still being removed by the controller (requested): its \
             wait can be ended once it is removed (a voter whose removal waits for a majority in \
             reach: see `torngatd recover-store`)",
            output::field(r, "/member")
        )
    };
    if waiting.is_empty() {
        return Err(match (requested.first(), unreadable.first()) {
            (Some(r), _) => still(r),
            (None, Some(r)) => format!(
                "the mark of member {} of node {node} cannot be read: nothing is ended from it",
                output::field(r, "/member")
            ),
            (None, None) => format!("no removal of {what} waits on node {node}"),
        });
    }
    for r in &requested {
        eprintln!("{} (left as it is)", still(r));
    }
    if role.is_some()
        && let Err(e) = c
            .request("GET", &format!("/v1/platform/nodes/{node}"), None)
            .await
    {
        return Err(match e.status {
            404 => format!(
                "node {node} does not exist: a force needs it (`torngat member forget {node}` \
                 ends the wait of a membership whose node is gone)"
            ),
            _ => e.into(),
        });
    }
    // The server refuses while the node holds a current membership (owner's decision Q82 a): said
    // before anything is asked.
    if let Some(id) = current_member(c, node).await? {
        return Err(format!(
            "node {node} is member {id} of the store now: the wait for an earlier membership of it \
             is not ended while it holds one (it ends when that one does)"
        ));
    }
    for r in &waiting {
        eprintln!("{}", output::removal_line(r).unwrap_or_default());
        eprintln!("{}", output::end_wait_text(r));
    }
    confirm_node(node, confirm)?;
    let json = cli.output == Some(Format::Json);
    let mut answers = Vec::new();
    let mut skipped = Vec::new();
    let mut failed = None;
    for r in &waiting {
        let id = r["member"].as_u64().unwrap_or_default();
        let (path, mut body) = match role {
            Some(ro) => (
                format!("/v1/platform/nodes/{node}:forceRemoveRole"),
                json!({"role": ro, "member": id}),
            ),
            None => (
                format!("/v1/platform/members/{node}:forget"),
                json!({ "member": id }),
            ),
        };
        // Sent only when asked: an earlier server refuses the field.
        if drop_report_time {
            body["drop_report_time"] = json!(true);
        }
        let a = match c
            .request("POST", &path, Some(body.to_string().into_bytes()))
            .await
        {
            Ok(out) => parse(&out)?,
            // Ended meanwhile (its node reported it, or another administrator): said, and the
            // others go on.
            Err(e)
                if e.status == 400
                    && e.text.starts_with(&format!(
                        "FAILED_PRECONDITION: the wait for member {id} already ended"
                    )) =>
            {
                eprintln!("member {id} ({node}): {e}");
                skipped.push(json!({
                    "node": node.as_str(),
                    "member": id,
                    "state": "already_ended",
                    "error": e.text,
                }));
                continue;
            }
            Err(e) => {
                failed = Some(format!("member {id}: {e}"));
                break;
            }
        };
        if !json {
            print(&format!(
                "member {id} ({node}): the wait ended ({}). {}\n",
                output::field(&a, "/how"),
                output::end_wait_text(&a)
            ));
        }
        answers.push(a);
    }
    // The answers received, also before a failure, and the waits found ended meanwhile.
    if json {
        print_json(&json!([&answers[..], &skipped[..]].concat()));
    }
    match failed {
        None => Ok(()),
        Some(e) if answers.is_empty() => Err(e),
        Some(e) => {
            let ended: Vec<String> = answers
                .iter()
                .map(|a| output::field(a, "/member"))
                .collect();
            Err(format!(
                "{e} (the wait for member {} ended; run this again for the rest)",
                ended.join(", ")
            ))
        }
    }
}

/// The removal of compute of `node` that is not over, from the list of removals: refused when
/// there is none, or when its record cannot be read.
async fn compute_removal(c: &Client, node: &Name) -> Result<Value, String> {
    let found = removals(c, false)
        .await?
        .into_iter()
        .find(|r| r["node"] == node.as_str() && r["role"] == "compute");
    match found {
        None => Err(format!("no removal of compute waits on node {node}")),
        Some(r) if r.get("error").is_some() => Err(output::removal_line(&r).unwrap_or_default()),
        Some(r) => Ok(r),
    }
}

/// `torngat node force-remove <node> compute [--wait W]` (#240 RR-6): shows the removal, the
/// instances the force will stop and which of them will then wait for the node, asks for the
/// typed confirmation, then asks the force with its wait (60 minutes when not given, set by the
/// server). Refused before anything is asked: no removal waits, or its force has started.
pub(crate) async fn force_compute(
    c: &Client,
    cli: &Cli,
    node: &Name,
    confirm: Option<&Name>,
    wait: Option<u64>,
) -> Result<(), String> {
    let r = compute_removal(c, node).await?;
    let number = r["compute"]["number"].as_u64().unwrap_or_default();
    if r.pointer("/compute/force_started").is_some() {
        return Err(format!(
            "the force of removal {number} of compute on node {node} has started: it cannot be \
             changed"
        ));
    }
    eprintln!("{}", output::removal_line(&r).unwrap_or_default());
    let holders = r
        .pointer("/compute/holders")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let when = match wait {
        Some(0) => "at once".to_owned(),
        Some(s) => format!("in {s} s"),
        None => "in 60 minutes".to_owned(),
    };
    eprintln!(
        "The force starts {when}, unless the node is empty by then or the force is withdrawn. Then \
         every guest still on node {node} is asked to shut down, gets 120 s, and is stopped."
    );
    for h in &holders {
        let then = if h["disks"] == true {
            "waits for this node: its disks are kept, it starts again when the node has compute"
        } else {
            "restarts on another node"
        };
        let line = format!("  {}: stopped, then {then}", output::field(h, "/instance"));
        eprintln!("{}", output::sanitize(line.as_bytes()));
    }
    confirm_node(node, confirm)?;
    let mut body = json!({"role": "compute", "number": number});
    if let Some(w) = wait {
        body["wait_seconds"] = json!(w);
    }
    let out = c
        .request(
            "POST",
            &format!("/v1/platform/nodes/{node}:forceRemoveRole"),
            Some(body.to_string().into_bytes()),
        )
        .await?;
    let a = parse(&out)?;
    if cli.output == Some(Format::Json) {
        print_json(&a);
    } else {
        print(&format!(
            "removal {number} of compute ({node}): force due at {}\n",
            output::field(&a, "/compute/force_at")
        ));
    }
    Ok(())
}

/// `torngat node withdraw-force <node>` (#240 RR-6): withdraws the force of the removal of compute
/// while it waits.
pub(crate) async fn withdraw_force(c: &Client, cli: &Cli, node: &Name) -> Result<(), String> {
    let r = compute_removal(c, node).await?;
    let number = r["compute"]["number"].as_u64().unwrap_or_default();
    let out = c
        .request(
            "POST",
            &format!("/v1/platform/nodes/{node}:withdrawForce"),
            Some(
                json!({"role": "compute", "number": number})
                    .to_string()
                    .into_bytes(),
            ),
        )
        .await?;
    let a = parse(&out)?;
    if cli.output == Some(Format::Json) {
        print_json(&a);
    } else {
        print(&format!(
            "removal {number} of compute ({node}): force withdrawn, the removal goes on without it\n"
        ));
    }
    Ok(())
}

/// The wait of `--wait`: seconds, or a number with `s`, `m` or `h`; at most 24 hours.
pub(crate) fn parse_wait(s: &str) -> Result<u64, String> {
    let (digits, unit) = match s.char_indices().last() {
        Some((i, c @ ('s' | 'm' | 'h'))) => (&s[..i], c),
        _ => (s, 's'),
    };
    let n: u64 = digits
        .parse()
        .map_err(|_| "a wait such as 0, 90s, 30m or 2h".to_string())?;
    let seconds = n.checked_mul(match unit {
        'h' => 3_600,
        'm' => 60,
        _ => 1,
    });
    match seconds {
        Some(s) if s <= torngat_api::node::FORCE_WAIT_MAX_SECONDS => Ok(s),
        _ => Err("a wait of at most 24h".into()),
    }
}

/// The current member (not `removed`) of node `node`, from the member list, if any.
async fn current_member(c: &Client, node: &Name) -> Result<Option<String>, String> {
    let list = parse(&c.request("GET", "/v1/platform/members", None).await?)?;
    Ok(list["members"].as_array().and_then(|ms| {
        ms.iter()
            .find(|m| m["node"] == node.as_str() && m["state"] != "removed")
            .map(|m| output::field(m, "/id"))
    }))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::tests::n;

    /// The typed confirmation of force and forget: the node's name typed at the prompt on a
    /// terminal, or given with `--confirm`; anything else refuses, and without a terminal nothing
    /// is read. A wrong `--confirm` value is not repeated.
    #[test]
    fn the_confirmation_is_the_node_s_name_typed_or_given() {
        let node = n("n1");
        let confirm = |given: Option<&Name>, tty: bool, typed: &str| {
            let mut input = std::io::Cursor::new(typed.as_bytes().to_vec());
            let mut out = Vec::new();
            let r = confirm_name(
                ("node", &node),
                given,
                "--confirm n1",
                tty,
                &mut input,
                &mut out,
            );
            (r, String::from_utf8(out).unwrap(), input.position())
        };
        let (r, prompt, _) = confirm(None, true, "n1\n");
        assert_eq!(r, Ok(()));
        assert_eq!(prompt, "Type the node's name (n1) to go on: ");
        assert_eq!(confirm(None, true, "n1\r\n").0, Ok(()));
        for typed in ["yes\n", "n2\n", " n1\n", "\n", ""] {
            let (r, _, _) = confirm(None, true, typed);
            assert!(
                r.as_ref()
                    .is_err_and(|e| e.contains("not the node's") && e.contains("nothing was done")),
                "{typed:?}: {r:?}"
            );
        }
        // Given: no prompt, nothing read, on a terminal or not.
        for tty in [true, false] {
            let (r, prompt, read) = confirm(Some(&n("n1")), tty, "n2\n");
            assert_eq!((r, prompt.as_str(), read), (Ok(()), "", 0));
            let (r, _, read) = confirm(Some(&n("other-node")), tty, "n1\n");
            let e = r.unwrap_err();
            assert!(
                e.contains("does not name node n1") && !e.contains("other-node"),
                "{e}"
            );
            assert_eq!(read, 0);
        }
        // Without a terminal and without --confirm: refused, nothing read.
        let (r, prompt, read) = confirm(None, false, "n1\n");
        assert!(r.unwrap_err().contains("--confirm n1"));
        assert_eq!((prompt.as_str(), read), ("", 0));
    }

    /// The same question for an organization names it so, and names its own flag.
    #[test]
    fn the_confirmation_of_an_organization_names_it_and_its_flag() {
        let acme = n("acme");
        let confirm = |tty, typed: &str| {
            let (mut input, mut out) = (typed.as_bytes(), Vec::new());
            let named = ("organization", &acme);
            let r = confirm_name(named, None, "--yes", tty, &mut input, &mut out);
            (r, String::from_utf8(out).unwrap())
        };
        let asked = "Type the organization's name (acme) to go on: ";
        assert_eq!(confirm(true, "acme\n"), (Ok(()), asked.to_owned()));
        for typed in ["yes\n", "y\n", "acme2\n", "\n", ""] {
            let e = confirm(true, typed).0.unwrap_err();
            assert!(e.contains("not the organization's"), "{typed:?}: {e}");
        }
        let (r, prompt) = confirm(false, "acme\n");
        assert!(r.unwrap_err().contains("give --yes to confirm"));
        assert_eq!(prompt, "");
    }
}
