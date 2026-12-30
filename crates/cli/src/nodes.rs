use std::io::Write;
use std::path::PathBuf;

use crate::common::{Crud, NODE, parse, parse_name};
use crate::http::{ApiError, Client, local};
use crate::input::path_arg;
use crate::members::parse_wait;
use crate::output;
use clap::Subcommand;
use serde_json::{Value, json};
use torngat_api::Name;
use zeroize::Zeroizing;

#[derive(Subcommand, Debug)]
pub(crate) enum NodeCmd {
    #[command(flatten)]
    Crud(Crud),
    /// Make a one-time renewal token for a node whose certificate has expired (see `torngatd
    /// renew`): written to a new file only you can read, never printed
    RenewalToken {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// The file to write it to: made with mode 0600, refused if it exists
        #[arg(long, value_parser = path_arg())]
        out: PathBuf,
        /// Lifetime in seconds (default 24 hours, at most 7 days)
        #[arg(long)]
        ttl_seconds: Option<u64>,
    },
    /// Set the roles of a node (controller, compute, storage, gateway, standby-controller),
    /// replacing its roles: a node that joined has none and gets no instance until it has
    /// `compute`. `none` removes all roles. Removing `compute` places nothing more on the node and
    /// stops nothing: its removal waits for its instances to stop or go (`torngat node removals`),
    /// or for a force (`torngat node force-remove`). Giving `compute` back cancels it, refused
    /// while a force waits or once it started. `standby-controller` makes the node a non-voting member of the
    /// store (shown as `status.member`); `controller` on another node than the first makes it a
    /// controller that takes the keys a leader needs, then votes
    SetRoles {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// Comma-separated role names, or `none`
        #[arg(value_parser = parse_roles)]
        roles: Roles,
        /// The address other members reach the node's peer listener at (`ip` or `ip:port`, port
        /// 7445 by default), when a role makes it a member of the store. Default: the address
        /// its control connection comes from
        #[arg(long, value_parser = parse_peer_address)]
        peer_address: Option<std::net::SocketAddr>,
    },
    /// List the removals of roles from nodes that are not over (state, since when, when they are
    /// shown failed, what the node reports), of every node or of one; with --ended, those that
    /// ended (how, when, by which administrator's key, what may remain on the machine)
    Removals {
        #[arg(value_parser = parse_name)]
        node: Option<Name>,
        #[arg(long)]
        ended: bool,
    },
    /// Force the removal of a role from a node: stop waiting for the node to report it removed.
    /// For controller and standby-controller, nothing is erased on the node: it may still hold a
    /// copy of the store and its member keys, and a former controller the cluster CA's key and
    /// the platform key (not revoked); run `torngatd member reset` there, or wipe it. For compute,
    /// after the wait (`--wait`, 60 minutes by default) every guest still on the node is asked to
    /// shut down, gets 120 s, and is then stopped; an instance with disks on the node waits for it.
    /// Shows what may remain, or the instances it stops, and asks you to type the node's name
    ForceRemove {
        #[arg(value_parser = parse_name)]
        node: Name,
        /// controller, standby-controller or compute
        #[arg(value_parser = parse_role)]
        role: torngat_api::node::Role,
        /// For compute: how long the removal goes on waiting before the force starts, from now:
        /// `0` (at once) to `24h`, in seconds or with `s`, `m` or `h`. Default 60 minutes. Given
        /// again before the force started, it replaces the wait
        #[arg(long, value_parser = parse_wait)]
        wait: Option<u64>,
        /// Confirm without a terminal: the node's name again
        #[arg(long, value_parser = parse_name)]
        confirm: Option<Name>,
        /// Clear the node's stored report time first, once the controllers' clocks are right:
        /// for a node whose report a leader with a clock far ahead stamped (refused otherwise).
        /// The node is then made a member only once it has reported again
        #[arg(long)]
        drop_report_time: bool,
    },
    /// Cancel the force of the removal of compute from a node while it waits: the removal goes
    /// on as a normal one (nothing is stopped), and compute can be given back. Refused once the
    /// force has started
    #[command(name = "cancel-force-remove")]
    CancelForceRemoveRole {
        #[arg(value_parser = parse_name)]
        node: Name,
    },
    /// Register a node before it joins, with the roles and labels it receives at its join (used up
    /// by that join). The automatic setup does not decide its roles: without --roles it gets
    /// none. Only a join token made for this name (`node` set) can join it. Refused for a node
    /// that exists: use `set-roles` and `set-labels`
    Register {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// Comma-separated among compute, storage and gateway, or `none` (the default)
        #[arg(long, value_parser = parse_roles, default_value = "none")]
        roles: Roles,
        /// A label `key=value`; repeat for more
        #[arg(long = "label", value_parser = parse_label)]
        labels: Vec<(String, String)>,
    },
    /// List the nodes registered in advance that have not joined yet
    Registrations,
    /// Delete the registration of a node that has not joined yet
    Unregister {
        #[arg(value_parser = parse_name)]
        name: Name,
    },
    /// Replace the labels of a node: `key=value` ..., or `none` to remove them all. Nothing
    /// decides from a node's labels in this release
    SetLabels {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// `key=value` ..., or `none`
        #[arg(required = true, num_args = 1..)]
        labels: Vec<String>,
    },
    /// Set the host OS image version a node is meant to run (`year.release.revision`), or `none`
    /// to clear it. The target is recorded and shown; it does not install anything: the node's
    /// `torngatd host-update stage` writes an image only when it is exactly this version
    SetHostVersion {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// A release version such as 2026.2.0, or `none`
        version: String,
    },
    /// Stop placing new work on a node (new instances and image imports), or with --role compute
    /// new instances only. Nothing on the node is stopped or moved. The role's setting goes with
    /// the role when it is taken away
    Ineligible {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// compute: close the role, not the node
        #[arg(long, value_parser = parse_role)]
        role: Option<torngat_api::node::Role>,
    },
    /// Place new work on a node again, or with --role compute on its compute role again
    Eligible {
        #[arg(value_parser = parse_name)]
        name: Name,
        /// compute: open the role, not the node
        #[arg(long, value_parser = parse_role)]
        role: Option<torngat_api::node::Role>,
    },
}

/// The roles of `node set-roles`, checked against the names the API knows.
#[derive(Clone, Debug)]
pub(crate) struct Roles(pub(crate) Vec<torngat_api::node::Role>);

/// `key=value`, a label (checked by the API, as every object's).
fn parse_label(s: &str) -> Result<(String, String), String> {
    match s.split_once('=') {
        Some((k, v)) if !k.is_empty() => Ok((k.to_owned(), v.to_owned())),
        _ => Err("a label is key=value".into()),
    }
}

/// The labels of `set-labels`: `key=value` ..., or the one word `none` for no label.
pub(crate) fn labels_arg(
    args: &[String],
) -> Result<std::collections::BTreeMap<String, String>, String> {
    if args == ["none"] {
        return Ok(Default::default());
    }
    let labels: Vec<_> = args
        .iter()
        .map(|a| parse_label(a))
        .collect::<Result<_, _>>()?;
    label_map(&labels)
}

/// `labels` as one map; a key given twice is refused, rather than the last one taken.
pub(crate) fn label_map(
    labels: &[(String, String)],
) -> Result<std::collections::BTreeMap<String, String>, String> {
    let mut map = std::collections::BTreeMap::new();
    for (k, v) in labels {
        if map.insert(k.clone(), v.clone()).is_some() {
            return Err("a label key is given twice".into());
        }
    }
    Ok(map)
}

pub(crate) fn parse_roles(s: &str) -> Result<Roles, String> {
    if s == "none" {
        return Ok(Roles(Vec::new()));
    }
    s.split(',')
        .map(|r| {
            serde_json::from_value(json!(r)).map_err(|_| {
                let known: Vec<String> = torngat_api::node::Role::ALL
                    .iter()
                    .filter_map(|r| serde_json::to_value(r).ok())
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect();
                // The value is not repeated: it could be key text pasted by mistake.
                format!("an unknown role: {}, or none", known.join(", "))
            })
        })
        .collect::<Result<_, _>>()
        .map(Roles)
}

/// One role by its name.
fn parse_role(s: &str) -> Result<torngat_api::node::Role, String> {
    match parse_roles(s)?.0.as_slice() {
        [r] => Ok(*r),
        _ => Err("one role".into()),
    }
}

/// What `set-roles` tells of the removals of the node's roles that are not over (a member role
/// taken away starts one): each one's state, and the command that shows where it is. Cleaned for
/// the terminal.
pub(crate) fn removal_notes(answer: &[u8]) -> Vec<String> {
    let Ok(v) = serde_json::from_slice::<Value>(answer) else {
        return Vec::new();
    };
    let node = output::field(&v, "/metadata/name");
    v.pointer("/status/role_removals")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|r| {
            output::sanitize(
                format!(
                    "node {node}: the removal of its role {} is {} (`torngat node removals {node}` \
                     shows where it is)",
                    output::field(r, "/role"),
                    output::field(r, "/state").replace('_', " ")
                )
                .as_bytes(),
            )
        })
        .collect()
}

/// What `set-roles`, `eligible` and `ineligible` tell of the node's roles after the change (#167 PR
/// 6): each one's placement and health, on standard error ([`output::role_lines`]).
pub(crate) fn role_notes(answer: &[u8]) {
    for line in role_note_lines(answer) {
        eprintln!("{line}");
    }
}

/// The lines of [`role_notes`]: none for an answer that is not JSON.
fn role_note_lines(answer: &[u8]) -> Vec<String> {
    let Ok(v) = serde_json::from_slice::<Value>(answer) else {
        return Vec::new();
    };
    let node = output::sanitize(output::field(&v, "/metadata/name").as_bytes());
    output::role_lines(&v)
        .into_iter()
        .map(|line| format!("node {node}: {line}"))
        .collect()
}

/// What `set-roles` tells when the node's member address was not given: the one recorded for a
/// member still `adding` (by default the address the node's connection to the controller comes
/// from, as the controller sees it), so that an address seen through address translation or a
/// proxy is noticed while it can still be corrected. `None` for any other answer.
pub(crate) fn member_address_note(answer: &[u8]) -> Option<String> {
    let v: Value = serde_json::from_slice(answer).ok()?;
    let m = v.pointer("/status/member")?;
    if m.get("state")?.as_str()? != "adding" {
        return None;
    }
    let address = m.get("address")?.as_str()?;
    let id = m.get("id")?.as_u64()?;
    let node = v.pointer("/metadata/name")?.as_str()?;
    Some(output::sanitize(
        format!(
            "member {id} of the store, recorded at {address} (unless given, the address the node's \
             connection to the controller comes from); if the other members reach it elsewhere, \
             correct it while it is adding: torngat node set-roles {node} <roles> --peer-address \
             <ip[:port]>"
        )
        .as_bytes(),
    ))
}

// A member's peer address: `ip:port`, or `ip` at the peer port (the API's rule).
use torngat_api::node::parse_peer_address;

/// The change that sets a node's own placement (`role` absent) or that of `role`.
pub(crate) fn placement_change(role: Option<torngat_api::node::Role>, eligible: bool) -> Value {
    let to = if eligible { "eligible" } else { "ineligible" };
    match role {
        None => json!({"spec": {"placement": to}}),
        Some(role) => json!({"spec": {"role_placement": {role.name(): to}}}),
    }
}

/// The change that makes `labels` the labels of the object `obj`: one it has that is not among them
/// goes.
pub(crate) fn relabelled(
    obj: &Value,
    labels: &std::collections::BTreeMap<String, String>,
) -> Value {
    let had = obj.pointer("/metadata/labels").and_then(Value::as_object);
    let gone = had
        .into_iter()
        .flatten()
        .map(|(key, _)| (key.clone(), Value::Null));
    let new = labels
        .iter()
        .map(|(key, value)| (key.clone(), json!(value)));
    json!({"labels": gone.chain(new).collect::<serde_json::Map<_, _>>()})
}

/// Makes a renewal token for node `name` and writes it to `out`, a new file of mode 0600, made
/// before the token is (so that an existing file costs no token) and removed if there is none.
/// The token is never printed.
pub(crate) async fn renewal_token(
    c: &Client,
    name: &Name,
    out: &std::path::Path,
    ttl_seconds: Option<u64>,
) -> Result<(), String> {
    let path = format!("{}:renewalToken", NODE.item_path(None, name)?);
    let expire_time = made_until(c, &path, "token", out, ttl_seconds).await?;
    println!(
        "Renewal token for {name} written to the file given to --out (single use, expires \
         {expire_time})."
    );
    println!("Copy it to {name} for root only, then run there: torngatd renew --token-file <file>");
    Ok(())
}

/// [`made_secret`] for as long as `ttl_seconds` says: when it ends.
pub(crate) async fn made_until(
    c: &Client,
    path: &str,
    field: &str,
    out: &std::path::Path,
    ttl_seconds: Option<u64>,
) -> Result<String, ApiError> {
    let body = match ttl_seconds {
        Some(t) => json!({ "ttl_seconds": t }),
        None => json!({}),
    };
    let answer = made_secret(c, path, field, out, &body).await?;
    Ok(answer["expire_time"].as_str().unwrap_or("?").to_owned())
}

/// Has the API make a one-time secret at `path`, and writes the text it answers in `field` to the new
/// file `out`, which only its owner reads. The rest of the answer. The status of a failure is `200` when the
/// secret was made and could not be written.
pub(crate) async fn made_secret(
    c: &Client,
    path: &str,
    field: &str,
    out: &std::path::Path,
    body: &Value,
) -> Result<Value, ApiError> {
    use std::os::unix::fs::OpenOptionsExt;
    // A path the user gave is never printed: named by its option.
    let fail = |e: std::io::Error| format!("cannot write the file given to --out: {e}");
    let made = |text: String| ApiError {
        status: 200,
        ..local(text)
    };
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(out)
        .map_err(|e| local(fail(e)))?;
    let written = async {
        let body = Some(body.to_string().into_bytes());
        let mut answer = parse(&c.request("POST", path, body).await?).map_err(made)?;
        let Value::String(secret) = answer[field].take() else {
            return Err(made(format!("the answer holds no {field}")));
        };
        let secret = Zeroizing::new(secret);
        file.write_all(secret.as_bytes())
            .and_then(|()| file.write_all(b"\n"))
            .and_then(|()| file.sync_all())
            .map_err(|e| made(fail(e)))?;
        Ok::<_, ApiError>(answer)
    }
    .await;
    written.inspect_err(|_| {
        let _ = std::fs::remove_file(out);
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::tests::parsed;
    use crate::{Cli, Command};
    use clap::Parser;

    /// #167 PR 6: after `set-roles`, `eligible` and `ineligible`, one line per role of the answer,
    /// with the node's name; nothing for an answer that is not JSON or shows no role.
    #[test]
    fn role_notes_name_the_node_and_each_role() {
        let answer = serde_json::json!({
            "metadata": {"name": "n1"},
            "status": {"roles": [
                {"role": "compute",
                 "placement": {"set": "eligible", "effective": "ineligible", "from": "health",
                               "reason": "starting"},
                 "health": {"state": "starting", "message": "starting: not reported yet"}},
                {"role": "controller", "health": {"state": "ready", "message": "ready: voter"}},
            ]},
        });
        assert_eq!(
            role_note_lines(answer.to_string().as_bytes()),
            [
                "node n1: compute: ineligible (starting); starting: not reported yet",
                "node n1: controller: ready: voter",
            ]
        );
        let none = serde_json::json!({"metadata": {"name": "n1"}, "status": {}});
        assert!(role_note_lines(none.to_string().as_bytes()).is_empty());
        assert!(role_note_lines(b"not json").is_empty());
    }

    /// `set-roles` takes every role the API knows, the non-voting controller's by its one name,
    /// and names them all when it refuses one; `--peer-address` takes an address other members
    /// can reach, at the peer port when none is given.
    #[test]
    fn placements_and_labels_send_what_changes() {
        use torngat_api::node::Role;
        assert_eq!(
            placement_change(None, false),
            json!({"spec": {"placement": "ineligible"}})
        );
        assert_eq!(
            placement_change(Some(Role::Compute), true),
            json!({"spec": {"role_placement": {"compute": "eligible"}}})
        );
        let labels =
            |l: &[(&str, &str)]| l.iter().map(|(k, v)| ((*k).into(), (*v).into())).collect();
        let node = json!({"metadata": {"labels": {"rack": "r1", "zone": "a"}}});
        assert_eq!(
            relabelled(&node, &labels(&[("rack", "r2"), ("row", "3")])),
            json!({"labels": {"rack": "r2", "zone": null, "row": "3"}})
        );
        assert_eq!(
            relabelled(&node, &labels(&[])),
            json!({"labels": {"rack": null, "zone": null}})
        );
        let none = json!({"metadata": {}});
        assert_eq!(
            relabelled(&none, &labels(&[("a", "b")])),
            json!({"labels": {"a": "b"}})
        );
    }

    #[test]
    fn roles_and_peer_addresses() {
        use torngat_api::node::Role;
        let r = parse_roles("compute,standby-controller").unwrap();
        assert_eq!(r.0, [Role::Compute, Role::StandbyController]);
        let e = parse_roles("standby").unwrap_err();
        assert!(
            e.contains("controller, compute, storage, gateway, standby-controller, or none"),
            "{e}"
        );
        assert_eq!(
            parse_peer_address("10.0.0.2").unwrap(),
            "10.0.0.2:7445".parse::<std::net::SocketAddr>().unwrap()
        );
        assert_eq!(
            parse_peer_address("[2001:db8::2]:7446").unwrap(),
            "[2001:db8::2]:7446"
                .parse::<std::net::SocketAddr>()
                .unwrap()
        );
        assert_eq!(
            parse_peer_address("2001:db8::2").unwrap().port(),
            torngat_api::node::PEER_PORT
        );
        let note = member_address_note(
            br#"{"metadata":{"name":"n2"},"status":{"member":{"id":2,"address":"10.0.0.2:7445","state":"adding"}}}"#,
        )
        .unwrap();
        assert!(
            note.contains("member 2")
                && note.contains("10.0.0.2:7445")
                && note.contains("set-roles n2 <roles> --peer-address"),
            "{note}"
        );
        // A member past `adding` cannot be corrected: no hint to do it.
        assert_eq!(
            member_address_note(
                br#"{"metadata":{"name":"n2"},"status":{"member":{"id":2,"address":"10.0.0.2:7445","state":"removing"}}}"#,
            ),
            None
        );
        assert_eq!(member_address_note(br#"{"status":{}}"#), None);
        assert_eq!(member_address_note(b"not json"), None);
        for bad in [
            "",
            "host",
            "127.0.0.1",
            "0.0.0.0:7445",
            "10.0.0.2:0",
            "10.0.0.2:x",
        ] {
            assert!(parse_peer_address(bad).is_err(), "{bad}");
        }
        let argv = [
            "torngat",
            "node",
            "set-roles",
            "n2",
            "standby-controller",
            "--peer-address",
            "10.0.0.2",
        ];
        match Cli::try_parse_from(argv).unwrap().command {
            Command::Node(NodeCmd::SetRoles { peer_address, .. }) => {
                assert_eq!(peer_address, Some("10.0.0.2:7445".parse().unwrap()));
            }
            _ => panic!("not set-roles"),
        }
    }

    /// #74, #167: `node register <name> [--roles] [--label k=v ...]`, `node registrations`,
    /// `node unregister <name>`, `node set-labels <name> k=v ...|none`. A member role is refused by
    /// the API, a bad label key too; here a label without `=` and an unknown role name.
    #[test]
    fn node_registration_commands() {
        use torngat_api::node::Role;
        match parsed(&[
            "node", "register", "n5", "--roles", "compute", "--label", "rack=r12", "--label",
            "zone=",
        ]) {
            Command::Node(NodeCmd::Register {
                name,
                roles,
                labels,
            }) => {
                assert_eq!(name.as_str(), "n5");
                assert_eq!(roles.0, vec![Role::Compute]);
                assert_eq!(
                    labels,
                    [
                        ("rack".into(), "r12".into()),
                        ("zone".into(), String::new())
                    ]
                );
            }
            c => panic!("{c:?}"),
        }
        match parsed(&["node", "register", "n5"]) {
            Command::Node(NodeCmd::Register { roles, labels, .. }) => {
                assert!(roles.0.is_empty() && labels.is_empty());
            }
            c => panic!("{c:?}"),
        }
        assert!(matches!(
            parsed(&["node", "registrations"]),
            Command::Node(NodeCmd::Registrations)
        ));
        assert!(matches!(
            parsed(&["node", "unregister", "n5"]),
            Command::Node(NodeCmd::Unregister { .. })
        ));
        match parsed(&["node", "set-labels", "n5", "rack=r1", "zone=a"]) {
            Command::Node(NodeCmd::SetLabels { labels, .. }) => {
                let want = [("rack".into(), "r1".into()), ("zone".into(), "a".into())];
                assert_eq!(labels_arg(&labels), Ok(want.into()));
            }
            c => panic!("{c:?}"),
        }
        assert_eq!(labels_arg(&["none".into()]), Ok(Default::default()));
        assert!(labels_arg(&["none".into(), "a=b".into()]).is_err());
        assert!(labels_arg(&["rack".into()]).is_err());
        assert!(labels_arg(&["=v".into()]).is_err());
        assert!(labels_arg(&["a=1".into(), "a=2".into()]).is_err());
        let twice = [
            ("a".to_owned(), "1".to_owned()),
            ("a".to_owned(), "1".to_owned()),
        ];
        assert_eq!(label_map(&twice), Err("a label key is given twice".into()));
        for bad in [
            &["node", "register"][..],
            &["node", "register", "n5", "--roles", "worker"],
            &["node", "register", "n5", "--label", "rack"],
            &["node", "unregister"],
            &["node", "set-labels", "n5"],
        ] {
            let mut v = vec!["torngat"];
            v.extend_from_slice(bad);
            assert!(Cli::try_parse_from(v).is_err(), "{bad:?}");
        }
    }
}
