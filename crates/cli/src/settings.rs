use std::path::PathBuf;

use crate::common::{parse, print_json};
use crate::http::Client;
use crate::input::path_arg;
use crate::nodes::{Roles, parse_roles};
use crate::output::FileArg;
use clap::{Args, Subcommand, ValueEnum};
use serde_json::{Value, json};

#[derive(Subcommand, Debug)]
pub(crate) enum LevelCmd {
    /// Show the level (the release every member of the store runs) and whether it is held
    Show,
    /// Keep the level from rising, for example to be able to go back to the previous release
    Hold,
    /// Let the level rise again, once every member runs a higher release
    Unhold,
}

#[derive(Subcommand, Debug)]
pub(crate) enum StreamsCmd {
    /// Show where nodes take their stream of changes
    Show,
    /// Nodes take their stream from the leader only (the default)
    Leader,
    /// Nodes may take their stream from any voting controller, chosen from their name
    Voters,
}

#[derive(Subcommand, Debug)]
pub(crate) enum DefaultNodeRolesCmd {
    /// Show the roles a new node receives when it joins
    Show,
    /// Replace the roles a new node receives when it joins: comma-separated among `compute`,
    /// `storage` and `gateway`, or `none`. Only nodes that join afterwards get them; a node
    /// already listed keeps its roles
    Set {
        /// Comma-separated role names, or `none`
        #[arg(value_parser = parse_roles)]
        roles: Roles,
    },
}

#[derive(Subcommand, Debug)]
pub(crate) enum NodeWritesCmd {
    /// Show the node write budget: writes a second, burst and mode
    Show,
    /// Change the node write budget: only what is given is stored, the rest is kept as it was
    /// (stored, or the default). Refused if someone else changed it meanwhile: run it again
    Set(NodeWritesSet),
}

#[derive(Args, Debug)]
#[group(required = true, multiple = true)]
pub(crate) struct NodeWritesSet {
    /// Writes a second each node may cause once its burst is spent: 1 to 50
    #[arg(long)]
    writes_per_second: Option<u32>,
    /// Writes each node may cause at once: 50 to 5000
    #[arg(long)]
    burst: Option<u32>,
    /// `count`: a node over its budget is served and counted; `enforce`: it is refused and told
    /// when to come back
    #[arg(long, value_parser = ["count", "enforce"])]
    mode: Option<String>,
    /// Writes a second back to the release's default
    #[arg(long, conflicts_with = "writes_per_second")]
    default_writes_per_second: bool,
    /// The burst back to the release's default
    #[arg(long, conflicts_with = "burst")]
    default_burst: bool,
    /// The mode back to the release's default
    #[arg(long, conflicts_with = "mode")]
    default_mode: bool,
}

#[derive(Subcommand, Debug)]
pub(crate) enum BootCmd {
    /// Show the setting (`/v1/platform/settings/boot`)
    Show,
    /// Accept a Secure Boot certificate in a list (key rotation: add the new certificate before
    /// any node boots with it, remove the old one once none does)
    AddSigner(AddSignerArgs),
    /// Stop accepting a Secure Boot certificate in a list
    RemoveSigner(SignerArgs),
    /// Whether nodes must prove their boot to join (`true` or `false`)
    SetRequired {
        #[arg(action = clap::ArgAction::Set)]
        required: bool,
    },
}

/// `boot add-signer`: the certificate file only, its SHA-256 computed here, so that nothing
/// typed in is ever taken, kept and shown as a signer (owner's decision Q451 c, #257).
#[derive(Args, Debug)]
pub(crate) struct AddSignerArgs {
    /// pk, kek or db: certificates accepted in the firmware's list of that name; boot:
    /// certificates accepted to verify boot components (boot loader, kernel image, option ROMs)
    #[arg(value_enum)]
    pub(crate) list: SignerList,
    /// The certificate, a PEM or DER file
    #[arg(long, value_parser = path_arg())]
    pub(crate) cert: PathBuf,
}

/// `boot remove-signer`: the certificate file, or the SHA-256 the setting shows.
#[derive(Args, Debug)]
pub(crate) struct SignerArgs {
    /// pk, kek or db: certificates accepted in the firmware's list of that name; boot:
    /// certificates accepted to verify boot components (boot loader, kernel image, option ROMs)
    #[arg(value_enum)]
    pub(crate) list: SignerList,
    /// The certificate, a PEM or DER file
    #[arg(
        long,
        required_unless_present = "sha256",
        conflicts_with = "sha256",
        value_parser = path_arg()
    )]
    cert: Option<PathBuf>,
    /// Or the SHA-256 of its DER encoding, 64 lowercase hex digits
    #[arg(long)]
    sha256: Option<String>,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SignerList {
    Pk,
    Kek,
    Db,
    Boot,
}

impl SignerList {
    fn field(self) -> &'static str {
        match self {
            Self::Pk => "pk",
            Self::Kek => "kek",
            Self::Db => "db",
            Self::Boot => "boot",
        }
    }
}

/// The SHA-256 the boot setting lists a certificate by, given or of the certificate file given.
pub(crate) fn signer_sha256(a: &SignerArgs) -> Result<String, String> {
    if let Some(h) = &a.sha256 {
        if !torngat_api::settings::is_sha256_hex(h) {
            return Err("--sha256: 64 lowercase hex digits".into());
        }
        return Ok(h.clone());
    }
    let Some(path) = &a.cert else {
        return Err("give --cert or --sha256".into());
    };
    cert_sha256(path)
}

/// The SHA-256 of the DER encoding of the one certificate in the PEM or DER file `path`.
pub(crate) fn cert_sha256(path: &std::path::Path) -> Result<String, String> {
    let file = FileArg::given(path.to_path_buf(), "--cert");
    let bytes = std::fs::read(path).map_err(|e| format!("cannot read {file}: {e}"))?;
    let der = match torngat_pki::pem_certs(&bytes) {
        Ok(certs) => match <[Vec<u8>; 1]>::try_from(certs) {
            Ok([der]) => der,
            Err(_) => return Err(format!("{file}: one certificate, please")),
        },
        Err(_) => bytes,
    };
    torngat_pki::spki_der(&der).map_err(|_| format!("{file}: not a certificate"))?;
    Ok(torngat_pki::hex_sha256(&der))
}

pub(crate) const BOOT_SETTING: &str = "/v1/platform/settings/boot";

/// The setting at `path`, read; `change` applied; written back whole with the etag read, so that
/// a change made by someone else meanwhile is refused (`409`) rather than lost. The setting as
/// stored after.
pub(crate) async fn change_setting(
    c: &Client,
    path: &str,
    change: impl FnOnce(&mut Value) -> Result<(), String>,
) -> Result<Value, String> {
    let mut setting = parse(&c.request("GET", path, None).await?)?;
    change(&mut setting)?;
    let body = serde_json::to_vec(&setting).map_err(|e| e.to_string())?;
    parse(&c.request("PUT", path, Some(body)).await?)
}

/// The boot setting, changed by [`change_setting`]. Prints it, and says when it refuses every
/// join.
pub(crate) async fn change_boot(
    c: &Client,
    change: impl FnOnce(&mut Value) -> Result<(), String>,
) -> Result<(), String> {
    print_boot(&change_setting(c, BOOT_SETTING, change).await?);
    Ok(())
}

/// Prints the boot setting, and on standard error what is wrong with it if it is required and
/// refuses every join.
pub(crate) fn print_boot(setting: &Value) {
    print_json(setting);
    if let Ok(s) = serde_json::from_value::<torngat_api::settings::BootSettings>(setting.clone())
        && let Some(problem) = s.problem()
    {
        eprintln!("note: {problem}");
    }
}

/// Adds (`add`) or removes the signer `hash` in the boot setting's `list`.
pub(crate) async fn change_signer(
    c: &Client,
    list: SignerList,
    hash: String,
    add: bool,
) -> Result<(), String> {
    let field = list.field();
    change_boot(c, |setting| {
        let list = setting
            .get_mut(field)
            .and_then(Value::as_array_mut)
            .ok_or("the boot setting has no such list")?;
        let at = list.iter().position(|v| v.as_str() == Some(&hash));
        match (add, at) {
            (true, None) => list.extend([json!(hash)]),
            (false, Some(i)) => {
                list.remove(i);
            }
            // Neither message repeats the hash: given to remove-signer, it could be a key in hex
            // pasted by mistake.
            (true, Some(_)) => {
                return Err(format!("that certificate is already accepted in {field}"));
            }
            (false, None) => return Err(format!("that certificate is not accepted in {field}")),
        }
        Ok(())
    })
    .await
}

/// `level show`, `level hold`, `level unhold`: the answer is the level as stored after.
pub(crate) async fn level(c: &Client, cmd: &LevelCmd) -> Result<(), String> {
    const PATH: &str = "/v1/platform/settings/level";
    let out = match cmd {
        LevelCmd::Show => c.request("GET", PATH, None).await?,
        LevelCmd::Hold | LevelCmd::Unhold => {
            let body = json!({"hold": matches!(cmd, LevelCmd::Hold)});
            c.request("PUT", PATH, Some(body.to_string().into_bytes()))
                .await?
        }
    };
    print_json(&parse(&out)?);
    Ok(())
}

/// `streams show`, `streams leader`, `streams voters`: the answer is the setting as stored after.
pub(crate) async fn streams(c: &Client, cmd: &StreamsCmd) -> Result<(), String> {
    const PATH: &str = "/v1/platform/settings/nodestreams";
    let out = match cmd {
        StreamsCmd::Show => c.request("GET", PATH, None).await?,
        StreamsCmd::Leader | StreamsCmd::Voters => {
            let streams = if matches!(cmd, StreamsCmd::Voters) {
                "voters"
            } else {
                "leader"
            };
            let body = json!({ "streams": streams });
            c.request("PUT", PATH, Some(body.to_string().into_bytes()))
                .await?
        }
    };
    print_json(&parse(&out)?);
    Ok(())
}

/// `default-node-roles show`, `default-node-roles set`: the answer is the setting as stored after.
pub(crate) async fn default_node_roles(
    c: &Client,
    cmd: &DefaultNodeRolesCmd,
) -> Result<(), String> {
    const PATH: &str = "/v1/platform/settings/defaultnoderoles";
    let out = match cmd {
        DefaultNodeRolesCmd::Show => c.request("GET", PATH, None).await?,
        DefaultNodeRolesCmd::Set { roles } => {
            let body = json!({ "roles": roles.0 });
            c.request("PUT", PATH, Some(body.to_string().into_bytes()))
                .await?
        }
    };
    print_json(&parse(&out)?);
    Ok(())
}

/// `node-writes show`, `node-writes set`: the answer is the setting as stored after. The bounds
/// are checked by the API.
pub(crate) async fn node_writes(c: &Client, cmd: &NodeWritesCmd) -> Result<(), String> {
    const PATH: &str = "/v1/platform/settings/nodewrites";
    let out = match cmd {
        NodeWritesCmd::Show => parse(&c.request("GET", PATH, None).await?)?,
        NodeWritesCmd::Set(set) => {
            change_setting(c, PATH, |setting| node_writes_change(setting, set)).await?
        }
    };
    print_json(&out);
    Ok(())
}

/// The `PUT` body of `node-writes set` from the answer of `GET`: the fields the setting stores
/// (those `defaults` does not name), the etag, then `set` applied. A field left out of the body is
/// the default (#158), so a field the answer names a default stays one unless `set` gives it.
fn node_writes_change(setting: &mut Value, set: &NodeWritesSet) -> Result<(), String> {
    let o = setting
        .as_object_mut()
        .ok_or("the node write budget setting is not a JSON object")?;
    let defaults = o.remove("defaults").unwrap_or(Value::Null);
    for name in defaults.as_array().into_iter().flatten() {
        o.remove(name.as_str().ok_or("a default is not named by a string")?);
    }
    for (given, name, to_default) in [
        (
            set.writes_per_second.map(|n| json!(n)),
            "writes_per_second",
            set.default_writes_per_second,
        ),
        (set.burst.map(|n| json!(n)), "burst", set.default_burst),
        (
            set.mode.as_ref().map(|m| json!(m)),
            "mode",
            set.default_mode,
        ),
    ] {
        if let Some(v) = given {
            o.insert(name.into(), v);
        } else if to_default {
            o.remove(name);
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::tests::parsed;
    use crate::{Cli, Command};
    use clap::Parser;

    #[test]
    fn level_commands() {
        assert!(matches!(
            parsed(&["level", "show"]),
            Command::Level(LevelCmd::Show)
        ));
        assert!(matches!(
            parsed(&["level", "hold"]),
            Command::Level(LevelCmd::Hold)
        ));
        assert!(matches!(
            parsed(&["level", "unhold"]),
            Command::Level(LevelCmd::Unhold)
        ));
        for bad in [&["level"][..], &["level", "set"], &["level", "hold", "now"]] {
            let mut v = vec!["torngat"];
            v.extend_from_slice(bad);
            assert!(Cli::try_parse_from(v).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn streams_commands() {
        assert!(matches!(
            parsed(&["streams", "show"]),
            Command::Streams(StreamsCmd::Show)
        ));
        assert!(matches!(
            parsed(&["streams", "leader"]),
            Command::Streams(StreamsCmd::Leader)
        ));
        assert!(matches!(
            parsed(&["streams", "voters"]),
            Command::Streams(StreamsCmd::Voters)
        ));
        for bad in [
            &["streams"][..],
            &["streams", "all"],
            &["streams", "voters", "now"],
        ] {
            let mut v = vec!["torngat"];
            v.extend_from_slice(bad);
            assert!(Cli::try_parse_from(v).is_err(), "{bad:?}");
        }
    }

    /// #167: `default-node-roles show` and `default-node-roles set <roles|none>`; an unknown role name is
    /// refused here (a member role is refused by the API).
    #[test]
    fn new_nodes_commands() {
        use torngat_api::node::Role;
        assert!(matches!(
            parsed(&["default-node-roles", "show"]),
            Command::DefaultNodeRoles(DefaultNodeRolesCmd::Show)
        ));
        for (arg, want) in [
            ("compute", vec![Role::Compute]),
            ("compute,storage", vec![Role::Compute, Role::Storage]),
            ("none", vec![]),
        ] {
            match parsed(&["default-node-roles", "set", arg]) {
                Command::DefaultNodeRoles(DefaultNodeRolesCmd::Set { roles }) => {
                    assert_eq!(roles.0, want, "{arg}")
                }
                c => panic!("{arg}: {c:?}"),
            }
        }
        for bad in [
            &["default-node-roles"][..],
            &["default-node-roles", "set-roles"],
            &["default-node-roles", "set-roles", "worker"],
            &["default-node-roles", "show", "now"],
        ] {
            let mut v = vec!["torngat"];
            v.extend_from_slice(bad);
            assert!(Cli::try_parse_from(v).is_err(), "{bad:?}");
        }
    }

    /// #158: `node-writes show` and `node-writes set` with at least one of `--writes-per-second`,
    /// `--burst`, `--mode count|enforce` and the `--default-...` flags that return a field to the
    /// release's default; a value and its `--default-...` together are refused. The bounds are
    /// the API's.
    #[test]
    fn node_writes_commands() {
        assert!(matches!(
            parsed(&["node-writes", "show"]),
            Command::NodeWrites(NodeWritesCmd::Show)
        ));
        for (args, want, defaults) in [
            (&["--burst", "400"][..], (None, Some(400), None), [false; 3]),
            (
                &[
                    "--writes-per-second",
                    "10",
                    "--burst",
                    "400",
                    "--mode",
                    "enforce",
                ],
                (Some(10), Some(400), Some("enforce")),
                [false; 3],
            ),
            (
                &["--mode", "count"],
                (None, None, Some("count")),
                [false; 3],
            ),
            (
                &["--default-burst"],
                (None, None, None),
                [false, true, false],
            ),
            (
                &[
                    "--mode",
                    "count",
                    "--default-writes-per-second",
                    "--default-burst",
                ],
                (None, None, Some("count")),
                [true, true, false],
            ),
            (
                &["--default-mode"],
                (None, None, None),
                [false, false, true],
            ),
        ] {
            let mut v = vec!["node-writes", "set"];
            v.extend_from_slice(args);
            match parsed(&v) {
                Command::NodeWrites(NodeWritesCmd::Set(s)) => assert_eq!(
                    (
                        (s.writes_per_second, s.burst, s.mode.as_deref()),
                        [s.default_writes_per_second, s.default_burst, s.default_mode]
                    ),
                    (want, defaults),
                    "{args:?}"
                ),
                c => panic!("{args:?}: {c:?}"),
            }
        }
        for bad in [
            &["node-writes"][..],
            &["node-writes", "set"],
            &["node-writes", "set", "--mode", "off"],
            &["node-writes", "set", "--burst", "-1"],
            &["node-writes", "set", "--burst", "many"],
            &["node-writes", "show", "now"],
            &["node-writes", "set", "--burst", "400", "--default-burst"],
            &["node-writes", "set", "--mode", "count", "--default-mode"],
            &[
                "node-writes",
                "set",
                "--writes-per-second",
                "5",
                "--default-writes-per-second",
            ],
            &["node-writes", "set", "--default-burst", "400"],
        ] {
            let mut v = vec!["torngat"];
            v.extend_from_slice(bad);
            assert!(Cli::try_parse_from(v).is_err(), "{bad:?}");
        }
    }

    /// #158: `node-writes set` sends back only the fields the setting stores (those the answer
    /// does not name in `defaults`) and the etag, with what was given applied: `--mode count` on a
    /// cluster that never set anything stores the mode alone, a field stored stays stored, and a
    /// `--default-...` flag leaves its field out.
    #[test]
    fn node_writes_set_sends_only_what_is_stored() {
        let set = |args: &[&str]| {
            let mut v = vec!["node-writes", "set"];
            v.extend_from_slice(args);
            match parsed(&v) {
                Command::NodeWrites(NodeWritesCmd::Set(s)) => s,
                c => panic!("{args:?}: {c:?}"),
            }
        };
        let fresh = json!({"writes_per_second": 5, "burst": 200, "mode": "enforce",
            "defaults": ["writes_per_second", "burst", "mode"], "etag": "\"0\""});
        let burst_set = json!({"writes_per_second": 5, "burst": 400, "mode": "count",
            "defaults": ["writes_per_second"], "etag": "\"9\""});
        for (answer, args, body) in [
            (
                &fresh,
                &["--mode", "count"][..],
                json!({"mode": "count", "etag": "\"0\""}),
            ),
            (&fresh, &["--default-burst"], json!({"etag": "\"0\""})),
            (
                &burst_set,
                &["--writes-per-second", "10"],
                json!({"writes_per_second": 10, "burst": 400, "mode": "count", "etag": "\"9\""}),
            ),
            (
                &burst_set,
                &["--default-burst", "--mode", "enforce"],
                json!({"mode": "enforce", "etag": "\"9\""}),
            ),
            (
                &burst_set,
                &["--default-writes-per-second"],
                json!({"burst": 400, "mode": "count", "etag": "\"9\""}),
            ),
        ] {
            let mut v = answer.clone();
            assert_eq!(node_writes_change(&mut v, &set(args)), Ok(()), "{args:?}");
            assert_eq!(v, body, "{args:?}");
        }
        for bad in [json!([1]), json!({"defaults": [1], "mode": "count"})] {
            let mut v = bad.clone();
            assert!(
                node_writes_change(&mut v, &set(&["--burst", "400"])).is_err(),
                "{bad}"
            );
        }
    }
}
