//! `torngat placement`: which node, or which storage pool, everything is on. For the operator: a
//! project's own lists do not say it.

use std::fmt::Write as _;

use clap::{Args, Subcommand};
use serde_json::{Value, json};
use torngat_api::Name;

use crate::common::{POOL, list_all, org_and_project, parse_name, show_items};
use crate::http::Client;
use crate::{Cli, Format, output};

#[derive(Subcommand, Debug)]
pub(crate) enum PlacementCmd {
    /// Instances, each with its node
    Instances(On),
    /// Volumes, each with its storage pool and that pool's node
    Volumes {
        #[command(flatten)]
        on: On,
        /// Only those in this storage pool
        #[arg(long, value_parser = parse_name)]
        pool: Option<Name>,
    },
    /// Images, each with the node that has it
    Images(On),
}

#[derive(Args, Debug)]
pub(crate) struct On {
    /// Only those on this node
    #[arg(long, value_parser = parse_name)]
    node: Option<Name>,
}

/// The list at `route`, asked for what is on `node`, in `pool`, in `project`.
fn path(
    route: &str,
    project: Option<&str>,
    on: &On,
    pool: Option<&Name>,
) -> Result<String, String> {
    let mut query = Vec::new();
    if let Some(p) = project {
        let (org, project) =
            org_and_project(p).ok_or("--project must be ORG/PROJECT, with valid names")?;
        query.push(format!("org={org}&project={project}"));
    }
    query.extend(on.node.as_ref().map(|n| format!("node={n}")));
    query.extend(pool.map(|p| format!("pool={p}")));
    let mut path = route.to_owned();
    if !query.is_empty() {
        let _ = write!(path, "?{}", query.join("&"));
    }
    Ok(path)
}

/// Gives each volume, for the table, the node of its pool. One whose pool is gone gets none.
fn add_nodes(volumes: &mut [Value], pools: &[Value]) {
    for v in volumes {
        let pool = v.pointer("/status/pool/uid");
        let node = pools
            .iter()
            .find(|p| pool.is_some() && p.pointer("/metadata/uid") == pool)
            .and_then(|p| p.pointer("/spec/node"));
        v["status"]["node"] = json!(node);
    }
}

pub(crate) async fn placement(c: &Client, cli: &Cli, cmd: &PlacementCmd) -> Result<(), String> {
    let project = cli.project.as_deref();
    let (path, columns) = match cmd {
        PlacementCmd::Instances(on) => {
            let path = path("/v1/platform/placement/instances", project, on, None)?;
            (path, &output::PLACED)
        }
        PlacementCmd::Images(on) => (
            path("/v1/platform/placement/images", project, on, None)?,
            &output::PLACED,
        ),
        PlacementCmd::Volumes { on, pool } => {
            let path = path("/v1/platform/placement/volumes", project, on, pool.as_ref())?;
            (path, &output::PLACED_VOLUMES)
        }
    };
    let mut items = list_all(c, &path).await?;
    if matches!(cmd, PlacementCmd::Volumes { .. }) && cli.output != Some(Format::Json) {
        let pools = list_all(c, &POOL.collection_path(None)?).await?;
        add_nodes(&mut items, &pools);
    }
    show_items(cli, items, columns);
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::tests::n;

    #[test]
    fn paths_ask_for_what_is_given() {
        let all = On { node: None };
        let on = On {
            node: Some(n("n1")),
        };
        assert_eq!(
            path("/v1/platform/placement/images", None, &all, None).unwrap(),
            "/v1/platform/placement/images"
        );
        assert_eq!(
            path(
                "/v1/platform/placement/volumes",
                Some("acme/web"),
                &on,
                Some(&n("p1"))
            )
            .unwrap(),
            "/v1/platform/placement/volumes?org=acme&project=web&node=n1&pool=p1"
        );
        assert!(path("/v1/platform/placement/volumes", Some("acme"), &all, None).is_err());
    }

    /// A volume is on the node of its pool, found by the pool's uid: a pool made again under the
    /// same name is another one.
    #[test]
    fn a_volume_s_node_is_its_pool_s() {
        let pool = |uid: &str, node: &str| json!({"metadata": {"name": "p", "uid": uid}, "spec": {"node": node}});
        let scope = json!({"kind": "project", "org": "acme", "project": "web"});
        let volume = |pool: Value| {
            json!({
                "metadata": {"name": "v", "scope": scope},
                "status": {"phase": "ready", "pool": pool, "formatted": true},
            })
        };
        let mut volumes = [
            volume(json!({"name": "p", "uid": "u2"})),
            volume(json!({"name": "p", "uid": "u3"})),
            volume(Value::Null),
        ];
        volumes[2]["metadata"]["scope"] = json!({"kind": "platform"});
        add_nodes(&mut volumes, &[pool("u1", "n1"), pool("u2", "n2")]);
        assert_eq!(
            output::render(&output::PLACED_VOLUMES, &volumes),
            "PROJECT   NAME  PHASE  POOL  NODE  FORMATTED\n\
             acme/web  v     ready  p     n2    yes\n\
             acme/web  v     ready  p     -     yes\n\
             platform  v     ready  -     -     yes\n"
        );
    }
}
