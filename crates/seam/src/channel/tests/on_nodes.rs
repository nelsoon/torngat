//! The instances on a node across the channel: whole or not at all, on the operators' socket only.

use std::collections::BTreeMap;

use torngat_proto::console::{MAX_NODES, PLACED};
use torngat_store::Key;
use v1::instances_on_part::Part;

use super::super::on_nodes::Client;
use super::*;
use crate::{InstancesByNode, Placed};

fn names(of: &[&str]) -> Vec<Name> {
    of.iter().map(|n| Name::new(*n).unwrap()).collect()
}

fn placed(name: &str, has_disks: bool) -> Placed {
    let of = ["orgs", "acme", "projects", "web", "instances", name];
    let key = Key::new("compute", of).unwrap();
    Placed { key, has_disks }
}

fn consoles() -> consoles::Server {
    consoles::Server::new(Arc::new(Played {
        opened: mpsc::unbounded_channel().0,
        output: Some(b"login:".to_vec()),
        asked: Arc::default(),
    }))
}

fn asks(dir: &ChannelDir) -> InstancesByNode {
    Client::beside(&consoles::Client::new(&dir.config(CONSOLE_SOCKET))).tells()
}

/// What the node index tells is told as it is, in several pieces when it is long; that it cannot tell
/// is told too, and what it is not asked for is not.
#[tokio::test(flavor = "multi_thread")]
async fn the_instances_on_a_node_cross_the_channel() {
    let many = (0..3 * PLACED + 1).map(|i| placed(&format!("i{i}"), i % 2 == 0));
    let mut on = BTreeMap::new();
    on.insert(names(&["a"]).remove(0), many.collect::<Vec<_>>());
    on.insert(names(&["b"]).remove(0), vec![placed("other", true)]);
    let index = InstancesByNode::default();
    let held = on.clone();
    index.told_by(move |nodes| {
        let mut held = held.clone();
        held.retain(|n, _| nodes.contains(n));
        async move { (!nodes.contains(&Name::new("unknown").unwrap())).then_some(held) }
    });
    let dir = ChannelDir::default();
    let server = consoles().with_on_nodes(index);
    let _running = serve_consoles(server, dir.bind(CONSOLE_SOCKET, None));
    let asks = asks(&dir);
    assert_eq!(asks.on(names(&["a", "b", "c"])).await, Some(on.clone()));
    on.pop_first();
    assert_eq!(asks.on(names(&["b"])).await, Some(on));
    assert_eq!(asks.on(names(&["c"])).await, Some(BTreeMap::new()));
    assert_eq!(asks.on(names(&["a", "unknown"])).await, None);
    let most = |n: usize| (0..n).map(|i| Name::new(format!("n{i}")).unwrap());
    let all = asks.on(most(MAX_NODES).collect()).await;
    assert_eq!(all, Some(BTreeMap::new()));
    assert_eq!(asks.on(most(MAX_NODES + 1).collect()).await, None);
}

/// A socket of the consoles that was not given the index, the customers' program's, does not tell
/// which instances are on a node: its consoles alone are there.
#[tokio::test(flavor = "multi_thread")]
async fn the_customers_socket_tells_no_instance_on_a_node() {
    let dir = ChannelDir::default();
    let _running = serve_consoles(consoles(), dir.bind(CONSOLE_SOCKET, None));
    assert_eq!(asks(&dir).on(names(&["a"])).await, None);
    let client = consoles::Client::new(&dir.config(CONSOLE_SOCKET));
    let nodes = vec!["a".into()];
    let told = v1::nodes_client::NodesClient::new(client.connection())
        .instances_on(v1::InstancesOnRequest { nodes })
        .await;
    assert_eq!(told.unwrap_err().code(), tonic::Code::Unimplemented);
    let read = client.output(&path("vm-1"), 100).await;
    assert_eq!(read.unwrap(), b"login:");
}

/// A server that answers with `parts`, then `end`.
struct Scripted {
    parts: Vec<Part>,
    end: Option<Status>,
}

#[tonic::async_trait]
impl v1::nodes_server::Nodes for Scripted {
    type InstancesOnStream = ReceiverStream<Result<v1::InstancesOnPart, Status>>;

    async fn instances_on(
        &self,
        _: Request<v1::InstancesOnRequest>,
    ) -> Result<Response<Self::InstancesOnStream>, Status> {
        let (tx, rx) = mpsc::channel(self.parts.len() + 1);
        for p in &self.parts {
            let part = Some(p.clone());
            tx.try_send(Ok(v1::InstancesOnPart { part })).unwrap();
        }
        if let Some(end) = &self.end {
            tx.try_send(Err(end.clone())).unwrap();
        }
        Ok(Response::new(ReceiverStream::new(rx)))
    }
}

/// An answer that is not whole, or names what was not asked for, is none: a holder is never missed, or
/// shown, from a part of one.
#[tokio::test(flavor = "multi_thread")]
async fn instances_that_are_not_told_whole_are_not_told() {
    let on = |node: &str, keys: &[&str]| {
        let one = |k: &&str| v1::PlacedInstance {
            key: (*k).into(),
            has_disks: false,
        };
        Part::Placed(v1::Placed {
            node: node.into(),
            instances: keys.iter().map(one).collect(),
        })
    };
    let (i, total) = ("compute/orgs/acme/projects/web/instances/i", Part::Total);
    let cut = || Some(Status::unavailable("cut"));
    let cases = [
        (vec![total(2), on("a", &[i]), on("a", &[i])], None, true),
        (vec![total(2), on("a", &[i])], None, false),
        (vec![total(1), on("a", &[i, i])], None, false),
        (vec![total(1), on("a", &[i])], cut(), false),
        (vec![total(1), on("b", &[i])], None, false),
        (vec![total(1), on("a", &["Not/a key"])], None, false),
        (vec![total(1), on("a", &["platform/nodes/a"])], None, false),
        (vec![total(0), total(0)], None, false),
        (vec![on("a", &[i])], None, false),
        (vec![], None, false),
    ];
    for (case, (parts, end, good)) in cases.into_iter().enumerate() {
        let dir = ChannelDir::default();
        let service = v1::nodes_server::NodesServer::new(Scripted { parts, end });
        let router = crate::local::builder(4).add_service(service);
        let _running = serve_script(&dir, CONSOLE_SOCKET, router);
        let told = asks(&dir).on(names(&["a"])).await;
        let n = told.map(|t| t.values().map(Vec::len).sum::<usize>());
        assert_eq!(n, good.then_some(2), "case {case}");
    }
}
