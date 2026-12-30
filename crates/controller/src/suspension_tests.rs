//! The operator's suspension (#552 R3-12) beside the rest of the controller: a role's removal, and
//! the customer's wish.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::json;
use time::OffsetDateTime;
use torngat_api::compute::{Instance, PowerState};
use torngat_api::node::Role;
use torngat_members::removal::{self, Removal};
use torngat_store::Precondition;

use crate::keys;
use crate::node_index::tests::{suspension, ikey, instance, resume, n, node_uid, projects, store};
use crate::removals::compute_once;

/// A suspension and a resume move no generation, so a `stopped` report at the instance's generation
/// proves nothing of an instance that is wanted running: after a suspension, a resume, the suspension's
/// report come late, and another suspension, a removal of `compute` takes nothing off the node. It
/// reads the customer's wish, which no suspension writes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_waits_for_a_suspended_instance_whatever_was_reported() {
    let (_dir, s) = store().await;
    let at = |t| OffsetDateTime::from_unix_timestamp(t).unwrap();
    let node = json!({
        "metadata": {"name": "n1", "scope": {"kind": "platform"}, "uid": node_uid("n1"),
                     "generation": 1},
        "spec": {"roles": []},
        "status": {"phase": "active", "compute": {"state": "held", "removal": 1}},
    });
    let node = serde_json::to_vec(&node).unwrap();
    s.put(keys::node(&n("n1")).unwrap(), node, Precondition::None)
        .await
        .unwrap();
    let open = Removal::open(1, at(0));
    removal::change(&s, &n("n1"), Role::Compute, |_| Some(open.clone()))
        .await
        .unwrap();
    let report = async |phase: &str| {
        let mut v: serde_json::Value =
            serde_json::from_slice(&instance("vm", Some("n1"), &[])).unwrap();
        v["status"]["phase"] = json!(phase);
        v["status"]["observed_generation"] = json!(1);
        let v = serde_json::to_vec(&v).unwrap();
        s.put(ikey("vm"), v, Precondition::None).await.unwrap();
    };
    let project = &projects()[0];
    let nothing_taken = async |now: i64, what: &str| {
        let steps = compute_once(&s, at(now)).await.unwrap();
        assert!(steps.is_empty(), "{what}: {steps:?}");
        let v = s.get(&ikey("vm")).await.unwrap().unwrap();
        let vm: Instance = serde_json::from_slice(&v.value).unwrap();
        assert_eq!(vm.status.node, Some(n("n1")), "{what}");
        assert_eq!(vm.spec.power_state, PowerState::Running, "{what}");
    };
    report("running").await;
    suspension(&s, project).await;
    nothing_taken(1, "suspended").await;
    resume(&s, project).await;
    report("stopped").await;
    nothing_taken(2, "resumed, the suspension's report late").await;
    suspension(&s, project).await;
    nothing_taken(3, "suspended again").await;
    s.shutdown().await.unwrap();
}

/// Nothing in the controller, its store handle or the agent writes a customer's wish, but the one line
/// that grants a start its customer asked ([`GRANT`], #145): what a suspension stops is wanted as before once
/// it is resumed. A scan of text: it sees an assignment to the
/// field (`x.spec.power_state` before a `=`), not a struct written with the field (`InstanceSpec {
/// power_state: .. }`), a JSON value's (`v["power_state"] = ..`), a value moved in whole
/// (`x.spec = ..`), nor a write through a reference or in another crate.
#[test]
fn the_wish_is_never_written() {
    fn sources(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            if p.is_dir() && name != "tests" {
                sources(&p, out);
            } else if name.ends_with(".rs") {
                out.push(p);
            }
        }
    }
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let crates = crates.parent().unwrap();
    let mut files = Vec::new();
    for of in ["controller", "seam", "agent"] {
        sources(&crates.join(of).join("src"), &mut files);
    }
    /// The file and the line of the grant, its two sides apart: this file is read too.
    const GRANT: (&str, [&str; 2]) = (
        "controller/src/scheduler/starts.rs",
        ["inst.spec.power_state", "PowerState::Running;"],
    );
    let (mut read, mut granted) = (0, 0);
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap();
        for (at, name) in text.match_indices("power_state") {
            read += 1;
            let mut rest = text[at + name.len()..].trim_start().chars();
            let written = rest.next() == Some('=') && !matches!(rest.next(), Some('=' | '>'));
            if !written {
                continue;
            }
            let before = text[..at].rfind('\n').map_or(0, |i| i + 1);
            let line = text[before..].lines().next().unwrap().trim();
            let grants = f.ends_with(GRANT.0) && line == GRANT.1.join(" = ");
            assert!(grants, "{} writes it: {line}", f.display());
            granted += 1;
        }
    }
    assert_eq!(granted, 1, "the grant, and once");
    assert!(read > 5, "the scan finds what reads it: {read}");
}
