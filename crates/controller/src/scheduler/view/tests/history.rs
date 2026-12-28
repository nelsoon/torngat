//! Generated histories of instances that come, stop, park, change their size and start, with real
//! passes (#145): what can run on a node fits its memory after every step.

use std::collections::HashSet;

use torngat_api::compute::{InstancePhase, PowerState};
use torngat_store::testnet::SplitMix64;

use super::starts::{ended, recorded};
use super::*;

/// What is there, and what happened.
#[derive(Default)]
struct Seen {
    names: Vec<String>,
    /// Those whose node said that they are stopped, and that no pass has started since: the only ones
    /// that hold nothing on their node, parked or not yet. Only their size is changed.
    off: HashSet<String>,
    /// The starts that no pass has answered.
    asked: HashMap<String, Uuid>,
    placed: usize,
    parked: usize,
    granted: usize,
    refused: usize,
}

/// One event of a customer or of a node, of any instance or of a new one.
async fn event(ctl: &Controller, r: &mut SplitMix64, seen: &mut Seen) {
    if seen.names.len() < 4 || (seen.names.len() < 12 && r.below(6) == 0) {
        let name = format!("i{}", seen.names.len());
        let mut v: Value = serde_json::from_slice(&instance(&name, None, &[])).unwrap();
        v["spec"]["memory_mib"] = json!([64, 128][r.below(2) as usize]);
        put_instance(ctl, &name, v.to_string().into_bytes()).await;
        seen.names.push(name);
        return;
    }
    let name = seen.names[r.below(seen.names.len() as u64) as usize].clone();
    let mut inst = get(ctl, &name).await;
    if inst.status.node.is_none() || seen.asked.contains_key(&name) {
        return;
    }
    let said = inst.status.observed_generation == inst.metadata.generation;
    if inst.spec.power_state == PowerState::Running {
        if said {
            // Stopped by its customer.
            inst.spec.power_state = PowerState::Stopped;
            inst.metadata.generation += 1;
        } else {
            inst.status.phase = InstancePhase::Running;
            inst.status.observed_generation = inst.metadata.generation;
        }
    } else if !seen.off.contains(&name) {
        inst.status.phase = InstancePhase::Stopped;
        inst.status.observed_generation = inst.metadata.generation;
        seen.off.insert(name.clone());
    } else if r.below(3) == 0 {
        inst.spec.memory_mib = [64, 128, 192, 512][r.below(4) as usize];
        inst.metadata.generation += 1;
    } else {
        let op = Uuid::now_v7();
        recorded(ctl, &name, op).await;
        inst.status.start_asked = true;
        inst.status.pending_operation = Some(op);
        seen.asked.insert(name.clone(), op);
    }
    put_instance(ctl, &name, serde_json::to_vec(&inst).unwrap()).await;
}

/// Reads every instance after `at`: what became of the starts, and the memory that can be in use.
async fn check(ctl: &Controller, seen: &mut Seen, at: &str) {
    let mut used: HashMap<Name, u64> = HashMap::new();
    for name in &seen.names {
        let inst = get(ctl, name).await;
        if let Some(op) = seen.asked.get(name).filter(|_| !inst.status.start_asked) {
            if inst.spec.power_state == PowerState::Running {
                seen.granted += 1;
                seen.off.remove(name);
            } else {
                let full = Some(("UNAVAILABLE".into(), "NO_CAPACITY".into()));
                assert_eq!(ended(ctl, *op).await, Some(full), "{at}: {name}");
                seen.refused += 1;
            }
            seen.asked.remove(name);
        }
        let off = seen.off.contains(name);
        assert!(off || !inst.status.parked, "{at}: {name} may run");
        seen.parked += usize::from(inst.status.parked);
        let Some(node) = inst.status.node.filter(|_| !off) else {
            continue;
        };
        seen.placed += 1;
        *used.entry(node).or_default() += inst.spec.memory_mib;
    }
    for (node, used) in used {
        assert!(used <= 256, "{at}: {node} holds {used} MiB of 256");
    }
}

/// After every step, whatever was dropped, what may run on a node fits it: what is wanted running there, and
/// what its node has not said to be stopped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_can_run_fits_its_node_after_every_step() {
    let mut seen = Seen::default();
    for seed in 0..4 {
        let mut r = SplitMix64::new(seed);
        let (_dir, ctl) = controller().await;
        for node in ["n1", "n2"] {
            put_node(&ctl, node, 256, true).await;
        }
        (seen.names, seen.off, seen.asked) = Default::default();
        for step in 0..100 {
            for _ in 0..=r.below(4) {
                event(&ctl, &mut r, &mut seen).await;
            }
            for node in ["n1", "n2"] {
                ctl.live.touch(&caller(node));
            }
            if r.below(8) == 0 {
                // Dropped as its first writes are not answered; what it sent lands before or after the next
                // pass begins.
                let held = tokio::time::Instant::now() + Duration::from_millis(100);
                ctl.store.stall_apply_until(held).unwrap();
                let pass = loop_pass(&ctl, Instant::now());
                let _ = tokio::time::timeout(Duration::from_millis(50), pass).await;
            }
            loop_pass(&ctl, Instant::now()).await.unwrap();
            check(&ctl, &mut seen, &format!("seed {seed} step {step}")).await;
        }
        ctl.store.shutdown().await.unwrap();
    }
    let many = [seen.placed, seen.parked, seen.granted, seen.refused];
    assert!(many.iter().all(|n| *n >= 20), "HISTORY {many:?}");
}
