# #157: three controllers, main against the late-confirmation drain (fix a), with one controller as a control, 2026-12-20

Criterion (#157, "measure first"): with the node index's debug log on the leader, does the ~10 s
tail of create-to-node at three controllers (2026-12-19 record) end at one of its two 10 s
bounds: cause 1, `CONFIRM_GRACE` (the leader not confirmed for 10 s, every stream ended), or
cause 2, the store's `WRITE_TIMEOUT` on `ReportInstance` while the load tool's node does not read
its set stream? And does fix a (`controller/157-drain-late-confirm`: the index applies what its
watch queued after a late confirmation too, sent while the lead is still serving) bring three
controllers close to one?
Commits: baseline `77ce9fba` (main; its code is that of `eff33f9d`, the commits after it touch
only harness files), fix a `d8041889` (on `eff33f9d`); release builds of `torngatd`, `torngat` and
`torngat-loadtest`; the load tool of the baseline build for every run.
Setup:
- Three virtual machines of 12 vCPU and 16 GB running the host image (2026.1.0, the previous
  lab cluster's units stopped), each running `torngatd` in the test form as an unprivileged user
  (`torngatd init --controller-child --roles controller --tpm optional --tpm-device none
  --boot-proof optional --allow-unsealed-root` on the first, `torngatd run --controller-child`
  under a transient systemd unit with `Restart=always`, open-file limit 65536); the two others
  joined with their node key in the VM's TPM (a token pinned to its endorsement key), then given
  `controller` with their peer addresses. Three voters, the first the leader throughout every
  run. The store on each VM's encrypted root.
- Leader's log: `RUST_LOG=info,torngat_controller::node_index=debug,openraft::core::heartbeat=info,openraft::replication=info`
  (the same on the two others).
- Two load generators (12 vCPU; one Debian 13 with 12 GB, one the host image with its own
  `torngatd` stopped, 16 GB), 2,500 nodes each, joined for real (`provision`, 8 in flight), on
  the cluster's private network, clocks NTP-synchronized. `run` at the leader's addresses, ramp
  60 s. Phases: `start` (75 s), `steady` (120 s), `burst` (15,000 creates of 64 GiB per generator,
  8 in flight each, then 120 s), `after`.
- A new store for each run: baseline, fix a, then the control (main, one controller: the first
  VM alone, the same form and the same load). A fourth run on main, three controllers, had a
  `steady` of 60 s, the same burst, then `reconnect` (`SIGUSR1` to both generators, 90 s), with
  `/proc/stat` sampled once a second on all five VMs.
- The five VMs share one hypervisor host (60 vCPU in all).
- Controller CPU and memory from systemd's accounting of the transient unit (the node half and
  the controller program).

Create-to-node is the load tool's `delivery.create` (from the instance's `update_time` to the
set holding it on its node), both generators merged (`torngat-loadtest merge`).

| Run | Create-to-node (median, p99, p99.9, worst) | `ReportInstance` (median, p99, p99.9, worst) | Heartbeat p99, worst | 30,000 creates took; API create median | Leader CPU during the creates |
|-----|------|------|------|------|------|
| baseline, main, three controllers | 270 ms, 6.03 s, 7.01 s, **7.14 s** | 62 ms, 623 ms, 6.86 s, 6.86 s | 219 ms, 653 ms | 130 s; 60 ms | 4.8 cores, 2.1 GB after |
| fix a, three controllers | 283 ms, 4.52 s, 5.31 s, **5.37 s** | 64 ms, 1.90 s, 2.05 s, 2.10 s | 274 ms, 3.29 s | 118 s; 54 ms | 5.0 cores, 2.0 GB |
| control, main, **one** controller | 242 ms, 5.70 s, 6.29 s, **6.32 s** | 74 ms, 1.34 s, 1.47 s, 1.53 s | 721 ms, 7.68 s | 88 s; 38 ms | 4.6 cores, 2.0 GB |
| main again, three controllers | 369 ms, 1.21 s, 1.72 s, **2.39 s** | 91 ms, 315 ms, 803 ms, 1.09 s | 209 ms, 1.02 s | 183 s; - | - |

| Per generator | Baseline | Fix a | Control |
|------|------|------|------|
| create-to-node p99 / worst, generator A | 6.62 s / 7.14 s | 2.06 s / 2.28 s | 1.72 s / 2.37 s |
| create-to-node p99 / worst, generator B | 786 ms / 1.39 s | 4.98 s / 5.37 s | 6.03 s / 6.32 s |
| `ReportInstance` worst, A / B | 6.86 s / 575 ms | 826 ms / 2.10 s | 1.41 s / 1.53 s |

The leader's log in each burst (from the burst's start to a minute after it):

| Run | `leadership confirmed for syncs` | `... on tick` | Not confirmed / rebuilt / keeps lagging | Replication `Timeout expired` |
|-----|------|------|------|------|
| baseline | 42,873 batches, **none `ok=false`**, took 2.5 ms median, 22 ms p99, 210 ms worst | 275, none `ok=false`, worst 197 ms, `queued` at most 17 | none / none / none | 7 lines (followers 2 and 3, at 63, 75 and 118 s into the burst) |
| fix a | 44,762, none `ok=false`, 1.7 ms, 21 ms, 223 ms | 251, none, worst 48 ms | none / none / none | 2 lines (at 54 s) |
| control | 105,731, none, 0.1 ms, 12 ms, 282 ms | 242, none, worst 119 ms | none / none / none | (one voter) |
| main again | 56,552, none, 3.4 ms, 28 ms, 652 ms | 398, none, worst 101 ms | none / none / none | 12 lines |

Other results:
- Scheduler (baseline): 15,555 then 11,926 placed a minute, longest pass 406 ms then 1,003 ms;
  fix a 9,143, 16,470, 4,387, longest 2,041 ms; control 8,008, 21,008, longest 1,105 ms.
- Load tool counters in every burst: no `session.end.*`, no `report_instance.err.*` or
  `.refused`, no `sync.open.err.*`, no `sync.compare_again`, no `session.gap`: no session ended.
- Node write budget: `over` 0 in every minute line of every run, lowest level 192 of 200.
- Checks: no failure in `start`, `burst`, `reconnect` and `after` of any run. Every run's `steady`
  phase reports failures (21 at most per generator: instances unplaced and one extra instance on
  some nodes after 60 s): that phase's settle check runs into the burst, which starts as it ends,
  and sees the burst's instances (the same as noted on 2026-12-19). Not a fault of the system.
- CPU steal (fourth run, whole run): 14 % on average on the leader's VM, 29 % in its worst
  second; 6 % on the followers and generators, up to 33 % in a second.
- Reconnect-all at three controllers (#156, fourth run): 5,000 sessions ended at once and every
  node had its set again without action; register 598 ms median, 1.44 s worst; first set after
  the reconnect 10.1 s median, 18.6 s worst (one controller on 2026-12-19: 2.1 s median, 3.2 s
  worst); 499 connection attempts failed and were retried; the checks of the phase passed; the
  leader's confirmations stayed ok (worst 652 ms).

Verdict: **neither cause shows; fix a is not shown to change anything.** In no run was the
leader ever unconfirmed: no `ok=false`, no confirmation near 1 s or 2-3 s, no "not confirmed as
the leader", no rebuild. So cause 1 (`CONFIRM_GRACE`) did not happen, and fix a's code path (a
drain after a late confirmation) never ran in its own run: its numbers differ from the
baseline's by run-to-run spread, not by the change. No `ReportInstance` reached 10 s and no
session ended, so cause 2's bound (`WRITE_TIMEOUT`) was not reached either. What the tail follows
is the slowness of `ReportInstance` on one generator at a time: in each run the generator with
the slow reports has the long create-to-node tail (the load tool's node does not read its set
stream while it reports, cause 2's mechanism, here with reports of up to 7 s, not 10). And one
controller on the same VMs had the same tail (6.3 s worst) as three (5.4 to 7.1 s; 2.4 s in the
fourth run), so in this lab the tail is not the number of controllers: the platform (VMs sharing
an overcommitted host, with steal) and the run-to-run spread dominate. The 2026-12-19 one-controller
runs (534 ms worst) were on a Debian VM, its store on that VM's root disk.

Notes:
- Deviation from the 2026-12-19 three-controller run: the controllers here run `torngatd` in the
  test form, as an unprivileged user under a transient unit, not the host image's own units
  (sandbox, separate controller user); the image, the VMs, their encrypted roots and the
  generators are the same. Controllers have only the role `controller` (no `compute`).
- Not separated: why some reports take seconds (two linearizable reads and a write; the
  leader's confirmations, which are read indexes too, never took more than 652 ms) and the
  generator's own share of it.
- Not run, from the plan's 12.58: a controller restart at three controllers and a change of
  leader during a burst (#158 L5 under load): the load tool keeps to the address it is given and
  does not follow a new leader, so its nodes and checks lose the cluster at a change of leader;
  #158 L2 (a `Register` refused at a session start and retried on the same connection): the load
  tool ends the session on a refused `Register`, so only a real agent can show it.
- Outcome: fix a was not merged (owner's decision Q454 a: the measurements show no gain). Next
  (Q455 a): the load tool reads its stream while a report is pending and follows a new leader,
  why reports take seconds is traced, and the items not run above are run again.
