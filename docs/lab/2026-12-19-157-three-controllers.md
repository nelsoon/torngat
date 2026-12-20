# #157, #156, #158: three controllers with a fixed leader under the load tool; the budget at a change of leader and at a role removal, 2026-12-19

Criterion: lab plan 12.54 step 6 (#157, #156): three controllers with a fixed leader, steady state,
then the burst, compared with the one-controller runs of the same day; 12.55 L5 at a change of
leader (the stored setting in effect, one extra burst per node) and L7 (a node's controller role
removed while the node is held by the budget: the exempt step about 1 to 1.25 s late, the removal
completes) (#158).
Commit: `ab65bdfd` (main), release build of `torngatd`, `torngat` and `torngat-loadtest`; the host
image built from it (`image/build.sh --dev`, version 2026.1.0).
Setup:
- Three controllers, each a virtual machine of 12 vCPU and 16 GB running the host image (Secure
  Boot, root sealed to the TPM, the store on that root), installed by the documented path:
  `torngatd init` on the first, the two others joined and given `compute,controller` with their
  peer addresses; three voters, the first the leader throughout the load run.
- For the fake nodes' file keys, the cluster's TPM requirement and boot proof requirement were
  set to `false` for the run and set back to `true` after it.
- Two load generators (12 vCPU; one Debian 13 with 11 GB, one the host image with its own
  `torngatd` stopped, 15 GB), 2,500 nodes each, joined for real (`provision`, 8 joins in flight
  per generator), on the cluster's private network, clocks synchronized. `run` at the leader's
  control address (`--control`, `--api`: the leader's, the tool does not follow a leader), ramp
  60 s. Phases: `start` (joins and first sets), `steady` (120 s, nothing done), `burst` (30,000
  creates of 64 GiB, 8 in flight per generator, then 120 s).
- The node write budget at its defaults during the load run. Controller CPU and memory from
  systemd's accounting of `torngat-controller` on each controller.

| Step | Parameter | Numbers |
|------|-----------|---------|
| start | 5,000 nodes joined, first sessions | joins 14.8 s per generator; register 11 / 39 / 95 ms (median, p99, worst); first set 17 / 64 / 108 ms; every node with its set 63.8 s after the start (ramp 60 s); minute lines exempt 3,199 and 1,801 (first registrations), charged 0, over 0 |
| steady | 120 s, 5,000 nodes, no change | heartbeat 1.9 / 7.4 ms (median, p99), worst 15 ms; leader's controller program 2.05 CPU cores on average, followers 0.41 and 0.43; leader 0.92 GB, followers 0.17 GB |
| burst | 30,000 creates in 74 s | API create 32 / 176 / 832 ms (each generator alike); scheduler: 23,436 placed in the first minute, 6,564 in the second, longest pass 696 ms then 1,127 ms; budget: charged 22,122 and 7,878 (30,000: one per instance report), **over 0**, lowest level 199 |
| burst | create-to-node (`delivery.create`) | **227 ms median, 10.1 s p99, 10.6 s worst**; 5,494 of 30,000 over 1 s, 1,907 over 5 s, 753 over 9 s |
| burst | heartbeat, reports | heartbeat 7.3 / 274 / 496 ms (median, p99, p99.9), worst 1.0 s; `ReportInstance` 50 ms / 1.18 s / 10.4 s; most RPCs in flight at once 7,438 |
| burst | controllers | leader 5.0 CPU cores on average over the 79 s of creates, 2.38 GB after; followers 1.0 and 1.2 cores, 1.25 GB and 1.17 GB at the end; the leader logged three times in 7 s, in the burst's 63rd to 70th second, that its replication stream to a follower ended (`member 2 answered Cancelled: Timeout expired`, the same for member 3); no change of leader, both followers `BEHIND 0` after |
| burst | the tool's checks | no failure in either generator's three phases (60,000 instance checks; none unplaced) |
| L5 | burst 1000 stored, then the leader's `torngatd` and controller program stopped | a follower became the leader 3.3 s after the stop. It already had the stored setting in effect: it logged `the setting in effect changed ... burst=1000` 2 ms after the API's change, as a follower, 5.3 s before it led; it logged no `the stored setting is in effect` when it took over. The old leader, started again: `the stored setting is in effect mode=Enforce burst=1000` 0.6 s after its controller program ran |
| L7 | setting `--burst 50 --writes-per-second 1`; 120 instances (no disk, 64 MiB) placed on the third controller's node; its controller role taken away while it was refused | minute line before: charged 103, over 48, the node named over. The node's agent: `the controller refused the node's status: it waits` 47 times (waits 1.00 to 1.25 s), `reports wait` 34 times; it stayed online. Role change asked at 0 s; member marked removing at 0.1 s; the node took its new roles at 15.8 s and its controller program was stopped and its directory emptied; `removal of a member role over ... how=Reported` at 21.2 s; the next minute line counted 1 exempt. Two voters left, the node `compute` only |
| after | settings | node write budget back to the defaults; TPM and boot proof requirements back to `true`; the generator's administrator key removed |

Verdict: **#157 and #156, a miss on create-to-node at three controllers.** Every instance reached
its node and no check failed, the scheduler kept its passes under 1.2 s and the budget counted
nothing over, but 18 % of the 30,000 instances reached their node more than 1 s after their
create, 6 % more than 5 s and 2.5 % more than 9 s (worst 10.6 s), against 118 / 459 / 534 ms
(median, p99, worst) for the same burst at one controller on a Debian VM the same day
([2026-12-19-158-budget-evidence.md](2026-12-19-158-budget-evidence.md), E1) and 135 ms median, 526 ms worst in #157's record
([2026-12-19-157-scheduler-load.md](2026-12-19-157-scheduler-load.md)). Not separated: the
replication stream to the followers ending three times in 7 s mid-burst, the store on a sealed
(encrypted) root, and replication to two followers. L5 at a change of leader: the new leader had
the stored setting in effect before it led, as the docs say the controllers follow a change
within a second; whether every node got one extra burst at the change was not measured (no
load at that moment). L7: **holds**: the removal completed while the node was held; its status
waits were 1.00 to 1.25 s each as expected; the 15.8 s before the node took its new roles is
not separated between those waits and the node's own pass (120 instances starting; see
[2026-12-19-158-real-node.md](2026-12-19-158-real-node.md) on a busy pass).

Notes:
- The load run's controllers run the host image, unlike the one-controller runs (a Debian VM):
  the comparison mixes the number of controllers with the platform.
- When the node's agent ended its membership for L7, `torngatd` exited with status 1 (`torngatd
  stopping error=this node's membership of the store ended`) and systemd started it again 3 s
  later as a plain node; the node log shows it as a failure (`Failed with result 'exit-code'`).
- The `steady` phase's settle check ran into the burst (5 s later) and so took 85 s; it is not a
  measure of the steady state.
- Not run: L5 with load at the change of leader; L4 (a stored value that does not decode: no
  tool writes the store directly); L6 (a previous release's agent, skipped as allowed).
