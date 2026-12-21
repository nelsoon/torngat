# #156, #157, #158: three controllers under the load tool, a controller restart and a change of leader during a burst, 2026-12-21

Criterion (lab plan 12.61, 12.58 items 1 and 2): with `--api` given every controller's address, a
controller restart and a change of leader during a burst at three controllers: the checks pass,
`api.<call>.moved` and `api.<call>.err.503` are as `docs/TESTING.md` says, the nodes follow the new
leader, and no node goes over its write budget (#158 L5 under load, the lowest level recorded).
Create-to-node measured again (#157) before `ReportInstance` is traced.
Commit: `2b940eb3` (main, with #540, #541, #544, #545, #546), release build of `torngatd`,
`torngat` and `torngat-loadtest`; the host image built from it (`image/build.sh --dev`, version
2026.1.0).
Setup:
- Three controllers, each a virtual machine of 12 vCPU and 16 GB running the host image (Secure
  Boot, root sealed to the TPM, the store on that root), installed by the documented path:
  `torngatd init` on the first, the two others joined with a token pinned to their TPM and given
  `controller` with their peer addresses. The image's own units (`torngatd`,
  `torngat-controller`), not the test form of the 2026-12-20 runs. Controllers have only the role
  `controller`. Controller program log: `RUST_LOG=info,torngat_peer::listen=debug,torngat_peer::dial=debug,torngat_controller::node_index=debug`.
- A fourth node of the host image (compute and storage, 20 small instances of its own) ran the
  second load generator beside its agent; the first generator is a Debian 13 VM (12 vCPU, 12 GB).
  2,500 fake nodes each, joined for real (`provision`), on the cluster's private network, clocks
  NTP-synchronized. The cluster's TPM and boot proof requirements set to `false` for the fake
  nodes' file keys.
- `run --control <first controller>:7443` with `--api` given three times (every controller), ramp
  60 s. Phases: `start` (75 s), `steady` (120 s), `burst` (15,000 creates of 64 GiB per generator,
  8 in flight each, then 120 s), `restart` (the leader's controller program killed with
  `systemctl kill -s KILL torngat-controller`, which systemd starts again 2 s later; 120 s),
  `leaderchange` (5,000 creates per generator; 10 s in, `systemctl stop torngatd
  torngat-controller` on the leader, started again 50 s later; then 120 s), `after` (30 s).
- The node write budget at its defaults (burst 200, 5 a second, enforce).
- The five VMs share one hypervisor host.

Create-to-node is the load tool's `delivery.create` (from the instance's `update_time` to the set
holding it on its node), both generators merged (`torngat-loadtest merge`) unless named.

| Step | Parameter | Numbers |
|------|-----------|---------|
| start | 5,000 nodes, first sessions | register 15 / 40 / 103 ms (median, p99, worst); first set 24 / 65 / 124 ms; every node with its set 63.8 s after the start (ramp 60 s) |
| burst | 30,000 creates in 84 s (each generator alike) | API create 37 / 229 / 1,092 ms; **create-to-node 258 ms median, 7.80 s p99, 8.39 s p99.9, 8.42 s worst**; generator A 240 ms / 1.47 s / 2.06 s worst, generator B 299 ms / 8.06 s / 8.42 s worst; `ReportInstance` 55 ms / 1.25 s / 8.26 s worst (A 1.10 s worst, B 8.26 s); heartbeat 3.4 / 217 / 714 ms; 703 messages read while a report was in flight; no session ended; scheduler 6,046, 20,738 and 3,216 placed a minute, longest pass 1,196 ms; leader's controller program 3.3 CPU cores during the burst, 2.4 GB after |
| restart | the leader's controller program killed | a follower's election timeout 2.4 s after the kill, `becomes leader` 2.43 s after it; every session of the old leader ended (`connect`, `sync` and `requests` ended, 3,917 `Register` answered `Unavailable` by the restarting or deposed controller); `round.refused.followed` 3,882, `round.refused` 35, `round.unserved` 735; **gap without a set per node 3.4 s median, 5.3 s p99, 5.4 s worst**; first set of the new session 2.4 / 3.7 / 3.8 s; checks of the phase pass, no instance unplaced |
| leaderchange | creates during a stop of the leader's two units | a follower `becomes leader` 3.5 s after the stop (election timeout 3.3 s after it); API create, per generator: 4,372 and 4,479 answered `201`, **`api.create.moved` 16 and 16**, **`api.create.err.503` 604 and 497** (answered while no leader was elected, not tried elsewhere), **`api.create.err.0` 8 and 8** (in flight at the stopped leader); 38,897 instances listed after (30,000; 8,851 answered `201`, 32 moved, and 14 of the 16 in flight at the stopped leader were made); create-to-node of the 8,897 delivered 1.85 s median, 23.6 s p99, 30.6 s worst; gap without a set per node 7.5 s median, 30.1 s p99, 31.7 s worst; `round.refused.followed` 5,730; `ReportInstance` refused for the budget 290 times (held back as the agent holds back); checks of the phase pass, no instance unplaced |
| L5 under load | minute lines of the new leaders | the controller that led after the restart: charged 1 and 2, over 0, lowest level 198; the one that led after the stop, during the creates: **charged 6,361, over 0, lowest level 197** of 200 (every bucket full at a new lead, one more burst per node); during the burst on the first leader: charged 21,495 in a minute, over 0, lowest level 199 |

Verdict: **12.61 and 12.58 items 1 and 2 hold.** At a controller restart and at a change of leader
during a burst, with every controller's API given, every node had its set again and every check of
the phase passed; the API's counters are as `docs/TESTING.md` says (`moved` for the creates served
at another address, `err.503` while no leader was elected, `err.0` for the creates in flight at the
stopped leader); no node went over its write budget (lowest level 197). Create-to-node at three
controllers: 258 ms median, 8.42 s worst, with the tail again on one generator only (B: p99 8.06 s;
A: worst 2.06 s), as on 2026-12-20 (7.14 s worst at three controllers, 6.32 s at one).

Notes:
- `leader.followed` (a session ended by a moved leader that still serves, its refusal naming the
  new one) stayed at 0 in both steps: the old leader was killed or stopped, so the sessions ended
  on a broken connection, and each node found the new leader by its round instead
  (`round.refused.followed`: a controller that does not lead refused and named the leader, which
  was dialed at once). `leader.followed` rising needs a leader that is deposed while it runs (a
  hand-over or a cut), not a restart.
- The `steady` phase of each generator reports 21 failures (instances unplaced and one extra
  instance on some nodes after 60 s): its settle check runs into the burst, which starts as it
  ends, as on 2026-12-19 and 2026-12-20. Not a fault of the system. Every other phase: no failure.
- Generator B ran on a host image node beside that node's agent and 20 idle instances (about 0.3
  of a core), not on a node with its agent stopped as on 2026-12-20.
- Not separated: why one generator has the tail (the `ReportInstance` worst is on the same
  generator, 8.26 s, as on 2026-12-20). The next step is tracing `ReportInstance` (#157).
