# #158: the node write budget's evidence before enforcement (count only), 2026-12-19

Criterion (#158, Q304 b; lab plan 12.55 part 1): with the budget counting only, the load tool at
5,000 nodes (burst, reconnect-all, controller restart) and a dense run of 100 instances per node
show zero charges over (`over` = 0 in every minute's `node write budget` line), and the margin
(the lowest level a bucket of a node not over reached; burst 200, 5 writes a second). Also 12.54
step 4: the controller killed mid-burst, no instance lost or placed twice.
Commit: `5987cc28` (main before #497 merged: the budget counts and refuses nothing), release build
of `torngatd`, `torngat` and `torngat-loadtest`. This record was made before #497's merge and its
run used that commit.
Setup:
- One controller, the only voter (`torngatd init --controller-child --roles controller --tpm
  optional --tpm-device none --boot-proof optional --allow-unsealed-root`, then `torngatd run
  --controller-child`), on a virtual machine of 12 vCPU and 11 GB running Debian 13, its store on
  the VM's root disk; open-file limit 65536, `net.core.somaxconn` 8192 for the run. Budget lines
  read from its log (one a minute, written only when a counter moved).
- Two load generators (12 vCPU, 15 GB, the host image with its own `torngatd` stopped), each
  playing half of the nodes, on the cluster's private network, clocks NTP-synchronized. Nodes
  joined for real (`provision`, file keys). Creates and joins at 8 in flight per generator (one
  address each): main's API answers `429` to more from one address (see the API in-flight record).
- E1: one store, 5,000 nodes of 640 GiB, 30,000 instances of 64 GiB (six per node), phases
  `burst` (the creates), `reconnect` (`SIGUSR1`: every node ends its session and reconnects at
  once), `restart` (`SIGTERM` to `torngatd`, started again on the same store). Each phase ended by
  the tool's check of every node's set against the API.
- Step 4 (12.54): the same store, a third `run` of 500 more nodes on the controller's own machine
  with `--controller-pid` naming the controller program (`torngatd controller --with-parent`, the
  child that `torngatd run --controller-child` starts again); 10,000 creates started, `SIGHUP` to
  that `run` about 4 s into them (the tool sends `SIGKILL` to the program and times the recovery).
- E2: a new store, 1,000 nodes of 100 GiB, 100,000 instances of 1 GiB (as `docs/TESTING.md`
  describes the dense run), the same three phases.

| Step | Parameter | Numbers |
|------|-----------|---------|
| E1 | joins and first registrations | 5,000 nodes joined in 5.1 s per generator; minute lines: exempt 113, then 4,780 (first registrations), charged 0, over 0 |
| E1 | burst: 30,000 creates in 23 s | minute lines charged 22,344 and 7,656 (one per instance report: 30,000), exempt 107, **over 0**, lowest level 199; create-to-node 118 / 459 / 534 ms (median, p99, worst); heartbeat p99.9 156 ms |
| E1 | reconnect-all (5,000 sessions at once) | no store write and no budget line (re-registration and reports that change nothing propose no write); register 201 / 598 / 720 ms; first set 2.1 s median, 3.2 s worst |
| E1 | controller restart (SIGTERM, same store) | new leader, buckets full: one line, charged 3 (the controller's own node), **over 0**; 5,000 re-registrations and 30,000 reports wrote nothing; heartbeat p99.9 352 ms, worst 1.2 s |
| E1 | lowest level over the whole run | 197 (the controller's own node, 3 writes at its start; the same after the restart); fake nodes 199 at worst |
| 4 | kill mid-burst (12.54 step 4) | 10,000 creates started; the controller program killed about 5 s in, serving again 5 s later (`torngatd` started it again) (scheduler hold after a new lead: 20 s); 4,308 creates answered 201, 5,692 failed with no answer while it was down (the tool does not retry); the API then held 34,310 instances: 30,000 + 4,308 + 2 created whose answer was lost; **no check failure** in the three reports (no uid twice, none on another node than the API's, none left out, none unplaced; 34,310 instances checked by each); `controller.recovery` (every node of the tool on the controller's machine with a set from a new session) 25.0 s; create-to-node of the 4,310: median 120 ms, worst 26.5 s (placed after the restart and the hold) |
| 4 | budget around the kill | minute lines before the kill: exempt 500 (the 500 new nodes), over 0; after: charged 195, over 0, lowest 199. The killed program's counters since its last line (25 s, most of the creates' placement) were lost with it: not logged |
| E2 | 1,000 nodes joined, first registrations | 1.6 s per generator; exempt 1,001, charged 3, over 0, lowest 196 |
| E2 | burst: 100,000 creates of 1 GiB in 88 s | minute lines charged 42,007, 42,288, 15,705 (100,000), **over 0**, lowest 199, 197, 196; every node ended with exactly 100 (min, median, max 100); create-to-node 438 ms / 16.8 s / 17.3 s; API create p99 146 ms, worst 1.04 s |
| E2 | reconnect-all (1,000 nodes of 100 instances) | 100,000 reports and 1,000 registrations: no store write, no budget line; register 16 / 53 / 66 ms; first set 1.4 s median, 2.9 s worst |
| E2 | controller restart | one line: charged 3 (the controller's own node), **over 0**, lowest 198; 100,000 reports and 1,000 registrations wrote nothing |

Verdict: **holds.** Zero charges over in every minute of E1, E2 and the kill (except the killed
program's last 25 s, not logged). Margin: the lowest level a bucket reached was 196 of 200: the controller's own node at its
start (3 writes), and a fake node in E2's placement; fake nodes 199 at 5,000 nodes and 196 at
100 instances per node. The highest need measured for an honest (fake) node is 4 writes at once; S8 a
(burst twice the need) is not needed: the default of 200 stands.

Notes:
- The fake nodes send no volume, image, network or disk reports and never restart with work to
  report (`docs/TESTING.md`): the need measured is a lower bound. E3 (a real node with boot-disk
  instances, rebooted) was not run: it needs a host image built from this commit installed on a
  lab node and an OS image for the boot disks (the image build, upload, install and enrolment are
  about two hours). The spec's estimate for a real dense node after a reboot is about 400 writes.
- Reports that change nothing propose no write, so a reconnect or a restart of the controller
  costs the budget nothing: the evidence for those two is the absence of charges.
- A new lead's scheduler hold (20 s, waiting for the nodes to be heard) is in the kill's worst
  create-to-node time; the creates' own answers are not retried by the tool, so "no instance
  lost" is: every create answered 201 is in the API (34,310 = 30,000 + 4,308 + 2).
- E2's dense burst loaded the controller: heartbeat p99 2.5 s during the creates and p99 6.9 s in
  the minute after them, while the scheduler completed the last 26,543 (longest pass 4.8 s, 4.3 s
  catching up). This is #157's territory (100,000 instances on one controller), not the budget's.
- Not in this run: three controllers with a fixed leader (12.54 step 6): the lab nodes run the
  host image, where the test form `--controller-child` is refused as root, so controllers there
  need a host image built from main; not set up.
