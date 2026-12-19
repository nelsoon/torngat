# #157: the scheduler under a burst, one controller at 500, 2,000 and 5,000 nodes, 2026-12-19

Criterion: 30,000 creates at 5,000 nodes: median under 10 s, the worst stated (create-to-node,
one controller, the load tool as it is).
Commit: `b60beef1` (main, with 157-M: the scheduler's line `scheduler passes (counts and durations
only)`), release build of `torngatd`, `torngat` and `torngat-loadtest`.
Setup:
- One controller, the only voter (`torngatd init --controller-child --roles controller --tpm
  optional --tpm-device none --boot-proof optional --allow-unsealed-root`, then `torngatd run
  --controller-child`), on a virtual machine of 12 vCPU and 12 GB running Debian 13, its store on
  the VM's root disk (host write cache that ignores flushes). The open-file limit was 65536 and
  `net.core.somaxconn` 8192, as the host image sets it. Its debug lines `leadership confirmed on
  tick`, `leadership confirmed for syncs` and `snapshot built` gave the store's numbers; CPU and
  memory of `torngatd` and its controller program came from `/proc` once a second.
- Two load generators (12 vCPU, 16 GB each, running the host image with its own `torngatd`
  stopped), each playing half of the nodes with `torngat-loadtest`, on the cluster's private
  network. Clocks NTP-synchronized; the generators were 1.6 ms ahead of the controller (measured),
  which the create-to-node times include.
- Nodes joined for real (`provision`, file keys), 640 GiB each; instances of 64 GiB, one vCPU, no
  disk: ten per node. The cluster grew in one store as on 2026-12-01: 500 nodes and 5,000
  instances, then 2,000 nodes and 15,000 more, then 5,000 nodes and 30,000 more. Each step: `run`
  started again with all nodes (ramp 30 s, 60 s at 5,000), then a phase `burst` that began with
  the creates through the API and ended once the store's log had not moved for 10 s (everything
  placed and reported); the tool's phase-end check then compared every node's set with the API.
- Creates and joins at **8 in flight per generator** (16 in all), not the tool's defaults (32 and
  16): with more than 10 requests of one address in flight, the API answers some `429` (see Notes).
- Step 0 (the store's ceiling): a new store for each level, no node, 15,000 creates alone, spread
  over 4, 16 or 64 source addresses (network namespaces on the generators), 8 in flight each.

Create-to-node is the load tool's `delivery.create`: from the instance's `update_time`, which the
API sets at the create and the placement keeps, to the set holding it on its node.

| Step | Parameter | Numbers (median, 99th percentile, worst; counts; CPU) |
|------|-----------|--------------------------------------------------------|
| 0 | 32 in flight, 15,000 creates | 15,000 in 2.4 s (about 6,300 a second); create 4.7 / 10.8 / 68 ms; 15,000 log entries (one per create); peak 5,932 entries in one second; confirmation on tick under 0.5 ms; 3 snapshots, 48-132 ms; CPU 56 % mean, 329 % peak |
| 0 | 128 in flight, 15,008 creates | in 1.25 s (about 12,000 a second); create 9.5 / 21.8 / 94 ms; 15,008 entries; peak 7,815 in one second (a burst shorter than 2 s); confirmation on tick under 3 ms; 2 snapshots; CPU 78 % mean, 423 % peak |
| 0 | 512 in flight, 15,040 creates | in 1.7 s (about 8,800 a second); create 17 / 1,196 / 1,229 ms; 8 connections failed without an answer; 15,032 entries; peak 7,112; apply lag 225 entries; the tail is the API's pending-connection queue of 128 (connections retried after 1 s) |
| 1 | 500 nodes, 5,000 creates (in 4 s) | create-to-node **40 / 125 / 142 ms**, all 5,000 counted; 20,000 entries: **4.0 store writes per instance**; peak 5,663 entries/s; heartbeat 1.0 / 38 / 91 (p99.9) / 108 ms; report 15 / 44 / 53 ms; confirmation for syncs 0.04 / 6.2 / 10.2 (p99.9) / 12.9 ms, on tick p99 4.2 ms; 4 snapshots (42-85 ms, 4 MB); CPU 143 % mean, 515 % peak; memory 324 MiB |
| 1 | scheduler line (60 s holding the burst) | 285 passes; placed 5,000; refused for a changed node 0, retried 0; changed instance 0; unknown 0; left in flight 0; completed 5,000; most pending 199; longest pass 59 ms; time in confirmation 297 ms, catching up 15 ms, copy of the view 823 ms, deciding and writing 1,815 ms, gate 0 |
| 2 | 2,000 nodes, 15,000 creates (in 9 s) | create-to-node **53 / 154 / 179 ms**, all 15,000; 60,000 entries: **4.0**; peak 7,418 entries/s; heartbeat 1.2 / 29 / 44 / 48 ms; confirmation for syncs 0.04 / 4.9 / 12.6 / 27 ms, on tick p99 5.0 ms; 12 snapshots (106-255 ms, 17 MB); CPU 287 % mean, 569 % peak; memory 985 MiB |
| 2 | scheduler lines (two windows of 60 s) | 120 + 359 passes; placed 600 + 14,400; refused, retried, unknown, left in flight all 0; completed 15,000; most pending 600, then 151; longest pass 101 ms, then 140 ms; confirmation 6 + 377 ms, catching up 0 + 153 ms, copy 242 + 4,538 ms, deciding 94 + 2,925 ms |
| 3 | **5,000 nodes, 30,000 creates (in 23 s): the criterion** | create-to-node **135 / 320 / 526 ms** (p99.9 508 ms), all 30,000; 120,000 entries: **4.0**; 3,568 entries/s mean, 6,019 peak; apply lag at most 98 entries; heartbeat 14.6 / 117 / **236** (p99.9) / 253 ms; report 19 / 126 / 292 ms; confirmation for syncs 0.05 / 12.9 / 51 / 205 ms (largest batch 678), on tick p50 1.1 ms, p99 9.4 ms; **24 snapshots** during the burst (0.30-0.87 s, 43 MB); CPU 459 % mean, 670 % peak; memory 2,059 MiB; the tool's checks: no failure, 10 instances on every node |
| 3 | scheduler line (60 s holding the burst) | 293 passes; placed 30,000; refused for a changed node 0, retried 0; changed instance 0; unknown 0; left in flight 0; completed 30,000; most pending 577; longest pass 354 ms; confirmation 1,150 ms, catching up 33 ms, copy of the view 9,630 ms, deciding and writing 7,987 ms, gate 0 |
| 3, beside (decides nothing) | a new store, 5,000 new nodes, 20,000 instances placed first, then 30,000 creates at 64 in flight (8 addresses), in 13.8 s: the rate of 2026-12-01 | create-to-node 639 / 1,999 / 2,239 ms; 120,000 entries: 4.0; peak 9,155 entries/s, apply lag at most 831; heartbeat 12 / 266 / 320 / 359 ms; confirmation for syncs p99 17 ms, p99.9 74 ms, max 112 ms, on tick p99 51 ms; 23 snapshots (0.33-1.04 s, 45 MB); CPU 432 % mean, 704 % peak; memory 2,002 MiB; no check failure |

Verdict: **met.** 30,000 creates at 5,000 nodes reached their nodes in 135 ms (median), 320 ms
(99th percentile), **526 ms at worst**, against a median under 10 s. At the faster create rate of
2026-12-01 (beside, deciding nothing): 639 ms median, 2.24 s worst.

Notes:
- **Comparison with 2026-12-01** (the run before #157's changes; same procedure and sizes, one
  controller of 12 vCPU and 16 GB on its own VM, two generators, nodes joined for real). Create to
  node: 500 nodes 4.8 s median for the first 1,427 and 30.4 s median, 37.5 s worst for the rest,
  now 40 ms and 142 ms; 2,000 nodes 45 s and 85 s medians, 94.6 s worst, now 53 ms and 179 ms;
  5,000 nodes 45 s, then 222 s median, about 320 s for the last ones and all placed only after
  about 11 minutes, now 135 ms median and 526 ms worst. Store writes per instance: 6.0, now 4.0.
  Heartbeat 99.9th percentile in the 5,000-node burst 434 ms, now 236 ms; confirmation on tick p99
  126 ms, now 9.4 ms; for syncs p99.9 144 ms and worst 419 ms, now 51 ms and 205 ms. Controller CPU
  then 219 % in the burst and 160 % over 4 minutes of placement (the scheduler was the bound, most
  CPUs idle), now 459 % for 35 s. Snapshots: one per 5,000 entries then and now, 0.68-0.96 s each
  at 50,000 instances then, 0.30-0.87 s now.
- What differs from 2026-12-01: the controller ran on a VM of 12 GB, not 16 GB (it used at most
  2.1 GB); its store was on the root disk, not on a delay device over a loop file, and that disk's
  host cache ignores flushes (the cache mode of 2026-12-01 was not recorded), so its fsync times
  are not comparable and were not measured; the generators ran the host image, not Debian; the
  controller's own node had only the `controller` role; nothing ran between the steps (2026-12-01
  ran touch, reconnect, restart, slow-disk and flapping scenarios at each size, adding writes and
  snapshots to the store). The criterion's creates came at about 1,300 a second, against about
  2,400 on 2026-12-01: the 8-in-flight limit below. The beside run at the 2026-12-01 rate shows the
  difference that makes.
- **The API answers `429` to an administrator with more than about 10 requests in flight from one
  address.** The failed-authentication limit takes a place in the address's count (10 a minute)
  before the key is checked and gives it back after, so requests in flight fill it: with 16 in
  flight from one generator, 8 % of the creates were answered `429 RESOURCE_EXHAUSTED` ("too many
  failed authentications") and not retried by the tool, though every key was valid. The tool's
  defaults (32 creates and 16 joins at once) meet it. This run kept every address at 8; step 0 used
  one address per 8 in flight. Not fixed here: it goes to the owner with this run's result.
- Step 0 has no node, so it measures creates alone; its bursts last under 2.5 s and give a burst
  rate, not a sustained one. The one-second ticks under-count the peak of so short a burst; the
  rate per second given first is creates over the time the creates took.
- The store took one log entry per create in step 0 and 4.0 per instance in steps 1 to 3 (the API's
  create, the placement, the node's report, the completion): the count `a_new_instance_costs_four_store_writes`
  pins.
- The scheduler's line is written once a minute: a window holds the burst and idle passes around
  it, so its durations are sums over the window, not per burst.
- Not in this run (#157's plan, steps 4 to 9): the window at 16, 64 and 256; the controller killed
  mid-burst; the skew after a restart with and without the hold; three controllers with a fixed
  leader; #158's evidence runs.
