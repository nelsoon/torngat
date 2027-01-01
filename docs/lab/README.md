# Lab results

Passing results of lab runs, one file per run, kept with the change they checked. They are
sanitized: no host names, addresses, users, keys or key fingerprints, and no paths outside the
repository. A functional run that failed is fixed and run again before its result is added
here.

A measurement run (performance or load, where no unit test can check the result) is recorded
here whether it meets its target or misses it. Its file names the setup, the commit, the numbers
and the verdict against the criterion; a miss says so, and what is changed or measured next goes
to the issue.

Template for a measurement run (`YYYY-MM-DD-<issue>-<what>.md`):

```
# <issue>: <what was measured>, <date>

Criterion: <the acceptance criterion, as the issue states it>
Commit: <short hash of the build measured>
Setup: <number and shape of controllers and nodes, load tool and its parameters, anything
different from the usual lab; sanitized as above>

| Step | Parameter | Numbers (median, 99th percentile, worst; counts; CPU) |
|------|-----------|--------------------------------------------------------|

Verdict: <met or missed, against the criterion, with the number that decides>
Notes: <what the numbers do not show; comparison with an earlier run, if any>
```

| Run | What it checked |
|-----|-----------------|
| [2026-12-12-s1-9b-base.md](2026-12-12-s1-9b-base.md) | #144 S1-9b, first PR: the base image's AppArmor pieces (package, masks, loader and root device units), inert, on a dev image; the loader's parser flags and reload with test extensions (L0 4) |
| [2026-12-12-s1-9b-profiles.md](2026-12-12-s1-9b-profiles.md) | #144 S1-9b, second PR: the agent and its tools under the six profiles on a dev image; pool, LUKS volume, router namespace, instance and their deletion with no denial; what the rules refuse; round 2: unix sockets not mediated on 6.12, the stack under NoNewPrivileges, the policy hashes; round 3: hardening.sh scenarios profile, stacks and rootdev (L0 7), ZFS not run; round 4: ZFS on a --zfs image (zpool import needed signal rules, fixed), every hardening scenario but inventory (#405), extensions.sh and trial-boot.sh with the profiles, an install with the agent masked; round 5: a masked agent's start refused in the documented order |
| [2026-12-15-loop-f-g.md](2026-12-15-loop-f-g.md) | #141, #357, #375: backup and restore of a three-controller cluster, former controllers after `recover-store`, loss of the majority and recovery, final consistency check, a failing and a good host image trial, a restore on a former member (main at `1a3aeb48`) |
| [2026-12-19-157-scheduler-load.md](2026-12-19-157-scheduler-load.md) | #157: one controller under a burst at 500, 2,000 and 5,000 nodes (30,000 creates at 5,000 nodes: met, 135 ms median, 526 ms worst), the store's ceiling for creates alone at 32, 128 and 512 in flight, the comparison with 2026-12-01 (main at `b60beef1`) |
| [2026-12-19-158-budget-evidence.md](2026-12-19-158-budget-evidence.md) | #158 before enforcement (count only): 5,000 nodes in burst, reconnect-all and restart, and 1,000 nodes of 100 instances: zero over, lowest level 196 of 200; #157 12.54 step 4: the controller program killed mid-burst, nothing lost or placed twice (main at `5987cc28`) |
| [2026-12-19-158-enforce.md](2026-12-19-158-enforce.md) | #158 enforced: a node flapping reports or registrations held to 5 writes a second, refusals counted, no other node over; the setting changed live (count, enforce, lower and higher burst) and kept across a restart (main at `cb6281f3`) |
| [2026-12-19-api-inflight.md](2026-12-19-api-inflight.md) | #157 follow-up (#498): no `429` at the load tool's defaults from one address; the in-flight `429` over the cap, its message, `Retry-After` and kept connection; bad keys from one address held to 10 judged (`3559121c`) |
| [2026-12-19-158-real-node.md](2026-12-19-158-real-node.md) | #158 E3, L8, L2 on a real node of the host image: 98 boot-disk instances, rebooted and reset: 3 writes (lowest level 197 of 200), over 0; first start lowest 119; key requests served, their writes exempt; a real agent refused and waiting the hint; a busy agent pass that stops the node reading the controller for minutes (main at `ab65bdfd`) |
| [2026-12-19-157-three-controllers.md](2026-12-19-157-three-controllers.md) | #157, #156: three controllers with a fixed leader, 5,000 fake nodes, 30,000 creates: no check failed, budget over 0, but create-to-node 227 ms median, 10.6 s worst (a miss against one controller's 534 ms); #158 L5 at a change of leader and L7, a controller role removed while its node was held (main at `ab65bdfd`) |
| [2026-12-20-157-drain-late-confirm.md](2026-12-20-157-drain-late-confirm.md) | #157 measure first: three controllers on main against fix a (drain after a late confirmation), one controller as a control: the leader was never unconfirmed and no report reached 10 s (neither cause), fix a's path never ran; one controller had the same tail (6.3 s worst) as three (2.4 to 7.1 s) on these VMs; #156 reconnect-all at three controllers (main at `77ce9fba`, fix at `d8041889`) |
| [2026-12-21-156-restart-leader-change.md](2026-12-21-156-restart-leader-change.md) | #156, #157, #158 at three controllers of the host image, every `--api` given: a controller restart and a change of leader during a burst pass their checks, `moved`/`err.503`/`err.0` as documented, budget over 0 (lowest 197); create-to-node 258 ms median, 8.42 s worst, the tail on one generator (main at `2b940eb3`) |
| [2026-12-21-205-peer-age-handover.md](2026-12-21-205-peer-age-handover.md) | #205: two hours of load past the peer connection ages (replaced at their next call, an idle one closed at its age, no failed call or election); four hand-overs under write load in 11 to 51 ms, no refused hand-over claim; a 25.5 s gap with no serving leader after a hand-over to a just-restarted controller (#564) (main at `2b940eb3`) |
| [2026-12-21-r2-functional.md](2026-12-21-r2-functional.md) | R2's deferred functional checks on the host image: EK pin at init, the join's no-leader answer, `control_address`, the grow waiting for a format, volume keys through `Volume.Key`, a one-off call at a cut leader, a running controller removed, the hand-over chain on removal, lost controllers forgotten and their nodes deleted, refusals that leave `keys/` unchanged (main at `2b940eb3`) |
| [2026-12-21-r2-retest.md](2026-12-21-r2-retest.md) | R2 retest on the #564 fix and the #568 restore fix: a restart during a hand-over no longer waits 30 s (`retry_in` 1 s then 2 s), the hand-over order (staying voter without services chosen over a serving voter being removed), the restore's old-store note on its own line, a removed controller cut off answering `503`; the leader-change load tails again: hand-over phase worst gap 11.2 s (48.7 s), leaderchange 17.0 s (31.7 s), budget over 0 (`045d4224` with `66646177`) |
| [2026-12-21-s2-6-serving-program.md](2026-12-21-s2-6-serving-program.md) | #144 S2-6 on three real nodes: the serving program apart from the controller program (sockets, bounds, either one killed on the leader, creates during its restart, stopped for 60 s), promotion, removal and the serving directory's wipe, power cuts, extension install; `hardening.sh stacks` and API requests during a controller restart did not pass and are not results (main at `3d5a6db4`) |
| [2026-12-22-r2-close.md](2026-12-22-r2-close.md) | The batch that closes R2 on four virtual machines: the scheduling program (12.67), the tighter instance units (12.68), the listener between controllers (12.69), backup and restore; 30,000 creates slower than the one-process build's record (cause not proven); `torngat api GET` writes a corrupt backup file and exits 0; not tested: `--keep-standby`, guest-written data (main at `124f150b`, backup and restore at `7f4b3bde`) |
| [2026-12-31-r3.md](2026-12-31-r3.md) | The R3 run: image tests in nested machines, the update from the previous release, a fresh install, functions, disturbances, load and restore; image uploads failed as shipped (fixed in #980); not yet run: sign-ins of people at real providers and real devices (main at `b47830101` and `5a18e4931`, with the fixes named there) |
