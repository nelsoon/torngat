# #205: peer connections past their age, and hand-overs under write load, 2026-12-21

Criterion (lab plan 12.59, 12.60): at three controllers under load for more than the connection
ages (dialer 1 h, listener 2 h, each ±10%, then 90 s of grace), connections are replaced without a
failed call or an election; a hand-over under write load moves leadership without an election, and
no vote's hand-over claim is refused for not being noted (`unordered_transfers` at 0); a removed
member's connections are closed.
Commit: `2b940eb3` (main, with #540, #541, #544, #545, #546), the build and host image of
[2026-12-21-156-restart-leader-change.md](2026-12-21-156-restart-leader-change.md), the same
cluster right after that run.
Setup:
- Three controllers and a fourth node of the host image, as in that record; controller program
  log `RUST_LOG=info,torngat_peer::listen=debug,torngat_peer::dial=debug,torngat_controller::node_index=debug`.
- The two load generators of that run kept running (5,000 fake nodes, 38,897 instances), new
  phases started with `SIGUSR2`: `soak` (116 min), `handover` (19 min), `after` (100 s).
- Write load: 1,000 instances updated through the API (`torngat-loadtest api ... touch --count
  1000`, 8 in flight) every 50 s during the soak and every 20 s during the hand-overs, beside the
  nodes' own writes.
- Peer connections sampled each minute on each controller (`ss` on the peer port).
- Neither counter (`unordered_transfers`, `closed_connections`) is exposed in this release: each is
  read from its log line (`a vote claimed a hand-over not noted here: taken as an ordinary vote`;
  `peer connection closed: past its age and grace`, `peer connection closed: no call of it would be
  taken`).

| Step | What was done | Result |
|------|---------------|--------|
| soak | 116 min of load, 136 rounds of 1,000 updates | connections replaced by their dialer at their next call past the age: after 56, 57, 62, 65 and about 64 min (five replacements, each logging nothing, as a replacement that works does); one connection replaced after about 20 min, reason not found (no log line; it was during snapshot builds on all three controllers); one connection with no calls (a follower's to another follower) never replaced by its dialer, and gone between 117 and 118 min after it was made: closed at its listener's age; no `replacement failed` or `timed out`, no election, the term unchanged. Nodes: no session ended; update to node 25 ms median, 84 ms p99, 439 ms worst (136,622); heartbeat 3.0 ms median, 38.9 ms p99, 745 ms worst. The leader logged 8 heartbeat or replication `Timeout expired` warnings, in three moments (at 3 min, at 13 min during snapshot builds on all three, at 106 min to both followers at once), none at a replacement |
| hand-over 1 to 3 | each time the leader's role `controller` taken away (the only way to order a hand-over), then given back once its removal was over: three hand-overs in turn, so that each controller handed over once | `handing leadership over` to `becomes leader` on the new leader: **18 ms, 51 ms, 11 ms**; no election timeout on a staying controller; **0 votes claiming a hand-over not noted** on every controller; the removed member's connections closed on each other controller 3.3 to 6.5 s after the hand-over (`no call of it would be taken ... a removed member`); its role given back, the controller a voter again about 4 min after its removal each time |
| hand-over 4 | a follower's controller program restarted (`systemctl restart torngat-controller`); as soon as it was a voter again, caught up (0 behind, 6 s after the restart), the leader's role taken away | Raft hand-over to the restarted follower in **13 ms**, no election, 0 votes refused. **But the new leader served nothing for 25.5 s**: its controller's services had failed to start at its restart (`the member records cannot be read now`, a transient error) and were tried again only 30 s later. Agents and the API had no leader to reach until then. Filed as #564 |
| removed former leader | the former leader whose removal came last (hand-over 3) | no longer in the membership, it ran two pre-votes 4.5 and 5.5 s after it handed over; each was refused by the others as a removed member, and its node then left the membership |

Load tool, phase `handover` (both generators, four hand-overs, 20,000 sessions moved):
`leader.followed` 19,396 (a session ended by a deposed leader that named the new one, followed at
once); `round.refused.followed` 57,937; gap without a set per node 6.7 s median, 47.7 s p99, 48.7 s
worst (not separated per hand-over; the 25.5 s of hand-over 4 is in it); no check failed, no
instance unplaced. Phase `after`: no failure, every node with its set.

Verdict: **12.59 holds; 12.60's criterion holds, with one gap found (#564).** Connections past
their age were replaced at their next call and an idle one closed by its listener, with no failed
call and no election. Each hand-over moved leadership in 11 to 51 ms with no election timeout and
no refused hand-over claim (`unordered_transfers` 0), and every removed member's connections were
closed. Hand-over 4 showed that a hand-over may go to a member whose controller services are not
running: the cluster then has no serving leader until those services start. The last step was run
again on the fix (below): the gap is gone.

Notes:
- No `past its age and grace` line on any controller during the soak: the idle connection went at
  about 117 min, within its listener's age (108 to 132 min), so it was closed at the listener's
  request at its age, not by the forced close 90 s later, which logs that line. Its close was seen
  only in the samples.
- `closed_connections` and `unordered_transfers` read from logs only: an exposed counter would
  make this check exact.

## Retest of hand-over 4 on the #564 fix, 2026-12-21

Commit: `ce9dce7c` (branch of #564: a start that waits for a read is tried again within seconds; a
leader being removed prefers a voter whose node runs the controller's services). A new cluster of
three controllers on the host image built from it, a label written through the API every 0.2 s.
Each time, the follower with the lowest id (the one the earlier rule picked) had its controller
program restarted, then the leader's role `controller` taken away.

| Run | Removal after the restart | Result |
|-----|---------------------------|--------|
| A | 5.1 s | the restarted follower's first start failed (`the member records cannot be read now`, `retry_in=1s`) and its services ran 1.6 s after the restart; the hand-over (5.7 s after the restart) went to it, already serving: `handing leadership over` to `confirmed as the leader again` 256 ms; no write failed (slowest 86 ms) |
| B | 0.13 s | the restarted follower's services not started yet (`retry_in=1s`); the hand-over went to **the other follower**, which ran them: `handing leadership over` to `becomes leader` 9 ms, `confirmed as the leader again` 83 ms; no gap without a serving leader; no write failed (slowest 226 ms); no election timeout |

Seen in run B: the restarted follower's second start try met the hand-over (`not the leader` from
the old leader) and waited 30 s (`retry_in=30s`) before its services ran. The cluster's leader
served throughout; reported on #564.
