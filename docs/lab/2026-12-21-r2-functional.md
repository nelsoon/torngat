# R2 batched run: functional checks deferred from PRs, 2026-12-21

What was checked: the lab plan's deferred checks of R2 that need real nodes of the host image (its
register entries 12.48 to 12.57), each against what its PR says, on the cluster of
[2026-12-21-156-restart-leader-change.md](2026-12-21-156-restart-leader-change.md) and
[2026-12-21-205-peer-age-handover.md](2026-12-21-205-peer-age-handover.md) (the checks of 12.53,
12.48 item 2, 12.57 and 12.50 item 1 after those runs, with their fake nodes still registered).
Commit: `2b940eb3` (main), release build of `torngatd` and `torngat`; the host image built from
it (`image/build.sh --dev`, version 2026.1.0).
Setup: four virtual machines of 12 vCPU and 16 GB, reinstalled with that image and installed by
the documented path (Secure Boot keys enrolled, root sealed to the TPM): the first set up with
`torngatd init` (TPM, boot proof required: the defaults), the second and third joined with a
token pinned to their TPM's endorsement key and given `controller` (three voters), the fourth
joined the same way and given `compute,storage`, with an LVM volume group on its two 50 GB data
disks as one storage pool. Commands from a fifth machine with the administrator's key; the nodes'
own shells for what happens on a node.

| Check | What was done | Result |
|-------|---------------|--------|
| 12.52 EK pin at the first read (#484) | `torngatd init` on the first VM, its TPM a virtual TPM with an endorsement certificate | init succeeded: `Node key: TPM`, `Attestation key: proven in the TPM of this machine's endorsement key, taken on your word (no vendor root of the cluster signs its certificate ...)`; `identity/` holds `node.tpmkey`, `ak.tpmkey`, `node.pem`, `ca.pem` (mode 0600); the three joins after it, each with a token pinned to its TPM's endorsement key hash (`torngatd tpm-pin`), enrolled `key="tpm"` with that hash and `boot=Some` (boot proof checked) |
| 12.53 item 2, `control_address` (#485) | `torngat -o json node get` of each node | the first controller's own node: no `control_address` key at all (`has("control_address")` false, not `127.0.0.1`); the two joined controllers and the worker, joined over the private network: their address there |
| 12.51 the join's no-leader answer (#483) | the third controller cut off from the two others (nftables drop of everything to and from their addresses); 20 s later `torngatd join --controller <third>` on the fourth node | refused after 7 s: `error: join refused: no controller leads now, or this one cannot reach it: run the command again` (exit 1), naming no controller or address; the token was not spent: once the cut was healed, the same token joined the node through the first controller |
| 12.48 item 1, grow during the first format (#478) | a 10 GiB volume, an instance using it; on the node, a watcher suspended the volume's device-mapper device the moment `cryptsetup luksFormat` started (holding the format 60 s), the volume grown to 12 GiB through the API, then the node's control session ended (its TCP connection killed with `ss -K`) so that a new pass ran beside the held format | size stayed 10 GiB while the format was held; the status message turned to `waits for the format of the volume to end` 1.5 s after the session ended (the agent logged `volume step failed ... waits for the format of the volume to end` at each pass); the format ended when the device was resumed and the volume was grown 5.7 s later (12 GiB, `formatted`, open). Unheld, a format took about 90 ms, too short to grow into |
| 12.49 item 1, keys through `Volume.Key` (#480) | five volumes on the fourth node, each used by an instance; the node rebooted (`systemctl reboot`) | back and comparing about 2 min after the command; each volume opened again with its key (five `volume opened` on the node, five `volume key given node=<node> volume=<uid>` lines on the leader, one per request, within 2.5 s); the five instances' QEMU processes running; no 64-digit hex string in the controller's log since the reboot |
| 12.49 item 2, a key request under enforcement (#480, #158) | the budget set to its lowest (`--burst 50 --writes-per-second 1`, enforce); 80 instances created on the fourth node, then a new volume and an instance using it | the key was served (`volume key given` twice for the new volume) and its write counted `exempt` (the minute line: `exempt=1`, `over=0`). The bucket was not empty then: the lowest level that minute was 13 of 50. **The key request with the bucket emptied was skipped** (see the notes) |
| 12.53 item 1, a one-off call while the old leader still believes it leads (#485) | a host target set for the fourth node; the leader cut off from the two others (nftables drop of its peer port only, both ways); once a new leader was elected (1.8 s later), the target cleared through the new leader; at once `torngatd host-update stage` on the fourth node, which asks the leader for its target in one call | the old leader still held its term (it logged `not confirmed as the leader`, it did not step down) when the call was made; the call answered `no target is set for this node` in 2.0 s: the new leader's value, read through the controller list, not the old leader's. Healed 7 s later; the old leader rejoined as a follower |
| 12.53 item 3, a controller removed while it runs (#485) | a probe asking the third controller's API every 100 ms; the controller role taken from that (following) controller; 4 s later a CLI command with the removed controller first in its address list | the removed controller answered `307` (to the leader) until 3.0 s after the removal command, then refused connections: its node learned the membership ended 1.3 s after the command and stopped its controller program 1.7 s later. No `503` was seen: the program left before the leader stopped answering it, which is the case the 503 covers. The CLI moved to the next address and answered (exit 0) |
| 12.48 item 2, hand-over chain on removal (#478) | under write load (a label written every 0.2 s, plus 1,000 instance updates every 20 s), the staying third controller slowed with a 60 ms delay on its peer traffic (so it fell behind during the bursts and stayed in reach); when it was 124 entries behind with its last contact 0.1 s, the leader's and the second controller's roles taken away, one command after the other | leadership went first to the caught-up voter being removed (16 ms from `handing leadership over` to `becomes leader`), then, once that one was the last to go and the staying one had caught up, to the staying one (83 ms); no `election timeout`; no write failed, the slowest took 2.3 s; both members gone 10 s after the commands. Grown back to three voters afterwards |
| 12.57 items 1 to 3, lost controllers forgotten, then the node deleted (#141) | the third controller given `compute` and one instance without disks (the fourth node kept from new instances); the second and third controllers powered off at the hypervisor; `torngatd recover-store --without <second> --without <third>` on the first (stopped), then `torngatd` started; `torngat member forget <node> --confirm <node>` for each lost one; `torngat node delete` of each; the fourth node's controller list read 30 s later | recover-store named both lost members (`no answer ... no connection within 3 s`) and went on with the first as the only voter; each `member forget` answered `the wait ended (forgotten)` and the removals list was empty after; `node delete` of the lost node with no instance succeeded; of the one with the instance: refused, `<node> still has instances: move or delete them first` (the node is named, the instances are not: that half is #102); the fourth node's `controllers.json` held only the remaining controller, and its agent tried no other address after its session there |
| 12.50 item 1, refusals that change nothing (#482) | on the first controller, stopped, with the two others powered off: a leftover `keys/platform.tmp` made (64 random bytes, the key file's owner and mode); the checksums, sizes, modes, owners, times and inodes of `keys/` and its files recorded; `recover-store` given wrong confirmation digits; then `torngatd restore` (in place) from a backup of the cluster, the recovery code right and the confirmation `no` | `recover-store`: `error: not recovered: the confirmation was not the first 8 digits of the cluster uid` (exit 1); the restore: refused at its question (exit 1), nothing set aside (no `replaced/`); after each, `keys/` identical to the record (same files, checksums, sizes, modes, owners, times, inodes). The leftover removed by hand before the recovery of 12.57 |

Verdict: **every check above holds**, the skipped half of 12.49 item 2 aside. Not recorded here:
12.50 item 2 (a restore in place naming the old store's other controllers) failed and is run again
once fixed; 12.58 item 3 was skipped (see the notes).

Notes:
- Skipped: the key request of 12.49 item 2 with the node's bucket emptied, and 12.58 item 3 (a
  `Register` refused at a session start). Both need a tool: a real agent never empties its bucket,
  even at the lowest setting. At burst 50 and 1 write a second, enforced: 80 creates on the node
  charged 19, then 62 writes in a minute (lowest level 38, then 13); 80 stops charged 7 and 6
  (lowest 35 and 49); deletes beside 40 new instances with boot disks charged 28 and 16, with 43
  deletes counted exempt (lowest 9), then 31 and 32. No write was over in any minute.
- 12.48 item 1: without a session that ends, the node's one pass waits inside the format, and the
  status message stays `waiting for the controller to store the format record` until the format
  ends (40 s in a try): true, but not the message of the wait. The grow came 2 s after the format
  ended.
- 12.48 item 2: a delay of 400 ms on the staying controller's peer traffic stopped its replication
  altogether (each call timed out, its last contact grew past 50 s), so the removals were refused
  as leaving too few voters in reach, as they should be. 60 ms kept it in reach and behind during
  bursts. The first try, with the staying controller cut off and healed, was refused for the same
  reason: it was the healed member's first second back.
- 12.53 item 3: the `503` with `Retry-After` covers a removed controller that is still running;
  in this run the node stopped its controller program first. A removed controller cut off from
  the leader, so that its node does not learn of the removal, was not tried.
