# #144 S2-6: the serving program on real nodes, 2026-12-21

What was checked: the lab plan's entries 12.62 to 12.65 (the seam's sockets, `hardening.sh` on a
member, the serving program, the wipe of its directory) and the S2-6 spec's list for a real node.
A short run: each check was made once unless said, and only what passed is in the table. What did
not pass and what was not run are named after it.
Commit: `3d5a6db4` (main), release build of `torngatd` and `torngat`; the host image built from it
(`image/build.sh --dev`, version 2026.1.0).
Setup: three virtual machines of 12 vCPU and 16 GB, reinstalled with that image (Secure Boot keys
enrolled, root sealed to the TPM). Node 1 set up with `torngatd init`; nodes 2 and 3 joined with
tokens pinned to their TPMs, node 2 given `controller`, node 3 `standby-controller` and later
`controller`. All three also had `compute`. One network carried the cluster and the administration.
Times are from the nodes' journals or from a probe on another machine.

| Check | What was done | Result |
|-------|---------------|--------|
| 12.62 item 1, the programs start | first start after a boot, a restart, `kill -KILL` of the controller program | active each time, no failure of the mount namespace; after the kill both programs back in 2 s |
| 12.62 items 2 and 3, the sockets' directories | owners, modes and mounts read; the controller program's user tried to create a file | `/run/torngat-controller` root:root 0755; `serve` and `schedule` torngat-controller:torngat-serving 2750, `seam.sock` 0660; `/run` read-only to the program, the two directories writable; nothing can be created in `/run/torngat-controller` itself |
| 12.62 item 4, in part: the agent's socket, an offline command | the agent masked, then `set-admin-key`; a backup through the API | both worked; the programs reach the agent. **Correction, 2026-12-22:** the backup did not work: the file was damaged and was never restored ([record](2026-12-22-r2-close.md)) |
| 12.62 items 5 and 6, wipe and stop | the wipe, `member reset`, `hardening.sh unit`; `systemctl stop torngat-controller` three times | passed; stopped in 1.03 s, 0.03 s and 1.03 s |
| 12.63 item 1, `hardening.sh inventory` | on the three nodes | no program outside the list |
| 12.63 item 2, in part: the other scenarios | `tpm`, `unit`, `syscalls`, `kernel`, `memory`, `path`, `profile`, `rootdev` | passed; `unit` on a controller and on a standby. `stacks`: see below |
| The serving program's bounds | its unit and process read; its sockets tried as other users | empty capability set, no descriptor in the controller's directory, `ca.key` refused; root and `torngat-dhcp` are not answered on the socket, `torngat-serving` is; the controller program listens on the peer port only; root steps and writable paths work under the sandbox |
| The agent's profile and the serving directory | an open under the agent's label (`aa-exec`), by hand | refused; no AppArmor denial about that directory on any node in normal work |
| 12.64 item 4, the serving program killed on the leader | instances running | the API of that node refused for 2.4 s, started again by systemd; same leader, no vote on any node; the nodes' sessions back 3 to 5 s after the kill |
| The controller program killed on the leader | | the serving program ended itself, both back after 2 s; another controller elected 1.8 s after the kill; that node's API back after 4.8 s |
| The serving program restarted during 60 creates | | 51 accepted, each running once (17 a node); 9 refused (connection refused), none of them made |
| The leader's serving program stopped for 60 s | | no hand-over, nothing served; `systemctl restart torngat-controller` brought it back |
| Standby, promotion | node 3 as a standby, then promoted | as a standby it answers `version` and `307` to the leader; promoted and given the keys |
| The boot proof with the leader's serving program down | | refused (`transport error`), given at a later attempt; a voter about 3 min after the role |
| File owners | after `init` and `member reset` | no file of the wrong owner |
| Role removed from a voter, a standby, the leader | | `cleared` only after both wipes, about 10 s after the command on a voter that did not lead; the leader handed over in 10 ms, then `cleared` |
| A serving wipe that fails | the serving directory read-only during a role removal | `clearing`, then `cleared` 5 s after it was writable again |
| Extension install | with the agent running, then masked | order: agent restarted, serving program stopped, controller program stopped, started, serving program started; with the agent masked it installs and starts nothing |
| 12.64 item 5 and a power cut on a voter | the machine stopped and started at the hypervisor: 2 s after a new controller was told to run the services, and on a voter in normal work | after the start all units active, a voter, both certificate pairs there; on the voter its instances running |
| 12.65 item 1, `hardening.sh wipe` | on a member, and on a node without a membership | refused on the member, its API back afterwards; the directory emptied on the other |
| 12.65 item 3, in part: a power cut during the wipe | cut between the two wipes (held there by a read-only mount), not inside a deletion | the next start finished the wipe and cleared |
| 12.65 items 4 and 5, `member reset`, old `uploads` | a failing serving wipe, then run again; an `uploads` directory made by hand in a former member's controller directory | exit 1 with a message naming what is left and what to do, then exit 0; the directory removed at the agent's next start |

Verdict: every check in the table holds.

Not passed in this run, so not a result here:
- 12.63 item 2, `hardening.sh stacks`: the script stopped at its block device check on nodes whose
  disk is `/dev/sda`, a fault of the script (a failed redirection on `:` ends `dash`, so the second
  disk was never tried). Fixed in the change that adds this file (`image/test/hardening.sh`,
  `scenario_stacks`), checked with `dash` and not yet on a node: the rest of `stacks` is to be run
  again.
- 12.64 item 2, API requests during `systemctl restart torngat-controller`: some requests ended with
  a connection error instead of an answer or a refusal. Not fixed yet.

Not run: offline `recover-store` and `restore` (and the owners of their files); a node with an md
array; the `--api-tls` drop-in; the renewal of a standby's certificates; a trial boot, and a trial
boot marked good after 30 s; "Before you install a controller again" of docs/admin/backup.md; the
earlier R2 scenarios on this build.
