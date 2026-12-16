# Lab results

Passing results of lab runs, one file per run, kept with the change they checked. They are
sanitized: no host names, addresses, users, keys or key fingerprints, and no paths outside the
repository. A run that failed is fixed and run again before its result is added here.

| Run | What it checked |
|-----|-----------------|
| [2026-12-12-s1-9b-base.md](2026-12-12-s1-9b-base.md) | #144 S1-9b, first PR: the base image's AppArmor pieces (package, masks, loader and root device units), inert, on a dev image; the loader's parser flags and reload with test extensions (L0 4) |
| [2026-12-12-s1-9b-profiles.md](2026-12-12-s1-9b-profiles.md) | #144 S1-9b, second PR: the agent and its tools under the six profiles on a dev image; pool, LUKS volume, router namespace, instance and their deletion with no denial; what the rules refuse; round 2: unix sockets not mediated on 6.12, the stack under NoNewPrivileges, the policy hashes; round 3: hardening.sh scenarios profile, stacks and rootdev (L0 7), ZFS not run; round 4: ZFS on a --zfs image (zpool import needed signal rules, fixed), every hardening scenario but inventory (#405), extensions.sh and trial-boot.sh with the profiles, an install with the agent masked; round 5: a masked agent's start refused in the documented order |
| [2026-12-15-loop-f-g.md](2026-12-15-loop-f-g.md) | #141, #357, #375: backup and restore of a three-controller cluster, former controllers after `recover-store`, loss of the majority and recovery, final consistency check, a failing and a good host image trial, a restore on a former member (main at `1a3aeb48`) |
