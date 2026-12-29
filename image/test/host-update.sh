#!/usr/bin/env bash
# Lab test of the in-place host image update (`torngatd host-update stage|status|cancel`) on a real
# machine or VM that runs a built image, with a cluster whose controller it reports to.
#
#   NODE=ADDRESS SSH_KEY=KEY NODE_NAME=NAME VERSIONS="R V W" BUNDLES=DIR \
#     image/test/host-update.sh [SCENARIO...]       (no argument: every scenario, in order)
#   image/test/host-update.sh list                   (the scenarios and what each needs)
#
# Unlike the other tests in this directory it does not start the VM: it reaches one that is already
# running, over SSH as root, the way the other tests reach theirs (`guest`: BatchMode, no host key
# check, since a reinstalled VM has a new key), and reads the node's state from its controller with
# the `torngat` command on the machine that runs this script. Each scenario is one function; run
# one at a time and read what it prints. A line `ok: ...` is a check that passed; `CHECK: ...` is
# something observed that the reader must judge (the script cannot); `NOTE: ...` is information; the
# first failed check prints `FAIL: ...` and stops the script (exit status 1).
#
# Environment (nothing about any particular lab is in this file):
#   NODE       address of the test machine (required)       SSH_PORT  its SSH port (default 22)
#   SSH_KEY    private key of its root user (required)
#   NODE_NAME  the node's name in the cluster (required)
#   CLI        the client command that reaches the cluster's API (default: torngat); give it what
#              it needs with the environment it reads (TORNGAT_API, TORNGAT_PLATFORM_API, TORNGAT_CA_FILE,
#              TORNGAT_KEY_FILE: docs/admin/cli.md). It must be allowed to set a node's target.
#   VERSIONS   "R V W": the versions, three, each newer than the one before (default
#              "2026.1.0 2026.1.1 2026.1.2"). The machine starts on R, booted from slot A.
#   BUNDLES    a directory with one subdirectory per version, named by it (BUNDLES/V/...): the files
#              that build.sh writes for that version (the .efi and the three .raw partition files).
#              BUNDLES/other-W is W built with other signing keys (scenario 9 only).
#   INSTANCE   scenarios 1, 13 and 14: an instance of the node (the CLI's TORNGAT_PROJECT names its
#              project) that runs before the update. Scenario 1 stops it with the CLI before the restart
#              and starts it after the trial; 13 and 14 leave it to the node (and print a CHECK "NOT
#              RUN" without it). For 14's volume check, give it a volume on a storage pool of the node
#              (a boot disk from an image will do); and a guest that shuts down on the ACPI power
#              button (a Debian cloud image does; firmware alone does not), or 14 says it was stopped
#              by force.
#   EXTENSIONS scenario 13 only: a directory with the platform extensions build.sh wrote for the
#              versions, torngat-platform_R.raw ... (at least the merged one and the next)
#   VM_RESET   a command that resets the machine as a power cut would (a hard reset, not a shutdown),
#              for scenario 5 only. The machine must come back by itself.
#   VM_KILL_AND_COPY  scenario 12 only, instead of VM_RESET: a command that kills the VM at once (no
#              shutdown), copies the boot partition raw from the VM's disk before anything boots again,
#              prints the path of the copy on its last line and starts the VM again (it must come back by
#              itself, as with VM_RESET). The copy is checked with fsck.vfat -n -v (and listed with mtools
#              when this machine has them) before the node's own checks.
#   S12_POINTS scenario 12 only: which cut points to run, any of "rename fsync1 fsync2" (default all three:
#              right after the boot image's rename, after the first fsync after it, after the second)
#   S12_FILLS  scenario 12 only: which filler counts to run, by index into "0 F1 F2 F3" (0 is no filler file;
#              F1..F3 are computed from the boot partition's directory so that the temporary and the final name
#              of the boot image do not lie in one directory sector). Default "0 1 2 3". Each cut that leaves the
#              directory a cluster longer changes the next cut's numbers: restore the node's disk between cuts
#              and give one point and one count per run.
#   S12_PROBE  scenario 12 only: with this set, no cut is made: for each count above 0 one whole `stage` is made
#              and the directory is read back, to check that the two names are where the computation said.
#   BOOT_WAIT  seconds to wait for a boot, also one that falls back (default 1500)
#   ATTEMPTS   how many cuts to try at each point of scenario 5 (default 3)
#
# Scenario 12's stop. It needs no variable to stop `stage`: the node stops it itself. On a --dev
# image (build.sh --dev puts torngat.test.stage-stop on the signed command line, and the image
# certificate is a development one), `stage` run with TORNGAT_TEST_STAGE_STOP=rename, fsync1 or
# fsync2 prints a line saying where it stopped, then waits there for good, holding the stage lock
# and writing nothing more (crates/agent/src/stage). No debugger is used: the node hardening of
# #144 refuses ptrace to root too. On a node whose command line has no switch (a release image),
# scenario 12 prints a CHECK "NOT RUN" and does not pass.
#
#   I_KNOW_THIS_NODE_IS_A_TEST_MACHINE   must equal NODE_NAME (required): the script changes the
#              node's boot menu, reboots it, and scenario 3 RELABELS PARTITIONS OF THE RUNNING SYSTEM
#              (the booted slot's three labels are set to _empty and put back); scenario 10 blocks the
#              node's controller with a firewall rule. Run it only against a machine that may be
#              damaged and reinstalled. Checked before anything is changed on the node: this variable
#              equals NODE_NAME, and the node at NODE says the same name in its own
#              /var/lib/torngat/node.json (read over ssh). Nothing else is checked:
#              that the machine is a test machine is still the operator's word.
#
# Needs on this machine: ssh, scp, jq, sha256sum, objcopy (binutils; scenario 1 falls back to the node's
# own objcopy if this machine has none), fsck.vfat (dosfstools: the image has none, so the boot partition
# is read here and checked on the copy; mtools (mdir, mcopy) for scenario 12's raw copy, optional). On the node: the image's own tools (nft for scenario 10).
# Each scenario starts with checks of the state it needs and says what to do when they fail.
#
# Making the images (one build per version, the same tree, the same keys; about 15 minutes each):
#
#   for v in 2026.1.0 2026.1.1 2026.1.2; do
#     sudo image/build.sh --dev --keys KEYS --torngatd PATH --formulas PATH --authorized-keys KEY.pub --version $v
#     mkdir -p BUNDLES/$v && sudo cp image/out/torngat_$v.efi image/out/torngat_$v.usr-x86-64*.raw \
#       BUNDLES/$v/
#   done
#   # W again, signed with other keys (an empty directory: --dev makes development ones there):
#   sudo image/build.sh --dev --keys OTHER-KEYS --torngatd PATH --formulas PATH \
#     --authorized-keys KEY.pub --version 2026.1.2   # then copy its files to BUNDLES/other-W
#
# Write torngat_R.raw (the first build) to the machine's disk and join it to the cluster: that is
# the starting state, saved as a snapshot if the lab can (the scenarios change the disk).
#
# The order that needs no restore in between (what `all` runs): 2, 8, 10, 13, 1, 11, 3, 4, 6, 7, 9,
# 12, 5, 14.
#   2, 8 and 10 from R (they leave R running and slot B holding a failed version; 10 needs a node
#   whose controller is another machine, and says so otherwise);
#   13 changes only the platform extension (to the next version after the merged one), not the OS;
#   14 updates the OS from R or V to the next version, so it comes last (from V, it writes W to slot A);
#   1 from R: V is kept and runs from slot B; then 3, 4, 6, 7, 9, 5 run on V from slot B, writing
#   slot A, which holds R. 11 follows 1 because 1 leaves exactly its starting point (V confirmed and
#   running from slot B, slot A still holding R, as the install wrote it): it stages W over R's slot,
#   checks, and cancels, which leaves slot A with the labels _empty (R's data stays), as every later
#   scenario that writes slot A accepts. Started on R from slot A instead, 11 does the update to V itself.
#   12 comes before 5 because both cut the power from V: a cut that lets the node start W ends 12 early
#   (and 5c does the same to the cuts after it), which a restore of the start state repairs. Each cut can
#   leave lost clusters on the boot partition: 12 stops, saying so, when the free space gets too small
#   (restore, then S12_POINTS names the points left).
#   A failed trial is made without touching the images: a drop-in in /etc (the writable root, shared by
#   both slots) makes the boot check of a trial boot fail at once.
#
# Not scenarios, only notes the reader should check by hand: a default boot entry made persistent
# from the boot menu (bootctl set-default) makes the loader ignore the try-once entry, so a staged
# version is not tried (status then shows it failed): run `bootctl set-default` on the node, stage,
# reboot, and look. And how often `stage` rewrites the partition table: see the note in scenario 4.
set -euo pipefail

# The environment is checked after the `list` case at the end of the file (list needs none).
port=${SSH_PORT:-22}
cli=${CLI:-torngat}
read -r R V W extra <<<"${VERSIONS:-2026.1.0 2026.1.1 2026.1.2}"
instance=${INSTANCE:-}
wait_boot=${BOOT_WAIT:-1500}
attempts=${ATTEMPTS:-3}
fail_dropin=/etc/systemd/system/torngat-boot-check.service.d/10-lab-fail.conf
esp=/efi/EFI/Linux
block_unit=torngat-lab-block.service
block_dir=/etc/systemd/system
block_nft=/etc/torngat-lab-block.nft
on_exit_restore= # a function the exit trap calls first (scenario 3: the labels)
stage_pid=       # scenario 12: a stage stopped at its test stop on the node, until the cut
DISK=
ENTRIES=

guest() {
  ssh -i "$SSH_KEY" -p "$port" -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "root@$NODE" "$@"
}
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok: $*"; }
note() { echo "NOTE: $*"; }
check() { echo "CHECK: $*"; }

# --- the machine --------------------------------------------------------------------------------
boot_id() { guest cat /proc/sys/kernel/random/boot_id 2>/dev/null; }
running() { guest "sed -n 's/^IMAGE_VERSION=//p' /usr/lib/os-release | tr -d '\"'"; }
# The node's disk and the numbers of its partitions: 1 boot, 2-4 slot A, 5-7 slot B, 8 root.
# Found once, by `startup` (in the main shell, so that a failure stops the script).
disk() { echo "$DISK"; }
labels() { # the labels, one per line with the partition's number: "N label"
  guest "sfdisk -d $(disk) | sed -n 's|^[^ ]*[^0-9]\\([0-9]*\\) :.*name=\"\\([^\"]*\\)\".*|\\1 \\2|p'"
}
# The device node of partition N of the node's disk (nvme and mmc names have a p before the number).
pdev() { local d; d=$(disk); case $d in *[0-9]) echo "${d}p$1" ;; *) echo "$d$1" ;; esac; }
# Opens DEVICE exclusively (O_EXCL, as the update does): prints the error and fails when it is held.
excl_open() {
  guest "perl -MFcntl -e 'sysopen(my \$f, \$ARGV[0], O_WRONLY|O_EXCL) or die \"\$!\\n\"' $1" 2>&1
}
booted_slot() { # a or b: the slot the running /usr is built on (the partitions of the dm-verity device)
  local n
  n=$(guest 'for d in /sys/block/dm-*; do [ "$(cat $d/dm/name 2>/dev/null)" = usr ] && ls $d/slaves | head -1; done' |
    sed 's/[^0-9]*\([0-9]*\)$/\1/')
  [ -n "$n" ] || fail "cannot tell which slot the node booted from"
  if [ "$n" -le 4 ]; then echo a; else echo b; fi
}
other_slot() { if [ "$(booted_slot)" = a ]; then echo b; else echo a; fi; }
first_part() { if [ "$1" = a ]; then echo 2; else echo 5; fi; }
# The boot menu, "file default=bool" per entry (the boot partition is mounted on first use). The file's
# name, not bootctl's id: the id leaves out the boot counter, which is what the scenarios look at.
# Loads the menu into ENTRIES, in the CALLING shell (never call it in $(...): a failure there would
# not stop the script) and fails on an empty menu, so that no check passes on an empty answer.
load_entries() {
  local raw
  raw=$(guest "ls /efi/EFI >/dev/null; bootctl --esp-path=/efi list --json=short") || fail "bootctl list failed on the node"
  ENTRIES=$(jq -r '.[] | "\(.path | split("/") | last) default=\(.isDefault)"' <<<"$raw") || fail "bootctl list did not give JSON: $raw"
  [ -n "$ENTRIES" ] || fail "the boot menu is empty (or bootctl's output is not what this script assumes)"
}
entries() { load_entries; echo "$ENTRIES"; } # for messages
has_entry() { load_entries; [[ $ENTRIES == *"$1"* ]]; } # not a pipe into grep -q: pipefail
# Nothing of VERSION in the boot menu (a check in the main shell: see load_entries).
expect_no_entry() { # VERSION WHAT
  load_entries
  [[ $ENTRIES != *"torngat_$1"* ]] || fail "$2: the menu still holds an entry of $1: $(echo $ENTRIES)"
}
# The loader's default entry is ID (without .efi).
expect_default() { # ID WHAT
  local d
  load_entries
  d=$(sed -n 's/^\(.*\) default=true$/\1/p' <<<"$ENTRIES")
  [ "${d%.efi}" = "$1" ] || fail "$2: the default entry is '$d', not $1: $(echo $ENTRIES)"
}
files() { guest "ls /efi/EFI >/dev/null; ls $esp"; }
wait_up() { # SECONDS WHAT: until the node answers
  local _
  for _ in $(seq $(($1 / 5))); do guest true 2>/dev/null && return 0; sleep 5; done
  fail "$2: the node does not answer after $1 seconds"
}
# Waits for a boot other than OLD (an id) on VERSION, through whatever falls back in between.
wait_boot_of() { # OLD VERSION WHAT
  local _ id
  for _ in $(seq $((wait_boot / 5))); do
    id=$(boot_id) || id=
    if [ -n "$id" ] && [ "$id" != "$1" ] && [ "$(running)" = "$2" ]; then return 0; fi
    sleep 5
  done
  fail "$3: no boot of $2 within $wait_boot seconds"
}
reboot_to() { # VERSION WHAT: reboots now and waits for a boot of VERSION
  local old
  old=$(boot_id)
  guest systemctl reboot >/dev/null 2>&1 || true
  sleep 10
  wait_boot_of "$old" "$1" "$2"
}
upload() { # VERSION [DIR]: the bundle on the node, in /root/update-DIR
  local dir=${2:-$1} want have
  [ -d "$BUNDLES/$dir" ] || fail "no bundle $BUNDLES/$dir"
  # Same names and same SHA-256 on both sides, or upload again: never trust a file count.
  want=$(cd "$BUNDLES/$dir" && sha256sum -- * | LC_ALL=C sort -k2) || fail "cannot read $BUNDLES/$dir"
  [ -n "$want" ] || fail "the bundle $BUNDLES/$dir is empty"
  have=$(guest "cd /root/update-$dir 2>/dev/null && sha256sum -- * | LC_ALL=C sort -k2" 2>/dev/null) || have=
  [ "$have" != "$want" ] || return 0
  guest "rm -rf /root/update-$dir && install -d -m 700 /root/update-$dir"
  scp -q -i "$SSH_KEY" -P "$port" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR "$BUNDLES/$dir"/* "root@$NODE:/root/update-$dir/"
  guest "chmod 600 /root/update-$dir/*"
  have=$(guest "cd /root/update-$dir && sha256sum -- * | LC_ALL=C sort -k2") || fail "cannot read the upload of $dir back"
  [ "$have" = "$want" ] || fail "the upload of $dir differs from the local bundle"
  note "uploaded $dir (checksums agree)"
}
target() { "$cli" node set-host-version "$NODE_NAME" "$1" >/dev/null || fail "setting the target $1"; }
stage() { guest "torngatd host-update stage /root/update-${1:-}" 2>&1; } # DIR
node_status() { guest torngatd host-update status; }
# What the controller shows: "state version reason".
last_update() {
  "$cli" node get "$NODE_NAME" | jq -r '.status.host.last_update | "\(.state) \(.version // "-") \(.reason // "-")"'
}
expect_last() { # WANT WHAT [SECONDS]: until the controller shows it
  local _ got=
  for _ in $(seq $((${3:-300} / 10))); do
    got=$(last_update)
    [ "$got" = "$1" ] && { ok "$2: the controller shows '$1'"; return; }
    sleep 10
  done
  fail "$2: the controller shows '$got', not '$1'"
}
# Waits until the instance INSTANCE (in TORNGAT_PROJECT) is in the phase.
instance_phase() { # PHASE
  local _ got=
  for _ in $(seq 60); do
    got=$("$cli" instance get "$instance" | jq -r .status.phase) || got=
    [ "$got" != "$1" ] || return 0
    sleep 5
  done
  fail "the instance $instance is '$got', not $1"
}
# The node on a version it keeps (no counter on its entry): what stage needs to start from.
need_running() { # VERSION SCENARIO
  [ "$(running)" = "$1" ] ||
    fail "$2 needs the node running $1 (it runs $(running)): see the order in the header"
}
no_dropin() { guest "rm -f $fail_dropin; rmdir --ignore-fail-on-non-empty $(dirname $fail_dropin) 2>/dev/null; systemctl daemon-reload"; }
# A boot check that waits for 10 minutes (under its 15) instead of failing at once.
hold_trials() {
  guest "install -d $(dirname $fail_dropin) && printf '[Service]\nExecStartPre=/bin/sleep 600\n' >$fail_dropin && systemctl daemon-reload"
}
fail_trials() {
  guest "install -d $(dirname $fail_dropin) && printf '[Service]\nExecStartPre=/bin/false\n' >$fail_dropin && systemctl daemon-reload"
}
# The firewall rule of scenario 10 (a unit under /etc, so it survives the reboot of the trial).
unblock() {
  guest "systemctl disable --now $block_unit; rm -f $block_dir/$block_unit $block_nft
    nft delete table inet torngat_lab; systemctl daemon-reload; true" >/dev/null 2>&1 || true
}
# Counts the calls to sfdisk: a wrapper bind-mounted over it (/usr is read-only) logs the option and the
# partition number (never the value) and runs the real one. Scenario 4 only; the exit trap takes it away.
sfdisk_log=/run/lab-sfdisk-calls
wrap_sfdisk() {
  guest "install -m 755 /usr/sbin/sfdisk /run/lab-sfdisk.real &&
    printf '#!/bin/sh\\necho \"\$1 \$3\" >>$sfdisk_log\\nexec /run/lab-sfdisk.real \"\$@\"\\n' >/run/lab-sfdisk-wrap &&
    chmod 755 /run/lab-sfdisk-wrap && : >$sfdisk_log && mount --bind /run/lab-sfdisk-wrap /usr/sbin/sfdisk" ||
    fail "cannot put the sfdisk wrapper in place"
}
unwrap_sfdisk() {
  guest "! mountpoint -q /usr/sbin/sfdisk || umount /usr/sbin/sfdisk; rm -f /run/lab-sfdisk.real /run/lab-sfdisk-wrap $sfdisk_log" >/dev/null 2>&1 || true
}
settle() { # leaves nothing of an earlier scenario: no drop-in, no firewall rule, nothing staged
  no_dropin
  unblock
  guest "torngatd host-update cancel" >/dev/null 2>&1 || true
}
# A stage that scenario 12 left stopped at its test stop (a check failed before the cut): it holds
# the node's host-update lock for good. Killed (only if that pid is still a torngatd stage),
# waited for, then what it staged cancelled.
stop_stage() {
  [ -n "$stage_pid" ] || return 0
  guest "case \$(tr '\\0' ' ' 2>/dev/null </proc/$stage_pid/cmdline) in 'torngatd host-update stage '*) kill $stage_pid ;; esac; for i in \$(seq 100); do kill -0 $stage_pid 2>/dev/null || break; sleep 0.1; done; ! kill -0 $stage_pid 2>/dev/null && torngatd host-update cancel" >/dev/null 2>&1 ||
    echo "FAIL: the stopped stage (pid $stage_pid) could not be ended and cancelled: ON THE NODE, BY HAND: kill $stage_pid; torngatd host-update cancel" >&2
  stage_pid=
}
# On every exit: what a scenario registered to put back (the labels), then the drop-in and the rule.
cleanup() {
  stop_stage
  if [ -n "$on_exit_restore" ]; then
    "$on_exit_restore" || echo "FAIL: could not restore: DO THIS BY HAND ($on_exit_restore): $(labels | xargs)" >&2
  fi
  guest "rm -f $fail_dropin" >/dev/null 2>&1 || true
  [ -z "$fillers" ] || drop_fillers
  scratch_rm
  unwrap_sfdisk
  unblock
  # unblock hides its errors. A unit left behind keeps the node away from its controller for good.
  guest "! test -e $block_dir/$block_unit && ! test -e $block_nft" >/dev/null 2>&1 ||
    echo "FAIL: cannot confirm the firewall rule of scenario 10 is gone: ON THE NODE, BY HAND: systemctl disable --now $block_unit; rm -f $block_dir/$block_unit $block_nft" >&2
}
# The root hash of a bundle, from its boot image's command line.
root_hash() {
  local efi tmp
  efi=$(ls "$BUNDLES/$1"/*.efi)
  tmp=$(mktemp)
  objcopy -O binary --only-section=.cmdline "$efi" "$tmp"
  tr -d '\0' <"$tmp" | grep -oE 'usrhash=[0-9a-f]+' | sed -n '1s/^usrhash=//p' # sed, not head: pipefail
  rm -f "$tmp"
}
# The .osrel section of a bundle's boot image, printed (what the layout line is read from).
osrel_of() { # VERSION: objcopy here, else the node's own on the uploaded copy
  local efi tmp
  efi=$(ls "$BUNDLES/$1"/*.efi) || return 1
  if command -v objcopy >/dev/null; then
    tmp=$(mktemp)
    objcopy -O binary --only-section=.osrel "$efi" "$tmp" || { rm -f "$tmp"; return 1; }
    tr -d '\0' <"$tmp"; rm -f "$tmp"
  elif guest "command -v objcopy" >/dev/null 2>&1; then
    upload "$1" >&2
    guest "objcopy -O binary --only-section=.osrel /root/update-$1/$(basename "$efi") /tmp/osrel.lab && tr -d '\\0' </tmp/osrel.lab; rm -f /tmp/osrel.lab"
  else
    echo "neither this machine nor the node has objcopy (binutils): cannot read the .osrel" >&2
    return 1
  fi
}
# The tables: the entries array and the entries' CRC of the primary and of the backup GPT must agree.
gpt_copies() {
  guest "d=$(disk); n=\$(blockdev --getsz \$d)
    a=\$(dd if=\$d bs=512 skip=2 count=32 2>/dev/null | sha256sum | cut -c1-16)
    b=\$(dd if=\$d bs=512 skip=\$((n-33)) count=32 2>/dev/null | sha256sum | cut -c1-16)
    ca=\$(dd if=\$d bs=1 skip=\$((512+88)) count=4 2>/dev/null | od -An -tx1 | tr -d ' ')
    cb=\$(dd if=\$d bs=1 skip=\$((512*(n-1)+88)) count=4 2>/dev/null | od -An -tx1 | tr -d ' ')
    echo \"\$a \$b \$ca \$cb\""
}
both_copies_agree() { # WHAT
  local a b ca cb
  read -r a b ca cb <<<"$(gpt_copies)"
  [ "$a" = "$b" ] && [ "$ca" = "$cb" ] || fail "$1: the two copies of the partition table differ ($a $b, crc $ca $cb)"
  ok "$1: both copies of the partition table agree"
}
esp_check() { # WHAT: the boot partition's file system (fsck.vfat -n: the node's, else on a copy read here)
  local dev tmp out rest rc=0 how=
  dev=$(guest 'ls /efi/EFI >/dev/null; findmnt -no SOURCE -t vfat /efi') || fail "$1: no boot partition to check"
  # Unmounted first (it mounts again on next use): a mounted FAT has its dirty flag set.
  guest systemctl stop efi.mount >/dev/null 2>&1 || fail "$1: cannot unmount the boot partition"
  if guest "command -v fsck.vfat" >/dev/null 2>&1; then
    out=$(guest "fsck.vfat -n $dev" 2>&1) || rc=$?
  else
    # The image has no dosfstools: read the partition here.
    how=" (on a copy read from the node)"
    PATH=$PATH:/usr/sbin:/sbin
    command -v fsck.vfat >/dev/null || { check "$1: no fsck.vfat on the node or here (dosfstools)"; return 0; }
    tmp=$(mktemp)
    guest "dd if=$dev bs=1M status=none" >"$tmp" || { rm -f "$tmp"; fail "$1: cannot read the boot partition"; }
    out=$(fsck.vfat -n "$tmp" 2>&1) || rc=$?
    rm -f "$tmp"
  fi
  # After a power cut the file system's dirty flag is set (the boot sector says so too): not a fault.
  rest=$(grep -v -e '^fsck.fat ' -e ': [0-9]* files, ' -e '^Leaving filesystem unchanged' -e 'Dirty bit is set' \
    -e 'Automatically removing dirty bit' -e 'differences between boot sector and its backup' -e 'This is mostly harmless' \
    -e 'Differences: (offset' -e '^ *65:0[01]/0[01]' -e 'Not automatically fixing this' -e '^$' <<<"$out" || true)
  if [ "$rc" = 0 ]; then ok "$1: fsck.vfat -n is clean$how"
  elif [ -z "$rest" ]; then note "$1: fsck.vfat -n exited $rc$how: only the dirty flag (not unmounted cleanly)"
  else echo "$rest"; check "$1: fsck.vfat -n found more than the dirty flag$how (above)"; fi
}

# --- scenarios ----------------------------------------------------------------------------------
# One failed trial of VERSION (staged from DIR first) from the version running: the node comes back
# on that version by itself, with nobody at the console (this script sends nothing to it).
failed_trial() { # VERSION WHAT
  local from=$running_at
  fail_trials
  reboot_to "$from" "$2: the fallback"
  guest "journalctl -b -1 -o cat | grep -q 'failed its trial boot'" ||
    check "$2: the previous boot's journal does not say 'failed its trial boot'"
  [ "$(running)" = "$from" ] || fail "$2: runs $(running), not $from"
  ok "$2: back on $from by itself"
  has_entry "torngat_$1+0-1" || fail "$2: the entry of $1 is not at +0-1: $(echo $ENTRIES)"
  ok "$2: $1 is left at +0-1"
  expect_last "failed $1 not_marked_good" "$2"
}

scenario_2() {
  echo "== 2. a failed trial: back on $R by itself; stage again; another version over it"
  need_running "$R" 2
  settle
  running_at=$R
  upload "$V"; upload "$W"
  target "$V"
  out=$(stage "$V") || fail "stage $V: $out"
  ok "stage $V: $out"
  expect_default "torngat_$V+1" "stage $V"
  sed -n '1,3s/^/NOTE: bootctl: /p' <<<"$ENTRIES" # sed, not head: no SIGPIPE under pipefail
  ok "bootctl list: torngat_$V+1 is the default, ahead of the running entry"
  failed_trial "$V" "the first try"
  last=$(node_status | sed -n 's/^Last update: //p')
  [ "$last" = "FAILED $V (not_marked_good)" ] || fail "status on the node says '$last'"
  ok "status on the node: $last"
  out=$(stage "$V") || fail "stage $V again over the failed one: $out"
  ok "stage $V again, over the failed $V: $out"
  failed_trial "$V" "the second try"
  target "$W"
  out=$(stage "$W") || fail "stage $W over the failed $V: $out"
  ok "stage $W over the failed $V: $out"
  expect_last "staged $W -" "$W staged" 120
  guest torngatd host-update cancel
  expect_no_entry "$W" "cancel"
  ok "cancel removed $W's entry"
  no_dropin
}

scenario_8() {
  echo "== 8. regression: the running version was never marked good, so stage refuses"
  need_running "$R" 8
  settle
  running_at=$R
  upload "$V"; upload "$W"
  target "$V"
  out=$(stage "$V") || fail "stage $V: $out"
  failed_trial "$V" "8: the failed trial"
  # The target is set before $V is started by hand, and the node's boot check is held (not failed:
  # a failing check would send the node back to $R at once) for 10 minutes by a drop-in, so that
  # $V cannot be marked good between its start and the stage below: the scenario is not a race
  # with the 30 seconds the check needs. The drop-in is removed again before the node goes back.
  target "$W"
  hold_trials
  # $V started by hand, as from the boot menu: the loader runs the entry whose tries are used up.
  entry=$(files | grep -F "torngat_$V+0-1") || fail "no file of $V+0-1 on the boot partition"
  [ -n "$entry" ] || fail "no file of $V+0-1 on the boot partition"
  # By the entry's id: bootctl leaves the boot counter out of it (the file name has it).
  guest "bootctl --esp-path=/efi set-oneshot '${entry%%+*}.efi'" || fail "bootctl set-oneshot"
  reboot_to "$V" "8: $V started by hand"
  load_entries
  note "$V runs without having been marked good; its entry is $(grep -F "torngat_$V" <<<"$ENTRIES" | xargs)"
  if out=$(stage "$W"); then fail "stage $W was accepted while $V was never marked good: $out"; fi
  [[ $out == *"never confirmed"* ]] || fail "refused for another reason: $out"
  ok "stage refused: $out"
  expect_no_entry "$W" "8"
  # Back on $R: the entry with no tries left is not chosen again by itself.
  no_dropin
  reboot_to "$R" "8: back on $R"
  guest "torngatd host-update cancel" >/dev/null 2>&1 || true
  ok "back on $R"
}

scenario_1() {
  echo "== 1. a trial that succeeds: $V from slot B, kept after the node's first completed comparison"
  need_running "$R" 1
  settle
  # The first real check that the build puts the layout line into the boot image's signed .osrel
  # (CI only reads the build script): exactly one line, a bare 1, and no other TORNGAT_LAYOUT key.
  osrel=$(osrel_of "$V") || fail "cannot read the .osrel of the boot image of $V"
  [ -n "$osrel" ] || fail "the boot image of $V has an empty or missing .osrel section"
  [ "$(grep -cx 'TORNGAT_LAYOUT=1' <<<"$osrel" || true)" = 1 ] && [ "$(grep -c '^TORNGAT_LAYOUT' <<<"$osrel" || true)" = 1 ] ||
    fail "the .osrel of $V does not hold exactly one TORNGAT_LAYOUT=1: $(grep TORNGAT_LAYOUT <<<"$osrel" | xargs)"
  ok "the .osrel of the boot image of $V holds exactly one TORNGAT_LAYOUT=1 (read with objcopy)"
  upload "$V"
  target "$V"
  out=$(stage "$V") || fail "stage $V: $out"
  ok "stage: $out"
  expect_default "torngat_$V+1" "stage $V"
  ok "bootctl list: torngat_$V+1 is the default ahead of the running entry: $(echo $ENTRIES)"
  expect_last "staged $V -" "staged" 120
  if [ -n "$instance" ]; then
    "$cli" instance stop "$instance" >/dev/null || fail "stopping the instance $instance"
    instance_phase stopped
    ok "the instance $instance is stopped cleanly before the restart"
  fi
  old=$(boot_id)
  guest systemctl reboot >/dev/null 2>&1 || true
  sleep 10
  wait_boot_of "$old" "$V" "the trial"
  [ "$(guest cat /run/torngat/root-unlock)" = tpm ] || fail "the disk was not unlocked by the TPM: $(guest cat /run/torngat/root-unlock)"
  ok "booted $V, the TPM unlocked the disk"
  # The marker is written after the first completed comparison, and the check then needs 30 seconds.
  n=0
  until guest test -e /run/torngat/ready; do
    n=$((n + 1)); [ "$n" -lt 120 ] || fail "no /run/torngat/ready after 10 minutes"; sleep 5
  done
  ok "/run/torngat/ready is there: $(guest "stat -c '%a %s bytes' /run/torngat/ready")"
  # A restart of the daemon removes the marker as it starts, and it is written again after the
  # next completed comparison (the check's 30 seconds then start over: the daemon's invocation changed).
  # The restart is not waited for, so that the polling is under way when the marker goes. The node polls
  # every millisecond (perl: a shell loop is too slow for a gap of a few milliseconds), so the gap is
  # seen; a rewrite too quick for that is told by the file being another one (its inode).
  res=$(guest "perl -e 'my \$f = \"/run/torngat/ready\"; my \$ino = (stat \$f)[1]; my \$gap = \"no\";
    system(\"systemctl restart --no-block torngatd\");
    for (1 .. 120000) {
      my @t = stat \$f;
      if (!@t) { \$gap = \"yes\" } elsif (\$t[1] != \$ino) { print \"\$gap rewritten\\n\"; exit }
      select(undef, undef, undef, 0.001);
    }
    print \"\$gap not-rewritten\\n\"'") || fail "the restart step failed"
  case $res in
    "yes rewritten") ok "after a restart of torngatd the marker was removed, then written again" ;;
    "no rewritten") check "after a restart of torngatd the marker is a new file, but its absence was not seen (written within a millisecond?)" ;;
    *) fail "after a restart of torngatd: $res" ;;
  esac
  check "the trial's counter is gone only after the marker: $(guest journalctl -b -o cat -u torngat-boot-check | tail -3 | xargs)"
  n=0
  until load_entries; [[ $ENTRIES != *"torngat_$V+"* ]]; do
    n=$((n + 1)); [ "$n" -lt 60 ] || fail "$V is still counted: $(echo $ENTRIES)"; sleep 5
  done
  ok "$V is marked good (its entry has no counter): $(echo $ENTRIES)"
  expect_last "confirmed $V -" "kept" 300
  if [ -n "$instance" ]; then
    "$cli" instance start "$instance" --wait >/dev/null || fail "starting the instance $instance"
    instance_phase running
    ok "the instance $instance runs again on $V"
  else
    note "no instance: set INSTANCE to one that runs on the node (docs/admin/cli.md) to stop it before the restart and start it after"
  fi
  esp_check "after the trial"
}

scenario_3() {
  echo "== 3. from slot B: slot A is written, exclusive open refuses, the labels are checked"
  need_running "$V" 3
  [ "$(booted_slot)" = b ] || fail "3 needs the node booted from slot B (it is on $(booted_slot))"
  settle
  upload "$W"
  target "$W"
  # The other slot's data partition held open: mounted read-only (it holds an erofs, R's image).
  data=$(first_part "$(other_slot)")
  before=$(labels | xargs)
  before_files=$(files | xargs)
  before_rec=$(guest "cat $rec 2>/dev/null || echo none")
  guest "install -d /mnt/lab && mount -t erofs -o ro $(pdev "$data") /mnt/lab" ||
    fail "cannot mount the data partition of the other slot"
  # docs/admin/changes.md says a refused stage changes nothing: the refusal names the partition and says so.
  if out=$(stage "$W"); then guest umount /mnt/lab; fail "stage wrote a partition that is mounted: $out"; fi
  ok "stage refused with the target partition open elsewhere: $out"
  guest umount /mnt/lab
  [[ $out == *"is in use"* && $out == *"nothing was changed"* ]] || fail "the refusal does not say the partition is in use and nothing was changed: $out"
  [ "$(labels | xargs)" = "$before" ] || fail "the labels changed although stage refused"
  expect_no_entry "$W" "3"
  [ "$(files | xargs)" = "$before_files" ] || fail "the files on the boot partition changed although stage refused: $(files | xargs) (before: $before_files)"
  [ "$(guest "cat $rec 2>/dev/null || echo none")" = "$before_rec" ] || fail "the record changed although stage refused"
  ok "nothing was written on that refusal (labels, files on the boot partition and the record are as they were)"
  # The booted slot's partitions cannot be opened exclusively; the other slot's can.
  booted=$(first_part "$(booted_slot)")
  if out=$(excl_open "$(pdev "$booted")"); then fail "the booted slot's data partition opened exclusively"; fi
  [[ $out == *busy* ]] || fail "the exclusive open of the booted slot's data partition failed for another reason: $out"
  ok "the booted slot's data partition is refused an exclusive open ($out; held by dm-verity)"
  excl_open "$(pdev "$(first_part "$(other_slot)")")" || fail "the other slot's data partition cannot be opened exclusively"
  ok "the other slot's data partition can be opened exclusively"
  # The booted slot made to look empty by its labels: the check refuses, nothing is written.
  p=$booted
  keep=$(labels | sed -n "/^$p /s/^[0-9]* //p;/^$((p + 1)) /s/^[0-9]* //p;/^$((p + 2)) /s/^[0-9]* //p")
  [ "$(wc -l <<<"$keep")" = 3 ] && ! grep -q '^$' <<<"$keep" || fail "cannot read the three labels of the booted slot: $keep"
  # </dev/null: ssh would otherwise read the rest of the labels from the loop's input, and the loop
  # would end after the first one. The count is checked, so a short loop cannot look like success.
  restore() {
    local i=0 l
    while read -r l; do
      guest "sfdisk --part-label $(disk) $((p + i)) '$l'" </dev/null >/dev/null || return 1
      i=$((i + 1))
    done <<<"$keep"
    [ "$i" = 3 ]
  }
  # Leaving the labels _empty damages the node: the exit trap (every exit path, a failed check
  # included) puts them back until the restore below has done it.
  on_exit_restore=restore
  for i in 0 1 2; do guest "sfdisk --part-label $(disk) $((p + i)) _empty" >/dev/null; done
  if out=$(stage "$W"); then fail "stage accepted a booted slot labelled empty: $out"; fi
  restore || fail "restoring the labels of the booted slot"
  on_exit_restore=
  ok "the booted slot labelled empty: stage refused ($out)"
  [ "$(labels | xargs)" = "$before" ] || fail "the labels are not as they were: $(labels | xargs)"
  # Now the real thing, B to A.
  out=$(stage "$W") || fail "stage $W (B to A): $out"
  ok "stage $W into slot $(other_slot): $out"
  labels | sed 's/^/NOTE: label /'
  guest torngatd host-update cancel
  ok "cancel"
}

scenario_4() {
  echo "== 4. sfdisk on the disk in use: exit status, both copies, by-partuuid after a boot"
  need_running "$V" 4
  settle
  d=$(disk)
  p=$(first_part "$(other_slot)")
  keep=$(labels | sed -n "/^$p /s/^[0-9]* //p")
  both_copies_agree "before"
  rc=0
  out=$(guest "sfdisk --part-label $d $p lab-label 2>&1") || rc=$?
  note "sfdisk --part-label on the disk in use: exit status $rc: $(echo "$out" | tr '\n' ' ')"
  [ "$rc" = 0 ] || check "sfdisk exited $rc: stage treats that as a failed write"
  [ "$(labels | sed -n "/^$p /s/^[0-9]* //p")" = lab-label ] || fail "the label is not on the disk"
  ok "the label is on the disk"
  both_copies_agree "after --part-label"
  uuid=$(guest "sfdisk --part-uuid $d $p")
  new=$(guest "cat /proc/sys/kernel/random/uuid | tr a-z A-Z")
  guest "sfdisk --part-uuid $d $p $new" >/dev/null || fail "sfdisk --part-uuid"
  both_copies_agree "after --part-uuid"
  note "by-partuuid before the next boot: $(guest "ls /dev/disk/by-partuuid | grep -ci $new") link for the new uuid, $(guest "ls /dev/disk/by-partuuid | grep -ci $uuid") for the old one"
  guest "sfdisk --part-uuid $d $p $uuid && sfdisk --part-label $d $p '$keep'" >/dev/null || fail "restoring"
  both_copies_agree "restored"
  # How often does one stage rewrite the partition table? Count the sfdisk calls of a real stage.
  upload "$W"; target "$W"
  wrap_sfdisk
  out=$(stage "$W") || { unwrap_sfdisk; fail "stage $W: $out"; }
  note "one stage of $W rewrote the partition table $(guest "grep -c -e --part- $sfdisk_log") times (--part-label, --part-uuid), and read it $(guest "grep -vc -e --part- $sfdisk_log") times; all calls: $(guest "sort $sfdisk_log | uniq -c" | xargs)"
  [ "$(guest "wc -l <$sfdisk_log")" != 0 ] || check "no call to sfdisk was seen: the wrapper over /usr/sbin/sfdisk is not seen by torngatd, or it does not use it"
  unwrap_sfdisk
  both_copies_agree "after a stage"
  # After the next boot the links must be those of the table. Cancel first: the machine must not
  # boot the staged version (the scenarios after this one expect $V).
  guest torngatd host-update cancel
  reboot_to "$V" "4: the next boot"
  want=$(guest "sfdisk -d $d | sed -n 's/.*uuid=\\([0-9A-F-]*\\).*/\\1/p' | tr A-F a-f | sort")
  # Only the disk's own partitions: the platform extension's loop device has links too.
  got=$(guest "for l in /dev/disk/by-partuuid/*; do case \$(readlink -f \$l) in $d*) basename \$l ;; esac; done | sort")
  if [ "$want" = "$got" ]; then ok "after the boot, by-partuuid lists exactly the table's UUIDs"
  else check "by-partuuid and the table differ after the boot: $(diff <(echo "$want") <(echo "$got") | xargs)"; fi
}

scenario_6() {
  echo "== 6. GetHostTarget from the command while torngatd runs and holds the node's TPM key"
  need_running "$V" 6
  settle
  [ "$(guest systemctl is-active torngatd)" = active ] || fail "torngatd is not running"
  upload "$W"
  # No target: the command reaches the controller (over the node's key) and says so.
  "$cli" node set-host-version "$NODE_NAME" none >/dev/null || fail "clearing the target"
  out=$(stage "$W") && fail "stage with no target succeeded: $out"
  [[ $out == *"no target"* ]] || fail "not the answer of a controller: $out"
  ok "no target: $out"
  [ "$(guest systemctl is-active torngatd)" = active ] || fail "torngatd stopped meanwhile"
  target "$V"
  out=$(stage "$W") && fail "stage of another version than the target succeeded: $out"
  [[ $out == *"target of this node is $V"* ]] || fail "not the target's answer: $out"
  ok "the target is read ($V) while torngatd runs: $out"
  expect_no_entry "$W" "6"
}

scenario_7() {
  echo "== 7. veritysetup verify catches one flipped byte in the data partition"
  need_running "$V" 7
  settle
  upload "$W"; target "$W"
  out=$(stage "$W") || fail "stage $W: $out"
  s=$(other_slot); p=$(first_part "$s")
  hash=$(root_hash "$W")
  [ -n "$hash" ] || fail "no usrhash in the boot image of $W"
  data=$(pdev "$p"); h=$(pdev "$((p + 1))")
  guest "veritysetup verify $data $h $hash" || fail "the written slot does not verify before the flip"
  ok "the written $W verifies"
  off=$((1048576 + 17))
  byte=$(guest "dd if=$data bs=1 skip=$off count=1 2>/dev/null | od -An -tu1 | tr -d ' '")
  flipped=$(printf '\\x%02x' $(((byte + 1) % 256)))
  guest "printf '$flipped' | dd of=$data bs=1 seek=$off count=1 conv=notrunc 2>/dev/null; sync"
  [ "$(guest "dd if=$data bs=1 skip=$off count=1 2>/dev/null | od -An -tu1 | tr -d ' '")" = "$(((byte + 1) % 256))" ] ||
    fail "the byte at $off was not changed"
  if out=$(guest "veritysetup verify $data $h $hash" 2>&1); then fail "verify passed with a byte flipped at $off"; fi
  [[ $out == *"Verification of data area failed"* ]] || fail "verify failed, but not on the data: $out"
  ok "veritysetup verify fails with one byte flipped (offset $off): $(echo $out)"
  guest torngatd host-update cancel
}

scenario_9() {
  echo "== 9. a bundle signed with other keys is refused"
  need_running "$V" 9
  settle
  # The node's root is small in a VM: the other bundles are not needed here.
  guest "rm -rf /root/update-*"
  upload "$W" "other-W"
  target "$W"
  if out=$(guest "torngatd host-update stage /root/update-other-W" 2>&1); then fail "a bundle with other keys was staged: $out"; fi
  ok "refused: $out"
  expect_no_entry "$W" "9"
  note "labels after the refusal (nothing should have changed): $(labels | xargs)"
}

# Cuts the power (VM_RESET) at a point of a stage of VERSION: when COND holds on the node. Fails (returns 1,
# nothing reset, the stage finished and cancelled) when the stage was already past the point when it was
# stopped: STILL, a command that must still hold once the stage is stopped, says whether it was not.
cuts_hit=0
cuts_missed=0
cuts_skipped=0
power_cut() { # NAME COND [EXTRA-SLEEP-SECONDS [STILL]]
  local old pid watcher
  : "${VM_RESET:?set VM_RESET to a command that resets the machine}"
  # A cut that let the node start $W (5c) leaves it on $W: the later attempts need $V again (restore the start state).
  if [ "$(running)" != "$V" ]; then
    cuts_skipped=$((cuts_skipped + 1))
    note "$1: SKIPPED, the node runs $(running), not $V (an earlier cut left it on the new version)"
    return 1
  fi
  guest "torngatd host-update cancel" >/dev/null 2>&1 || true
  old=$(boot_id)
  pid=$(guest "rm -f /root/stage.out; nohup torngatd host-update stage /root/update-$W >/root/stage.out 2>&1 </dev/null & echo \$!")
  [ -n "$pid" ] || fail "$1: stage did not start"
  # The command is stopped (SIGSTOP) at the point, so that it cannot run on while the reset is sent.
  watcher=$(guest "while ! ( $2 ); do kill -0 $pid 2>/dev/null || { echo ended; exit 0; }; sleep 0.01; done; sleep ${3:-0}
    if kill -STOP $pid 2>/dev/null; then echo hit; else echo ended; fi")
  if [ "$watcher" = hit ] && ! guest "${4:-true}"; then
    watcher=past
    guest "kill -CONT $pid; while kill -0 $pid 2>/dev/null; do sleep 0.2; done" || true
  fi
  if [ "$watcher" != hit ]; then
    cuts_missed=$((cuts_missed + 1))
    [ "$watcher" = past ] && watcher="past the point" || watcher=over
    note "$1: MISSED, the stage was already $watcher when it was stopped: no reset sent; its output: $(guest cat /root/stage.out | tail -1 | cut -c1-160)"
    guest "torngatd host-update cancel" >/dev/null 2>&1 || true
    return 1
  fi
  cuts_hit=$((cuts_hit + 1))
  sh -c "$VM_RESET" || fail "VM_RESET failed"
  note "$1: HIT, reset while the stage was stopped at the point"
  sleep 15
  wait_up 600 "$1"
  [ "$(boot_id)" != "$old" ] || fail "$1: the machine did not restart"
}
# The files of the boot partition, "size start-of-SHA-256 name" each.
esp_files() {
  guest "ls /efi/EFI >/dev/null; cd $esp && for f in * .[!.]*; do [ -f \"\$f\" ] && printf '%s %s %s\n' \"\$(stat -c %s \"\$f\")\" \"\$(sha256sum <\"\$f\" | cut -c1-16)\" \"\$f\"; done; true"
}
# The labels of the three partitions of the slot that starts at partition N.
slot_labels() { labels | awk -v a="$1" '$1 >= a && $1 < a + 3 { print $2 }' | xargs; }
# After a restart, a stage that never reached a boot entry that can start (a cut during the partitions, the labels
# or the boot image's write, up to the rename and the syncs after it) has never been started: `cancel` cleans it,
# temporary file included, and changes nothing of the running version (its three labels, its boot image and every
# other file on the boot partition); the other slot's three labels are _empty afterwards.
cancel_cleans() { # NAME
  local before after run other lbefore out
  run=$(first_part "$(booted_slot)"); other=$(first_part "$(other_slot)")
  before=$(esp_files); lbefore=$(slot_labels "$run")
  out=$(guest "torngatd host-update cancel" 2>&1) || fail "$1: cancel refused a stage that never reached a boot entry that can start: $out"
  [[ $out == *"Cancelled $W"* ]] || fail "$1: cancel did not say it cancelled $W: $out"
  after=$(esp_files)
  [ "$(slot_labels "$other")" = "_empty _empty _empty" ] || fail "$1: after cancel the other slot is not empty: $(labels | xargs)"
  ! grep -q -e '\.stage-' -e "torngat_$W" <<<"$after" || fail "$1: cancel left a file of $W on the boot partition: $(echo $after)"
  # What stays: the running slot's labels and every file that is not a file of $W (the fillers of scenario 12 too).
  [ "$(grep -v -e '\.stage-' -e "torngat_$W" <<<"$before")" = "$after" ] ||
    fail "$1: cancel changed a file of the running version or another file on the boot partition: before: $(echo $before) after: $(echo $after)"
  [ "$lbefore" = "$(slot_labels "$run")" ] || fail "$1: cancel changed the labels of the running slot: $lbefore, now $(slot_labels "$run")"
  ok "$1: cancel cleaned it ($out); the running slot's labels ($lbefore) and every file of the running version are as before. Files before: $(echo $before | cut -c1-400) after: $(echo $after | cut -c1-400)"
}
# The opposite: the node started the new version (its boot entry was complete): `cancel` refuses and changes nothing.
cancel_refuses() { # NAME
  local before after out
  before="$(esp_files)
$(labels)"
  if out=$(guest "torngatd host-update cancel" 2>&1); then fail "$1: cancel was accepted while the node runs the new version: $out"; fi
  after="$(esp_files)
$(labels)"
  [ "$before" = "$after" ] || fail "$1: a refused cancel changed something: before: $(echo $before) after: $(echo $after)"
  ok "$1: cancel refused and changed nothing ($(sed -E 's/\x1b\[[0-9;]*m//g' <<<"$out" | tail -1 | cut -c1-160))"
}
after_cut() { # NAME
  local v want have
  v=$(running)
  note "$1: the node runs $v; slot labels: $(labels | sed -n '2,7p' | xargs)"
  note "$1: status on the node: $(node_status | tr '\n' '|')"
  note "$1: boot menu: $(entries | xargs)"
  note "$1: record: $(guest "cat $rec 2>/dev/null || echo none" | tr -d '\n' | tr -s ' ')"
  note "$1: free space on the boot partition: $(guest "ls /efi/EFI >/dev/null; df -m --output=avail /efi | tail -1" | xargs) MiB"
  note "$1: the controller shows: $(last_update 2>&1 | head -1)"
  note "$1: files on the boot partition: $(guest "ls /efi/EFI >/dev/null; ls -la --time-style=+ $esp | tail -n +4" | xargs)"
  # A boot image under the name of a counted entry must be the bundle's, complete.
  if guest "test -e $esp/torngat_$W+1.efi"; then
    want=$(sha256sum "$BUNDLES/$W"/*.efi | cut -d' ' -f1)
    have=$(guest "sha256sum $esp/torngat_$W+1.efi" | cut -d' ' -f1)
    if [ "$want" = "$have" ]; then note "$1: torngat_$W+1.efi is complete (the bundle's)"
    else check "$1: torngat_$W+1.efi is NOT the bundle's boot image: a file under the name of a counted entry that is not complete"; fi
  fi
  # A boot image of size 0 under the name of a counted entry is a write that did not finish: the record is not
  # marked installed, so the status says so, whatever the boot partition holds.
  if [ "$(guest "stat -c %s $esp/torngat_$W+1.efi 2>/dev/null || echo -")" = 0 ]; then
    [[ $(node_status) == *"FAILED $W (write_interrupted)"* ]] || check "$1: an empty boot image, and the status is not write_interrupted: $(node_status | tr '\n' '|')"
  fi
  esp_check "$1"
  if [ "$v" = "$V" ]; then
    cancel_cleans "$1"
    out=$(guest "torngatd host-update stage /root/update-$W" 2>&1) && ok "$1: stage succeeds again: $out" || fail "$1: stage after the cancel: $out"
    out=$(guest "torngatd host-update cancel" 2>&1) && ok "$1: cancel works: $out" || fail "$1: cancel after the stage: $out"
  else
    # The cut let the node start $W (its boot entry was complete): it may have been tried, so `cancel` refuses.
    cancel_refuses "$1"
    out=$(guest "torngatd host-update stage /root/update-$W" 2>&1) && ok "$1: stage says: $out" || note "$1: stage refused: $out"
  fi
  guest "torngatd host-update cancel" >/dev/null 2>&1 || true
}

# Scenario 5 in four parts, so that each can start from the same state (a cut leaves what it leaves:
# lost clusters on the boot partition stay until it is checked, and would shadow the next cut).
cuts_ready() { # SCENARIO
  : "${VM_RESET:?set VM_RESET to a command that resets the machine as a power cut would}"
  need_running "$V" "$1"
  settle
  upload "$W"; target "$W"
  cuts_hit=0
  cuts_missed=0
  cuts_skipped=0
}
cuts_done() { note "$1: of $attempts attempts, $cuts_hit cuts were made at the point, $cuts_missed missed it (the stage was past it), $cuts_skipped were skipped"; }
rec=/var/lib/torngat/host-update.json
scenario_5a() {
  echo "== 5a. a power cut while the partitions are written (needs VM_RESET)"
  cuts_ready 5a
  local i
  for i in $(seq "$attempts"); do
    # The record exists from before the slot is touched: the cut comes a few seconds later (the whole
    # stage takes about 15 seconds in a VM).
    power_cut "5a.$i (partition write)" "test -e $rec" "$((i * 3))" && after_cut "5a.$i"
  done
  cuts_done 5a
}
scenario_5b() {
  echo "== 5b. a power cut between the label calls (needs VM_RESET)"
  cuts_ready 5b
  local i
  for i in $(seq "$attempts"); do
    # Some of the slot's partitions carry the new labels, not all.
    power_cut "5b.$i (between the labels)" "n=\$(sfdisk -d $(disk) | grep -c 'name=\"torngat_${W}\\(_verity\\(_sig\\)\\?\\)\\?\"'); [ \$n -ge 1 ] && [ \$n -le 2 ]" &&
      after_cut "5b.$i"
  done
  cuts_done 5b
}
scenario_5d() {
  echo "== 5d. a power cut while the boot image is written (needs VM_RESET)"
  cuts_ready 5d
  local i
  for i in $(seq "$attempts"); do
    # The image is written under a temporary name first (a hidden file, ".stage-...tmp"), then renamed.
    power_cut "5d.$i (boot image write)" "ls -A $esp | grep -q '^\\.stage-'" "0.$((i - 1))" "test ! -e $esp/torngat_$W+1.efi" && after_cut "5d.$i"
  done
  cuts_done 5d
}
scenario_5c() {
  echo "== 5c. a power cut right after the boot image's rename (needs VM_RESET)"
  cuts_ready 5c
  local i
  for i in $(seq "$attempts"); do
    # The file is there, the record not yet marked installed.
    power_cut "5c.$i (after the boot image's rename)" "test -e $esp/torngat_$W+1.efi && ! grep -q installed $rec" 0 "! grep -q installed $rec" &&
      after_cut "5c.$i"
  done
  cuts_done 5c
  check "5c: a cut after the rename leaves a complete, counted entry: the node can boot $W as a trial instead of $V, and $W is then kept once the node completes a comparison with its controller (the boot check marks it good); judge from the notes above which of the two happened"
}
scenario_5() {
  scenario_5a
  scenario_5b
  scenario_5d
  scenario_5c
}

scenario_10() {
  echo "== 10. the marker gate, negative direction: no controller for the whole trial of $V"
  need_running "$R" 10
  settle
  # The node's own configuration says where its controller is.
  local ctl host cport addrs own a rules=
  ctl=$(guest "cat /var/lib/torngat/node.json" | jq -r '.controller // empty') || fail "cannot read the node's /var/lib/torngat/node.json"
  if [ -z "$ctl" ]; then
    check "10: NOT RUN: node.json names no controller (the node is itself the controller): this scenario needs a node whose controller is another machine"
    return 0
  fi
  host=${ctl%:*}; cport=${ctl##*:}
  host=${host#[}; host=${host%]}
  addrs=$(guest "getent ahosts '$host' | awk '{print \$1}' | sort -u") || addrs=
  [ -n "$addrs" ] || fail "10: the node cannot resolve its controller '$ctl'"
  own=$(guest "ip -o addr show | awk '{print \$4}' | cut -d/ -f1")
  for a in $addrs; do
    if [[ $a == 127.* || $a == ::1 ]] || grep -qxF "$a" <<<"$own"; then
      check "10: NOT RUN: the node's controller $ctl is this node itself ($a): a firewall rule cannot cut it off; this scenario needs a node whose controller is another machine"
      return 0
    fi
    if [[ $a == *:* ]]; then rules+="    ip6 daddr $a tcp dport $cport drop"$'\n'; else rules+="    ip daddr $a tcp dport $cport drop"$'\n'; fi
  done
  guest "command -v nft" >/dev/null || fail "10: nft is not on the node"
  upload "$V"
  target "$V"
  out=$(stage "$V") || fail "stage $V: $out"
  ok "stage $V: $out"
  # The rule is a unit under /etc (shared by both slots, so the trial boot has it), started before
  # torngatd; it only drops the node's connections to its controller's address and port.
  guest "cat >$block_nft" <<<"table inet torngat_lab {
  chain out {
    type filter hook output priority 0; policy accept;
$rules  }
}"
  guest "cat >$block_dir/$block_unit" <<<"[Unit]
Description=lab test: no route to the controller
DefaultDependencies=no
After=local-fs.target
Before=torngatd.service network-online.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f $block_nft
ExecStop=/usr/sbin/nft delete table inet torngat_lab
[Install]
WantedBy=multi-user.target"
  guest "systemctl daemon-reload && systemctl enable --now $block_unit" >/dev/null 2>&1 || fail "10: cannot start the firewall unit"
  for a in $addrs; do
    if guest "timeout 5 bash -c 'exec 3<>/dev/tcp/$a/$cport'" 2>/dev/null; then fail "10: the node still reaches its controller at $a:$cport with the rule in place"; fi
  done
  ok "the node cannot reach its controller $ctl ($(echo $addrs))"
  local old
  old=$(boot_id)
  guest systemctl reboot >/dev/null 2>&1 || true
  sleep 10
  wait_boot_of "$old" "$V" "10: the trial"
  guest "nft list table inet torngat_lab" >/dev/null 2>&1 || fail "10: the rule is not active in the trial boot"
  ok "the trial boot of $V runs with the controller blocked"
  # For three minutes (the check polls every 5 seconds, torngatd retries with a backoff).
  local n
  for n in $(seq 36); do
    # One answer per look, so a lost connection is not read as "no marker".
    [ "$(guest "test -e /run/torngat/ready && echo there || echo absent")" = absent ] ||
      fail "10: /run/torngat/ready appeared with the controller unreachable, or the node did not answer"
    sleep 5
  done
  ok "/run/torngat/ready never appeared in three minutes of the trial"
  [ "$(guest systemctl is-active torngatd)" = active ] || note "torngatd is $(guest systemctl is-active torngatd)"
  has_entry "torngat_$V+" || fail "10: the entry of $V has no counter any more: it was marked good: $(echo $ENTRIES)"
  ok "$V is still a trial (counted): $(grep -F "torngat_$V" <<<"$ENTRIES" | xargs)"
  guest "journalctl -b -o cat -u torngat-boot-check | grep -q 'waiting for torngatd to complete a comparison with its controller'" ||
    check "10: the boot check's journal does not say it waits for torngatd to complete a comparison with its controller"
  # The fall back comes by itself when the check's 15 minutes are over.
  old=$(boot_id)
  wait_boot_of "$old" "$R" "10: the fallback to $R"
  ok "back on $R by itself"
  guest "journalctl -b -1 -o cat | grep -q 'failed its trial boot'" || check "10: the previous boot's journal does not say 'failed its trial boot'"
  has_entry "torngat_$V+0-1" || fail "10: the entry of $V is not at +0-1: $(echo $ENTRIES)"
  ok "$V is left at +0-1"
  # R has the rule too (/etc is shared): take it away so that R can report.
  unblock
  expect_last "failed $V not_marked_good" "10" 600
  settle
}

# --- scenarios 11 and 12: the boot image's name and the order of its syncs -------------------------
scratch=
fillers=
# The boot image names on the node, one per line (the names `stage` and the image build give).
boot_image_names() { files | grep -E '^torngat_[0-9.]+(\+[0-9]+(-[0-9]+)?)?\.efi$' || true; }
# The usrhash of the boot image NAME on the node, from its .cmdline section (objcopy on the node, else here).
usrhash_on_node() {
  local tmp cmd
  if guest "command -v objcopy" >/dev/null 2>&1; then
    cmd=$(guest "ls /efi/EFI >/dev/null; objcopy -O binary --only-section=.cmdline $esp/$1 /tmp/cmdline.lab && tr -d '\\0' </tmp/cmdline.lab; rm -f /tmp/cmdline.lab") ||
      fail "cannot read the .cmdline of $1 on the node"
  else
    command -v objcopy >/dev/null || fail "neither this machine nor the node has objcopy (binutils)"
    tmp=$(mktemp -p "$scratch")
    guest "ls /efi/EFI >/dev/null; cat $esp/$1" >"$tmp" || fail "cannot read $1 from the node"
    cmd=$(objcopy -O binary --only-section=.cmdline "$tmp" /dev/stdout | tr -d '\0') || fail "cannot read the .cmdline of $1"
    rm -f "$tmp"
  fi
  grep -oE 'usrhash=[0-9a-f]{64}' <<<"$cmd" | sed -n '1s/^usrhash=//p' # sed, not head: pipefail
}
uuid_of() { printf '%s-%s-%s-%s-%s' "${1:0:8}" "${1:8:4}" "${1:12:4}" "${1:16:4}" "${1:20:12}"; }

scenario_11() {
  echo "== 11. the second update of a freshly installed node: the first boot image is named as an update names it"
  local slot n h d v img ver table ld lv names re
  case $(running) in
    "$R") [ "$(booted_slot)" = a ] || fail "11 needs the node booted from slot A (it is on $(booted_slot))"
          settle
          upload "$V"; upload "$W"
          target "$V"
          out=$(stage "$V") || fail "stage $V: $out"
          ok "stage $V: $out"
          reboot_to "$V" "11: the trial of $V"
          n=0
          until load_entries; [[ $ENTRIES != *"torngat_$V+"* ]]; do
            n=$((n + 1)); [ "$n" -lt 120 ] || fail "$V is still counted: $(echo $ENTRIES)"; sleep 5
          done
          expect_last "confirmed $V -" "$V kept" 300 ;;
    "$V") note "the node already runs $V (after scenario 1): its slot A is as the install and that update left it"
          settle
          upload "$W" ;;
    *) fail "11 needs the node running $R (a node as installed) or $V (after scenario 1), not $(running)" ;;
  esac
  [ "$(booted_slot)" = b ] || fail "11: $V does not run from slot B"
  slot=$(other_slot)
  [ "$(labels | sed -n "/^$(first_part "$slot") /s/^[0-9]* //p")" = "torngat_$R" ] ||
    fail "11: slot A does not hold $R by its label (it is not the node as installed): $(labels | xargs)"
  target "$W"
  out=$(stage "$W") || fail "stage $W over slot A: $out"
  ok "stage $W over slot A (which held $R): $out"
  # 1. nothing on the boot partition names R
  re=${R//./\\.}
  names=$(files)
  if grep -Eq "${re}([^0-9]|\$)" <<<"$names"; then fail "11: a file on the boot partition still names $R: $(echo $names)"; fi
  ok "11: no file in $esp names $R: $(echo $names)"
  # 2. every boot image's usrhash is the data and verity partitions' PARTUUIDs, labelled with its version
  table=$(guest "lsblk -rno PARTUUID,PARTLABEL $(disk)") || fail "cannot read the partition table"
  names=$(boot_image_names)
  [ -n "$names" ] || fail "11: no boot image on the node"
  # A for loop over the names, not `while read`: the ssh in the body would read the rest of the names from stdin.
  for img in $names; do
    ver=${img#torngat_}; ver=${ver%.efi}; ver=${ver%%+*}
    h=$(usrhash_on_node "$img")
    [ -n "$h" ] || fail "11: no usrhash in the .cmdline of $img"
    d=$(uuid_of "${h:0:32}"); v=$(uuid_of "${h:32:32}")
    ld=$(awk -v u="$d" '$1 == u { print $2 }' <<<"$table")
    lv=$(awk -v u="$v" '$1 == u { print $2 }' <<<"$table")
    [ "$ld" = "torngat_$ver" ] || fail "11: $img: the partition with PARTUUID $d (half of its usrhash) is labelled '${ld:-none}', not torngat_$ver"
    [ "$lv" = "torngat_${ver}_verity" ] || fail "11: $img: the partition with PARTUUID $v (the other half) is labelled '${lv:-none}', not torngat_${ver}_verity"
    ok "11: $img: usrhash $h is the data partition $d (labelled $ld) and the verity partition $v (labelled $lv)"
  done
  # 3. the boot menu holds no entry for R
  expect_no_entry "$R" "11"
  ok "11: bootctl list shows no entry for $R: $(echo $ENTRIES)"
  # cancel of the staged W
  guest torngatd host-update cancel || fail "11: cancel"
  [ "$(labels | awk -v a="$(first_part "$slot")" '$1 >= a && $1 < a + 3 { print $2 }' | sort -u | xargs)" = _empty ] ||
    fail "11: after cancel slot A is not empty: $(labels | xargs)"
  ok "11: after cancel slot A is empty"
  expect_no_entry "$W" "11 cancel"
  ok "11: no entry of $W after cancel"
  has_entry "torngat_$V.efi" || fail "11: the entry of $V is gone: $(echo $ENTRIES)"
  [ "$(guest "sha256sum $esp/torngat_$V.efi" | cut -d' ' -f1)" = "$(sha256sum "$BUNDLES/$V"/*.efi | cut -d' ' -f1)" ] ||
    fail "11: the boot image of $V changed"
  ok "11: the entry and the boot image of $V are intact: $(echo $ENTRIES)"
  [ -z "$(files | grep -F "$W" || true)" ] || fail "11: a file of $W is left on the boot partition: $(files | xargs)"
  esp_check "11"
}

# The directory EFI/Linux of the boot partition, read from the node's device (the file system is unmounted
# first, so that the device holds what the kernel wrote): "N slots bytes-per-sector" (the directory's size
# in 32-byte entries and the file system's own sector size, which is what the kernel writes the directory
# in: not the device's), then "G first-slot slots name" for each name in use (a long name takes its
# long-name entries plus one) and "L slot text" for each deleted long-name entry (what is left of the names
# that were there). A boot partition made by systemd-repart has 4096-byte sectors on a device with 512.
dir_map() {
  guest systemctl stop efi.mount >/dev/null 2>&1 || fail "cannot unmount the boot partition"
  guest "perl - $(pdev 1)" <<'EOF' || fail "cannot read the directory of the boot partition"
use strict;
my $dev = shift; open(my $f, '<', $dev) or die "$dev: $!"; binmode $f;
sub rd { my ($o, $n) = @_; seek($f, $o, 0); read($f, my $b, $n) == $n or die "short read at $o"; $b }
my $bs = rd(0, 512);
my ($bps, $spc, $rsv, $nf) = (unpack('v', substr($bs, 11, 2)), ord(substr($bs, 13, 1)), unpack('v', substr($bs, 14, 2)), ord(substr($bs, 16, 1)));
my ($fsz, $root) = (unpack('V', substr($bs, 36, 4)), unpack('V', substr($bs, 44, 4)));
my ($fat, $data, $cs) = ($rsv * $bps, ($rsv + $nf * $fsz) * $bps, $spc * $bps);
sub chain { my $c = shift; my @l; while ($c >= 2 && $c < 0x0FFFFFF8) { push @l, $c; $c = unpack('V', rd($fat + 4 * $c, 4)) & 0x0FFFFFFF; last if @l > 100000 } @l }
sub dirbytes { join '', map { rd($data + ($_ - 2) * $cs, $cs) } chain(shift) }
sub find {
  my ($d, $name) = @_;
  for (my $i = 0; $i < length($d); $i += 32) {
    my $e = substr($d, $i, 32); my $b = ord($e);
    last if $b == 0; next if $b == 0xE5 || ord(substr($e, 11, 1)) == 0x0F;
    return (unpack('v', substr($e, 20, 2)) << 16) | unpack('v', substr($e, 26, 2)) if substr($e, 0, 11) eq $name;
  }
  die "no $name";
}
my $d = dirbytes(find(dirbytes(find(dirbytes($root), 'EFI        ')), 'LINUX      '));
my $n = length($d) / 32;
print "N $n $bps\n";
my ($lfn, $start) = ('', -1);
for my $i (0 .. $n - 1) {
  my $e = substr($d, $i * 32, 32); my $b = ord($e); my $attr = ord(substr($e, 11, 1));
  last if $b == 0;
  my $text = '';
  if ($attr == 0x0F) { for my $o (1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30) { my $c = unpack('v', substr($e, $o, 2)); last if $c == 0 || $c == 0xFFFF; $text .= chr($c) } }
  if ($b == 0xE5) { print "L $i $text\n" if $attr == 0x0F; ($lfn, $start) = ('', -1); next }
  if ($attr == 0x0F) { $start = $i if $start < 0; $lfn = $text . $lfn; next }
  my $name = $lfn ne '' ? $lfn : do { my ($s, $x) = (substr($e, 0, 8), substr($e, 8, 3)); $s =~ s/ +$//; $x =~ s/ +$//; $x ne '' ? "$s.$x" : $s };
  my $s = $start < 0 ? $i : $start;
  print "G $s ", $i - $s + 1, " $name\n"; ($lfn, $start) = ('', -1);
}
EOF
}
# The numbers of one-entry filler files (F1.TXT ...) for which the temporary name's entries (4:
# ".stage-torngat_V+1.efi.tmp") and the final name's (3) of the boot image do not lie in the same directory
# sector: the temporary name is whole in one, the final name's last entry is in the next (its first entries may
# still be in the first: a name takes the first run of free entries, across a sector's end). The kernel puts a
# new name in the first run of free entries (deleted ones too) of the directory, and a rename adds the new name
# before it removes the old one. The model: the fillers go first (the old boot image of the other slot is still
# there), then `stage` removes that image, then the temporary name, then the final name. Sets FILLS ("0 F1 F2 F3": 0, then the first three that split) and PRED (one line
# "F temporary-slot final-slot" for each), from the directory as it is now: call it in the main shell.
FILLS=0
PRED=
filler_counts() {
  local map old
  map=$(dir_map)
  old=$(labels | sed -n "/^$(first_part "$(other_slot)") /s/^[0-9]* torngat_//p")
  PRED=$(awk -v old="$old" '
    function alloc(len,   i, j, run, st) {
      for (i = 0; ; i++) {
        if (i in u) { run = 0; continue }
        if (run == 0) st = i
        if (++run == len) { for (j = st; j < st + len; j++) u[j] = 1; return st }
      }
    }
    $1 == "N" { eps = $3 / 32 }
    $1 == "G" { g++; gs[g] = $2; gc[g] = $3; nm = $4; for (i = 5; i <= NF; i++) nm = nm " " $i; gn[g] = nm }
    END {
      pat = ""
      if (old != "") { o = old; gsub(/\./, "\\.", o); pat = "^torngat_" o "(\\+[0-9]+(-[0-9]+)?)?\\.efi$" }
      for (F = 0; F < 4 * eps && found < 3; F++) {
        delete u
        for (g in gs) for (j = gs[g]; j < gs[g] + gc[g]; j++) u[j] = 1
        for (k = 0; k < F; k++) alloc(1)
        for (g in gs) if (pat != "" && gn[g] ~ pat) for (j = gs[g]; j < gs[g] + gc[g]; j++) delete u[j]
        t = alloc(4); f = alloc(3)
        if (int(t / eps) == int((t + 3) / eps) && int((f + 2) / eps) != int(t / eps)) { print F, t, f; found++ }
      }
    }' <<<"$map")
  [ -n "$PRED" ] || fail "12: no number of filler files puts the two names in different directory sectors (the directory: $(echo $map | cut -c1-300))"
  FILLS="0 $(awk '{printf "%s ", $1}' <<<"$PRED")"
  note "12: $(sed -n 's/^N \([0-9]*\) \([0-9]*\)$/the directory has \1 entries, in sectors of \2 bytes/p' <<<"$map"); the old boot image of the other slot ('${old:-none}') is removed first; fillers to try: $FILLS (temporary name at entry, final name at entry, per number: $(awk '{printf "%s: %s, %s; ", $1, $2, $3}' <<<"$PRED"))"
}
make_fillers() { # N
  [ "$1" -eq 0 ] && return 0
  fillers=1
  guest "ls /efi/EFI >/dev/null; cd $esp && for i in \$(seq $1); do : >F\$i.TXT; done; sync" || fail "cannot make $1 filler files"
}
drop_fillers() { guest "ls /efi/EFI >/dev/null; rm -f $esp/F[0-9]*.TXT; sync" >/dev/null 2>&1 || true; }
# The boot partition read from the node (its file system unmounted first, so that nothing is in the page cache).
esp_copy() { # FILE
  guest systemctl stop efi.mount >/dev/null 2>&1 || fail "cannot unmount the boot partition"
  guest "dd if=$(pdev 1) bs=1M status=none" >"$1" || fail "cannot read the boot partition"
}
# fsck.vfat -n -v on a copy here: FAILS when two files share clusters.
fsck_file() { # NAME FILE
  local out rc=0
  PATH=$PATH:/usr/sbin:/sbin
  command -v fsck.vfat >/dev/null || fail "$1: no fsck.vfat here (dosfstools): the check cannot run"
  out=$(fsck.vfat -n -v "$2" 2>&1) || rc=$?
  if grep -Eiq 'share clusters|cross-linked' <<<"$out"; then
    grep -Ei -B3 -A3 'share clusters|cross-linked' <<<"$out" || true
    fail "$1: fsck.vfat: files share clusters (two names for the same data)"
  fi
  ok "$1: no two files share clusters (fsck.vfat -n -v exit $rc; $(grep -Eic 'lost|free cluster' <<<"$out" || true) lines about lost or free clusters)"
}
# "nothing", "temp only", "empty final", "complete final" or "both names", from lines "SIZE NAME" on stdin.
classify() {
  local t=0 f=0 fs=-1 s n
  while read -r s n; do
    case $n in
      .stage-torngat_$W*.tmp) t=1 ;;
      torngat_$W*.efi) f=1; fs=$s ;;
    esac
  done
  if [ $t = 0 ] && [ $f = 0 ]; then echo nothing
  elif [ $f = 0 ]; then echo "temp only"
  elif [ $t = 1 ]; then echo "both names"
  elif [ "$fs" = 0 ]; then echo "empty final"
  else echo "complete final"; fi
}
# The same from a raw copy of the boot partition (mtools), or nothing printed when there are none.
raw_state() { # FILE
  local f n s lines=
  command -v mdir >/dev/null && command -v mcopy >/dev/null || { note "no mtools here: the raw copy is only checked with fsck"; return 0; }
  for f in $(mdir -i "$1" -b -a ::EFI/Linux 2>/dev/null || true); do
    n=${f##*/}
    case $n in . | ..) continue ;; esac
    s=$(mcopy -n -i "$1" "::EFI/Linux/$n" - 2>/dev/null | wc -c) || s=0
    lines="$lines$s $n"$'\n'
  done
  classify <<<"$lines"
}
# Every boot image on the node has the bundle's bytes (the bundle of its version).
images_match() { # WHAT
  local list h n ver want
  list=$(guest "ls /efi/EFI >/dev/null; cd $esp && sha256sum torngat_*.efi") || fail "$1: cannot read the boot images"
  [ -n "$list" ] || fail "$1: no boot image on the node"
  while read -r h n; do
    ver=${n#torngat_}; ver=${ver%.efi}; ver=${ver%%+*}
    if [ ! -d "$BUNDLES/$ver" ]; then note "$1: $n: no bundle of $ver here to compare with"; continue; fi
    want=$(sha256sum "$BUNDLES/$ver"/*.efi | cut -d' ' -f1)
    [ "$h" = "$want" ] || fail "$1: $n is not the bundle's boot image of $ver ($h, not $want)"
    ok "$1: $n is the bundle's boot image"
  done <<<"$list"
}
# The boot partition did not go read-only and the kernel logged no FAT error.
esp_healthy() { # WHAT
  local opts
  opts=$(guest "ls /efi/EFI >/dev/null; findmnt -no OPTIONS /efi") || fail "$1: the boot partition is not mounted"
  ! grep -Eq '(^|,)ro(,|$)' <<<"$opts" || fail "$1: the boot partition is read-only: $opts"
  if guest "dmesg | grep -Ei 'FAT-fs.*error'" >/dev/null 2>&1; then
    fail "$1: the kernel logged a FAT error: $(guest "dmesg | grep -Ei 'FAT-fs.*error' | head -3" | xargs)"
  fi
  ok "$1: the boot partition is mounted ($opts) and dmesg holds no FAT-fs error"
}
# S12_PROBE: with F fillers, one whole `stage` (no cut): are the temporary and the final name where
# filler_counts said (entries of the directory), read back from the device? This checks the model.
probe12() { # F
  local out m t f want_t want_f
  read -r _ want_t want_f <<<"$(awk -v F="$1" '$1 == F' <<<"$PRED")"
  guest "torngatd host-update cancel" >/dev/null 2>&1 || true
  drop_fillers
  make_fillers "$1"
  out=$(stage "$W") || fail "12: probe: stage with $1 fillers: $out"
  m=$(dir_map)
  f=$(awk -v n="torngat_$W+1.efi" '$1 == "G" { nm = $4; for (i = 5; i <= NF; i++) nm = nm " " $i; if (nm == n) print $2 }' <<<"$m")
  t=$(awk '$1 == "L" && $3 == "efi.tmp" { printf "%s ", $2 }' <<<"$m")
  [ "$f" = "$want_f" ] || fail "12: probe, $1 fillers: the final name is at entry '$f', the model said $want_f ($(echo $m | cut -c1-300))"
  [[ " $t" == *" $want_t "* ]] || fail "12: probe, $1 fillers: no deleted long-name entry of the temporary name at entry $want_t (found at: ${t:-none}): $(echo $m | cut -c1-300)"
  ok "12: probe, $1 fillers: the temporary name was at entry $want_t and the final name is at entry $f, as modelled (not the same sector)"
  guest "torngatd host-update cancel" >/dev/null 2>&1 || true
  drop_fillers
}
cut_points=
# One cut: $W staged with the node's own test stop at POINT (rename: right after the boot image's
# rename; fsync1, fsync2: after the first and the second sync after it), the machine cut, the checks.
cut12() { # NAME POINT FILLERS
  local name=$1 pid res old raw state list v out tr
  [ "$(running)" = "$V" ] || { cuts_skipped=$((cuts_skipped + 1)); note "$name: SKIPPED, the node runs $(running), not $V (an earlier cut left it on the new version)"; return 1; }
  out=$(guest "torngatd host-update cancel" 2>&1) ||
    case $out in
      *"another host-update command is running"*) fail "$name: another host-update command holds the node's lock (a stage left stopped by an earlier run?): $out" ;;
      *) note "$name: cancel before the cut: $(echo $out)" ;;
    esac
  drop_fillers
  make_fillers "$3"
  old=$(boot_id)
  pid=$(guest "rm -f /root/stage.out; TORNGAT_TEST_STAGE_STOP=$2 nohup torngatd host-update stage /root/update-$W >/root/stage.out 2>&1 </dev/null & echo \$!")
  [ -n "$pid" ] || fail "$name: stage did not start"
  stage_pid=$pid
  res=$(guest "for i in \$(seq 3000); do grep -q 'stopped for a test after' /root/stage.out 2>/dev/null && { echo stopped; exit 0; }; kill -0 $pid 2>/dev/null || { echo ended; exit 0; }; sleep 0.1; done; echo timeout")
  [ "$res" = stopped ] || fail "$name: the stage did not stop at $2 ($res); its output: $(guest tail -2 /root/stage.out | xargs)"
  # The stop is at the planned place: the stage names the point it stopped at, and waits there.
  res=$(guest "grep -o 'TORNGAT_TEST_STAGE_STOP=[a-z0-9]*' /root/stage.out" | xargs)
  [ "$res" = "TORNGAT_TEST_STAGE_STOP=$2" ] || fail "$name: the stop is not at the planned place: the stage says '$res', not $2"
  guest "kill -0 $pid" || fail "$name: the stage did not wait at its stop: $(guest tail -2 /root/stage.out | xargs)"
  note "$name: stopped at $2 ($(guest "grep -o 'after [^(]*' /root/stage.out" | xargs)); boot partition (page cache): $(guest "ls /efi/EFI >/dev/null; ls -laA --time-style=+ $esp | tail -n +4" | xargs)"
  # The cut. From here the stage is gone with the power (or the cut failed and the machine needs
  # a look): no cleanup kills a pid that a later boot may have given to another process.
  stage_pid=
  if [ -n "${VM_KILL_AND_COPY:-}" ]; then
    out=$(sh -c "$VM_KILL_AND_COPY") || fail "VM_KILL_AND_COPY failed"
    raw=$(tail -n 1 <<<"$out")
    [ -f "$raw" ] || fail "$name: VM_KILL_AND_COPY did not print the path of a copy ('$raw')"
    note "$name: the raw copy of the boot partition, read from the disk before anything booted again: $raw"
    fsck_file "$name, the raw copy before any boot" "$raw"
    state=$(raw_state "$raw")
    [ -z "$state" ] || note "$name: the raw copy before any boot: $state"
    cut_states="$cut_states|raw:$state"
  else
    sh -c "$VM_RESET" || fail "VM_RESET failed"
  fi
  sleep 15
  wait_up 600 "$name"
  [ "$(boot_id)" != "$old" ] || fail "$name: the machine did not restart"
  cuts_hit=$((cuts_hit + 1))
  # After the restart.
  v=$(running)
  list=$(guest "ls /efi/EFI >/dev/null; cd $esp && { stat -c '%s %n' * .[!.]* 2>/dev/null || true; }")
  state=$(classify <<<"$list")
  cut_states="$cut_states|$state"
  note "$name: after the restart the node runs $v; boot partition: $(echo $list); state: $state"
  note "$name: status: $(node_status | tr '\n' '|')"
  tr=$(mktemp -p "$scratch")
  esp_copy "$tr"
  fsck_file "$name, after the restart" "$tr"
  rm -f "$tr"
  if [ "$v" != "$V" ]; then
    check "$name: the node started $W from the cut state (state: $state): the remaining cuts need $V again (restore the start state)"
    esp_healthy "$name"
    cancel_refuses "$name"
    out=$(guest "torngatd host-update stage /root/update-$W" 2>&1) && note "$name: stage said: $out" || note "$name: stage refused: $out"
    drop_fillers
    return 1
  fi
  cancel_cleans "$name"
  out=$(stage "$W") || fail "$name: stage after the cut: $out"
  ok "$name: stage again: $out"
  tr=$(mktemp -p "$scratch")
  esp_copy "$tr"
  fsck_file "$name, after stage again" "$tr"
  rm -f "$tr"
  images_match "$name"
  esp_healthy "$name"
  guest "torngatd host-update cancel" >/dev/null 2>&1 || true
  drop_fillers
}
scenario_12() {
  echo "== 12. a power cut between the boot image's rename and its syncs: never two names sharing data (needs a --dev image, VM_RESET or VM_KILL_AND_COPY)"
  if ! guest "tr ' ' '\n' </proc/cmdline | grep -qxF torngat.test.stage-stop"; then
    check "12: NOT RUN: the node's command line has no torngat.test.stage-stop (a --dev image has it, see the header): this scenario cannot pass without it"
    return 0
  fi
  [ -n "${VM_KILL_AND_COPY:-}" ] || [ -n "${VM_RESET:-}" ] || fail "12: set VM_RESET (or VM_KILL_AND_COPY) to a command that cuts the power of the machine"
  need_running "$V" 12
  settle
  scratch=$(mktemp -d)
  upload "$W"; target "$W"
  cuts_hit=0
  cuts_skipped=0
  cut_states=
  local p fill space need
  # Two whole runs, each cancelled, as the traced runs before them were: the first finds the other slot as
  # it was (it may hold an older version) and leaves it empty, as every cut starts. That the stops come in
  # the order this scenario tests (the rename, then two syncs) is the code's, tested without a machine
  # (crates/agent/src/stage/system.rs, the_test_stops_follow_the_rename_and_each_sync_after_it); each cut
  # checks that the stage stopped at the point it was given.
  for _ in 1 2; do
    guest "torngatd host-update stage /root/update-$W >/root/stage.out 2>&1" ||
      fail "12: the whole stage failed: $(guest cat /root/stage.out | tail -2 | xargs)"
    guest "torngatd host-update cancel" >/dev/null 2>&1 || true
  done
  local points="${S12_POINTS:-rename fsync1 fsync2}" fills= i idx
  filler_counts
  idx=($FILLS)
  for i in ${S12_FILLS:-0 1 2 3}; do
    [ -n "${idx[i]:-}" ] || fail "12: S12_FILLS names $i: only 0 to $((${#idx[@]} - 1)) exist ($FILLS)"
    fills="$fills ${idx[i]}"
  done
  if [ -n "${S12_PROBE:-}" ]; then
    for fill in $fills; do [ "$fill" = 0 ] || probe12 "$fill"; done
    scratch_rm
    return 0
  fi
  need=$(($(stat -c %s "$BUNDLES/$W"/*.efi) / 1048576 * 2 + 32))
  for p in $points; do
    case $p in
      rename | fsync1 | fsync2) ;;
      *) fail "12: S12_POINTS names '$p': rename, fsync1 or fsync2" ;;
    esac
    for fill in $fills; do
      space=$(guest "ls /efi/EFI >/dev/null; df -m --output=avail /efi | tail -1" | xargs)
      [ "$space" -ge "$need" ] || fail "12: only $space MiB are free on the boot partition (a cut can leave a boot image's clusters lost): restore the node's disk and run the rest with S12_POINTS (the points not yet run)"
      cut12 "12.$p.$fill fillers" "$p" "$fill" || break 2
    done
  done
  scratch_rm
  note "12: of the cuts, $cuts_hit were made, $cuts_skipped skipped; states seen after the restart (raw: before any boot): ${cut_states#|}"
}
scratch_rm() { [ -z "$scratch" ] || rm -rf "$scratch"; scratch=; }

# --- instances and the platform (scenarios 13 and 14) --------------------------------------------
# The merged platform extension's version.
platform() { guest "sed -n 's/^SYSEXT_VERSION_ID=//p' /usr/lib/extension-release.d/extension-release.torngat-platform"; }
next_of() { case $1 in "$R") echo "$V" ;; "$V") echo "$W" ;; *) return 1 ;; esac; } # VERSION
instance_uid() { "$cli" instance get "$instance" | jq -r '.metadata.uid // empty'; }
# The instance's hypervisor: "PID START NAME" of its unit's main process (START: when it started, in
# clock ticks since the boot: a PID used again is another START), or nothing while it has none.
hypervisor() { # UID
  guest "p=\$(systemctl show -p MainPID --value torngat-vm-$1.service) && [ \"\$p\" -gt 0 ] &&
    echo \$p \$(cut -d')' -f2- /proc/\$p/stat | awk '{print \$20}') \$(cat /proc/\$p/comm)" 2>/dev/null || true
}
cpu_ticks() { guest "cut -d')' -f2- /proc/$1/stat | awk '{print \$12 + \$13}'"; } # PID: user and system time
daemon_run() { guest "systemctl show -p InvocationID --value torngatd.service"; } # this run of torngatd
# The node's identity files, as checksums (never shown: compared only).
identity_sums() { guest "cd /var/lib/torngat && find node.json identity -type f | LC_ALL=C sort | xargs sha256sum"; }
key_slots() { guest "systemd-cryptenroll \$(cryptsetup status root | sed -n 's/^ *device: *//p')"; }
# The volumes attached to the instance UID, "NAME VOLUME-UID" per line, and the node's storage pools.
instance_volumes() {
  "$cli" -o json volume list | jq -r --arg u "$1" '.[] | select(.status.attached_to == $u) | "\(.metadata.name) \(.metadata.uid)"'
}
node_pools() { "$cli" -o json pool list | jq -r --arg n "$NODE_NAME" '.[] | select(.spec.node == $n) | .metadata.name'; }
# Each volume of VOLS ("NAME UID" lines) attached to the instance UID, open, and held by the PID.
volumes_attached() { # VOLS UID PID WHAT
  local name vuid v
  while read -r name vuid; do
    v=$("$cli" -o json placement volumes | jq -r --arg u "$vuid" '.[] | select(.uid == $u) | "\(.attached_to) \(.open)"') || fail "$4: volume $name: cannot read it"
    [ "$v" = "$2 true" ] || fail "$4: volume $name is not attached to the instance and open: $v"
    guest "d=\$(readlink -e /dev/mapper/torngat-vol-$vuid) && ls -l /proc/$3/fd | grep -qF \" -> \$d\"" ||
      fail "$4: volume $name: its device is not open in the instance's hypervisor ($3)"
    ok "$4: volume $name is attached and open, its device held by the hypervisor"
  done <<<"$1"
}

scenario_13() {
  echo "== 13. a platform extension update with a running instance: it keeps its hypervisor process, torngatd restarts; an older extension is refused"
  if [ -z "$instance" ] || [ -z "${EXTENSIONS:-}" ]; then
    check "13: NOT RUN: needs INSTANCE (an instance running on the node) and EXTENSIONS (see the header)"
    return 0
  fi
  local cur next uid before after d ticks out sum marker m v n
  cur=$(platform) || fail "13: cannot read the merged platform version"
  next=$(next_of "$cur") || fail "13 needs the merged platform extension to be $R or $V (it is '$cur')"
  for v in "$cur" "$next"; do
    [ -f "$EXTENSIONS/torngat-platform_$v.raw" ] || fail "13: no $EXTENSIONS/torngat-platform_$v.raw"
  done
  instance_phase running
  uid=$(instance_uid)
  [ -n "$uid" ] || fail "13: no uid for the instance $instance"
  guest "rm -rf /root/ext-lab && install -d -m 700 /root/ext-lab"
  scp -q -i "$SSH_KEY" -P "$port" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
    "$EXTENSIONS/torngat-platform_$cur.raw" "$EXTENSIONS/torngat-platform_$next.raw" "root@$NODE:/root/ext-lab/"
  for v in "$cur" "$next"; do
    [ "$(guest "sha256sum </root/ext-lab/torngat-platform_$v.raw")" = "$(sha256sum <"$EXTENSIONS/torngat-platform_$v.raw")" ] ||
      fail "13: the upload of the extension $v differs"
  done
  before=$(hypervisor "$uid")
  [ -n "$before" ] || fail "13: the instance $instance has no hypervisor process on the node"
  note "13: the instance's hypervisor before: $before"
  d=$(daemon_run)
  marker=$(guest "stat -c %i /run/torngat/ready 2>/dev/null || true")
  out=$(guest "torngat-install-extension /root/ext-lab/torngat-platform_$next.raw" 2>&1) || fail "13: installing $next: $out"
  [[ $out == *"(version $next)"* ]] || fail "13: the install does not say version $next: $out"
  ok "13: $out"
  [ "$(platform)" = "$next" ] || fail "13: the merged platform is $(platform), not $next"
  n=0
  until [ "$(daemon_run)" != "$d" ] && guest "systemctl is-active -q torngatd"; do
    n=$((n + 1)); [ "$n" -lt 30 ] || fail "13: torngatd was not restarted, or is not active"; sleep 2
  done
  ok "13: torngatd restarted (another run) and is active"
  # The new daemon has compared with its controller (its marker, a new file) and had time to act on
  # the instance.
  n=0
  until m=$(guest "stat -c %i /run/torngat/ready 2>/dev/null") && [ "$m" != "$marker" ]; do
    n=$((n + 1)); [ "$n" -lt 120 ] || fail "13: no /run/torngat/ready after 10 minutes"; sleep 5
  done
  sleep 30
  after=$(hypervisor "$uid")
  [ "$after" = "$before" ] || fail "13: the instance's hypervisor changed: '$before', now '$after'"
  ok "13: the instance keeps its hypervisor process ($after) after the update and the new daemon's comparison"
  ticks=$(cpu_ticks "${after%% *}")
  sleep 5
  if [ "$(cpu_ticks "${after%% *}")" -gt "$ticks" ]; then
    ok "13: the hypervisor process keeps running (its CPU time grows)"
  else
    check "13: the hypervisor's CPU time did not grow in 5 s (an idle guest, or a paused one?)"
  fi
  instance_phase running
  ok "13: the controller shows the instance running"
  n=0
  until [ "$("$cli" node get "$NODE_NAME" | jq -r '.status.host.platform_version // empty')" = "$next" ]; do
    n=$((n + 1)); [ "$n" -lt 30 ] || fail "13: the controller does not show the platform $next"; sleep 10
  done
  ok "13: the controller shows the platform $next"
  # The extension before it, now older: refused, nothing changes.
  d=$(daemon_run)
  sum=$(guest "sha256sum </var/lib/extensions/torngat-platform.raw")
  if out=$(guest "torngat-install-extension /root/ext-lab/torngat-platform_$cur.raw" 2>&1); then
    fail "13: the older extension $cur was installed: $out"
  fi
  [[ $out == *"version $cur is older than the merged platform extension's, $next"* ]] || fail "13: refused for another reason: $out"
  [ "$(platform)" = "$next" ] && [ "$(guest "sha256sum </var/lib/extensions/torngat-platform.raw")" = "$sum" ] ||
    fail "13: after the refusal the merged platform is $(platform), or the installed file changed"
  [ "$(daemon_run)" = "$d" ] && [ "$(hypervisor "$uid")" = "$before" ] ||
    fail "13: the refusal restarted torngatd or the instance"
  ok "13: the older extension $cur is refused; $next stays installed and merged, torngatd and the instance untouched"
  guest "rm -rf /root/ext-lab"
}

scenario_14() {
  echo "== 14. an OS update through the reboot path with a running instance: stopped cleanly, started again; identity, TPM, volumes kept"
  if [ -z "$instance" ]; then
    check "14: NOT RUN: needs INSTANCE (an instance running on the node)"
    return 0
  fi
  local run next uid before after ids slots vols pools old j a b
  run=$(running)
  next=$(next_of "$run") || fail "14 needs the node on $R or $V (it runs $run)"
  settle
  instance_phase running
  uid=$(instance_uid)
  [ -n "$uid" ] || fail "14: no uid for the instance $instance"
  before=$(hypervisor "$uid")
  [ -n "$before" ] || fail "14: the instance $instance has no hypervisor process on the node"
  ids=$(identity_sums) || fail "14: cannot read the identity files"
  [ -n "$ids" ] || fail "14: no identity files"
  slots=$(key_slots) || fail "14: cannot list the root's key slots"
  pools=$(node_pools) || fail "14: cannot list the storage pools"
  vols=$(instance_volumes "$uid") || fail "14: cannot list the volumes"
  if [ -n "$pools" ] && [ -n "$vols" ]; then volumes_attached "$vols" "$uid" "${before%% *}" "14: before"; fi
  upload "$next"
  target "$next"
  out=$(stage "$next") || fail "14: stage $next: $out"
  ok "14: stage: $(tail -1 <<<"$out")"
  expect_last "staged $next -" "14: staged" 120
  # The administrator's restart, with the instance running: nothing else stops it.
  old=$(boot_id)
  guest systemctl reboot >/dev/null 2>&1 || true
  sleep 10
  wait_boot_of "$old" "$next" "14: the trial"
  [ "$(guest cat /run/torngat/root-unlock)" = tpm ] || fail "14: the root was not unlocked by the TPM: $(guest cat /run/torngat/root-unlock)"
  ok "14: booted $next, the TPM unlocked the root (no recovery key)"
  [ "$(key_slots)" = "$slots" ] || fail "14: the root's key slots changed"
  ok "14: the root's key slots are unchanged ($(awk 'NR > 1 { print $2 }' <<<"$slots" | xargs))"
  [ "$(identity_sums)" = "$ids" ] || fail "14: the node's identity files changed"
  ok "14: the node's identity files are unchanged ($(wc -l <<<"$ids") files, by their checksums)"
  # How the instance stopped, from the journal of the boot before: torngatd stopped first, then the
  # guests asked to shut down (torngat-guests.service), and the hypervisor ending by itself.
  if j=$(guest "journalctl -b -1 -o cat -u torngatd.service -u torngat-guests.service -u torngat-vm-$uid.service") && [ -n "$j" ]; then
    a=$(grep -n -m1 '^Stopped torngatd.service' <<<"$j" | cut -d: -f1 || true)
    b=$(grep -n -m1 '^Stopping torngat-guests.service' <<<"$j" | cut -d: -f1 || true)
    [ -n "$a" ] && [ -n "$b" ] && [ "$a" -lt "$b" ] ||
      fail "14: the previous boot's journal does not show torngatd stopped before torngat-guests.service: $(grep -e '^Stopp' <<<"$j" | xargs)"
    ! grep -qe 'did not shut down in time' -e 'systemd stops it' -e 'cannot ask its guest' -e 'its guest is paused' <<<"$j" ||
      fail "14: the guest was not shut down by itself: $(grep -e 'instance ' <<<"$j" | xargs)"
    grep -qx "torngat-vm-$uid.service: Deactivated successfully." <<<"$j" &&
      ! grep -qe "torngat-vm-$uid.service: Main process exited, code=killed" -e "torngat-vm-$uid.service: Failed" <<<"$j" ||
      fail "14: the hypervisor did not end by itself: $(grep -F "torngat-vm-$uid.service:" <<<"$j" | xargs)"
    ok "14: at the shutdown torngatd stopped first, then the guest was asked to shut down and its hypervisor ended by itself"
  else
    check "14: NOT RUN: the journal of the previous boot is not kept: how the instance stopped is not checked"
  fi
  instance_phase running
  after=$(hypervisor "$uid")
  [ -n "$after" ] && [ "$after" != "$before" ] || fail "14: the instance's hypervisor after the boot: '$after'"
  ok "14: the instance runs again after the boot, as its desired state says (hypervisor $after)"
  n=0
  until load_entries; [[ $ENTRIES != *"torngat_$next+"* ]]; do
    n=$((n + 1)); [ "$n" -lt 180 ] || fail "14: $next is still counted: $(echo $ENTRIES)"; sleep 5
  done
  expect_last "confirmed $next -" "14: kept" 300
  if [ -z "$pools" ]; then
    check "14: NOT RUN: the node has no storage pool: an instance volume across the update is not checked"
  elif [ -z "$vols" ]; then
    check "14: NOT RUN: the instance has no volume: an instance volume across the update is not checked"
  else
    volumes_attached "$vols" "$uid" "${after%% *}" "14: after"
  fi
  [ "$(identity_sums)" = "$ids" ] || fail "14: the node's identity files changed once $next was kept"
  ok "14: the node's identity files are still unchanged once $next was kept"
}

all="2 8 10 13 1 11 3 4 6 7 9 12 5 14"
case ${1:-all} in
  list)
    cat <<EOF
1  a trial that succeeds (needs R running, from slot A)
2  a failed trial, stage again, another version over the failed one (R running)
3  from slot B: B to A, exclusive open, the labels (V running from B)
4  sfdisk on the disk in use, the partition table's two copies, by-partuuid (V from B)
5  power cuts during stage (V from B; needs VM_RESET); 5a, 5b, 5d, 5c are its parts, each from a fresh
   state: a cut leaves lost clusters on the boot partition, which would shadow the next one
6  GetHostTarget from the command while the daemon runs (V)
7  veritysetup verify catches a flipped byte (V)
8  never marked good: stage refuses (R running)
9  a bundle signed with other keys (V)
10 the marker gate without a controller: the trial is not marked good (R running; needs a node whose
   controller is another machine)
11 the second update of a node as installed: no file names R, every boot image's usrhash matches its
   slot's PARTUUIDs and labels, cancel leaves V's entry (R running from slot A, or V after scenario 1)
12 a power cut between the boot image's rename and its two syncs, at four directory fillings: never two
   names sharing data (V from B; needs a --dev image and VM_RESET or VM_KILL_AND_COPY)
13 a platform extension update with a running instance: it keeps its hypervisor process, torngatd
   restarts; an older extension is refused (the merged extension R or V; needs INSTANCE, EXTENSIONS)
14 an OS update through the reboot path with a running instance: the shutdown stops it cleanly, the
   boot starts it again; identity files, TPM unlock, key slots and its volumes kept (R or V running;
   needs INSTANCE)
EOF
    exit 0 ;;
  all) set -- $all ;;
esac

# --- the run: nothing above reaches the node ------------------------------------------------------
: "${NODE:?set NODE to the address of the test machine}"
: "${SSH_KEY:?set SSH_KEY to the private key of the machine's root user}"
: "${NODE_NAME:?set NODE_NAME to the node's name in the cluster}"
: "${BUNDLES:?set BUNDLES to the directory with the bundles}"
cat <<EOF
This script reboots $NODE_NAME ($NODE), changes its boot menu and, in scenario 3, RELABELS THE
PARTITIONS OF THE RUNNING SYSTEM (put back at the end, also when a check fails); scenario 10 blocks its
controller with a firewall rule. It is for a test machine only.
EOF
[ "${I_KNOW_THIS_NODE_IS_A_TEST_MACHINE:-}" = "$NODE_NAME" ] ||
  fail "set I_KNOW_THIS_NODE_IS_A_TEST_MACHINE=$NODE_NAME to say that $NODE is a machine that may be damaged"
# Before anything is changed on the node: it must call itself NODE_NAME (read from its own
# /var/lib/torngat/node.json over ssh), so that a NODE address that belongs to another machine is refused.
node_says=$(guest "cat /var/lib/torngat/node.json" | jq -r '.name // empty') || fail "cannot read the node's name from /var/lib/torngat/node.json on $NODE: refusing to touch it"
[ "$node_says" = "$NODE_NAME" ] ||
  fail "the machine at $NODE calls itself '$node_says' in /var/lib/torngat/node.json, not NODE_NAME '$NODE_NAME': refusing to touch it"
valid_version() { [[ $1 =~ ^[0-9]{4}\.[1-9][0-9]{0,2}\.(0|[1-9][0-9]{0,3})$ ]]; }
[ -n "$R" ] && [ -n "$V" ] && [ -n "$W" ] && [ -z "$extra" ] || fail "VERSIONS must be exactly three versions: R V W"
for v in "$R" "$V" "$W"; do
  valid_version "$v" || fail "VERSIONS: '$v' is not a release version (year.release.revision, as in 2026.1.0)"
done
trap cleanup EXIT

# What the scripts below assume of the node and its boot menu, checked once.
startup() {
  guest true || fail "cannot reach the node $NODE"
  # The boot partition mounts on first use: touch it before asking what it is.
  DISK=$(guest 'ls /efi/EFI >/dev/null && lsblk -no PKNAME "$(findmnt -no SOURCE -t vfat /efi)"') || fail "cannot tell the node's disk"
  case $DISK in
    "" | */* | *[[:space:]]*) fail "the node's disk is '$DISK': not a device name" ;;
  esac
  DISK=/dev/$DISK
  ok "the node's disk is $DISK"
  load_entries
  echo "NOTE: the boot menu as the loader lists it (file default=bool):"
  sed 's/^/NOTE:   /' <<<"$ENTRIES"
  # Every boot image has the name an update gives it, torngat_VERSION[+TRIES[-DONE]].efi, the image's
  # own included (image/build.sh renames it): the running version's must be there, and no file of
  # the old form (torngat-KERNEL-USRHASH.efi), which `stage` and `cancel` do not read.
  local run list
  run=$(running) || fail "cannot read the node's version"
  [ -n "$run" ] || fail "the node's version is empty"
  list=$(files) || fail "cannot list $esp on the node"
  ! grep -q '^torngat-' <<<"$list" || fail "a boot image is named like the image build's old name: $(echo $list)"
  grep -qE "^torngat_${run//./\\.}(\+[0-9]+(-[0-9]+)?)?\.efi\$" <<<"$list" ||
    fail "the boot image of the running version $run is not named torngat_$run.efi (or with its counter) on the node: $(echo $list)"
  ok "the running version's boot image is named as an update names it"
}
startup
for s in "$@"; do
  declare -F "scenario_$s" >/dev/null || fail "no scenario $s (list shows them)"
  "scenario_$s"
done
echo "done: $*"
