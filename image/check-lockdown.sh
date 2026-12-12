#!/usr/bin/env bash
# Checks that a UKI's signed command line puts the kernel in lockdown, confidentiality mode, and
# leaves the LSMs alone (build.sh runs it on each UKI it built, after check-cmdline.sh, which checks
# the line's form).
#
#   image/check-lockdown.sh NAME <CMDLINE   (the UKI's .cmdline section as it is)
#
# Exactly one lockdown= word, and it is lockdown=confidentiality (#144 step 1): root cannot read the
# kernel's memory (/dev/mem, /proc/kcore, kprobes, BPF reading it), nor load an unsigned module, so
# the agent (root without CAP_SYS_PTRACE) has no way around Yama to the controller program's memory
# through the kernel (its way through the system manager is SECURITY-NOTES N10's stated limit).
# The kernel reads lockdown= alone (not rd.lockdown=, which nothing reads) and never lowers a mode
# once set; a second word is refused all the same, so that the line says one thing. Both dev and
# release images (Q13 a). Not in check-cmdline.sh: that one has a Rust copy the node applies to an
# update's UKI, and the signed update test vectors have no lockdown= (an owner decision, see #144).
# Also no apparmor=, security= or lsm= word, and no apparmor. option (the module's parameters:
# apparmor.enabled=0, apparmor.mode=complain; S1-9a, #144), with or without a value: the line must
# not turn AppArmor off or make it log only (systemd ignores AppArmorProfile= when it is off, so the
# agent would run unconfined with no error) or change the set or order of the LSMs (lsm= can drop
# yama, landlock or apparmor); the image's kernel default stays. The node's own update check
# (crates/hostupdate) does not refuse them either, as for lockdown= (Q65 a); extending that gap to
# these words is for the owner's approval in the PR (SECURITY-NOTES).
# Also no bootconfig word (it can load kernel parameters from the initrd, outside the line), and no
# initcall_blacklist= with an entry that starts with apparmor or aa_, or is exactly securityfs_init (it
# would skip AppArmor's set-up or the securityfs its profiles load through). Not every AppArmor
# initcall is named (init_profile_hash, harmless, passes); other initcall_blacklist= uses (device
# passthrough) stay allowed (Q156 b).
# A word -- (after which the kernel reads no option, so a lockdown= there would not count) is
# refused by check-cmdline.sh, which build.sh runs first; not checked again here.
# NAME is only for the messages. Tested by scripts/test-image-keys.sh (the "lockdown, ..." cases).
set -euo pipefail
die() { echo "check-lockdown.sh: $*" >&2; exit 1; }
[ $# = 1 ] || die "usage: check-lockdown.sh NAME <CMDLINE"
name=$1
cmdline=$(tr -d '\0')
read -r -a words <<<"$cmdline"
found=()
for w in "${words[@]}"; do
  # As the kernel reads a parameter's name: - and _ are the same.
  n=${w//-/_}
  [[ $n != lockdown=* && $n != lockdown ]] || found+=("$w")
  case $n in
  apparmor | apparmor=* | apparmor.* | security | security=* | lsm | lsm=*)
    die "the command line of $name must have no apparmor, apparmor= or apparmor. option, security or lsm word (it has: $w)"
    ;;
  bootconfig | bootconfig=*)
    die "the command line of $name must have no bootconfig word (it has: $w)"
    ;;
  initcall_blacklist=*)
    # Only an entry apparmor*, aa_* or securityfs_init; other uses stay allowed.
    IFS=, read -r -a entries <<<"${w#*=}"
    for e in "${entries[@]}"; do
      [[ $e != apparmor* && $e != aa_* && $e != securityfs_init ]] ||
        die "the command line of $name must not blacklist AppArmor's or securityfs' initcalls (it has: $w)"
    done
    ;;
  esac
done
[ "${#found[@]}" = 1 ] && [ "${found[0]}" = lockdown=confidentiality ] ||
  die "the command line of $name must have lockdown=confidentiality once and no other lockdown option (it has: ${found[*]:-none})"
