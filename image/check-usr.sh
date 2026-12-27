#!/usr/bin/env bash
# Checks the /usr of a built image, extracted in DIR, and the UKI's initrd, extracted in INITRD (build.sh
# runs it once the image is built; it extracts only the initrd's system.conf.d, sysctl.d, watchdog drivers,
# and systemd-sysctl's unit and program).
#
#   image/check-usr.sh dev|release DIR INITRD
#
# - The runtime watchdog is set (lib/systemd/system.conf.d/80-torngat.conf), in /usr and in the
#   initrd, and the initrd has the drivers of the usual watchdogs: a hung initrd resets the machine.
# - Yama's ptrace scope 3 (lib/sysctl.d/99-torngat-hardening.conf), the same file in /usr and in
#   the initrd, the only line setting the scope in either; the initrd has systemd-sysctl; the
#   kernel's debug and tracing mounts are masked in /usr (#144 step 1).
# - AppArmor (#144 step 1, S1-9b): Debian's apparmor.service is a mask in /usr and in the root's
#   template; libapparmor and apparmor_parser are there; torngat-apparmor.service,
#   torngat-apparmor-root.service, their scripts and the parser's configuration are there, with no
#   Condition or Assert line; the agent's profile (lib/torngat/apparmor.d/torngat-agent) is not. The
#   loader is wanted by multi-user.target. Neither unit has a drop-in (under lib/systemd/system or the
#   root's template), but a --dev image's loader exactly the test switch's (build.sh), with its two
#   lines.
# - No systemd-boot-update.service, systemd-sysupdate.timer or systemd-sysupdate-reboot.timer, under
#   any path, except as a mask (a link to /dev/null: the root's template in /usr has the masks).
# - The TPM's device is tss:tss 0660 (Debian's tpm-udev rule, lib/udev/rules.d/60-tpm-udev.rules) and
#   group tss is in the root's template (lib/torngat/root/etc/group): torngatd.service opens the TPM
#   only through that group and does not start without it (#144 step 1, S1-8).
# - systemd-sysusers.service runs at every boot (its one drop-in takes its conditions away) and is
#   wanted by sysinit.target, with nothing of its name in the root's template: it adds the users a
#   new image brings to the /etc that a node keeps (#571).
# - The switch that makes the boot check fail (torngat.test.boot-check=, see build.sh) and the AppArmor
#   test switch (torngat.test.apparmor=, with the probe profile torngat-agent-probe) are in a --dev
#   image, and in no file at all of a release image's /usr (nor a file of that name).
# Tested by scripts/test-image-keys.sh (the "usr check, ..." cases).
set -euo pipefail
die() { echo "check-usr.sh: $*" >&2; exit 1; }
[ $# = 3 ] && [[ $1 == dev || $1 == release ]] || die "usage: check-usr.sh dev|release DIR INITRD"
mode=$1 dir=$2 initrd=$3
[ -d "$dir/lib/systemd" ] || die "$dir is not an extracted /usr"
watchdog() { grep -qx 'RuntimeWatchdogSec=[1-9][0-9]*[a-z]*' "$1/lib/systemd/system.conf.d/80-torngat.conf"; }
watchdog "$dir" || die "no runtime watchdog in /usr/lib/systemd/system.conf.d/80-torngat.conf"
watchdog "$initrd/usr" || die "no runtime watchdog in the initrd's /usr/lib/systemd/system.conf.d/80-torngat.conf"
# The node's hardening (#144 step 1): Yama's ptrace scope 3, the same file in /usr and in the
# initrd, so that it is set before the root is mounted (and cannot be lowered after).
hardening=lib/sysctl.d/99-torngat-hardening.conf
grep -qx 'kernel.yama.ptrace_scope = 3' "$dir/$hardening" ||
  die "no kernel.yama.ptrace_scope = 3 in /usr/$hardening"
cmp -s "$dir/$hardening" "$initrd/usr/$hardening" ||
  die "the initrd's /usr/$hardening is missing or not the same as /usr's"
# That line is the only one setting the scope, in /usr and in the initrd: no other file (or second
# line) sets it, to a lower value or at all (sysctl.d also takes "/" for "." and a leading "-").
for t in "$dir" "$initrd/usr"; do
  # Each file on its own (grep -h, not cat): a file without a final newline cannot join its last
  # line to the next file's first and hide it.
  n=$(grep -hE '^[[:space:]]*-?kernel[./]yama[./]ptrace_scope[[:space:]]*=' "$t"/lib/sysctl.d/* 2>/dev/null | wc -l) || true
  [ "$n" = 1 ] || die "${t#"$dir"}/lib/sysctl.d sets kernel.yama.ptrace_scope $n times, not once"
done
# The initrd runs systemd-sysctl (its unit and its program are there), so that the file above is
# applied before the root is mounted.
for f in lib/systemd/system/systemd-sysctl.service lib/systemd/systemd-sysctl; do
  [ -f "$initrd/usr/$f" ] && [ -s "$initrd/usr/$f" ] || die "no /usr/$f in the initrd"
done
# The kernel's debug and tracing file systems are never mounted: their units are masks.
for m in sys-kernel-debug.mount sys-kernel-tracing.mount; do
  [ "$(readlink "$dir/lib/systemd/system/$m")" = /dev/null ] || die "$m in /usr is not a mask (a link to /dev/null)"
done
# AppArmor (#144 step 1, S1-9b): Debian's apparmor.service, which would load /etc/apparmor.d from the
# writable root, is a mask in /usr and in the root's template. The library (without it systemd
# ignores AppArmorProfile= and the agent would run unconfined, with no error) and the parser are
# there, found by name. The units that write the root device's rule and load the agent's profiles,
# and their scripts, are there, never skipped by a condition (a skipped unit satisfies Requires=). The
# agent's profiles come with the platform extension, never with the base.
for m in lib/systemd/system lib/torngat/root/etc/systemd/system; do
  [ "$(readlink "$dir/$m/apparmor.service")" = /dev/null ] || die "apparmor.service in /usr/$m is not a mask (a link to /dev/null)"
done
for f in 'libapparmor.so.1*' apparmor_parser; do
  [ -n "$(find "$dir" -name "$f" -type f -size +0 -print -quit)" ] || die "no $f in /usr"
done
for f in systemd/system/torngat-apparmor.service systemd/system/torngat-apparmor-root.service \
  torngat/apparmor-load torngat/apparmor-root torngat/apparmor-parser.conf; do
  [ -f "$dir/lib/$f" ] || die "no /usr/lib/$f"
done
for u in torngat-apparmor.service torngat-apparmor-root.service; do
  ! grep -qE '^[[:space:]]*(Condition|Assert)' "$dir/lib/systemd/system/$u" || die "$u has a Condition or Assert line"
done
# systemd loads it by itself for SocketBindDeny= of torngat-web.service (#558) and goes on without that
# setting when it is not there, or when it was built without BPF.
[ -n "$(find "$dir" -name 'libbpf.so.1*' -type f -size +0 -print -quit)" ] || die "no libbpf.so.1 in /usr"
find "$dir" -name 'libsystemd-shared-*.so' -type f -exec grep -qF '+BPF_FRAMEWORK' {} + ||
  die "systemd in /usr is built without BPF_FRAMEWORK"
[ ! -e "$dir/lib/torngat/apparmor.d/torngat-agent" ] && [ ! -L "$dir/lib/torngat/apparmor.d/torngat-agent" ] ||
  die "the agent's AppArmor profile is in the base's /usr (it belongs to the platform extension)"
# The loader runs on every node (the agent's unit Requires= it), and nothing changes either unit on
# the side: no drop-in, where the system manager reads them from /usr and from the root's template,
# but the dev switch's (build.sh --dev): ExecStartPost= and ExecReload= of apparmor-dev, nothing else.
[ "$(readlink "$dir/lib/systemd/system/multi-user.target.wants/torngat-apparmor.service")" = ../torngat-apparmor.service ] ||
  die "torngat-apparmor.service is not wanted by multi-user.target (lib/systemd/system/multi-user.target.wants)"
aa_switch='ExecStartPost=/usr/lib/torngat/apparmor-dev
ExecReload=/usr/lib/torngat/apparmor-dev'
for m in lib/systemd/system lib/torngat/root/etc/systemd/system; do
  for u in torngat-apparmor.service torngat-apparmor-root.service; do
    d=$dir/$m/$u.d
    if [ "$mode:$m/$u" = dev:lib/systemd/system/torngat-apparmor.service ]; then
      [ "$(ls -A "$d" 2>/dev/null)" = 50-dev-test.conf ] && [ -f "$d/50-dev-test.conf" ] ||
        die "/usr/$m/$u.d does not hold exactly the dev switch's 50-dev-test.conf"
      [ "$(grep -vE '^[[:space:]]*(#.*)?$|^\[Service\]$' "$d/50-dev-test.conf")" = "$aa_switch" ] ||
        die "/usr/$m/$u.d/50-dev-test.conf holds more or less than the dev switch's two lines"
    else
      [ ! -e "$d" ] && [ ! -L "$d" ] || die "$u has a drop-in in /usr/$m ($u.d)"
    fi
  done
done
# The TPM: torngatd.service is root without CAP_DAC_OVERRIDE and opens /dev/tpmrm0 through group tss
# (SupplementaryGroups=tss). The rule that makes the device tss:tss 0660, and the group in the root's
# template, from which a node's /etc is made: a unit whose group does not resolve does not start.
# A tripwire on one file's text and one group line, not proof of the device's mode on a node:
# image/test/hardening.sh scenario tpm is the real check.
grep -qE '^KERNEL=="tpmrm\[0-9\]\*".*MODE="0660".*GROUP="tss"' "$dir/lib/udev/rules.d/60-tpm-udev.rules" 2>/dev/null ||
  die "no rule making /dev/tpmrm0 0660 of group tss in /usr/lib/udev/rules.d/60-tpm-udev.rules"
grep -q '^tss:' "$dir/lib/torngat/root/etc/group" 2>/dev/null ||
  die "no group tss in the root's template (/usr/lib/torngat/root/etc/group)"
# The users a new image brings (sysusers.d): added at every boot, whatever the time of /usr.
[ -L "$dir/lib/systemd/system/sysinit.target.wants/systemd-sysusers.service" ] ||
  die "systemd-sysusers.service is not wanted by sysinit.target"
d=$dir/lib/systemd/system/systemd-sysusers.service.d
[ "$(ls -A "$d" 2>/dev/null)" = 10-torngat.conf ] &&
  [ "$(grep -vE '^[[:space:]]*(#.*)?$' "$d/10-torngat.conf")" = $'[Unit]\nConditionNeedsUpdate=' ] ||
  die "systemd-sysusers.service does not run at every boot (its drop-in 10-torngat.conf, alone)"
u=lib/torngat/root/etc/systemd/system/systemd-sysusers.service # there it would go before /usr's
[ ! -e "$dir/$u" ] && [ ! -L "$dir/$u" ] && [ ! -e "$dir/$u.d" ] && [ ! -L "$dir/$u.d" ] ||
  die "a mask, a unit or a drop-in of systemd-sysusers.service in the root's template (/usr/$u)"
# Intel's and AMD's chipset watchdogs, the ACPI one of many servers, and QEMU's.
# Not empty: a stand-in left by an archive entry without data is not a driver.
for m in iTCO_wdt sp5100_tco wdat_wdt i6300esb; do
  [ -n "$(find "$initrd/usr/lib/modules" -path "*/kernel/drivers/watchdog/$m.ko*" -type f -size +0 -print -quit 2>/dev/null)" ] ||
    die "no $m watchdog driver in the initrd"
done
# Nothing updates the boot loader or installs into the empty /usr slot by itself: these units are
# removed (mkosi.conf RemoveFiles=).
for u in systemd-boot-update.service systemd-sysupdate.timer systemd-sysupdate-reboot.timer; do
  found=$(find "$dir" -name "$u" ! -lname /dev/null -print -quit) || die "cannot search $dir"
  [ -z "$found" ] || die "$u is in /usr: ${found#"$dir"}"
done
# The test switches: in a --dev image, in no file of a release image. Every file, whatever its name or
# kind (links are not followed); 0 found, 1 not found, else an error.
switch() { # STRING NAME
  local found=0
  grep -rqaF -- "$1" "$dir" || found=$?
  case $mode:$found in
    dev:0 | release:1) ;;
    dev:1) die "$2 is missing from a --dev image" ;;
    release:0) die "$2 is in a release image: $(grep -rlaF -- "$1" "$dir" | head -3 | xargs)" ;;
    *) die "cannot search $dir" ;;
  esac
}
switch torngat.test.boot-check= "the boot check's test switch"
switch torngat.test.apparmor= "the AppArmor test switch"
# The probe profile (build.sh --dev) and the script that loads it, where the dev switch's drop-in
# runs them; no file of that name in a release image.
probe=$(find "$dir" -name torngat-agent-probe -print -quit) || die "cannot search $dir"
if [ "$mode" = dev ]; then
  [ -f "$dir/lib/torngat/apparmor-dev.d/torngat-agent-probe" ] && [ -s "$dir/lib/torngat/apparmor-dev.d/torngat-agent-probe" ] ||
    die "no probe profile (/usr/lib/torngat/apparmor-dev.d/torngat-agent-probe) in a --dev image"
  [ -f "$dir/lib/torngat/apparmor-dev" ] || die "no /usr/lib/torngat/apparmor-dev in a --dev image"
else
  [ -z "$probe" ] || die "the probe profile is in a release image: ${probe#"$dir"}"
fi
echo "check-usr.sh: /usr and the initrd are good for a $mode image"
