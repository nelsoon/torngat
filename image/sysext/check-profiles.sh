#!/usr/bin/env bash
# Checks that the node agent's AppArmor profiles in DIR (the extension's usr/lib/torngat/apparmor.d)
# parse and compile as the base image's loader compiles them (#144 step 1, S1-9b, owner's decision
# Q145 a): the loader's first step (apparmor-load, its flags read from its own text), with DIR as
# --base and a stand-in for the root device's rule the base image writes at boot. Loads nothing; needs
# apparmor_parser, not root. sysext/build.sh runs it before it builds the extension;
# scripts/test-image-keys.sh runs it on the tree (the "profile, ..." cases).
#
#   image/sysext/check-profiles.sh DIR
#
# The root device's rule is included by its absolute path, as a plain include in every place that
# names it: a copy of DIR has that path pointed at the stand-in, nothing else changes. The parser runs
# from / as the loader's unit does, so that a quoted relative include fails here as it does there.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
die() { echo "check-profiles.sh: $*" >&2; exit 1; }
[ $# = 1 ] && [ -f "$1/torngat-agent" ] || die "usage: check-profiles.sh DIR (DIR/torngat-agent the profile file)"
dir=$(realpath "$1")
command -v apparmor_parser >/dev/null || die "no apparmor_parser (Debian's and Ubuntu's apparmor package)"
rule=/run/torngat-apparmor/root-device
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp -a "$dir" "$tmp/apparmor.d"
# Every line that names the rule is the plain include, and there is one at least (none found is not
# a grep failure that would stop the script before its message).
lines=$({ grep -rhF -- "$rule" "$tmp/apparmor.d" || true; } | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' | sort -u)
[ "$lines" = "include \"$rule\"" ] || die "the root device's rule must be included as: include \"$rule\" (found: ${lines:-nothing})"
# Denials every profile must have, in rules/base (owner's decision Q222 a; the directories of the
# controller's programs, #144, #571): a profile set without them is not built.
for want in 'deny /var/lib/torngat-controller{,/**} rwklmx,' \
  'deny /var/lib/torngat-controller-serve{,/**} rwklmx,' \
  'deny /var/lib/torngat-controller-platform{,/**} rwklmx,' \
  'deny /var/lib/torngat-controller-tenant{,/**} rwklmx,' \
  'deny /etc/{shadow,gshadow}* rwklmx,' 'deny /etc/nshadow rwklmx,' \
  'deny /etc/security/opasswd* rwklmx,' 'deny /etc/ssh/ssh_host_* rwklmx,'; do
  grep -qxF -- "$want" "$tmp/apparmor.d/rules/base" || die "rules/base must have: $want"
done
printf 'deny /dev/dm-1 rwklmx,  # 254:1\n' >"$tmp/root-device"
: >"$tmp/parser.conf"
grep -rlF -- "$rule" "$tmp/apparmor.d" | while IFS= read -r f; do
  sed -i "s|include \"$rule\"|include \"$tmp/root-device\"|" "$f"
done
# The loader's first step, word by word, its paths moved to the copy.
step=$(grep -E '^apparmor_parser .*--skip-kernel-load' "$here/../mkosi.extra/usr/lib/torngat/apparmor-load") ||
  die "no compile step in apparmor-load"
read -ra words <<<"$step"
for i in "${!words[@]}"; do
  case ${words[i]} in
    /usr/lib/torngat/apparmor-parser.conf) words[i]=$tmp/parser.conf ;;
    /usr/lib/torngat/apparmor.d) words[i]=$tmp/apparmor.d ;;
    /usr/lib/torngat/apparmor.d/torngat-agent) words[i]=$tmp/apparmor.d/torngat-agent ;;
    /*) die "apparmor-load's compile step names a path this check does not move: ${words[i]}" ;;
  esac
done
(cd / && "${words[@]}") || die "the profiles in $dir do not parse or compile (above)"
echo "check-profiles.sh: the profiles in $dir parse and compile"
