#!/usr/bin/env bash
# Installs packages in the release workflow's Debian 13 container, from the Debian snapshot archive
# at the date pinned in scripts/release/debian.env (and from nowhere else), as root:
#
#   scripts/release/debian-setup.sh PACKAGE...
#
# Plain http, as Debian's own mirrors: apt checks every file against the archive's signed Release
# files (debian-archive-keyring, in the image). Snapshot Release files are past their expiry date,
# hence Check-Valid-Until: no.
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
. "$repo/scripts/release/lib.sh"
[ $# -ge 1 ] || die "usage: debian-setup.sh PACKAGE..."
[ "$(id -u)" = 0 ] || die "run as root"
snapshot=$(debian_setting DEBIAN_SNAPSHOT)
rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*
cat >/etc/apt/sources.list.d/snapshot.sources <<EOF
Types: deb
URIs: http://snapshot.debian.org/archive/debian/$snapshot/
Suites: trixie trixie-updates trixie-backports
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
Check-Valid-Until: no

Types: deb
URIs: http://snapshot.debian.org/archive/debian-security/$snapshot/
Suites: trixie-security
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
Check-Valid-Until: no
EOF
export DEBIAN_FRONTEND=noninteractive
apt-get -o Acquire::Retries=5 update
apt-get -o Acquire::Retries=5 install -y --no-install-recommends "$@"
