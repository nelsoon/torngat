#!/usr/bin/env bash
# The pages job of the release workflow: the pages of the web interface (web/, #558), which the image job
# signs as a part of the platform extension.
#
#   scripts/release/build-pages.sh OUT
#
# OUT/torngat-pages.tar, and nothing else in OUT: the two sites, and the licences of what is in them. Not
# sites.json, their headers: image/sysext/build.sh takes the repository's. Built with exactly the Node of web/.nvmrc and the pnpm whose hash web/package.json has, from the
# packages that web/pnpm-lock.yaml names by their hashes: those alone are fetched, and none runs a script
# of its own at the install. Who builds the same commit so gets the same bytes, and the digest that is printed.
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
. "$repo/scripts/release/lib.sh"
[ $# = 1 ] || die "usage: build-pages.sh OUT"
mkdir -p "$1"
out=$(cd "$1" && pwd)
export COREPACK_ENABLE_DOWNLOAD_PROMPT=0
cd "$repo/web"
want=$(cat .nvmrc) got=$(node --version)
[ "$got" = "v$want" ] || die "this is Node $got, not the v$want of web/.nvmrc"
# Not over an install that is there: pnpm takes that for a whole one.
rm -rf node_modules dist
corepack pnpm fetch
corepack pnpm install --offline --frozen-lockfile
corepack pnpm run build
mkdir dist/licences
for site in sign-in application; do
  mv "dist/$site/.vite/license.md" "dist/licences/$site.md"
  rmdir "dist/$site/.vite"
done
tar -C dist --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --mode=u=rwX,go=rX --format=ustar \
  -cf "$out/torngat-pages.tar" application licences sign-in
give_files pages "$out"
