# Shared by the scripts in scripts/release/: sourced, never run. The caller sets $repo, the root of
# the checkout. Tested by scripts/test-release-workflow.sh.

die() { echo "${0##*/}: $*" >&2; exit 1; }

# The workspace version, read as image/build.sh reads it.
workspace_version() { sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' "$repo/Cargo.toml"; }

# year.release.revision (docs/admin/changes.md): a four-digit year, the release of that year from 1,
# the revision of that release from 0, no leading zeros (Cargo refuses them).
valid_version() { local LC_ALL=C; [[ $1 =~ ^[0-9]{4}\.[1-9][0-9]{0,2}\.(0|[1-9][0-9]{0,3})$ ]]; }

# The release name: image/build.sh's own reading and rule (one definition each, loaded from there,
# as scripts/test-release-name.sh does).
release_name() {
  local f def name
  for f in read_release_name valid_release_name; do
    def=$(grep -E "^$f\(\) \{" "$repo/image/build.sh") && [ "$(wc -l <<<"$def")" = 1 ] ||
      die "image/build.sh must define $f once, on one line"
    eval "$def"
  done
  name=$(read_release_name "$repo/Cargo.toml")
  valid_release_name "$name" || die "release-name in Cargo.toml is missing, defined twice or not valid: '$name'"
  echo "$name"
}

# release on a pushed tag, dry-run on a pull request; GitHub sets both variables in every step.
release_mode() {
  case ${GITHUB_EVENT_NAME:-}:${GITHUB_REF_TYPE:-} in
    push:tag) echo release ;;
    pull_request:*) echo dry-run ;;
    *) die "run by the release workflow only, on a tag push or a pull request (event '${GITHUB_EVENT_NAME:-}')" ;;
  esac
}

# The one switch for the host image (set in .github/workflows/release.yml): a release image has no
# way to log in yet, so it is built and signed but not attached. Anything but yes or no stops.
attach_host_image() {
  case ${ATTACH_HOST_IMAGE:-} in
    yes) return 0 ;;
    no) return 1 ;;
    *) die "ATTACH_HOST_IMAGE must be yes or no, not '${ATTACH_HOST_IMAGE:-}'" ;;
  esac
}

# debian_setting NAME: NAME's value in scripts/release/debian.env (read, never sourced), checked.
debian_setting() {
  local file=$repo/scripts/release/debian.env v LC_ALL=C
  [ "$(grep -c "^$1=" "$file")" = 1 ] || die "$file must set $1 once"
  v=$(sed -n "s/^$1=//p" "$file")
  case $1 in
    DEBIAN_IMAGE) [[ $v =~ ^debian:trixie@sha256:[0-9a-f]{64}$ ]] ;;
    DEBIAN_SNAPSHOT) [[ $v =~ ^[0-9]{8}T[0-9]{6}Z$ ]] ;;
  esac || die "$1 in $file is not filled in or not valid: '$v'"
  echo "$v"
}

# static FILE: no program interpreter and no shared library needed.
static() {
  local headers
  headers=$(LC_ALL=C readelf -ldW "$1") || return 1
  ! grep -qE 'Requesting program interpreter|\(NEEDED\)' <<<"$headers"
}

# formula_program FILE: a static program for x86_64 Linux, as the image runs it.
formula_program() {
  local header
  header=$(LC_ALL=C readelf -hW "$1") && static "$1" &&
    grep -qE '^ *Class: +ELF64$' <<<"$header" && grep -qE '^ *Type: +EXEC ' <<<"$header" &&
    grep -qE '^ *Machine: +Advanced Micro Devices X86-64$' <<<"$header" &&
    grep -qE '^ *OS/ABI: +UNIX - (System V|GNU)$' <<<"$header"
}

# file_list JOB DIR: what the job JOB of the release workflow hands on, as "NAME=SHA256 NAME=SHA256".
# DIR must hold exactly those files.
file_list() {
  local version names name sum list=
  version=$(workspace_version) || return 1
  case $1 in
    binaries) names=("torngat_${version}_x86_64-linux-musl" torngatd) ;;
    formulas) names=(torngat-formulas) ;;
    pages) names=(torngat-pages.tar) ;;
    image)
      names=("torngat-platform_$version.raw")
      if attach_host_image; then names+=("torngat_$version.raw"); fi ;;
    *) die "no job of the release workflow hands on files as '$1'" ;;
  esac
  for name in "${names[@]}"; do
    [ -f "$2/$name" ] && [ ! -L "$2/$name" ] || die "$2 must hold the file $name"
    sum=$(sha256sum <"$2/$name") || return 1
    list+=" $name=${sum%% *}"
  done
  (shopt -s nullglob dotglob; all=("$2"/*); [ ${#all[@]} = ${#names[@]} ]) ||
    die "$2 must hold only: ${names[*]}"
  echo "${list# }"
}
# give_files JOB DIR: that list as the step's output files, for take-files.sh in the jobs that take them.
give_files() {
  local list
  list=$(file_list "$1" "$2") || return 1
  echo "files=$list" >>"${GITHUB_OUTPUT:-/dev/stdout}"
  echo "$1 hands on: $list" >&2
}
