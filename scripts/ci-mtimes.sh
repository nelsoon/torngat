#!/usr/bin/env bash
# Content-keyed mtimes for the CI build cache (#330; docs/adlc-harness.md, "CI build cache").
# Cargo calls a path crate fresh when none of its source files is newer than its last build, so
# after a fresh checkout every workspace crate was compiled again, cache or not.
#   save     writes target/ci-mtimes, kept by the cache: a format version, the time it was
#            written, a hash of the inputs below, and for each tracked file its mode, git blob id
#            and mtime, and for each directory above one its mtime.
#   restore  after the checkout and the cache restore: a file whose mode and blob id are the
#            recorded ones gets its recorded mtime back; a directory gets it back only when no
#            tracked path under it was added, removed or changed. Every other tracked path, and
#            every directory above one, is set to the current time, which must be later than the
#            manifest's (if not, target/ is removed: a cold build). It never reads a commit date:
#            a file changed by a commit dated before the cache is new all the same. With no
#            manifest, or one it cannot read, damaged or of another version, it changes nothing.
# Inputs: what decides the bytes cargo reads apart from a file's own blob. Cargo follows a
# symlink to its target's mtime, and attributes or eol and filter settings change the checked-out
# bytes of an unchanged blob; so if any tracked symlink or .gitattributes, info/attributes or the
# core.autocrlf, core.eol and filter.* settings differ from the manifest's, every path is new.
# Not hashed: attributes or settings outside this list (a global or system attributes file,
# attr.tree, core.symlinks, lfs.*); none of them is set in CI.
# A file whose working-tree content or mode differs from the index counts as changed. `git diff`
# honours assume-unchanged, skip-worktree and clean filters, so this assumes a fresh checkout, as
# in CI. The script writes only under target/ and changes only the mtimes of tracked paths and
# their directories; it never follows a symlink.
# Usage: scripts/ci-mtimes.sh save|restore, in the repository whose target/ it is.
set -euo pipefail
export LC_ALL=C
cd "$(git rev-parse --show-toplevel)"
manifest=target/ci-mtimes
version='torngat-ci-mtimes 2'
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# cur[path]: "mode blob" of a tracked file the manifest may hold, "changed" for any other tracked
# path (in conflict, a submodule, different in the working tree); dirs: every directory above one;
# $tmp/inputs: each tracked symlink and .gitattributes, with its blob and whether it is changed.
declare -A cur=() dirs=() dirty=()
git diff --no-ext-diff --name-only -z >"$tmp/dirty"
git ls-files -s -z >"$tmp/index"
: >"$tmp/inputs"
while IFS= read -r -d '' p; do dirty[$p]=1; done <"$tmp/dirty"
while IFS= read -r -d '' r; do
  p=${r#*$'\t'}
  read -r mode blob stage <<<"${r%%$'\t'*}"
  if [[ $stage == 0 && $mode =~ ^(100644|100755|120000)$ && -z ${dirty[$p]+x} ]]; then
    cur[$p]="$mode $blob"
  else
    cur[$p]=changed
  fi
  [[ $mode != 120000 && $p != .gitattributes && $p != */.gitattributes ]] ||
    printf '%s %s %s %s\t%s\0' "$mode" "$blob" "$stage" "${dirty[$p]+changed}" "$p" >>"$tmp/inputs"
  d=$p
  while [[ $d == */* ]]; do d=${d%/*}; dirs[$d]=1; done
done <"$tmp/index"
attributes=$(git rev-parse --git-path info/attributes)
settings='^(core\.(autocrlf|eol)|filter\.)'
: >"$tmp/attr"
[[ ! -e $attributes ]] || cat -- "$attributes" >"$tmp/attr"
# Sorted by key, the order within a key kept (the last of a key wins): runner images write
# /etc/gitconfig in different orders, which is no change of setting.
{ git config --get-regexp "$settings" || (($? == 1)); } | sort -s -k1,1 >"$tmp/config" # 1: none set
{
  cat -- "$tmp/inputs"
  printf '\0attributes\0'
  cat -- "$tmp/attr"
  printf '\0config\0'
  cat -- "$tmp/config"
} >"$tmp/all"
inputs=$(sha256sum <"$tmp/all" | cut -c1-64)

# For the log, to see which part moved: the hash of each part of the inputs, and where each setting
# in it comes from. Only keys the pattern above matches are ever printed, never http.*.extraheader,
# which holds the checkout's token.
parts() {
  local f h=()
  for f in inputs attr config; do h+=("$(sha256sum <"$tmp/$f" | cut -c1-16)"); done
  echo "ci-mtimes: inputs ${inputs:0:16}: symlinks and attributes records ${h[0]}, info/attributes ${h[1]}, settings ${h[2]}"
  git config --show-origin --get-regexp "$settings" | sed 's/^/ci-mtimes: setting /' || (($? == 1))
}

save() {
  local now p r
  now=$(date +%s%N)
  mkdir -p target
  declare -A mt=()
  command find . -mindepth 1 -path ./target -prune -o -path ./.git -prune -o -printf '%T@\t%P\0' >"$tmp/mtimes"
  while IFS= read -r -d '' r; do mt[${r#*$'\t'}]=${r%%$'\t'*}; done <"$tmp/mtimes"
  {
    printf '%s\0written %s\0inputs %s\0' "$version" "$now" "$inputs"
    # A path missing on disk (a tracked directory deleted in the worktree) is left out: new next time.
    for p in "${!cur[@]}"; do
      [[ ${cur[$p]} == changed || -z ${mt[$p]-} ]] || printf '%s %s\t%s\0' "${cur[$p]}" "${mt[$p]}" "$p"
    done
    for p in "${!dirs[@]}"; do [[ -z ${mt[$p]-} ]] || printf 'dir - %s\t%s\0' "${mt[$p]}" "$p"; done
  } >"$manifest.new"
  mv -f -- "$manifest.new" "$manifest"
  parts
  echo "ci-mtimes: recorded ${#cur[@]} tracked paths and ${#dirs[@]} directories"
}

restore() {
  local r p meta stamp='' saved='' now n=0 kept=0 fresh=()
  # man[path] = "mode blob" of a file, mdir[path] = 1 for a directory; mt[path] = its mtime.
  declare -A man=() mdir=() mt=() moved=()
  parts
  unusable() { echo "ci-mtimes: $1: no mtime changed (the workspace crates build cold)"; }
  [[ -f $manifest && -r $manifest ]] || { unusable "no readable manifest"; return 0; }
  while IFS= read -r -d '' r || { [[ -z $r ]] || { unusable "damaged manifest (cut)"; return 0; }; false; }; do
    n=$((n + 1))
    if ((n == 1)); then [[ $r == "$version" ]] || { unusable "manifest of another format"; return 0; }; continue; fi
    if ((n == 2)); then [[ $r =~ ^written\ ([0-9]{1,19})$ ]] || { unusable "damaged manifest"; return 0; }; stamp=${BASH_REMATCH[1]}; continue; fi
    if ((n == 3)); then [[ $r =~ ^inputs\ ([0-9a-f]{64})$ ]] || { unusable "damaged manifest"; return 0; }; saved=${BASH_REMATCH[1]}; continue; fi
    meta=${r%%$'\t'*} p=${r#*$'\t'}
    if [[ $r != *$'\t'* || -z $p || -n ${mt[$p]+x} ]]; then unusable "damaged manifest"; return 0; fi
    if [[ $meta =~ ^((100644|100755|120000)\ [0-9a-f]{40}([0-9a-f]{24})?)\ ([0-9]{1,12}\.[0-9]{1,10})$ ]]; then
      man[$p]=${BASH_REMATCH[1]} mt[$p]=${BASH_REMATCH[4]}
    elif [[ $meta =~ ^dir\ -\ ([0-9]{1,12}\.[0-9]{1,10})$ ]]; then
      mdir[$p]=1 mt[$p]=${BASH_REMATCH[1]}
    else
      unusable "damaged manifest"; return 0
    fi
  done <"$manifest"
  [[ -n $saved ]] || { unusable "damaged manifest"; return 0; }

  # Clock guard: every object in target/ is older than the manifest, and every path set to "now"
  # below must be newer than all of them.
  now=$(date +%s%N)
  if ((now <= 10#$stamp)); then
    rm -rf -- target
    echo "ci-mtimes: the clock ($now) is not later than the manifest's ($stamp): target/ removed"
    return 0
  fi
  if [[ $saved != "$inputs" ]]; then
    echo "ci-mtimes: tracked symlinks, attributes or the eol and filter settings changed: every path is new"
    man=() mdir=()
  fi

  # moved: every directory above a path that was added, removed or changed.
  mark() { local d=$1; while [[ $d == */* ]]; do d=${d%/*}; moved[$d]=1; done; }
  for p in "${!cur[@]}"; do
    if [[ ${cur[$p]} != changed && ${man[$p]-} == "${cur[$p]}" ]]; then
      touch -c -h -d "@${mt[$p]}" -- "$p"
      kept=$((kept + 1))
    else
      fresh+=("$p")
      mark "$p"
    fi
  done
  for p in "${!man[@]}"; do [[ -n ${cur[$p]+x} ]] || mark "$p"; done
  for p in "${!dirs[@]}"; do
    if [[ -n ${mdir[$p]+x} && -z ${moved[$p]+x} ]]; then
      touch -c -h -d "@${mt[$p]}" -- "$p"
      kept=$((kept + 1))
    else
      fresh+=("$p")
    fi
  done
  ((${#fresh[@]} == 0)) || touch -c -h -- "${fresh[@]}"
  echo "ci-mtimes: $kept paths keep their recorded mtime; ${#fresh[@]} are new or changed and set to now"
}

case ${1:-} in
save) save ;;
restore) restore ;;
*) echo "usage: $0 save|restore" >&2; exit 2 ;;
esac
