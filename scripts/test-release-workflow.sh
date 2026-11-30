#!/usr/bin/env bash
# Tests for the release workflow: static checks on .github/workflows/release.yml (permissions, pins,
# no caches, where the release keys can be reached, nothing untrusted in a script, the order of the
# jobs), and the behaviour of the helpers in scripts/release/ with stub tools (git, gh, cargo, id,
# image/build.sh): no network, no root, no real key. Every key is random bytes made here, and none
# is ever printed.
# Needs python3 with PyYAML (python3-yaml) for the static checks, gcc (static linking) and readelf.
# Usage: scripts/test-release-workflow.sh
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
pass=0 fail=0 n=0

report() { # WANT GOT LABEL
  if [ "$2" = "$1" ]; then
    pass=$((pass + 1)); printf 'ok    %-4s %s\n' "$1" "$3"
  else
    fail=$((fail + 1)); printf 'FAIL  %-4s %s   (got %s)\n' "$1" "$3" "$2"
  fi
}
# ok LABEL COMMAND...: an assertion.
ok() {
  local label=$1 got=pass
  shift
  "$@" || got=fail
  report pass "$got" "$label"
}

# --- The workflow file -------------------------------------------------------------------------
# One line per check from the Python below: pass|fail, a tab, the label.
read -r -d '' py <<'PY' || true
import re, sys
import yaml

path = sys.argv[1]
w = yaml.safe_load(open(path))


def check(cond, label):
    print(("pass" if cond else "fail") + "\t" + label)


def walk(node, where=()):
    """Every (path, key, value) of a mapping, and every string, in the tree."""
    if isinstance(node, dict):
        for k, v in node.items():
            yield where, k, v
            yield from walk(v, where + (k,))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from walk(v, where + (i,))


def strings(node):
    """Every string in the tree, keys included."""
    if isinstance(node, str):
        return [node]
    if isinstance(node, dict):
        return [s for k, v in node.items() for s in strings(k) + strings(v)]
    if isinstance(node, list):
        return [s for v in node for s in strings(v)]
    return []


TAG = "github.event_name == 'push' && github.ref_type == 'tag'"
PR = "github.event_name == 'pull_request'"
on = w.get("on", w.get(True))  # PyYAML reads the key `on` as true
jobs = w.get("jobs", {})
steps = {j: jobs[j].get("steps", []) for j in jobs}

check(w.get("permissions") == {}, "top-level permissions: {}")
check(set(on) == {"push", "pull_request"}, "triggers: push and pull_request only")
check(on.get("push") == {"tags": ["v*"]}, "push: tags v* only, no branch")
check(on.get("pull_request") == {"paths": [".github/workflows/release.yml", "image/**", "scripts/release/**"]},
      "pull_request: only for the workflow, image/ and scripts/release/")
raw = open(path).read()
check("pull_request_target" not in raw and "workflow_run" not in raw, "no pull_request_target or workflow_run")
check(set(jobs) == {"check", "binaries", "image", "image-dry-run", "publish"},
      "jobs: check, binaries, image, image-dry-run, publish")

perms = {
    "check": {"contents": "read"},
    "binaries": {"contents": "read"},
    "image": {"contents": "read", "actions": "read"},
    "image-dry-run": {"contents": "read", "actions": "read"},
    "publish": {"contents": "write", "actions": "read"},
}
for j, p in perms.items():
    check(jobs.get(j, {}).get("permissions") == p, f"{j}: permissions exactly {p}")

uses = [(j, s["uses"]) for j in steps for s in steps[j] if "uses" in s]
uses += [(j, jobs[j]["uses"]) for j in jobs if "uses" in jobs[j]]
check(uses, "the workflow uses actions (the pin check below is not empty)")
for j, u in uses:
    check(re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}", u), f"{j}: {u} pinned to a full commit SHA")
    check("cache" not in u.lower(), f"{j}: {u} is no cache action")
check(not any("cache" in str(k).lower() for _, k, _ in walk(w)), "no cache settings anywhere (keys named *cache*)")
check(not any(k == "continue-on-error" for _, k, _ in walk(w)), "no continue-on-error")
check(not any(k == "secrets" for _, k, _ in walk(w)), "no 'secrets:' (inherit) anywhere")

# The release keys: in one step's env of the image job, nowhere else.
SECRETS = {"RELEASE_SIGNING_KEY": "${{ secrets.RELEASE_SIGNING_KEY }}", "RELEASE_PCR_KEY": "${{ secrets.RELEASE_PCR_KEY }}"}
outside = {k: v for k, v in w.items() if k != "jobs"}
check(not any("secrets." in s for s in strings(outside)), "no secret outside the jobs")
for j in jobs:
    if j != "image":
        check(not any("secrets." in s for s in strings(jobs[j])), f"{j}: no secret")
        check("environment" not in jobs[j], f"{j}: no environment")
image = jobs.get("image", {})
check(image.get("environment") == "release", "image: environment release")
check(image.get("if") == TAG, f"image: only on a tag push ({TAG})")
with_secrets = [s for s in steps.get("image", []) if any("secrets." in x for x in strings(s))]
check(len(with_secrets) == 1 and with_secrets[0].get("env") == SECRETS,
      "image: the two release keys in the env of one step, and nothing else in that env")
check(len(with_secrets) == 1 and not any("secrets." in x for x in strings({k: v for k, v in with_secrets[0].items() if k != "env"})),
      "image: no secret outside that step's env")
check(len(with_secrets) == 1 and with_secrets[0].get("run") == "scripts/release/build-image.sh --torngatd dist/binaries/torngatd --out dist/image",
      "image: that step runs build-image.sh as a release build (no --dev)")
check(not any("secrets." in x for x in strings({k: v for k, v in image.items() if k != "steps"})),
      "image: no secret in the job's own settings")
dry = jobs.get("image-dry-run", {})
check(dry.get("if") == PR, f"image-dry-run: only on a pull request ({PR})")
check(any(s.get("run") == "scripts/release/build-image.sh --torngatd dist/binaries/torngatd --out dist/image --dev"
          for s in steps.get("image-dry-run", [])), "image-dry-run: build-image.sh --dev (throwaway keys)")
check(jobs.get("publish", {}).get("if") == TAG, "publish: only on a tag push")
for j in ("check", "binaries"):
    check("if" not in jobs.get(j, {}), f"{j}: runs for both triggers")

# Scripts get nothing interpolated: values come in through env.
for j in steps:
    for i, s in enumerate(steps[j]):
        if "run" in s:
            check("${{" not in s["run"], f"{j}, step {i + 1}: no ${{{{ }}}} in run")
check(not re.search(r"github\.event\.|github\.head_ref|github\.ref_name|\bhead_ref\b", raw),
      "no github.event.*, head_ref or ref_name in the workflow (scripts read GITHUB_REF_NAME)")

for j in steps:
    for s in steps[j]:
        if str(s.get("uses", "")).startswith("actions/checkout@"):
            check((s.get("with") or {}).get("persist-credentials") is False, f"{j}: checkout without persisted credentials")


def needs(j):
    n = jobs.get(j, {}).get("needs", [])
    return [n] if isinstance(n, str) else n


def closure(j):
    out, todo = set(), list(needs(j))
    while todo:
        k = todo.pop()
        if k not in out:
            out.add(k)
            todo += needs(k)
    return out


for j in jobs:
    if j != "check":
        check("check" in closure(j), f"{j}: needs check")
check({"binaries", "image"} <= closure("publish"), "publish: needs binaries and image")
check({"binaries"} <= closure("image") and {"binaries"} <= closure("image-dry-run"), "image jobs: need binaries")
co = [s for s in steps.get("check", []) if str(s.get("uses", "")).startswith("actions/checkout@")]
check(co and (co[0].get("with") or {}).get("fetch-depth") == 0, "check: full clone (fetch-depth 0, for origin/main)")
check(any(s.get("run") == "scripts/release/check.sh" for s in steps.get("check", [])), "check: runs scripts/release/check.sh")
check(any(s.get("run") == "scripts/release/build-binaries.sh dist/binaries" for s in steps.get("binaries", [])),
      "binaries: runs build-binaries.sh")
check(any(s.get("run") == "scripts/release/publish.sh dist" for s in steps.get("publish", [])), "publish: runs publish.sh")

for j in ("binaries", "image", "image-dry-run"):
    c = jobs.get(j, {}).get("container", {})
    check(c.get("image") == "${{ needs.check.outputs.container }}", f"{j}: the pinned container from scripts/release/debian.env")
    check(c.get("options") == ("--privileged" if j.startswith("image") else None),
          f"{j}: {'privileged' if j.startswith('image') else 'not privileged'}")
check(jobs.get("check", {}).get("outputs", {}).get("container") == "${{ steps.check.outputs.container }}",
      "check: hands on the container")

# The one switch: the host image is not attached (it has no way to log in yet).
check((w.get("env") or {}).get("ATTACH_HOST_IMAGE") == "no", "ATTACH_HOST_IMAGE: no, at the top of the workflow")
check(sum(k == "ATTACH_HOST_IMAGE" for _, k, _ in walk(w)) == 1, "ATTACH_HOST_IMAGE set in one place")
PY
static=$(python3 -I -c "$py" .github/workflows/release.yml 2>"$tmp/py.err") || {
  sed 's/^/  python: /' "$tmp/py.err"
  static+=$'\nfail\tthe static checks ran to the end (python3 with PyYAML)'
}
while IFS=$'\t' read -r got label; do report pass "$got" "release.yml: $label"; done <<<"${static#$'\n'}"

# The pins in the repository: what the workflow builds in.
(repo=$root; . scripts/release/lib.sh; debian_setting DEBIAN_IMAGE >/dev/null) 2>/dev/null && got=pass || got=fail
report pass "$got" "scripts/release/debian.env: DEBIAN_IMAGE filled in (debian:trixie@sha256:<digest>)"
(repo=$root; . scripts/release/lib.sh; debian_setting DEBIAN_SNAPSHOT >/dev/null) 2>/dev/null && got=pass || got=fail
report pass "$got" "scripts/release/debian.env: DEBIAN_SNAPSHOT filled in (YYYYMMDDTHHMMSSZ)"
for f in .github/workflows/ci.yml scripts/ci-local.sh; do
  got=fail; grep -qE '^[ -]*(run: )?scripts/test-release-workflow\.sh( |$)' "$f" && got=pass
  report pass "$got" "$f runs scripts/test-release-workflow.sh"
done

# --- A copy of the repository for the helpers ------------------------------------------------------
# tree NAME: $t, a new copy of the files the helpers read, with a filled-in debian.env.
version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)
tree() {
  t=$tmp/$1
  mkdir -p "$t/scripts/release" "$t/image/release" "$t/image/out"
  cp Cargo.toml CHANGELOG.md "$t/"
  cp scripts/release/*.sh "$t/scripts/release/"
  cp image/build.sh "$t/image/"
  printf 'DEBIAN_IMAGE=debian:trixie@sha256:%s\nDEBIAN_SNAPSHOT=20261101T000000Z\n' "$(printf 'a%.0s' {1..64})" \
    >"$t/scripts/release/debian.env"
}
# run WANT LABEL MESSAGE-PART COMMAND...: the command's exit (0 pass, 1 fail) and, when it fails,
# that its standard error has MESSAGE-PART. Its output is in $out.
run() {
  local want=$1 label=$2 part=$3 rc got
  shift 3
  out=$("$@" 2>&1) && rc=0 || rc=$?
  case $rc in 0) got=pass ;; 1) got=fail ;; *) got="exit-$rc" ;; esac
  if [ "$got" = fail ] && [[ $out != *"$part"* ]]; then got="fail with: $out"; fi
  report "$want" "$got" "$label"
}

# --- lib.sh --------------------------------------------------------------------------------------
tree lib
vcase() { # WANT VERSION
  local got=fail
  (repo=$t; . "$t/scripts/release/lib.sh"; valid_version "$2") && got=pass
  report "$1" "$got" "version '${2//$'\n'/\\n}'"
}
vcase pass 2026.1.0
vcase pass 2026.12.3
vcase pass 2027.1.10
vcase fail 2026.0.0
vcase fail 2026.01.0
vcase fail 2026.1.01
vcase fail 26.1.0
vcase fail 2026.1
vcase fail 2026.1.0.1
vcase fail 2026.1.0-rc.1
vcase fail v2026.1.0
vcase fail ''
vcase fail $'2026.1.0\n'
vcase pass "$version"
mode() { (repo=$t; . "$t/scripts/release/lib.sh"; GITHUB_EVENT_NAME=$1 GITHUB_REF_TYPE=$2 release_mode) 2>&1; }
ok 'mode: tag push is a release' test "$(mode push tag)" = release
ok 'mode: pull request is a dry run' test "$(mode pull_request branch)" = dry-run
run fail 'mode: branch push refused' 'tag push or a pull request' mode push branch
run fail 'mode: workflow_dispatch refused' 'tag push or a pull request' mode workflow_dispatch tag
run fail 'mode: no event refused' 'tag push or a pull request' mode '' ''
switch() { (repo=$t; . "$t/scripts/release/lib.sh"; ATTACH_HOST_IMAGE=$1 attach_host_image && echo yes || echo no) 2>&1; }
ok 'switch: yes attaches' test "$(switch yes)" = yes
ok 'switch: no does not' test "$(switch no)" = no
run fail 'switch: YES refused' 'must be yes or no' switch YES
run fail 'switch: true refused' 'must be yes or no' switch true
run fail 'switch: empty refused' 'must be yes or no' switch ''
setting() { (repo=$t; . "$t/scripts/release/lib.sh"; debian_setting "$1"); }
ok 'debian.env: a filled-in image is read' test "$(setting DEBIAN_IMAGE)" = "debian:trixie@sha256:$(printf 'a%.0s' {1..64})"
printf 'DEBIAN_IMAGE=debian:trixie@sha256:OWNER\nDEBIAN_SNAPSHOT=OWNER\n' >"$t/scripts/release/debian.env"
run fail 'debian.env: placeholder digest refused' 'not filled in' setting DEBIAN_IMAGE
run fail 'debian.env: placeholder date refused' 'not filled in' setting DEBIAN_SNAPSHOT
printf 'DEBIAN_IMAGE=debian:trixie\nDEBIAN_SNAPSHOT=2026-11-01\n' >"$t/scripts/release/debian.env"
run fail 'debian.env: image without digest refused' 'not filled in' setting DEBIAN_IMAGE
run fail 'debian.env: date in another form refused' 'not filled in' setting DEBIAN_SNAPSHOT
printf 'DEBIAN_IMAGE=debian:bookworm@sha256:%s\n' "$(printf 'a%.0s' {1..64})" >"$t/scripts/release/debian.env"
run fail 'debian.env: another release than trixie refused' 'not filled in' setting DEBIAN_IMAGE
printf 'DEBIAN_SNAPSHOT=20261101T000000Z\nDEBIAN_SNAPSHOT=20261102T000000Z\n' >"$t/scripts/release/debian.env"
run fail 'debian.env: set twice refused' 'set DEBIAN_SNAPSHOT once' setting DEBIAN_SNAPSHOT
: >"$t/scripts/release/debian.env"
run fail 'debian.env: missing setting refused' 'set DEBIAN_IMAGE once' setting DEBIAN_IMAGE

# --- changelog.sh --------------------------------------------------------------------------------
tree changelog
cl() { "$t/scripts/release/changelog.sh" 2026.1.0 "$t/c.md"; }
# log WANT LABEL MESSAGE-PART CHANGELOG: changelog.sh on that text.
log() { printf '%s\n' "$4" >"$t/c.md"; run "$1" "changelog: $2" "$3" cl; }
good='# Changelog

## 2026.1.1

### Upgrade

Later.

## 2026.1.0 (unnamed) - 2026-12-01

First release.

### Upgrade

Reinstall.

## 2025.9.0

### Upgrade

Earlier.'
log pass 'the section of the version' '' "$good"
ok 'changelog: prints the section, without its heading or the others' \
  test "$out" = $'First release.\n\n### Upgrade\n\nReinstall.'
log pass 'heading without text after the version' '' $'## 2026.1.0\n### Upgrade\nReinstall.'
log pass 'Upgrade at the end of the file' '' $'# C\n## 2026.1.0\nText.\n### Upgrade\n\nReinstall.\n'
log pass 'Upgrade with trailing spaces' '' $'## 2026.1.0\n### Upgrade  \nReinstall.'
log fail 'no section' 'has no section' $'## 2026.1.1\n### Upgrade\nLater.'
log fail 'a longer version only' 'has no section' $'## 2026.1.01\n### Upgrade\nX.\n## 2026.1.0x\n### Upgrade\nX.'
log fail 'the version only as a third-level heading' 'has no section' $'## 2026.1.1\n### 2026.1.0\n### Upgrade\nX.'
log fail 'section twice' 'more than one section' $'## 2026.1.0\n### Upgrade\nA.\n## 2026.1.0 again\n### Upgrade\nB.'
log fail 'no Upgrade subsection' "must have one '### Upgrade'" $'## 2026.1.0\nFirst release.\n### Changes\nX.'
log fail 'Upgrade only in another section' "must have one '### Upgrade'" \
  $'## 2026.1.0\nFirst.\n## 2025.9.0\n### Upgrade\nEarlier.'
log fail 'Upgrade subsection twice' "must have one '### Upgrade'" $'## 2026.1.0\n### Upgrade\nA.\n### Upgrade\nB.'
log fail 'Upgrades is not Upgrade' "must have one '### Upgrade'" $'## 2026.1.0\n### Upgrades\nA.'
log fail 'Upgrade as a fourth-level heading' "must have one '### Upgrade'" $'## 2026.1.0\n#### Upgrade\nA.'
log fail 'empty Upgrade before another subsection' 'is empty' $'## 2026.1.0\n### Upgrade\n\n   \n### Changes\nX.'
log fail 'empty Upgrade at the end of the section' 'is empty' $'## 2026.1.0\n### Upgrade\n\n## 2025.9.0\n### Upgrade\nX.'
log fail 'empty Upgrade at the end of the file' 'is empty' $'## 2026.1.0\nText.\n### Upgrade\n'
rm "$t/c.md"
run fail 'changelog: missing file' 'cannot read' cl
run pass "CHANGELOG.md: section for the workspace version $version, with its Upgrade subsection" '' \
  scripts/release/changelog.sh "$version"

# --- check.sh ------------------------------------------------------------------------------------
# A git repository whose main is in refs/remotes/origin/main, as a full clone by actions/checkout has it.
tree check
git -C "$t" init -q -b main
git -C "$t" -c user.name=t -c user.email=t@example.invalid commit -q --allow-empty -m main
git -C "$t" update-ref refs/remotes/origin/main HEAD
chk() { # EVENT REF-TYPE REF-NAME
  : >"$t/output"
  env GITHUB_EVENT_NAME="$1" GITHUB_REF_TYPE="$2" GITHUB_REF_NAME="$3" GITHUB_OUTPUT="$t/output" \
    "$t/scripts/release/check.sh"
}
run pass "check: tag v$version on main" '' chk push tag "v$version"
ok 'check: hands on version, name and container' test "$(cat "$t/output")" = \
  "version=$version
name=$(sed -n 's/^release-name = "\(.*\)"/\1/p' Cargo.toml)
container=debian:trixie@sha256:$(printf 'a%.0s' {1..64})"
run fail 'check: tag of another version' "the tag is not v$version" chk push tag v2026.1.1
run fail 'check: tag without the v' "the tag is not v$version" chk push tag "$version"
run fail 'check: tag with text after the version' "the tag is not v$version" chk push tag "v$version-rc1"
run fail 'check: branch push' 'tag push or a pull request' chk push branch "v$version"
git -C "$t" -c user.name=t -c user.email=t@example.invalid commit -q --allow-empty -m side
run fail 'check: tagged commit not on main' 'not on main' chk push tag "v$version"
run pass 'check: pull request, commit not on main (dry run)' '' chk pull_request branch 12/merge
git -C "$t" update-ref -d refs/remotes/origin/main
run fail 'check: no origin/main in the clone' 'no origin/main' chk push tag "v$version"
git -C "$t" update-ref refs/remotes/origin/main HEAD
run pass 'check: main moved on past the tagged commit is fine' '' chk push tag "v$version"
mv "$t/CHANGELOG.md" "$t/CHANGELOG.old"
run fail 'check: no CHANGELOG.md' 'cannot read' chk push tag "v$version"
run fail 'check: no CHANGELOG.md, also in a dry run' 'cannot read' chk pull_request branch 12/merge
printf '## %s\nNo upgrade text.\n' "$version" >"$t/CHANGELOG.md"
run fail 'check: section without Upgrade' 'Upgrade' chk push tag "v$version"
mv "$t/CHANGELOG.old" "$t/CHANGELOG.md"
cp "$t/scripts/release/debian.env" "$t/debian.env"
printf 'DEBIAN_IMAGE=debian:trixie@sha256:OWNER\nDEBIAN_SNAPSHOT=20261101T000000Z\n' >"$t/scripts/release/debian.env"
run fail 'check: debian.env not filled in' 'not filled in' chk pull_request branch 12/merge
mv "$t/debian.env" "$t/scripts/release/debian.env"
sed -i 's/^version = ".*"/version = "2026.01.0"/' "$t/Cargo.toml"
run fail 'check: workspace version not year.release.revision' 'not year.release.revision' chk pull_request branch 1/merge
cp Cargo.toml "$t/"
sed -i 's/^release-name = ".*"/release-name = "a b"/' "$t/Cargo.toml"
run fail 'check: release name not valid' 'release-name' chk pull_request branch 1/merge

# --- build-image.sh ------------------------------------------------------------------------------
# A stub image/build.sh that records what it was given and saw, and makes the two outputs. The
# release name functions stay (lib.sh reads them from image/build.sh).
tree image
shm_before=$(ls -d /dev/shm/torngat-keys.* 2>/dev/null || true)
bin=$tmp/stubs-image
mkdir -p "$bin"
printf '#!/bin/sh\necho "${STUB_UID:-0}"\n' >"$bin/id"
{
  echo '#!/usr/bin/env bash'
  grep -E '^(read_release_name|valid_release_name)\(\) \{' image/build.sh
  cat <<'STUB'
set -euo pipefail
shopt -s nullglob
log=$STUB_LOG
printf '%s\n' "$@" >"$log/args"
env >"$log/env"
keys=
while [ $# -gt 0 ]; do [ "$1" = --keys ] && keys=$2; shift; done
echo "$keys" >"$log/keys"
stat -f -c %T "$keys" >"$log/fs"
stat -c '%a %u' "$keys" >"$log/dir"
(cd "$keys" && for f in *; do echo "$f $(stat -c %a "$f") $(sha256sum <"$f" | cut -d' ' -f1)"; done) >"$log/files"
[ "${STUB_RC:-0}" = 0 ] || exit "$STUB_RC"
here=$(cd "$(dirname "$0")" && pwd)
v=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' "$here/../Cargo.toml")
echo ext >"$here/out/torngat-platform_$v.raw"
echo host >"$here/out/torngat_$v.raw"
STUB
} >"$t/image/build.sh"
chmod +x "$bin/id" "$t/image/build.sh"
echo 'signing certificate' >"$t/image/release/signing.crt"
echo 'pcr certificate' >"$t/image/release/pcr.crt"
head -c 2400 /dev/urandom >"$tmp/signing.key"
head -c 1200 /dev/urandom >"$tmp/pcr.key"
sk=$(base64 -w0 "$tmp/signing.key") pk=$(base64 -w0 "$tmp/pcr.key")
sum() { sha256sum <"$1" | cut -d' ' -f1; }
# img WANT LABEL MESSAGE-PART [VAR=VALUE...] -- [build-image.sh ARGS...]: a run in a fresh log
# directory $l, outputs in $t/dist; the stub's outputs are made again.
img() {
  local want=$1 label=$2 part=$3 e=()
  shift 3
  while [ "$1" != -- ]; do e+=("$1"); shift; done
  shift
  n=$((n + 1)); l=$tmp/log$n; mkdir "$l"
  rm -rf "$t/dist" "$t/image/out"/*
  run "$want" "build-image: $label" "$part" env -u RELEASE_SIGNING_KEY -u RELEASE_PCR_KEY \
    PATH="$bin:$PATH" STUB_LOG="$l" ATTACH_HOST_IMAGE=no "${e[@]}" \
    "$t/scripts/release/build-image.sh" --torngatd /x/torngatd --out "$t/dist" "$@"
  # The output never has a key.
  [[ $out != *"$sk"* && $out != *"$pk"* ]] || report pass fail "build-image: $label: a key in the output"
}
ran() { [ -e "$l/args" ]; }
removed() { [ -s "$l/keys" ] && [ ! -e "$(cat "$l/keys")" ]; }
img pass 'release' '' RELEASE_SIGNING_KEY="$sk" RELEASE_PCR_KEY="$pk" --
ok 'build-image: release: image/build.sh got only --torngatd and --keys (no --dev, no --zfs)' \
  test "$(cat "$l/args")" = "--torngatd
/x/torngatd
--keys
$(cat "$l/keys")"
ok 'build-image: release: the key directory is in memory (tmpfs)' test "$(cat "$l/fs")" = tmpfs
ok 'build-image: release: the key directory is mode 700' test "$(cut -d' ' -f1 "$l/dir")" = 700
ok 'build-image: release: the keys decoded, mode 600, next to the pinned certificates (644)' \
  test "$(cat "$l/files")" = "pcr.crt 644 $(sum "$t/image/release/pcr.crt")
pcr.key 600 $(sum "$tmp/pcr.key")
signing.crt 644 $(sum "$t/image/release/signing.crt")
signing.key 600 $(sum "$tmp/signing.key")"
ok 'build-image: release: image/build.sh does not get the key variables' \
  test "$(grep -c '^RELEASE_' "$l/env")" = 0
ok 'build-image: release: no key in image/build.sh'"'"'s environment' \
  test "$(grep -cF -e "$sk" -e "$pk" "$l/env")" = 0
ok 'build-image: release: the key directory is removed' removed
ok 'build-image: release: the extension is handed on' test -f "$t/dist/torngat-platform_$version.raw"
ok 'build-image: release: the host image is not (ATTACH_HOST_IMAGE=no)' test ! -e "$t/dist/torngat_$version.raw"
img pass 'release, ATTACH_HOST_IMAGE=yes' '' RELEASE_SIGNING_KEY="$sk" RELEASE_PCR_KEY="$pk" ATTACH_HOST_IMAGE=yes --
ok 'build-image: ATTACH_HOST_IMAGE=yes: the host image is handed on' test -f "$t/dist/torngat_$version.raw"
img fail 'ATTACH_HOST_IMAGE neither yes nor no: refused, nothing run' 'must be yes or no' \
  RELEASE_SIGNING_KEY="$sk" RELEASE_PCR_KEY="$pk" ATTACH_HOST_IMAGE=true --
ok 'build-image: bad ATTACH_HOST_IMAGE: image/build.sh not run' eval '! ran'
img fail 'release without RELEASE_PCR_KEY' 'RELEASE_PCR_KEY is not set or empty' RELEASE_SIGNING_KEY="$sk" --
ok 'build-image: missing key: image/build.sh not run' eval '! ran'
img fail 'release without either key' 'RELEASE_SIGNING_KEY is not set or empty' --
img fail 'release, RELEASE_SIGNING_KEY empty' 'RELEASE_SIGNING_KEY is not set or empty' \
  RELEASE_SIGNING_KEY= RELEASE_PCR_KEY="$pk" --
img fail 'release, RELEASE_PCR_KEY not base64' 'RELEASE_PCR_KEY is not valid base64' \
  RELEASE_SIGNING_KEY="$sk" RELEASE_PCR_KEY='not*base64!' --
ok 'build-image: bad key: the value is not shown' eval '[[ $out != *"not*base64"* ]]'
ok 'build-image: bad key: image/build.sh not run' eval '! ran'
img fail 'release, image/build.sh fails' '' RELEASE_SIGNING_KEY="$sk" RELEASE_PCR_KEY="$pk" STUB_RC=1 --
ok 'build-image: failed build: the key directory is removed' removed
ok 'build-image: failed build: nothing handed on' test ! -e "$t/dist"
img fail 'not root' 'run as root' RELEASE_SIGNING_KEY="$sk" RELEASE_PCR_KEY="$pk" STUB_UID=1000 --
img pass 'dry run (--dev)' '' -- --dev
ok 'build-image: --dev: image/build.sh got --dev' test "$(tail -n1 "$l/args")" = --dev
ok 'build-image: --dev: no key or certificate put there (build.sh makes throwaway pairs)' test ! -s "$l/files"
ok 'build-image: --dev: the key directory is removed' removed
img fail '--dev with RELEASE_SIGNING_KEY set: refused' 'must not get the release keys' RELEASE_SIGNING_KEY="$sk" -- --dev
img fail '--dev with RELEASE_PCR_KEY set, even empty: refused' 'must not get the release keys' RELEASE_PCR_KEY= -- --dev
ok 'build-image: --dev with a key: image/build.sh not run' eval '! ran'
img fail 'unknown argument' 'unknown argument --zfs' -- --zfs
ok 'build-image: no key directory left in /dev/shm by any case, refused ones included' \
  test "$(ls -d /dev/shm/torngat-keys.* 2>/dev/null || true)" = "$shm_before"

# --- publish.sh ----------------------------------------------------------------------------------
tree publish
bin=$tmp/stubs-publish
mkdir -p "$bin"
cat >"$bin/gh" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$@" >"$STUB_LOG/args"
prev=
for a; do [ "$prev" = --notes-file ] && cp "$a" "$STUB_LOG/notes"; prev=$a; done
STUB
chmod +x "$bin/gh"
d=$t/dist
cli=torngat_${version}_x86_64-linux-musl ext=torngat-platform_$version.raw host=torngat_$version.raw
name=$(sed -n 's/^release-name = "\(.*\)"/\1/p' Cargo.toml)
# pub WANT LABEL MESSAGE-PART [VAR=VALUE...]: publish.sh on $d, with a tag push of v<version>.
pub() {
  local want=$1 label=$2 part=$3
  shift 3
  n=$((n + 1)); l=$tmp/log$n; mkdir "$l"
  run "$want" "publish: $label" "$part" env PATH="$bin:$PATH" STUB_LOG="$l" GITHUB_EVENT_NAME=push \
    GITHUB_REF_TYPE=tag GITHUB_REF_NAME="v$version" ATTACH_HOST_IMAGE=no "$@" "$t/scripts/release/publish.sh" "$d"
}
dist() { # make the dist directory: CLI and extension, and the host image with "host"
  rm -rf "$d"; mkdir -p "$d/binaries" "$d/image"
  echo cli >"$d/binaries/$cli"; echo torngatd >"$d/binaries/torngatd"; echo ext >"$d/image/$ext"
  [ "${1:-}" != host ] || echo host >"$d/image/$host"
}
dist
pub pass 'release' ''
ok 'publish: a draft release for the tag, titled with the version and name, with the CLI, the extension and SHA256SUMS' \
  test "$(cat "$l/args")" = "release
create
v$version
--draft
--verify-tag
--title
Torngat $version ($name)
--notes-file
$(sed -n 9p "$l/args")
$d/binaries/$cli
$d/image/$ext
$d/SHA256SUMS"
ok 'publish: the notes are the changelog section' test "$(cat "$l/notes")" = "$(scripts/release/changelog.sh "$version")"
ok 'publish: SHA256SUMS has the two files, by name' test "$(cut -d' ' -f3 "$d/SHA256SUMS")" = "$cli
$ext"
ok 'publish: SHA256SUMS checks out' eval '(cd "$d/binaries" && grep " $cli\$" ../SHA256SUMS | sha256sum -c --quiet) &&
  (cd "$d/image" && grep " $ext\$" ../SHA256SUMS | sha256sum -c --quiet)'
dist host
pub fail 'host image there with ATTACH_HOST_IMAGE=no' 'ATTACH_HOST_IMAGE is no'
ok 'publish: host image with the switch off: gh not run' test ! -e "$l/args"
pub pass 'ATTACH_HOST_IMAGE=yes' '' ATTACH_HOST_IMAGE=yes
ok 'publish: ATTACH_HOST_IMAGE=yes: the host image is attached and in SHA256SUMS' \
  eval 'grep -qxF "$d/image/$host" "$l/args" && grep -q " $host\$" "$d/SHA256SUMS"'
dist
pub fail 'ATTACH_HOST_IMAGE=yes without the host image' "missing $d/image/$host" ATTACH_HOST_IMAGE=yes
pub fail 'ATTACH_HOST_IMAGE neither yes nor no' 'must be yes or no' ATTACH_HOST_IMAGE=
rm "$d/binaries/$cli"
pub fail 'no CLI' "missing $d/binaries/$cli"
ok 'publish: missing file: gh not run' test ! -e "$l/args"
dist
pub fail 'tag of another version' "the tag is not v$version" GITHUB_REF_NAME=v2026.9.9
pub fail 'pull request' 'only a version tag' GITHUB_EVENT_NAME=pull_request
ok 'publish: pull request: gh not run' test ! -e "$l/args"

# --- build-binaries.sh ---------------------------------------------------------------------------
# A stub cargo that "builds" by copying: torngatd from $STUB_DAEMON, the CLI from $STUB_CLI.
tree binaries
bin=$tmp/stubs-binaries
mkdir -p "$bin"
cat >"$bin/cargo" <<'STUB'
#!/usr/bin/env bash
echo "$*" >>"$STUB_LOG/cargo"
case " $* " in
  *" -p torngatd "*) mkdir -p target/release && cp "$STUB_DAEMON" target/release/torngatd ;;
  *" --target x86_64-unknown-linux-musl "*)
    mkdir -p target/x86_64-unknown-linux-musl/release && cp "$STUB_CLI" target/x86_64-unknown-linux-musl/release/torngat ;;
esac
STUB
chmod +x "$bin/cargo"
printf 'int main(void) { return 0; }\n' >"$tmp/m.c"
gcc -static -o "$tmp/static" "$tmp/m.c" 2>/dev/null || echo "gcc -static failed" >"$tmp/static"
bins() { # WANT LABEL MESSAGE-PART CLI
  n=$((n + 1)); l=$tmp/log$n; mkdir "$l"
  rm -rf "$t/target" "$t/out"
  run "$1" "binaries: $2" "$3" env PATH="$bin:$PATH" STUB_LOG="$l" STUB_DAEMON="$(command -v bash)" STUB_CLI="$4" \
    "$t/scripts/release/build-binaries.sh" "$t/out"
}
bins pass 'static CLI' '' "$tmp/static"
ok 'binaries: both built from Cargo.lock as committed (--locked), the CLI for musl' test "$(cat "$l/cargo")" = \
  "build --release --locked -p torngatd
build --release --locked -p torngat-cli --target x86_64-unknown-linux-musl"
ok 'binaries: the CLI by its release name, and torngatd' \
  test "$(cd "$t/out" && ls)" = "torngat_${version}_x86_64-linux-musl
torngatd"
bins fail 'dynamically linked CLI' 'not a static executable' "$(command -v bash)"
bins fail 'CLI that is not an executable' 'not a static executable' "$t/Cargo.toml"
ok 'binaries: refused CLI: nothing handed on' test ! -e "$t/out"

echo "release-workflow: $pass passed, $fail failed"
((fail == 0))
