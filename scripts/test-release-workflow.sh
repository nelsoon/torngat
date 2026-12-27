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

# Every label reported, for the check of the names docs/SECURITY-NOTES.md cites (at the end).
report() { # WANT GOT LABEL
  printf '%s\n' "$3" >>"$tmp/labels"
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
# The static checks, in Python: one line per check, pass|fail, a tab, the label.
# Arguments: the workflow file, and the directory of the repository's other workflows.
read -r -d '' py <<'PY' || true
import os, re, sys
import yaml

path, others = sys.argv[1], sys.argv[2]
raw = open(path).read()
w = yaml.safe_load(raw)


def check(cond, label):
    print(("pass" if cond else "fail") + "\t" + label)


def walk(node, where=()):
    """Every (path, key, value) of a mapping in the tree."""
    if isinstance(node, dict):
        for k, v in node.items():
            yield where, k, v
            yield from walk(v, where + (k,))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from walk(v, where + (i,))


TAG = "github.event_name == 'push' && github.ref_type == 'tag'"
PR = "github.event_name == 'pull_request'"
on = w.get("on", w.get(True))  # PyYAML reads the key `on` as true
jobs = w.get("jobs", {})
steps = {j: jobs[j].get("steps", []) for j in jobs}

check(w.get("permissions") == {}, "top-level permissions: {}")
check(set(on) == {"push", "pull_request"}, "triggers: push and pull_request only")
check(on.get("push") == {"tags": ["v*"]}, "push: tags v* only, no branch")
check(on.get("pull_request") == {"paths": [".github/workflows/release.yml", "image/**", "scripts/release/**", "web/**"]},
      "pull_request: only for the workflow, image/, scripts/release/ and web/")
check("pull_request_target" not in raw and "workflow_run" not in raw, "no pull_request_target or workflow_run")
check(set(jobs) == {"preflight", "binaries", "formulas", "pages", "image", "image-dry-run", "publish"},
      "jobs: preflight, binaries, formulas, pages, image, image-dry-run, publish")

perms = {
    "preflight": {"contents": "read"},
    "binaries": {"contents": "read"},
    "formulas": {"contents": "read"},
    "pages": {"contents": "read"},
    "image": {"contents": "read", "actions": "read"},
    "image-dry-run": {"contents": "read", "actions": "read"},
    "publish": {"contents": "write", "actions": "read", "id-token": "write", "attestations": "write"},
}
for j, p in perms.items():
    check(jobs.get(j, {}).get("permissions") == p, f"{j}: permissions exactly {p}")

uses = [(j, s["uses"]) for j in steps for s in steps[j] if "uses" in s]
uses += [(j, jobs[j]["uses"]) for j in jobs if "uses" in jobs[j]]
check(uses, "the workflow uses actions (the pin check below is not empty)")
pinned = "".join(open(os.path.join(others, f)).read() for f in sorted(os.listdir(others))
                 if f.endswith((".yml", ".yaml")) and f != "release.yml")
# Actions no other workflow uses: each in the one job named, at the one SHA the owner reviewed.
ONLY_HERE = {("publish", "actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6")}


def pinned_here(j, u):
    """Action u in job j: at that SHA in another workflow, or on ONLY_HERE with that job."""
    return (j, u) in ONLY_HERE or bool(re.search(r"uses: " + re.escape(u) + r"(\s|$)", pinned))


for j, u in uses:
    check(re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}", u), f"{j}: {u} pinned to a full commit SHA")
    check(pinned_here(j, u), f"{j}: {u} pinned at that SHA in another workflow, or on the list of actions only this one uses")
    check("cache" not in u.lower(), f"{j}: {u} is no cache action")
# The rule on its own: the complete step lists below refuse the same mutants, so these show it works by itself.
(only_job, only_use), = ONLY_HERE
OTHER_SHA = "0123456789abcdef0123456789abcdef01234567"
check(pinned_here(only_job, only_use), "pin rule: the listed action, in its job, at its SHA, is accepted")
check(not pinned_here("binaries", only_use), "pin rule: the listed action in another job is refused")
check(not pinned_here(only_job, only_use.split("@")[0] + "@" + OTHER_SHA), "pin rule: the listed action at another SHA is refused")
check(not pinned_here("binaries", "example/action@" + OTHER_SHA), "pin rule: an action at a SHA no other workflow uses is refused")
# setup-go keeps a cache unless it is told not to: so the one line that turns a cache off, `cache: false`
# to the letter, is the only one accepted, and setup-go must have it. Go's tools are in one job only.
# The same for setup-node and its `package-manager-cache: false`.
check(not any("cache" in str(k).lower() and not (k in ("cache", "package-manager-cache") and v is False) for _, k, v in walk(w)),
      "no cache settings anywhere but cache: false and package-manager-cache: false (keys named *cache*)")
check(not re.search(r"actions/cache|\bcache\s*:", re.sub(r"(?m)^ +(package-manager-)?cache: false$", "", raw), re.I),
      "no actions/cache and no cache: input but the line cache: false anywhere in the text (docs/RELEASING.md: no cache is used)")
setup_go = [(j, s) for j in steps for s in steps[j] if "setup-go" in str(s.get("uses", "")).lower()]
check(setup_go and all((s.get("with") or {}).get("cache") is False for _, s in setup_go), "setup-go: always with cache: false")
check([j for j, _ in setup_go] == ["formulas"], "setup-go: once, in the job formulas")
setup_node = [(j, s) for j in steps for s in steps[j] if "setup-node" in str(s.get("uses", "")).lower()]
check(setup_node and all((s.get("with") or {}).get("package-manager-cache") is False for _, s in setup_node),
      "setup-node: always with package-manager-cache: false")
check([j for j, _ in setup_node] == ["pages"], "setup-node: once, in the job pages")
check(not any(k == "continue-on-error" for _, k, _ in walk(w)), "no continue-on-error")

# Expressions: every ${{ }} is one of these, and every if is one of the two triggers. GitHub's
# expressions ignore case, so the word checks below do too.
EXPRESSIONS = {
    "steps.preflight.outputs.container", "needs.preflight.outputs.container",
    "steps.build.outputs.files", "needs.binaries.outputs.files", "needs.formulas.outputs.files", "needs.pages.outputs.files", "needs.image.outputs.files",
    "github.token", "github.repository", "github.ref",
    "secrets.RELEASE_SIGNING_KEY", "secrets.RELEASE_PCR_KEY",
}
VARS = set()  # vars.* allowed: none
exprs = [e.strip() for e in re.findall(r"\$\{\{(.*?)\}\}", raw, re.S)]
ifs = [v for _, k, v in walk(w) if k == "if"]
for e in exprs:
    check(e in EXPRESSIONS, f"expression '{e}' is on the list")
for v in ifs:
    check(v in (TAG, PR), f"if '{v}' is one of the two triggers")
check(not any("[" in e for e in exprs + [str(v) for v in ifs]), "no [ ] indexing in an expression or if")
check(not re.search(r"(?i)\b(to|from)json\s*\(", raw), "no toJSON( or fromJSON( anywhere")
check(set(m.lower() for m in re.findall(r"(?i)\bvars\s*[.\[]\s*([A-Za-z0-9_]*)", raw)) <= VARS,
      f"no vars. use outside the allow-list {sorted(VARS)}")

# The release keys: the word secrets appears twice, in the two env entries of one step of the image
# job, and nowhere else (comments included).
SECRETS = {"RELEASE_SIGNING_KEY": "${{ secrets.RELEASE_SIGNING_KEY }}", "RELEASE_PCR_KEY": "${{ secrets.RELEASE_PCR_KEY }}"}
lines = [l.strip() for l in raw.splitlines() if re.search(r"(?i)secrets", l)]
check(lines == [f"{k}: {v}" for k, v in SECRETS.items()] and len(re.findall(r"(?i)secrets", raw)) == 2,
      "the word secrets only in the two env entries of the signing step")
image = jobs.get("image", {})
signing = [s for s in steps.get("image", []) if s.get("env") == SECRETS]
BUILD_IMAGE = "scripts/release/build-image.sh --torngatd dist/binaries/torngatd --formulas dist/formulas/torngat-formulas --pages dist/pages/torngat-pages.tar --out dist/image"
check(len(signing) == 1 and signing[0].get("run") == BUILD_IMAGE,
      "image: one step has the two release keys as its whole env, and runs build-image.sh as a release build")
check(image.get("environment") == "release", "image: environment release")
check(image.get("if") == TAG, f"image: only on a tag push ({TAG})")
for j in jobs:
    if j != "image":
        check("environment" not in jobs[j], f"{j}: no environment")
dry = jobs.get("image-dry-run", {})
check(dry.get("if") == PR, f"image-dry-run: only on a pull request ({PR})")
check(any(s.get("run") == BUILD_IMAGE + " --dev" for s in steps.get("image-dry-run", [])),
      "image-dry-run: build-image.sh --dev (throwaway keys)")
check(jobs.get("publish", {}).get("if") == TAG, "publish: only on a tag push")
for j in ("preflight", "binaries", "formulas", "pages"):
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
    if j != "preflight":
        check("preflight" in closure(j), f"{j}: needs preflight")
check({"binaries", "image"} <= closure("publish"), "publish: needs binaries and image")
check(all({"binaries", "formulas"} <= closure(j) for j in ("image", "image-dry-run")), "image jobs: need binaries and formulas")
check(all("pages" in closure(j) for j in ("image", "image-dry-run")), "image jobs: need pages")
co = [s for s in steps.get("preflight", []) if str(s.get("uses", "")).startswith("actions/checkout@")]
check(co and (co[0].get("with") or {}).get("fetch-depth") == 0, "preflight: full clone (fetch-depth 0, for origin/main)")
check(any(s.get("run") == "scripts/release/check.sh" for s in steps.get("preflight", [])),
      "preflight: runs scripts/release/check.sh")
check(any(s.get("run") == "scripts/release/build-binaries.sh dist/binaries" for s in steps.get("binaries", [])),
      "binaries: runs build-binaries.sh")
check(any(s.get("run") == "scripts/release/publish.sh dist" for s in steps.get("publish", [])), "publish: runs publish.sh")

for j in ("binaries", "image", "image-dry-run"):
    c = jobs.get(j, {}).get("container", {})
    check(c.get("image") == "${{ needs.preflight.outputs.container }}", f"{j}: the pinned container from scripts/release/debian.env")
    check(c.get("options") == ("--privileged" if j.startswith("image") else None),
          f"{j}: {'privileged' if j.startswith('image') else 'not privileged'}")
check(jobs.get("preflight", {}).get("outputs", {}).get("container") == "${{ steps.preflight.outputs.container }}",
      "preflight: hands on the container")

# The one switch: the host image is not attached (it has no way to log in yet).
check((w.get("env") or {}).get("ATTACH_HOST_IMAGE") == "no", "ATTACH_HOST_IMAGE: no, at the top of the workflow")
check(sum(k == "ATTACH_HOST_IMAGE" for _, k, _ in walk(w)) == 1, "ATTACH_HOST_IMAGE set in one place")# The whole shape: top-level keys, env and defaults, each job's keys and needs, and each job's
# complete step list (uses, with, env, run, name, if, shell, in order) as expected. Anything added,
# removed or changed (a step after signing, a shell: or start-up variable such as SHELLOPTS,
# BASH_ENV or LD_PRELOAD, services, another upload path or run id) is a difference.
CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
UPLOAD = "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9"
TOOLCHAIN = "dtolnay/rust-toolchain@d915a31d3cb64096b97269d1c7dd6373c82e7d31"
ATTEST = "actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6"
SETUP_GO = "actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5"
SETUP_NODE = "actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce"
# The files publish.sh attaches (not the host image while ATTACH_HOST_IMAGE is no), one per line.
SUBJECTS = "dist/binaries/torngat_*_x86_64-linux-musl\ndist/image/torngat-platform_*.raw\ndist/SHA256SUMS\n"
IMAGE_TOOLS = ("scripts/release/debian-setup.sh ca-certificates gh mkosi systemd-ukify systemd-repart erofs-utils "
               "sbsigntool efitools binutils mtools fdisk dosfstools jq openssl cpio zstd kmod apparmor")
TOKEN = {"GH_TOKEN": "${{ github.token }}"}


def download(*names):
    return "\n".join(f'gh run download "$GITHUB_RUN_ID" --repo "$GITHUB_REPOSITORY" --name {n} --dir dist/{n}' for n in names)


def checkout(**w):
    return {"uses": CHECKOUT, "with": dict(w, **{"persist-credentials": False})}


def upload(name):
    return {"uses": UPLOAD, "with": {"name": name, "path": f"dist/{name}/", "if-no-files-found": "error", "retention-days": 1}}


def take(*names):
    """The step that checks downloaded artifacts, each against the output of the job that made it."""
    return {"env": {n.upper(): "${{ needs.%s.outputs.files }}" % n for n in names},
            "run": "".join(f'scripts/release/take-files.sh dist/{n} "${n.upper()}"\n' for n in names)}


# Any job's token may be able to replace another job's artifact, so nothing downloaded is used unchecked.
for j in steps:
    for i, s in enumerate(steps[j]):
        got = re.findall(r"gh run download .* --name (\S+)", s.get("run", ""))
        if got:
            check(steps[j][i + 1:i + 2] == [take(*got)], f"{j}: the step after the download checks each artifact against its own job's output")
IMAGE_STEPS = [checkout(), {"run": IMAGE_TOOLS}, {"env": TOKEN, "run": download("binaries", "formulas", "pages") + "\n"},
               take("binaries", "formulas", "pages")]
EXPECTED_STEPS = {
    "preflight": [checkout(**{"fetch-depth": 0}), {"id": "preflight", "run": "scripts/release/check.sh"}],
    "binaries": [
        checkout(),
        {"run": "scripts/release/debian-setup.sh ca-certificates curl gcc libc6-dev pkg-config libtss2-dev binutils musl-tools"},
        {"uses": TOOLCHAIN, "with": {"toolchain": "1.98", "targets": "x86_64-unknown-linux-musl"}},
        {"id": "build", "run": "scripts/release/build-binaries.sh dist/binaries"},
        upload("binaries"),
    ],
    "formulas": [
        checkout(),
        {"uses": SETUP_GO, "with": {"go-version-file": "formulas/go.mod", "cache": False}},
        {"id": "build", "run": "scripts/release/build-formulas.sh dist/formulas"},
        upload("formulas"),
    ],
    "pages": [
        checkout(),
        {"uses": SETUP_NODE, "with": {"node-version-file": "web/.nvmrc", "package-manager-cache": False}},
        {"id": "build", "run": "scripts/release/build-pages.sh dist/pages"},
        upload("pages"),
    ],
    "image": IMAGE_STEPS + [
        {"name": "Build and sign with the release keys", "id": "build",
         "env": {"RELEASE_SIGNING_KEY": "${{ secrets.RELEASE_SIGNING_KEY }}", "RELEASE_PCR_KEY": "${{ secrets.RELEASE_PCR_KEY }}"},
         "run": BUILD_IMAGE},
        upload("image"),
    ],
    "image-dry-run": IMAGE_STEPS + [{"run": BUILD_IMAGE + " --dev"}],
    "publish": [
        checkout(),
        {"env": TOKEN, "run": download("binaries", "image") + "\n"},
        take("binaries", "image"),
        {"env": dict(TOKEN, GH_REPO="${{ github.repository }}"), "run": "scripts/release/publish.sh dist"},
        {"uses": ATTEST, "with": {"subject-path": SUBJECTS}},
    ],
}
# needs, explicitly: image does not rely on binaries needing preflight.
EXPECTED_NEEDS = {"preflight": [], "binaries": ["preflight"], "formulas": ["preflight"], "pages": ["preflight"],
                  "image": ["preflight", "binaries", "formulas", "pages"],
                  "image-dry-run": ["preflight", "binaries", "formulas", "pages"],
                  "publish": ["preflight", "binaries", "image"]}
JOB_KEYS = {"runs-on", "timeout-minutes", "permissions", "steps"}
EXPECTED_JOB_KEYS = {
    "preflight": JOB_KEYS | {"outputs"},
    "binaries": JOB_KEYS | {"needs", "container", "outputs"},
    "formulas": JOB_KEYS | {"needs", "outputs"},
    "pages": JOB_KEYS | {"needs", "outputs"},
    "image": JOB_KEYS | {"needs", "if", "environment", "container", "outputs"},
    "image-dry-run": JOB_KEYS | {"needs", "if", "container"},
    "publish": JOB_KEYS | {"needs", "if", "concurrency"},
}
CONTAINER = "${{ needs.preflight.outputs.container }}"
EXPECTED_CONTAINER = {"binaries": {"image": CONTAINER},
                      "image": {"image": CONTAINER, "options": "--privileged"},
                      "image-dry-run": {"image": CONTAINER, "options": "--privileged"}}
for j in ("binaries", "formulas", "pages", "image"):
    check(jobs.get(j, {}).get("outputs") == {"files": "${{ steps.build.outputs.files }}"}, f"{j}: its output is the digests of its files, nothing else")
EXPECTED_TIMEOUT = {"preflight": 10, "binaries": 60, "formulas": 15, "pages": 15, "image": 120, "image-dry-run": 120, "publish": 30}
# One publish at a time per tag, never cancelled.
check(jobs.get("publish", {}).get("concurrency") == {"group": "release-publish-${{ github.ref }}", "cancel-in-progress": False},
      "publish: concurrency group per tag ref, no cancel-in-progress")
check(set(w) == {"name", True, "permissions", "env", "defaults", "jobs"} or set(w) == {"name", "on", "permissions", "env", "defaults", "jobs"},
      "top level: only name, on, permissions, env, defaults, jobs")
check(w.get("env") == {"ATTACH_HOST_IMAGE": "no"}, "top-level env: ATTACH_HOST_IMAGE only")
check(w.get("defaults") == {"run": {"shell": "bash"}}, "defaults: run.shell bash, nothing else")
for j in EXPECTED_STEPS:
    job = jobs.get(j, {})
    check(set(job) == EXPECTED_JOB_KEYS[j], f"{j}: job keys exactly {sorted(EXPECTED_JOB_KEYS[j])} (no env, defaults, services)")
    check(needs(j) == EXPECTED_NEEDS[j], f"{j}: needs exactly {EXPECTED_NEEDS[j]}")
    check(job.get("runs-on") == "ubuntu-latest", f"{j}: runs on ubuntu-latest")
    check(job.get("timeout-minutes") == EXPECTED_TIMEOUT[j], f"{j}: timeout-minutes {EXPECTED_TIMEOUT[j]}")
    if j in EXPECTED_CONTAINER:
        check(job.get("container") == EXPECTED_CONTAINER[j],
              f"{j}: container block exactly {EXPECTED_CONTAINER[j]} (no volumes, env, credentials, ports)")
    check(steps.get(j) == EXPECTED_STEPS[j], f"{j}: the complete step list as expected")
check(not any(k == "shell" and where[-1:] != ("run",) for where, k, _ in walk(w)), "no shell: on a step or job")
runs = [s.get("run", "") for j in steps for s in steps[j]]
dl = [l for r in runs for l in r.splitlines() if "gh run download" in l]
check(dl and all(re.fullmatch(r'gh run download "\$GITHUB_RUN_ID" --repo "\$GITHUB_REPOSITORY" --name (binaries|formulas|pages|image) --dir dist/\1', l) for l in dl),
      "gh run download only from this run (GITHUB_RUN_ID), into dist/")
paths = {(s.get("with") or {}).get("path") for j in steps for s in steps[j] if str(s.get("uses", "")).startswith("actions/upload-artifact@")}
check(paths == {"dist/binaries/", "dist/formulas/", "dist/pages/", "dist/image/"}, "uploads only dist/binaries/, dist/formulas/, dist/pages/ and dist/image/")
check(all((s.get("with") or {}).get("retention-days") == 1 for j in steps for s in steps[j]
          if str(s.get("uses", "")).startswith("actions/upload-artifact@")), "uploads kept 1 day (retention-days: 1)")
# The attestation: one step, in publish only, after publish.sh, on exactly the attached files.
attest = [(j, i) for j in steps for i, s in enumerate(steps[j]) if str(s.get("uses", "")).startswith("actions/attest@")]
pub = [i for i, s in enumerate(steps.get("publish", [])) if s.get("run") == "scripts/release/publish.sh dist"]
check(len(attest) == 1 and attest[0][0] == "publish" and pub and attest[0][1] > pub[0],
      "publish: one attestation step, after publish.sh, and none elsewhere")
check([(steps[j][i].get("with") or {}) for j, i in attest] == [{"subject-path": SUBJECTS}],
      "publish: attests exactly the CLI, the platform extension and SHA256SUMS (not the host image)")
check(all(set(steps[j][i]) == {"uses", "with"} and set(steps[j][i].get("with") or {}) == {"subject-path"} for j, i in attest),
      "attestation step: no input but subject-path, no other key")
PY
# static FILE: the static checks of FILE, in $static; fails if any check fails or Python stops.
static() {
  local rc=0
  static=$(python3 -I -c "$py" "$1" .github/workflows 2>"$tmp/py.err") || rc=$?
  if [ "$rc" != 0 ]; then
    static+=$'\nfail\tthe static checks ran to the end (python3 with PyYAML): '$(tr '\n' ' ' <"$tmp/py.err")
  fi
  static=${static#$'\n'}
  ! grep -q '^fail' <<<"$static"
}
static .github/workflows/release.yml || true
while IFS=$'\t' read -r got label; do report pass "$got" "release.yml: $label"; done <<<"$static"

# The static checks catch these changes (each applied alone to a copy of release.yml).
# mutant LABEL SED-SCRIPT [SED-OPTION] [CHECK]: -z for a script that spans lines (the file is one
# buffer). With CHECK, the check of that label must be among those that fail: the complete step lists
# refuse nearly every change, so this shows that a rule works by itself.
mutant() {
  local m=$tmp/mutant.yml got=pass
  sed ${3:+"$3"} -e "$2" .github/workflows/release.yml >"$m"
  if cmp -s "$m" .github/workflows/release.yml; then got="unchanged: the mutation does not apply"
  elif static "$m"; then got="not caught"
  elif grep -q 'ran to the end' <<<"$static"; then got="Python stopped, not a check: $(tail -n1 <<<"$static")"
  elif [ -n "${4:-}" ] && ! grep -qxF "fail"$'\t'"$4" <<<"$static"; then got="not caught by: $4"
  fi
  report pass "$got" "release.yml mutant caught: $1"

}
bin_run='        run: scripts/release/build-binaries.sh dist/binaries'
with_env() { # RUN-LINE ENV-LINE: a sed script giving that step that env entry
  printf 's|^%s$|&\\n        env:\\n          %s|' "$1" "$2"
}
mutant 'toJSON(secrets) in the binaries job' "$(with_env "$bin_run" 'X: ${{ toJSON(secrets) }}')"
mutant "secrets['RELEASE_PCR_KEY'] in the binaries job" "$(with_env "$bin_run" "X: \${{ secrets['RELEASE_PCR_KEY'] }}")"
mutant 'SECRETS.RELEASE_PCR_KEY (upper case) in the binaries job' "$(with_env "$bin_run" 'X: ${{ SECRETS.RELEASE_PCR_KEY }}')"
mutant 'secrets.RELEASE_PCR_KEY in the binaries job' "$(with_env "$bin_run" 'X: ${{ secrets.RELEASE_PCR_KEY }}')"
mutant 'a vars. value in the binaries job' "$(with_env "$bin_run" 'X: ${{ vars.SOMETHING }}')"
mutant "github['head_ref'] in the binaries job" "$(with_env "$bin_run" "X: \${{ github['head_ref'] }}")"
mutant 'fromJSON() in a container image' 's|image: ${{ needs.preflight.outputs.container }}|image: ${{ fromJSON(needs.preflight.outputs.container) }}|'
mutant 'a release key as an upload name in the image job' '0,/name: image$/s//name: ${{ secrets.RELEASE_PCR_KEY }}/'
mutant 'the word secrets in a comment' 's|^  # The only job that can read|  # secrets: the only job that can read|'
mutant 'a ${{ }} in a run script' 's|--out dist/image --dev$|--out ${{ github.token }} --dev|'
mutant 'environment release on the dry run' 's|^  image-dry-run:$|&\n    environment: release|'
mutant 'pull_request_target trigger' 's|^  pull_request:$|  pull_request_target:|'
mutant 'an action pinned to a tag' 's|dtolnay/rust-toolchain@d915a31d3cb64096b97269d1c7dd6373c82e7d31|dtolnay/rust-toolchain@v1|'
mutant 'an action at a SHA not pinned elsewhere' 's|rust-toolchain@d915a31d3cb64096b97269d1c7dd6373c82e7d31|rust-toolchain@0123456789abcdef0123456789abcdef01234567|'
mutant 'a cache setting' 's|^          targets: x86_64-unknown-linux-musl$|&\n          cache: true|'
mutant 'a plain actions/cache step' 's|^      - uses: dtolnay/rust-toolchain@d915a31d3cb64096b97269d1c7dd6373c82e7d31.*|      - uses: actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0|'
mutant 'an actions/cache/restore step' 's|^      - uses: dtolnay/rust-toolchain@d915a31d3cb64096b97269d1c7dd6373c82e7d31.*|      - uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0|'
mutant 'an actions/cache/save step' 's|^      - uses: dtolnay/rust-toolchain@d915a31d3cb64096b97269d1c7dd6373c82e7d31.*|      - uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0|'
mutant 'actions/cache named in a comment' 's|^      - run: scripts/release/build-image.sh .* --dev$|& # actions/cache|'
keys='no cache settings anywhere but cache: false and package-manager-cache: false (keys named *cache*)'
text='no actions/cache and no cache: input but the line cache: false anywhere in the text (docs/RELEASING.md: no cache is used)'
off='^          cache: false$'
mutant 'setup-go with cache: true' "s|$off|          cache: true|" '' "$keys"
mutant 'setup-go with cache: true (the text rule)' "s|$off|          cache: true|" '' "$text"
mutant 'setup-go with an expression for cache' "s|$off|          cache: \${{ github.ref != '' }}|" '' "$keys"
mutant 'setup-go with cache: "false", a string' "s|$off|          cache: \"false\"|" '' "$keys"
mutant 'setup-go with cache: no, another word for false' "s|$off|          cache: no|" '' "$text"
mutant 'setup-go without a cache setting (it caches by default)' "/$off/d" '' 'setup-go: always with cache: false'
mutant 'setup-go with a cache path beside cache: false' "s|$off|&\n          cache-dependency-path: formulas/go.sum|" '' "$keys"
go_step='      - uses: actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5\n        with:\n          go-version-file: formulas/go.mod\n          cache: false'
once='setup-go: once, in the job formulas'
mutant "Go's tools in the binaries job" "0,/^      - id: build\$/s||$go_step\n&|" '' "$once"
mutant "Go's tools in the image job" "s|^      - name: Build and sign with the release keys\$|$go_step\n&|" '' "$once"
mutant 'the newest Go instead of the one in go.mod' 's|^          go-version-file: formulas/go.mod$|          go-version: stable|'
mutant 'setup-node with a cache of pnpm' 's|^          package-manager-cache: false$|&\n          cache: pnpm|' '' "$keys"
mutant 'setup-node without its cache setting' '/^          package-manager-cache: false$/d' '' 'setup-node: always with package-manager-cache: false'
mutant 'setup-node with package-manager-cache: true' 's|^          package-manager-cache: false$|          package-manager-cache: true|' '' "$keys"
node_step='      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce\n        with:\n          node-version-file: web/.nvmrc\n          package-manager-cache: false'
mutant "Node's tools in the image job" "s|^      - name: Build and sign with the release keys\$|$node_step\n&|" '' 'setup-node: once, in the job pages'
mutant 'environment release on the pages job' 's|^  pages:$|&\n    environment: release|'
mutant 'a release key in the pages job' \
  "$(with_env '        run: scripts/release/build-pages.sh dist/pages' 'X: ${{ secrets.RELEASE_PCR_KEY }}')"
mutant 'pages removed from the needs of the image jobs' 's|^    needs: \[preflight, binaries, formulas, pages\]$|    needs: [preflight, binaries, formulas]|'
mutant 'image without the check of pages' '/take-files.sh dist.pages/d' '' "image: the step after the download checks each artifact against its own job's output"
mutant 'an image build without the pages' 's| --pages dist/pages/torngat-pages.tar||'
mutant 'actions write on the formulas job' '/^  formulas:$/,/^    steps:$/s|^      contents: read$|&\n      actions: write|'
mutant 'environment release on the formulas job' 's|^  formulas:$|&\n    environment: release|'
mutant 'a release key in the formulas job' \
  "$(with_env '        run: scripts/release/build-formulas.sh dist/formulas' 'X: ${{ secrets.RELEASE_PCR_KEY }}')"
mutant 'formulas removed from the needs of the image jobs' 's|^    needs: \[preflight, binaries, formulas, pages\]$|    needs: [preflight, binaries, pages]|'
for j in image image-dry-run publish; do
  taken="$j: the step after the download checks each artifact against its own job's output"
  in_job="/^  $j:\$/,/^      - .*\\(build-image\\|Build and sign\\|attest@\\)/"
  mutant "$j without the check of binaries" "$in_job{/take-files.sh dist.binaries/d}" '' "$taken"
  mutant "$j: an output of formulas used for binaries" "${in_job}s/needs.binaries.outputs/needs.formulas.outputs/" '' "$taken"
  mutant "$j: a list written by hand for binaries" "${in_job}s/^          BINARIES: .*/          BINARIES: torngatd=0/" '' "$taken"
done
mutant 'image without the check of formulas' '/take-files.sh dist.formulas/d' '' "image: the step after the download checks each artifact against its own job's output"
mutant 'publish without the check of image' '/take-files.sh dist.image/d' '' "$taken"
mutant 'publish: the digests of binaries used for image' 's/needs.image.outputs/needs.binaries.outputs/' '' "$taken"
mutant 'publish: the check after publish.sh' \
  's|\(      - env:\n          BINARIES:[^\n]*\n          IMAGE:[^\n]*\n        run: .\n[^\n]*\n[^\n]*\n\)\(      - env:\n[^-]*publish.sh dist\n\)|\2\1|' -z "$taken"
mutant 'binaries without its digests as output' '0,/^      files: /{/^      files: /d}' '' 'binaries: its output is the digests of its files, nothing else'
mutant 'an image build without the formula program' 's| --formulas dist/formulas/torngat-formulas||'
mutant 'a wider permission on publish' '/^  publish:$/,/^    steps:$/s|^      actions: read$|      actions: write|'
mutant 'image job on every event' '0,/^    if: github.event_name == .push. && github.ref_type == .tag.$/s//    if: always()/'
mutant 'ATTACH_HOST_IMAGE yes' 's|^  ATTACH_HOST_IMAGE: "no"$|  ATTACH_HOST_IMAGE: "yes"|'
mutant 'an extra step after signing in image' \
  's|^        run: scripts/release/build-image.sh .* --out dist/image$|&\n      - run: ls /dev/shm|'
mutant 'shell: bash -x {0} on the signing step' 's|^      - name: Build and sign with the release keys$|&\n        shell: bash -x {0}|'
mutant 'defaults.run.shell: bash -x' 's|^    shell: bash$|    shell: bash -x|'
mutant 'top-level SHELLOPTS: xtrace' 's|^env:$|&\n  SHELLOPTS: xtrace|'
mutant 'top-level LD_PRELOAD' 's|^env:$|&\n  LD_PRELOAD: /tmp/x.so|'
mutant 'job-level BASH_ENV in image' 's|^    environment: release$|&\n    env:\n      BASH_ENV: /tmp/x|'
mutant 'an extra step in publish that undrafts' \
  's|^        run: scripts/release/publish.sh dist$|&\n      - env:\n          GH_TOKEN: ${{ github.token }}\n        run: gh release edit "$GITHUB_REF_NAME" --draft=false|'
mutant 'gh run download from another run id' '0,/"\$GITHUB_RUN_ID"/s//123456789/'
mutant 'a services container in image' 's|^    environment: release$|&\n    services:\n      helper:\n        image: busybox|'
mutant 'uploading /dev/shm/' 's|^          path: dist/image/$|          path: /dev/shm/|'
mutant 'preflight removed from image.needs' '0,/^    needs: \[preflight, binaries, formulas, pages\]$/s//    needs: [binaries, formulas, pages]/'
mutant 'volumes ["/:/host"] in image.container' 's|^      options: --privileged$|&\n      volumes: ["/:/host"]|'
mutant 'env BASH_ENV in image.container' 's|^      options: --privileged$|&\n      env:\n        BASH_ENV: /tmp/x|'
mutant 'credentials in image.container' 's|^      options: --privileged$|&\n      credentials:\n        username: x\n        password: y|'
mutant 'publish timeout 30 changed to 3000' 's|^    timeout-minutes: 30$|    timeout-minutes: 3000|'
mutant 'publish concurrency cancels in progress' 's|^      cancel-in-progress: false$|      cancel-in-progress: true|'
mutant 'artifacts kept 7 days' '0,/retention-days: 1$/s//retention-days: 7/'
attest=actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6
mutant 'the attest action on a tag' "s|$attest|actions/attest@v4.2.2|"
mutant 'the attest action at another SHA' "s|$attest|actions/attest@0123456789abcdef0123456789abcdef01234567|"
mutant 'id-token and attestations write on the binaries job' \
  '/^  binaries:$/,/^    steps:$/s|^      contents: read$|&\n      id-token: write\n      attestations: write|'
mutant 'id-token and attestations write on the image job' \
  '/^  image:$/,/^    steps:$/s|^      actions: read$|&\n      id-token: write\n      attestations: write|'
mutant 'a third extra permission on publish' 's|^      attestations: write$|&\n      packages: write|'
mutant 'the attest step before publish.sh' \
  's|\(      - env:\n[^-]*run: scripts/release/publish.sh dist\n\)\(\(      #[^\n]*\n\)*\)\(      - uses: actions/attest@[^\n]*\n\(        [^\n]*\n\)*\)|\2\4\1|' -z
mutant 'an extra subject path that takes the host image' 's|^            dist/SHA256SUMS$|&\n            dist/image/*.raw|'
mutant 'the attest step in the image job' \
  "s|^        run: scripts/release/build-image.sh .* --out dist/image\$|&\n      - uses: $attest\n        with:\n          subject-path: dist/image/*.raw|"
mutant 'a second attest step in publish' \
  "s|^            dist/SHA256SUMS\$|&\n      - uses: $attest\n        with:\n          subject-path: dist/image/*.raw|"
mutant 'an extra input on the attest step' 's|^          subject-path: [|]$|          show-summary: false\n&|'
mutant 'a subject path removed (the platform extension)' '\|^            dist/image/torngat-platform_\*\.raw$|d'
mutant 'image removed from publish.needs' 's|^    needs: \[preflight, binaries, image\]$|    needs: [preflight, binaries]|'
mutant 'id-token write on the image-dry-run job' '/^  image-dry-run:$/,/^    steps:$/s|^      actions: read$|&\n      id-token: write|'
mutant 'id-token write on the preflight job' '/^  preflight:$/,/^    steps:$/s|^      contents: read$|&\n      id-token: write|'

# inrepo DIR COMMAND...: COMMAND with lib.sh's functions, for the checkout at DIR.
inrepo() { (repo=$1; shift; . "$repo/scripts/release/lib.sh"; "$@"); }
# The pins in the repository: what the workflow builds in.
inrepo "$root" debian_setting DEBIAN_IMAGE >/dev/null 2>&1 && got=pass || got=fail
report pass "$got" "scripts/release/debian.env: DEBIAN_IMAGE filled in (debian:trixie@sha256:<digest>)"
inrepo "$root" debian_setting DEBIAN_SNAPSHOT >/dev/null 2>&1 && got=pass || got=fail
report pass "$got" "scripts/release/debian.env: DEBIAN_SNAPSHOT filled in (YYYYMMDDTHHMMSSZ)"
for f in .github/workflows/ci.yml scripts/ci-local.sh; do
  got=fail; grep -qE '^[ -]*(run: )?scripts/test-release-workflow\.sh( |$)' "$f" && got=pass
  report pass "$got" "$f runs scripts/test-release-workflow.sh"
done

# --- A copy of the repository for the helpers ------------------------------------------------------
# tree NAME: $t, a new copy of the files the helpers read, with a filled-in debian.env.
version=$(inrepo "$root" workspace_version) name=$(inrepo "$root" release_name)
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
  inrepo "$t" valid_version "$2" && got=pass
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
mode() { GITHUB_EVENT_NAME=$1 GITHUB_REF_TYPE=$2 inrepo "$t" release_mode 2>&1; }
ok 'mode: tag push is a release' test "$(mode push tag)" = release
ok 'mode: pull request is a dry run' test "$(mode pull_request branch)" = dry-run
run fail 'mode: branch push refused' 'tag push or a pull request' mode push branch
run fail 'mode: workflow_dispatch refused' 'tag push or a pull request' mode workflow_dispatch tag
run fail 'mode: no event refused' 'tag push or a pull request' mode '' ''
switch() { ATTACH_HOST_IMAGE=$1 inrepo "$t" eval 'attach_host_image && echo yes || echo no' 2>&1; }
ok 'switch: yes attaches' test "$(switch yes)" = yes
ok 'switch: no does not' test "$(switch no)" = no
run fail 'switch: YES refused' 'must be yes or no' switch YES
run fail 'switch: true refused' 'must be yes or no' switch true
run fail 'switch: empty refused' 'must be yes or no' switch ''
setting() { inrepo "$t" debian_setting "$1"; }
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
# The caller's git configuration (signing, hooks, default branch) does not apply.
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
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
name=$name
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
# Every tool build-image.sh, lib.sh and the stub start goes through a wrapper first, which logs in
# $STUB_LOG/children its name and whether any RELEASE_* variable is in its environment (never a
# value), then runs the real tool from $REAL_PATH. The wrapper for id answers $STUB_UID instead; the
# one for mktemp also logs the path it made.
bin=$tmp/stubs-image
mkdir -p "$bin"
cat >"$bin/wrapper" <<'STUB'
#!/bin/bash
name=${0##*/}
vars=$(compgen -e RELEASE_ || true)
seen=clean
[ -z "$vars" ] || seen=RELEASE
echo "$name $seen" >>"$STUB_LOG/children"
if [ "$name" = id ]; then echo "${STUB_UID:-0}"; exit 0; fi
IFS=: read -ra dirs <<<"$REAL_PATH"
for d in "${dirs[@]}"; do [ -x "$d/$name" ] && [ ! -d "$d/$name" ] && real=$d/$name && break; done
if [ "$name" = mktemp ]; then
  made=$("$real" "$@") || exit
  echo "$made" >>"$STUB_LOG/mktemp"
  echo "$made"
  exit 0
fi
exec "$real" "$@"
STUB
chmod +x "$bin/wrapper"
for c in id dirname sed grep wc cut cat mktemp stat base64 install mkdir mv rm sha256sum; do
  ln -s wrapper "$bin/$c"
done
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
chmod +x "$t/image/build.sh"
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
    PATH="$bin:$PATH" REAL_PATH="$PATH" STUB_LOG="$l" ATTACH_HOST_IMAGE=no GITHUB_OUTPUT="$l/output" "${e[@]}" \
    "$t/scripts/release/build-image.sh" --torngatd /x/torngatd --formulas /x/torngat-formulas --pages /x/torngat-pages.tar \
    --out "$t/dist" "$@"
  # The output never has a key (checked for every case at the end).
  [[ $out != *"$sk"* && $out != *"$pk"* ]] || echo "$label" >>"$tmp/leaks"
}
ran() { [ -e "$l/args" ]; }
removed() { [ -s "$l/keys" ] && [ ! -e "$(cat "$l/keys")" ]; }
img pass 'release' '' RELEASE_SIGNING_KEY="$sk" RELEASE_PCR_KEY="$pk" --
ok 'build-image: release: image/build.sh got only --torngatd, --formulas, --pages and --keys (no --dev, no --zfs)' \
  test "$(cat "$l/args")" = "--torngatd
/x/torngatd
--formulas
/x/torngat-formulas
--pages
/x/torngat-pages.tar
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
ok 'build-image: release: no program started gets a RELEASE_ variable' test "$(grep -c ' RELEASE$' "$l/children")" = 0
ok 'build-image: release: dirname, sed, id, mktemp, stat, base64 and install went through the check' \
  test "$(cut -d' ' -f1 "$l/children" | sort -u | grep -cxE 'dirname|sed|id|mktemp|stat|base64|install')" = 7
ok 'build-image: release: no key in image/build.sh'"'"'s environment' \
  test "$(grep -cF -e "$sk" -e "$pk" "$l/env")" = 0
ok 'build-image: release: the key directory is removed' removed
ok 'build-image: release: the extension is handed on' test -f "$t/dist/torngat-platform_$version.raw"
ok 'build-image: release: the host image is not (ATTACH_HOST_IMAGE=no)' test ! -e "$t/dist/torngat_$version.raw"
img pass 'release, ATTACH_HOST_IMAGE=yes' '' RELEASE_SIGNING_KEY="$sk" RELEASE_PCR_KEY="$pk" ATTACH_HOST_IMAGE=yes --
ok 'build-image: ATTACH_HOST_IMAGE=yes: the host image is handed on' test -f "$t/dist/torngat_$version.raw"
ok 'build-image: the digest of each file handed on as the output' test "$(cat "$l/output")" = \
  "files=torngat-platform_$version.raw=$(sum "$t/dist/torngat-platform_$version.raw") torngat_$version.raw=$(sum "$t/dist/torngat_$version.raw")"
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
img fail 'release without the formula program: refused' 'usage: build-image.sh --torngatd PATH --formulas PATH' \
  RELEASE_SIGNING_KEY="$sk" RELEASE_PCR_KEY="$pk" -- --formulas ''
ok 'build-image: no formula program: image/build.sh not run' eval '! ran'
img fail 'release without the pages: refused' 'usage: build-image.sh --torngatd PATH --formulas PATH --pages TAR' \
  RELEASE_SIGNING_KEY="$sk" RELEASE_PCR_KEY="$pk" -- --pages ''
ok 'build-image: no pages: image/build.sh not run' eval '! ran'
ok 'build-image: no program started in any case gets a RELEASE_ variable' \
  test "$(cat "$tmp"/log*/children | grep -c ' RELEASE$')" = 0
ok "build-image: no case's output holds a key" test ! -s "$tmp/leaks"
left() { local d; while IFS= read -r d; do [ ! -e "$d" ] || return 1; done < <(cat "$tmp"/log*/mktemp); }
ok 'build-image: no key directory made in any case is left, refused ones included' left

# --- publish.sh ----------------------------------------------------------------------------------
# A stub gh: one line per call in $STUB_LOG/calls (arguments joined by |, the notes file as NOTES,
# its text kept in $STUB_LOG/notes). The release is the directory $STUB_REL: state (none, draft or
# published), author, and assets (one name per line). release create makes a draft by
# github-actions[bot] with no file; release upload adds the files' names. STUB_FAIL=upload makes
# the upload fail after the first file; STUB_FAIL=view makes view fail with a server error.
tree publish
bin=$tmp/stubs-publish
mkdir -p "$bin"
cat >"$bin/gh" <<'STUB'
#!/usr/bin/env bash
args=() prev=
for a; do
  if [ "$prev" = --notes-file ]; then cp "$a" "$STUB_LOG/notes"; a=NOTES; fi
  args+=("$a"); prev=$a
done
(IFS='|'; echo "${args[*]}") >>"$STUB_LOG/calls"
r=$STUB_REL
case $1:$2 in
  release:view)
    [ "${STUB_FAIL:-}" != view ] || { echo "HTTP 502: Bad Gateway (https://api.github.com/graphql)" >&2; exit 1; }
    case $(cat "$r/state") in
      none) echo "release not found" >&2; exit 1 ;;
      draft) echo true ;;
      published) echo false ;;
    esac
    cat "$r/author" "$r/assets" ;;
  release:create) echo draft >"$r/state"; echo 'github-actions[bot]' >"$r/author"; : >"$r/assets" ;;
  release:upload)
    shift 4 # release upload TAG --clobber
    for f; do
      grep -qxF "${f##*/}" "$r/assets" || echo "${f##*/}" >>"$r/assets"
      [ "${STUB_FAIL:-}" != upload ] || { echo "upload failed" >&2; exit 1; }
    done ;;
esac
STUB
chmod +x "$bin/gh"
d=$t/dist r=$t/release
cli=torngat_${version}_x86_64-linux-musl ext=torngat-platform_$version.raw host=torngat_$version.raw
# pub WANT LABEL MESSAGE-PART [VAR=VALUE...]: publish.sh on $d, with a tag push of v<version>.
pub() {
  local want=$1 label=$2 part=$3
  shift 3
  n=$((n + 1)); l=$tmp/log$n; mkdir "$l"; : >"$l/calls"
  run "$want" "publish: $label" "$part" env PATH="$bin:$PATH" STUB_LOG="$l" STUB_REL="$r" \
    GITHUB_EVENT_NAME=push GITHUB_REF_TYPE=tag GITHUB_REF_NAME="v$version" ATTACH_HOST_IMAGE=no "$@" \
    "$t/scripts/release/publish.sh" "$d"
}
# release STATE AUTHOR ASSET...: the release as gh would show it.
release() {
  mkdir -p "$r"; echo "$1" >"$r/state"; echo "$2" >"$r/author"; shift 2
  printf '%s\n' "$@" | sed '/^$/d' >"$r/assets"
}
dist() { # make the dist directory: CLI and extension, and the host image with "host"; no release yet
  rm -rf "$d"; mkdir -p "$d/binaries" "$d/image"
  echo cli >"$d/binaries/$cli"; echo torngatd >"$d/binaries/torngatd"; echo ext >"$d/image/$ext"
  [ "${1:-}" != host ] || echo host >"$d/image/$host"
  release none ''
}
view="release|view|v$version|--json|isDraft,author,assets|--jq|.isDraft, .author.login, .assets[].name"
text="--title|Torngat $version ($name)|--notes-file|NOTES"
upload="release|upload|v$version|--clobber|$d/binaries/$cli|$d/image/$ext|$d/SHA256SUMS"
dist
pub pass 'release' ''
ok 'publish: no release yet: a draft for the tag, titled with the version and name, then the CLI, the extension and SHA256SUMS' \
  test "$(cat "$l/calls")" = "$view
release|create|v$version|--draft|--verify-tag|$text
$upload"
ok 'publish: the notes are the changelog section' test "$(cat "$l/notes")" = "$(scripts/release/changelog.sh "$version")"
ok 'publish: SHA256SUMS has the two files, by name' test "$(cut -d' ' -f3 "$d/SHA256SUMS")" = "$cli
$ext"
ok 'publish: SHA256SUMS checks out' eval '(cd "$d/binaries" && grep " $cli\$" ../SHA256SUMS | sha256sum -c --quiet) &&
  (cd "$d/image" && grep " $ext\$" ../SHA256SUMS | sha256sum -c --quiet)'
ok 'publish: SHA256SUMS is printed to the log' eval '[[ $out == *"$(cat "$d/SHA256SUMS")"* ]]'
dist
pub fail 'first attempt, the upload fails after one file' 'upload failed' STUB_FAIL=upload
ok 'publish: the failed attempt left a draft by github-actions[bot] with one file' \
  test "$(cat "$r/state" "$r/author" "$r/assets")" = "draft
github-actions[bot]
$cli"
pub pass 'rerun after a failed attempt' ''
ok 'publish: rerun: the draft gets its title and text again and the files replaced, no second release' \
  test "$(cat "$l/calls")" = "$view
release|edit|v$version|$text
$upload"
release draft 'github-actions[bot]' "$cli" "$ext" SHA256SUMS
pub pass 'rerun on a complete draft of this workflow' ''
release draft 'github-actions[bot]' "$cli" evil.sh
pub fail 'draft with a file this workflow does not attach' "has a file this workflow does not attach, 'evil.sh': inspect"
ok 'publish: foreign file: nothing changed' test "$(cat "$l/calls")" = "$view"
release draft 'github-actions[bot]' "$host"
pub fail 'draft with the host image while ATTACH_HOST_IMAGE=no' "does not attach, '$host'"
release draft someone "$cli"
pub fail 'draft made by someone else' "was made by 'someone', not by this workflow: inspect"
ok 'publish: foreign author: nothing changed' test "$(cat "$l/calls")" = "$view"
release none ''
pub fail 'gh cannot read the release (server error)' 'HTTP 502' STUB_FAIL=view
ok 'publish: view error: gh'"'"'s error shown, no release made' \
  eval '[[ $out == *"cannot read the release for v$version"* ]] && test "$(cat "$l/calls")" = "$view"'
release published 'github-actions[bot]' "$cli" "$ext" SHA256SUMS
pub fail 'a published release for the tag' 'a published release for v'"$version"' exists already'
ok 'publish: published release: nothing changed' test "$(cat "$l/calls")" = "$view"
dist host
pub fail 'host image there with ATTACH_HOST_IMAGE=no' 'ATTACH_HOST_IMAGE is no'
ok 'publish: host image with the switch off: gh not run' test ! -s "$l/calls"
pub pass 'ATTACH_HOST_IMAGE=yes' '' ATTACH_HOST_IMAGE=yes
ok 'publish: ATTACH_HOST_IMAGE=yes: the host image is attached and in SHA256SUMS' \
  eval 'tail -n1 "$l/calls" | grep -qF "|$d/image/$host|" && grep -q " $host\$" "$d/SHA256SUMS"'
dist
pub fail 'ATTACH_HOST_IMAGE=yes without the host image' "missing $d/image/$host" ATTACH_HOST_IMAGE=yes
pub fail 'ATTACH_HOST_IMAGE neither yes nor no' 'must be yes or no' ATTACH_HOST_IMAGE=
rm "$d/binaries/$cli"
pub fail 'no CLI' "missing $d/binaries/$cli"
ok 'publish: missing file: gh not run' test ! -s "$l/calls"
dist
pub fail 'tag of another version' "the tag is not v$version" GITHUB_REF_NAME=v2026.9.9
pub fail 'pull request' 'only a version tag' GITHUB_EVENT_NAME=pull_request
ok 'publish: pull request: gh not run' test ! -s "$l/calls"

# --- build-binaries.sh ---------------------------------------------------------------------------
# A stub cargo that "builds" by copying: torngatd from $STUB_DAEMON, the CLI from $STUB_CLI.
tree binaries
bin=$tmp/stubs-binaries
mkdir -p "$bin"
cat >"$bin/cargo" <<'STUB'
#!/usr/bin/env bash
echo "$*" >>"$STUB_LOG/cargo"
echo "${CC_x86_64_unknown_linux_musl-unset}" >>"$STUB_LOG/musl-cc"
echo "${AWS_LC_SYS_USE_SYSTEM-unset} ${AWS_LC_SYS_USE_SYSTEM_x86_64_unknown_linux_gnu-unset} ${AWS_LC_SYS_USE_SYSTEM_x86_64_unknown_linux_musl-unset}" >>"$STUB_LOG/aws-lc"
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
  # A system AWS-LC asked for in the environment, plain and per target: the script must override it.
  run "$1" "binaries: $2" "$3" env -u CC_x86_64_unknown_linux_musl AWS_LC_SYS_USE_SYSTEM=1 \
    AWS_LC_SYS_USE_SYSTEM_x86_64_unknown_linux_gnu=1 AWS_LC_SYS_USE_SYSTEM_x86_64_unknown_linux_musl=1 \
    PATH="$bin:$PATH" STUB_LOG="$l" STUB_DAEMON="$(command -v bash)" STUB_CLI="$4" GITHUB_OUTPUT="$l/output" \
    "$t/scripts/release/build-binaries.sh" "$t/out"
}
bins pass 'static CLI' '' "$tmp/static"
ok 'binaries: both built from Cargo.lock as committed (--locked), the CLI for musl' test "$(cat "$l/cargo")" = \
  "build --release --locked -p torngatd
build --release --locked -p torngat-cli --target x86_64-unknown-linux-musl"
ok 'binaries: C code for musl compiled with musl-gcc, for the CLI build only' test "$(cat "$l/musl-cc")" = \
  "unset
musl-gcc"
ok 'binaries: AWS-LC from source in both builds (AWS_LC_SYS_USE_SYSTEM=0, per-target forms cleared)' \
  test "$(cat "$l/aws-lc")" = "0 unset unset
0 unset unset"
ok 'binaries: the CLI by its release name, and torngatd' \
  test "$(cd "$t/out" && ls)" = "torngat_${version}_x86_64-linux-musl
torngatd"
ok 'binaries: the digest of each as the output' \
  test "$(cat "$l/output")" = "files=torngat_${version}_x86_64-linux-musl=$(sum "$tmp/static") torngatd=$(sum "$(command -v bash)")"
bins fail 'dynamically linked CLI' 'not a static executable' "$(command -v bash)"
bins fail 'CLI that is not an executable' 'not a static executable' "$t/Cargo.toml"
ok 'binaries: refused CLI: nothing handed on' test ! -e "$t/out"

# --- build-formulas.sh, take-files.sh -------------------------------------------------------------
# A stub go of version $STUB_GO that "builds" by copying $STUB_PROGRAM.
tree formulas
mkdir "$t/formulas"
printf 'module example\n\ngo 1.26.8\n' >"$t/formulas/go.mod"
bin=$tmp/stubs-formulas
mkdir -p "$bin"
cat >"$bin/go" <<'STUB'
#!/usr/bin/env bash
if [ "$1" = env ]; then echo "$STUB_GO"; exit 0; fi
echo "$*" >"$STUB_LOG/go"
echo "$GOENV $GOWORK $GOTOOLCHAIN $GOPROXY $GOFLAGS $CGO_ENABLED $GOOS $GOARCH $GOAMD64" >"$STUB_LOG/goenv"
while [ "$1" != -o ]; do shift; done
cp "$STUB_PROGRAM" "$2"
STUB
chmod +x "$bin/go"
fbuild() { # WANT LABEL MESSAGE-PART PROGRAM [GO-VERSION]
  n=$((n + 1)); l=$tmp/log$n; mkdir "$l"
  rm -rf "$t/out"
  run "$1" "formulas: $2" "$3" env PATH="$bin:$PATH" STUB_LOG="$l" STUB_PROGRAM="$4" STUB_GO="${5:-go1.26.8}" \
    GOFLAGS=-mod=mod GOPROXY=https://example.org GITHUB_OUTPUT="$l/output" "$t/scripts/release/build-formulas.sh" "$t/out"
}
cp "$tmp/static" "$tmp/arm"
printf '\xb7' | dd of="$tmp/arm" bs=1 seek=18 conv=notrunc status=none
digest=$(sum "$tmp/static")
fbuild pass 'static program' '' "$tmp/static"
ok 'formulas: vendored modules only, nothing fetched, no other Go, no C, for x86_64 Linux, whatever the environment asks' \
  test "$(cat "$l/goenv")" = 'off off local off -mod=vendor 0 linux amd64 v1'
ok 'formulas: one file, and its digest as the output' \
  test "$(ls -A "$t/out") $(cat "$l/output")" = "torngat-formulas files=torngat-formulas=$digest"
fbuild fail 'another Go than go.mod names' 'this is go1.26.9, not the go1.26.8' "$tmp/static" go1.26.9
fbuild fail 'dynamically linked program' 'not a static x86_64 Linux program' "$(command -v bash)"
ok 'formulas: refused program: no digest given' test ! -e "$l/output"
# build-pages.sh, with a corepack that "builds" what is in $STUB_DIST.
mkdir -p "$t/web/node_modules/left" "$t/web/dist/left" "$tmp/stubs-pages" "$tmp/built"/{sign-in,application}/{.vite,assets}
echo 24.19.0 >"$t/web/.nvmrc"
for f in sites.json {sign-in,application}/{.vite/license.md,assets/a-AAAAAAAA.js} sign-in/{sign-in,sso}.html application/index.html; do
  echo "$f" >"$tmp/built/$f"
done
cat >"$tmp/stubs-pages/node" <<'STUB'
#!/usr/bin/env bash
echo "$STUB_NODE"
STUB
cat >"$tmp/stubs-pages/corepack" <<'STUB'
#!/usr/bin/env bash
echo "$*$(ls -d node_modules dist 2>/dev/null)" >>"$STUB_LOG/corepack"
case $* in
  'pnpm run build') cp -r "$STUB_DIST" dist ;;
esac
STUB
chmod +x "$tmp/stubs-pages"/*
pbuild() { # WANT LABEL MESSAGE-PART [NODE-VERSION]
  n=$((n + 1)); l=$tmp/log$n; mkdir "$l"
  rm -rf "$t/out"
  run "$1" "pages: $2" "$3" env PATH="$tmp/stubs-pages:$PATH" STUB_LOG="$l" STUB_DIST="$tmp/built" STUB_NODE="${4:-v24.19.0}" \
    GITHUB_OUTPUT="$l/output" "$t/scripts/release/build-pages.sh" "$t/out"
}
pbuild pass 'both sites' ''
ok 'pages: the packages of the lock file, none left from before' \
  test "$(cat "$l/corepack")" = "$(printf '%s\n' 'pnpm fetch' 'pnpm install --offline --frozen-lockfile' 'pnpm run build')"
ok 'pages: one file, and its digest as the output' \
  test "$(ls -A "$t/out") $(cat "$l/output")" = "torngat-pages.tar files=torngat-pages.tar=$(sum "$t/out/torngat-pages.tar")"
ok 'pages: the files of both sites and their licences, nothing else' \
  test "$(tar -tf "$t/out/torngat-pages.tar" | grep -v '/$' | xargs)" = \
  'application/assets/a-AAAAAAAA.js application/index.html licences/application.md licences/sign-in.md sign-in/assets/a-AAAAAAAA.js sign-in/sign-in.html sign-in/sso.html'
first=$(cat "$l/output")
touch -d '2001-02-03' "$tmp/built"/*/*.html
chmod g+w "$tmp/built/sign-in/sign-in.html"
pbuild pass 'the same files, another day and with other modes' ''
ok 'pages: the same bytes' test "$(cat "$l/output")" = "$first"
pbuild fail 'another Node than .nvmrc names' 'this is Node v24.18.0, not the v24.19.0' v24.18.0
rm "$tmp/built/sign-in/.vite/license.md"
pbuild fail 'a site without its licences' 'license.md'
ok 'pages: refused: no digest given' test ! -e "$l/output"
take() { # WANT LABEL MESSAGE-PART JOB LIST [VAR=VALUE]: take-files.sh on $t/dist/JOB
  run "$1" "take-files: $2" "$3" env ATTACH_HOST_IMAGE=no ${6:+"$6"} "$t/scripts/release/take-files.sh" "$t/dist/$4" "$5"
}
put() { # JOB FILE NAME [FILE NAME]: $t/dist/JOB with exactly these files
  local d=$t/dist/$1
  rm -rf "$d"; mkdir -p "$d"; cp "$2" "$d/$3"
  [ $# = 3 ] || cp "$4" "$d/$5"
}
f=torngat-formulas good=torngat-formulas=$digest
put formulas "$tmp/static" $f
take pass 'the program that was built' '' formulas "$good"
take fail 'no list from the job' 'is not what the job formulas made' formulas ''
take fail 'another digest' 'is not what the job formulas made' formulas "$f=$(sum "$tmp/arm")"
cp "$tmp/static" "$t/dist/formulas/.more"
take fail 'a file more' 'must hold only: torngat-formulas' formulas "$good"
put formulas "$tmp/static" other
take fail 'another name' 'must hold the file torngat-formulas' formulas "$good"
rm "$t/dist/formulas/other"
take fail 'no file' 'must hold the file torngat-formulas' formulas "$good"
ln -s "$tmp/static" "$t/dist/formulas/$f"
take fail 'a link' 'must hold the file torngat-formulas' formulas "$good"
rm -rf "$t/dist/formulas"
take fail 'no directory' 'must hold the file torngat-formulas' formulas "$good"
put formulas "$tmp/arm" $f
take fail 'a program for another processor' 'not a static x86_64 Linux program' formulas "$f=$(sum "$tmp/arm")"
put formulas "$(command -v bash)" $f
take fail 'a dynamically linked program' 'not a static x86_64 Linux program' formulas "$f=$(sum "$(command -v bash)")"
pages=torngat-pages.tar
put pages "$tmp/static" $pages
take pass 'the pages that were built' '' pages "$pages=$digest"
take fail 'other pages' 'is not what the job pages made' pages "$pages=$(sum "$tmp/arm")"
cli=torngat_${version}_x86_64-linux-musl both="torngat_${version}_x86_64-linux-musl=$digest torngatd=$(sum "$tmp/arm")"
put binaries "$tmp/static" "$cli" "$tmp/arm" torngatd
take pass 'the binaries that were built' '' binaries "$both"
take fail 'the list of the job formulas for the binaries' 'is not what the job binaries made' binaries "$good"
put binaries "$tmp/static" "$cli" "$tmp/static" torngatd
take fail 'torngatd replaced' 'is not what the job binaries made' binaries "$both"
put binaries "$tmp/arm" "$cli" "$tmp/arm" torngatd
take fail 'the CLI replaced' 'is not what the job binaries made' binaries "$both"
ext=torngat-platform_$version.raw host=torngat_$version.raw
put image "$tmp/static" "$ext"
take pass 'the extension that was signed' '' image "$ext=$digest"
take fail 'the extension replaced' 'is not what the job image made' image "$ext=$(sum "$tmp/arm")"
put image "$tmp/static" "$ext" "$tmp/arm" "$host"
take fail 'a host image with ATTACH_HOST_IMAGE=no' "must hold only: $ext" image "$ext=$digest"
take pass 'the host image with ATTACH_HOST_IMAGE=yes' '' image "$ext=$digest $host=$(sum "$tmp/arm")" ATTACH_HOST_IMAGE=yes

# --- docs/SECURITY-NOTES.md -----------------------------------------------------------------------
# Each test name its release workflow entries cite (in backquotes after "Tests:") is one reported above.
cited=$(awk '/^- \*\*release workflow\*\*/ { on = 1; next } /^- \*\*/ { on = 0 } on' docs/SECURITY-NOTES.md |
  sed -n 's/.*Tests: //p' | grep -o '`[^`]*`' | sed 's/^`//; s/`$//')
ok 'SECURITY-NOTES: the release workflow entries cite tests' test "$(grep -c . <<<"$cited")" -ge 40
while IFS= read -r c; do
  [ -n "$c" ] || continue
  got=fail; grep -qxF -- "$c" "$tmp/labels" && got=pass
  report pass "$got" "SECURITY-NOTES cites an existing test: $c"
done <<<"$cited"

echo "release-workflow: $pass passed, $fail failed"
((fail == 0))
