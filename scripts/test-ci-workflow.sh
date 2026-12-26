#!/usr/bin/env bash
# Static checks of .github/workflows/ci.yml (docs/adlc-harness.md, "CI build cache" and "CI jobs"):
#  - the jobs `scripts`, `lint` and `test` (three partitions) run in parallel, and the required
#    check `check` passes only when every one of them succeeded (a skipped, cancelled or failed job
#    fails it; its run block is run here on made-up results);
#  - the partitions together are every test (no gap, one denominator, no filter);
#  - only the job `save`, on main and only after the other jobs, writes the cache and the mtimes
#    manifest; a pull request restores and saves nothing; the key holds the commit, the toolchain
#    and the system packages, not the runner image version; every action is pinned to a full SHA;
#  - a pull request's older run is cancelled, never a run on main;
#  - the commands the jobs run are the ones of scripts/ci-local.sh, each once.
#  - the paths of the risk gate in test-integrity.yml are the "Gate paths:" that CLAUDE.md lists.
# Each check is also run against a mutated copy of the workflow (or of ci-local.sh or
# .config/nextest.toml), which must fail it.
# Needs python3 with PyYAML (python3-yaml). Usage: scripts/test-ci-workflow.sh
set -euo pipefail
export LC_ALL=C
cd "$(dirname "$0")/.."
wf=.github/workflows/ci.yml
loc=scripts/ci-local.sh
nx=.config/nextest.toml
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

static() { # static WORKFLOW CI-LOCAL NEXTEST-TOML: one "fail<TAB>label" line per broken rule; nothing when all hold
  python3 -I - "$1" "$2" "$3" <<'PY'
import fnmatch, re, subprocess, sys, yaml
wfp, localp, nxp = sys.argv[1:4]
text = open(wfp).read()
w = yaml.safe_load(text)
on = w.get("on", w.get(True))  # PyYAML reads the key `on` as True
J = w["jobs"]
out = []
def bad(label, cond):
    if not cond:
        out.append("fail\t" + label)
def steps(n):
    return J.get(n, {}).get("steps", [])
def runs(n):
    return [s.get("run", "") for s in steps(n)]

CACHE_JOBS = ["lint", "build-tests", "save"]
bad("the jobs scripts, lint, build-tests, test, save, check and deny exist", all(n in J for n in CACHE_JOBS + ["scripts", "test", "check", "deny"]))
GATE = [n for n in J if n not in ("check", "save", "deny")]  # what `check` must wait for

bad("a schedule trigger (the weekly cold run)", "schedule" in on)
bad("push only on main", on["push"]["branches"] == ["main"])
bad("pull_request trigger", "pull_request" in on)

# --- Every job -----------------------------------------------------------------------------------
shas = set()
for n, j in J.items():
    if n != "deny":
        bad("a named runner image, not a moving label", re.fullmatch(r"ubuntu-\d\d\.\d\d", str(j.get("runs-on"))) is not None)
    bad("no job or step continues on error", not j.get("continue-on-error") and not any(s.get("continue-on-error") for s in steps(n)))
    bad("no `|| true` and no `; true` in a run step (a failure must fail the job)",
        not any(re.search(r"\|\|\s*true\b|;\s*true\b", r) for r in runs(n)))
    bad("concurrency is set at the top of the file only", "concurrency" not in j)
    for s in steps(n):
        u = s.get("uses", "")
        if u:
            m = re.fullmatch(r"([\w.-]+/[\w.-]+)(/[\w./-]+)?@([0-9a-f]{40})", u)
            bad(f"{u} is pinned to a full commit SHA", m is not None)
            if m and m.group(1) == "actions/cache":
                shas.add(m.group(3))
        bad("no plain actions/cache (its post step saves on every run)", not re.match(r"actions/cache@", u))
        bad(f"{n}: actions/cache only in lint, build-tests and save", not u.startswith("actions/cache") or n in CACHE_JOBS)
bad("restore and save of actions/cache use one SHA", len(shas) == 1)
sysn = [s for n in CACHE_JOBS for s in steps(n) if s.get("id") == "system"]
bad("hashFiles is used only in the system steps, never after target/ is on the disk",
    text.count("hashFiles(") == sum(str(s).count("hashFiles(") for s in sysn) and len(sysn) == 3)

# --- The aggregate `check` -----------------------------------------------------------------------
ck = J.get("check", {})
bad("check: `if` is exactly always()", ck.get("if") == "always()")
bad("check: needs every job of the file but check, save and deny", sorted(ck.get("needs", [])) == sorted(GATE) and len(GATE) >= 4)
bad("check: one step, with the results in env and none in the script text",
    len(steps("check")) == 1 and steps("check")[0].get("env", {}).get("RESULTS") == "${{ toJSON(needs.*.result) }}"
    and "${{" not in steps("check")[0].get("run", "${{"))
block = steps("check")[0].get("run", "") if len(steps("check")) == 1 else ""
def check_block(results):
    r = subprocess.run(["bash", "-c", block], env={"PATH": "/usr/bin:/bin", "RESULTS": results}, capture_output=True, text=True)
    return r.returncode == 0
def pretty(*l):  # as toJSON prints a list
    return "[\n  " + ",\n  ".join('"%s"' % x for x in l) + "\n]"
if block:
    bad("check: passes when every result is success", check_block(pretty("success", "success", "success")))
    for r in ("failure", "cancelled", "skipped", "other"):
        for pos in range(3):
            l = ["success"] * 3
            l[pos] = r
            bad(f"check: fails when one result is {r}", not check_block(pretty(*l)))
    bad("check: fails on an empty list", not check_block("[]") and not check_block(""))
    bad("check: fails when only one result is not success, among many", not check_block(pretty("success", "failure", "success", "success")))
for n in GATE:
    j = J[n]
    bad("a job that check needs has no condition of its own", "if" not in j)
    bad("a job that check needs has no matrix include or exclude",
        not any(k in j.get("strategy", {}).get("matrix", {}) for k in ("include", "exclude")))
# A step with an `if` can be skipped and the job still succeed. The only conditions allowed, by
# step, in the jobs `check` needs and in `save`: the cache restore (skipped on the weekly cold run)
# and, in `save`, the manifest save and the cache save (the save condition); each text exactly.
SAVE_IF = "(github.event_name == 'push' || github.event_name == 'schedule') && github.ref == 'refs/heads/main'"
for n in GATE + ["save"]:
    for s in steps(n):
        if "if" not in s:
            continue
        u, r = s.get("uses", ""), s.get("run", "").strip()
        ok = (u.startswith("actions/cache/restore@") and s["if"] == "github.event_name != 'schedule'") or (
            n == "save" and (u.startswith("actions/cache/save@") or r == "scripts/ci-mtimes.sh save") and s["if"] == SAVE_IF)
        bad("no step of a job that check needs, or of save, has an if beyond the cache restore (and, in save, the two saves), each with its exact text", ok)

# --- The test partitions -------------------------------------------------------------------------
tj = J.get("test", {})
shards = tj.get("strategy", {}).get("matrix", {}).get("shard")
bad("test: fail-fast is false (one run shows every failing partition)", tj.get("strategy", {}).get("fail-fast") is False)
bad("test: the matrix is one list `shard` and nothing else", list(tj.get("strategy", {}).get("matrix", {})) == ["shard"])
nxl = [r for r in runs("test") if "nextest run" in r]
bad("test: exactly one nextest line", len(nxl) == 1)
m = re.fullmatch(r'out=\$\(scripts/swtpm\.sh start\) && eval "\$out" && cargo-nextest nextest run --archive-file nextest-archive\.tar\.zst --extract-to \. --extract-overwrite --workspace-remap \. --config-file \.config/nextest\.toml --partition hash:\$\{\{ matrix\.shard \}\}/(\d+)',
                 nxl[0]) if len(nxl) == 1 else None
# `eval "$(scripts/swtpm.sh start)"` returns 0 when the start fails (eval of ""), and the TPM tests skip and pass.
bad("test: the swtpm start is not eval \"$(...)\" (a failed start would pass)", len(nxl) == 1 and 'eval "$(' not in nxl[0])
bad("test: the job sets TORNGAT_REQUIRE_TPM to 1 for its steps (a TPM test must fail, not skip, without a TPM)",
    str((tj.get("env") or {}).get("TORNGAT_REQUIRE_TPM")) == "1" and not any("TORNGAT_REQUIRE_TPM" in (s.get("env") or {}) for s in steps("test")))
bad("test: the nextest line runs the archive, extracted into and remapped to the checkout, with the repo's config and --partition hash:${{ matrix.shard }}/N, with no filter and no --no-run", m is not None)
bad("test: the shards are 1 to N with no gap, N being the denominator",
    m is not None and isinstance(shards, list) and shards == list(range(1, int(m.group(1)) + 1)) and len(shards) >= 2)
bad(".config/nextest.toml has no default-filter", "default-filter" not in open(nxp).read())

# --- build-tests and test: the tests are compiled once -------------------------------------------
bj = J.get("build-tests", {})
bad("test: needs build-tests and nothing else", tj.get("needs") == ["build-tests"])
bad("build-tests: needs nothing (it runs beside scripts and lint)", "needs" not in bj)
barch = [r.strip() for r in runs("build-tests") if "nextest archive" in r]
bad("build-tests: one archive line, of the whole workspace, all features, locked",
    barch == ["cargo nextest archive --workspace --all-features --locked --archive-file nextest-archive.tar.zst"])
ups = [(n, s) for n in J for s in steps(n) if s.get("uses", "").startswith("actions/upload-artifact@")]
downs = [(n, s) for n in J for s in steps(n) if s.get("uses", "").startswith("actions/download-artifact@")]
bad("exactly one upload-artifact in the file, in build-tests, and it is the last step",
    len(ups) == 1 and ups[0][0] == "build-tests" and steps("build-tests")[-1] is ups[0][1])
bad("exactly one download-artifact in the file, in test", len(downs) == 1 and downs[0][0] == "test")
if len(ups) == 1 and len(downs) == 1:
    uw, dw = ups[0][1].get("with", {}), downs[0][1].get("with", {})
    bad("the upload and the download use one artifact name", uw.get("name") and uw.get("name") == dw.get("name"))
    # No run-id, github-token, repository or pattern: the download reads this run's artifact, by name.
    bad("the download names the artifact and nothing else", list(dw) == ["name"])
    bad("the upload is the archive file, and it must exist", uw.get("path") == "nextest-archive.tar.zst" and uw.get("if-no-files-found") == "error")
    bad("the artifact is kept one or two days", str(uw.get("retention-days")) in ("1", "2"))
    bad("a re-run of build-tests may replace the artifact (overwrite)", uw.get("overwrite") is True)
    tsteps = steps("test")
    nxi = next((i for i, x in enumerate(tsteps) if "nextest run" in x.get("run", "")), None)
    bad("test: the download comes before the nextest line", downs[0][1] in tsteps and nxi is not None and tsteps.index(downs[0][1]) < nxi)
bad("test: no cache and no mtimes (the build is the artifact's)",
    not any(s.get("uses", "").startswith("actions/cache") for s in steps("test")) and not any("ci-mtimes" in r for r in runs("test")))
bad("test: starts with the checkout, installs the TPM packages and nextest",
    steps("test")[0].get("uses", "").startswith("actions/checkout@") and any("apt-get install" in r and "swtpm" in r for r in runs("test"))
    and any(s.get("uses", "").startswith("taiki-e/install-action@") for s in steps("test")))

# --- The cache jobs: one prefix, one restore each -------------------------------------------------
prefix = {}
for n in CACHE_JOBS:
    idx = [i for i, r in enumerate(runs(n)) if r.strip() == "scripts/ci-mtimes.sh restore"]
    bad("each of lint, build-tests and save has one ci-mtimes.sh restore step", len(idx) == 1)
    if len(idx) == 1:
        prefix[n] = steps(n)[: idx[0] + 1]
bad("the prefix (checkout to the mtimes restore) is the same in lint, build-tests and save",
    len(prefix) == 3 and prefix["lint"] == prefix["build-tests"] == prefix["save"])
restores = {}
for n, p in prefix.items():
    rs = [s for s in p if s.get("uses", "").startswith("actions/cache/restore@")]
    bad("each of lint, build-tests and save has exactly one cache restore", len(rs) == 1)
    names = [s.get("id") for s in p]
    bad("the first step is the checkout", p[0].get("uses", "").startswith("actions/checkout@"))
    bad("rust step has the id the key reads", "rust" in names)
    bad("system step has the id the key reads", "system" in names)
    if len(rs) == 1 and "system" in names and "rust" in names:
        restores[n] = rs[0]
        bad("the packages are installed before the key is computed",
            any("apt-get install" in s.get("run", "") for s in p[: names.index("system")]))
        bad("the key is computed before the restore", p.index(rs[0]) > names.index("system") > names.index("rust"))
        bad("mtimes restore: the step right after the cache restore (before any cargo step)", p.index(rs[0]) + 2 == len(p))
        bad("mtimes restore: no condition (every run, pull requests included)", "if" not in p[-1])
sysrun = next((s.get("run", "") for s in sysn), "")
bad("the weekly run's entry has a name of its own (cold-<run id>), the others the commit",
    "schedule" in sysrun and "cold-$GITHUB_RUN_ID" in sysrun and "entry=$GITHUB_SHA" in sysrun)
bad("the compiler packages are hashed, not only the gcc and g++ metapackages", "'gcc-[0-9]*'" in sysrun and "'g++-[0-9]*'" in sysrun)
# Debug info: one setting for every job, since lint, build-tests and save share the cache, and part of the key.
bad("the workflow's env cuts debug info to line tables, and holds nothing else",
    w.get("env") == {"CARGO_PROFILE_DEV_DEBUG": "line-tables-only"})
bad("no job or step sets a CARGO_PROFILE_ variable (the workflow's one setting holds for every job)",
    not any(k.startswith("CARGO_PROFILE_") for n in J for x in [J[n]] + steps(n) for k in (x.get("env") or {})))
bad("the key's system hash holds the CARGO_PROFILE_ settings", "; env | grep '^CARGO_PROFILE_' | sort)" in sysrun)
for n in ("scripts", "test", "check", "deny"):
    bad("the mtimes manifest and the cache are used only in lint, build-tests and save",
        not any("scripts/ci-mtimes.sh" in r for r in runs(n)))
bad("scripts: no cache, no apt, no nextest",
    not any(s.get("uses", "").startswith(("actions/cache", "taiki-e/")) or "apt-get" in s.get("run", "") for s in steps("scripts")))
bad("ci-mtimes.sh is used four times: a restore in each of lint, build-tests, save, and the save",
    sum("scripts/ci-mtimes.sh" in r for n in J for r in runs(n)) == 4)

# --- `save`: the only writer ---------------------------------------------------------------------
sv = steps("save")
saves = [(n, s) for n in J for s in steps(n) if s.get("uses", "").startswith("actions/cache/save@")]
msave = [(n, s) for n in J for s in steps(n) if s.get("run", "").strip() == "scripts/ci-mtimes.sh save"]
bad("exactly one cache save in the file, in the job save", len(saves) == 1 and saves[0][0] == "save")
bad("exactly one manifest save in the file, in the job save", len(msave) == 1 and msave[0][0] == "save")
bad("save: needs what check needs", sorted(J.get("save", {}).get("needs", [])) == sorted(GATE) and len(GATE) >= 4)
sj = J.get("save", {}).get("if", "")
bad("save: the job runs only on main, after the others (no status function, so only when they succeeded)",
    re.search(r"always\(\)|failure\(\)|cancelled\(\)|success\(\)", str(sj)) is None and sj != "")
if len(saves) == 1 and saves[0][0] == "save" and len(msave) == 1 and msave[0][0] == "save" and "lint" in restores:
    s = saves[0][1]
    r = restores["lint"]
    bad("the save step is the last step of the job save (after every build)", sv[-1] is s)
    cond = s.get("if", "")
    bad("save: runs on push and on schedule", "github.event_name == 'push'" in cond and "github.event_name == 'schedule'" in cond)
    bad("save: only on refs/heads/main, joined with &&", re.search(r"\)\s*&&\s*github\.ref == 'refs/heads/main'\s*$", cond) is not None)
    bad("save: no status function that runs it after a failure", re.search(r"always\(\)|failure\(\)|cancelled\(\)|!\s*success\(\)", cond) is None)
    bad("save: no pull_request in its condition", "pull_request" not in cond)
    bad("save: the job's condition is the save step's", sj == cond)
    ms = msave[0][1]
    bad("mtimes save: the step right before the cache save", sv.index(ms) + 1 == sv.index(s))
    bad("mtimes save: exactly the cache save's condition", ms.get("if") == cond)
    bad("restore: skipped on the weekly cold run", r.get("if") == "github.event_name != 'schedule'")
    bad("restore and save: the same key and paths", r["with"]["key"] == s["with"]["key"] and r["with"]["path"] == s["with"]["path"])
    key = r["with"]["key"]
    for part in ("steps.system.outputs.entry", "steps.rust.outputs.cachekey", "steps.system.outputs.hash", "steps.system.outputs.lock"):
        bad(f"key holds {part}", part in key)
    bad("key does not hold the runner image version", "ImageVersion" not in key and "image" not in key.lower())
    rk = r["with"].get("restore-keys", "")
    bad("restore-keys: main restores only its own lock file, a pull request any",
        "github.ref == 'refs/heads/main'" in rk and rk.count("steps.system.outputs.lock") == 1 and "outputs.entry" not in rk)
    bad("restore-keys: ends in a dash, so it matches by prefix", rk.count("-'") >= 2)
    for st in (r, s):
        paths = [p.strip() for p in st["with"]["path"].splitlines() if p.strip()]
        bad("the manifest is in what the cache keeps (target, not excluded)",
            "target" in paths and not any(fnmatch.fnmatch("target/ci-mtimes", p[1:]) for p in paths if p.startswith("!")))
sr = [x.strip() for x in runs("save")]
bad("save: both clippy lines and the nextest build (--no-run) of the whole workspace",
    "cargo clippy --workspace --all-targets --all-features --locked -- -D warnings" in sr
    and "cargo clippy -p torngatd --no-default-features --locked -- -D warnings" in sr
    and "cargo nextest run --workspace --all-features --locked --no-run" in sr
    and any(s.get("uses", "").startswith("taiki-e/install-action@") for s in sv))
bad("ci-mtimes.sh keeps its manifest at target/ci-mtimes",
    re.search(r"^manifest=target/ci-mtimes$", open("scripts/ci-mtimes.sh").read(), re.M) is not None)

# --- Concurrency ---------------------------------------------------------------------------------
cc = w.get("concurrency")
bad("concurrency: a group of the PR number, else the run id",
    isinstance(cc, dict) and cc.get("group") == "ci-${{ github.event.pull_request.number || github.run_id }}")
bad("concurrency: cancel-in-progress only for a pull request",
    isinstance(cc, dict) and cc.get("cancel-in-progress") == "${{ github.event_name == 'pull_request' }}")

# --- The commands are ci-local.sh's, each once ---------------------------------------------------
def norm(c, local=False):
    c = c.strip()
    c = re.sub(r'^out=\$\(scripts/swtpm\.sh start\) && eval "\$out" && ', "", c)
    c = re.sub(r" --partition hash:.*$", "", c)
    # The archive build and the run from the archive stand for the one nextest run of ci-local.sh.
    c = re.sub(r"^cargo nextest archive (--workspace --all-features --locked) --archive-file nextest-archive\.tar\.zst$", r"cargo nextest run \1", c)
    c = re.sub(r"^cargo-nextest nextest run --archive-file nextest-archive\.tar\.zst --extract-to \. --extract-overwrite --workspace-remap \. --config-file \.config/nextest\.toml$",
               "cargo nextest run --workspace --all-features --locked", c)
    # Only ci-local.sh may filter a command's output: in ci.yml a pipe would give the step the
    # status of the last command (the default shell has no pipefail), and a failure would pass.
    return re.sub(r" \| grep -v .*$", "", c) if local else c
def is_cmd(c):
    return re.match(r"(scripts/test-\S+|cargo (fmt|clippy|nextest run|test))\b", c) is not None
def kind(c):
    if c == "scripts/test-no-schemas.sh":
        return "lint"  # it needs the crates of Cargo.lock, which the job `scripts` does not have
    if c.startswith(("scripts/test-", "cargo fmt")):
        return "scripts"
    return "lint" if c.startswith("cargo clippy") or c.endswith("--doc") else "test"
# The plain `cargo test` of ci-local.sh is its fallback when nextest is not installed.
local = [c for c in (norm(l, True) for l in open(localp)) if is_cmd(c) and c != "cargo test --workspace --all-features --locked"]
for n in ("scripts", "lint", "build-tests", "test"):
    got = sorted(c for c in map(norm, runs(n)) if is_cmd(c))
    bad("scripts, lint and test run the commands of ci-local.sh, each once, in the job of its kind (build-tests builds what test runs)",
        got == sorted(c for c in local if kind(c) == ("test" if n == "build-tests" else n)))
for n in ("scripts", "lint", "build-tests", "test", "save"):
    bad("no command line in ci.yml has a pipe (the step would take the status of the last command)",
        not any("|" in r for r in runs(n) if is_cmd(norm(r))))
lt = open(localp).read().splitlines()
bad("ci-local.sh: the swtpm start is `out=$(scripts/swtpm.sh start)` then `eval \"$out\"`, never eval \"$(...)\"",
    "out=$(scripts/swtpm.sh start)" in lt and lt.index("out=$(scripts/swtpm.sh start)") + 1 < len(lt)
    and lt[lt.index("out=$(scripts/swtpm.sh start)") + 1] == 'eval "$out"' and not any('eval "$(' in l for l in lt))
bad("ci-local.sh: `export TORNGAT_REQUIRE_TPM=1` before the swtpm start (a TPM test must fail, not skip)",
    "export TORNGAT_REQUIRE_TPM=1" in lt and "out=$(scripts/swtpm.sh start)" in lt
    and lt.index("export TORNGAT_REQUIRE_TPM=1") < lt.index("out=$(scripts/swtpm.sh start)"))
bad("ci-local.sh has the script tests, fmt, clippy twice, nextest and the doc tests", len(local) >= 17)
for line in out:
    print(line)
PY
}

fails=0 passes=0
report() { # report WANT GOT LABEL
  if [ "$1" = "$2" ]; then passes=$((passes + 1)); echo "ok    $3"; else echo "FAIL  $3: expected $1, got $2" >&2; fails=$((fails + 1)); fi
}

got=$(static "$wf" "$loc" "$nx") || got="Python stopped"
report "" "$got" "ci.yml holds every rule"

mutant() { # mutant LABEL EXPECTED-FAILURE SED-SCRIPT [FILE]: caught only when static ends well and names EXPECTED
  local m="$tmp/m.yml" got=caught r src="${4:-$wf}" a=("$wf" "$loc" "$nx") i
  sed -e "$3" "$src" >"$m"
  for i in 0 1 2; do [ "${a[$i]}" = "$src" ] && a[$i]=$m; done
  if cmp -s "$m" "$src"; then got="unchanged: the mutation does not apply"
  elif ! r=$(static "${a[@]}" 2>&1); then got="Python stopped, not a check: $(tail -n1 <<<"$r")"
  elif ! grep -Fq -- "$(printf 'fail\t')$2" <<<"$r"; then got="not caught with '$2': ${r:-nothing reported}"
  fi
  report caught "$got" "mutant caught: $1"
}
# Ranges of the jobs in the file (their order: scripts, lint, build-tests, test, save, check, deny).
in_lint='/^  lint:$/,/^  build-tests:$/'
in_build='/^  build-tests:$/,/^  test:$/'
in_test='/^  test:$/,/^  save:$/'
in_save='/^  save:$/,/^  check:$/'
in_check='/^  check:$/,/^  deny:$/'
save_if="^        if: (github.event_name == 'push'"
mutant 'save also on pull requests' 'save: no pull_request' "s/${save_if} || /        if: (github.event_name == 'pull_request' || github.event_name == 'push' || /"
mutant 'save without the main condition' 'save: only on refs/heads/main' "s/ \&\& github.ref == 'refs\/heads\/main'\$//"
mutant 'save with always()' 'save: no status function' "s/${save_if}/        if: always() \&\& (github.event_name == 'push'/"
mutant 'save with failure()' 'save: no status function' "s/${save_if}/        if: failure() || (github.event_name == 'push'/"
mutant 'save without a condition' 'save: runs on push and on schedule' "/${save_if}/d"
mutant 'the schedule dropped from the save' 'save: runs on push and on schedule' "s/ || github.event_name == 'schedule')/)/"
mutant 'the restore also on the weekly run' 'restore: skipped on the weekly cold run' "/if: github.event_name != 'schedule'/d"
mutant 'a plain actions/cache' 'no plain actions/cache' "s|actions/cache/restore@|actions/cache@|"
mutant 'the commit left out of the key' 'key holds steps.system.outputs.entry' "s/-\${{ steps.system.outputs.entry }}//"
mutant 'the toolchain left out of the key' 'key holds steps.rust.outputs.cachekey' "s/-\${{ steps.rust.outputs.cachekey }}//"
mutant 'the system packages left out of the key' 'key holds steps.system.outputs.hash' "s/-\${{ steps.system.outputs.hash }}//"
mutant 'the lock left out of the key' 'key holds steps.system.outputs.lock' "s/-\${{ steps.system.outputs.lock }}//"
mutant 'the image version back in the key' 'key does not hold the runner image version' "s/-\${{ steps.system.outputs.hash }}/-\${{ env.ImageVersion }}/"
mutant 'restore and save keys that differ' 'restore and save: the same key' '/cache\/save@/,/key:/s/steps.rust.outputs.cachekey/steps.rust.outputs.other/'
mutant 'hashFiles in the save key' 'hashFiles is used only' "/cache\/save@/,/key:/s/steps.system.outputs.lock/hashFiles('**\/Cargo.lock')/"
mutant 'the weekly run saving under the commit' "the weekly run's entry" 's/cold-\$GITHUB_RUN_ID/$GITHUB_SHA/'
mutant 'only the gcc and g++ metapackages hashed' 'the compiler packages are hashed' "s/ 'gcc-\[0-9\]\*' 'g++-\[0-9\]\*'//"
mutant 'the schedule trigger dropped' 'a schedule trigger' '/^  schedule:$/,+1d'
mutant 'a moving runner label' 'a named runner image' 's/runs-on: ubuntu-26.04/runs-on: ubuntu-latest/'
mutant 'an action pinned to a tag' 'actions/cache/save@v6 is pinned' 's|actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0|actions/cache/save@v6|'
mutant 'the save with another SHA' 'restore and save of actions/cache use one SHA' 's|actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9|actions/cache/save@0123456789abcdef0123456789abcdef01234567|'
mutant 'a step after the save' 'the save step is the last step' 's|^  check:$|      - run: echo done\n  check:|'
mutant 'continue-on-error on a step' 'no job or step continues on error' 's|^      - run: scripts/test-push-guard.sh$|      - run: scripts/test-push-guard.sh\n        continue-on-error: true|'
mutant 'a job condition' 'a job that check needs has no condition' 's|^    runs-on: ubuntu-26.04$|&\n    if: false|'
mutant 'the fallback across lock files on main' 'restore-keys: main restores only' "s/format('v2-{0}-{1}-{2}-{3}-{4}-', runner.os, runner.arch, steps.system.outputs.hash, steps.rust.outputs.cachekey, steps.system.outputs.lock)/format('v2-{0}-{1}-{2}-{3}-', runner.os, runner.arch, steps.system.outputs.hash, steps.rust.outputs.cachekey)/"
mutant '|| true on a run step' 'no `|| true`' 's|^      - run: du -sh target ~/.cargo/registry$|& \|\| true|'
mutant '; true on a run step' 'no `|| true`' 's|^      - run: du -sh target ~/.cargo/registry$|&; true|'
mutant 'actions/cache in the deny job' 'deny: actions/cache only in lint, build-tests and save' 's|^      - uses: EmbarkStudios|      - uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0\n        with:\n          path: x\n          key: x\n&|'
mr_line='^      - run: scripts\/ci-mtimes.sh restore$'
ms_if="^      - if: (github.event_name == 'push' || "
mutant 'the mtimes restore removed' 'each of lint, build-tests and save has one ci-mtimes.sh restore step' "/${mr_line}/d"
mutant 'the mtimes restore on main only' 'mtimes restore: no condition' "s/${mr_line}/      - if: github.ref == 'refs\/heads\/main'\n        run: scripts\/ci-mtimes.sh restore/"
mutant 'the mtimes restore before the cache restore' 'each of lint, build-tests and save has exactly one cache restore' "/${mr_line}/d; s/^      - uses: actions\/cache\/restore@/      - run: scripts\/ci-mtimes.sh restore\n&/"
mutant 'the mtimes restore after the first clippy' 'each of lint, build-tests and save has one ci-mtimes.sh restore step' "/${mr_line}/d; s/^      - run: cargo clippy --workspace .*/&\n      - run: scripts\/ci-mtimes.sh restore/"
mutant 'the mtimes restore after a script step' 'ci-mtimes.sh is used four times' "s/^      - run: scripts\/test-push-guard.sh\$/&\n      - run: scripts\/ci-mtimes.sh restore/"
mutant '|| true on the mtimes restore' 'each of lint, build-tests and save has one ci-mtimes.sh restore step' "s/${mr_line}/      - run: scripts\/ci-mtimes.sh restore || true/"
mutant 'the mtimes restore continues on error' 'no job or step continues on error' "s/${mr_line}/&\n        continue-on-error: true/"
mutant 'the manifest save removed' 'exactly one manifest save in the file' "/${ms_if}/,+1d"
mutant 'the manifest save without a condition' "mtimes save: exactly the cache save's condition" "s/${ms_if}.*/      - name: manifest/"
mutant 'the manifest save also on pull requests' "mtimes save: exactly the cache save's condition" "s/${ms_if}/      - if: (github.event_name == 'pull_request' || github.event_name == 'push' || /"
mutant 'the manifest save after the cache save' 'mtimes save: the step right before the cache save' "/${ms_if}/,+1d; s/^  check:\$/      - run: scripts\/ci-mtimes.sh save\n  check:/"
mutant 'the manifest left out of the cache' 'the manifest is in what the cache keeps' 's|^            !target/\*\*/incremental$|&\n            !target/ci-mtimes|'
mutant 'the debug setting dropped' "the workflow's env cuts debug info" '/^  CARGO_PROFILE_DEV_DEBUG: line-tables-only$/d'
mutant 'full debug info' "the workflow's env cuts debug info" 's/^  CARGO_PROFILE_DEV_DEBUG: line-tables-only$/  CARGO_PROFILE_DEV_DEBUG: full/'
mutant 'a debug setting of its own in lint' 'no job or step sets a CARGO_PROFILE_ variable' "${in_lint}"'s|^      CARGO_INCREMENTAL: 0$|&\n      CARGO_PROFILE_DEV_DEBUG: full|'
mutant 'a test profile setting on the archive step' 'no job or step sets a CARGO_PROFILE_ variable' 's|^      - run: cargo nextest archive .*|&\n        env:\n          CARGO_PROFILE_TEST_DEBUG: full|'
mutant 'the profile settings left out of the key' "the key's system hash holds the CARGO_PROFILE_ settings" "s/; env | grep '^CARGO_PROFILE_' | sort)/)/"
mutant 'the profile settings left out of the key of build-tests' 'the prefix (checkout to the mtimes restore) is the same' "${in_build}s/; env | grep '^CARGO_PROFILE_' | sort)/)/"
mutant 'test-ci-mtimes.sh not run' 'scripts, lint and test run the commands of ci-local.sh' '/^      - run: scripts\/test-ci-mtimes.sh$/d'

# New with the parallel jobs. The aggregate `check`:
mutant 'check without always()' 'check: `if` is exactly always()' "${in_check}"'{/^    if: always()$/d}'
mutant 'check with !cancelled()' 'check: `if` is exactly always()' 's/^    if: always()$/    if: ${{ !cancelled() }}/'
mutant 'check with success()' 'check: `if` is exactly always()' 's/^    if: always()$/    if: success()/'
mutant 'scripts dropped from the needs of check' 'check: needs every job' "${in_check}"'s/needs: \[scripts, lint, build-tests, test\]/needs: [lint, build-tests, test]/'
mutant 'lint dropped from the needs of check' 'check: needs every job' "${in_check}"'s/needs: \[scripts, lint, build-tests, test\]/needs: [scripts, build-tests, test]/'
mutant 'build-tests dropped from the needs of check' 'check: needs every job' "${in_check}"'s/needs: \[scripts, lint, build-tests, test\]/needs: [scripts, lint, test]/'
mutant 'test dropped from the needs of check' 'check: needs every job' "${in_check}"'s/needs: \[scripts, lint, build-tests, test\]/needs: [scripts, lint, build-tests]/'
mutant 'a new job that check does not need' 'check: needs every job' 's|^  check:$|  extra:\n    runs-on: ubuntu-26.04\n    steps:\n      - run: "true"\n  check:|'
mutant 'the check block replaced by true' 'check: fails when one result is failure' 's|^          set -euo pipefail$|          exit 0|'
mutant 'a check block that looks only for failure' 'check: fails when one result is cancelled' 's/\[ "\$r" != success \]/[ "$r" = failure ]/'
mutant 'a check block that accepts an empty list' 'check: fails on an empty list' '/^          if \[ -z "\$list" \]; then/d'
mutant 'a check block that does not read env' 'check: one step, with the results in env' 's|^          RESULTS: .*|          RESULTS: ${{ needs.test.result }}|'
mutant 'the results written into the script' 'check: one step, with the results in env' 's|^          list=\$(tr -d .*|          list=${{ toJSON(needs.*.result) }}|'
mutant 'continue-on-error on test' 'no job or step continues on error' "${in_test}"'s|^    runs-on: ubuntu-26.04$|&\n    continue-on-error: true|'
mutant 'a condition on lint' 'a job that check needs has no condition' "${in_lint}"'s|^    runs-on: ubuntu-26.04$|&\n    if: github.event_name != '"'"'schedule'"'"'|'
mutant 'a matrix exclude' 'a job that check needs has no matrix include or exclude' 's|^        shard: \[1, 2, 3\]$|&\n        exclude:\n          - shard: 2|'
mutant 'fail-fast left on' 'test: fail-fast is false' '/^      fail-fast: false$/d'
mutant 'a skipped nextest step in test' 'no step of a job that check needs' 's|^      - run: out=|      - if: false\n        run: out=|'
mutant 'skipped doc tests in lint' 'no step of a job that check needs' 's|^      - run: cargo test --workspace --all-features --locked --doc$|      - if: false\n        run: cargo test --workspace --all-features --locked --doc|'
mutant 'a schedule-only script step' 'no step of a job that check needs' "s|^      - run: scripts/test-push-guard.sh\$|      - if: github.event_name == 'schedule'\n        run: scripts/test-push-guard.sh|"
mutant 'a skipped --no-run build in save' 'no step of a job that check needs' 's|^      - run: cargo nextest run --workspace --all-features --locked --no-run$|      - if: false\n        run: cargo nextest run --workspace --all-features --locked --no-run|'
# The swtpm start whose failure must fail the step:
mutant 'the old eval "$(...)" start on the test line' 'test: the swtpm start is not eval' 's|out=\$(scripts/swtpm.sh start) \&\& eval "\$out"|eval "$(scripts/swtpm.sh start)"|'
mutant 'the old eval "$(...)" start in ci-local.sh' 'ci-local.sh: the swtpm start' '/^out=\$(scripts\/swtpm.sh start)$/d; s|^eval "\$out"$|eval "$(scripts/swtpm.sh start)"|' "$loc"
# A TPM test must fail, not skip, without a TPM:
mutant 'TORNGAT_REQUIRE_TPM removed from the test job' 'test: the job sets TORNGAT_REQUIRE_TPM' '/^      TORNGAT_REQUIRE_TPM: "1"$/d'
mutant 'TORNGAT_REQUIRE_TPM set to 0 on the test job' 'test: the job sets TORNGAT_REQUIRE_TPM' 's|^      TORNGAT_REQUIRE_TPM: "1"$|      TORNGAT_REQUIRE_TPM: "0"|'
mutant 'TORNGAT_REQUIRE_TPM removed from ci-local.sh' 'ci-local.sh: `export TORNGAT_REQUIRE_TPM=1`' '/^export TORNGAT_REQUIRE_TPM=1$/d' "$loc"
# The partitions:
mutant 'a shard dropped from the list' 'test: the shards are 1 to N' 's/shard: \[1, 2, 3\]/shard: [1, 3]/'
mutant 'a gap in the shards' 'test: the shards are 1 to N' 's/shard: \[1, 2, 3\]/shard: [1, 3, 4]/'
mutant 'the denominator changed' 'test: the shards are 1 to N' 's|--partition hash:\${{ matrix.shard }}/3|--partition hash:${{ matrix.shard }}/4|'
mutant 'a literal partition' 'test: the nextest line' 's|hash:\${{ matrix.shard }}/3|hash:1/3|'
mutant 'a filter on the nextest line' 'test: the nextest line' "s|--workspace-remap|-E 'package(torngat-pki)' --workspace-remap|"
mutant 'no-run on the test line' 'test: the nextest line' 's|--workspace-remap|--no-run --workspace-remap|'
mutant 'no workspace remap on the test line' 'test: the nextest line' 's| --workspace-remap \. | |'
mutant 'the archive extracted to a temporary directory' 'test: the nextest line' 's| --extract-to \. --extract-overwrite | |'
mutant 'the archive extracted elsewhere' 'test: the nextest line' 's| --extract-to \. | --extract-to /tmp/x |'
mutant 'no config file on the test line' 'test: the nextest line' 's| --config-file \.config/nextest.toml||'
mutant 'a default-filter in nextest.toml' '.config/nextest.toml has no default-filter' 's|^\[profile.default\]$|&\ndefault-filter = "package(torngat-pki)"|' "$nx"
# The prefix:
mutant 'another restore key in build-tests' 'the prefix (checkout to the mtimes restore) is the same' "${in_build}"'s/-\${{ steps.system.outputs.entry }}/-x/'
mutant 'the mtimes restore dropped from lint' 'each of lint, build-tests and save has one ci-mtimes.sh restore step' "${in_lint}"'{/^      - run: scripts\/ci-mtimes.sh restore$/d}'
mutant 'the restore without its schedule condition in save' 'the prefix (checkout to the mtimes restore) is the same' "${in_save}"'{/if: github.event_name != '"'"'schedule'"'"'/d}'
mutant 'apt dropped from build-tests' 'the prefix (checkout to the mtimes restore) is the same' "${in_build}"'{/apt-get install/d}'
mutant 'apt dropped from test' 'test: starts with the checkout' "${in_test}"'{/apt-get install/d}'
# The archive:
mutant 'test without the build-tests need' 'test: needs build-tests and nothing else' "${in_test}"'{/^    needs: \[build-tests\]$/d}'
mutant 'a cache restore in test' 'test: no cache and no mtimes' "${in_test}"'s|^      - uses: actions/download-artifact@|      - uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0\n        with:\n          path: target\n          key: x\n&|'
mutant 'the download dropped from test' 'exactly one download-artifact in the file, in test' '/uses: actions\/download-artifact@/,+2d'
mutant 'the upload dropped from build-tests' 'exactly one upload-artifact in the file' '/uses: actions\/upload-artifact@/,+7d'
mutant 'another artifact name on the download' 'the upload and the download use one artifact name' "${in_test}"'s/name: nextest-archive/name: other/'
mutant 'a run-id on the download' 'the download names the artifact and nothing else' "${in_test}"'s/^          name: nextest-archive$/&\n          run-id: 1/'
mutant 'a github-token on the download' 'the download names the artifact and nothing else' "${in_test}"'s/^          name: nextest-archive$/&\n          github-token: x/'
mutant 'a pattern on the download' 'the download names the artifact and nothing else' "${in_test}"'s/^          name: nextest-archive$/&\n          pattern: "*"/'
mutant 'a repository on the download' 'the download names the artifact and nothing else' "${in_test}"'s/^          name: nextest-archive$/&\n          repository: other\/repo/'
mutant 'a long retention' 'the artifact is kept one or two days' 's/retention-days: 1$/retention-days: 30/'
mutant 'a missing archive passing silently' 'the upload is the archive file, and it must exist' 's/if-no-files-found: error/if-no-files-found: warn/'
mutant 'no overwrite on the upload' 'a re-run of build-tests may replace the artifact' '/^          overwrite: true$/d'
mutant 'the archive of a part of the workspace' 'build-tests: one archive line' 's/nextest archive --workspace/nextest archive -p torngat-pki --workspace/'
# `save`:
mutant 'test dropped from the needs of save' 'save: needs what check needs' "${in_save}"'s/needs: \[scripts, lint, build-tests, test\]/needs: [scripts, lint, build-tests]/'
mutant 'build-tests dropped from the needs of save' 'save: needs what check needs' "${in_save}"'s/needs: \[scripts, lint, build-tests, test\]/needs: [scripts, lint, test]/'
mutant 'always() on the save job' 'save: the job runs only on main' 's/^    if: (github.event_name/    if: always() \&\& (github.event_name/'
mutant 'a cache save step in lint' 'exactly one cache save in the file' 's|^  build-tests:$|      - uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0\n        with:\n          path: x\n          key: x\n  build-tests:|'
mutant 'the manifest save in test' 'exactly one manifest save in the file' 's|^  save:$|      - run: scripts/ci-mtimes.sh save\n  save:|'
mutant 'the --no-run build dropped from save' 'save: both clippy lines and the nextest build' '/--locked --no-run$/d'
mutant 'a second clippy dropped from save' 'save: both clippy lines and the nextest build' "${in_save}"'{/cargo clippy -p torngatd/d}'
# `concurrency`:
mutant 'cancel-in-progress for every run' 'concurrency: cancel-in-progress only for a pull request' 's/^  cancel-in-progress: .*/  cancel-in-progress: true/'
mutant 'a constant concurrency group' 'concurrency: a group of the PR number' 's/^  group: ci-.*/  group: ci/'
mutant 'a concurrency group on the ref' 'concurrency: a group of the PR number' 's/^  group: ci-.*/  group: ci-${{ github.ref }}/'
mutant 'the concurrency removed' 'concurrency: a group of the PR number' '/^concurrency:$/,+2d'
mutant 'concurrency on a job' 'concurrency is set at the top of the file only' "${in_lint}"'s|^    runs-on: ubuntu-26.04$|&\n    concurrency: lint|'
# The command list (parity with ci-local.sh):
mutant 'a script line dropped from ci.yml' 'scripts, lint and test run the commands' '/^      - run: scripts\/test-boot-check.sh$/d'
mutant 'the doc tests dropped' 'scripts, lint and test run the commands' '/--locked --doc$/d'
mutant 'the second clippy dropped from lint' 'scripts, lint and test run the commands' "${in_lint}"'{/cargo clippy -p torngatd/d}'
mutant 'fmt dropped' 'scripts, lint and test run the commands' '/cargo fmt --all --check/d'
mutant 'a script line only in ci.yml' 'scripts, lint and test run the commands' '/test-boot-check.sh/d' "$loc"
mutant 'the doc tests dropped from ci-local.sh' 'scripts, lint and test run the commands' '/--locked --doc$/d' "$loc"
mutant 'a grep filter on a script line in ci.yml' 'no command line in ci.yml has a pipe' "s,^      - run: scripts/test-boot-check.sh\$,      - run: scripts/test-boot-check.sh | grep -v '^ok',"
mutant 'a command run twice' 'scripts, lint and test run the commands' 's|^      - run: scripts/test-boot-check.sh$|&\n      - run: scripts/test-boot-check.sh|'
mutant 'a command in the wrong job' 'scripts, lint and test run the commands' '/^      - run: cargo fmt --all --check$/d; s|^      - run: cargo test --workspace --all-features --locked --doc$|&\n      - run: cargo fmt --all --check|'
mutant 'apt in the scripts job' 'scripts: no cache, no apt, no nextest' 's|^      - run: scripts/test-push-guard.sh$|      - run: sudo apt-get update\n&|'

# The paths of the risk gate (.github/workflows/test-integrity.yml) and the High paths that CLAUDE.md
# lists ("Gate paths:") are the same set; one line "fail<TAB>label" when they differ.
gate_paths() { # gate_paths TEST-INTEGRITY-YML CLAUDE-MD
  python3 -I - "$1" "$2" <<'PY'
import re, sys
ti, cm = open(sys.argv[1]).read(), open(sys.argv[2]).read()
g = re.findall(r"grep -zE '\^\((.*)\)' \|", ti)
c = re.search(r"^ *Gate paths:((?:.*\n)*?)(?:\s*\n|\Z)", cm, re.M)
if len(g) != 1 or not c:
    print("fail\tthe risk-gate path pattern or the CLAUDE.md 'Gate paths:' list is not found")
    sys.exit()
gate = set()
for alt in re.split(r"\|(?![^()]*\))", g[0]):
    m = re.fullmatch(r"(crates)/\(([\w|-]+)\)/", alt)
    gate.update([f"crates/{x}/" for x in m.group(2).split("|")] if m else [alt.replace("\\.", ".").removesuffix("$")])
doc = set(re.findall(r"`([^`]+)`", c.group(1)))
if gate != doc:
    print("fail\tthe risk-gate paths and the CLAUDE.md Gate paths differ: only in the gate: %s; only in CLAUDE.md: %s"
          % (sorted(gate - doc), sorted(doc - gate)))
PY
}
ti=.github/workflows/test-integrity.yml
got=$(gate_paths "$ti" CLAUDE.md) || got="Python stopped"
report "" "$got" "the risk-gate paths equal the CLAUDE.md Gate paths"
gate_mutant() { # gate_mutant LABEL SED-SCRIPT FILE: caught when gate_paths reports a difference
  local m="$tmp/g.txt" got=caught r
  sed -e "$2" "$3" >"$m"
  if cmp -s "$m" "$3"; then got="unchanged: the mutation does not apply"
  elif [ "$3" = "$ti" ]; then r=$(gate_paths "$m" CLAUDE.md 2>&1) || r="Python stopped"
  else r=$(gate_paths "$ti" "$m" 2>&1) || r="Python stopped"
  fi
  if [ "$got" = caught ] && ! grep -Fq "$(printf 'fail\t')the risk-gate paths and the CLAUDE.md Gate paths differ" <<<"$r"; then got="not caught: ${r:-nothing reported}"; fi
  report caught "$got" "mutant caught: $1"
}
gate_mutant 'a path dropped from the gate' 's/|\\\.config\///' "$ti"
gate_mutant 'a crates path dropped from the gate' 's/(keys|pki|attest|proto|/(keys|pki|attest|/' "$ti"
for c in oidc iam fetch accounts formula-client; do
  gate_mutant "crates/$c dropped from the gate" "s/|$c//" "$ti"
  gate_mutant "crates/$c dropped from CLAUDE.md's Gate paths" "s/\`crates\\/$c\\/\`, //" CLAUDE.md
done
gate_mutant 'a path dropped from CLAUDE.md' 's/`\.config\/`, //' CLAUDE.md
gate_mutant 'a crates path dropped from CLAUDE.md' 's/`crates\/pki\/`, //' CLAUDE.md
gate_mutant 'formulas/ dropped from the gate' 's/|formulas\///' "$ti"
gate_mutant 'a path only in CLAUDE.md' 's/`api\/`, /`api\/`, `docs\/`, /' CLAUDE.md

echo "ci-workflow: $passes passed, $fails failed"
((fails == 0))
