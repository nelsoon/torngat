#!/usr/bin/env bash
# Static checks of the build cache in .github/workflows/ci.yml (docs/adlc-harness.md, "CI build
# cache"): only a run on main writes the cache, after every test and never when the job failed;
# a pull request restores, saves nothing; the key holds the commit, the toolchain and the system
# packages, not the runner image version; every action is pinned to a full commit SHA. Each check
# is also run against a mutated copy of the workflow, which must fail it.
# Needs python3 with PyYAML (python3-yaml). Usage: scripts/test-ci-workflow.sh
set -euo pipefail
export LC_ALL=C
cd "$(dirname "$0")/.."
wf=.github/workflows/ci.yml
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

static() { # static FILE: prints one "fail<TAB>label" line per broken rule; nothing when all hold
  python3 -I - "$1" <<'PY'
import re, sys, yaml
w = yaml.safe_load(open(sys.argv[1]))
on = w.get("on", w.get(True))  # PyYAML reads the key `on` as True
job = w["jobs"]["check"]
steps = job["steps"]
out = []
def bad(label, cond):
    if not cond:
        out.append("fail\t" + label)

bad("a schedule trigger (the weekly cold run)", "schedule" in on)
bad("push only on main", on["push"]["branches"] == ["main"])
bad("pull_request trigger", "pull_request" in on)
bad("a named runner image, not a moving label", re.fullmatch(r"ubuntu-\d\d\.\d\d", str(job["runs-on"])) is not None)

shas = set()
for j in w["jobs"].values():
    for s in j["steps"]:
        if "uses" in s:
            m = re.fullmatch(r"([\w.-]+/[\w.-]+)(/[\w./-]+)?@([0-9a-f]{40})", s["uses"])
            bad(f"{s['uses']} is pinned to a full commit SHA", m is not None)
            if m and m.group(1) == "actions/cache":
                shas.add(m.group(3))
for name, j in w["jobs"].items():
    for s in j["steps"]:
        u = s.get("uses", "")
        bad(f"{name}: no plain actions/cache (its post step saves on every run)", not re.match(r"actions/cache@", u))
        bad(f"{name}: actions/cache only in the check job", not u.startswith("actions/cache") or name == "check")
bad("restore and save of actions/cache use one SHA", len(shas) == 1)
for s in steps:
    bad("no `|| true` and no `; true` in a run step (a failure must fail the job)",
        not re.search(r"\|\|\s*true\b|;\s*true\b", s.get("run", "")))
bad("hashFiles is used once, in the system step, never after target/ is on the disk",
    open(sys.argv[1]).read().count("hashFiles(") == 1 and "hashFiles(" in str(next((x for x in steps if x.get("id") == "system"), {})))

restore = [s for s in steps if s.get("uses", "").startswith("actions/cache/restore@")]
save = [s for s in steps if s.get("uses", "").startswith("actions/cache/save@")]
bad("exactly one restore and one save step", len(restore) == 1 and len(save) == 1)
if len(restore) == 1 and len(save) == 1:
    r, s = restore[0], save[0]
    bad("the save step is the last step of the job (after every test)", steps[-1] is s)
    cond = s.get("if", "")
    bad("save: runs on push and on schedule", "github.event_name == 'push'" in cond and "github.event_name == 'schedule'" in cond)
    bad("save: only on refs/heads/main, joined with &&", re.search(r"\)\s*&&\s*github\.ref == 'refs/heads/main'\s*$", cond) is not None)
    bad("save: no status function that runs it after a failure",
        re.search(r"always\(\)|failure\(\)|cancelled\(\)|!\s*success\(\)", cond) is None)
    bad("save: no pull_request in its condition", "pull_request" not in cond)
    bad("no step before the save continues on error", not any(x.get("continue-on-error") for x in steps))
    bad("the job has no condition of its own", "if" not in job)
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
names = [s.get("id") for s in steps]
sysrun = next((x.get("run", "") for x in steps if x.get("id") == "system"), "")
bad("the weekly run's entry has a name of its own (cold-<run id>), the others the commit",
    "schedule" in sysrun and "cold-$GITHUB_RUN_ID" in sysrun and "entry=$GITHUB_SHA" in sysrun)
bad("the compiler packages are hashed, not only the gcc and g++ metapackages", "'gcc-[0-9]*'" in sysrun and "'g++-[0-9]*'" in sysrun)
bad("rust step has the id the key reads", "rust" in names)
bad("system step has the id the key reads", "system" in names)
if "system" in names and "rust" in names and restore:
    bad("the packages are installed before the key is computed",
        any("apt-get install" in s.get("run", "") for s in steps[:names.index("system")]))
    bad("the key is computed before the restore", steps.index(restore[0]) > names.index("system") and names.index("system") > names.index("rust"))

# Content-keyed mtimes (scripts/ci-mtimes.sh): given back after the restore and before any cargo
# step, in every run; the manifest written right before the save, under the save's condition.
runs = [x.get("run", "") for x in steps]
mr = [i for i, x in enumerate(runs) if x.strip() == "scripts/ci-mtimes.sh restore"]
ms = [i for i, x in enumerate(runs) if x.strip() == "scripts/ci-mtimes.sh save"]
bad("one ci-mtimes.sh restore step and one ci-mtimes.sh save step, and no other use of it",
    len(mr) == 1 and len(ms) == 1 and sum(bool(re.search(r"scripts/ci-mtimes\.sh", x)) for x in runs) == 2)
if len(mr) == 1 and restore:
    i = mr[0]
    bad("mtimes restore: no condition (every run, pull requests included)", "if" not in steps[i])
    bad("mtimes restore: the step right after the cache restore (before any cargo step)", i == steps.index(restore[0]) + 1)
if len(ms) == 1 and save:
    i = ms[0]
    bad("mtimes save: the step right before the cache save", i + 1 == steps.index(save[0]))
    bad("mtimes save: exactly the cache save's condition", "if" in steps[i] and steps[i]["if"] == save[0].get("if"))
if restore and save:
    import fnmatch
    for st in (restore[0], save[0]):
        paths = [p.strip() for p in st["with"]["path"].splitlines() if p.strip()]
        bad("the manifest is in what the cache keeps (target, not excluded)",
            "target" in paths and not any(fnmatch.fnmatch("target/ci-mtimes", p[1:]) for p in paths if p.startswith("!")))
bad("ci-mtimes.sh keeps its manifest at target/ci-mtimes",
    re.search(r"^manifest=target/ci-mtimes$", open("scripts/ci-mtimes.sh").read(), re.M) is not None)
bad("scripts/test-ci-mtimes.sh runs in the job", "scripts/test-ci-mtimes.sh" in runs)
for line in out:
    print(line)
PY
}

fails=0 passes=0
report() { # report WANT GOT LABEL
  if [ "$1" = "$2" ]; then passes=$((passes + 1)); echo "ok    $3"; else echo "FAIL  $3: expected $1, got $2" >&2; fails=$((fails + 1)); fi
}

got=$(static "$wf") || got="Python stopped"
report "" "$got" "ci.yml holds every rule of the cache"

mutant() { # mutant LABEL EXPECTED-FAILURE SED-SCRIPT: caught only when static ends well and names EXPECTED
  local m="$tmp/m.yml" got=caught r
  sed -e "$3" "$wf" >"$m"
  if cmp -s "$m" "$wf"; then got="unchanged: the mutation does not apply"
  elif ! r=$(static "$m" 2>&1); then got="Python stopped, not a check: $(tail -n1 <<<"$r")"
  elif ! grep -Fq -- "$(printf 'fail\t')$2" <<<"$r"; then got="not caught with '$2': ${r:-nothing reported}"
  fi
  report caught "$got" "mutant caught: $1"
}
save_if="^        if: (github.event_name == 'push'"
mutant 'save also on pull requests' 'save: no pull_request' "s/${save_if} || /        if: (github.event_name == 'pull_request' || github.event_name == 'push' || /"
mutant 'save without the main condition' 'save: only on refs/heads/main' "s/ \&\& github.ref == 'refs\/heads\/main'\$//"
mutant 'save with always()' 'save: no status function' "s/${save_if}/        if: always() \&\& (github.event_name == 'push'/"
mutant 'save with failure()' 'save: no status function' "s/${save_if}/        if: failure() || (github.event_name == 'push'/"
mutant 'save without a condition' 'save: runs on push and on schedule' "/${save_if}/d"
mutant 'the schedule dropped from the save' 'save: runs on push and on schedule' "s/ || github.event_name == 'schedule')/)/"
mutant 'the restore also on the weekly run' 'restore: skipped on the weekly cold run' "/if: github.event_name != 'schedule'/d"
mutant 'a plain actions/cache' 'check: no plain actions/cache' "s|actions/cache/restore@|actions/cache@|"
mutant 'the commit left out of the key' 'key holds steps.system.outputs.entry' "s/-\${{ steps.system.outputs.entry }}//"
mutant 'the toolchain left out of the key' 'key holds steps.rust.outputs.cachekey' "s/-\${{ steps.rust.outputs.cachekey }}//"
mutant 'the system packages left out of the key' 'key holds steps.system.outputs.hash' "s/-\${{ steps.system.outputs.hash }}//"
mutant 'the lock left out of the key' 'key holds steps.system.outputs.lock' "s/-\${{ steps.system.outputs.lock }}//"
mutant 'the image version back in the key' 'key does not hold the runner image version' "s/-\${{ steps.system.outputs.hash }}/-\${{ env.ImageVersion }}/"
mutant 'restore and save keys that differ' 'restore and save: the same key' '/cache\/save@/,/key:/s/steps.rust.outputs.cachekey/steps.rust.outputs.other/'
mutant 'hashFiles in the save key' 'hashFiles is used once' "/cache\/save@/,/key:/s/steps.system.outputs.lock/hashFiles('**\/Cargo.lock')/"
mutant 'the weekly run saving under the commit' "the weekly run's entry" 's/cold-\$GITHUB_RUN_ID/$GITHUB_SHA/'
mutant 'only the gcc and g++ metapackages hashed' 'the compiler packages are hashed' "s/ 'gcc-\[0-9\]\*' 'g++-\[0-9\]\*'//"
mutant 'the schedule trigger dropped' 'a schedule trigger' '/^  schedule:$/,+1d'
mutant 'a moving runner label' 'a named runner image' 's/runs-on: ubuntu-26.04/runs-on: ubuntu-latest/'
mutant 'an action pinned to a tag' 'actions/cache/save@v6 is pinned' 's|actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0|actions/cache/save@v6|'
mutant 'the save with another SHA' 'restore and save of actions/cache use one SHA' 's|actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9|actions/cache/save@0123456789abcdef0123456789abcdef01234567|'
mutant 'a step after the save' 'the save step is the last step' 's|^  deny:$|      - run: echo done\n  deny:|'
mutant 'continue-on-error on a step' 'no step before the save continues on error' 's|^      - run: scripts/test-push-guard.sh$|      - run: scripts/test-push-guard.sh\n        continue-on-error: true|'
mutant 'a job condition' 'the job has no condition' 's|^    runs-on: ubuntu-26.04$|&\n    if: false|'
mutant 'the fallback across lock files on main' 'restore-keys: main restores only' "s/format('v2-{0}-{1}-{2}-{3}-{4}-', runner.os, runner.arch, steps.system.outputs.hash, steps.rust.outputs.cachekey, steps.system.outputs.lock)/format('v2-{0}-{1}-{2}-{3}-', runner.os, runner.arch, steps.system.outputs.hash, steps.rust.outputs.cachekey)/"
mutant '|| true on a run step' 'no `|| true`' 's|^      - run: du -sh target ~/.cargo/registry$|& \|\| true|'
mutant '; true on a run step' 'no `|| true`' 's|^      - run: du -sh target ~/.cargo/registry$|&; true|'
mutant 'actions/cache in the deny job' 'deny: actions/cache only in the check job' 's|^      - uses: EmbarkStudios|      - uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0\n        with:\n          path: x\n          key: x\n&|'
mr_line='^      - run: scripts\/ci-mtimes.sh restore$'
ms_if="^      - if: (github.event_name == 'push' || "
mutant 'the mtimes restore removed' 'one ci-mtimes.sh restore step' "/${mr_line}/d"
mutant 'the mtimes restore on main only' 'mtimes restore: no condition' "s/${mr_line}/      - if: github.ref == 'refs\/heads\/main'\n        run: scripts\/ci-mtimes.sh restore/"
mutant 'the mtimes restore before the cache restore' 'mtimes restore: the step right after the cache restore' "/${mr_line}/d; s/^      - uses: actions\/cache\/restore@/      - run: scripts\/ci-mtimes.sh restore\n&/"
mutant 'the mtimes restore after the first clippy' 'mtimes restore: the step right after the cache restore' "/${mr_line}/d; s/^      - run: cargo clippy --workspace .*/&\n      - run: scripts\/ci-mtimes.sh restore/"
mutant 'the mtimes restore after a script step' 'mtimes restore: the step right after the cache restore' "/${mr_line}/d; s/^      - run: scripts\/test-push-guard.sh\$/&\n      - run: scripts\/ci-mtimes.sh restore/"
mutant '|| true on the mtimes restore' 'no `|| true`' "s/${mr_line}/      - run: scripts\/ci-mtimes.sh restore || true/"
mutant 'the mtimes restore continues on error' 'no step before the save continues on error' "s/${mr_line}/&\n        continue-on-error: true/"
mutant 'the manifest save removed' 'one ci-mtimes.sh restore step and one ci-mtimes.sh save step' "/${ms_if}/,+1d"
mutant 'the manifest save without a condition' "mtimes save: exactly the cache save's condition" "s/${ms_if}.*/      - name: manifest/"
mutant 'the manifest save also on pull requests' "mtimes save: exactly the cache save's condition" "s/${ms_if}/      - if: (github.event_name == 'pull_request' || github.event_name == 'push' || /"
mutant 'the manifest save after the cache save' 'mtimes save: the step right before the cache save' "/${ms_if}/,+1d; s/^  deny:\$/      - run: scripts\/ci-mtimes.sh save\n  deny:/"
mutant 'the manifest left out of the cache' 'the manifest is in what the cache keeps' 's|^            !target/\*\*/incremental$|&\n            !target/ci-mtimes|'
mutant 'test-ci-mtimes.sh not run' 'scripts/test-ci-mtimes.sh runs in the job' '/^      - run: scripts\/test-ci-mtimes.sh$/d'

echo "ci-workflow: $passes passed, $fails failed"
((fails == 0))
