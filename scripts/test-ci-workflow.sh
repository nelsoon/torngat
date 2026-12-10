#!/usr/bin/env bash
# Static checks of the build cache in .github/workflows/ci.yml (docs/adlc-harness.md, "CI build
# cache"): only a run on main writes the cache, after every test and never when the job failed;
# a pull request restores and saves nothing; the key holds the commit, the toolchain and the system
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
bad("no plain actions/cache (its post step saves on every run): only restore and save",
    not any(re.fullmatch(r"actions/cache@.*", s.get("uses", "")) for s in steps))
bad("restore and save of actions/cache use one SHA", len(shas) == 1)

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
    for part in ("github.sha", "steps.rust.outputs.cachekey", "steps.system.outputs.hash", "hashFiles('**/Cargo.lock')"):
        bad(f"key holds {part}", part in key)
    bad("key does not hold the runner image version", "ImageVersion" not in key and "image" not in key.lower())
    rk = r["with"].get("restore-keys", "")
    bad("restore-keys: main restores only its own lock file, a pull request any",
        "github.ref == 'refs/heads/main'" in rk and rk.count("hashFiles('**/Cargo.lock')") == 1 and "github.sha" not in rk)
    bad("restore-keys: ends in a dash, so it matches by prefix", rk.count("-'") >= 2)
names = [s.get("id") for s in steps]
bad("rust step has the id the key reads", "rust" in names)
bad("system step has the id the key reads", "system" in names)
if "system" in names and "rust" in names and restore:
    bad("the packages are installed before the key is computed",
        any("apt-get install" in s.get("run", "") for s in steps[:names.index("system")]))
    bad("the key is computed before the restore", steps.index(restore[0]) > names.index("system") and names.index("system") > names.index("rust"))
for line in out:
    print(line)
PY
}

fails=0
report() { # report WANT GOT LABEL
  if [ "$1" = "$2" ]; then echo "ok    $3"; else echo "FAIL  $3: expected $1, got $2" >&2; fails=$((fails + 1)); fi
}

got=$(static "$wf") || got="Python stopped"
report "" "$got" "ci.yml holds every rule of the cache"

mutant() { # mutant LABEL SED-SCRIPT
  local m="$tmp/m.yml" got=caught
  sed -e "$2" "$wf" >"$m"
  if cmp -s "$m" "$wf"; then got="unchanged: the mutation does not apply"
  elif ! r=$(static "$m" 2>&1) || [ -z "$r" ]; then got="not caught: ${r:-nothing reported}"
  fi
  report caught "$got" "mutant caught: $1"
}
save_if="^        if: (github.event_name == 'push'"
mutant 'save also on pull requests' "s/${save_if} || /        if: (github.event_name == 'pull_request' || github.event_name == 'push' || /"
mutant 'save without the main condition' "s/ \&\& github.ref == 'refs\/heads\/main'\$//"
mutant 'save with always()' "s/${save_if}/        if: always() \&\& (github.event_name == 'push'/"
mutant 'save with failure()' "s/${save_if}/        if: failure() || (github.event_name == 'push'/"
mutant 'save without a condition' "/${save_if}/d"
mutant 'the schedule dropped from the save' "s/ || github.event_name == 'schedule')/)/"
mutant 'the restore also on the weekly run' "/if: github.event_name != 'schedule'/d"
mutant 'a plain actions/cache' "s|actions/cache/restore@|actions/cache@|"
mutant 'the commit left out of the key' "s/-\${{ github.sha }}//"
mutant 'the toolchain left out of the key' "s/-\${{ steps.rust.outputs.cachekey }}//"
mutant 'the system packages left out of the key' "s/-\${{ steps.system.outputs.hash }}//"
mutant 'the image version back in the key' "s/-\${{ steps.system.outputs.hash }}/-\${{ env.ImageVersion }}/"
mutant 'the schedule trigger dropped' '/^  schedule:$/,+1d'
mutant 'a moving runner label' 's/runs-on: ubuntu-26.04/runs-on: ubuntu-latest/'
mutant 'an action pinned to a tag' 's|actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0|actions/cache/save@v6|'
mutant 'the save with another SHA' 's|actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9|actions/cache/save@0123456789abcdef0123456789abcdef01234567|'
mutant 'a step after the save' 's|^  deny:$|      - run: echo done\n  deny:|'
mutant 'continue-on-error on a step' 's|^      - run: scripts/test-push-guard.sh$|      - run: scripts/test-push-guard.sh\n        continue-on-error: true|'
mutant 'a job condition' 's|^    runs-on: ubuntu-26.04$|&\n    if: false|'
mutant 'the fallback across lock files on main' "s/format('v2-{0}-{1}-{2}-{3}-{4}-', runner.os, runner.arch, steps.system.outputs.hash, steps.rust.outputs.cachekey, hashFiles('\*\*\/Cargo.lock'))/format('v2-{0}-{1}-{2}-{3}-', runner.os, runner.arch, steps.system.outputs.hash, steps.rust.outputs.cachekey)/"

if ((fails)); then echo "$fails ci-workflow test(s) failed" >&2; exit 1; fi
echo "ok    ci-workflow"
