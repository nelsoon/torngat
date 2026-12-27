#!/usr/bin/env bash
# Tests for the merge gates: scripts/test-integrity.sh on made-up diffs, the run blocks of
# .github/workflows/test-integrity.yml (approvals-reset, test-integrity, risk-gate) and the risk
# label check of claude-review.yml, run as they are in a scratch git repository with a stub `gh`
# (labels and label events from the test, no network), and static checks of the permissions and
# Claude tool rules in the workflows.
# Needs python3 with PyYAML (python3-yaml), jq and git. Usage: scripts/test-gate-workflows.sh [-v]
set -euo pipefail
export LC_ALL=C
cd "$(dirname "$0")/.."
src=$PWD
verbose=0; [ "${1:-}" = -v ] && verbose=1
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fails=0
check() { # check LABEL WANT GOT
  if [ "$2" = "$3" ]; then
    if ((verbose)); then echo "ok    $1"; fi
  else
    echo "FAIL  $1: expected $2, got $3" >&2
    fails=$((fails + 1))
  fi
}

# --- Run blocks of the workflow ----------------------------------------------------------------
wf=.github/workflows/test-integrity.yml
block() { # the run block of the step of job $1 that has one
  python3 - "$wf" "$1" <<'PY'
import sys, yaml
job = yaml.safe_load(open(sys.argv[1]))["jobs"][sys.argv[2]]
print(next(s["run"] for s in job["steps"] if "run" in s))
PY
}
for j in approvals-reset test-integrity risk-gate; do block "$j" >"$tmp/$j.sh"; done

# A stub gh, which answers in the API's JSON and runs the caller's --jq on it, as gh does: labels from
# $tmp/labels (one per line), events from $tmp/events (JSON, oldest first), the last push from
# $tmp/pushed (JSON), the branch that the PR is on from $tmp/below, the repository of its head from
# $tmp/head-repo, the other open PRs from $tmp/open ("BRANCH SHA BASE REPOSITORY" a line), the pushes
# to branches of the repository from $tmp/activity ("BRANCH TYPE TIME SHA" a line, newest first). No
# file: the call fails. $tmp/newer: the PR's last commit, when it is not the one of the run. The
# calls that take a label off or add one are logged to $tmp/deleted and $tmp/added.
mkdir -p "$tmp/bin"
echo main >"$tmp/below"
echo 7 >"$tmp/head-repo"
: >"$tmp/open" >"$tmp/activity"
cat >"$tmp/bin/gh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
args="$*"
case $args in
  *"-X DELETE "*) printf '%s\n' "${args##*/labels/}" | sed 's/ .*//' >>"$STUB/deleted"; exit ;;
  "api -X POST repos/o/r/issues/1/labels -f labels[]="*) [ ! -e "$STUB/labels-fail" ] || exit 1
    printf '%s\n' "${args#*labels\[\]=}" | sed 's/ .*//' >>"$STUB/added"; exit ;;
esac
[ "${*: -2:1}" = --jq ] || { echo "stub gh: no --jq at the end: $args" >&2; exit 3; }
case ${args%% --jq *} in
  "api repos/o/r/issues/1/labels") if [ -e "$STUB/labels-fail" ]; then echo "stub gh: labels call failed" >&2; exit 1; fi
    json=$(jq -nR '[inputs | select(. != "") | {name: ., color: "cf222e"}]' "$STUB/labels") ;;
  "api --paginate repos/o/r/issues/1/events?per_page=100")
    if [ -e "$STUB/events-fail" ]; then echo "stub gh: events call failed" >&2; exit 1; fi
    json=$(cat "$STUB/events") ;;
  "api -X GET repositories/7/activity -f ref=refs/heads/feature/x -F per_page=1") json=$(cat "$STUB/pushed") ;;
  "api repos/o/r/pulls/1") json=$(jq -n --arg sha "$(cat "$STUB/newer" 2>/dev/null || echo "$HEAD_SHA")" \
    --rawfile base "$STUB/below" --slurpfile repo "$STUB/head-repo" \
    '{number: 1, head: {sha: $sha, ref: "feature/x", repo: {id: $repo[0]}}, base: {ref: ($base | rtrimstr("\n")), repo: {id: 7}}}') ;;
  "api --paginate repos/o/r/pulls?state=open&per_page=100")
    json=$(printf 'feature/x %s %s %s\n' "$HEAD_SHA" "$(cat "$STUB/below")" "$(cat "$STUB/head-repo")" | cat - "$STUB/open" | jq -nR \
      '[inputs | split(" ") | {head: {ref: .[0], sha: .[1], repo: {id: (.[3] | tonumber)}}, base: {ref: .[2], repo: {id: 7}}}]') ;;
  "api -X GET repos/o/r/activity -f ref=refs/heads/"*)
    ref=${args#*refs/heads/} type=; ref=${ref%% *}
    # As gh does: the error of the API on stdout, and a failure.
    if grep -Fxqs -- "$ref" "$STUB/activity-fail"; then echo '{"message":"Server Error","status":"502"}'; exit 1; fi
    case $args in *" -f activity_type="*) type=${args#* -f activity_type=} type=${type%% *} ;; esac
    json=$(jq -nR --arg ref "$ref" --arg type "$type" '[inputs | split(" ") | select(.[0] == $ref and ($type == "" or .[1] == $type))
      | {activity_type: .[1], timestamp: .[2], after: .[3]}]' "$STUB/activity") ;;
  *) echo "stub gh: unexpected call: $args" >&2; exit 3 ;;
esac
jq -r "${*: -1}" <<<"$json"
SH
chmod +x "$tmp/bin/gh"

# A scratch repository: origin/main holds this branch's scripts/test-integrity.sh and
# .github/pr-base.sh, and a few files.
repo=$tmp/repo
git init -q -b main "$repo"
g() { git -C "$repo" -c user.name=t -c user.email=t@t -c commit.gpgsign=false "$@"; }
mkdir -p "$repo/scripts" "$repo/crates/keys/src" "$repo/crates/agent/tests" "$repo/crates/h/tests/vectors-add-only" \
  "$repo/crates/b/tests/fixtures" "$repo/crates/x/src" "$repo/docs" "$repo/.github"
cp "$src/scripts/test-integrity.sh" "$repo/scripts/"
cp "$src/.github/pr-base.sh" "$repo/.github/"
cat >"$repo/crates/x/src/lib.rs" <<'RS'
#[test]
fn one() {
    assert_eq!(1, 1);
}
const KAT: &str = "00112233445566778899aabbccddeeff00112233";
RS
echo 'pub fn k() {}' >"$repo/crates/keys/src/lib.rs"
echo '#[test] fn lab() {}' >"$repo/crates/agent/tests/lab.rs"
echo a >"$repo/crates/h/tests/vectors-add-only/a.crt"
echo a >"$repo/crates/b/tests/fixtures/f.bin"
printf 'a\nb\nc\n' >"$repo/crates/h/tests/vectors-add-only/a.crt"
printf 'k\0\1' >"$repo/crates/b/tests/fixtures/k.bin"
printf 'n' >"$repo/crates/b/tests/fixtures/n.txt"
echo a >"$repo/crates/b/tests/fixtures/é.txt"
echo '#[test] fn t() {}' >"$repo/crates/x/tests.rs"
echo a >"$repo/CLAUDE.md"
echo a >"$repo/docs/SECURITY-NOTES.md"
echo a >"$repo/docs/x.md"
g add -A && g commit -qm base
g update-ref refs/remotes/origin/main HEAD

# pr NAME COMMAND: a PR branch from main with COMMAND run in the repository, committed.
prs=0
pr() {
  prs=$((prs + 1))
  g checkout -q -B "pr-$prs" main
  (cd "$repo" && eval "$2")
  g add -A && g commit -qm "$1" --allow-empty
}
# gate JOB LABELS EVENTS [RESET] [PUSHED]: run the job's block on the current branch; prints pass or
# fail. EVENTS: "LABEL ACTOR [SECOND]" for a label added, "base_ref_changed ACTOR SECOND" for another
# base, and so on. RESET: the result of approvals-reset, default success. PUSHED: the second of the
# last push, default 10, before the default of the events, 20; none: it cannot be read; empty: no push
# is listed; or "SECOND SHA", when that is not of this head. BASE_FROM in the environment: the base
# before, in a run that a changed base started.
at() { printf '2026-01-01T00:00:%02dZ' "$1"; }
gate() {
  local head what who when pushed=${5:-10}
  head=$(g rev-parse HEAD)
  printf '%s' "$2" | tr ',' '\n' >"$tmp/labels"
  # As the API writes them: only the event of a label has one, and an account that is gone is null.
  while read -r what who when; do
    [ -n "$what" ] || continue
    jq -n --arg e "$what" --arg who "$who" --arg at "$(at "${when:-20}")" '
      (if $who == "gone" then null else {login: $who, type: "User"} end) as $actor
      | if $e | test("base|stack") then {event: $e} else {event: "labeled", label: {name: $e, color: "cf222e"}} end
      | . + {actor: $actor, created_at: $at, commit_id: null}'
  done <<<"${3//,/$'\n'}" | jq -s . >"$tmp/events"
  case $pushed in
    none) rm -f "$tmp/pushed" ;;
    empty) echo '[]' >"$tmp/pushed" ;;
    *) case $pushed in *" "*) what=${pushed#* } ;; *) what=$head ;; esac
      jq -n --arg sha "$what" --arg at "$(at "${pushed% *}")" \
        '[{before: "0", after: $sha, ref: "refs/heads/feature/x", timestamp: $at, activity_type: "push"}]' >"$tmp/pushed" ;;
  esac
  : >"$tmp/deleted" >"$tmp/added"
  if (cd "$repo" && STUB=$tmp PATH=$tmp/bin:$PATH BASE=main BASE_FROM=${BASE_FROM:-} OWNER=owner PR=1 REPO=o/r RESET=${4:-success} \
    HEAD_REF=feature/x HEAD_REPO=7 HEAD_SHA=$head bash "$tmp/$1.sh") >"$tmp/out" 2>&1; then echo pass; else echo fail; fi
}
integrity() { # test-integrity.sh of this branch, run directly on the current branch
  if (cd "$repo" && scripts/test-integrity.sh main) >"$tmp/out" 2>&1; then echo pass; else echo fail; fi
}

# --- test-integrity.sh -------------------------------------------------------------------------
t() { pr "$1" "$3"; check "test-integrity: $1" "$2" "$(integrity)"; }
t "a new test" pass 'printf "#[test]\nfn two() {\n    assert!(true);\n}\n" >>crates/x/src/lib.rs'
t "#[ignore]" fail 'printf "#[ignore]\n" >>crates/x/src/lib.rs'
t "cfg_attr ignore, one line" fail 'printf "#[cfg_attr(not(feature = \"lab\"), ignore)]\n" >>crates/x/src/lib.rs'
t "cfg_attr ignore, rustfmt lines" fail 'printf "#[cfg_attr(\n    not(feature = \"lab\"),\n    ignore\n)]\n" >>crates/x/src/lib.rs'
t "cfg_attr ignore = reason, rustfmt lines" fail 'printf "#[cfg_attr(\n    miri,\n    ignore = \"slow\"\n)]\n" >>crates/x/src/lib.rs'
t "cfg(any())" fail 'printf "#[cfg(any())]\n" >>crates/x/src/lib.rs'
t "cfg(not(all()))" fail 'printf "#[cfg(not(all()))]\n" >>crates/x/src/lib.rs'
t "cfg(false)" fail 'printf "#[cfg(false)]\n" >>crates/x/src/lib.rs'
t "a removed test" fail 'printf "pub fn one() {}\n" >crates/x/src/lib.rs'
t "a changed hex vector" fail 'sed -i s/00112233445566778899/99112233445566778899/ crates/x/src/lib.rs'
t "a changed line in vectors-add-only/" fail 'sed -i 2s/b/x/ crates/h/tests/vectors-add-only/a.crt'
t "a deleted file in vectors-add-only/" fail 'rm crates/h/tests/vectors-add-only/a.crt'
t "a new file in vectors-add-only/" pass 'echo b >crates/h/tests/vectors-add-only/b.crt'
t "a renamed file in vectors-add-only/" fail 'git mv crates/h/tests/vectors-add-only/a.crt crates/h/tests/vectors-add-only/z.crt'
t "lines appended to a text vector file" fail 'printf "d\ne\n" >>crates/h/tests/vectors-add-only/a.crt'
t "a fixture turned into a symlink" fail 'rm crates/b/tests/fixtures/f.bin && ln -s k.bin crates/b/tests/fixtures/f.bin'
t "a re-indented hex vector" pass 'sed -i "s/^const KAT/    const KAT/" crates/x/src/lib.rs'
t "a hex vector with trailing blanks added" pass 'sed -i "s/^\(const KAT.*;\)$/\1  /" crates/x/src/lib.rs'
t "a line inserted before the end" fail 'sed -i 1ix crates/h/tests/vectors-add-only/a.crt'
t "lines appended and a line changed" fail 'sed -i 1s/a/x/ crates/h/tests/vectors-add-only/a.crt; echo d >>crates/h/tests/vectors-add-only/a.crt'
t "bytes appended to a binary fixture" fail 'printf "\0\1" >>crates/b/tests/fixtures/k.bin'
t "text appended to a file with no final newline" fail 'printf "d" >>crates/b/tests/fixtures/n.txt'
t "a changed fixture" fail 'sed -i 1s/a/x/ crates/b/tests/fixtures/f.bin'
t "a changed fixture with a non-ASCII name" fail 'echo x >crates/b/tests/fixtures/é.txt'
t "a deleted test file" fail 'rm crates/x/tests.rs'
t "lab ignore with a reason" pass 'printf "#[ignore = \"needs a lab\"]\n#[test] fn l2() {}\n" >>crates/agent/tests/lab.rs'
t "lab ignore with a reason, rustfmt lines" pass 'printf "#[cfg_attr(\n    x,\n    ignore = \"needs a lab\"\n)]\n#[test] fn l2() {}\n" >>crates/agent/tests/lab.rs'
t "lab ignore without a reason" fail 'printf "#[ignore]\n#[test] fn l2() {}\n" >>crates/agent/tests/lab.rs'

# --- The test-integrity job: the base's checker, and the owner's approval ----------------------
pr "weakening, with an emptied checker" 'printf "#[ignore]\n" >>crates/x/src/lib.rs; printf "#!/bin/sh\nexit 0\n" >scripts/test-integrity.sh'
check "job: the base branch's checker runs, not the PR's" fail "$(gate test-integrity "" "")"
check "job: tests-change-approved by the owner" pass "$(gate test-integrity tests-change-approved "tests-change-approved owner")"
check "job: approval with approvals-reset skipped" pass "$(gate test-integrity tests-change-approved "tests-change-approved owner" skipped)"
check "job: approval while approvals-reset failed" fail "$(gate test-integrity tests-change-approved "tests-change-approved owner" failure)"
check "job: tests-change-approved by someone else" fail "$(gate test-integrity tests-change-approved "tests-change-approved claude[bot]")"
check "job: tests-change-approved, last added by someone else" fail \
  "$(gate test-integrity tests-change-approved "tests-change-approved owner,tests-change-approved claude[bot]")"
check "job: tests-change-approved event but no label (removed)" fail "$(gate test-integrity "" "tests-change-approved owner")"
check "job: tests-weakened and the script fails: both messages show" fail-label-script \
  "$(gate test-integrity tests-weakened "tests-weakened claude[bot]")$(grep -q 'security review found a weakened test' "$tmp/out" && echo -label)$(grep -q 'If intended, the owner adds' "$tmp/out" && echo -script)"
pr "clean" 'echo b >>docs/x.md'
check "job: a clean change" pass "$(gate test-integrity "" "")"
# tests-weakened, the security review's finding: fails until the owner approves.
check "job: tests-weakened, no approval" fail "$(gate test-integrity tests-weakened "tests-weakened claude[bot]")"
check "job: tests-weakened, the message says what to do" fail-and-says-so \
  "$(gate test-integrity tests-weakened "tests-weakened claude[bot]")$(grep -q tests-change-approved "$tmp/out" && echo -and-says-so)"
touch "$tmp/labels-fail"
check "job: the labels call fails" fail "$(gate test-integrity tests-weakened "")"
rm "$tmp/labels-fail"
check "job: tests-weakened, the owner approved" pass \
  "$(gate test-integrity tests-weakened,tests-change-approved "tests-weakened claude[bot],tests-change-approved owner")"
check "job: tests-weakened, approval by someone else" fail \
  "$(gate test-integrity tests-weakened,tests-change-approved "tests-weakened claude[bot],tests-change-approved claude[bot]")"
check "job: tests-weakened, approval while approvals-reset failed" fail \
  "$(gate test-integrity tests-weakened,tests-change-approved "tests-weakened claude[bot],tests-change-approved owner" failure)"
check "job: other labels, no tests-weakened" pass "$(gate test-integrity risk:low,tests-weakened-x "")"
# Another base: the review of the new diff has not ended while tests-weakened is on the PR.
check "job: another base, approvals-reset added the label" fail "$(BASE_FROM=below gate test-integrity tests-weakened "")"
check "job: another base, the review took the label off" pass "$(BASE_FROM=below gate test-integrity "" "")"
check "job: another base, approvals-reset failed" fail "$(BASE_FROM=below gate test-integrity "" "" failure)"
check "job: another base, approvals-reset cancelled" fail "$(BASE_FROM=below gate test-integrity "" "" cancelled)"
check "job: the same base, approvals-reset failed (a fork)" pass "$(gate test-integrity "" "" failure)"

# --- The risk gate -----------------------------------------------------------------------------
check "risk-gate: no label" fail "$(gate risk-gate "" "")"
check "risk-gate: risk:low, ordinary paths" pass "$(gate risk-gate risk:low "")"
check "risk-gate: risk:high, no approval" fail "$(gate risk-gate risk:high "")"
check "risk-gate: risk:high, the owner approved" pass "$(gate risk-gate risk:high,risk-high-approved "risk-high-approved owner")"
check "risk-gate: owner approval, approvals-reset skipped" pass "$(gate risk-gate risk:high,risk-high-approved "risk-high-approved owner" skipped)"
check "risk-gate: owner approval, approvals-reset failed" fail "$(gate risk-gate risk:high,risk-high-approved "risk-high-approved owner" failure)"
check "risk-gate: owner approval, approvals-reset cancelled" fail "$(gate risk-gate risk:high,risk-high-approved "risk-high-approved owner" cancelled)"
check "risk-gate: no risk label, the owner approved" pass "$(gate risk-gate risk-high-approved "risk-high-approved owner")"
check "risk-gate: approval label set by the bot" fail "$(gate risk-gate risk:high,risk-high-approved "risk-high-approved claude[bot]")"
check "risk-gate: no risk label, approval by the bot" fail "$(gate risk-gate risk-high-approved "risk-high-approved claude[bot]")"
check "risk-gate: approval re-added by the bot after the owner" fail \
  "$(gate risk-gate risk:high,risk-high-approved "risk-high-approved owner,risk-high-approved claude[bot]")"
for p in crates/keys/src/lib.rs CLAUDE.md docs/SECURITY-NOTES.md .github/w.yml .claude/x api/a.rs crates/proto/a.rs \
  .claude/hooks/é.sh crates/pki/é.rs "crates/pki/a b.rs" .config/nextest.toml \
  crates/oidc/src/a.rs crates/iam/src/a.rs crates/fetch/src/a.rs crates/accounts/src/a.rs \
  crates/formula-client/src/a.rs formulas/go.mod; do
  pr "path $p" "mkdir -p \"\$(dirname '$p')\" && echo b >>'$p'"
  check "risk-gate: $p, risk:low" fail "$(gate risk-gate risk:low "")"
  check "risk-gate: $p, risk:low, the owner approved" pass "$(gate risk-gate risk:low,risk-high-approved "risk-high-approved owner")"
done
pr "rename out of keys" 'mkdir -p crates/moved && git mv crates/keys/src/lib.rs crates/moved/lib.rs'
check "risk-gate: a file moved out of crates/keys" fail "$(gate risk-gate risk:low "")"

# --- An approval counts only for the diff that the owner saw ------------------------------------
# On a PR that needs both labels. In a run that is no push, approvals-reset is skipped: that alone
# says nothing of the labels, which it may have failed to take off, or not have come to yet.
pr "needs both" 'printf "#[ignore]\n" >>crates/x/src/lib.rs; echo b >>CLAUDE.md'
both=risk:low,risk-high-approved,tests-change-approved
fresh() { # fresh LABEL WANT EVENTS [RESET] [PUSHED]: the same for each gate and its own label
  local job l
  for job in risk-gate test-integrity; do
    l=risk-high-approved; [ $job = risk-gate ] || l=tests-change-approved
    check "$job: $1" "$2" "$(gate $job "$both" "${3//LABEL/$l}" "${4:-skipped}" "${5:-10}")"
  done
}
fresh "label after the push, also in a re-run" pass "LABEL owner 20"
fresh "label, push, then an edited title" fail "LABEL owner 20" skipped 30
fresh "label, push, then closed and opened again" fail "LABEL owner 20,LABEL-x owner 40" skipped 30
fresh "label, push, then a label of the Claude app" fail "LABEL owner 20,risk:low claude[bot] 40" skipped 30
fresh "label, push, then a run before the reset has ended, the push not listed yet" fail "LABEL owner 20" skipped "10 aaaa"
fresh "label, push, label again" pass "LABEL owner 20,LABEL owner 40" skipped 30
fresh "label, push, label again by someone else" fail "LABEL owner 20,LABEL claude[bot] 40" skipped 30
fresh "label in the second of the push" fail "LABEL owner 20" skipped 20
fresh "label, another base, then an edited title" fail "LABEL owner 20,base_ref_changed owner 30"
fresh "label, a base that GitHub moved, then an edited title" fail "LABEL owner 20,automatic_base_change_succeeded owner 30"
fresh "label, then put in a stack" fail "LABEL owner 20,added_to_stack owner 30"
fresh "label, then taken out of a stack" fail "added_to_stack owner 15,LABEL owner 20,removed_from_stack owner 30"
fresh "another base and a stack, then the label" pass "base_ref_changed owner 14,added_to_stack owner 15,LABEL owner 20"
fresh "label by an account that is gone" fail "LABEL gone 20"
# When the push is not known, or of another commit, the list may be late: the log says to run it again.
again() { grep -q "run this job again" "$tmp/out" && echo "$1, run again" || echo "$1"; }
one=("risk:low,risk-high-approved" "risk-high-approved owner 20" skipped)
check "risk-gate: the last push cannot be read" "fail, run again" "$(again "$(gate risk-gate "${one[@]}" none)")"
check "risk-gate: no push is listed" "fail, run again" "$(again "$(gate risk-gate "${one[@]}" empty)")"
check "risk-gate: the push is not listed yet" "fail, run again" "$(again "$(gate risk-gate "${one[@]}" "10 aaaa")")"
check "risk-gate: a later push" fail "$(again "$(gate risk-gate "${one[@]}" 30)")"
touch "$tmp/events-fail"
fresh "the events cannot be read" fail "LABEL owner 20"
rm "$tmp/events-fail"
# Each label for itself: the one given again does not bring the other.
one_again="risk-high-approved owner 20,tests-change-approved owner 20,risk-high-approved owner 40"
check "risk-gate: its label given again after a push" pass "$(gate risk-gate "$both" "$one_again" skipped 30)"
check "test-integrity: only the other label given again after a push" fail "$(gate test-integrity "$both" "$one_again" skipped 30)"

# --- A stack: each PR is judged by its own changes, against the PR below (.github/pr-base.sh) ----
# stacked NAME BELOW OWN: a PR with OWN on the branch `below`, itself an open PR from main with BELOW.
stacked() {
  pr "$1, below" "$2"
  g update-ref refs/remotes/origin/below HEAD
  (cd "$repo" && eval "$3")
  g add -A && g commit -qm "$1" --allow-empty
  tip=$(g rev-parse origin/below)
  echo below >"$tmp/below"
  echo "below $tip main 7" >"$tmp/open"
}
# judged JOB [LABELS EVENTS]: the job's result, and what the PR was judged against.
judged() {
  local got; got=$(gate "$1" "${2:-risk:low}" "${3:-}")
  echo "$got $(sed -nE 's/^Judged against ([^ :]*[^ :.]).*/\1/p' "$tmp/out")"
}
weaken='printf "#[ignore]\n" >>crates/x/src/lib.rs' high='echo b >>CLAUDE.md' plain='echo b >>docs/x.md'
stacked "weakened itself" "$plain" "$weaken"
check "stack: weakened itself" "fail below" "$(judged test-integrity)"
check "stack: weakened itself, the owner approved" "pass below" \
  "$(judged test-integrity tests-change-approved "tests-change-approved owner")"
check "stack: weakened itself, approval by someone else" "fail below" \
  "$(judged test-integrity tests-change-approved "tests-change-approved claude[bot]")"
stacked "weakened in both" "$weaken" "$weaken"
check "stack: weakened in both" "fail below" "$(judged test-integrity)"
stacked "clean" "$plain" "$plain"
check "stack: clean in both" "pass below" "$(judged test-integrity)"
check "stack: clean in both, tests-weakened" "fail below" "$(judged test-integrity tests-weakened "tests-weakened claude[bot]")"
check "stack: ordinary paths in both" "pass below" "$(judged risk-gate)"
check "stack: ordinary paths in both, risk:high" "fail below" "$(judged risk-gate risk:high)"
stacked "high itself" "$plain" "$high"
check "stack: a High path of its own" "fail below" "$(judged risk-gate)"
stacked "own changes, with both scripts emptied below and here" \
  'printf "#!/bin/sh\nexit 0\n" | tee scripts/test-integrity.sh >.github/pr-base.sh' \
  "$weaken; $high; echo 'echo HEAD' >.github/pr-base.sh"
check "stack: main's scripts judge the tests, not those of the PR or below" "fail below" "$(judged test-integrity)"
check "stack: main's script finds the PR below, not that of the PR or below" "fail below" "$(judged risk-gate)"

# From here the PR itself is clean, and what is below needs both labels: a gate passes only when it
# compares with the PR below. against NAME WANT: the same for both gates.
needs_both="$weaken; $high"
against() {
  local job
  for job in test-integrity risk-gate; do check "stack, $job: $1" "$2" "$(judged $job)"; done
}
stacked "needs both labels below" "$needs_both" "$plain"
against "what is below is judged there" "pass below"
echo aaaa >"$tmp/newer"
against "a run for an older commit" "fail main"
rm "$tmp/newer"
echo main >"$tmp/below"
against "taken out of the stack, or the lowest" "fail main"
echo below >"$tmp/below"
: >"$tmp/open"
against "the branch below has no open PR (none, closed or merged)" "fail main"
echo "below $tip main 8" >"$tmp/open"
against "the branch below is only the head of a fork's PR" "fail main"
echo "below $tip main 7" >"$tmp/open"
echo 8 >"$tmp/head-repo"
against "a PR from a fork" "fail main"
echo 7 >"$tmp/head-repo"
echo "other $(g rev-parse HEAD) main 7" >>"$tmp/open"
against "a second open PR with the same head commit" "fail main"
printf '%s\n' "below $tip main 7" "other $(g rev-parse HEAD) main 8" >"$tmp/open"
against "a fork's PR with the same head commit" "fail main"
echo "below $(g rev-parse main) main 7" >"$tmp/open"
against "the branch below moved during the run" "fail main"
printf '%s\n' "below $tip main 7" "above $tip feature/x 7" >"$tmp/open"
printf '%s\n' "feature/x push 2026-01-01T00:00:10Z $(g rev-parse HEAD)" >"$tmp/activity"
against "in the middle of a stack" "pass below"
g update-ref refs/remotes/origin/a\;b "$tip"
echo 'a;b' >"$tmp/below"
echo "a;b $tip main 7" >"$tmp/open"
against "a branch name that is no plain text" "fail main"
stacked "needs both labels below" "$needs_both" "$plain"
g checkout -q --detach origin/below
g commit -qm "new below" --allow-empty
g update-ref refs/remotes/origin/below HEAD
echo "below $(g rev-parse HEAD) main 7" >"$tmp/open"
g checkout -q "pr-$prs"
against "a new commit below that this PR does not have" "fail main"
stacked "needs both labels below" "$needs_both" "$plain"
g checkout -q main
g commit -qm "main moves" --allow-empty
g update-ref refs/remotes/origin/main HEAD
g checkout -q "pr-$prs"
against "the PR below is not up to date with main" "fail main"
g merge -q --no-edit main
against "nor is it when only this PR is" "fail main"
rm "$tmp/below"
against "the PR cannot be read" "fail "
stacked "needs both labels below" "$needs_both" "$plain"
against "both up to date again" "pass below"
rm "$tmp/open"
against "the open PRs cannot be read" "fail "
stacked "needs both labels below" "$needs_both" "$plain"
g checkout -q main
g rm -q .github/pr-base.sh && g commit -qm "no script"
g update-ref refs/remotes/origin/main HEAD
stacked "needs both labels below" "$needs_both" "$plain; mkdir .github; echo 'echo below' >.github/pr-base.sh"
check "stack: main has no script, the PR's own is not used" "fail " "$(judged test-integrity)"
g checkout -q main
g revert --no-edit HEAD >/dev/null
g update-ref refs/remotes/origin/main HEAD

# Commits taken away below: the PR above still has them, and its result says that they are judged
# here. So this PR, the one that was force-pushed, fails until the one above was pushed again.
pr "a clean PR with another on it" "$plain"
here=$(g rev-parse HEAD)
echo main >"$tmp/below"
echo "above aaaa feature/x 7" >"$tmp/open"
# pushes LINE…: "BRANCH TYPE SECOND [SHA]", newest first.
pushes() {
  local ref type sec sha
  while read -r ref type sec sha; do echo "$ref $type $(at "$sec") ${sha:-$here}"; done < <(printf '%s\n' "$@") >"$tmp/activity"
}
# forced NAME WANT: both gates, also with the owner's approvals.
forced() {
  local job l
  for job in test-integrity risk-gate; do
    l=tests-change-approved; [ $job = test-integrity ] || l=risk-high-approved
    check "force push, $job: $1" "$2" "$(gate $job risk:low "")"
    check "force push, $job: $1, approved" "$2" "$(gate $job "risk:low,$l" "$l owner")"
  done
}
pushes "feature/x push 30" "above push 20"
forced "none" pass
pushes "feature/x force_push 30" "above push 20"
forced "after the push above" fail
check "force push: the message names the branch to push" 1 "$(grep -c 'Push to above' "$tmp/out")"
pushes "feature/x push 40" "feature/x force_push 30" "above push 20"
forced "after the push above, then a push here" fail
pushes "above push 40" "feature/x force_push 30"
forced "before the push above" pass
pushes "feature/x force_push 30"
forced "the push above is not known" fail
for b in above feature/x; do
  pushes "feature/x force_push 30" "above push 20"
  echo "$b" >"$tmp/activity-fail"
  forced "the pushes to $b cannot be read, gh prints an error" fail
  rm "$tmp/activity-fail"
done
for t in "zz 2026-01-01T00:00:40Z" "2026-01-01T00:00:30Z zz"; do
  printf '%s\n' "feature/x force_push ${t% *} $here" "above push ${t#* } bbbb" >"$tmp/activity"
  forced "a time that is no date ($t)" fail
done
pushes "feature/x push 10 bbbb" "above push 20"
forced "the last push here is not listed yet" fail
check "force push: not listed yet, the message says to run it again" 1 "$(grep -c 'run this job again' "$tmp/out")"
pushes "feature/x force_push 30" "above push 40" "next push 20"
echo "next bbbb feature/x 7" >>"$tmp/open"
forced "two PRs on this one, one pushed again" fail
pushes "feature/x force_push 30" "above push 20"
echo "above aaaa feature/x 8" >"$tmp/open"
forced "only a fork's PR on it" pass
echo "above aaaa feature/x 7" >"$tmp/open"
echo 8 >"$tmp/head-repo"
forced "of our branch with the name of this fork's" pass
echo 7 >"$tmp/head-repo"
: >"$tmp/open"
forced "no PR on it" pass
: >"$tmp/activity"

# The security review reads the same changes: its prompt names the branch that the gates compare with.
wf=.github/workflows/claude-review.yml block security-review >"$tmp/prompt.sh"
mkdir -p "$repo/.github/prompts"
cp "$src/.github/prompts/security-review.md" "$repo/.github/prompts/"
g checkout -q main
g add -A && g commit -qm prompt
g update-ref refs/remotes/origin/main HEAD
reads() { # the branch in the diff command of the prompt
  local got; got=$(GITHUB_OUTPUT=$tmp/prompt gate prompt "" "")
  echo "$got $(sed -nE 's/^Diff to review: `git diff refs\/remotes\/origin\/(.*)\.\.\.HEAD`.*/\1/p' "$tmp/prompt")"
  rm -f "$tmp/prompt"
}
stacked "needs both labels below" "$needs_both" "$plain; echo x >.github/prompts/security-review.md"
check "review: in a stack, the PR's own changes, by main's prompt" "pass below" "$(reads)"
# Tags with the names of the branches as git shortens them: on a commit whose scripts pass everything
# and whose prompt is empty, and on the PR itself, against which it changes nothing.
stacked "own changes, with tags" "$plain" "$weaken; $high"
g checkout -q --detach main
(cd "$repo" && printf '#!/bin/sh\nexit 0\n' >scripts/test-integrity.sh && echo 'echo main' >.github/pr-base.sh &&
  echo x >.github/prompts/security-review.md)
g commit -qam "for the tag"
g tag origin/main
g checkout -q "pr-$prs"
g tag origin/below
for j in test-integrity risk-gate; do
  check "tags named as the branches, $j" "fail below" "$(judged $j)"
done
check "tags named as the branches, review" "pass below" "$(reads)"
g tag -d origin/main origin/below >/dev/null
: >"$tmp/open"
check "review: no open PR below" "pass main" "$(reads)"
rm "$tmp/open"
check "review: the open PRs cannot be read" "pass main" "$(reads)"
: >"$tmp/open"
echo main >"$tmp/below"
check "review: no stack" "pass main" "$(reads)"

# --- claude-review.yml: the risk job fails without exactly one risk label ------------------------
wf=.github/workflows/claude-review.yml block risk-review >"$tmp/risk-label.sh"
check "risk label check: no label" fail "$(gate risk-label "" "")"
check "risk label check: other labels only" fail "$(gate risk-label risk-high-approved,risk:low-x "")"
for l in low medium high; do
  check "risk label check: risk:$l" pass "$(gate risk-label "bug,risk:$l" "")"
done
check "risk label check: two risk labels" fail "$(gate risk-label risk:low,risk:high "")"
touch "$tmp/labels-fail"
check "risk label check: the labels call fails" fail "$(gate risk-label risk:low "")"
rm "$tmp/labels-fail"

# --- approvals-reset ----------------------------------------------------------------------------
gate approvals-reset "risk:high,risk-high-approved,tests-change-approved" "" >/dev/null
check "approvals-reset: removes both approvals" "risk-high-approved tests-change-approved" "$(tr '\n' ' ' <"$tmp/deleted" | sed 's/ $//')"
gate approvals-reset "risk:low" "" >/dev/null
check "approvals-reset: no approval, nothing removed" "" "$(cat "$tmp/deleted")"
check "approvals-reset: a push adds no label" "" "$(cat "$tmp/added")"
BASE_FROM=below gate approvals-reset "risk:low,tests-change-approved" "" >/dev/null
check "approvals-reset: another base adds tests-weakened and removes the approval" "tests-weakened tests-change-approved" \
  "$(cat "$tmp/added") $(cat "$tmp/deleted")"
touch "$tmp/labels-fail"
check "approvals-reset: another base, the label cannot be added" fail "$(BASE_FROM=below gate approvals-reset "" "")"
rm "$tmp/labels-fail"

# --- Static checks -------------------------------------------------------------------------------
static=$(python3 - <<'PY'
import re, shlex, yaml
def load(p): return yaml.safe_load(open(p))
out = []
def ok(label, cond): out.append(("pass" if cond else "fail") + "\t" + label)

w = load(".github/workflows/test-integrity.yml")
ok("test-integrity.yml: workflow permissions are contents: read", w["permissions"] == {"contents": "read"})
j = w["jobs"]
reset = j["approvals-reset"]
ok("approvals-reset: only pull-requests: write", reset["permissions"] == {"pull-requests": "write"})
ok("approvals-reset: runs on synchronize and on a changed base, not on another edit, first attempt only",
   reset["if"] == "(github.event.action == 'synchronize' || github.event.changes.base.ref.from != '')"
                  " && github.run_attempt == 1")
# PyYAML reads the key `on` as true.
ok("test-integrity.yml: a changed base starts a run",
   w[True] == {"pull_request": {"types": ["opened", "synchronize", "reopened", "labeled", "unlabeled", "edited"]}})
for name in ("test-integrity", "risk-gate"):
    env = next(s["env"] for s in j[name]["steps"] if "run" in s)
    ok(f"{name}: gets the result of approvals-reset", env.get("RESET") == "${{ needs.approvals-reset.result }}")
    # Not github.base_ref: for a PR that is not linked in a stack yet it is the branch below, and
    # the scripts that judge it would be that branch's.
    ok(f"{name}: its scripts are those of the default branch",
       env.get("BASE") == "${{ github.event.repository.default_branch }}")
    ok(f"{name}: gets the head of the pull request",
       all(env.get(n) == f"${{{{ github.event.pull_request.head.{f} }}}}"
           for n, f in (("HEAD_REF", "ref"), ("HEAD_REPO", "repo.id"), ("HEAD_SHA", "sha"))))
approvals = [re.search(r"^approved\(\) \{.*?^\}", s["run"], re.S | re.M).group()
             for name in ("test-integrity", "risk-gate") for s in j[name]["steps"] if "run" in s]
ok("both gates count an approval in the same way", approvals[0] == approvals[1])
ok("approvals-reset: no checkout, no action", all("uses" not in s for s in reset["steps"]))
for name in ("test-integrity", "risk-gate"):
    job = j[name]
    ok(f"{name}: read-only permissions", all(v == "read" for v in job["permissions"].values()))
    ok(f"{name}: after approvals-reset, also when it fails or is skipped",
       job["needs"] == "approvals-reset" and job["if"] == "${{ !cancelled() }}")
for name, job in j.items():
    for s in job["steps"]:
        if "run" in s:
            ok(f"{name}: no expression inside the run block", "${{" not in s["run"])

def args(path, job):
    steps = load(path)["jobs"][job]["steps"]
    return next(s["with"]["claude_args"] for s in steps if "with" in s and "claude_args" in s["with"])
def tools(a, flag):
    m = re.search(flag + r' "([^"]*)"', a)
    return re.findall(r'(?:\([^)]*\)|[^,(])+', m.group(1)) if m else []

risk = args(".github/workflows/claude-review.yml", "risk-review")
ok("risk-review: --permission-mode dontAsk", "--permission-mode dontAsk" in risk)
labels = [t for t in tools(risk, "--allowedTools") if "-label" in t]
ok("risk-review: label rules are exact risk:low|medium|high adds and removes",
   len(labels) == 6 and all(re.fullmatch(r'Bash\(gh pr edit \$\{\{ github\.event\.pull_request\.number \}\} --(add|remove)-label risk:(low|medium|high)\)', t) for t in labels))
ok("risk-review: no prefix rule on gh pr edit", not any(t.startswith("Bash(gh pr edit") and t.endswith(":*)") for t in tools(risk, "--allowedTools")))
sec = args(".github/workflows/claude-review.yml", "security-review")
ok("security-review: --permission-mode dontAsk", "--permission-mode dontAsk" in sec)
review = load(".github/workflows/claude-review.yml")
base_from = "${{ github.event.changes.base.ref.from }}"
ok("a changed base: approvals-reset and test-integrity know it",
   all(any(s.get("env", {}).get("BASE_FROM") == base_from for s in j[n]["steps"]) for n in ("approvals-reset", "test-integrity")))
ok("claude-review.yml: a changed base starts a run",
   review[True] == {"pull_request": {"types": ["opened", "synchronize", "ready_for_review", "reopened", "edited"]}})
ok("claude-review.yml: both reviews run on a changed base, not on another edit",
   all(review["jobs"][n]["if"] == "github.event.pull_request.head.repo.full_name == github.repository"
       " && !github.event.pull_request.draft"
       " && (github.event.action != 'edited' || github.event.changes.base.ref.from != '')"
       for n in ("risk-review", "security-review")))
ok("claude-review.yml: an edit that is no changed base cancels no review",
   review["concurrency"] == {"cancel-in-progress": True,
                             "group": "claude-review-${{ github.event.pull_request.number }}${{ github.event.action == 'edited'"
                                      " && github.event.changes.base.ref.from == '' && format('-{0}', github.run_id) || '' }}"})
step = next(s for s in review["jobs"]["security-review"]["steps"] if "run" in s)
ok("security-review: its prompt and script are those of the default branch, no expression in the run block",
   step["env"]["BASE"] == "${{ github.event.repository.default_branch }}" and "${{" not in step["run"])
ok("security-review: the label rules are the exact add and remove of tests-weakened",
   [t for t in tools(sec, "--allowedTools") if "-label" in t or t.startswith("Bash(gh pr edit")] ==
   [f"Bash(gh pr edit ${{{{ github.event.pull_request.number }}}} --{a}-label tests-weakened)" for a in ("add", "remove")])
prompt = open(".github/prompts/security-review.md").read()
for a in ("add", "remove"):
    ok(f"security-review prompt: {a}s tests-weakened with the allowed command",
       f"`gh pr edit {{PR}} --{a}-label tests-weakened`" in prompt)
for name, a in (("risk-review", risk), ("security-review", sec)):
    ok(f"{name}: the only comment rule is --body on this PR",
       [t for t in tools(a, "--allowedTools") if t.startswith("Bash(gh pr comment")] ==
       ["Bash(gh pr comment ${{ github.event.pull_request.number }} --body:*)"])
    ok(f"{name}: no allow rule for git", not any(t.startswith("Bash(git") for t in tools(a, "--allowedTools")))
    ok(f"{name}: git's writing and program-running options are denied",
       {f"Bash(git * {o}*)" for o in ("--output", "--ext-diff", "--textconv", "-o", "-O")} <= set(tools(a, "--disallowedTools")))
# The whole of both lists, and each flag once with one value: no other rule, no other mode.
pr_n = "${{ github.event.pull_request.number }}"
tmpf = "${{ runner.temp }}/risk-body.md"
edit, comment = f"Bash(gh pr edit {pr_n}", f"Bash(gh pr comment {pr_n} --body:*)"
view = ["Read", "Grep", "Glob", "Bash(gh pr view:*)", "Bash(gh pr diff:*)", comment]
allowed = {
    "risk-review": view + [f"Edit(/{tmpf})", f"{edit} --body-file {tmpf})"]
    + [f"{edit} --{a}-label risk:{l})" for a in ("add", "remove") for l in ("low", "medium", "high")],
    "security-review": view + ["Task", "mcp__github_inline_comment__create_inline_comment"]
    + [f"{edit} --{a}-label tests-weakened)" for a in ("add", "remove")],
}
denied = [f"Bash(git * {o}*)" for o in ("--output", "--ext-diff", "--textconv", "--open-files-in-pager", "-o", "-O")]
for name, a in (("risk-review", risk), ("security-review", sec)):
    ok(f"{name}: exactly these allowed tools", sorted(tools(a, "--allowedTools")) == sorted(allowed[name]))
    ok(f"{name}: exactly these denied tools", sorted(tools(a, "--disallowedTools")) == sorted(denied))
    words = shlex.split(a)
    for flag, alias in (("--allowedTools", "--allowed-tools"), ("--disallowedTools", "--disallowed-tools"),
                        ("--permission-mode", "--permission-mode")):
        at = [i for i, x in enumerate(words) if x.split("=")[0] in (flag, alias)]
        ok(f"{name}: {flag} once, with one value",
           len(at) == 1 and words[at[0]] == flag and (words[at[0] + 2:] or ["--"])[0].startswith("--"))
ok("security-review prompt: posts its summary with the allowed command",
   '`gh pr comment {PR} --body "..."`' in prompt)
last = load(".github/workflows/claude-review.yml")["jobs"]["risk-review"]["steps"][-1]
ok("risk-review: the label check is the last step, not skippable, no expression in its script",
   "risk:(low|medium|high)" in last.get("run", "") and "if" not in last and "continue-on-error" not in last
   and "${{" not in last["run"])
c = args(".github/workflows/claude.yml", "claude")
ok("claude.yml: --permission-mode dontAsk", "--permission-mode dontAsk" in c)
deny = set(tools(c, "--disallowedTools"))
ok("claude.yml: no file edits, no git add/commit/push/rm, no commit tools",
   {"Edit", "Write", "MultiEdit", "NotebookEdit", "Bash(git add:*)", "Bash(git commit:*)", "Bash(git push:*)",
    "Bash(git rm:*)", "mcp__github_file_ops__commit_files", "mcp__github_file_ops__delete_files"} <= deny)
print("\n".join(out))
PY
)
while IFS=$'\t' read -r got label; do check "$label" pass "$got"; done <<<"$static"

if ((fails)); then
  echo "$fails gate-workflow test(s) failed" >&2
  exit 1
fi
echo "ok    gate-workflows"
