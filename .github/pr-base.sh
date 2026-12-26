#!/usr/bin/env bash
# Prints the branch that a PR's own changes are judged against: the branch of the PR below, or
# `main`. Each change is then judged once, in the PR that brings it: GitHub merges a PR of a stack
# only with those below it, whose required checks must pass too.
# The PR below is the open PR of this repository whose branch this PR is on, by its base as the API
# gives it (github.base_ref is `main` in a stack). Whatever is missing or unclear means `main`.
# A result stays on its commit, so it must stay true when the branch below moves:
#  - new commits below: the PR no longer contains that branch, so the stack is not linear and does
#    not merge until this PR gets them, by a push that is judged anew;
#  - commits taken away below (a force push): this PR still has them, and its result says that they
#    are the PR below's. So the PR that was force-pushed fails here until each PR on it was pushed
#    again. That is the one case in which this script fails (or when GitHub does not answer).
# The gates (test-integrity.yml) and the security review run main's copy, never a PR's. It is in
# .github/ so that a change to it counts as High. Tested by scripts/test-gate-workflows.sh.
# From the environment: BASE (`main`), GH_TOKEN, HEAD_SHA, PR, REPO. In a clone with all branches.
set -euo pipefail
export LC_ALL=C
use() { # use BRANCH [WHY]
  echo "Judged against $1${2:+: $2}." >&2
  echo "$1"
  exit 0
}
pushed() { # pushed FIELD BRANCH [OPTION…]: of the last push to BRANCH that GitHub lists
  gh api -X GET "repos/$REPO/activity" -f ref="refs/heads/$2" -F per_page=1 "${@:3}" --jq ".[0].$1 // \"\""
}

pr=$(gh api "repos/$REPO/pulls/$PR" \
  --jq '[.head.sha, .head.ref, .base.ref, .head.repo.id == .base.repo.id] | @tsv')
IFS=$'\t' read -r sha branch below ours <<<"$pr"
[ "$sha" = "$HEAD_SHA" ] || use "$BASE" "this run is for a commit that is not the PR's last"
[ "$ours" = true ] || use "$BASE" # a fork's: its branch may have the name of one of ours
open=$(gh api --paginate "repos/$REPO/pulls?state=open&per_page=100" \
  --jq '.[] | [.head.sha, .head.ref, .base.ref, .head.repo.id == .base.repo.id] | @tsv')

above=$(awk -F '\t' -v b="$branch" '$3 == b && $4 == "true" { print $2 }' <<<"$open")
if [ -n "$above" ]; then
  if [ "$(pushed after "$branch")" != "$HEAD_SHA" ]; then
    echo "The last push that GitHub lists for $branch is not of this commit. The list may only be late: run this job again." >&2
    exit 1
  fi
  forced=$(pushed timestamp "$branch" -f activity_type=force_push)
  date='^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$'
  while [ -n "$forced" ] && read -r up; do
    last=$(pushed timestamp "$up") # on its own line: a failed call stops the script
    [[ $forced =~ $date && $last =~ $date && ! $last < $forced ]] && continue
    echo "$branch was force-pushed ($forced), and the PR on it ($up) not after that (${last:-not known}): it may bring what was taken away here. Push to $up (an empty commit will do), then run this job again." >&2
    exit 1
  done <<<"$above"
fi

[ "$below" != "$BASE" ] || use "$BASE"
# The name goes into the prompt of the security review.
[[ $below =~ ^[A-Za-z0-9._/-]+$ ]] || use "$BASE" "the name of the branch below has other characters than A-Z a-z 0-9 . _ / -"
# Checks belong to a commit: two PRs with the same one, also a fork's, would share their results.
[ "$(cut -f 1 <<<"$open" | grep -Fxc -- "$HEAD_SHA")" = 1 ] || use "$BASE" "not exactly one open PR has this head commit"
tip=$(awk -F '\t' -v b="$below" '$2 == b && $4 == "true" { print $1; exit }' <<<"$open")
[ -n "$tip" ] || use "$BASE" "$below is not the branch of an open PR of this repository"
[ "$(git rev-parse -q --verify "refs/remotes/origin/$below^{commit}")" = "$tip" ] || use "$BASE" "$below moved during this run"
git merge-base --is-ancestor "$tip" "$HEAD_SHA" || use "$BASE" "$below has commits that this PR does not have: merge it into this branch"
# Else what `main` brought would count as this PR's, or hide what it takes away.
git merge-base --is-ancestor "refs/remotes/origin/$BASE" "$tip" || use "$BASE" "$below is not up to date with $BASE"
use "$below" "the changes of the PRs below are judged there"
