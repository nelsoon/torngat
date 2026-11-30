#!/usr/bin/env bash
# Table test for .claude/hooks/push-guard.sh. Builds throwaway repositories (one on main, one on a
# feature branch, and a few with risky config), feeds the hook the PreToolUse JSON it gets from
# Claude Code, and checks allow (exit 0, silent) or refuse (exit 2, message on stderr).
# The real checkout is never touched. Usage: scripts/test-push-guard.sh [-v]
set -euo pipefail
cd "$(dirname "$0")/.."
hook=$PWD/.claude/hooks/push-guard.sh
verbose=0; [ "${1:-}" = -v ] && verbose=1
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# Hermetic git: no user or system config (aliases, push.default) leaks into the test.
export HOME=$tmp/home GIT_CONFIG_NOSYSTEM=1 GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.invalid \
  GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.invalid
mkdir -p "$HOME"
mk() { # mk NAME BRANCH [git config KEY VALUE]...
  local d=$tmp/$1; shift
  git init -q -b "$1" "$d"; shift
  git -C "$d" commit -q --allow-empty -m init
  while (($#)); do git -C "$d" config "$1" "$2"; shift 2; done
}
mk feat feature/x
mk main main
mk master master
mk detached feature/y; git -C "$tmp/detached" checkout -q --detach
mk matching feature/x push.default matching
mk upstream feature/x push.default upstream
mk rpush feature/x remote.origin.push 'refs/heads/feature/x:refs/heads/main'
mk mirror feature/x remote.origin.mirror true
mk tags feature/x; git -C "$tmp/tags" tag v1
mk alias feature/x alias.p 'push --force' alias.st status
mkdir -p "$tmp/feat/sub"

pass=0 fail=0
# t EXPECT DIR COMMAND — EXPECT is allow or refuse, DIR the cwd the hook is told.
t() {
  local want=$1 d=$tmp/$2 c=$3 got err rc show
  show=${3//$'\n'/'\n'}
  err=$(jq -n --arg c "$c" --arg d "$d" '{tool_name:"Bash",cwd:$d,tool_input:{command:$c}}' | "$hook" 2>&1 >/dev/null) && rc=0 || rc=$?
  case $rc in 0) got=allow ;; 2) got=refuse ;; *) got="exit-$rc" ;; esac
  if [ "$got" = "$want" ] && { [ "$got" = refuse ] || [ -z "$err" ]; }; then
    pass=$((pass + 1)); printf 'ok    %-6s %-9s %s\n' "$want" "[$2]" "$show"
  else
    fail=$((fail + 1)); printf 'FAIL  %-6s %-9s %s   (got %s)\n' "$want" "[$2]" "$show" "$got"
  fi
  if ((verbose)) && [ -n "$err" ]; then printf '        %s\n' "${err%%. Force pushes*}"; fi
  return 0
}

# Allowed: PR branch pushes and commands that are not pushes.
t allow feat   'git push -u origin feature/x'
t allow feat   'git push'
t allow feat   'git push origin HEAD'
t allow feat   'git push origin @'
t allow feat   'git status && git push -u origin feature/x'
t allow feat   'git push --set-upstream origin feature/x'
t allow feat   'git push origin HEAD:refs/heads/feature/x'
t allow feat   'git push origin HEAD:feature/x'
t allow feat   'git push origin main:feature/x'
t allow feat   'git push --dry-run -v origin feature/x'
t allow feat   'git push -o ci.skip origin feature/x'
t allow feat   'git push --no-verify --porcelain origin feature/x'
t allow feat   'git push origin feature/x 2>&1 | tail -5'
t allow feat   'git push -u origin feature/x # --force'
t allow feat   'git -C sub push -u origin feature/x'
t allow feat   'cd sub && git push origin feature/x'
t allow main   'cd ../feat && git push'
t allow main   'git -C ../feat push'
t allow main   'git status; git log --oneline -3'
t allow main   'git stash push -m wip'
t allow main   'git commit -m "push fix"'
t allow main   'gh pr create --title "harness: guard" --body-file /tmp/body.md'
t allow main   'cargo test -p store'
t allow alias  'git st'
t allow tags   'git push origin feature/x'
t allow feat   'git push https://example.invalid/r.git feature/x'
t allow feat   'git push -u origin feature/x; git log --oneline -1'
t allow feat   'git commit -F - <<'\''EOF'\''
harness: a message
EOF
git push -u origin feature/x'

# Force, in any spelling.
t refuse feat  'git push --force origin feature/x'
t refuse feat  'git push origin feature/x --force'
t refuse feat  'git push --force-with-lease origin feature/x'
t refuse feat  'git push --force-with-lease=feature/x:abc123 origin feature/x'
t refuse feat  'git push --force-if-includes origin feature/x'
t refuse feat  'git push --forc origin feature/x'
t refuse feat  'git push -f origin feature/x'
t refuse feat  'git push -uf origin feature/x'
t refuse feat  'git push -fu origin feature/x'
t refuse feat  'git push origin +feature/x'
t refuse feat  'git push origin +HEAD:feature/x'
# Deletion, mirror, prune, all, tags.
t refuse feat  'git push --delete origin old'
t refuse feat  'git push -d origin old'
t refuse feat  'git push -ud origin old'
t refuse feat  'git push origin :old'
t refuse feat  'git push origin :'
t refuse feat  'git push --mirror origin'
t refuse feat  'git push --prune origin feature/x'
t refuse feat  'git push --all origin'
t refuse feat  'git push --branches origin'
t refuse feat  'git push --tags origin'
t refuse feat  'git push --follow-tags origin feature/x'
t refuse feat  'git push origin refs/tags/v1'
t refuse feat  'git push origin v1:refs/tags/v1'
t refuse feat  'git push origin tag v1'
t refuse tags  'git push origin v1'
# Destination main or master.
t refuse feat  'git push origin HEAD:main'
t refuse feat  'git push origin feature/x:refs/heads/main'
t refuse feat  'git push origin x:heads/main'
t refuse feat  'git push origin HEAD:MAIN'
t refuse feat  'git push origin main'
t refuse feat  'git push origin master'
t refuse feat  'git push origin refs/heads/main'
t refuse feat  'git push origin feature/main'
t refuse feat  'git push origin HEAD:HEAD'
t refuse feat  'git push HEAD:main'
t refuse main  'git push'
t refuse main  'git push origin'
t refuse main  'git push -u origin HEAD'
t refuse main  'git push origin @'
t refuse master 'git push'
t refuse feat  'cd ../main && git push'
t refuse feat  'git -C ../main push'
t refuse main  '(cd ../feat) && git push'
t refuse detached 'git push'
# Config that moves the destination.
t refuse matching 'git push'
t refuse upstream 'git push'
t refuse rpush 'git push origin'
t refuse rpush 'git push origin feature/x'
t refuse mirror 'git push origin'
t refuse feat  'git -c push.default=matching push'
t refuse feat  'git -c alias.p=push p -f'
t refuse alias 'git p origin feature/x'
t refuse feat  'GIT_DIR=/elsewhere/.git git push'
t refuse feat  'HOME=/elsewhere git push'
t refuse feat  'export GIT_CONFIG_GLOBAL=/elsewhere; git push'
t refuse feat  'git --git-dir=/elsewhere/.git push'
# Hidden in compound commands, substitutions, other programs.
t refuse feat  'git status && git push --force origin feature/x'
t refuse feat  'git fetch; git push -f origin feature/x'
t refuse feat  'git log | git push -f origin feature/x'
t refuse feat  'true || git push -f origin feature/x'
t refuse feat  'sleep 1 & git push -f origin feature/x'
t refuse feat  '(cd sub && git push -f origin feature/x)'
t refuse feat  '{ git push -f origin feature/x; }'
t refuse feat  'if true; then git push -f origin feature/x; fi'
t refuse feat  'echo $(git push -f origin feature/x)'
t refuse feat  'echo `git push -f origin feature/x`'
t refuse feat  'x=$(git push origin HEAD:main)'
t refuse feat  'cat <(git push -f origin feature/x)'
t refuse feat  'git status
git push -f origin feature/x'
t refuse feat  'env git push --force origin feature/x'
t refuse feat  'sudo git push origin feature/x'
t refuse feat  'xargs git push -f'
t refuse feat  'bash -c '\''git push --force origin feature/x'\'''
t refuse feat  'eval "git push -f origin feature/x"'
t refuse feat  'git push -u origin feature/x; git push origin HEAD:main'
# Mentions in quoted strings and here-documents are refused (chosen: fail closed).
t refuse feat  'echo "git push --force"'
t refuse feat  'git commit -m "$(cat <<'\''EOF'\''
refuse a git push to main
EOF
)"'
t refuse feat  'bash <<EOF
git push -f origin feature/x
EOF'
t refuse feat  'git pu'\'''\''sh -f origin feature/x'
t refuse feat  'g'\''it'\'' push -f origin feature/x'
t refuse feat  '\git push -f origin feature/x'
t refuse feat  '/usr/bin/git push -f origin feature/x'
t refuse feat  'git-push -f origin feature/x'
t refuse feat  'git -C /tmp push -f origin x'
t refuse feat  'git --no-pager push -f origin feature/x'
t refuse feat  'G=git; $G push origin feature/x'
t refuse feat  'f() { git "$@"; }; f push -f origin feature/x'
# Cannot parse with confidence: refused.
t refuse feat  'git push origin "$BRANCH"'
t refuse feat  'git push origin feature/*'
t refuse feat  'cd "$X" && git push -u origin feature/x'
t refuse feat  'git push origin feature/x '\''unterminated'
t refuse feat  'git push --receive-pack=/x origin feature/x'
t refuse feat  'git push --unknown-option origin feature/x'
t refuse feat  'git push -z origin feature/x'
t refuse feat  'git --exec-path=/x push origin feature/x'
t refuse feat  'git send-pack --force origin main'
t refuse feat  'git subtree push --prefix=d origin feature/x'
t refuse feat  'git push origin ^feature/x'

echo "push-guard: $pass passed, $fail failed"
((fail == 0))
