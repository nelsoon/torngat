#!/usr/bin/env bash
# Table test for .claude/hooks/shell-write-guard.sh: feeds the hook the PreToolUse JSON it gets from
# Claude Code (with agent_type for a subagent) and checks allow (exit 0, silent) or refuse (exit 2,
# message on stderr). Usage: scripts/test-shell-write-guard.sh [-v]
set -euo pipefail
cd "$(dirname "$0")/.."
hook=$PWD/.claude/hooks/shell-write-guard.sh
verbose=0; [ "${1:-}" = -v ] && verbose=1
# The hook must exist, be non-empty and executable: an emptied hook would allow everything.
if ! [ -s "$hook" ] || ! [ -x "$hook" ]; then
  echo "FAIL  $hook is missing, empty or not executable" >&2
  exit 1
fi
fails=0
run() { # run EXPECT AGENT COMMAND   (EXPECT: allow|refuse, AGENT: - for the main session)
  local want=$1 agent=$2 cmd=$3 json err rc
  if [ "$agent" = - ]; then
    json=$(jq -n --arg c "$cmd" '{tool_name:"Bash",tool_input:{command:$c}}')
  else
    json=$(jq -n --arg c "$cmd" --arg a "$agent" '{tool_name:"Bash",agent_type:$a,tool_input:{command:$c}}')
  fi
  rc=0; err=$("$hook" <<<"$json" 2>&1 >/dev/null) || rc=$?
  if [ "$want" = allow ] && [ "$rc" = 0 ] && [ -z "$err" ]; then
    if ((verbose)); then echo "ok    allow  [$agent] $cmd"; fi
  elif [ "$want" = refuse ] && [ "$rc" = 2 ] && [ -n "$err" ]; then
    if ((verbose)); then echo "ok    refuse [$agent] $cmd"; fi
  else
    echo "FAIL  expected $want, got exit $rc ($err): [$agent] $cmd" >&2
    fails=$((fails + 1))
  fi
}

# --- Main session: writes onto harness paths are refused ---
for p in .claude/hooks/push-guard.sh .claude/settings.json .github/workflows/ci.yml CLAUDE.md \
  docs/SECURITY-NOTES.md scripts/test-integrity.sh ./scripts/test-push-guard.sh \
  /home/u/repo/.claude/agents/scout.md .claude/worktrees/h1/.claude/settings.json \
  .claude/worktrees/h1/CLAUDE.md; do
  run refuse - "echo x > $p"
  run refuse - "echo x >> $p"
  run refuse - "echo x >$p"
  run refuse - "echo x 2>&1 &> $p"
  run refuse - "echo x | tee $p"
  run refuse - "echo x | tee -a $p"
  run refuse - "sed -i s/a/b/ $p"
  run refuse - "sed -i.bak s/a/b/ $p"
  run refuse - "sed -ni s/a/b/p $p"
  run refuse - "perl -pi -e s/a/b/ $p"
  run refuse - "cp /tmp/x $p"
  run refuse - "mv /tmp/x $p"
  run refuse - "mv $p /tmp/x"
  run refuse - "rm -f $p"
  run refuse - "install -m 755 /tmp/x $p"
  run refuse - "dd if=/tmp/x of=$p"
  run refuse - "truncate -s 0 $p"
  run refuse - "touch $p"
  run refuse - "ls && echo x > \"$p\""
  run refuse - "FOO=1 sudo tee $p"
  run refuse - "git checkout main -- $p"
  run refuse - "git -C . restore $p"
  run allow - "cat $p"
  run allow - "grep -n x $p"
  run allow - "diff $p /tmp/x"
  run allow - "cp $p /tmp/x"
  run allow - "sed -n 1,5p $p"
  run allow - "git diff $p"
  run allow - "git log -- $p"
done
run refuse - "cp -t .claude/hooks /tmp/x"
run refuse - "cp --target-directory=.github/workflows /tmp/x"
run refuse - "rm -rf .claude"
run refuse - "find .github -name x -delete"
run refuse - "find .claude -type f -exec rm {} +"
run refuse - "cd x; echo a > .claude/hooks/y.sh"
run refuse - "echo \$(echo a > .claude/hooks/y.sh)"
run refuse - "echo a \`tee .claude/hooks/y.sh\`"
run refuse - $'echo one\necho two > .github/x'
# A worktree's own source files are not harness files.
run allow - "sed -i s/a/b/ .claude/worktrees/h1/crates/keys/src/lib.rs"
run allow - "echo x > .claude/worktrees/h1/docs/admin/a.md"
run allow - "cp /tmp/x .claude/worktrees/h1/scripts/ci-local.sh"
run allow - "cargo test -p store 2>&1 | tail -5"
run allow - "cargo build > /dev/null 2>&1"
run allow - "echo x > /tmp/out.txt"
run allow - "sed -i s/a/b/ crates/keys/src/lib.rs"
run allow - "echo x > docs/user/a.md"
run allow - "git push -u origin harness/x"
run allow - "ls .claude/agents"
run allow - "scripts/test-integrity.sh origin/main"
run allow - "cat scripts/test-integrity.sh | sed -i s/a/b/"
# Not a Bash call, or not a string command.
run allow - ""
if jq -n '{tool_name:"Read",tool_input:{file_path:"x"}}' | "$hook" 2>/dev/null; then :; else
  echo "FAIL  a Read call was refused" >&2; fails=$((fails + 1)); fi
for bad in '' 'not json' '{"tool_name":"Bash","tool_input":{}}' '{"tool_name":"Bash","tool_input":{"command":5}}'; do
  rc=0; "$hook" <<<"$bad" >/dev/null 2>&1 || rc=$?
  [ "$rc" = 2 ] || { echo "FAIL  bad input '$bad' gave exit $rc, expected 2" >&2; fails=$((fails + 1)); }
done

# --- Read-only agents: no write form at all ---
for a in scout reviewer security-reviewer runner; do
  run refuse "$a" "echo x > .claude/hooks/y.sh"
  run refuse "$a" "sed -i s/a/b/ crates/keys/src/lib.rs"
  run refuse "$a" "echo x > src/new.rs"
  run refuse "$a" "echo x >> notes.md"
  run refuse "$a" "cat a | tee out.txt"
  run refuse "$a" "cp a b"
  run refuse "$a" "mv a b"
  run refuse "$a" "rm a"
  run refuse "$a" "touch a"
  run refuse "$a" "mkdir d"
  run refuse "$a" "dd if=a of=b"
  run refuse "$a" "truncate -s 0 a"
  run refuse "$a" "find . -name x -delete"
  run refuse "$a" "find . -exec sh -c x {} ;"
  run refuse "$a" "bash -c 'echo x > a'"
  run refuse "$a" "python3 -c 'open(\"a\",\"w\")'"
  run refuse "$a" "perl -e 'print 1'"
  run refuse "$a" "patch -p1"
  run refuse "$a" "git add -A"
  run refuse "$a" "git commit -m x"
  run refuse "$a" "git checkout main"
  run refuse "$a" "git -C /x restore a"
  run refuse "$a" "git stash"
  run refuse "$a" "git reset --hard"
  run refuse "$a" "git diff --output=x"
  run refuse "$a" "cargo fmt"
  run refuse "$a" "cargo fmt --all"
  run refuse "$a" "cargo add serde"
  run refuse "$a" "cargo update"
  run refuse "$a" "cargo clippy --fix"
  run refuse "$a" "echo x > \$HOME/a"
  run allow "$a" "git diff main...HEAD"
  run allow "$a" "git log --oneline -5"
  run allow "$a" "git -C /x diff"
  run allow "$a" "git show HEAD:CLAUDE.md"
  run allow "$a" "gh pr diff 12"
  run allow "$a" "gh issue view 12"
  run allow "$a" "cat CLAUDE.md | grep x"
  run allow "$a" "ls -la .claude/agents"
  run allow "$a" "cargo fmt --all --check"
  run allow "$a" "cargo fmt --all -- --check"
  run allow "$a" "cargo clippy --workspace -- -D warnings"
  run allow "$a" "cargo test -p store 2>&1 | tail -3"
  run allow "$a" "grep -rn x crates/ > /dev/null"
  run allow "$a" "echo x 2>&1"
  run allow "$a" "sed -n 1,5p a"
done
for a in scout reviewer security-reviewer; do
  run refuse "$a" "echo x > /tmp/log.txt"
  run refuse "$a" "cargo test 2>&1 | tee /tmp/log.txt"
done
# The runner may keep logs under /tmp, nowhere else, and never on a harness path.
run allow runner "cargo test > /tmp/log.txt 2>&1"
run allow runner "cargo test 2>&1 | tee /tmp/log.txt"
run allow runner "mkdir /tmp/run1"
run refuse runner "cargo test > /tmp/../repo/log.txt"
run refuse runner "cargo test > /tmp/\$x"
run refuse runner "cargo test > log.txt"
run refuse runner "tee .github/x"
# A subagent without agent_type (agent_id only) is "unknown": the harness rule only.
json=$(jq -n '{tool_name:"Bash",agent_id:"a1",tool_input:{command:"echo x > notes.md"}}')
"$hook" <<<"$json" >/dev/null 2>&1 || { echo "FAIL  agent_id-only input was refused" >&2; fails=$((fails + 1)); }
# An unknown agent type is the main session: only the harness rule applies.
run allow other "echo x > notes.md"
run refuse other "echo x > .github/x"

if ((fails)); then
  echo "$fails shell-write-guard test(s) failed" >&2
  exit 1
fi
echo "ok    shell-write-guard"
