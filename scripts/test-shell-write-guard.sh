#!/usr/bin/env bash
# Table test for .claude/hooks/shell-write-guard.sh: feeds the hook the PreToolUse JSON it gets from
# Claude Code (with agent_type for a subagent, and cwd) and checks allow (exit 0, silent) or refuse
# (exit 2, message on stderr). The repository root is a made-up path, /r/repo: the hook only reads
# paths, it does not look at the file system. Usage: scripts/test-shell-write-guard.sh [-v]
set -euo pipefail
cd "$(dirname "$0")/.."
hook=$PWD/.claude/hooks/shell-write-guard.sh
verbose=0; [ "${1:-}" = -v ] && verbose=1
# The hook must exist, be non-empty and executable: an emptied hook would allow everything.
if ! [ -s "$hook" ] || ! [ -x "$hook" ]; then
  echo "FAIL  $hook is missing, empty or not executable" >&2
  exit 1
fi
R=/r/repo
W=$R/.claude/worktrees/h1
SP=/tmp/claude-$(id -u)/-r-repo/session/scratchpad
export CLAUDE_PROJECT_DIR=$R
fails=0
run() { # run EXPECT AGENT COMMAND   (EXPECT: allow|refuse, AGENT: - for the main session)
  local want=$1 agent=$2 cmd=$3 json err rc
  if [ "$agent" = - ]; then
    json=$(jq -n --arg c "$cmd" --arg d "$R" '{tool_name:"Bash",cwd:$d,tool_input:{command:$c}}')
  else
    json=$(jq -n --arg c "$cmd" --arg a "$agent" --arg d "$R" '{tool_name:"Bash",agent_type:$a,cwd:$d,tool_input:{command:$c}}')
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
  $R/.claude/agents/scout.md .claude/worktrees/h1/.claude/settings.json \
  .claude/worktrees/h1/CLAUDE.md $W/scripts/test-x.sh "\$CLAUDE_PROJECT_DIR/CLAUDE.md"; do
  run refuse - "echo x > $p"
  run refuse - "echo x >> $p"
  run refuse - "echo x >$p"
  run refuse - "echo x 2>&1 &> $p"
  run refuse - "echo x >& $p"
  run refuse - "echo x >| $p"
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
  run refuse - "\\rm -f $p"
  run refuse - "install -m 755 /tmp/x $p"
  run refuse - "dd if=/tmp/x of=$p"
  run refuse - "truncate -s 0 $p"
  run refuse - "touch $p"
  run refuse - "sort -o $p /tmp/x"
  run refuse - "sort -uo $p /tmp/x"
  run refuse - "sort --output=$p /tmp/x"
  run refuse - "shuf -o $p /tmp/x"
  run refuse - "ls && echo x > \"$p\""
  run refuse - "FOO=1 sudo tee $p"
  run refuse - "sudo -n -u root rm $p"
  run refuse - "env -i PATH=/bin rm $p"
  run refuse - "timeout -s KILL 10 cp /tmp/x $p"
  run refuse - "stdbuf -oL tee $p"
  run refuse - "setsid rm $p"
  run refuse - "flock /tmp/l rm $p"
  run refuse - "flock -w 600 /tmp/l env A=1 rm $p"
  run refuse - "flock /tmp/l -c 'echo x > $p'"
  run refuse - "bash -c 'echo x > $p'"
  run refuse - "eval 'rm $p'"
  run refuse - "echo \"\$(rm $p)\""
  run refuse - "tee >(cat > $p)"
  run refuse - "{ rm $p; }"
  run refuse - "if true; then rm $p; fi"
  run refuse - "echo x > \\"$'\n'"$p"
  run refuse - "git checkout main -- $p"
  run refuse - "git -C . restore $p"
  run allow - "cat $p"
  run allow - "grep -n x $p"
  run allow - "diff $p /tmp/x"
  run allow - "cp $p /tmp/x"
  run allow - "sed -n 1,5p $p"
  run allow - "git diff $p"
  run allow - "git log -- $p"
  run allow - "git commit -m 'move x -> $p'"
  run allow - "echo '# rm $p'"
  run allow - "# rm $p"
done
run refuse - "cp -t .claude/hooks /tmp/x"
run refuse - "cp --target-directory=.github/workflows /tmp/x"
run refuse - "cp --target-directory .github/workflows /tmp/x"
run refuse - "rm -rf .claude"
run refuse - "rm -rf $R/.claude"
run refuse - "rm -rf .claude/worktrees"
run refuse - "find .github -name x -delete"
run refuse - "find .claude -type f -exec rm {} +"
run refuse - "cd x; echo a > .claude/hooks/y.sh"
run refuse - "cd $R/.claude && rm hooks/x.sh"
run refuse - "echo \$(echo a > .claude/hooks/y.sh)"
run refuse - "echo a \`tee .claude/hooks/y.sh\`"
run refuse - $'echo one\necho two > .github/x'
run refuse - "split -l 10 /tmp/x scripts/test-"
run refuse - "csplit -f .claude/x /tmp/f 1"
run refuse - "echo x > \$W/.claude/hooks/x"
run refuse - $'cat > .github/x <<\'EOF\'\nbody\nEOF'
run refuse - $'cat > /tmp/b <<EOF\nx\nEOF\necho y > CLAUDE.md'
run refuse - "echo '#' > CLAUDE.md"
run refuse - "gh pr merge 12 --squash"
run refuse implementer "gh pr merge 12"
# A worktree's own source files, and its root, are not harness files.
run allow - "sed -i s/a/b/ .claude/worktrees/h1/crates/keys/src/lib.rs"
run allow - "echo x > .claude/worktrees/h1/docs/admin/a.md"
run allow - "cp /tmp/x .claude/worktrees/h1/scripts/ci-local.sh"
run allow - "rm -rf .claude/worktrees/h1"
run allow - "rm -rf $W"
run allow - "echo x > \$W/crates/a.rs"
for g in "rebase origin/main" "reset --soft HEAD~1" "merge origin/main" "switch -c x" "pull" \
  "restore --staged crates/a.rs" "cherry-pick abc" "stash" "stash pop" "checkout -- crates/keys/src/lib.rs" \
  "apply /tmp/p.diff" "rm --cached crates/a.rs" "add -A" "commit -m x"; do
  run allow - "git -C $W $g"
  run allow implementer "git -C $W $g"
  run allow senior "git -C $W $g"
done
run refuse - "git -C $W checkout -- .claude/settings.json"
run refuse - "git -C .claude/worktrees/h1 restore CLAUDE.md"
run refuse senior "git -C $W restore scripts/test-integrity.sh"
# Outside the repository: not harness paths, whatever their name.
run allow - "echo '- x' >> \$HOME/.claude/projects/p/memory/foo.md"
run allow - "echo x >> ~/.claude/projects/p/memory/foo.md"
run allow - "echo x > /home/u/other/.claude/x"
run allow - "cat >> /home/u/projects/cloud-design/DESIGN.md <<'EOF'"$'\n## 31\nEOF'
run allow - "cd /tmp && echo x > a"
# Everyday lines.
run allow - "cargo test -p store 2>&1 | tail -5"
run allow - "cargo build > /dev/null 2>&1"
run allow - "echo x > /tmp/out.txt"
run allow - "echo x >&2"
run allow - "echo x 1>&-"
run allow - "sed -i s/a/b/ crates/keys/src/lib.rs"
run allow - "echo x > docs/user/a.md"
run allow - "git push -u origin harness/x"
run allow - "ls .claude/agents"
run allow - "scripts/test-integrity.sh origin/main"
run allow - "cat scripts/test-integrity.sh | sed -i s/a/b/"
run allow - "flock /tmp/torngat-build.lock env CARGO_TARGET_DIR=/x cargo test --workspace > $SP/log 2>&1"
run allow - "eval \"\$(scripts/swtpm.sh start)\" && cargo test --workspace --all-features --locked"
run allow - "sort -u /tmp/x"
run allow - "sort -k2 /tmp/x > /tmp/y"
run allow - "rm \"my file.txt\""
run allow - "ls | xargs rm"
msg=$(cat <<'LINE'
git commit -m "$(cat <<'EOF'
harness: move the gate -> .github/workflows/test-integrity.yml

> CLAUDE.md is unchanged
EOF
)"
LINE
)
run allow - "$msg"
run allow - $'cat > /tmp/b.md <<\'EOF\'\n> [!TIP]\n> CLAUDE.md is unchanged\nrm -rf .claude\nEOF'
run allow - "gh pr create --title x --body '> .github/workflows changed'"
run allow - "gh pr view 12"
# Bounds: the size of the line, the number of commands, the nesting.
rep() { local s= i; for ((i = 0; i < $2; i++)); do s+=$1; done; printf '%s' "$s"; }
run refuse - "$(rep 'a;' 25000)echo x > .github/a"
run refuse - "$(rep 'true;' 600)echo x > .github/a"
run refuse - "$(rep 'true;' 600)echo x"
run allow - "$(rep 'true;' 400)echo x"
run allow - "git commit -m '$(rep 'a long line of the message -> .github/x | ; > CLAUDE.md ' 140)'"
run allow - "gh pr create --title x --body \"\$(cat <<'EOF'"$'\n'"$(rep $'> [!CAUTION]\n> | a | b | .github/x;\n' 250)EOF"$'\n'")\""
run refuse - "git commit -m '$(rep 'a long line of the message ' 400)'"
run refuse - "echo $(rep '$(' 20)x$(rep ')' 20)"
run refuse - "eval eval eval eval eval ls"
run allow - "eval eval ls"
# flock runs -c code wherever the option stands.
for f in "-c 'echo x > CLAUDE.md' /tmp/l" "--command='echo x > CLAUDE.md' /tmp/l" "--command 'echo x > CLAUDE.md' /tmp/l" \
  "-x -c 'echo x > CLAUDE.md' /tmp/l" "-w 5 -c 'echo x > CLAUDE.md' /tmp/l" "-nc 'echo x > CLAUDE.md' /tmp/l" \
  "/tmp/l -c'echo x > CLAUDE.md'" "/tmp/l -c 'echo x > CLAUDE.md'"; do
  run refuse - "flock $f"
done
run allow - "flock -c 'echo hi' /tmp/l"
run allow - "flock -w 5 /tmp/l cargo test"
run refuse runner "flock -c 'echo hi' /tmp/l"
run refuse runner "flock /tmp/l -c'echo hi'"
run allow runner "flock /tmp/l grep -c x /tmp/f"
run allow runner "flock -w 5 /tmp/l env A=1 cargo test > /tmp/log 2>&1"
# A refusal message must not trip on an unset value (an exit 1 would let the call through).
run refuse scout "git -c"
run refuse scout "git -c alias.x"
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
  run refuse "$a" "\\rm a"
  run refuse "$a" "touch a"
  run refuse "$a" "mkdir d"
  run refuse "$a" "dd if=a of=b"
  run refuse "$a" "truncate -s 0 a"
  run refuse "$a" "sort -o a b"
  run refuse "$a" "split a"
  run refuse "$a" "ls | xargs rm"
  run refuse "$a" "find . -name x -delete"
  run refuse "$a" "find . -exec sh -c x {} ;"
  run refuse "$a" "bash -c 'echo x > a'"
  run refuse "$a" "flock /tmp/l -c 'ls'"
  run refuse "$a" "python3 -c 'open(\"a\",\"w\")'"
  run refuse "$a" "perl -e 'print 1'"
  run refuse "$a" "perl -ne 'print' a"
  run refuse "$a" "node -e x"
  run refuse "$a" $'python3 <<\'EOF\'\nprint(1)\nEOF'
  run refuse "$a" $'bash <<\'EOF\'\nls\nEOF'
  run refuse "$a" "python3 -"
  run refuse "$a" "python3 < x.py"
  run refuse "$a" "echo 'print(1)' | python3"
  run refuse "$a" "echo ls | sh"
  run refuse "$a" "bash -s"
  run refuse "$a" "patch -p1"
  run refuse "$a" "git add -A"
  run refuse "$a" "git commit -m x"
  run refuse "$a" "git checkout main"
  run refuse "$a" "git -C /x restore a"
  run refuse "$a" "git stash"
  run refuse "$a" "git reset --hard"
  run refuse "$a" "git diff --output=x"
  run refuse "$a" "git branch x"
  run refuse "$a" "git branch -D x"
  run refuse "$a" "git tag v1"
  run refuse "$a" "git worktree add /tmp/x"
  run refuse "$a" "git config user.name x"
  run refuse "$a" "git fetch origin a:b"
  run refuse "$a" "git fetch --upload-pack=x origin"
  run refuse "$a" "git remote add x y"
  run refuse "$a" "git format-patch -1"
  run refuse "$a" "git -c alias.x=!rm log"
  run refuse "$a" "git -c core.pager=x log"
  run refuse "$a" "git grep -Ovim x"
  run refuse "$a" "cargo fmt"
  run refuse "$a" "cargo fmt --all"
  run refuse "$a" "cargo add serde"
  run refuse "$a" "cargo update"
  run refuse "$a" "cargo clippy --fix"
  run refuse "$a" "echo x > \$HOME/a"
  run refuse "$a" "gh pr comment 12 --body x"
  run refuse "$a" "gh pr edit 12 --add-label x"
  run refuse "$a" "gh pr checkout 12"
  run refuse "$a" "gh pr merge 12"
  run refuse "$a" "gh issue create --title x"
  run refuse "$a" "gh run rerun 1"
  run refuse "$a" "gh api -X POST repos/o/r/issues"
  run refuse "$a" "gh api repos/o/r/issues -f title=x"
  run refuse "$a" "gh api graphql -f query=x"
  run refuse "$a" "echo x > $SP/../a"
  run allow "$a" "git diff main...HEAD"
  run allow "$a" "git log --oneline -5"
  run allow "$a" "git -C /x diff"
  run allow "$a" "git -C $W diff origin/main...HEAD"
  run allow "$a" "git show HEAD:CLAUDE.md"
  run allow "$a" "git branch --show-current"
  run allow "$a" "git branch -a"
  run allow "$a" "git branch --list 'feat*'"
  run allow "$a" "git tag -l"
  run allow "$a" "git worktree list"
  run allow "$a" "git stash list"
  run allow "$a" "git config --get user.name"
  run allow "$a" "git fetch origin"
  run allow "$a" "git fetch origin pull/12/head"
  run allow "$a" "git remote -v"
  run allow "$a" "git -c color.ui=never log"
  run allow "$a" "gh pr diff 12"
  run allow "$a" "gh pr view 12 --json labels --jq '.labels[] | select(.name > \"a\")'"
  run allow "$a" "gh pr list"
  run allow "$a" "gh pr checks 12"
  run allow "$a" "gh issue view 12"
  run allow "$a" "gh issue list"
  run allow "$a" "gh api repos/o/r/pulls/1"
  run allow "$a" "gh api -X GET search/issues -f q=x"
  run allow "$a" "cat CLAUDE.md | grep x"
  run allow "$a" "grep -rn 'fn .* -> Result<' crates/keys/src"
  run allow "$a" "grep -rn '=>' crates/keys/src/lib.rs"
  run allow "$a" "rg 'Vec<u8>' crates/pki"
  run allow "$a" "jq '.[] | select(.n > 3)' /tmp/x.json"
  run allow "$a" "awk '\$1 > 3' x"
  run allow "$a" "(( 3 > 2 )) && echo y"
  run allow "$a" "command -v rm"
  run allow "$a" "ls -la .claude/agents"
  run allow "$a" "cargo fmt --all --check"
  run allow "$a" "cargo fmt --all -- --check"
  run allow "$a" "cargo clippy --workspace -- -D warnings"
  run allow "$a" "cargo test -p store 2>&1 | tail -3"
  run allow "$a" "grep -rn x crates/ > /dev/null"
  run allow "$a" "echo x 2>&1"
  run allow "$a" "echo x >&2"
  run allow "$a" "sed -n 1,5p a"
  run allow "$a" "python3 scripts/x.py"
  run allow "$a" "python3 -m json.tool /tmp/x"
  run allow "$a" "bash scripts/test-shell-write-guard.sh"
  run allow "$a" "eval \"\$(scripts/swtpm.sh start)\" && cargo test --workspace --all-features --locked 2>&1 | tail"
  # The session scratchpads under /tmp/claude-<uid>/.
  run allow "$a" "gh pr diff 12 > $SP/pr.diff"
  run allow "$a" "mkdir -p $SP/x"
  run allow "$a" "cat > $SP/t.sh <<'EOF'"$'\necho hi > CLAUDE.md\nEOF'
  run allow "$a" "flock /tmp/torngat-build.lock env CARGO_TARGET_DIR=/x cargo test --workspace > $SP/log 2>&1"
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
