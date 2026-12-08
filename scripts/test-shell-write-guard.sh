#!/usr/bin/env bash
# Table test for .claude/hooks/shell-write-guard.sh: feeds the hook the PreToolUse JSON it gets from
# Claude Code (with agent_type for a subagent, and cwd) and checks allow (exit 0, silent) or refuse
# (exit 2, message on stderr). The repository root is a made-up path, /r/repo: the hook only reads
# paths, it does not look at the file system. The hook is a signal, not a wall: inline code,
# scripts, interpreters and `$(…)` are not looked into (docs/adlc-harness.md, section 3), so no
# row here expects them to be refused. Usage: scripts/test-shell-write-guard.sh [-v]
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
CWD=$R # the call's cwd; a row may set it before run and put it back after
run() { # run EXPECT AGENT COMMAND   (EXPECT: allow|refuse, AGENT: - for the main session)
  local want=$1 agent=$2 cmd=$3 json err rc
  if [ "$agent" = - ]; then
    json=$(jq -n --arg c "$cmd" --arg d "$CWD" '{tool_name:"Bash",cwd:$d,tool_input:{command:$c}}')
  else
    json=$(jq -n --arg c "$cmd" --arg a "$agent" --arg d "$CWD" '{tool_name:"Bash",agent_type:$a,cwd:$d,tool_input:{command:$c}}')
  fi
  rc=0; err=$("$hook" <<<"$json" 2>&1 >/dev/null) || rc=$?
  if [ "$want" = allow ] && [ "$rc" = 0 ] && [ -z "$err" ]; then
    if ((verbose)); then echo "ok    allow  [$agent] ($CWD) $cmd"; fi
  elif [ "$want" = refuse ] && [ "$rc" = 2 ] && [ -n "$err" ]; then
    if ((verbose)); then echo "ok    refuse [$agent] ($CWD) $cmd"; fi
  else
    echo "FAIL  expected $want, got exit $rc ($err): [$agent] ($CWD) $cmd" >&2
    fails=$((fails + 1))
  fi
}

# --- Everyone: the usual write forms onto harness paths are refused ---
for p in .claude/hooks/push-guard.sh .claude/settings.json .github/workflows/ci.yml CLAUDE.md \
  docs/SECURITY-NOTES.md scripts/test-integrity.sh ./scripts/test-push-guard.sh \
  $R/.claude/agents/scout.md .claude/worktrees/h1/.claude/settings.json \
  .claude/worktrees/h1/CLAUDE.md $W/scripts/test-x.sh "\$CLAUDE_PROJECT_DIR/CLAUDE.md"; do
  for who in - implementer senior; do
    run refuse $who "echo x > $p"
    run refuse $who "echo x >> $p"
  done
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
  run refuse - "ln -sf /tmp/x $p"
  run refuse - "dd if=/tmp/x of=$p"
  run refuse - "truncate -s 0 $p"
  run refuse - "touch $p"
  run refuse - "chmod -x $p"
  run refuse - "ls && echo x > \"$p\""
  run refuse - "FOO=1 sudo tee $p"
  run refuse - "sudo -n -u root rm $p"
  run refuse - "env -i PATH=/bin rm $p"
  run refuse - "timeout -s KILL 10 cp /tmp/x $p"
  run refuse - "stdbuf -oL tee $p"
  run refuse - "setsid rm $p"
  run refuse - "nohup rm $p"
  run refuse - "flock /tmp/l rm $p"
  run refuse - "flock -w 600 /tmp/l env A=1 rm $p"
  run refuse - "{ rm $p; }"
  run refuse - "if true; then rm $p; fi"
  run refuse - "echo x > \\"$'\n'"$p"
  run refuse - "git checkout main -- $p"
  run refuse - "git -C . restore $p"
  run refuse implementer "git rm $p"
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
run refuse - "rsync -a /tmp/x/ .github/"
run refuse - "rm -rf .claude"
run refuse - "rm -rf $R/.claude"
run refuse - "rm -rf .claude/worktrees"
run refuse - "cd x; echo a > .claude/hooks/y.sh"
run refuse - "cd $R/.claude && rm hooks/x.sh"
run refuse - "cd .github; rm workflows/ci.yml"
run refuse - $'echo one\necho two > .github/x'
run refuse - "echo x > \$W/.claude/hooks/x"
run refuse - $'cat > .github/x <<\'EOF\'\nbody\nEOF'
run refuse - $'cat > /tmp/b <<EOF\nx\nEOF\necho y > CLAUDE.md'
run refuse - "echo '#' > CLAUDE.md"
# Relative paths are judged from the call's cwd, and from a cd on the line (from its target only).
CWD=$R/.claude
run refuse - "rm hooks/x.sh"
run refuse - "echo x > settings.json"
CWD=$R/docs
run refuse - "echo x > SECURITY-NOTES.md"
run allow - "echo x > admin/a.md"
run allow - "cd /tmp && echo x > settings.json"
CWD=$R
run allow - "cd /tmp && echo x > CLAUDE.md"
run refuse - "cd $R/docs && echo x > SECURITY-NOTES.md"
run allow - "cd $R/crates && echo x > SECURITY-NOTES.md"
run refuse - "cd $R/crates && echo x > CLAUDE.md" # a nested CLAUDE.md is read as instructions too
run refuse - "cd /tmp; cd $R && echo x > CLAUDE.md"
# A cd to an unknown place: relative paths are judged by their words.
run refuse - "cd \$X && echo x > .github/a"
run allow - "cd \$X && echo x > a.txt"
# A worktree's own source files, and its root, are not harness files.
run allow - "sed -i s/a/b/ .claude/worktrees/h1/crates/keys/src/lib.rs"
run allow - "echo x > .claude/worktrees/h1/docs/admin/a.md"
run allow - "cp /tmp/x .claude/worktrees/h1/scripts/ci-local.sh"
run allow - "rm -rf .claude/worktrees/h1"
run allow - "rm -rf $W"
run allow - "echo x > \$W/crates/a.rs"
CWD=$W
run allow - "cd $R && rm -rf .claude/worktrees/other"
run allow - "git worktree remove --force $R/.claude/worktrees/other"
run refuse - "echo x > CLAUDE.md"
run allow - "echo x > crates/a.rs"
CWD=$R
for g in "rebase origin/main" "reset --soft HEAD~1" "merge origin/main" "switch -c x" "pull" \
  "restore --staged crates/a.rs" "cherry-pick abc" "stash" "stash pop" "checkout -- crates/keys/src/lib.rs" \
  "apply /tmp/p.diff" "rm --cached crates/a.rs" "add -A" "commit -m x"; do
  run allow - "git -C $W $g"
  run allow implementer "git -C $W $g"
  run allow senior "git -C $W $g"
done
run refuse - "git -C $W checkout -- .claude/settings.json"
# Files git writes itself (--output, archive -o, format-patch -o) are targets like any other.
for who in - implementer senior; do
  run refuse $who "git diff --output=.claude/hooks/x"
  run refuse $who "git -C $W diff --output CLAUDE.md"
  run refuse $who "git log -p --output=$R/.github/x"
  run refuse $who "git archive -o .github/a.tar HEAD"
  run refuse $who "git format-patch -o .claude HEAD~1"
  run allow $who "git diff --output=/tmp/d.txt"
  run allow $who "git format-patch -o /tmp/p HEAD~1"
  run allow $who "git archive -o dist/a.tar HEAD"
  # A work tree on, or holding, harness files lets git overwrite them whatever it names.
  run refuse $who "git --git-dir=/tmp/gr/.git --work-tree=\$CLAUDE_PROJECT_DIR/.claude checkout -f HEAD -- ."
  run refuse $who "git --git-dir=/tmp/gr/.git --work-tree $R checkout -f HEAD -- ."
  run refuse $who "git --work-tree=.github --git-dir=/tmp/gr/.git reset --hard"
  run refuse $who "GIT_WORK_TREE=$R/.github git --git-dir=/tmp/gr/.git checkout -f HEAD -- ."
  run refuse $who "export GIT_WORK_TREE=$R; git --git-dir=/tmp/gr/.git checkout -f HEAD -- ."
  run refuse $who "git --git-dir=/tmp/gr/.git --work-tree=$R/scripts checkout -f HEAD -- ."
  run refuse $who "git --git-dir=/tmp/gr/.git --work-tree=$W checkout -f HEAD -- ."
  run refuse $who "git --git-dir=/tmp/gr/.git --work-tree=/r checkout -f HEAD -- ."
  run refuse $who "git --git-dir=/tmp/gr/.git --work-tree=/ checkout -f HEAD -- ."
  run refuse $who "git -C $R/.claude --work-tree=hooks --git-dir=/tmp/gr/.git checkout -f HEAD -- ."
  run allow $who "git --git-dir=/tmp/gr/.git --work-tree=/tmp/gr2 checkout -f HEAD -- ."
  run allow $who "git --git-dir=/tmp/gr/.git --work-tree=$R/crates/keys status"
  # A work tree the hook cannot resolve: only with a literal start under /tmp.
  run refuse $who "git --work-tree=\$PWD checkout -f"
  run refuse $who "GIT_WORK_TREE=\$PWD git checkout -f"
  run refuse $who "git --work-tree=\$(pwd) checkout -f"
  run refuse $who "git --work-tree=\`pwd\` checkout -f"
  run refuse $who "git --work-tree=\$PWD/. checkout -f"
  run refuse $who "git --work-tree=/tmp/\$X checkout -f"
  run allow $who "git --git-dir=/tmp/gr/.git --work-tree=/tmp/gr/\$X checkout -f"
  run allow $who "T=/tmp/gr2; git --git-dir=/tmp/gr/.git --work-tree=\$T checkout -f"
  # core.worktree is a work tree too.
  run refuse $who "git -c core.worktree=$R checkout -f"
  run refuse $who "git -c core.workTree=/tmp/x status"
  run refuse $who "git config core.worktree $R"
  run refuse $who "git config set core.worktree $R"
  run refuse $who "git config --local core.WorkTree $R"
  run allow $who "git config --get core.worktree"
  # checkout-index writes <prefix><path>: the prefix is judged like a work tree.
  run refuse $who "git checkout-index -a --prefix .claude/"
  run refuse $who "git checkout-index -a --prefix=$R/"
  run refuse $who "git checkout-index -a --prefix=\$P/"
  run refuse $who "git checkout-index -a --prefix=./"
  run refuse $who "git checkout-index -a --prefix=$R/scripts/"
  run refuse $who "git checkout-index -a --prefix=docs/"
  run refuse $who "git checkout-index -a --prefix $W/"
  run allow $who "git checkout-index -a --prefix=dist/"
  run allow $who "git checkout-index -a --prefix /tmp/co/"
  run refuse $who "git checkout-index -a --prefix=.claude/"
  run refuse $who "git checkout-index -a -f --prefix=$W/.github/"
  run allow $who "git checkout-index -a --prefix=/tmp/x/"
done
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
run allow - "flock -c 'echo hi' /tmp/l"
run allow - "flock -w 5 /tmp/l cargo test"
run allow - "eval \"\$(scripts/swtpm.sh start)\" && cargo test --workspace --all-features --locked"
run allow - "sort -u /tmp/x"
run allow - "sort -k2 /tmp/x > /tmp/y"
run allow - "rm \"my file.txt\""
run allow - "ls | xargs rm"
# The script of sed and perl, the mode of chmod and the owner of chown are not targets.
run allow - "sed -i 's/CLAUDE.md/x/' docs/a.md"
run allow - "sed -i -e 's/.github/x/' -e s/a/b/ docs/a.md"
run refuse - "sed -i -e s/a/b/ .github/x.yml"
run refuse - "sed -i -E 's/a+/b/' CLAUDE.md"
run allow - "perl -pi -e 's/.claude/x/' docs/a.md"
run refuse - "perl -pi -e s/a/b/ CLAUDE.md"
run allow - "chmod +x scripts/ci-local.sh"
run refuse - "chmod +x scripts/test-x.sh"
run refuse - "chmod 755 .claude/hooks/x.sh"
run refuse - "chmod --reference=/tmp/r .claude/hooks/x.sh"
run refuse - "chown u:g CLAUDE.md"
# A new directory is no harness change; what is written into it is.
run allow - "mkdir -p .claude/agents"
run refuse - "mkdir -p .claude/x && echo a > .claude/x/y"
# rsync and scp to another machine.
run allow - "rsync -a --exclude target/ ./ debian@10.0.2.52:tree/"
run allow - "scp -q CLAUDE.md lab:x/"
run refuse - "rsync -a /tmp/x/ ./.claude/"
run allow - "echo \$(( 3 > 2 ))"
run allow - "(( 3 > 2 )) && echo y"
run refuse - "((cd .github; rm x))"
run refuse - "(( 1 )) && echo x > .github/a"
run refuse - "while (( i > 3 )); do echo x > CLAUDE.md; done"
run allow - "diff <(sort a) <(sort b) > /tmp/d"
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

# --- Everyone: approval labels and merges are the owner's ---
for who in - implementer senior; do
  run refuse $who "gh pr merge 12 --squash"
  run refuse $who "gh pr merge"
  run refuse $who "GH_TOKEN=x gh pr merge 12 --auto"
  run refuse $who "gh api -X PUT repos/o/r/pulls/12/merge"
  run refuse $who "gh api --method PUT /repos/o/r/pulls/12/merge -f merge_method=squash"
  run refuse $who "gh api repos/o/r/pulls/12/merge -f merge_method=squash"
  run refuse $who "gh api graphql -f query='mutation { mergePullRequest(input: {pullRequestId: \"x\"}) { clientMutationId } }'"
  run refuse $who "gh api graphql -f query='mutation { enablePullRequestAutoMerge(input: {pullRequestId: \"x\"}) { clientMutationId } }'"
  run refuse $who "gh -R o/r pr merge 5"
  run refuse $who "gh --repo o/r pr merge 5"
  run refuse $who "gh --repo=o/r pr merge 5"
  run refuse $who "gh pr merge 5 -R o/r --squash"
  run refuse $who "gh -R o/r pr edit 5 --add-label risk-high-approved"
  run refuse $who "gh --hostname h -R o/r issue edit 5 --add-label tests-change-approved"
  run allow $who "gh -R o/r pr view 5"
  run allow $who "gh api repos/o/r/pulls/12/merge"
  run allow $who "gh pr view 12 --json mergeable,mergeStateStatus"
  for l in risk-high-approved tests-change-approved; do
    run refuse $who "gh pr edit 1 --add-label $l"
    run refuse $who "gh pr edit 1 --add-label=$l"
    run refuse $who "gh pr edit 1 --add-label 'risk:high,$l'"
    run refuse $who "gh pr edit 1 --add-label \"risk:low, $l\""
    run refuse $who "gh issue edit 1 --add-label $l"
    run refuse $who "gh pr create --title x --body y --label $l"
    run refuse $who "gh pr create --title x --body y -l $l"
    run refuse $who "gh api -X POST repos/o/r/issues/1/labels -f labels[]=$l"
    run refuse $who "gh api repos/o/r/issues/1/labels -f 'labels[]=$l'"
    run refuse $who "gh api --method PUT repos/o/r/issues/1/labels -f labels[]=$l"
    run allow $who "gh pr edit 1 --remove-label $l"
    run allow $who "gh pr view 1 --json labels --jq '.labels[].name' | grep -x $l"
    run allow $who "gh api repos/o/r/issues/1/events --jq '.[] | select(.label.name == \"$l\")'"
    run allow $who "gh api -X DELETE repos/o/r/issues/1/labels/$l"
  done
  # GitHub label names ignore case.
  run refuse $who "gh pr edit 1 --add-label Risk-High-Approved"
  run refuse $who "gh pr edit 1 --add-label=TESTS-CHANGE-APPROVED"
  run refuse $who "gh issue edit 1 --add-label 'risk:high, Tests-Change-Approved'"
  run refuse $who "gh api -X POST repos/o/r/issues/1/labels -f labels[]=Risk-High-Approved"
  run allow $who "gh api -X DELETE repos/o/r/issues/1/labels/Risk-High-Approved"
  run refuse $who "gh pr create -lTests-Change-Approved"
  run refuse $who "gh issue create -l=risk-high-approved"
  run refuse $who "gh pr create --title x -lrisk:low,risk-high-approved"
  # A label value the hook cannot read could be an approval label.
  run refuse $who "gh pr edit 1 --add-label \$L"
  run refuse $who "gh pr edit 1 --add-label \"\$(echo risk-high-approved)\""
  run refuse $who "gh pr edit 1 --add-label risk-high-appro\$X"
  run refuse $who "gh pr create -l \`echo x\`"
  run refuse $who "gh issue create --label=\"\$L\""
  run refuse $who "gh api -X POST repos/o/r/issues/1/labels -f labels[]=\$L"
  run allow $who "gh pr edit 1 --remove-label \$L"
  run allow $who "gh pr create -lrisk:low --title x"
  run allow $who "gh api -X DELETE repos/o/r/issues/1/labels/\$L"
  run allow $who "gh pr edit 1 --add-label risk:high"
  run allow $who "gh pr edit 1 --add-label risk:low --remove-label risk:high"
  run allow $who "gh pr edit 1 --add-label risk-high-approved-later"
done

# --- Bounds: the size of the line and the number of commands ---
rep() { local s= i; for ((i = 0; i < $2; i++)); do s+=$1; done; printf '%s' "$s"; }
run refuse - "$(rep 'a;' 25000)echo x > .github/a"
run refuse - "$(rep 'true;' 600)echo x > .github/a"
run refuse - "$(rep 'true;' 600)echo x"
run allow - "$(rep 'true;' 400)echo x"
run allow - "git commit -m '$(rep 'a long line of the message -> .github/x | ; > CLAUDE.md ' 140)'"
# (The delimiter on a line of its own: $(rep …) drops the body's last newline.)
run allow - "gh pr create --title x --body \"\$(cat <<'EOF'"$'\n'"$(rep $'> [!CAUTION]\n> | a | b | .github/x;\n' 250)"$'\n'"EOF"$'\n'")\""
# A heredoc inside \$(…) is read as one: quotes and parentheses in its body do not count.
run allow - "git commit -m \"\$(cat <<'EOF'"$'\n'"don't (keep) \"it\" > CLAUDE.md"$'\n'"EOF"$'\n'")\" && echo ok"
run refuse - "git commit -m \"\$(cat <<'EOF'"$'\n'"don't (keep)"$'\n'"EOF"$'\n'")\" && echo x > CLAUDE.md"
run refuse scout "echo \"\$(cat <<-E"$'\n\t'"it's"$'\n\t'"E"$'\n'")\" > notes.md"
run refuse - "git commit -m '$(rep 'a long line of the message ' 400)'"
run allow - "echo $(rep '$(' 20)x$(rep ')' 20)"
# Quotes, comments and nested regions inside $(…), <(…), >(…) and ${…} are read as bash reads
# them, so the region ends where bash ends it and the commands after it are judged.
for who in - scout implementer; do
  run refuse $who "echo \$(echo \"(\") ; echo x > .claude/foo ; echo \")\""
  run refuse $who "echo \$(echo \"'\") ; echo x > .claude/foo ; echo \"'\""
  run refuse $who "echo \"\$(echo \"(\")\" ; echo x > .claude/foo ; echo \")\""
  run refuse $who "echo \${x:-\"}\"} ; echo x > .claude/foo ; echo \"}\""
  run refuse $who "cat <(echo \")\") ; echo x > .claude/foo ; echo \"(\""
  run refuse $who "echo \$(echo \$'it\\'s (') ; echo x > .claude/foo ; echo ')'"
  run refuse $who "echo \$( # a ( in a comment"$'\n'") ; echo x > .claude/foo"
  run refuse $who "echo \$(echo \`echo )\`) ; echo x > .claude/foo"
  run refuse $who "echo \$(echo \"\$(echo \")\")\") ; echo x > .claude/foo"
done
run allow - "echo \$(echo \"(\") \${x:-\"}\"} \$(( (1+2) * 3 )) \$(echo \$#)"
run allow scout "diff <(sort \"a b\") <(echo ')') > /tmp/d"
# A region that does not close, as the hook reads it: refused (bash would refuse it too).
run refuse - "echo \$(echo x"
run refuse - "echo \${x"
run refuse scout "cat <(echo \"x)"
# Expanded variables are bounded: a doubling chain must not run the hook past its timeout.
run refuse - "S=/tmp/a; $(rep 'S=$S/$S; ' 26)echo > /home/x"
run refuse scout "S=/tmp/a; $(rep 'S=$S/$S; ' 26)echo > /tmp/x"
run refuse - "$(rep 'A=1; ' 201)true"
run allow - "$(rep 'A=1; ' 150)true"
run allow - "S=$(rep a 4000); echo x > /tmp/\$S"
run refuse - "S=$(rep a 4000); echo x > /tmp/\$S\$S"
run refuse - "echo x > /tmp/$(rep '$a' 2100)"
# Each part of the line is scanned once: a long run of "(" must not take the hook near its timeout.
for n in 1600 5000; do
  st=$(date +%s%N)
  run refuse - "$(rep '(' $n);x; echo y > \$CLAUDE_PROJECT_DIR/.claude/settings.json"
  ms=$((($(date +%s%N) - st) / 1000000))
  ((ms < 3000)) || { echo "FAIL  $n '(' took $ms ms" >&2; fails=$((fails + 1)); }
done
run allow - "$(rep '(' 1600);x; echo y"
run allow - "(( 3 > 2 )) && ((cd a; ls)) && (( 1 < 2 ))"
run allow scout "((cd a; ls)); (( 3 > 2 )) && echo y"
# The whole check runs under its own limit (the test may only lower it): a check that never ends
# is refused within the limit, well under the hook's 10 s timeout.
json=$(jq -n '{tool_name:"Bash",cwd:"/r/repo",tool_input:{command:"echo hi"}}')
st=$(date +%s%N); rc=0
err=$(SWG_TEST_LIMIT=1 SWG_TEST_STALL=1 "$hook" <<<"$json" 2>&1 >/dev/null) || rc=$?
ms=$((($(date +%s%N) - st) / 1000000))
[[ $rc == 2 && $err == *"took over 1 s"* ]] && ((ms < 4000)) ||
  { echo "FAIL  limit 1 s with a stalled check: exit $rc after $ms ms ($err)" >&2; fails=$((fails + 1)); }
rc=0; SWG_TEST_LIMIT=60 "$hook" <<<"$json" >/dev/null 2>&1 || rc=$?
[[ $rc == 0 ]] || { echo "FAIL  SWG_TEST_LIMIT=60 changed the result: exit $rc" >&2; fails=$((fails + 1)); }
# The input read before the limit starts is bounded: over 1 MB is refused.
rc=0
err=$(python3 -c 'import json; print(json.dumps({"tool_name": "Bash", "cwd": "/r/repo",
  "tool_input": {"command": "echo hi"}, "pad": "x" * 1100000}))' | "$hook" 2>&1 >/dev/null) || rc=$?
[[ $rc == 2 && $err == *"over 1 MB"* ]] || { echo "FAIL  1.1 MB of input: exit $rc ($err)" >&2; fails=$((fails + 1)); }
# The hook's own deadline (the test may only lower it): past it, the line is refused.
json=$(jq -n '{tool_name:"Bash",cwd:"/r/repo",tool_input:{command:"echo hi"}}')
rc=0; err=$(SWG_TEST_DEADLINE=0 "$hook" <<<"$json" 2>&1 >/dev/null) || rc=$?
[[ $rc == 2 && $err == *"took over 0 s"* ]] || { echo "FAIL  deadline 0: exit $rc ($err)" >&2; fails=$((fails + 1)); }
rc=0; SWG_TEST_DEADLINE=9 "$hook" <<<"$json" >/dev/null 2>&1 || rc=$?
[[ $rc == 0 ]] || { echo "FAIL  SWG_TEST_DEADLINE=9 changed the result: exit $rc" >&2; fails=$((fails + 1)); }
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

# --- Read-only agents: no file written outside /tmp, no git or gh write ---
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
  run refuse "$a" "ls | xargs rm"
  run refuse "$a" "find . -name x -delete"
  run refuse "$a" "patch -p1"
  run refuse "$a" "echo x > \$HOME/a"
  run refuse "$a" "echo x > $SP/../../../../../home/a"
  run allow "$a" "for ((i = 0; i < 3; i++)); do echo \$i; done"
  run allow "$a" "while (( i > 3 )); do echo x >&2; done"
  run refuse "$a" "echo x > /tmp/../home/a"
  run refuse "$a" "echo x > /tmp/\$x"
  run refuse "$a" "S=/home/u; echo x > \$S/a"
  run refuse "$a" "S=\$(pwd); echo x > \$S/a"
  run refuse "$a" "cd /tmp && cd $R && echo x > a"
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
  run refuse "$a" "gh pr comment 12 --body x"
  run refuse "$a" "gh pr edit 12 --add-label x"
  run refuse "$a" "gh pr checkout 12"
  run refuse "$a" "gh pr merge 12"
  run refuse "$a" "gh issue create --title x"
  run refuse "$a" "gh run rerun 1"
  run refuse "$a" "gh repo clone o/r"
  run refuse "$a" "gh api -X POST repos/o/r/issues"
  run refuse "$a" "gh api repos/o/r/issues -f title=x"
  run refuse "$a" "gh api graphql -f query=x"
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
  run allow "$a" "git -c core.quotepath=off diff --name-only"
  run allow "$a" "gh pr diff 12"
  run allow "$a" "gh pr view 12 --json labels --jq '.labels[] | select(.name > \"a\")'"
  run allow "$a" "gh pr list"
  run allow "$a" "gh pr checks 12"
  run allow "$a" "gh issue view 12"
  run allow "$a" "gh issue list"
  run allow "$a" "gh run view 123 --log-failed"
  run allow "$a" "gh run list --branch x"
  run allow "$a" "gh repo view --json name"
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
  # Inline code is not looked into (a documented limit): wait loops and one-off checks pass.
  run allow "$a" "bash -c 'until test -f /tmp/done; do sleep 5; done'"
  run allow "$a" "nohup bash -c 'cargo test > /tmp/log 2>&1' &"
  run allow "$a" "python3 -c 'import json; print(1)'"
  run allow "$a" $'python3 <<\'EOF\'\nprint(1)\nEOF'
  run allow "$a" "flock -c 'echo hi' /tmp/l"
  run allow "$a" "flock /tmp/l -c'echo hi'"
  run allow "$a" "flock /tmp/l grep -c x /tmp/f"
  # Anything under /tmp may be written, the session scratchpads included.
  run allow "$a" "gh pr diff 12 > $SP/pr.diff"
  run allow "$a" "mkdir -p $SP/x"
  run allow "$a" "cat > $SP/t.sh <<'EOF'"$'\necho hi > CLAUDE.md\nEOF'
  run allow "$a" "flock /tmp/torngat-build.lock env CARGO_TARGET_DIR=/x cargo test --workspace > $SP/log 2>&1"
  run allow "$a" "flock -w 5 /tmp/l env A=1 cargo test > /tmp/log 2>&1"
  run allow "$a" "echo x > /tmp/log.txt"
  run allow "$a" "cargo test 2>&1 | tee /tmp/log.txt"
  run allow "$a" "mkdir /tmp/run1"
  run allow "$a" "rm -rf /tmp/run1"
  run allow "$a" "cp a /tmp/b"
  # A variable given a literal value earlier on the line is expanded.
  run allow "$a" "S=/tmp/claude-1000/x; cargo test > \$S/ci.log 2>&1"
  run allow "$a" "export S=/tmp/x && mkdir -p \"\$S\" && cargo test > \"\${S}/ci.log\""
  run allow "$a" "S=$SP; git diff > \$S/d.txt"
  run allow "$a" "D=\$(mktemp -d) && cargo test > \$D/log 2>&1"
  run allow "$a" "T=\$(mktemp -d tg.XXXX); awk 1 x > \$T/py.py"
  run refuse "$a" "T=\$(mktemp -p \$HOME); echo x > \$T/a"
  run refuse "$a" "D=\$(pwd); echo x > \$D/a"
  # A variable in the file name only, after a known directory under /tmp.
  run allow "$a" "for i in 1 2; do cargo test > $SP/run\$i.log; done"
  run allow "$a" "cd $SP && for ip in 51 52; do sort x > p3/old\$ip.txt; done"
  run refuse "$a" "cd $SP && echo x > \$f"
  run refuse "$a" "echo x > $SP/\$a/../../../../../../home/x"
  run refuse "$a" "echo x > /tmp/\$f"
  run refuse "$a" "echo x > ./out\$i.txt"
  run allow "$a" "chmod +x $SP/t.sh"
  run refuse "$a" "chmod +x scripts/x.sh"
  run allow "$a" "sed -i 's|a|b|' $SP/catch.sh"
  run refuse "$a" "sed -i 's|a|/tmp/b|' crates/x.rs"
  run allow "$a" "rsync -a ./ debian@10.0.2.52:reconnect/"
  run refuse "$a" "rsync -a ./ ../other/"
  # A repository under /tmp, a copy to try things in: git and patch are free there.
  run allow "$a" "git archive HEAD | tar -x -C $SP/c"
  run refuse "$a" "git archive -o x.tar HEAD"
  run refuse "$a" "git archive --output=x.tar HEAD"
  run refuse "$a" "git archive --output x.tar HEAD"
  run allow "$a" "S=$SP/l; git archive 4727418 -o \$S/src.tar"
  run allow "$a" "git archive --output=$SP/src.tar HEAD"
  run allow "$a" "git diff --output=$SP/d.txt" # like git diff > $SP/d.txt
  run refuse "$a" "git diff --output=d.txt"
  run allow "$a" "for h in 51 55; do rsync -a ./ debian@10.0.2.\$h:lab/tree/; done"
  run allow "$a" "gh release verify-asset v1 x.tar"
  run allow "$a" "cd $SP/c && git init -q . && git add -A && git -c user.name=a -c user.email=a@b commit -qm i"
  run allow "$a" "git -C $SP/c checkout -q scripts/x.sh"
  run allow "$a" "cd $SP/d && patch -p1 < ../proposal.patch"
  run allow "$a" "cd /tmp/claude-1000/q && git apply x.diff"
  run refuse "$a" "cd $SP/c && git --git-dir=$R/.git reset --hard"
  run refuse "$a" "cd $SP/c && GIT_DIR=$R/.git git reset --hard"
  run refuse "$a" "cd $SP/d && patch -d $R -p1 < x.patch"
  run refuse "$a" "patch -p1 < $SP/x.patch"
  # ...but not for what reaches beyond the copy.
  run refuse "$a" "git -C /tmp/r push origin x"
  run refuse "$a" "cd /tmp/r && git push"
  run refuse "$a" "git -C /tmp/r remote add x $R"
  run allow "$a" "git -C /tmp/r remote -v"
  run refuse "$a" "git -C /tmp/r config core.hooksPath x"
  run allow "$a" "git -C /tmp/r config --get user.name"
  run refuse "$a" "git -C /tmp/r -c core.pager=x log"
  run refuse "$a" "git -C /tmp/r -c user.signingkey=x -c gpg.program=x commit -S -m x"
  run allow "$a" "git -c user.name=a log"
  run refuse "$a" "git -C /tmp/r worktree add $R/.claude/y"
  run refuse "$a" "git -C /tmp/r worktree remove /tmp/r2"
  run allow "$a" "git -C /tmp/r worktree list"
  run refuse "$a" "git -C /tmp/r diff --output=$R/.claude/hooks/x"
  run refuse "$a" "git -C /tmp/r diff --output $R/x"
  run refuse "$a" "git -C /tmp/r format-patch -o $R/p HEAD~1"
  run allow "$a" "git -C /tmp/r diff --output=d.txt"
  run allow "$a" "git -C /tmp/r format-patch -o /tmp/p HEAD~1"
  # TMPDIR set on the line: $(mktemp) is no longer taken as under /tmp.
  run refuse "$a" "export TMPDIR=$R; S=\$(mktemp -d); echo x > \$S/f"
  run refuse "$a" "TMPDIR=/home/u; D=\$(mktemp -d) && echo x > \$D/f"
  # A variable that starts a path component may hold ../.
  CWD=/tmp
  run refuse "$a" "for i in ../home/x; do echo hi > /tmp/d/\$i; done"
  run refuse "$a" "echo hi > d/\$i"
  run allow "$a" "echo hi > d/run\$i.log"
  # The refusal says how to write it.
  json=$(jq -n --arg a "$a" '{tool_name:"Bash",agent_type:$a,cwd:"/tmp",tool_input:{command:"S=/tmp/x; for f in a b; do echo > $S/$f.log; done"}}')
  rc=0; err=$("$hook" <<<"$json" 2>&1 >/dev/null) || rc=$?
  [[ $rc == 2 && $err == *'$S/log-$f.log, not $S/$f.log'* ]] ||
    { echo "FAIL  [$a] the refusal of \$S/\$f.log gives no hint: exit $rc ($err)" >&2; fails=$((fails + 1)); }
  run allow "$a" "S=/tmp/x; for f in a b; do echo > \$S/log-\$f.log; done"
  run allow "$a" "git -C /tmp/r checkout-index -a --prefix=/tmp/x/"
  run refuse "$a" "git -C /tmp/r checkout-index -a --prefix=$R/x/"
  run refuse "$a" "git checkout-index -a --prefix=/tmp/x/" # the project's repository: not in the list
  CWD=$R
  run allow "$a" "gh attestation verify --help"
  run allow "$a" "gh version"
  run allow "$a" "gh --version"
  # Relative targets are judged from the cwd and a cd on the line.
  run allow "$a" "cd /tmp/claude-1000/x && git diff > d.txt"
  run allow "$a" "cd $SP && gh pr diff 1 > pr.diff"
  CWD=/tmp/claude-1000/x
  run allow "$a" "git -C $R diff > d.txt"
  run refuse "$a" "cd $R && echo x > d.txt"
  CWD=$R
done
run refuse runner "cargo test > /tmp/../repo/log.txt"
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
