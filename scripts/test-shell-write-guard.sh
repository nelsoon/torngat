#!/usr/bin/env bash
# Table test for .claude/hooks/shell-write-guard.sh: feeds the hook the PreToolUse JSON it gets from
# Claude Code (with agent_type for a subagent, and cwd) and checks allow (exit 0, silent) or refuse
# (exit 2, message on stderr). The repository root is a made-up path, /r/repo: the hook only reads
# text, it does not look at the file system. The hook matches text and is a signal, not a wall:
# variables, eval, `bash -c`, scripts and quoting tricks are out of scope (docs/adlc-harness.md,
# section 3), so no row here expects them to be refused. Sections follow the rules in the hook's
# header (H1-H4, L1, M1, R1-R3). Usage: scripts/test-shell-write-guard.sh [-v]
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
# run only queues a row (files in $rows, numbered in table order); flush_rows runs the queue in
# parallel, then reports in table order. A row without a result file (its job crashed or was
# killed) is a failure.
rows=$(mktemp -d)
trap 'rm -rf "$rows"' EXIT
nrows=0
run() { # run EXPECT AGENT COMMAND   (EXPECT: allow|refuse, AGENT: - for the main session)
  nrows=$((nrows + 1))
  printf %s "$1" >"$rows/$nrows.want"
  printf %s "$2" >"$rows/$nrows.agent"
  printf %s "$CWD" >"$rows/$nrows.cwd"
  printf %s "$3" >"$rows/$nrows.cmd"
}
check_row() { # check_row N: run the hook on queued row N, write its report to N.res
  local n=$1 want agent cwd cmd json err rc out
  want=$(<"$rows/$n.want") agent=$(<"$rows/$n.agent") cwd=$(<"$rows/$n.cwd") cmd=$(<"$rows/$n.cmd")
  if [ "$agent" = - ]; then
    json=$(jq -n --arg c "$cmd" --arg d "$cwd" '{tool_name:"Bash",cwd:$d,tool_input:{command:$c}}') || json=
  else
    json=$(jq -n --arg c "$cmd" --arg a "$agent" --arg d "$cwd" '{tool_name:"Bash",agent_type:$a,cwd:$d,tool_input:{command:$c}}') || json=
  fi
  rc=0; err=$("$hook" <<<"$json" 2>&1 >/dev/null) || rc=$?
  if [ -z "$json" ]; then # jq failed: an empty input is refused by the hook, which must not pass a row
    out="FAIL  jq failed: [$agent] ($cwd) $cmd"
  elif [ "$want" = allow ] && [ "$rc" = 0 ] && [ -z "$err" ]; then
    out="ok    allow  [$agent] ($cwd) $cmd"
  elif [ "$want" = refuse ] && [ "$rc" = 2 ] && [ -n "$err" ]; then
    out="ok    refuse [$agent] ($cwd) $cmd"
  else
    out="FAIL  expected $want, got exit $rc ($err): [$agent] ($cwd) $cmd"
  fi
  printf %s "$out" >"$rows/$n.tmp" && mv "$rows/$n.tmp" "$rows/$n.res"
}
flush_rows() {
  local n res
  export hook rows
  export -f check_row
  seq 1 "$nrows" | xargs -P "$(nproc)" -n 25 bash -c 'set -euo pipefail; for n; do check_row "$n"; done' _ || true
  for ((n = 1; n <= nrows; n++)); do
    if ! [ -f "$rows/$n.res" ]; then
      echo "FAIL  no result (job crashed or killed): [$(<"$rows/$n.agent")] ($(<"$rows/$n.cwd")) $(<"$rows/$n.cmd")" >&2
      fails=$((fails + 1))
      continue
    fi
    res=$(<"$rows/$n.res")
    if [[ $res == FAIL* ]]; then
      echo "$res" >&2
      fails=$((fails + 1))
    elif ((verbose)); then
      echo "$res"
    fi
  done
}
RO="scout reviewer security-reviewer runner"

# --- H1, H2: the usual write forms onto harness paths, for every session -------------------------
ALL=".claude/hooks/push-guard.sh .claude/settings.json .github/workflows/ci.yml CLAUDE.md
  docs/SECURITY-NOTES.md scripts/test-integrity.sh ./scripts/test-push-guard.sh crates/x/CLAUDE.md
  $R/.claude/agents/scout.md .claude/worktrees/h1/.claude/settings.json $W/CLAUDE.md
  $W/scripts/test-x.sh \$CLAUDE_PROJECT_DIR/CLAUDE.md '.github/x' .claude .github"
for who in - implementer senior $RO; do
  paths=".claude/settings.json CLAUDE.md $W/scripts/test-x.sh"; [[ $who == - ]] && paths=$ALL
  for p in $paths; do
    run refuse $who "echo x > $p"
    run refuse $who "echo x >> $p"
    run refuse $who "echo x >| $p"
    run refuse $who "echo x &> $p"
    run refuse $who "echo x >& $p"
    run refuse $who "echo x 2> $p"
    run refuse $who "echo x | tee -a $p"
    run refuse $who "rm -f $p"
    run refuse $who "\\rm -f $p"
    run refuse $who "touch $p"
    run refuse $who "truncate -s0 $p"
    run refuse $who "chmod +x $p"
    run refuse $who "mv $p /tmp/x"
    run refuse $who "sed -i s/a/b/ $p"
    run refuse $who "perl -pi -e s/a/b/ $p"
    run refuse $who "cp /tmp/x $p"
    run refuse $who "install -m 755 /tmp/x $p"
    run refuse $who "ln -sf /tmp/x $p"
    run refuse $who "rsync -a /tmp/x $p"
    run refuse $who "dd if=/tmp/x of=$p"
    run refuse $who "sudo -n -u root rm $p"
    run refuse $who "timeout -s KILL 10 cp /tmp/x $p"
    run refuse $who "flock -w 600 /tmp/l env A=1 rm $p"
    run refuse $who "stdbuf -oL tee $p"
    run refuse $who "cd /tmp && echo ok; cat /tmp/x > $p"
  done
  run refuse $who "cp -t .claude/hooks /tmp/x"
  run refuse $who "cp --target-directory=.github/workflows /tmp/x"
  run refuse $who "echo x > \\"$'\n'".claude/x"
  run refuse $who "if true; then rm CLAUDE.md; fi"
  run refuse $who "find . -name x | xargs rm .claude/x"
  run refuse $who "(cd /tmp; echo x) > .github/x"
  run refuse $who "echo \$(date) > .claude/x"
  run refuse $who "echo hi > $W/.claude/hooks/x.sh"
done
# Not harness paths: other files, the worktree roots, the user's own ~/.claude, reads.
for who in - implementer senior; do
  run allow $who "echo x > notes.md"
  run allow $who "cargo test 2>&1 | tail -5"
  run allow $who "echo x >&2"
  run allow $who "rm -rf $W"
  run allow $who "rm -rf .claude/worktrees/h1"
  run allow $who "cd $W && cargo build > /tmp/log 2>&1"
  run allow $who "echo x > ~/.claude/projects/x/memory/a.md"
  run allow $who "echo x > \$HOME/.claude/x"
  run allow $who "cat .claude/settings.json > /tmp/s.json"
  run allow $who "cp .claude/hooks/x.sh /tmp/x.sh"
  run allow $who "grep -rn tee .claude/ | head"
  run allow $who "mkdir -p .claude/agents"
  run allow $who "git diff -- .claude/ > /tmp/d"
  run allow $who "awk '\$3 > 1' CLAUDE.md"
  run allow $who "gh pr create --title x --body '> .github/workflows changed'"
  run allow $who "git commit -m 'gate -> .github/workflows/x.yml; tee and rm are named here'"
  run allow $who "scp CLAUDE.md host:/x/CLAUDE.md"
  run allow $who "(( 3 > 2 )) && echo y"
done

# --- H3: git writing harness paths, for every session --------------------------------------------
for who in - implementer senior; do
  for s in checkout restore rm mv apply clean reset stash cherry-pick; do
    run refuse $who "git $s -- .claude/hooks/x.sh"
  done
  run refuse $who "git checkout main -- CLAUDE.md"
  run refuse $who "git -C $W restore CLAUDE.md"
  run refuse $who "git -C .claude/worktrees/h1 restore CLAUDE.md"
  run refuse $who "git diff --output=.claude/x"
  run refuse $who "git format-patch -o .github/p HEAD~1"
  run allow $who "git checkout -b feat"
  run allow $who "git restore src/main.rs"
  run allow $who "git -C $W rebase origin/main"
  run allow $who "git diff --output=/tmp/d.txt"
  run allow $who "git log --oneline -- .claude/"
  run allow $who "git add .claude/hooks/x.sh && git commit -m x"
done

# --- H4: git work trees, for every session ------------------------------------------------------
for who in - implementer senior; do
  run refuse $who "git --work-tree=$R checkout -f"
  run refuse $who "git --work-tree $R/.claude checkout -f"
  run refuse $who "git --work-tree=\$PWD checkout -f"
  run refuse $who "git --work-tree=\$(pwd) checkout -f"
  run refuse $who "git --work-tree=/tmp/\$X checkout -f"
  run refuse $who "git --work-tree=/tmp/a/../../r/repo checkout -f"
  run refuse $who "GIT_WORK_TREE=$R git checkout -f"
  run refuse $who "GIT_WORK_TREE=\$PWD git checkout -f"
  run refuse $who "export GIT_WORK_TREE=$R; git checkout -f"
  run refuse $who "git -c core.worktree=$R checkout -f"
  run refuse $who "git -c core.workTree=/tmp/x status"
  run refuse $who "git config core.worktree $R"
  run refuse $who "git config --local core.WorkTree $R"
  run refuse $who "git checkout-index -a -f"
  run refuse $who "git checkout-index -f -- .claude/hooks/x.sh"
  run refuse $who "git checkout-index -a --prefix=./"
  run refuse $who "git checkout-index -a --prefix .claude/"
  run allow $who "git --git-dir=/tmp/gr/.git --work-tree=/tmp/gr checkout -f"
  run allow $who "git config --get core.worktree"
  run allow $who "git checkout-index -a --prefix=/tmp/co/"
  run allow $who "git checkout-index -a --prefix /tmp/co/"
done

# --- L1, M1: approval labels and merges are the owner's -----------------------------------------
for who in - implementer senior $RO; do
  for l in risk-high-approved tests-change-approved Risk-High-Approved TESTS-CHANGE-APPROVED; do
    run refuse $who "gh pr edit 12 --add-label $l"
    run refuse $who "gh pr edit 12 --add-label risk:low,$l"
    run refuse $who "gh issue edit 3 --add-label=$l"
    run refuse $who "gh pr create --title x --label $l"
    run refuse $who "gh pr create -l $l"
    run refuse $who "gh pr create -l$l"
    run refuse $who "gh issue create -l=$l"
    run refuse $who "gh pr create -dl $l"
    run refuse $who "gh -R o/r pr edit 12 --add-label $l"
    run refuse $who "gh api -X POST repos/o/r/issues/12/labels -f labels[]=$l"
    run refuse $who "gh pr edit 12 --add-label \"\$(echo $l)\""
  done
  run refuse $who "gh pr edit 1 --add-label \$L"
  run refuse $who "gh pr edit 1 --add-label risk-high-appro\$X"
  run refuse $who "gh pr create -l \`echo x\`"
  run refuse $who "gh issue create --label=\"\$L\""
  run refuse $who "gh pr merge 12 --squash"
  run refuse $who "gh pr merge"
  run refuse $who "GH_TOKEN=x gh pr merge 12 --auto"
  run refuse $who "gh -R o/r pr merge 5"
  run refuse $who "gh api -X PUT repos/o/r/pulls/12/merge"
  run refuse $who "gh api graphql -f query='mutation { mergePullRequest(input: {}) { clientMutationId } }'"
  run refuse $who "gh api graphql -f query='mutation { enablePullRequestAutoMerge(input: {}) { clientMutationId } }'"
  run allow $who "gh pr view 12 --json labels"
  run allow $who "gh pr list --label risk-high-approved"
  run allow $who "gh api repos/o/r/pulls/12/merge"
  run allow $who "gh api repos/o/r/issues/12/labels"
done
for who in - implementer senior; do
  run allow $who "gh pr edit 12 --remove-label risk-high-approved"
  run allow $who "gh pr edit 12 --add-label risk:high"
  run allow $who "gh pr edit 12 --add-label risk-high-approved-later"
  run allow $who "gh pr create -lrisk:low --title x"
  run allow $who "gh pr create -dl risk:low"
  run allow $who "gh api -X DELETE repos/o/r/issues/12/labels/risk-high-approved"
  run allow $who "gh pr edit 1 --remove-label \$L"
  run allow $who "gh pr create --title x --body-file /tmp/b.md"
done

# --- R1: the read-only agents write only under /tmp ----------------------------------------------
for who in $RO; do
  run refuse $who "echo x > notes.md"
  run refuse $who "cargo test > log.txt 2>&1"
  run refuse $who "echo x > /var/tmp/x"
  run refuse $who "echo x > ~/x"
  run refuse $who "echo x > /tmp/../r/repo/x"
  run refuse $who "echo x > /tmp/\$f"
  run refuse $who "echo x > /tmp/d/\$i"
  run refuse $who "echo x > \$D/log"
  run refuse $who "D=/r/repo; echo x > \$D/log"
  run refuse $who "T=\$(mktemp -p \$HOME); echo x > \$T/a"
  run refuse $who "TMPDIR=/r/repo; T=\$(mktemp); echo x > \$T"
  run refuse $who "cd /r/repo && echo x > d.txt"
  run refuse $who "touch a.txt"
  run refuse $who "mkdir -p out"
  run refuse $who "rm -rf target"
  run refuse $who "cp /tmp/x notes.md"
  run refuse $who "cp -t . /tmp/x"
  run refuse $who "mv /tmp/x y"
  run refuse $who "sed -i s/a/b/ src/main.rs"
  run refuse $who "chmod 600 key.pem"
  run refuse $who "dd if=/dev/zero of=disk.img bs=1M count=1"
  run refuse $who "find . -name '*.orig' -delete"
  run refuse $who "patch -p1 < /tmp/x.patch"
  run refuse $who "ls | xargs rm"
  run allow $who "cargo test > /tmp/log 2>&1"
  run allow $who "cargo test 2>&1 | tail -20"
  run allow $who "echo x > /dev/null"
  run allow $who "echo x >&2"
  run allow $who "S=$SP; git diff > \$S/d.txt"
  run allow $who "export S=/tmp/x && mkdir -p \"\$S\" && cargo test > \"\${S}/ci.log\""
  run allow $who "S=/tmp/x; for f in a b; do echo > \$S/log-\$f.log; done"
  run allow $who "D=\$(mktemp -d) && cargo test > \$D/log 2>&1"
  run allow $who "cd $SP && gh pr diff 1 > pr.diff"
  run allow $who "mkdir -p /tmp/x && cp src/a.rs /tmp/x/"
  run allow $who "sed -i 's|a|b|' $SP/catch.sh"
  run allow $who "awk '\$3 > 100 { print }' x"
  run allow $who "jq '.n > 2' x.json"
  run allow $who "(( 3 > 2 )) && echo y"
  run allow $who "while (( i > 3 )); do echo x >&2; done"
  run allow $who "cd $SP/d && patch -p1 < ../proposal.patch"
  run allow $who "rsync -a src/ host:/srv/x/"
  run allow $who "chmod +x /tmp/x.sh"
  run allow $who "grep -rn x src | sort | uniq -c"
  CWD=/tmp
  run allow $who "echo hi > d/run\$i.log"
  run allow $who "rm -rf work"
  CWD=$R
done

# --- Text, not commands: heredoc bodies, and `>` or separators inside '…' or "…" on one line ------
for who in - $RO; do
  run allow $who "cat > /tmp/x.sh <<'EOF'"$'\necho hi > ~/lab/log\nrm -rf /root/x; cp a /etc/b\nEOF\nbash /tmp/x.sh'
  run allow $who "cat > /tmp/x.sh <<-EOF"$'\n\techo hi > \$L/out\n\tEOF\necho ok'
  run allow $who "cat > /tmp/p.sh <<\"E\""$'\necho x > CLAUDE.md\nE'
  run allow $who "grep \"^>>\" /tmp/f"
  run allow $who "grep -n \"a > b; c | d\" src/x.rs"
  run allow $who "grep -n \"cp \\\\|install \\\\|rm \\\\>\" image/build.sh | head"
  run allow $who "ssh host \"cargo test > ~/lab/x 2>&1\""
  run allow $who "ssh host \"echo \\\"a\\\" > ~/lab/x\""
  run allow $who "x=\$(cat <<< \"a b\"); echo ok"
  # A write after the heredoc's end, or outside the quotes, is still judged.
  run refuse $who "cat > /tmp/x.sh <<'EOF'"$'\necho hi\nEOF\necho x > .claude/f'
  run refuse $who "cat > /tmp/x.sh <<-EOF"$'\n\techo hi\n\tEOF\nrm CLAUDE.md'
  run refuse $who "cat <<EOF > .github/x"$'\nhi\nEOF'
  run refuse $who "grep \"^>>\" f > .claude/x"
  run refuse $who "ssh host \"cargo test\" > CLAUDE.md"
  run refuse $who "echo \"a > b\" > .claude/x"
  run refuse $who "ssh host \"a \\\"b\\\" > c\"; rm .github/x"
  # A `<<` inside quotes or in a comment starts no heredoc (bash reads the next lines as commands).
  run refuse $who "echo \"x <<EOF\""$'\nrm .claude/x\nEOF'
  run refuse $who "echo 'x <<EOF'"$'\nrm .claude/x\nEOF'
  run refuse $who "echo x # a <<EOF"$'\nrm .claude/x\nEOF'
  run refuse $who "# a <<EOF"$'\nrm .claude/x\nEOF'
  run allow $who "echo a#b <<EOF"$'\nrm .claude/x\nEOF' # `#` inside a word is no comment
done
for who in $RO; do
  run refuse $who "cat > /tmp/x.sh <<'EOF'"$'\necho hi\nEOF\necho y > notes.md'
  run refuse $who "ssh host \"cargo test\" > ~/lab/x"
  run refuse $who "grep \"^>>\" f > out.txt"
done

# --- R2, R3: the read-only agents run read-only git, gh and cargo --------------------------------
for who in $RO; do
  for c in "git status" "git diff main...HEAD" "git log --oneline -5" "git show HEAD:CLAUDE.md" \
    "git branch -a" "git branch --contains abc" "git tag -l 'v*'" "git worktree list" "git stash list" \
    "git config --get user.name" "git config --list" "git remote -v" "git fetch origin" \
    "git -c color.ui=never log" "git -c core.quotepath=off status" "git grep -n x" \
    "git archive HEAD -o /tmp/src.tar" "git diff --output=/tmp/d.txt" \
    "gh pr view 12" "gh pr diff 12" "gh pr checks 12" "gh issue list" "gh run view 1" "gh --version" \
    "gh api repos/o/r/pulls/12" "gh api -X GET search/issues -f q=x" "cargo fmt --all -- --check" \
    "cargo clippy --workspace" "cargo test -p store"; do
    run allow $who "$c"
  done
  for c in "git commit -m x" "git add ." "git checkout -b x" "git reset --hard" "git branch -D x" \
    "git branch newb" "git tag v1" "git tag -a v1 -m x" "git stash" "git worktree add /tmp/w" \
    "git config user.name x" "git remote add o url" "git fetch origin main:main" \
    "git fetch --upload-pack=x origin" "git push" "git -c core.pager=x log" "git -c alias.x=!sh log" \
    "git grep -Ovim x" "git diff --output=d.txt" "git archive HEAD -o src.tar" \
    "git -C /tmp/r diff --output /r/repo/x" "git -C /tmp/r format-patch -o /r/repo/p HEAD~1" \
    "gh pr create" "gh pr comment 1 -b x" "gh issue edit 3 --title x" "gh api -X POST repos/o/r/issues" \
    "gh api repos/o/r/issues -f title=x" "gh repo clone o/r" "cargo fmt --all" "cargo add serde" \
    "cargo update" "cargo clippy --fix" "cargo fix"; do
    run refuse $who "$c"
  done
  # A copy under /tmp to try things in: git is free there, but for what reaches beyond it.
  run allow $who "git -C /tmp/r commit -am x"
  run allow $who "cd $SP/c && git checkout -b try && git commit -am x"
  run allow $who "git -C /tmp/r -c user.name=x -c user.email=y commit -m x"
  run allow $who "git -C /tmp/r diff --output=d.txt"
  run refuse $who "git -C /tmp/r push origin x"
  run refuse $who "git -C /tmp/r remote add o url"
  run refuse $who "git -C /tmp/r config core.pager x"
  run refuse $who "git -C /tmp/r worktree add /tmp/w"
  run refuse $who "git -C /tmp/r worktree remove /tmp/r2"
  run refuse $who "git -C /tmp/r -c core.pager=x log"
  run refuse $who "cd $SP/c && GIT_DIR=$R/.git git reset --hard"
  run refuse $who "cd $SP/c && git --git-dir=$R/.git reset --hard"
  run refuse $who "cd $SP/d && patch -d $R -p1 < x.patch"
done
# The other agents and the main session are not bound by R1-R3.
for who in - implementer senior general-purpose; do
  run allow $who "echo x > notes.md"
  run allow $who "git commit -m x && git push"
  run allow $who "cargo fmt --all"
  run allow $who "gh pr create --title x --body-file /tmp/b.md"
done

flush_rows

# --- The input ----------------------------------------------------------------------------------
# Another tool is not looked at; a Bash call without a command string is refused.
rc=0; "$hook" <<<'{"tool_name":"Read","tool_input":{"file_path":"/r/repo/CLAUDE.md"}}' 2>/dev/null || rc=$?
[[ $rc == 0 ]] || { echo "FAIL  a Read call: exit $rc" >&2; fails=$((fails + 1)); }
for bad in '' 'not json' '{"tool_name":"Bash","tool_input":{}}' '{"tool_name":"Bash","tool_input":{"command":3}}'; do
  rc=0; "$hook" <<<"$bad" 2>/dev/null || rc=$?
  [[ $rc == 2 ]] || { echo "FAIL  input '$bad': exit $rc" >&2; fails=$((fails + 1)); }
done
# A missing or failing tool is a refusal, not an allow; an exported function does not stand in
# for one.
stub=$(mktemp -d)
trap 'rm -rf "$stub" "$rows"' EXIT
printf '#!/bin/sh\nexit 2\n' >"$stub/grep"
chmod +x "$stub/grep"
in=$(jq -n '{tool_name:"Bash",cwd:"/r/repo",tool_input:{command:"echo x > .claude/a"}}')
awk() { return 127; }
export -f awk
for how in function stub missing; do
  rc=0
  case $how in
    function) "$hook" <<<"$in" 2>/dev/null || rc=$? ;;
    stub) PATH=$stub:$PATH "$hook" <<<"$in" 2>/dev/null || rc=$? ;;
    missing) env -i PATH="$stub" "$BASH" "$hook" <<<"$in" 2>/dev/null || rc=$? ;;
  esac
  [[ $rc == 2 ]] || { echo "FAIL  a tool shadowed ($how): exit $rc" >&2; fails=$((fails + 1)); }
done
unset -f awk
# Over 1 MB of input, or a command over 64 KB, is refused; a long command under it is judged, and
# quickly.
rc=0; err=$(printf 'echo %065536d' 0 | jq -Rs '{tool_name:"Bash",cwd:"/r/repo",tool_input:{command:.}}' | "$hook" 2>&1 >/dev/null) || rc=$?
[[ $rc == 2 && $err == *"over 64 KB"* ]] || { echo "FAIL  a 64 KB command: exit $rc ($err)" >&2; fails=$((fails + 1)); }
rc=0
err=$(python3 -c 'import json; print(json.dumps({"tool_name": "Bash", "cwd": "/r/repo",
  "tool_input": {"command": "echo hi"}, "pad": "x" * 1100000}))' | "$hook" 2>&1 >/dev/null) || rc=$?
[[ $rc == 2 && $err == *"over 1 MB"* ]] || { echo "FAIL  1.1 MB of input: exit $rc ($err)" >&2; fails=$((fails + 1)); }
for c in "$(printf 'echo a > /tmp/x; %.0s' {1..3000})echo x > CLAUDE.md" \
  "$(printf 'git;%.0s' {1..15000})git checkout -- CLAUDE.md" \
  "$(printf "cat > /tmp/x <<'EOF'\n"; printf 'a line of text (with quotes) and a > b\n%.0s' {1..1500}; printf 'EOF\n')"; do
  start=$SECONDS
  rc=0; printf %s "$c" | jq -Rs '{tool_name:"Bash",cwd:"/r/repo",tool_input:{command:.}}' | "$hook" 2>/dev/null || rc=$?
  ((SECONDS - start <= 5)) || { echo "FAIL  a ${#c}-byte command took $((SECONDS - start)) s" >&2; fails=$((fails + 1)); }
  [[ $c == *CLAUDE.md && $rc == 2 ]] || [[ $c != *CLAUDE.md && $rc == 0 ]] ||
    { echo "FAIL  a ${#c}-byte command: exit $rc" >&2; fails=$((fails + 1)); }
done

if ((fails)); then
  echo "$fails shell-write-guard test(s) failed" >&2
  exit 1
fi
echo "ok    shell-write-guard"
