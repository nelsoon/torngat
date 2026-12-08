#!/usr/bin/env bash
# PreToolUse (Bash): a best-effort guard against file writes made through the shell.
#
# 1. Everyone: a shell write onto a harness path is refused: `.claude/`, `.github/`, `CLAUDE.md`,
#    `docs/SECURITY-NOTES.md`, `scripts/test-*`. The Edit and Write tools ask about these paths
#    (settings.json); this closes the same door for the shell. Forms: a redirection (`>`, `>>`,
#    `&>`), `tee`, `sed -i` / `perl -i`, `cp`, `mv`, `rm`, `install`, `rsync`, `ln`, `dd of=`,
#    `truncate`, `touch`, `chmod`, `find -delete/-exec`, `git checkout|restore|rm|mv|apply|…`.
#    A worktree's own `.claude/worktrees/<name>/` prefix is stripped first, so the paths inside a
#    worktree are judged like the repository's.
# 2. The agents that must not change files (scout, reviewer, security-reviewer, runner): any write
#    form above is refused whatever the path, and so are `git add|commit|checkout|…`, `cargo fmt`
#    without --check, `cargo add|update|fix`, and an interpreter with inline code (`bash -c`,
#    `python -c`, …). Exceptions: `/dev/null`, and for the runner a literal path under /tmp.
#    The agent is identified by `agent_type` in the hook input, which Claude Code sets for a tool
#    call made inside a subagent; without it the call is treated as the main session (rule 1 only).
#
# How: the line is split at `;`, `&`, `|`, parentheses, backticks and newlines, quotes are dropped,
# and each segment is read word by word. Refused: exit 2, reason on stderr.
# A signal, not a wall. Not covered (known limits): a write hidden in a script or program that is
# run (build scripts, tests, `bash script.sh`, `eval`, `xargs sh`), an interpreter with inline
# code in the main session, `awk`/`tar`/`curl` options that write a file, a path built from
# variables or globs in the main session, quoted paths with spaces, a heredoc body that looks like
# a command, and `rm -r` of a parent directory (`scripts`, the repository root). Hooks need `jq`.
# Tested by scripts/test-shell-write-guard.sh.
set -uo pipefail
export LC_ALL=C

refuse() {
  echo "shell-write-guard: refused $1" >&2
  exit 2
}

in=$(cat) || refuse "the hook input: it could not be read"
[ -n "$in" ] || refuse "the hook input: it is empty"
tool=$(jq -r '.tool_name // ""' <<<"$in" 2>/dev/null) || refuse "the hook input: it is not JSON"
[ -z "$tool" ] || [ "$tool" = Bash ] || exit 0
[ "$(jq -r '.tool_input.command | type' <<<"$in")" = string ] ||
  refuse "the hook input: tool_input.command is missing or not a string"
cmd=$(jq -r '.tool_input.command' <<<"$in") || refuse "the hook input: the command could not be read"
agent=$(jq -r '.agent_type // ""' <<<"$in") || refuse "the hook input: agent_type could not be read"

ro=0 tmp_ok=0
case $agent in
  scout | reviewer | security-reviewer) ro=1 ;;
  runner) ro=1 tmp_ok=1 ;;
esac
RO_WHY="the $agent agent changes no files"

harness_path() { # a path (word) that is a harness file
  local t=${1#./}
  [[ $t == *.claude/worktrees/*/* ]] && t=${t#*.claude/worktrees/*/}
  [[ $t =~ (^|/)\.claude(/|$) || $t =~ (^|/)\.github(/|$) || $t =~ (^|/)CLAUDE\.md$ ||
    $t =~ (^|/)docs/SECURITY-NOTES\.md$ || $t =~ (^|/)scripts/test-[^/]*$ ]]
}

# A path the line writes to. Harness paths are refused for everyone; the read-only agents may
# write only /dev/null (and a literal /tmp path for the runner).
target() {
  local t=$1 what=$2
  if harness_path "$t"; then
    refuse "$what onto the harness path '$t'. The harness files change through the owner's review, with the file tools, not the shell."
  fi
  ((ro)) || return 0
  [[ $t == /dev/null ]] && return 0
  if ((tmp_ok)) && [[ $t == /tmp/* && $t != *..* && $t != *[\$\`\*\?]* ]]; then return 0; fi
  refuse "$what onto '$t': $RO_WHY (only /dev/null, and /tmp paths for the runner, may be written)."
}

# Normalise: `2>&1` keeps no target, `&>` and `>|` are redirections, quotes are dropped.
s=${cmd//&>/>}
s=${s//>|/>}
s=${s//>&[0-9-]/>/dev/null}
s=${s//[\'\"]/}

while IFS= read -r seg; do
  read -ra w <<<"$seg"
  ((${#w[@]})) || continue
  # Redirections out of the word list.
  args=()
  for ((i = 0; i < ${#w[@]}; i++)); do
    t=${w[i]}
    if [[ $t =~ ^([^\>]*)\>\>?(.*)$ ]]; then
      pre=${BASH_REMATCH[1]} out=${BASH_REMATCH[2]}
      [ -n "$out" ] || { out=${w[i + 1]:-}; i=$((i + 1)); }
      [ -z "$out" ] || target "$out" "a redirection"
      [ -z "$pre" ] || [[ $pre =~ ^[0-9]+$ ]] || args+=("$pre")
    else
      args+=("$t")
    fi
  done
  # The command word: after VAR=x and a few wrappers.
  k=0
  while ((k < ${#args[@]})) && [[ ${args[k]} =~ ^[A-Za-z_][A-Za-z0-9_]*= || ${args[k]} =~ ^(sudo|env|nohup|time|command|exec|nice|xargs|builtin)$ ]]; do k=$((k + 1)); done
  ((k < ${#args[@]})) || continue
  c=${args[k]##*/}
  rest=("${args[@]:k+1}")
  opts=() ops=()
  for a in "${rest[@]}"; do
    if [[ $a == -* ]]; then opts+=("$a"); else ops+=("$a"); fi
  done
  has_opt() { local o; for o in "${opts[@]}"; do [[ $o =~ $1 ]] && return 0; done; return 1; }
  all_targets() { local p; for p in "${ops[@]}"; do target "$p" "$1"; done; }
  dest_target() { # cp, install, rsync, ln: the last operand, or the -t directory
    local n=${#ops[@]} j
    for ((j = 0; j < ${#rest[@]}; j++)); do
      case ${rest[j]} in
        -t) target "${rest[j + 1]:-}" "$1" ;;
        --target-directory=*) target "${rest[j]#*=}" "$1" ;;
      esac
    done
    ((n)) && target "${ops[n - 1]}" "$1"
  }
  case $c in
    tee) all_targets tee ;;
    rm | rmdir | unlink | shred | touch | mkdir | truncate | chmod | chown | chgrp | mv | mkfifo | mknod)
      all_targets "$c" ;;
    cp | install | rsync | ln) dest_target "$c" ;;
    dd)
      for a in "${rest[@]}"; do [[ $a == of=* ]] && target "${a#of=}" dd; done ;;
    sed | perl | ruby)
      if has_opt '^-[A-Za-z]*i' || has_opt '^--in-place'; then all_targets "$c -i"; fi
      if ((ro)) && [ "$c" != sed ] && has_opt '^-[A-Za-z]*[ceE]'; then refuse "$c with inline code: $RO_WHY."; fi ;;
    patch) ((ro)) && refuse "patch: $RO_WHY." ;;
    find)
      if has_opt '^-(delete|exec|execdir|ok|okdir|fprint|fprint0|fprintf|fls)$'; then
        ((ro)) && refuse "find with an action that writes or runs a command: $RO_WHY."
        all_targets "find -delete/-exec"
      fi ;;
    bash | sh | zsh | dash | python | python3 | node | php)
      ((ro)) && has_opt '^-[A-Za-z]*[ce]$' && refuse "$c with inline code: $RO_WHY." ;;
    cargo)
      if ((ro)); then
        sub=${ops[0]:-}
        case $sub in
          fmt) has_opt '^--check$' || refuse "cargo fmt without --check: $RO_WHY." ;;
          add | remove | update | fix | new | init | install | publish) refuse "cargo $sub: $RO_WHY." ;;
          clippy) has_opt '^--fix$' && refuse "cargo clippy --fix: $RO_WHY." ;;
        esac
      fi ;;
    git)
      sub="" skip=0
      for a in "${rest[@]}"; do
        ((skip)) && { skip=0; continue; }
        case $a in
          -C | -c | --git-dir | --work-tree | --namespace) skip=1 ;;
          -*) ;;
          *) sub=$a; break ;;
        esac
      done
      case $sub in
        checkout | restore | rm | mv | apply | clean | reset | switch | stash | am | cherry-pick | merge | rebase | revert | pull)
          ((ro)) && refuse "git $sub: $RO_WHY."
          for p in "${ops[@]}"; do
            harness_path "$p" && refuse "git $sub touching the harness path '$p'. These files change through the owner's review."
          done ;;
        add | commit | push | tag | branch | config | worktree | fetch | init | clone | submodule | gc | prune | update-index | notes | bisect)
          ((ro)) && refuse "git $sub: $RO_WHY." ;;
      esac
      if ((ro)) && has_opt '^--output(=|$)'; then refuse "git --output: $RO_WHY."; fi ;;
  esac
done < <(printf '%s\n' "$s" | tr ';&|()`' '\n')
exit 0
