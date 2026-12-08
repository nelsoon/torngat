#!/usr/bin/env bash
# PreToolUse (Bash): a best-effort guard against file writes made through the shell.
#
# 1. Everyone: a shell write onto a harness path is refused: `.claude/`, `.github/`, `CLAUDE.md`,
#    `docs/SECURITY-NOTES.md` and `scripts/test-*` of this repository ($CLAUDE_PROJECT_DIR) or of
#    one of its worktrees (`.claude/worktrees/<name>/` is a worktree's root, judged like the
#    repository's root; the worktree root itself is not a harness path). A path is made absolute
#    from the call's cwd, a `cd` earlier on the line and `git -C`, so `~/.claude/` is not a harness
#    path; a path built from another variable is judged by its words. Forms: redirections (`>`,
#    `>>`, `>|`, `&>`, `>&`, `<>`), `tee`, `sed -i`, `perl -i`, `cp`, `mv`, `rm`, `install`,
#    `rsync`, `ln`, `dd of=`, `truncate`, `touch`, `chmod`, `sort -o`, `shuf -o`, `split`,
#    `csplit`, `find -delete/-exec`, `git checkout|restore|rm|mv|apply|…` with such a path after
#    the subcommand; also inside `$(…)`, backticks, `<(…)`, `>(…)`, `eval '…'`, `bash -c '…'` and
#    `flock … -c '…'`, and after the wrappers `sudo`, `env`, `timeout`, `stdbuf`, `setsid`,
#    `flock`, `nice`, `nohup`, `xargs`, `command`, `exec`. `gh pr merge` is refused: the owner
#    merges.
# 2. The agents that must not change files (scout, reviewer, security-reviewer, runner): any write
#    form above is refused whatever the path, and so are the git subcommands outside a read-only
#    list (`git branch|tag` only list, `git config` only reads, `git fetch` without a local
#    refspec or `--upload-pack`), `git -c` (a config value can run a command), `cargo fmt` without
#    --check, `cargo add|update|fix`, `patch`, every `gh` command but `pr view|diff|list|checks`,
#    `issue view|list` and `api` with GET, and an interpreter whose code is inline (`bash -c`,
#    `python -c`, `perl -e`, …) or read from stdin (a heredoc, a pipe, `<`, `-`). Allowed targets:
#    `/dev/null`, `/dev/stdout`, `/dev/stderr`; for the runner a literal path under /tmp, for the
#    others one under /tmp/claude-<uid>/ (the session scratchpads).
#    The agent is identified by `agent_type` in the hook input, which Claude Code sets for a tool
#    call made inside a subagent; without it the call is treated as the main session (rule 1 only).
#
# How: the line is read like the shell reads it: quotes, backslashes, line continuations,
# comments, heredocs (their bodies are skipped), command substitutions; each simple command is
# judged word by word. Refused: exit 2, reason on stderr. Also refused, so the check stays well
# under a second and never reaches the hook's timeout (which would let the call through): a command
# over 10 KB (bytes of the whole line, heredoc bodies included), more than 500 commands on a line,
# substitutions nested more than 16 deep, shell code (eval, bash -c, flock -c) nested more than 4
# deep. Any other exit but 0 or 2 (a bug, an unbound variable) is turned into a refusal.
# `flock -c CODE` is found wherever the option stands (`-c`, `--command[=]`, `-nc`, `-cCODE`).
# A signal, not a wall. Not covered (known limits): a write hidden in a script or program that is
# run (build scripts, tests, `bash script.sh`, `python x.py`, `xargs sh` with a script), inline code
# of interpreters other than a shell in the main session, a heredoc fed to a shell in the main
# session, a `$(…)` inside an unquoted heredoc body, `awk`/`tar`/`curl`/`sed w` options that write
# a file, `git` aliases in the main session, a path built from globs or through symlinks, and
# `rm -r` of a parent directory (`scripts`, the repository root). Hooks need `jq`.
# Tested by scripts/test-shell-write-guard.sh.
set -uo pipefail -f
export LC_ALL=C

refuse() {
  echo "shell-write-guard: refused $1" >&2
  exit 2
}
# Fail closed: any other way out but exit 0 or 2 (an unbound variable, a bug) is a refusal.
trap 'rc=$?; if ((rc != 0 && rc != 2)); then echo "shell-write-guard: refused the command: the hook failed (exit $rc)" >&2; exit 2; fi' EXIT
# The reader costs about a millisecond per command and grows with the line's length: these bounds
# keep the worst case well under a second, far from the hook's timeout (a timeout would let the
# call through).
MAX_BYTES=10240 MAX_CMDS=500 MAX_NEST=16

in=$(cat) || refuse "the hook input: it could not be read"
[ -n "$in" ] || refuse "the hook input: it is empty"
tool=$(jq -r '.tool_name // ""' <<<"$in" 2>/dev/null) || refuse "the hook input: it is not JSON"
[ -z "$tool" ] || [ "$tool" = Bash ] || exit 0
[ "$(jq -r '.tool_input.command | type' <<<"$in")" = string ] ||
  refuse "the hook input: tool_input.command is missing or not a string"
cmd=$(jq -r '.tool_input.command' <<<"$in") || refuse "the hook input: the command could not be read"
((${#cmd} <= MAX_BYTES)) ||
  refuse "the command: ${#cmd} bytes, over the $MAX_BYTES this hook checks. Split it, or write long text to a file with the Write tool and pass the file."
IFS=$'\x1f' read -r agent cwd < <(jq -r '(.agent_type // "") + "\u001f" + (.cwd // "")' <<<"$in") ||
  refuse "the hook input: agent_type and cwd could not be read"
[[ $cwd == /* ]] || cwd=$PWD
root=${CLAUDE_PROJECT_DIR:-$cwd}
root=${root%/}

ro=0 tmp_ok=
case $agent in
  scout | reviewer | security-reviewer) ro=1 tmp_ok=/tmp/claude-$UID/ ;;
  runner) ro=1 tmp_ok=/tmp/ ;;
esac
RO_WHY="the $agent agent changes no files"

# Markers the reader puts among the words: an output redirection (its target follows), an input
# redirection or here-string (its source follows), a heredoc.
R_OUT=$'\x1c' R_IN=$'\x1d' R_HERE=$'\x1e'
DUP_RE='^([0-9]+|-)([[:space:];|&)]|$)'
DQ_STOP=$'["\\\\$`\n]'             # the characters that end a run of plain text inside "…"
PLAIN_STOP=$'["\'\\\\$`\t\n ;|&()<>#]' # and outside quotes

# --- Paths --------------------------------------------------------------------------------------
expand_known() { # $1 with ~, $HOME and $CLAUDE_PROJECT_DIR expanded, in $EXP
  EXP=$1
  case $EXP in "~" | "~/"*) EXP=$HOME${EXP:1} ;; esac
  EXP=${EXP//'${HOME}'/$HOME}
  EXP=${EXP//'$HOME'/$HOME}
  EXP=${EXP//'${CLAUDE_PROJECT_DIR}'/$root}
  EXP=${EXP//'$CLAUDE_PROJECT_DIR'/$root}
}
abspath() { # path $1 seen from directory $2, absolute and lexically normalised, in $ABS
  local p x out=() IFS=/
  expand_known "$1"
  p=$EXP
  [[ $p == /* ]] || p=$2/$p
  for x in $p; do # split at /; globbing is off (set -f)
    case $x in '' | .) ;; ..) ((${#out[@]})) && unset 'out[-1]' ;; *) out+=("$x") ;; esac
  done
  ABS=/${out[*]}
}
is_harness_rel() { # a path relative to the root of the repository or of a worktree
  [[ $1 =~ ^\.(claude|github)(/|$) || $1 == CLAUDE.md || $1 == docs/SECURITY-NOTES.md ||
    $1 =~ ^scripts/test-[^/]*$ ]]
}
harness_path() { # whether word $1, seen from directory $2 (and from the call's cwd), is a harness path
  local d rel t dirs=("$2")
  [[ $2 == "$cwd" ]] || dirs+=("$cwd")
  for d in "${dirs[@]}"; do
    abspath "$1" "$d"
    case $ABS in "$root") rel= ;; "$root"/*) rel=${ABS#"$root"/} ;; *) continue ;; esac
    [[ $rel =~ ^\.claude/worktrees/[^/]+(/(.*))?$ ]] && rel=${BASH_REMATCH[2]}
    is_harness_rel "$rel" && return 0
  done
  # A path built from another variable or a command cannot be resolved: judge its words.
  expand_known "$1"
  [[ $EXP == *[\$\`]* ]] || return 1
  t=$EXP
  [[ $t == *.claude/worktrees/*/* ]] && t=${t#*.claude/worktrees/*/}
  [[ /$t =~ /\.(claude|github)(/|$) || /$t =~ /CLAUDE\.md$ || /$t =~ /docs/SECURITY-NOTES\.md$ ||
    /$t =~ /scripts/test-[^/]*$ ]]
}
target() { # a path ($1) the line writes to, by $2
  if harness_path "$1" "$base"; then
    refuse "$2 onto the harness path '$1'. The harness files change through the owner's review, with the file tools, not the shell."
  fi
  ((ro)) || return 0
  case $1 in /dev/null | /dev/stdout | /dev/stderr) return 0 ;; esac
  if [[ $1 == "$tmp_ok"* && $1 != *..* && $1 != *[\$\`\*\?]* ]]; then return 0; fi
  refuse "$2 onto '$1': $RO_WHY (only /dev/null and literal paths under $tmp_ok may be written)."
}

# --- Reader -------------------------------------------------------------------------------------
# Reads shell code from S at I up to $1 (")" for $(…), "`" for a backtick, "" for the end) and
# judges each simple command as it ends. Uses S, N, I and HEREDOCS of the caller.
parse() {
  local end=$1 cur= have=0 depth=0 c n seg=() NEST=$((NEST + 1))
  ((NEST <= MAX_NEST)) || refuse "the command: substitutions nested more than $MAX_NEST deep."
  while ((I < N)); do
    c=${S:I:1}
    case $c in
      \\)
        n=${S:I+1:1}
        I=$((I + 2))
        [[ $n == $'\n' ]] || { cur+=$n; have=1; } ;;
      \') sq; have=1 ;;
      \") dq; have=1 ;;
      \$) dollar; have=1 ;;
      \`)
        I=$((I + 1))
        if [[ $end == \` ]]; then flush; return; fi
        parse \`
        cur+=\$; have=1 ;;
      ' ' | $'\t') word; I=$((I + 1)) ;;
      $'\n') flush; I=$((I + 1)); bodies ;;
      ';' | '|') flush; I=$((I + 1)) ;;
      '&')
        if [[ ${S:I+1:1} == '>' ]]; then
          word
          I=$((I + 2))
          [[ ${S:I:1} == '>' ]] && I=$((I + 1))
          seg+=("$R_OUT")
        else
          flush; I=$((I + 1))
        fi ;;
      '(')
        flush
        if [[ ${S:I+1:1} == '(' ]]; then arith; else depth=$((depth + 1)); I=$((I + 1)); fi ;;
      ')')
        I=$((I + 1))
        flush
        if ((depth)); then depth=$((depth - 1)); elif [[ $end == ')' ]]; then return; fi ;;
      '>' | '<') redir "$c" ;;
      '#')
        if ((have)); then
          cur+=$c; I=$((I + 1))
        else
          n=${S:I}; n=${n%%$'\n'*}; I=$((I + ${#n}))
        fi ;;
      *) n=${S:I:256}; n=${n%%$PLAIN_STOP*}; cur+=$n; have=1; I=$((I + ${#n})) ;;
    esac
  done
  flush
}
word() { if ((have)); then seg+=("$cur"); fi; cur= have=0; }
flush() {
  word
  if ((${#seg[@]})); then
    CMDS=$((CMDS + 1))
    ((CMDS <= MAX_CMDS)) || refuse "the command: more than $MAX_CMDS commands on one line. Split it."
    judge "${seg[@]}"
  fi
  seg=()
}
sq() { # '…'
  local r=${S:I+1}
  local p=${r%%\'*}
  cur+=$p
  I=$((I + ${#p} + 2))
}
dq() { # "…": $(…) and backticks inside are code
  local ch nx
  I=$((I + 1))
  while ((I < N)); do
    ch=${S:I:1}
    case $ch in
      \") I=$((I + 1)); return ;;
      \\)
        nx=${S:I+1:1}
        I=$((I + 2))
        case $nx in $'\n') ;; \$ | \` | \" | \\) cur+=$nx ;; *) cur+=\\$nx ;; esac ;;
      \$) dollar ;;
      \`) I=$((I + 1)); parse \`; cur+=\$ ;;
      $'\n') cur+=' '; I=$((I + 1)) ;;
      *) nx=${S:I:256}; nx=${nx%%$DQ_STOP*}; cur+=$nx; I=$((I + ${#nx})) ;;
    esac
  done
}
dollar() { # $(…), $((…)), $'…', ${…}, or a plain $
  local r p
  case ${S:I+1:1} in
    '(')
      if [[ ${S:I+2:1} == '(' ]]; then I=$((I + 1)); arith; else I=$((I + 2)); parse ')'; fi
      cur+=\$ ;;
    \') r=${S:I+2}; p=${r%%\'*}; cur+=$p; I=$((I + ${#p} + 3)) ;;
    '{') r=${S:I}; p=${r%%\}*}; cur+=$p\}; I=$((I + ${#p} + 1)) ;;
    *) cur+=\$; I=$((I + 1)) ;;
  esac
}
arith() { # ((…)): no file is written; skip to the closing ))
  local r=${S:I+2}
  local p=${r%%))*}
  I=$((I + ${#p} + 4))
}
redir() { # at > or <
  local op=$1 nx
  # A word made only of digits right before is the file descriptor, not an argument.
  [[ $cur =~ ^[0-9]+$ ]] && cur= have=0
  word
  I=$((I + 1))
  nx=${S:I:1}
  if [[ $op == '>' ]]; then
    case $nx in
      '>' | '|') I=$((I + 1)) ;;
      '&')
        I=$((I + 1))
        if [[ ${S:I} =~ $DUP_RE ]]; then I=$((I + ${#BASH_REMATCH[1]})); return; fi ;;
      '(') I=$((I + 1)); parse ')'; return ;;
    esac
    seg+=("$R_OUT")
  else
    case $nx in
      '<')
        I=$((I + 1))
        if [[ ${S:I:1} == '<' ]]; then I=$((I + 1)); seg+=("$R_IN"); else heredoc; fi
        return ;;
      '>') I=$((I + 1)); seg+=("$R_OUT"); return ;;
      '&') I=$((I + 1)); [[ ${S:I} =~ ^([0-9]+|-) ]] && I=$((I + ${#BASH_REMATCH[1]})); return ;;
      '(') I=$((I + 1)); parse ')'; return ;;
    esac
    seg+=("$R_IN")
  fi
}
heredoc() { # after <<: [-], then the delimiter, quoted or not; the body is read at the next newline
  local strip= d= ch
  if [[ ${S:I:1} == - ]]; then strip=1; I=$((I + 1)); fi
  while [[ ${S:I:1} == ' ' || ${S:I:1} == $'\t' ]]; do I=$((I + 1)); done
  while ((I < N)); do
    ch=${S:I:1}
    case $ch in
      \' | \" | \\) I=$((I + 1)) ;;
      ' ' | $'\t' | $'\n' | ';' | '|' | '&' | '<' | '>' | '(' | ')') break ;;
      *) d+=$ch; I=$((I + 1)) ;;
    esac
  done
  HEREDOCS+=("$strip:$d")
  seg+=("$R_HERE")
}
bodies() { # skip the bodies of the heredocs opened on the line that just ended
  local h r line
  for h in "${HEREDOCS[@]}"; do
    while ((I < N)); do
      r=${S:I}
      line=${r%%$'\n'*}
      I=$((I + ${#line} + 1))
      if [[ -n ${h%%:*} ]]; then while [[ $line == $'\t'* ]]; do line=${line#$'\t'}; done; fi
      [[ $line == "${h#*:}" ]] && break
    done
  done
  HEREDOCS=()
}
scan_code() { # $1: a string a shell runs as code
  ((DEPTH < 4)) || refuse "the command: shell code nested more than 4 deep (eval, bash -c, flock -c)."
  local S=$1 N=${#1} I=0 HEREDOCS=() DEPTH=$((DEPTH + 1)) base=$base
  parse ""
}

# --- Judging one simple command -----------------------------------------------------------------
judge() {
  local -a jw=("$@") a=() rest=() opts=() ops=()
  local j t k=0 n c x
  for ((j = 0; j < ${#jw[@]}; j++)); do
    t=${jw[j]}
    case $t in
      "$R_OUT") j=$((j + 1)); if ((j < ${#jw[@]})); then target "${jw[j]}" "a redirection"; fi ;;
      "$R_IN") j=$((j + 1)) ;;
      "$R_HERE") ;;
      *) a+=("$t") ;;
    esac
  done
  # The command word: after VAR=x, keywords and wrappers (with their options).
  n=${#a[@]}
  while ((k < n)); do
    x=${a[k]}
    if [[ $x =~ ^[A-Za-z_][A-Za-z0-9_]*= ]]; then k=$((k + 1)); continue; fi
    case ${x##*/} in
      sudo | doas) skipw "-u -g -h -p -C -D -r -t -U -T" 0 ;;
      env) skipw "-u -C -S" 0 ;;
      nice) skipw "-n" 0 ;;
      ionice) skipw "-c -n" 0 ;;
      exec) skipw "-a" 0 ;;
      stdbuf) skipw "-i -o -e" 0 ;;
      xargs) skipw "-a -d -E -I -L -n -P -s" 0 ;;
      timeout) skipw "-s -k" 1 ;;
      flock) flock_args || { c=flock; shell_code "$FLOCK_CODE"; return 0; } ;;
      command) [[ ${a[k + 1]:-} == -[vV]* ]] && return 0; skipw "" 0 ;;
      time | nohup | builtin | setsid | '{' | '}' | '!' | if | then | else | elif | do | while | until) skipw "" 0 ;;
      *) break ;;
    esac
  done
  ((k < n)) || return 0
  c=${a[k]##*/}
  rest=("${a[@]:k+1}")
  for x in "${rest[@]}"; do
    if [[ $x == -?* ]]; then opts+=("$x"); else ops+=("$x"); fi
  done
  case $c in
    cd | pushd)
      if ((${#ops[@]} == 0)); then base=$HOME; elif [[ ${ops[0]} != - ]]; then abspath "${ops[0]}" "$base"; base=$ABS; fi ;;
    tee) all_targets tee ;;
    rm | rmdir | unlink | shred | touch | mkdir | truncate | chmod | chown | chgrp | mv | mkfifo | mknod)
      no_ops "$c"; all_targets "$c" ;;
    cp | install | rsync | ln) no_ops "$c"; dest_target "$c" ;;
    dd) for x in "${rest[@]}"; do [[ $x == of=* ]] && target "${x#of=}" dd; done ;;
    sort | shuf) out_opt "$c -o" ;;
    split | csplit) split_prefix ;;
    sed | perl | ruby) if has_opt '^-[A-Za-z]*i' || has_opt '^--in-place'; then all_targets "$c -i"; fi ;;
    patch) ((ro)) && refuse "patch: $RO_WHY." ;;
    find)
      if has_opt '^-(delete|exec|execdir|ok|okdir|fprint|fprint0|fprintf|fls)$'; then
        ((ro)) && refuse "find with an action that writes or runs a command: $RO_WHY."
        all_targets "find -delete/-exec"
      fi ;;
    eval) scan_code "${rest[*]}" ;;
    cargo) ((ro)) && cargo_ro ;;
    git) git_cmd ;;
    gh) gh_cmd ;;
  esac
  if [[ $c =~ ^((ba|da|z|k|mk)?sh|fish|python[0-9.]*|node(js)?|perl|ruby|php|lua[0-9.]*)$ ]]; then interp; fi
  return 0
}
skipw() { # a wrapper at k: skip it, its options ($1: those that take a value) and $2 operands
  k=$((k + 1))
  while ((k < n)); do
    case ${a[k]} in
      --) k=$((k + 1)); break ;;
      -?*) if [[ " $1 " == *" ${a[k]} "* ]]; then k=$((k + 2)); else k=$((k + 1)); fi ;;
      *) break ;;
    esac
  done
  k=$((k + $2))
}
flock_args() { # flock at k: skip its options and lock file; 1 with $FLOCK_CODE if it runs -c code
  local x lock=0
  k=$((k + 1))
  while ((k < n)); do
    x=${a[k]}
    case $x in
      -c | --command) FLOCK_CODE=${a[k + 1]:-}; return 1 ;;
      --command=*) FLOCK_CODE=${x#*=}; return 1 ;;
      -w | -E | --wait | --timeout | --conflict-exit-code) k=$((k + 1)) ;;
      --*) ;;
      -*c*) # a short cluster with c: its code is the rest of the word, or the next word
        FLOCK_CODE=${x#*c}
        [[ -n $FLOCK_CODE ]] || FLOCK_CODE=${a[k + 1]:-}
        return 1 ;;
      -*) ;;
      *) ((lock)) && return 0; lock=1 ;;
    esac
    k=$((k + 1))
  done
  return 0
}
has_opt() { local o; for o in "${opts[@]}"; do [[ $o =~ $1 ]] && return 0; done; return 1; }
all_targets() { local p; for p in "${ops[@]}"; do target "$p" "$1"; done; }
no_ops() { # a read-only agent: a write command whose operands come from elsewhere (xargs)
  if ((ro && ${#ops[@]} == 0)); then refuse "$1 without operands (fed by xargs or the like): $RO_WHY."; fi
}
dest_target() { # cp, install, rsync, ln: the last operand, or the -t directory
  local j
  for ((j = 0; j < ${#rest[@]}; j++)); do
    case ${rest[j]} in
      -t | --target-directory) target "${rest[j + 1]:-}" "$1" ;;
      --target-directory=*) target "${rest[j]#*=}" "$1" ;;
    esac
  done
  if ((${#ops[@]})); then target "${ops[${#ops[@]} - 1]}" "$1"; fi
}
out_opt() { # sort, shuf: -o FILE, -oFILE, --output FILE, --output=FILE
  local j x
  for ((j = 0; j < ${#rest[@]}; j++)); do
    x=${rest[j]}
    case $x in
      --output=*) target "${x#*=}" "$1" ;;
      --output) target "${rest[j + 1]:-}" "$1" ;;
      --*) ;;
      -*o) target "${rest[j + 1]:-}" "$1" ;;
      -*o*) target "${x#*o}" "$1" ;;
    esac
  done
}
split_prefix() { # split [opts] [FILE [PREFIX]] (default prefix x); csplit -f PREFIX (default xx)
  local j x p= files=()
  [[ $c == csplit ]] && p=xx
  for ((j = 0; j < ${#rest[@]}; j++)); do
    x=${rest[j]}
    case $x in
      -f | --prefix) p=${rest[j + 1]:-}; j=$((j + 1)) ;;
      --prefix=*) p=${x#*=} ;;
      -a | -b | -C | -l | -n | -t | --additional-suffix | --filter) j=$((j + 1)) ;;
      -?*) ;;
      *) files+=("$x") ;;
    esac
  done
  [[ $c == split ]] && p=${files[1]:-x}
  target "$p" "$c"
}
interp() { # an interpreter: inline code, or code read from stdin
  local j=0 x vopts= inl script= code= inline=0
  case $c in
    *sh) vopts="-o +o -O +O" inl='^-[A-Za-z]*c[A-Za-z]*$' ;;
    python*) vopts="-W -X" inl='^-[A-Za-z]*c' ;;
    perl) vopts="-I" inl='^-[a-z]*[eE]' ;;
    ruby) vopts="-I -r -C -E" inl='^-[a-z]*e' ;;
    node*) vopts="-r --require --import --loader" inl='^(-e|--eval|-p|--print)(=|$)' ;;
    php) vopts="-d -c -z" inl='^-r' ;;
    lua*) vopts="-l" inl='^-e' ;;
  esac
  while ((j < ${#rest[@]})); do
    x=${rest[j]}
    if [[ $x =~ $inl ]]; then inline=1; code=${rest[j + 1]:-}; break; fi
    if [[ $x == -- ]]; then script=${rest[j + 1]:-}; break; fi
    if [[ $c == *sh && $x =~ ^-[A-Za-z]*s ]]; then script=-; break; fi
    if [[ $c == php && $x == -f ]]; then script=${rest[j + 1]:-}; break; fi
    if [[ $x == [-+]?* ]]; then
      [[ " $vopts " == *" $x "* ]] && j=$((j + 1))
      j=$((j + 1))
      continue
    fi
    script=$x
    break
  done
  if ((inline)); then
    shell_code "$code"
  elif ((ro)) && [[ -z $script || $script == - ]]; then
    refuse "$c reading its code from stdin (a heredoc, a pipe, < or -): $RO_WHY."
  fi
}
shell_code() { # $1: inline code given to an interpreter
  ((ro)) && refuse "$c with inline code: $RO_WHY."
  [[ $c == flock || $c == *sh ]] && scan_code "$1"
}
cargo_ro() {
  local sub=${ops[0]:-}
  [[ $sub == +* ]] && sub=${ops[1]:-}
  case $sub in
    fmt) has_opt '^--check$' || refuse "cargo fmt without --check: $RO_WHY." ;;
    add | remove | update | fix | new | init | install | publish) refuse "cargo $sub: $RO_WHY." ;;
    clippy) has_opt '^--fix$' && refuse "cargo clippy --fix: $RO_WHY." ;;
  esac
}
git_cmd() {
  local j x sub= si=-1 gb=$base sw=() sops=()
  for ((j = 0; j < ${#rest[@]}; j++)); do
    x=${rest[j]}
    case $x in
      -C) j=$((j + 1)); abspath "${rest[j]:-.}" "$gb"; gb=$ABS ;;
      -c)
        j=$((j + 1))
        if ((ro)) && ! [[ ${rest[j]:-} =~ ^(color\.|core\.quotepath=) ]]; then
          refuse "git -c ${rest[j]:-}: $RO_WHY (a config value can run a command)."
        fi ;;
      --config-env | --config-env=* | --exec-path=*) ((ro)) && refuse "git $x: $RO_WHY (it can run a command)." ;;
      --git-dir | --work-tree | --namespace | --super-prefix) j=$((j + 1)) ;;
      -*) ;;
      *) sub=$x; si=$j; break ;;
    esac
  done
  ((si >= 0)) && sw=("${rest[@]:si+1}")
  for x in "${sw[@]}"; do [[ $x == -?* ]] || sops+=("$x"); done
  if ((!ro)); then
    case $sub in
      checkout | restore | rm | mv | apply | clean | reset | switch | stash | am | cherry-pick | merge | rebase | revert | pull)
        for x in "${sops[@]}"; do
          harness_path "$x" "$gb" && refuse "git $sub touching the harness path '$x'. These files change through the owner's review."
        done ;;
    esac
    return 0
  fi
  case $sub in
    '' | status | diff | log | show | blame | annotate | grep | ls-files | ls-tree | ls-remote | cat-file | \
      rev-parse | rev-list | merge-base | describe | shortlog | show-ref | for-each-ref | name-rev | cherry | \
      range-diff | whatchanged | diff-tree | diff-index | diff-files | show-branch | version | help | var | \
      check-ignore | check-attr | count-objects | verify-commit | verify-tag | check-ref-format) ;;
    branch | tag) git_listing ;;
    worktree) [[ ${sops[0]:-} == list ]] || refuse "git worktree ${sops[0]:-}: $RO_WHY." ;;
    stash) [[ ${sops[0]:-} =~ ^(list|show)$ ]] || refuse "git stash ${sops[0]:-}: $RO_WHY." ;;
    notes) [[ -z ${sops[0]:-} || ${sops[0]} =~ ^(list|show)$ ]] || refuse "git notes ${sops[0]}: $RO_WHY." ;;
    remote) [[ -z ${sops[0]:-} || ${sops[0]} =~ ^(show|get-url)$ ]] || refuse "git remote ${sops[0]}: $RO_WHY." ;;
    reflog) [[ ${sops[0]:-} =~ ^(expire|delete|drop|write)$ ]] && refuse "git reflog ${sops[0]}: $RO_WHY." ;;
    config) git_config_read ;;
    fetch)
      for x in "${sw[@]}"; do
        [[ $x == --upload-pack* ]] && refuse "git fetch $x: $RO_WHY (it runs a command)."
      done
      for x in "${sops[@]:1}"; do
        [[ $x == *:* ]] && refuse "git fetch $x: $RO_WHY (it writes a local branch)."
      done ;;
    *) refuse "git $sub: $RO_WHY." ;;
  esac
  for x in "${sw[@]}"; do
    if [[ $x == --output || $x == --output=* ]] || [[ $sub == grep && ($x == -O* || $x == --open-files-in-pager*) ]]; then
      refuse "git $sub $x: $RO_WHY."
    fi
  done
  return 0
}
git_listing() { # git branch|tag: only the forms that list
  local j x list=0
  for ((j = 0; j < ${#sw[@]}; j++)); do
    x=${sw[j]}
    case $x in
      -l | --list) list=1 ;;
      --contains | --no-contains | --merged | --no-merged | --points-at | --sort | --format) j=$((j + 1)) ;;
      -a | -r | -v | -vv | --all | --remotes | --verbose | --show-current | --contains=* | --no-contains=* | \
        --merged=* | --no-merged=* | --points-at=* | --sort=* | --format=* | --color* | --no-color | \
        --column* | --no-column | -i | --ignore-case | -n*) ;;
      -*) refuse "git $sub $x: $RO_WHY." ;;
      *) ((list)) || refuse "git $sub $x: $RO_WHY (it makes a $sub)." ;;
    esac
  done
}
git_config_read() { # git config: only the forms that read
  local x
  for x in "${sw[@]}"; do
    case $x in
      --add | --unset | --unset-all | --replace-all | --rename-section | --remove-section | -e | --edit | set | unset | edit | rename-section | remove-section)
        refuse "git config $x: $RO_WHY." ;;
    esac
  done
  for x in "${sw[@]}"; do
    case $x in --get | --get-all | --get-regexp | --get-urlmatch | -l | --list) return 0 ;; esac
  done
  [[ ${sops[0]:-} == get || ${sops[0]:-} == list ]] || refuse "git config: $RO_WHY (only the forms that read)."
}
gh_cmd() {
  local j x m= f=0
  [[ ${ops[0]:-} == pr && ${ops[1]:-} == merge ]] && refuse "gh pr merge: the owner merges."
  ((ro)) || return 0
  case "${ops[0]:-} ${ops[1]:-}" in
    "pr view" | "pr diff" | "pr list" | "pr checks" | "issue view" | "issue list") return 0 ;;
  esac
  [[ ${ops[0]:-} == api ]] ||
    refuse "gh ${ops[0]:-} ${ops[1]:-}: $RO_WHY (only gh pr view|diff|list|checks, gh issue view|list and gh api with GET)."
  for ((j = 0; j < ${#rest[@]}; j++)); do
    x=${rest[j]}
    case $x in
      -X | --method) m=${rest[j + 1]:-}; j=$((j + 1)) ;;
      --method=*) m=${x#*=} ;;
      -X?*) m=${x#-X} ;;
      -f | -F | --field | --raw-field | --input | -f?* | -F?* | --field=* | --raw-field=* | --input=*) f=1 ;;
    esac
  done
  m=${m^^}
  if [[ -n $m && $m != GET ]] || [[ -z $m && $f == 1 ]]; then
    refuse "gh api with the method ${m:-POST}: $RO_WHY (only GET)."
  fi
}

base=$cwd DEPTH=0 NEST=0 CMDS=0
S=$cmd N=${#S} I=0 HEREDOCS=()
parse ""
exit 0
