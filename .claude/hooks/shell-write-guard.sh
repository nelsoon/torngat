#!/usr/bin/env bash
# PreToolUse (Bash): a signal, not a wall, against file writes made through the shell.
#
# 1. Every session: the usual forms of writing onto a harness path are refused. Harness paths
#    are `.claude/`, `.github/` and `CLAUDE.md` at any depth, `docs/SECURITY-NOTES.md` and
#    `scripts/test-*` of this repository ($CLAUDE_PROJECT_DIR) or of one of its worktrees
#    (`.claude/worktrees/<name>/` is a worktree's root, judged like the repository's; the
#    worktree root itself is not a harness path). Forms: a redirection (`>`, `>>`, `>|`, `&>`,
#    `>&`), `tee`, `sed -i`, `perl -i`, `cp`, `mv`, `install`, `ln`, `rsync`, `scp` (not to
#    host:path), `rm`, `rmdir`, `touch`, `truncate`, `dd of=`, `chmod`, `chown`, a file git
#    writes (`--output`, `archive -o`, `format-patch -o`), and
#    `git checkout|restore|rm|mv|apply|…` naming such a path after the subcommand. A directory
#    git writes into (a work tree: `--work-tree`, `GIT_WORK_TREE`; `checkout-index --prefix`)
#    must not be a harness path or hold one (the root, a worktree's root, `scripts`, `docs`,
#    above the root), and must resolve unless it starts with a literal directory under /tmp;
#    `core.worktree` is refused. A relative path is resolved from the call's cwd, or from the
#    last `cd` on the line (only from it), and `git -C`.
#    Also refused for everyone: adding the labels `risk-high-approved` or `tests-change-approved`
#    in any case, by a form seen on the line (`gh pr|issue edit --add-label`,
#    `gh pr|issue create --label|-l|-lX|-l=X`, `gh api` with those names and a method other than
#    GET or DELETE), a label value with an expansion the hook cannot read, and a merge
#    (`gh pr merge`, `gh api` writing `pulls/<n>/merge` or calling mergePullRequest): only the
#    owner merges. gh's `-R`/`--repo`/`--hostname` before the subcommand are read past.
# 2. The agents that change no files (scout, reviewer, security-reviewer, runner): a redirection
#    or a file-changing command whose target is not under /tmp (or /dev/null, /dev/stdout,
#    /dev/stderr) is refused; so are git commands outside a read-only list (`git branch|tag`
#    only list, `git config` only reads, `git fetch` without a local refspec or
#    `--upload-pack`, `git -c` other than color.*, core.quotepath, user.name, user.email),
#    `cargo fmt` without --check, `cargo add|update|fix`, `patch`, and gh commands other than
#    `pr view|diff|list|checks`, `issue view|list`, `run view|list`, `repo view`,
#    `attestation verify`, `release verify|verify-asset`, `version` and `api` with GET;
#    `git archive` writes only to stdout or under /tmp. In a repository under /tmp (git -C or
#    the cwd; no --git-dir, --work-tree, GIT_DIR or GIT_WORK_TREE on the line) git and patch
#    are free, but for push, remote and config other than reads, worktree other than list, and
#    the files the listed git options write outside /tmp. A target may hold `$(mktemp …)`
#    (taken as under /tmp unless the line sets TMPDIR) or a variable in its file name only,
#    after literal text and a known directory under /tmp.
#    The agent is identified by `agent_type` in the hook input, which Claude Code sets for a
#    tool call made inside a subagent; without it the call is treated as the main session.
#
# How: the line is split into simple commands, with quotes, backslashes, comments and heredocs
# (their bodies are skipped) read as the shell does; `$(…)`, `<(…)`, `>(…)`, `${…}` and
# backticks are kept as text and not looked into, but their extent is read as bash reads it
# (quotes, nested regions, comments, heredocs); one that does not close is refused. `$HOME`,
# `$CLAUDE_PROJECT_DIR` and variables given a value earlier on the line (`S=/tmp/x; … > $S/log`)
# are expanded; another variable leaves the path unknown (judged by its words for the harness
# rule; not under /tmp for rule 2). Refused: exit 2, reason on stderr. A command over 10 KB,
# with more than 500 commands or 200 assignments, or with a word over 4 KB once expanded is
# refused; the check refuses at 5 s, and runs in a child under `timeout` that is stopped at 7 s
# (killed at 8 s), the line then refused. Before it, at most 1 MB of input is read (more is
# refused): the hook ends within about 8 s plus that read (its 10 s timeout would let the call
# through). Any exit but 0 or 2 (a bug, no `timeout`) is a refusal.
# Not covered: code the line runs but does not show: inline code (`bash -c '…'`, `python -c`,
# `eval`, `flock -c`, `find -exec`, `xargs sh -c`), scripts and programs (build scripts, tests,
# `bash x.sh`), interpreters fed by a pipe or heredoc, `$(…)` and backtick contents, paths built
# from other variables, globs or symlinks, `awk`/`tar`/`curl`/`sort -o`/`split` and other
# options that write a file, git aliases, and `rm -r` of a parent directory. Hooks need `jq`.
# Tested by scripts/test-shell-write-guard.sh.
set -uo pipefail -f
export LC_ALL=C

refuse() {
  echo "shell-write-guard: refused $1" >&2
  exit 2
}
trap 'rc=$?; if ((rc != 0 && rc != 2)); then echo "shell-write-guard: refused the command: the hook failed (exit $rc)" >&2; exit 2; fi' EXIT
MAX_BYTES=10240 MAX_CMDS=500 MAX_WORD=4096 MAX_ASSIGNS=200 DEADLINE=5 LIMIT=7
# The test may only lower the deadline (0-4 s) and the limit (1-6 s), never raise them.
[[ ${SWG_TEST_DEADLINE:-} =~ ^[0-4]$ ]] && DEADLINE=$SWG_TEST_DEADLINE
[[ ${SWG_TEST_LIMIT:-} =~ ^[1-6]$ ]] && LIMIT=$SWG_TEST_LIMIT

# The whole check runs in a child under `timeout`: whatever path it takes, the hook ends within
# LIMIT + 1 s (8 s), under its 10 s timeout, which would let the call through. `timeout`
# signals its whole process group, so the child's own children (jq) end too.
if [[ -z ${SWG_INNER:-} ]]; then
  # At most 1 MB of input is read before the limit starts (the command itself is at most 10 KB).
  in=$(head -c 1048577) || refuse "the hook input: it could not be read"
  ((${#in} <= 1048576)) || refuse "the hook input: over 1 MB."
  rc=0
  SWG_INNER=1 timeout -k 1 "$LIMIT" bash "${BASH_SOURCE[0]}" <<<"$in" || rc=$?
  case $rc in
    0 | 2) exit "$rc" ;;
    124 | 137) refuse "the command: the check took over $LIMIT s (the hook's own limit, under its 10 s timeout). Split it." ;;
    *) refuse "the command: the check failed (exit $rc)." ;;
  esac
fi
[[ ${SWG_TEST_STALL:-} == 1 ]] && sleep 60 # the test of the limit: a check that never ends
SECONDS=0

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

ro=0
case $agent in scout | reviewer | security-reviewer | runner) ro=1 ;; esac
RO_WHY="the $agent agent changes no files"
APPROVALS='risk-high-approved|tests-change-approved' # matched on lower-cased text: GitHub label names ignore case

# Markers among the words: an output redirection (its target follows), an input redirection or
# here-string (its source follows), a heredoc.
R_OUT=$'\x1c' R_IN=$'\x1d' R_HERE=$'\x1e'
DUP_RE='^([0-9]+|-)([[:space:];|&)]|$)'
DQ_STOP=$'["\\\\$`\n]'
PLAIN_STOP=$'["\'\\\\$`\t\n ;|&()<>#]'
declare -A VARS=()

# --- Paths --------------------------------------------------------------------------------------
expand() { # $1 with ~, $HOME, $CLAUDE_PROJECT_DIR and the line's own assignments expanded, in EXP
  local w=$1 out= name
  case $w in "~" | "~/"*) w=$HOME${w:1} ;; esac
  while [[ $w =~ ^([^\$]*)\$(\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))(.*)$ ]]; do
    out+=${BASH_REMATCH[1]}
    name=${BASH_REMATCH[3]}${BASH_REMATCH[4]}
    w=${BASH_REMATCH[5]}
    case $name in
      HOME) out+=$HOME ;;
      CLAUDE_PROJECT_DIR) out+=$root ;;
      *) if [[ -v VARS[$name] ]]; then out+=${VARS[$name]}; else out+="\$$name"; fi ;;
    esac
    ((${#out} <= MAX_WORD)) || refuse "the command: a word over $MAX_WORD bytes once its variables are expanded."
    in_time
  done
  EXP=$out$w
}
in_time() { # the hook's own deadline, well under its timeout (a timeout lets the call through)
  ((SECONDS < DEADLINE)) || refuse "the command: the check took over $DEADLINE s. Split it."
}
known() { [[ $1 != *[\$\`]* ]]; }
abspath() { # path $1 (expanded, known) seen from directory $2, lexically normalised, in ABS
  local p=$1 x out=() IFS=/
  [[ $p == /* ]] || p=$2/$p
  for x in $p; do
    case $x in '' | .) ;; ..) ((${#out[@]})) && unset 'out[-1]' ;; *) out+=("$x") ;; esac
  done
  ABS=/${out[*]}
}
is_harness_rel() { # a path relative to the root of the repository or of a worktree; .claude/,
  # .github/ and CLAUDE.md count at any depth, as they do for a path the hook cannot resolve
  [[ /$1 =~ /\.(claude|github)(/|$) || /$1 =~ /CLAUDE\.md$ || $1 == docs/SECURITY-NOTES.md ||
    $1 =~ ^scripts/test-[^/]*$ ]]
}
harness_path() { # whether word $1, seen from directory $2 ("" if unknown), is a harness path
  local rel t
  expand "$1"
  if known "$EXP" && [[ -n $2 || $EXP == /* ]]; then
    abspath "$EXP" "$2"
    case $ABS in "$root") rel= ;; "$root"/*) rel=${ABS#"$root"/} ;; *) return 1 ;; esac
    [[ $rel =~ ^\.claude/worktrees/[^/]+(/(.*))?$ ]] && rel=${BASH_REMATCH[2]}
    is_harness_rel "$rel"
    return
  fi
  # Not resolvable: judge the words.
  t=$EXP
  [[ $t == *.claude/worktrees/*/* ]] && t=${t#*.claude/worktrees/*/}
  [[ /$t =~ /\.(claude|github)(/|$) || /$t =~ /CLAUDE\.md$ || /$t =~ /docs/SECURITY-NOTES\.md$ ||
    /$t =~ /scripts/test-[^/]*$ ]]
}
under_tmp() { # whether path $1 (expanded, known), seen from the current directory, is under /tmp/
  [[ -n $base || $1 == /* ]] || return 1
  abspath "$1" "$base"
  [[ $ABS == /tmp/?* ]]
}
target() { # a path ($1) the line writes to, by $2
  local x
  if harness_path "$1" "$base"; then
    refuse "$2 onto the harness path '$1'. The harness files change through the owner's review, with the file tools, not the shell."
  fi
  ((ro)) || return 0
  case $1 in /dev/null | /dev/stdout | /dev/stderr | /dev/fd/[0-9]*) return 0 ;; esac
  expand "$1"
  # A variable only in the file name, after literal text and a known directory under /tmp
  # (`$S/out$i.txt`, `out$i.txt` in a /tmp cwd), is taken as staying there; one that starts the
  # word or a path component (`/tmp/d/$i`, which may be `../home/x`) is not.
  x=${EXP%%[\$\`]*}
  if known "$EXP"; then
    under_tmp "$EXP" && return 0
  elif [[ -n $x && $x != */ && $x != *..* && ${EXP#"$x"} != */* ]]; then # literal text before it
    if [[ $x == */* ]]; then under_tmp "${x%/*}/" && return 0; else under_tmp ./ && return 0; fi
  fi
  x=
  [[ $1 == *[\$\`]* ]] &&
    x=" A variable is followed only after literal text in a file name under a known /tmp directory: \$S/log-\$f.log, not \$S/\$f.log."
  refuse "$2 onto '$1': $RO_WHY (only paths under /tmp, and /dev/null, may be written).$x"
}

# --- Reader -------------------------------------------------------------------------------------
# Splits S into simple commands and judges each. $(…), backticks and <(…) stay text in the word.
parse() {
  local cur= have=0 c n seg=()
  while ((I < N)); do
    in_time
    c=${S:I:1}
    case $c in
      \\)
        n=${S:I+1:1}
        I=$((I + 2))
        [[ $n == $'\n' ]] || { cur+=$n; have=1; } ;;
      \') sq; have=1 ;;
      \") dq; have=1 ;;
      \$) dollar; have=1 ;;
      \`) raw_tick; have=1 ;;
      ' ' | $'\t') word; I=$((I + 1)) ;;
      $'\n') flush; I=$((I + 1)); bodies ;;
      '(') arith || { flush; I=$((I + 1)); } ;;
      ';' | '|' | ')') flush; I=$((I + 1)) ;;
      '&')
        if [[ ${S:I+1:1} == '>' ]]; then
          word
          I=$((I + 2))
          [[ ${S:I:1} == '>' ]] && I=$((I + 1))
          seg+=("$R_OUT")
        else
          flush; I=$((I + 1))
        fi ;;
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
  local s=$((I + 1))
  I=$s; find_char "'"
  cur+=${S:s:I-s}
  I=$((I + 1))
}
dq() { # "…"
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
      \`) raw_tick ;;
      $'\n') cur+=' '; I=$((I + 1)) ;;
      *) nx=${S:I:256}; nx=${nx%%$DQ_STOP*}; cur+=$nx; I=$((I + ${#nx})) ;;
    esac
  done
}
dollar() { # $(…) and $((…)) as text, $'…', ${…}, or a plain $
  local s
  case ${S:I+1:1} in
    '(' | '{')
      I=$((I + 1)); scan_code
      ((OPEN)) && refuse "the command: a \$( or \${ that does not close, as this hook reads it. Split the line."
      cur+=\$$RAW ;;
    \') I=$((I + 2)) s=$I; ansi; cur+=${S:s:I-s-1} ;;
    *) cur+=\$; I=$((I + 1)) ;;
  esac
}
ansi() { # in $'…', after the opening quote: past the closing one (a backslash escapes it)
  local w
  while ((I < N)); do
    w=${S:I:256}; w=${w%%[\'\\]*}; I=$((I + ${#w}))
    case ${S:I:1} in \\) I=$((I + 2)) ;; \') I=$((I + 1)); return ;; esac
  done
}
find_char() { # from I, to the next character $1 (or the end of the line)
  local w v
  while ((I < N)); do
    w=${S:I:256}; v=${w%%"$1"*}; I=$((I + ${#v}))
    ((${#v} < ${#w})) && return
  done
}
arith() { # at "((" starting a word: an arithmetic command, skipped whole; not one ("((a; b))" is
  # read by bash as two subshells) when its text holds a command separator or never closes. After
  # a failed scan, no "((" before its end is tried again (each part of the line is scanned once;
  # such text is then read as plain commands, the careful reading).
  local s=$I
  [[ -z $cur && ${S:I+1:1} == '(' ]] && ((I >= NO_ARITH)) || return 1
  scan_code
  ((OPEN == 0)) && [[ $RAW != *[\;\|\&]* ]] && return 0
  NO_ARITH=$I I=$s
  return 1
}
scan_code() { # at the "(" of $(…), <(…), >(…), ((…)), or the "{" of ${…}: past its end, read as
  # bash reads it: '…', "…" (with nested $(…), ${…}, backticks), backslashes, $'…', backticks,
  # comments, heredocs (their bodies skipped), nested regions. RAW: its text; OPEN: the regions and
  # quotes still open at the end of the line (0: it closed). Each character is read once.
  local st s=$I ch top w hd=() h d q l
  [[ ${S:I:1} == '{' ]] && st=b || st=p # p: code in (…), b: ${…}, d: "…"
  I=$((I + 1))
  while ((I < N)) && [[ -n $st ]]; do
    top=${st: -1} ch=${S:I:1}
    if [[ $top == d ]]; then
      case $ch in
        \\) I=$((I + 2)) ;;
        \") st=${st%?} I=$((I + 1)) ;;
        \$) case ${S:I+1:1} in '(') st+=p I=$((I + 2)) ;; '{') st+=b I=$((I + 2)) ;; *) I=$((I + 1)) ;; esac ;;
        \`) I=$((I + 1)); find_char '`'; I=$((I + 1)) ;;
        *) w=${S:I:256}; w=${w%%[\"\\\$\`]*}; I=$((I + ${#w})) ;;
      esac
      continue
    fi
    case $ch in
      \\) I=$((I + 2)) ;;
      \') I=$((I + 1)); find_char "'"; I=$((I + 1)) ;;
      \") st+=d I=$((I + 1)) ;;
      \`) I=$((I + 1)); find_char '`'; I=$((I + 1)) ;;
      \$)
        case ${S:I+1:1} in
          '(') st+=p I=$((I + 2)) ;;
          '{') st+=b I=$((I + 2)) ;;
          \') I=$((I + 2)); ansi ;;
          *) I=$((I + 1)) ;;
        esac ;;
      '(') [[ $top == p ]] && st+=p; I=$((I + 1)) ;;
      ')') [[ $top == p ]] && st=${st%?}; I=$((I + 1)) ;;
      '}') [[ $top == b ]] && st=${st%?}; I=$((I + 1)) ;;
      '#') # a comment, in code, where a word starts
        if [[ $top == p && $' \t\n;|&()' == *"${S:I-1:1}"* ]]; then find_char $'\n'; else I=$((I + 1)); fi ;;
      '<') # a heredoc in code: its delimiter now, its body after the next newline
        if [[ $top == p && ${S:I+1:1} == '<' && ${S:I+2:1} != '<' ]]; then
          I=$((I + 2)) d= q=
          [[ ${S:I:1} == - ]] && q=1 I=$((I + 1))
          while [[ ${S:I:1} == [' '$'\t'] ]]; do I=$((I + 1)); done
          while ((I < N)) && [[ ${S:I:1} != [' '$'\t'$'\n'\;\|\&\<\>\(\)] ]]; do
            [[ ${S:I:1} == [\'\"\\] ]] || d+=${S:I:1}
            I=$((I + 1))
          done
          hd+=("$q:$d")
        else
          I=$((I + 1))
        fi ;;
      $'\n')
        I=$((I + 1))
        for h in "${hd[@]}"; do
          while ((I < N)); do
            l=$I; find_char $'\n'; w=${S:l:I-l}; I=$((I + 1))
            [[ -n ${h%%:*} ]] && while [[ $w == $'\t'* ]]; do w=${w#$'\t'}; done
            [[ $w == "${h#*:}" ]] && break
          done
        done
        hd=() ;;
      *) w=${S:I:256}; w=${w%%[\"\'\\\$\`\(\)\}#\<$'\n']*}; I=$((I + (${#w} ? ${#w} : 1))) ;;
    esac
  done
  RAW=${S:s:I-s} OPEN=${#st}
}
raw_tick() { # `…` as text
  local s=$((I + 1))
  I=$s; find_char '`'
  cur+="\`${S:s:I-s}\`"
  I=$((I + 1))
}
redir() { # at > or <
  local op=$1 nx
  [[ $cur =~ ^[0-9]+$ ]] && cur= have=0 # a file descriptor number, not an argument
  word
  I=$((I + 1))
  nx=${S:I:1}
  if [[ $op == '>' ]]; then
    case $nx in
      '>' | '|') I=$((I + 1)) ;;
      '&')
        I=$((I + 1))
        if [[ ${S:I} =~ $DUP_RE ]]; then I=$((I + ${#BASH_REMATCH[1]})); return; fi ;;
      '(') proc_sub; return ;;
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
      '(') proc_sub; return ;;
    esac
    seg+=("$R_IN")
  fi
}
proc_sub() { # at the "(" of <(…) or >(…): skipped as text (its code is not looked into)
  scan_code
  ((OPEN)) && refuse "the command: a <( or >( that does not close, as this hook reads it. Split the line."
  return 0
}
heredoc() { # after <<: [-], then the delimiter; the body is skipped at the next newline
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
bodies() {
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
  # The command word: after assignments (kept for later words), keywords and wrappers.
  n=${#a[@]}
  while ((k < n)); do
    x=${a[k]}
    if [[ $x =~ ^([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]]; then
      c=${BASH_REMATCH[1]} t=${BASH_REMATCH[2]} # the tests below run their own matches
      ASSIGNS=$((ASSIGNS + 1))
      ((ASSIGNS <= MAX_ASSIGNS)) || refuse "the command: more than $MAX_ASSIGNS assignments on one line. Split it."
      if [[ ! -v VARS[TMPDIR] && $t =~ ^\$\(mktemp(\ -[dqtu]+)*(\ [A-Za-z0-9._-]+)?\)$ ]]; then
        # mktemp's own directory: $TMPDIR or /tmp, taken to be under /tmp unless the line sets TMPDIR
        EXP=/tmp/mktemp.X
      else
        expand "$t"
      fi
      VARS[$c]=$EXP
      k=$((k + 1))
      continue
    fi
    case ${x##*/} in
      sudo | doas) skipw "-u -g -h -p -C -D -r -t -U -T" 0 ;;
      env) skipw "-u -C -S" 0 ;;
      nice) skipw "-n" 0 ;;
      exec) skipw "-a" 0 ;;
      stdbuf) skipw "-i -o -e" 0 ;;
      xargs) skipw "-a -d -E -I -L -n -P -s" 0 ;;
      timeout) skipw "-s -k" 1 ;;
      flock) skipw "-w -E" 1 ;;
      command) [[ ${a[k + 1]:-} == -[vV]* ]] && return 0; skipw "" 0 ;;
      export | local | declare | readonly | time | nohup | builtin | setsid | '{' | '}' | '!' | \
        if | then | else | elif | do | while | until) skipw "" 0 ;;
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
      if ((${#ops[@]} == 0)); then
        base=$HOME
      else
        expand "${ops[0]}"
        if known "$EXP" && [[ -n $base || $EXP == /* ]] && [[ $EXP != - ]]; then abspath "$EXP" "$base"; base=$ABS; else base=; fi
      fi ;;
    tee) all_targets tee ;;
    rm | rmdir | unlink | shred | touch | truncate | mv) no_ops "$c"; all_targets "$c" ;;
    mkdir) ((ro)) && all_targets mkdir ;; # a new directory is no harness change
    chmod | chown | chgrp) # the first operand is the mode or owner, unless --reference gives it
      no_ops "$c"
      if ! has_opt '^--reference' && [[ $c != chmod || ${ops[0]:-} =~ ^([0-7]+|[ugoa]*[-+=].*)$ ]]; then
        ops=("${ops[@]:1}")
      fi
      all_targets "$c" ;;
    cp | install | rsync | scp | ln) no_ops "$c"; dest_target "$c" ;;
    dd) for x in "${rest[@]}"; do [[ $x == of=* ]] && target "${x#of=}" dd; done ;;
    sed | perl | ruby) if has_opt '^-[A-Za-z]*i' || has_opt '^--in-place'; then script_ops; all_targets "$c -i"; fi ;;
    patch)
      if ((ro)) && ! { under_tmp ./ && ! has_opt '^(-[do]|--directory|--output)'; }; then
        refuse "patch: $RO_WHY (only in a directory under /tmp)."
      fi ;;
    find) if ((ro)) && has_opt '^-delete$'; then all_targets "find -delete"; fi ;;
    cargo) ((ro)) && cargo_ro ;;
    git) git_cmd ;;
    gh) gh_cmd ;;
  esac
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
script_ops() { # sed, perl, ruby: the operands without the script (the first operand unless -e or
  # -f gives it, and the value of a separate -e or -f)
  local j x given=0 out=() skip=0
  for ((j = 0; j < ${#rest[@]}; j++)); do
    x=${rest[j]}
    if ((skip)); then skip=0; continue; fi
    [[ $x == -E && $c == perl ]] && x=-e # perl's -E is code too (sed: extended regexes)
    case $x in
      -e | -f | --expression | --file) given=1; skip=1 ;;
      --expression=* | --file=* | -e?* | -f?*) given=1 ;;
      -?*) ;;
      *) out+=("$x") ;;
    esac
  done
  ((given)) || out=("${out[@]:1}")
  ops=("${out[@]}")
}
has_opt() { local o; for o in "${opts[@]}"; do [[ $o =~ $1 ]] && return 0; done; return 1; }
all_targets() { local p; for p in "${ops[@]}"; do target "$p" "$1"; done; }
no_ops() { # a read-only agent: a write command whose operands come from elsewhere (xargs)
  if ((ro && ${#ops[@]} == 0)); then refuse "$1 without operands (fed by xargs or the like): $RO_WHY."; fi
}
dest_target() { # cp, install, rsync, scp, ln: the last operand, or the -t directory
  local j x
  for ((j = 0; j < ${#rest[@]}; j++)); do
    case ${rest[j]} in
      -t | --target-directory) target "${rest[j + 1]:-}" "$1" ;;
      --target-directory=*) target "${rest[j]#*=}" "$1" ;;
    esac
  done
  ((${#ops[@]})) || return 0
  x=${ops[${#ops[@]} - 1]}
  # rsync and scp: host:path is on another machine
  [[ $1 =~ ^(rsync|scp)$ && $x =~ ^[A-Za-z0-9._@\${}-]+: ]] && return 0
  target "$x" "$1"
}
cargo_ro() {
  local sub=${ops[0]:-}
  [[ $sub == +* ]] && sub=${ops[1]:-}
  case $sub in
    fmt) has_opt '^--check$' || refuse "cargo fmt without --check: $RO_WHY." ;;
    add | remove | update | fix | new | init | install | publish) refuse "cargo $sub: $RO_WHY." ;;
    clippy) has_opt '^--fix$' && refuse "cargo clippy --fix: $RO_WHY." ;;
  esac
  return 0
}
git_cmd() {
  local j x sub= si=-1 gb=$base sw=() sops=() cfg= away=0 wt=()
  [[ -v VARS[GIT_DIR] ]] && away=1
  [[ -v VARS[GIT_WORK_TREE] ]] && wt+=("${VARS[GIT_WORK_TREE]}")
  for ((j = 0; j < ${#rest[@]}; j++)); do
    x=${rest[j]}
    case $x in
      -C)
        j=$((j + 1))
        expand "${rest[j]:-.}"
        if known "$EXP" && [[ -n $gb || $EXP == /* ]]; then abspath "$EXP" "$gb"; gb=$ABS; else gb=; fi ;;
      -c)
        j=$((j + 1))
        x=${rest[j]:-}
        [[ ${x,,} == core.worktree=* ]] &&
          refuse "git -c core.worktree: a work tree this hook does not judge. Use git -C <dir>."
        [[ ${rest[j]:-} =~ ^(color\.|core\.quotepath=|user\.(name|email)=) ]] || cfg="git -c ${rest[j]:-}: $RO_WHY (a config value can run a command)." ;;
      --config-env | --config-env=* | --exec-path=*) cfg="git $x: $RO_WHY (it can run a command)." ;;
      --git-dir) away=1; j=$((j + 1)) ;;
      --git-dir=*) away=1 ;;
      --work-tree) j=$((j + 1)); wt+=("${rest[j]:-}") ;;
      --work-tree=*) wt+=("${x#*=}") ;;
      --namespace | --super-prefix) j=$((j + 1)) ;;
      -*) ;;
      *) sub=$x; si=$j; break ;;
    esac
  done
  ((si >= 0)) && sw=("${rest[@]:si+1}")
  for x in "${sw[@]}"; do [[ $x == -?* ]] || sops+=("$x"); done
  local base=$gb # git runs in the directory of -C: its relative paths start there
  for x in "${wt[@]}"; do away=1; holds_harness "$x" "git with the work tree"; done
  if [[ $sub == config ]]; then # setting core.worktree (a read, with no value after it, is fine)
    for ((j = 0; j + 1 < ${#sops[@]}; j++)); do
      [[ ${sops[j],,} == core.worktree ]] && refuse "git config core.worktree: a work tree this hook does not judge. Use git -C <dir>."
    done
  fi
  git_outputs
  if ((!ro)); then
    case $sub in
      checkout | restore | rm | mv | apply | clean | reset | switch | stash | am | cherry-pick | merge | rebase | revert | pull)
        for x in "${sops[@]}"; do
          harness_path "$x" "$gb" && refuse "git $sub touching the harness path '$x'. These files change through the owner's review."
        done ;;
    esac
    return 0
  fi
  [[ -n $cfg ]] && refuse "$cfg"
  # A repository under /tmp (a copy made to try things in; an unknown gb fails under_tmp): free,
  # but for what reaches beyond it (push, remote, config, worktree).
  if ((!away)) && under_tmp "$gb"; then
    case $sub in push | remote | config | worktree) ;; *) return 0 ;; esac
  fi
  case $sub in
    '' | status | diff | log | show | blame | annotate | grep | ls-files | ls-tree | ls-remote | cat-file | \
      rev-parse | rev-list | merge-base | describe | shortlog | show-ref | for-each-ref | name-rev | cherry | \
      range-diff | whatchanged | diff-tree | diff-index | diff-files | show-branch | version | help | var | \
      check-ignore | check-attr | count-objects | verify-commit | verify-tag | check-ref-format | archive) ;;
    branch | tag) git_listing ;;
    worktree) [[ ${sops[0]:-} == list ]] || refuse "git worktree ${sops[0]:-}: $RO_WHY." ;;
    stash) [[ ${sops[0]:-} =~ ^(list|show)$ ]] || refuse "git stash ${sops[0]:-}: $RO_WHY." ;;
    notes) [[ -z ${sops[0]:-} || ${sops[0]:-} =~ ^(list|show)$ ]] || refuse "git notes ${sops[0]:-}: $RO_WHY." ;;
    remote) [[ -z ${sops[0]:-} || ${sops[0]:-} =~ ^(show|get-url)$ ]] || refuse "git remote ${sops[0]:-}: $RO_WHY." ;;
    reflog) [[ ${sops[0]:-} =~ ^(expire|delete|drop|write)$ ]] && refuse "git reflog ${sops[0]:-}: $RO_WHY." ;;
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
  return 0
}
holds_harness() { # a directory ($1) git writes into ($2: how), for every session: not a harness
  # path, nor a directory that holds them (the root of the repository or of a worktree,
  # `scripts`, `docs`, or above the root), from which git could overwrite them
  # (`--work-tree=$CLAUDE_PROJECT_DIR/.claude checkout -f HEAD -- .`); one the hook cannot
  # resolve (`$PWD`, `$(pwd)`) only with a literal start under /tmp
  local rel x
  harness_path "$1" "$base" && refuse "$2 '$1', a harness path: these files change through the owner's review."
  expand "$1"
  if ! known "$EXP" || [[ -z $base && $EXP != /* ]]; then
    x=${EXP%%[\$\`]*}
    [[ $x == /tmp/?*/* ]] && abspath "$x" / && [[ $ABS == /tmp/?* ]] && return 0
    refuse "$2 '$1', which this hook cannot resolve: write the directory out (under /tmp, or not holding harness files)."
  fi
  abspath "$EXP" "$base"
  case $ABS/ in
    "$root"/*) rel=${ABS#"$root"} rel=${rel#/} ;;
    *) [[ $root/ == "$ABS"/* || $ABS == / ]] && rel= || return 0 ;; # above the root, or elsewhere
  esac
  [[ $rel =~ ^\.claude/worktrees/[^/]+(/(.*))?$ ]] && rel=${BASH_REMATCH[2]}
  [[ $rel =~ ^(|scripts|docs)$ ]] &&
    refuse "$2 '$1', which holds harness files: these change through the owner's review."
  return 0
}
git_outputs() { # options with which git writes a file: judged as targets, for every session
  local j x
  for ((j = 0; j < ${#sw[@]}; j++)); do
    x=${sw[j]}
    case $sub:$x in
      archive:-o | format-patch:-o | *:--output | format-patch:--output-directory)
        j=$((j + 1)); target "${sw[j]:-}" "git $sub $x" ;;
      archive:-o?* | format-patch:-o?*) target "${x#-o}" "git $sub -o" ;;
      checkout-index:--prefix) # files land at <prefix><path>: the prefix is a directory git writes into
        j=$((j + 1)); holds_harness "${sw[j]:-}" "git checkout-index --prefix"; target "${sw[j]:-}" "git checkout-index --prefix" ;;
      checkout-index:--prefix=*) holds_harness "${x#*=}" "git checkout-index --prefix"; target "${x#*=}" "git checkout-index --prefix" ;;
      *:--output=* | format-patch:--output-directory=*) target "${x#*=}" "git $sub ${x%%=*}" ;;
      grep:-O* | grep:--open-files-in-pager*) ((ro)) && refuse "git $sub $x: $RO_WHY (it runs a command)." ;;
    esac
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
  local j x m= f=0 sub
  ops=() # the operands, without the value of a repository or host flag (gh -R o/r pr merge 5)
  for ((j = 0; j < ${#rest[@]}; j++)); do
    case ${rest[j]} in
      -R | --repo | --hostname) j=$((j + 1)) ;;
      -?*) ;;
      *) ops+=("${rest[j]}") ;;
    esac
  done
  sub="${ops[0]:-} ${ops[1]:-}"
  [[ $sub == "pr merge" ]] && refuse "gh pr merge: the owner merges."
  # The approval labels: only the owner adds them.
  for ((j = 0; j < ${#rest[@]}; j++)); do
    x=${rest[j]}
    case $sub:$x in
      "pr edit:--add-label" | "issue edit:--add-label" | "pr create:--label" | "pr create:-l" | "issue create:--label" | "issue create:-l")
        x=${rest[j + 1]:-} ;;
      "pr edit:--add-label="* | "issue edit:--add-label="* | "pr create:--label="* | "issue create:--label="*)
        x=${x#*=} ;;
      "pr create:-l"?* | "issue create:-l"?*) x=${x#-l} x=${x#=} ;; # -lX, -l=X
      *) continue ;;
    esac
    [[ $x == *[\$\`]* ]] &&
      refuse "a label this hook cannot read ('$x'): it could be an approval label, which only the owner adds. Write the label out."
    [[ ,${x,,}, =~ ,[[:space:]]*($APPROVALS)[[:space:]]*, ]] && refuse "adding the label '${BASH_REMATCH[1]}': only the owner adds it."
  done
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
  local write=0
  if [[ -n $m && $m != GET ]] || [[ -z $m && $f == 1 ]]; then write=1; fi
  if [[ ${ops[0]:-} == api ]] && ((write)); then
    # Removing an approval (DELETE) is allowed: it only takes an approval away.
    [[ $m != DELETE && " ${rest[*],,} " =~ $APPROVALS ]] &&
      refuse "gh api writing the label '${BASH_REMATCH[0]}': only the owner adds it."
    [[ $m != DELETE && " ${rest[*]} " == *labels* && " ${rest[*]} " == *[\$\`]* ]] &&
      refuse "gh api writing labels with a value this hook cannot read: it could be an approval label, which only the owner adds."
    [[ " ${rest[*]} " =~ [[:space:]/]pulls/[^/[:space:]]+/merge[[:space:]/?]|mergePullRequest|enablePullRequestAutoMerge ]] &&
      refuse "a merge through gh api: the owner merges."
  fi
  ((ro)) || return 0
  case $sub in
    "pr view" | "pr diff" | "pr list" | "pr checks" | "issue view" | "issue list" | "run view" | "run list" | \
      "repo view" | "attestation verify" | "release verify" | "release verify-asset" | "version "* | " ")
      return 0 ;; # " ": gh --help, gh --version
  esac
  [[ ${ops[0]:-} == api ]] ||
    refuse "gh $sub: $RO_WHY (only gh pr view|diff|list|checks, issue view|list, run view|list, repo view, attestation verify, release verify|verify-asset, version and api with GET)."
  ((write)) && refuse "gh api with the method ${m:-POST}: $RO_WHY (only GET)."
  return 0
}

base=$cwd CMDS=0 ASSIGNS=0 NO_ARITH=0
S=$cmd N=${#S} I=0 HEREDOCS=()
parse
exit 0
