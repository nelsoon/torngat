#!/usr/bin/env bash
# PreToolUse (Bash): a guard against the plain shell forms of a few writes. It is a signal, not a
# wall: it matches text, it does not parse the shell. It stops plain mistakes and plain forms,
# not a determined agent (variables, eval, `bash -c`, scripts, quoting tricks are out of scope).
# The rules, as listed in docs/adlc-harness.md section 3:
#
# Every session
#   H1  A redirection (`>`, `>>`, `>|`, `>&`, `&>`) whose target names a harness path.
#   H2  `tee`, `rm`, `rmdir`, `touch`, `truncate`, `chmod`, `chown`, `mv`, `sed -i`, `perl -i`
#       with a harness path among its words; `cp`, `install`, `ln`, `rsync`, `scp` with one as
#       the target (the last word, or `-t`); `dd of=` onto one.
#   H3  git `checkout`, `restore`, `rm`, `mv`, `apply`, `clean`, `reset`, `switch`, `stash`, `am`,
#       `cherry-pick`, `merge`, `rebase`, `revert`, `pull` with a harness path among its words;
#       a git `-o`/`--output`/`--output-directory` onto one.
#   H4  A git work tree not under /tmp, or given by a variable: `--work-tree`, `GIT_WORK_TREE=`;
#       `core.worktree` with a value (any case); `git checkout-index` without `--prefix=/tmp/…`.
#   L1  gh with a label flag (`--add-label`, `--label`, `-l…`, `-dl`) or the word `labels` (as in
#       `gh api …/labels`), unless it removes labels, and `risk-high-approved` or
#       `tests-change-approved` (any case) on the line, or a label value with `$` or a backtick:
#       only the owner adds the approval labels.
#   M1  `gh pr merge`; `gh api` writing to `pulls/<n>/merge` or calling mergePullRequest or
#       enablePullRequestAutoMerge: only the owner merges.
# The agents that change no files (scout, reviewer, security-reviewer, runner)
#   R1  A redirection, or a target of H2's commands, `mkdir` and `git -o/--output`, that is not
#       under /tmp: a literal /tmp/… path, /dev/null|stdout|stderr, `$V/…` where the line sets
#       V=/tmp/… or V=$(mktemp …), or a relative path when the line works in /tmp (cwd, or each
#       `cd` goes to /tmp/…). No `..`, and no variable right after a `/`.
#   R2  `patch` and `find -delete` outside /tmp; `git` outside a read-only list; in a repository
#       under /tmp (as above, or `-C /tmp/…`; no `--git-dir`/`GIT_DIR`) any git but `push`,
#       `remote` changes, `config` writes, `worktree` other than list. `git -c` only with
#       color.*, core.quotepath, user.name, user.email.
#   R3  gh outside a read-only list (`gh api` only reading); `cargo fmt` without --check;
#       `cargo add|remove|update|fix|install|publish`, `cargo … --fix`.
#
# Harness paths: `.claude` and `.github` (as a path part) and `CLAUDE.md` at any depth,
# `SECURITY-NOTES.md`, `scripts/test-*`. A worktree prefix `.claude/worktrees/<name>` is taken
# as `.` first (a worktree is judged like the repository), and `~/.claude` is not a harness path.
# Heredoc bodies are blanked (text, not commands). Parts: the command is cut at `;`, `&`, `|`,
# `(`, `)`, backticks and newlines, except inside '…' or "…" on one line. A part's command is its
# first word, or after `sudo`, `env`, `timeout`, `nice`, `nohup`, `xargs`, `flock`, `stdbuf`, …
# (or `if`, `do`, …) the first known command word.
# Input over 1 MB or a command over 64 KB is refused (the checks then stay within a few seconds).
# Refused: exit 2, the reason on stderr. Any other failure of the hook is a refusal too, and so
# is a missing jq, awk, sed, grep, tr or head.
# Tested by scripts/test-shell-write-guard.sh.
set -uo pipefail -f
export LC_ALL=C

refuse() {
  echo "shell-write-guard: refused $1" >&2
  exit 2
}
trap 'rc=$?; ((rc == 0 || rc == 2)) || { echo "shell-write-guard: refused the command: the hook failed (exit $rc)" >&2; exit 2; }' EXIT
# The tools it runs: the programs on PATH (not exported functions of the same name), or a refusal.
unset -f jq awk sed grep tr head
for x in jq awk sed grep tr head; do type -P "$x" >/dev/null || refuse "the command: the hook needs $x, which is missing."; done

in=$(head -c 1048577) || refuse "the hook input: it could not be read"
((${#in} <= 1048576)) || refuse "the hook input: over 1 MB. Write long text to a file with the Write tool."
tool=$(jq -r '.tool_name // ""' <<<"$in" 2>/dev/null) || refuse "the hook input: it is not JSON"
[[ -z $tool || $tool == Bash ]] || exit 0
cmd=$(jq -er '.tool_input.command | strings' <<<"$in") || refuse "the hook input: no command string"
# The checks are linear, with a bash loop over the parts: 64 KB stays far inside the 10 s timeout.
((${#cmd} <= 65536)) || refuse "the command: over 64 KB. Write long text to a file with the Write tool."
agent=$(jq -r '.agent_type // ""' <<<"$in")
cwd=$(jq -r '.cwd // ""' <<<"$in")
ro=0
case $agent in scout | reviewer | security-reviewer | runner) ro=1 ;; esac
WHY="the $agent agent changes no files (only paths under /tmp may be written)"

# --- The text that is matched -------------------------------------------------------------------
t=${cmd//$'\\\n'/} # line continuations joined
for p in "~/.claude" "\$HOME/.claude" "\${HOME}/.claude" "$HOME/.claude"; do t=${t//"$p"/"~/.user-claude"}; done
t=$(sed -E "s#\.claude/worktrees/[^/[:space:]'\"]+#.#g" <<<"$t") || refuse "the command: the hook's sed failed."
no_match() { (($? == 1)) || refuse "the command: the hook's grep failed."; } # after grep: 1 is no match
# q: t with heredoc bodies blanked (from a `<<WORD` line to the WORD line), and the separators and
# `>` inside '…' or "…" on one line made spaces (`awk '$3 > 1 || x'`, `grep "^>>"`, `ssh h "a > b"`).
# A heredoc starts at the first `<<` outside quotes and before a `#` comment.
q=$(awk -v S="'" -v D='"' '
  d != "" { x = $0; if (dash) sub(/^\t+/, "", x); if (x == d) d = ""; print ""; next }
  { n = split($0, c, ""); in_q = ""; h = 0; cm = 0
    for (i = 1; i <= n; i++) { ch = c[i]
      if (in_q == D && ch == "\\") { printf "%s", ch; ch = c[++i] } # \" and \| stay text
      else if (in_q == "" && (ch == S || ch == D)) { in_q = ch; printf "%s", ch; continue } else if (ch == in_q) in_q = ""
      else if (in_q == "" && ch == "#" && (i == 1 || c[i - 1] ~ /[ \t;&|(]/)) cm = 1
      else if (in_q == "" && !cm && !h && ch == "<" && c[i + 1] == "<" && c[i - 1] != "<" && c[i + 2] != "<") h = i
      if (in_q != "" && ch ~ /[;&|()`>]/) ch = " "
      printf "%s", ch }
    print ""
    if (h && match(substr($0, h), /^<<-?[ \t]*["\x27]?[A-Za-z0-9_]+/)) { m = substr($0, h, RLENGTH)
      dash = (m ~ /^<<-/); sub(/^<<-?[ \t]*["\x27]?/, "", m); d = m } }' <<<"$t") || refuse "the command: the hook's awk failed."
HARNESS='(^|[^[:alnum:]_.-])\.(claude|github)($|[^[:alnum:]_.-])|CLAUDE\.md|SECURITY-NOTES\.md|scripts/test-'
APPROVAL='(^|[^a-z0-9-]|-l=?)(risk-high-approved|tests-change-approved)($|[^a-z0-9-])'
harness() { [[ $1 =~ $HARNESS ]]; }
# Facts about the whole line, found once.
tl=${t,,} approval=0 label_var=0 gitdir=0
[[ $tl =~ $APPROVAL ]] && approval=1
[[ $tl =~ (label|labels|[[:space:]]-[a-z]*l)[^[:space:]]*[=[:space:]]*[^[:space:]]*[\$\`] ]] && label_var=1
[[ $t =~ --git-dir|GIT_DIR= ]] && gitdir=1
intmp=0 # the line works in /tmp: each `cd` goes to /tmp/…, or there is none and the cwd is there
cds=$(grep -oE '(^|[^[:alnum:]_])cd[[:space:]]+[^[:space:];&|)]+' <<<"$t" | sed -E 's/.*cd[[:space:]]+//; s/["'\'']//g') || no_match
if [[ -n $cds ]]; then
  grep -qvE '^/tmp(/[^$`]*)?$' <<<"$cds" || { no_match && intmp=1; }
else
  [[ $cwd == /tmp || $cwd == /tmp/* ]] && intmp=1
fi
declare -A TMPVAR=()
in_tmp() { # a path a read-only agent may write
  local p=$1
  [[ $p != *..* && ! $p =~ /[\$\`] ]] || return 1
  if [[ $p =~ ^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?(/|$) ]]; then # $V/…, V set on the line (found once per V)
    local v=${BASH_REMATCH[1]}
    if [[ ! -v TMPVAR[$v] ]]; then
      TMPVAR[$v]=0
      [[ $t =~ (^|[^[:alnum:]_])$v=[\"\']?(/tmp/|\$\(mktemp) && $t != *TMPDIR* && ! $t =~ mktemp[^\)]*(-p|--tmpdir=) ]] && TMPVAR[$v]=1
    fi
    ((TMPVAR[$v]))
    return
  fi
  case $p in
    /tmp/?* | /dev/null | /dev/stdout | /dev/stderr) return 0 ;;
    /* | '~'* | '$'* | '`'*) return 1 ;;
    *) ((intmp)) ;;
  esac
}
target() { # x: a path the command $c writes
  x=${x//[\"\']/}
  harness "$x" && refuse "$c onto the harness path '$x'. These files change through the owner's review, with the Edit and Write tools."
  ((ro)) && ! in_tmp "$x" && refuse "$c onto '$x': $WHY."
  return 0
}

# --- H1, R1: redirections ('…' on one line is text) ---------------------------------------------
c="a redirection"
found=$(grep -oE '(^|[^=>-])[0-9]*&?>>?[|&]?[[:space:]]*[^[:space:];|&<>()]*' <<<"$q") || no_match
while read -r m; do
  x=${m##*[>|&]} x=${x#"${x%%[![:space:]]*}"}
  [[ -z $x || $x =~ ^([0-9]+|-)$ ]] || target # not a file descriptor (2>&1), nor (( 3 > 2 ))
done <<<"$found"

# --- H4: a git work tree, anywhere on the line (also `export GIT_WORK_TREE=…`) -------------------
found=$(grep -oiE "(--work-tree|git_work_tree)[=[:space:]]+[^[:space:];&|)]+" <<<"$t") || no_match
while read -r v; do
  [[ -z $v ]] && continue
  v=${v#*[=[:space:]]} v=${v#"${v%%[![:space:]]*}"} v=${v//[\"\']/}
  [[ $v == /tmp/?* && $v != *[\$\`]* && $v != *..* ]] ||
    refuse "a git work tree outside /tmp or from a variable ('$v'). Use git -C <dir>, or a copy under /tmp."
done <<<"$found"
grep -qiE 'core\.worktree[=[:space:]]+[^[:space:];&|)]' <<<"$t" &&
  refuse "setting core.worktree: a work tree this hook does not judge. Use git -C <dir>."
no_match

git_part() { # w: the words after git
  local j sub= x lw=" ${part,,} " intmp=$intmp # intmp: git runs in a repository under /tmp
  for ((j = 0; j < ${#w[@]}; j++)); do
    x=${w[j]}
    case $x in
      -C) j=$((j + 1)); [[ ${w[j]:-} == /tmp/?* ]] && intmp=1 ;;
      -c)
        j=$((j + 1))
        ((ro)) && [[ ! ${w[j]:-} =~ ^(color\.|core\.quotepath=|user\.(name|email)=) ]] &&
          refuse "git -c ${w[j]:-}: $WHY (a config value can run a command)." ;;
      --git-dir | --namespace) j=$((j + 1)) ;;
      -*) ;;
      *) sub=$x; break ;;
    esac
  done
  ((gitdir)) && intmp=0
  local all=("${w[@]:j+1}") ops=() out=() # the words after the subcommand; ops: not flags; out: outputs
  for ((j = 0; j < ${#all[@]}; j++)); do
    x=${all[j]}
    case $x in
      -o | --output | --output-directory) j=$((j + 1)); out+=("${all[j]:-}") ;;
      --output=* | --output-directory=*) out+=("${x#*=}") ;;
      -*) ;;
      *) ops+=("$x") ;;
    esac
  done
  [[ $sub == checkout-index && ! $part =~ --prefix[=[:space:]][\"\']?/tmp/ ]] &&
    refuse "git checkout-index without --prefix=/tmp/…: it writes the work tree, harness files included."
  case $sub in
    checkout | restore | rm | mv | apply | clean | reset | switch | stash | am | cherry-pick | merge | rebase | revert | pull)
      harness "${all[*]}" && refuse "git $sub touching a harness path. These files change through the owner's review." ;;
  esac
  c="git $sub"
  for x in "${out[@]}"; do target; done # a relative output is in the repository git runs in
  ((ro)) || return 0
  local o1=${ops[0]:-} o2=${ops[1]:-} reads='--get|--list|[[:space:]]-l[[:space:]]|config[[:space:]]+(get|list)[[:space:]]'
  if ((intmp)); then # a copy under /tmp to try things in: free, but for what reaches beyond it
    case $sub:$o1 in
      push:* | remote:add | remote:set-url | remote:remove | remote:rename) refuse "git $sub $o1: $WHY." ;;
      worktree:*) [[ $o1 == list ]] || refuse "git worktree $o1: $WHY." ;;
      config:*) [[ -z $o2 || $lw =~ $reads ]] || refuse "git config writes: $WHY." ;;
    esac
    return 0
  fi
  case $sub in
    '' | status | diff | log | show | blame | annotate | ls-files | ls-tree | ls-remote | cat-file | \
      rev-parse | rev-list | merge-base | describe | shortlog | show-ref | for-each-ref | name-rev | cherry | \
      range-diff | whatchanged | diff-tree | diff-index | diff-files | show-branch | version | help | var | \
      check-ignore | check-attr | count-objects | verify-commit | verify-tag | check-ref-format | archive) ;;
    grep) [[ " ${all[*]} " =~ [[:space:]](-[[:alpha:]]*O|--open-files-in-pager) ]] && refuse "git grep -O (it runs a pager): $WHY." ;;
    branch | tag) # list only: no changing flag (case matters: -d, -D), no name unless listing
      x='-[[:alpha:]]*[dDmMcCfu]'; [[ $sub == tag ]] && x='-[[:alpha:]]*[asudfmF]'
      [[ " ${all[*]} " =~ [[:space:]]($x|--(delete|move|copy|force|set-upstream-to|unset-upstream|edit-description|annotate|sign))[=[:space:]] ]] &&
        refuse "git $sub changing refs: $WHY."
      ((${#ops[@]} == 0)) || [[ $lw =~ [[:space:]](-[[:alpha:]]*l|--list|--contains|--no-contains|--merged|--no-merged|--points-at)[=[:space:]] ]] ||
        refuse "git $sub $o1: $WHY." ;;
    worktree) [[ $o1 == list ]] || refuse "git worktree $o1: $WHY." ;;
    stash) [[ $o1 == list || $o1 == show ]] || refuse "git stash $o1: $WHY." ;;
    notes) [[ -z $o1 || $o1 == list || $o1 == show ]] || refuse "git notes $o1: $WHY." ;;
    remote) [[ -z $o1 || $o1 == show || $o1 == get-url ]] || refuse "git remote $o1: $WHY." ;;
    reflog) [[ $o1 =~ ^(expire|delete|drop|write)$ ]] && refuse "git reflog $o1: $WHY." ;;
    config) [[ -z $o2 || $lw =~ $reads ]] || refuse "git config writes: $WHY." ;;
    fetch) [[ $part =~ --upload-pack || " ${ops[*]:1}" =~ [[:space:]][^[:space:]]*: ]] && refuse "git fetch writing a local branch or running a command: $WHY." ;;
    *) refuse "git $sub: $WHY." ;;
  esac
  return 0
}

gh_part() { # w: the words after gh
  local lw=" ${part,,} " sub=() j write=0
  for ((j = 0; j < ${#w[@]}; j++)); do # the subcommand, past -R/--repo/--hostname
    case ${w[j]} in -R | --repo | --hostname) j=$((j + 1)) ;; -*) ;; *) sub+=("${w[j]}") ;; esac
  done
  # gh api writes with a method other than GET, or with fields and no method.
  [[ $lw =~ [[:space:]](-x|--method)[=[:space:]]*(post|put|patch|delete) ]] && write=1
  [[ ! $lw =~ [[:space:]](-x|--method) && $lw =~ [[:space:]](-f|--field|--raw-field|--input) ]] && write=1
  # Label adds: the name anywhere on the line (`"$(echo risk-high-approved)"`), or a value the
  # hook cannot read (`$L`, a backtick).
  if [[ $lw =~ --add-label|--label|[[:space:]]-[a-z]*l|labels && ! $lw =~ --remove-label|[[:space:]](-x|--method)[=[:space:]]*delete &&
    ! ${sub[1]:-} =~ ^(view|list|checks|diff|status)$ ]]; then
    ((approval)) && refuse "adding an approval label (risk-high-approved, tests-change-approved): only the owner adds them."
    ((label_var)) &&
      refuse "a label this hook cannot read (\$ or a backtick): it could be an approval label, which only the owner adds."
  fi
  [[ "${sub[*]:0:2}" == "pr merge" ]] && refuse "gh pr merge: only the owner merges."
  [[ ${sub[0]:-} == api ]] && ((write)) &&
    [[ $lw =~ pulls/[^/[:space:]]+/merge([[:space:]/?]|$)|mergepullrequest|enablepullrequestautomerge ]] &&
    refuse "gh api merging a pull request: only the owner merges."
  ((ro)) || return 0
  case "${sub[*]:0:2}" in
    '' | "pr view" | "pr diff" | "pr list" | "pr checks" | "issue view" | "issue list" | "run view" | "run list" | \
      "repo view" | "attestation verify" | "release verify" | "release verify-asset" | version*) ;;
    api*) ((write)) && refuse "gh api writing: $WHY." ;;
    *) refuse "gh ${sub[*]:0:2}: $WHY." ;;
  esac
  return 0
}

# --- The parts, one command each ----------------------------------------------------------------
WRAPPERS=' sudo env command exec nohup nice time xargs setsid timeout stdbuf flock ! { if then else elif do while until '
KNOWN=' git gh cargo cp install ln rsync scp sed perl dd find patch tee rm rmdir touch truncate chmod chown mv mkdir '
k=${KNOWN# } k=${k% } KNOWN_RE="(^|[^[:alnum:]_.-])(${k// /|})([^[:alnum:]_.-]|$)" # only parts naming one are read
found=$(tr ';&|()`' '\n\n\n\n\n\n' <<<"$q" | grep -E "$KNOWN_RE") || no_match
while IFS= read -r part; do
  read -ra all <<<"$part"
  c= wrapped=0 xargs=0
  for ((j = 0; j < ${#all[@]}; j++)); do # the command: the first word, or the first known one after a wrapper
    x=${all[j]#\\}
    [[ $x =~ ^[A-Za-z_][A-Za-z0-9_]*= ]] && { wrapped=1; continue; }
    x=${x##*/}
    if [[ $KNOWN == *" $x "* ]]; then c=$x; break; fi
    if [[ $WRAPPERS == *" $x "* ]]; then wrapped=1; [[ $x == xargs ]] && xargs=1; continue; fi
    ((wrapped)) || break
  done
  [[ -n $c ]] || continue
  w=("${all[@]:j+1}")
  ((ro && xargs)) && [[ $c =~ ^(rm|rmdir|touch|truncate|chmod|chown|mv|cp|tee|mkdir|ln|install)$ ]] &&
    refuse "xargs $c (its operands come from the input): $WHY."
  case $c in
    git) git_part ;;
    gh) gh_part ;;
    cargo)
      ((ro)) || continue
      [[ ${w[0]:-} == fmt && " ${w[*]} " != *" --check "* ]] && refuse "cargo fmt without --check: $WHY."
      [[ ${w[0]:-} =~ ^(add|remove|update|fix|install|publish)$ || " ${w[*]} " == *" --fix "* ]] &&
        refuse "cargo ${w[0]:-} changing files: $WHY." ;;
    cp | install | ln | rsync | scp) # the target: -t DIR, or the last word (not a host:path)
      x=${w[${#w[@]} - 1]:-}
      [[ " ${w[*]}" =~ [[:space:]](-t|--target-directory)[=[:space:]]+([^[:space:]]+) ]] && x=${BASH_REMATCH[2]}
      [[ $c == scp || $c == rsync ]] && [[ $x =~ ^[^/]*: ]] || target ;;
    sed | perl) # in place: the last word is the file
      [[ " ${w[*]}" =~ [[:space:]]-[[:alnum:]]*i ]] || continue
      harness "${w[*]}" && refuse "$c -i touching a harness path. These files change through the owner's review."
      x=${w[${#w[@]} - 1]:-}; target ;;
    dd) for x in "${w[@]}"; do [[ $x == of=* ]] && x=${x#of=} && target; done ;;
    find) ((ro && !intmp)) && [[ " ${w[*]} " == *" -delete "* ]] && refuse "find -delete: $WHY." ;;
    patch) ((ro)) && { ((intmp)) && [[ ! " ${w[*]}" =~ [[:space:]](-d|--directory) ]] || refuse "patch outside /tmp: $WHY."; } ;;
    tee | rm | rmdir | touch | truncate | chmod | chown | mv | mkdir)
      [[ $c != mkdir ]] && harness "${w[*]}" && refuse "$c touching a harness path. These files change through the owner's review."
      ((ro)) || continue
      skip=0; [[ $c == chmod || $c == chown ]] && skip=1 # the mode or owner comes first
      for x in "${w[@]}"; do
        [[ $x == -* ]] && continue
        ((skip)) && { skip=0; continue; }
        target
      done ;;
  esac
done <<<"$found"
exit 0
