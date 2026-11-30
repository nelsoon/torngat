#!/usr/bin/env bash
# PreToolUse (Bash): a best-effort guard, on top of the permission rules, against the git pushes
# only the owner makes. `git push` is allowed without a prompt (settings.json) and its prefix deny
# rules miss most spellings of a force push. This hook splits the command line like a shell would
# (quotes, `&&`, `;`, `|`, subshells, `$(…)`, backticks, here-documents, `cd`), finds every git
# command in it and refuses:
#   a push that forces (--force*, -f, a cluster with f, `+refspec`); deletes or prunes (--delete,
#   -d, `:dst`, --prune, --mirror, --all); pushes tags (--tags, --follow-tags, `tag x`,
#   refs/tags/…, a local tag name); goes anywhere but the remote `origin`; targets main or master
#   (also HEAD or no refspec on main); or that it cannot parse with confidence (expansions, -c,
#   GIT_DIR, aliases, git behind another command, a quoted string or here-document mentioning git
#   push, config that moves the destination, a line that also changes git state);
#   any git command with --output or --no-index, or a write redirection onto the harness files
#   (these could overwrite this hook, settings.json or its test).
# It does not see a push whose words are built from variables or run by another program or by
# allowed build and test commands. Exit 2 refuses with the reason on stderr. Lines over 8 KB that
# mention git or push are refused unparsed. Tested by scripts/test-push-guard.sh.
set -uo pipefail
export LC_ALL=C
MAX=8192

refuse() {
  echo "push-guard: refused $1" >&2
  exit 2
}
deny() {
  refuse "a git push: $1. Force pushes, deletions, tag and mirror pushes, pushes to main or master \
or to another remote, and pushes this hook cannot parse are for the owner, who does them themself. \
Push the PR branch on its own line with a plain refspec, e.g. git push -u origin <branch>."
}
deny_write() {
  refuse "a git command: $1. It could overwrite the harness files (this hook, settings.json, its \
test) or read files outside the repository. Write git output with your file tools instead, or ask \
the owner."
}

in=$(cat) || refuse "the hook input: it could not be read"
[ -n "$in" ] || refuse "the hook input: it is empty"
tool=$(jq -r '.tool_name // empty' <<<"$in" 2>/dev/null) || refuse "the hook input: it is not JSON"
[ -z "$tool" ] || [ "$tool" = Bash ] || exit 0
ctype=$(jq -r '.tool_input.command | type' <<<"$in" 2>/dev/null) || refuse "the hook input: it is not JSON"
[ "$ctype" = string ] || refuse "the hook input: tool_input.command is missing or not a string"
cmd=$(jq -r '.tool_input.command' <<<"$in") || refuse "the hook input: the command could not be read"
cwd=$(jq -r '.cwd // empty' <<<"$in") || refuse "the hook input: the working directory could not be read"
[ -n "$cwd" ] || cwd=${CLAUDE_PROJECT_DIR:-$PWD}

# Quotes and backslashes removed: `pu''sh` and `\git` still count.
norm=${cmd//[\'\"\\]/}
case "$norm" in *git* | *push*) ;; *) exit 0 ;; esac
((${#cmd} <= MAX)) || refuse "a command of ${#cmd} bytes that mentions git or push: the hook parses at most $MAX bytes. Split it, or put long text in a file"
line_has_push=0
[[ $norm == *push* ]] && line_has_push=1

# Per-directory caches, so each repository's config, branch and tags are read once.
declare -A CFG=() CFGOK=() BRANCH=() TAGS=() KV=()

main() {
  local US=$'\x1f'
  [[ $cmd != *"$US"* ]] || deny "the command contains a control character the hook does not parse"
  # Tokenizer state: current command's words, current word, whether a word has started, whether
  # the next word is a redirection target (dropped), and a stack for ( ), $( ), backticks.
  words=() cur="" have=0 redir=0 redir_write=0
  stype=() sdir=() scur=() shave=() sredir=() swn=() wstack=()
  heredocs=()
  dir=$cwd risky_env=0 saw_push=0 saw_mut=0
  local n=${#cmd} i=0 c nx rest part j

  while ((i < n)); do
    c=${cmd:i:1}
    case "$c" in
      ' ' | $'\t') add_word; i=$((i + 1)) ;;
      $'\n') end_cmd; i=$((i + 1)); read_heredocs ;;
      '#')
        if ((have)); then cur+=$c; i=$((i + 1)); else
          rest=${cmd:i}; part=${rest%%$'\n'*}; i=$((i + ${#part}))
        fi ;;
      '\')
        nx=${cmd:i+1:1}
        [ "$nx" = $'\n' ] || { cur+=$nx; have=1; }
        i=$((i + 2)) ;;
      "'")
        rest=${cmd:i+1}
        [[ $rest == *"'"* ]] || deny "unterminated single quote"
        part=${rest%%"'"*}; cur+=$part; have=1; i=$((i + ${#part} + 2)) ;;
      '"') i=$((i + 1)); read_dq ;;
      '$')
        nx=${cmd:i+1:1}
        case "$nx" in
          '(') open_scope S; i=$((i + 2)) ;;
          "'") # $'…' (ANSI-C quoting): keep it, flagged as an expansion.
            j=$((i + 2))
            while ((j < n)) && [ "${cmd:j:1}" != "'" ]; do
              [ "${cmd:j:1}" = '\' ] && j=$((j + 1))
              j=$((j + 1))
            done
            ((j < n)) || deny "unterminated \$'…' quote"
            cur+='$'${cmd:i+2:j-i-2}; have=1; i=$((j + 1)) ;;
          *) cur+='$'; have=1; i=$((i + 1)) ;;
        esac ;;
      '`')
        if ((${#stype[@]})) && [ "${stype[${#stype[@]}-1]}" = B ]; then close_scope; else open_scope B; fi
        i=$((i + 1)) ;;
      '(') end_cmd; open_scope P; i=$((i + 1)) ;;
      ')') close_scope; i=$((i + 1)) ;;
      ';' | '|') end_cmd; i=$((i + 1)) ;;
      '&')
        if [ "${cmd:i+1:1}" = '>' ]; then redirect; else end_cmd; i=$((i + 1)); fi ;;
      '<' | '>') redirect ;;
      *) cur+=$c; have=1; i=$((i + 1)) ;;
    esac
  done
  end_cmd
  ((${#heredocs[@]} == 0)) || read_heredocs
  ((${#stype[@]} == 0)) || deny "unbalanced parentheses or backticks"
  # Config, HEAD and tags are read before the line runs, so a line may not change them and push.
  ((saw_push && saw_mut)) && deny "the line also changes git state (checkout, switch, config, branch, tag, remote, reset, …) or runs git through another program; run the push on its own line"
  return 0
}

# Double-quoted text: backslash escapes only $ ` " \ and newline; $ and ` stay in the word, so
# the word counts as an expansion.
read_dq() {
  local ch nx
  while ((i < n)); do
    ch=${cmd:i:1}
    case "$ch" in
      '"') have=1; i=$((i + 1)); return 0 ;;
      '\')
        nx=${cmd:i+1:1}
        case "$nx" in
          '$' | '`' | '"' | '\') cur+=$nx ;;
          $'\n') ;;
          *) cur+='\'$nx ;;
        esac
        i=$((i + 2)) ;;
      *) cur+=$ch; i=$((i + 1)) ;;
    esac
  done
  deny "unterminated double quote"
}

# A redirection: `2>&1`, `>file`, `&>f`, `<<EOF`, `<(…)`. The target word is dropped (and checked).
redirect() {
  if ((have)) && [[ $cur =~ ^[0-9]+$ ]]; then cur="" have=0; else add_word; fi
  local j=$i op d strip=0 ch
  while ((j < n)) && ((j - i < 3)) && [[ ${cmd:j:1} == [\<\>\&\|] ]]; do j=$((j + 1)); done
  op=${cmd:i:j-i}; i=$j
  if [[ $op == '<<'* && $op != '<<<'* ]]; then
    [ "${cmd:i:1}" = - ] && { strip=1; i=$((i + 1)); }
    while [[ ${cmd:i:1} == [\ $'\t'] ]]; do i=$((i + 1)); done
    d=""
    while ((i < n)); do
      ch=${cmd:i:1}
      case "$ch" in
        ' ' | $'\t' | $'\n' | ';' | '|' | '&' | '<' | '>' | '(' | ')') break ;;
        "'" | '"' | '\') ;;
        *) d+=$ch ;;
      esac
      i=$((i + 1))
    done
    [ -n "$d" ] || deny "a here-document without a delimiter"
    heredocs+=("$strip$US$d")
    return 0
  fi
  if [ "${cmd:i:1}" = '(' ] && [[ $op == '<' || $op == '>' ]]; then
    open_scope S; i=$((i + 1)); return 0
  fi
  redir=1 redir_write=0
  [[ $op == *'>'* ]] && redir_write=1
}

# After a newline: skip the bodies of pending here-documents, but refuse one that mentions a
# push next to git or an expansion (it may be fed to a shell).
read_heredocs() {
  local h strip d body rest line l
  for h in "${heredocs[@]}"; do
    strip=${h%%"$US"*}; d=${h#*"$US"}; body=""
    while ((i < n)); do
      rest=${cmd:i}; line=${rest%%$'\n'*}; i=$((i + ${#line} + 1))
      l=$line
      ((strip)) && l=${l#"${l%%[!$'\t']*}"}
      [ "$l" = "$d" ] && break
      body+=$line$'\n'
    done
    check_text "$body" "a here-document"
  done
  heredocs=()
}

check_text() {
  local t=${1//[\'\"\\]/}
  if [[ $t == *git* && ($t == *--out* || $t == *--no-index*) ]]; then
    deny_write "$2 holds a git command with --output or --no-index, and the hook cannot tell whether it runs"
  fi
  [[ $t == *push* ]] || return 0
  if [[ $t == *git* || $t == *'$'* || $t == *'`'* ]]; then
    deny "$2 mentions git push or puts an expansion next to the word push, and the hook cannot tell whether it runs"
  fi
  return 0
}

# A write redirection onto the harness: this hook, settings, CI, CLAUDE.md, the hook's test.
check_target() {
  local t=${1//[\'\"\\]/}
  [[ $t =~ ^[0-9]*-?$ ]] && return 0 # `>&2`, `>&-`: a file descriptor, not a file
  case "$t" in
    *.claude* | *.github* | *CLAUDE.md* | *test-push-guard* | *'$'* | *'`'*)
      deny_write "a write redirection onto the harness files or onto an expanded path" ;;
  esac
  return 0
}

add_word() {
  if ((have)); then
    [[ $cur == *[[:space:]\;\|\&\(\)\<\>]* ]] && check_text "$cur" "a quoted string"
    if ((redir)); then
      ((redir_write)) && check_target "$cur"
      redir=0 redir_write=0
    else words+=("$cur"); fi
  fi
  cur="" have=0
}

end_cmd() {
  add_word
  ((${#words[@]})) && handle_cmd "${words[@]}"
  words=() redir=0 redir_write=0
}

# S: $( ) or <( ) inside a word, B: backticks, P: a subshell. Each keeps its own `cd`.
open_scope() {
  stype+=("$1") sdir+=("$dir")
  if [ "$1" = P ]; then
    scur+=("") shave+=(0) sredir+=(0) swn+=(0)
  else
    scur+=("$cur") shave+=("$have") sredir+=("$redir") swn+=("${#words[@]}")
    wstack+=("${words[@]}")
    words=() cur="" have=0 redir=0
  fi
}

close_scope() {
  end_cmd
  local k=${#stype[@]} t m total
  ((k)) || deny "unbalanced ')' or backtick"
  k=$((k - 1)); t=${stype[k]}; dir=${sdir[k]}
  if [ "$t" != P ]; then
    m=${swn[k]}; total=${#wstack[@]}
    if ((m)); then words=("${wstack[@]:total-m}"); wstack=("${wstack[@]:0:total-m}"); else words=(); fi
    cur=${scur[k]}'$' have=1 redir=${sredir[k]}
  fi
  unset 'stype[k]' 'sdir[k]' 'scur[k]' 'shave[k]' 'sredir[k]' 'swn[k]'
  stype=("${stype[@]}") sdir=("${sdir[@]}") scur=("${scur[@]}") shave=("${shave[@]}") sredir=("${sredir[@]}") swn=("${swn[@]}")
}

note_assign() {
  [[ $1 =~ ^(GIT_DIR|GIT_WORK_TREE|GIT_COMMON_DIR|GIT_NAMESPACE|GIT_EXEC_PATH|GIT_CONFIG[A-Z0-9_]*|HOME|XDG_CONFIG_HOME)= ]] && risky_env=1
  return 0
}

# resolve BASE PATH -> $res (UNKNOWN when it depends on the shell's expansion).
resolve() {
  local b=$1 p=$2
  if [ "$b" = UNKNOWN ] || [ -z "$p" ] || [[ $p == *[\$\`\*\?\[\{]* ]]; then res=UNKNOWN; return 0; fi
  case "$p" in
    '~') p=$HOME ;;
    '~/'*) p=$HOME/${p#'~/'} ;;
    '~'*) res=UNKNOWN; return 0 ;;
  esac
  if [[ $p == /* ]]; then res=$p; else res=$b/$p; fi
}

do_cd() {
  while (($#)) && [[ $1 == -[LPe@] ]]; do shift; done
  if (($# == 0)); then res=$HOME; elif [ "$1" = - ]; then res=UNKNOWN; else resolve "$dir" "$1"; fi
  dir=$res
}

# --output (and its abbreviations) writes a file; --no-index reads files outside the repository.
check_git_args() {
  local v name
  for v in "$@"; do
    [[ $v == --* ]] || continue
    name=${v%%=*}
    case "$name" in
      --o | --ou | --out | --outp | --outpu | --output) deny_write "--output writes git's output to a file" ;;
      --no-i | --no-in | --no-ind | --no-inde | --no-index) deny_write "--no-index reads files outside the repository" ;;
    esac
    [[ $name == *[\$\`\*\?\[]* ]] && deny_write "an option name is built by an expansion or a pattern"
  done
  return 0
}

handle_cmd() {
  local -a w=("$@")
  local k=0 nw=$# x c0 j seen=0
  for x in "${w[@]}"; do note_assign "$x"; done
  while ((k < nw)); do
    case "${w[k]}" in
      '{' | '}' | '!' | if | then | else | elif | do | while | until | fi | done | time) k=$((k + 1)) ;;
      *) if [[ ${w[k]} =~ ^[A-Za-z_][A-Za-z0-9_]*= ]]; then k=$((k + 1)); else break; fi ;;
    esac
  done
  ((k < nw)) || return 0
  c0=${w[k]}
  case "$c0" in
    cd | pushd) do_cd "${w[@]:k+1}"; return 0 ;;
    popd) dir=UNKNOWN; return 0 ;;
  esac
  case "${c0##*/}" in
    git) git_cmd "${w[@]:k+1}"; return 0 ;;
    git-push | git-send-pack | git-http-push) deny "a git push program is run directly" ;;
  esac
  # git, or a name that may expand to it, run through another program (env, sudo, xargs, …).
  for ((j = k; j < nw; j++)); do
    if [ "${w[j]##*/}" = git ] || { ((j > k)) && [[ ${w[j]} == *[\$\`\*\?\[]* ]]; }; then seen=1; fi
    if ((seen)); then
      [ "${w[j]##*/}" = git ] && saw_mut=1
      [[ ${w[j]} == *push* ]] && deny "git is run through another program, so the hook cannot check the push"
    fi
  done
  ((seen)) && check_git_args "${w[@]:k+1}"
  # The command name itself is an expansion or a pattern (`$G push`, `gi? push`).
  if [[ $c0 == *[\$\`\*\?\[]* ]]; then
    ((line_has_push)) && deny "the command name is an expansion or a pattern and the line mentions push"
    check_git_args "${w[@]:k+1}"
  fi
  return 0
}

# load_cfg DIR: the config keys that matter, read once per directory.
load_cfg() {
  local d=$1
  [[ -n ${CFGOK[$d]+x} ]] && return 0
  if git -C "$d" rev-parse --git-dir >/dev/null 2>&1; then CFGOK[$d]=1; else CFGOK[$d]=0; fi
  CFG[$d]=$(git -C "$d" config --get-regexp \
    '^(alias\..*|push\.default|push\.followtags|remote\.pushdefault|remote\..*\.(push|pushurl|mirror)|url\..*\.pushinsteadof|branch\..*\.(pushremote|remote))$' \
    2>/dev/null) || CFG[$d]=""
  # One "key value" per line; also kept as a map (last value wins, as in git).
  local line v
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    if [[ $line == *' '* ]]; then v=${line#* }; else v=""; fi
    KV[$d$US${line%% *}]=$v
  done <<<"${CFG[$d]}"
  CFG[$d]=$'\n'${CFG[$d]}$'\n'
}

# cfg_get DIR KEY -> $val; returns 1 when unset.
cfg_get() {
  [[ -n ${KV[$1$US$2]+x} ]] || { val=""; return 1; }
  val=${KV[$1$US$2]}
}

# cfg_any DIR SECTION KEY: some SECTION.<any subsection>.KEY is set (section and key lowercase).
cfg_any() {
  local nl=$'\n'
  local re="${nl}$2\.[^${nl}]*\.$3[ ${nl}]"
  [[ ${CFG[$1]} =~ $re ]]
}

git_cmd() {
  local -a a=("$@")
  local na=$# k=0 gdir=$dir ncfg=0 repoctx=0 undet=0 sub="" v ad
  check_git_args "$@"
  while ((k < na)); do
    case "${a[k]}" in
      -C) ((k + 1 < na)) || { undet=1; break; }; resolve "$gdir" "${a[k+1]}"; gdir=$res; k=$((k + 2)) ;;
      -c)
        ((k + 1 < na)) || { undet=1; break; }
        v=${a[k+1]}; [[ ${v,,} == alias.* ]] && deny "it defines a git alias with -c"
        ncfg=$((ncfg + 1)); k=$((k + 2)) ;;
      --config-env=*) ncfg=$((ncfg + 1)); k=$((k + 1)) ;;
      --config-env) ncfg=$((ncfg + 1)); k=$((k + 2)) ;;
      --git-dir=* | --work-tree=* | --namespace=*) repoctx=1; k=$((k + 1)) ;;
      --git-dir | --work-tree | --namespace) repoctx=1; k=$((k + 2)) ;;
      --no-pager | -P | -p | --paginate | --no-replace-objects | --literal-pathspecs | --glob-pathspecs | \
        --noglob-pathspecs | --icase-pathspecs | --no-optional-locks | --no-lazy-fetch | --no-advice | --bare) k=$((k + 1)) ;;
      -*) undet=1; break ;;
      *) sub=${a[k]}; break ;;
    esac
  done
  # A subcommand built by an expansion or a pattern (`git pu?h`, `git pu$X`) may be push even
  # when the word push is not in the line.
  [[ $sub == *[\$\`\*\?\[]* ]] && deny "the hook cannot tell which git subcommand runs (an expansion or a pattern)"
  if ((undet)); then
    ((line_has_push)) && deny "the hook cannot tell which git subcommand runs (an unknown option before it)"
    for v in "${a[@]:k}"; do
      [[ $v == *[\$\`\*\?\[]* ]] && deny "the hook cannot tell which git subcommand runs (an unknown option and an expansion or a pattern)"
    done
    saw_mut=1
    return 0
  fi
  [ -n "$sub" ] || return 0
  case "$sub" in
    push) saw_push=1; check_push "$gdir" "$ncfg" "$repoctx" "${a[@]:k+1}"; return 0 ;;
    send-pack | http-push) deny "a low-level push command is run" ;;
    subtree) for v in "${a[@]:k+1}"; do [ "$v" = push ] && deny "git subtree push is not checked"; done; return 0 ;;
    checkout | switch | config | branch | symbolic-ref | remote | reset | update-ref | worktree | tag | init | clone)
      saw_mut=1; return 0 ;;
  esac
  # An alias (from the repository's or the user's config) that runs push or changes state.
  if [[ $sub =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
    ad=$gdir
    [ "$ad" = UNKNOWN ] && ad=$cwd
    load_cfg "$ad"
    if cfg_get "$ad" "alias.${sub,,}"; then
      [[ ${val,,} == *push* ]] && deny "a git alias runs push; spell out git push"
      saw_mut=1
    fi
  fi
  return 0
}

is_main() {
  local d=${1,,}
  [[ $d == main || $d == master || $d == */main || $d == */master ]]
}

check_dst() {
  local d=${1,,}
  d=${d#refs/heads/}
  [[ $d == refs/tags/* ]] && deny "it pushes a tag"
  [[ $d == refs/* ]] && deny "the destination is not a branch"
  [[ $d == head || $d == @ ]] && deny "the destination is the remote HEAD"
  is_main "$d" && deny "the destination is main or master"
  return 0
}

current_branch() {
  if [[ -z ${BRANCH[$1]+x} ]]; then
    BRANCH[$1]=$(git -C "$1" symbolic-ref --short -q HEAD 2>/dev/null) || BRANCH[$1]=""
  fi
  br=${BRANCH[$1]}
  [ -n "$br" ] || deny "the hook cannot tell the current branch (detached HEAD or not a repository)"
}

is_tag() {
  if [[ -z ${TAGS[$1]+x} ]]; then
    TAGS[$1]=$'\n'$(git -C "$1" for-each-ref --format='%(refname:short)' refs/tags 2>/dev/null)$'\n' || TAGS[$1]=$'\n'
  fi
  [[ ${TAGS[$1]} == *$'\n'"$2"$'\n'* ]]
}

check_push() {
  local gdir=$1 ncfg=$2 repoctx=$3
  shift 3
  local -a pos=()
  local endopts=0 x k L val=""
  ((saw_mut == 0)) || deny "the line also changes git state or runs git through another program; run the push on its own line"
  ((ncfg == 0)) || deny "git -c on a push can change where it goes"
  ((repoctx == 0)) || deny "--git-dir, --work-tree or --namespace hides which repository pushes"
  ((risky_env == 0)) || deny "the line sets GIT_DIR, GIT_CONFIG*, HOME or a similar variable that changes git's config or repository"
  while (($#)); do
    x=$1; shift
    if ((endopts)); then pos+=("$x"); continue; fi
    case "$x" in
      --) endopts=1 ;;
      --force* | --no-force*) deny "it forces (a --force option)" ;;
      --delete) deny "it deletes remote refs (--delete)" ;;
      --mirror) deny "it mirrors (--mirror)" ;;
      --prune) deny "it prunes remote branches (--prune)" ;;
      --all | --branches) deny "it pushes every branch (--all or --branches)" ;;
      --tags | --follow-tags) deny "it pushes tags (--tags or --follow-tags)" ;;
      --receive-pack* | --exec*) deny "it runs a custom receive-pack (--receive-pack or --exec)" ;;
      --repo | --repo=*) deny "--repo names the remote; only origin, as an argument, is allowed" ;;
      --dry-run | --porcelain | --quiet | --verbose | --progress | --atomic | --no-atomic | --no-verify | --verify | \
        --set-upstream | --thin | --no-thin | --ipv4 | --ipv6 | --signed | --no-signed | --signed=* | --no-follow-tags | \
        --no-recurse-submodules | --recurse-submodules=check | --recurse-submodules=no | --push-option=*) ;;
      --push-option) (($#)) && shift ;;
      --*) deny "it has a long option the hook does not know" ;;
      -) deny "it has an argument '-' the hook does not know" ;;
      -*)
        for ((k = 1; k < ${#x}; k++)); do
          L=${x:k:1}
          case "$L" in
            n | q | v | u | 4 | 6) ;;
            f) deny "it forces (-f in a short-option cluster)" ;;
            d) deny "it deletes remote refs (-d in a short-option cluster)" ;;
            o) ((k + 1 < ${#x})) || { (($#)) && shift; }; break ;;
            *) deny "it has a short option the hook does not know" ;;
          esac
        done ;;
      *) pos+=("$x") ;;
    esac
  done
  for x in "${pos[@]}"; do
    [ -n "$x" ] || deny "an empty argument"
    [[ $x == *[[:space:]\$\`\*\?\[\]\{\}\!]* ]] && deny "an argument has an expansion, a pattern or a space"
    [[ $x == ^* ]] && deny "a negative refspec"
  done
  [ "$gdir" != UNKNOWN ] || deny "the hook cannot tell which repository pushes (cd or -C to an expanded path)"
  load_cfg "$gdir"
  ((${CFGOK[$gdir]})) || deny "the directory it pushes from is not a git repository"
  if cfg_get "$gdir" push.default; then
    case "${val,,}" in simple | current) ;; *) deny "push.default is set to a mode where the destination depends on config" ;; esac
  fi
  cfg_get "$gdir" push.followtags && deny "push.followTags is set, so the push also sends tags"
  cfg_any "$gdir" remote push && deny "remote.*.push is configured, so the destination depends on config"
  cfg_any "$gdir" remote pushurl && deny "remote.*.pushurl is configured, so the push may go elsewhere"
  cfg_any "$gdir" remote mirror && deny "remote.*.mirror is configured"
  cfg_any "$gdir" url pushinsteadof && deny "url.*.pushInsteadOf is configured, so the push may go elsewhere"
  local br="" r src dst rem
  if ((${#pos[@]})); then
    [ "${pos[0]}" = origin ] || deny "the repository argument is not origin (a URL, a path, another remote or a refspec in its place)"
  else
    # No repository: git takes branch.<b>.pushRemote, remote.pushDefault, branch.<b>.remote, origin.
    current_branch "$gdir"
    rem=origin
    if cfg_get "$gdir" "branch.$br.pushremote"; then rem=$val
    elif cfg_get "$gdir" remote.pushdefault; then rem=$val
    elif cfg_get "$gdir" "branch.$br.remote"; then rem=$val; fi
    [ "$rem" = origin ] || deny "with no repository argument it would push to a remote other than origin"
  fi
  if ((${#pos[@]} <= 1)); then
    current_branch "$gdir"
    is_main "$br" && deny "it has no refspec and the current branch is main or master"
    return 0
  fi
  for ((k = 1; k < ${#pos[@]}; k++)); do
    r=${pos[k]}
    [ "$r" = tag ] && deny "it pushes a tag (tag <name>)"
    [[ $r == +* ]] && deny "it forces (a +refspec)"
    [[ $r == :* ]] && deny "it deletes a remote ref or pushes matching branches (a :refspec)"
    if [[ $r == *:* ]]; then
      src=${r%%:*} dst=${r#*:}
      [[ -n $dst && $dst != *:* ]] || deny "it has a refspec the hook cannot parse"
      [[ ${src,,} == refs/tags/* ]] && deny "it pushes a tag"
    else
      src=$r
      case "${src,,}" in
        head | @) current_branch "$gdir"; dst=$br ;;
        refs/heads/*) dst=$src ;;
        refs/*) deny "it pushes a ref that is not a branch" ;;
        *) is_tag "$gdir" "$src" && deny "it pushes a local tag"; dst=$src ;;
      esac
    fi
    check_dst "$dst"
  done
  return 0
}

(main)
rc=$?
case $rc in
  0 | 2) exit "$rc" ;;
  *) echo "push-guard: internal error (status $rc); refusing the command to be safe." >&2; exit 2 ;;
esac
