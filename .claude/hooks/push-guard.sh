#!/usr/bin/env bash
# PreToolUse (Bash): refuses the git pushes that only the owner makes. `git push` is allowed
# without a prompt (settings.json) and its prefix deny rules miss most spellings of a force push,
# so this hook is the local guard against a force push, a deletion, a tag or mirror push, or a
# push to main.
# It splits the command line like a shell would (quotes, `&&`, `;`, `|`, subshells, `$(…)`,
# backticks, here-documents, `cd`), finds every git push in it and refuses one that:
#   forces (--force*, -f, a short-flag cluster with f, a `+refspec`); deletes or prunes
#   (--delete, -d, `:dst`, --prune, --mirror, --all); pushes tags (--tags, --follow-tags,
#   `tag x`, refs/tags/…, a local tag name); targets main or master (or HEAD on main, or no
#   refspec on main); or that it cannot parse with confidence (expansions, -c, GIT_DIR, aliases,
#   git hidden behind another command, a quoted string or here-document mentioning git push).
# Exit 2 refuses and sends the reason back to the agent. Tested by scripts/test-push-guard.sh.
set -uo pipefail
export LC_ALL=C

deny() {
  echo "push-guard: refused a git push: $1. Force pushes, deletions, tag and mirror pushes," \
    "pushes to main or master, and pushes this hook cannot parse are for the owner, who does" \
    "them themself. Push the PR branch with a plain refspec, e.g. git push -u origin <branch>." >&2
  exit 2
}

in=$(cat) || deny "could not read the tool input"
cmd=$(jq -r '.tool_input.command // empty' <<<"$in") || deny "could not read the command from the tool input"
cwd=$(jq -r '.cwd // empty' <<<"$in") || deny "could not read the working directory from the tool input"
[ -n "$cwd" ] || cwd=${CLAUDE_PROJECT_DIR:-$PWD}

# Quotes and backslashes removed: `pu''sh` and `\git` still count.
norm=${cmd//[\'\"\\]/}
case "$norm" in *git* | *push*) ;; *) exit 0 ;; esac
line_has_push=0
[[ $norm == *push* ]] && line_has_push=1

main() {
  local US=$'\x1f'
  [[ $cmd != *"$US"* ]] || deny "the command contains a control character the hook does not parse"
  # Tokenizer state: current command's words, current word, whether a word has started, whether
  # the next word is a redirection target (dropped), and a stack for ( ), $( ), backticks.
  words=() cur="" have=0 redir=0
  stype=() sdir=() scur=() shave=() sredir=() swn=() wstack=()
  heredocs=()
  dir=$cwd risky_env=0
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

# A redirection: `2>&1`, `>file`, `&>f`, `<<EOF`, `<(…)`. The target word is dropped.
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
  redir=1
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
  [[ $t == *push* ]] || return 0
  if [[ $t == *git* || $t == *'$'* || $t == *'`'* ]]; then
    deny "$2 mentions git push or puts an expansion next to the word push, and the hook cannot tell whether it runs"
  fi
  return 0
}

add_word() {
  if ((have)); then
    [[ $cur == *[[:space:]\;\|\&\(\)\<\>]* ]] && check_text "$cur" "a quoted string"
    if ((redir)); then redir=0; else words+=("$cur"); fi
  fi
  cur="" have=0
}

end_cmd() {
  add_word
  ((${#words[@]})) && handle_cmd "${words[@]}"
  words=() redir=0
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
    git-push | git-send-pack | git-http-push) deny "'${c0##*/}' is run directly" ;;
  esac
  for ((j = k; j < nw; j++)); do
    [ "${w[j]##*/}" = git ] && seen=1
    ((seen)) && [[ ${w[j]} == *push* ]] && deny "git is run through '${c0##*/}', so the hook cannot check the push"
  done
  if [[ $c0 == *[\$\`]* ]] && ((line_has_push)); then
    deny "the command name is an expansion and the line mentions push"
  fi
  return 0
}

git_cmd() {
  local -a a=("$@")
  local na=$# k=0 gdir=$dir ncfg=0 repoctx=0 undet=0 sub="" v al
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
  if ((undet)) || [[ $sub == *[\$\`]* ]]; then
    ((line_has_push)) && deny "the hook cannot tell which git subcommand runs (unknown option or expansion)"
    return 0
  fi
  [ -n "$sub" ] || return 0
  case "$sub" in
    push) check_push "$gdir" "$ncfg" "$repoctx" "${a[@]:k+1}"; return 0 ;;
    send-pack | http-push) deny "'git $sub' is a low-level push" ;;
    subtree) for v in "${a[@]:k+1}"; do [ "$v" = push ] && deny "'git subtree push' is not checked"; done; return 0 ;;
  esac
  # An alias (from the repository's or the user's config) that runs push.
  if [[ $sub =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
    local ad=$gdir
    [ "$ad" = UNKNOWN ] && ad=$cwd
    al=$(git -C "$ad" config --get "alias.$sub" 2>/dev/null) || al=""
    [[ ${al,,} == *push* ]] && deny "git alias '$sub' runs push; spell out git push"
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
  [[ $d == refs/tags/* ]] && deny "it pushes a tag ($1)"
  [[ $d == refs/* ]] && deny "the destination $1 is not a branch"
  [[ $d == head || $d == @ ]] && deny "the destination is the remote HEAD"
  is_main "$d" && deny "the destination is main or master ($1)"
  return 0
}

current_branch() {
  br=$(git -C "$1" symbolic-ref --short -q HEAD 2>/dev/null) || br=""
  [ -n "$br" ] || deny "the hook cannot tell the current branch (detached HEAD or not a repository)"
}

check_push() {
  local gdir=$1 ncfg=$2 repoctx=$3
  shift 3
  local -a pos=()
  local endopts=0 x k L
  ((ncfg == 0)) || deny "git -c on a push can change where it goes"
  ((repoctx == 0)) || deny "--git-dir, --work-tree or --namespace hides which repository pushes"
  ((risky_env == 0)) || deny "the line sets GIT_DIR, GIT_CONFIG*, HOME or a similar variable that changes git's config or repository"
  while (($#)); do
    x=$1; shift
    if ((endopts)); then pos+=("$x"); continue; fi
    case "$x" in
      --) endopts=1 ;;
      --force* | --no-force*) deny "it forces ($x)" ;;
      --delete) deny "it deletes remote refs (--delete)" ;;
      --mirror) deny "it mirrors (--mirror)" ;;
      --prune) deny "it prunes remote branches (--prune)" ;;
      --all | --branches) deny "it pushes every branch ($x)" ;;
      --tags | --follow-tags) deny "it pushes tags ($x)" ;;
      --receive-pack* | --exec*) deny "it runs a custom receive-pack ($x)" ;;
      --dry-run | --porcelain | --quiet | --verbose | --progress | --atomic | --no-atomic | --no-verify | --verify | \
        --set-upstream | --thin | --no-thin | --ipv4 | --ipv6 | --signed | --no-signed | --signed=* | --no-follow-tags | \
        --no-recurse-submodules | --recurse-submodules=check | --recurse-submodules=no | --repo=* | --push-option=*) ;;
      --repo | --push-option) (($#)) && shift ;;
      --*) deny "the hook does not know the option $x" ;;
      -) deny "the hook does not know the argument '-'" ;;
      -*)
        for ((k = 1; k < ${#x}; k++)); do
          L=${x:k:1}
          case "$L" in
            n | q | v | u | 4 | 6) ;;
            f) deny "it forces ($x)" ;;
            d) deny "it deletes remote refs ($x)" ;;
            o) ((k + 1 < ${#x})) || { (($#)) && shift; }; break ;;
            *) deny "the hook does not know the option -$L" ;;
          esac
        done ;;
      *) pos+=("$x") ;;
    esac
  done
  for x in "${pos[@]}"; do
    [ -n "$x" ] || deny "an empty argument"
    [[ $x == *[[:space:]\$\`\*\?\[\]\{\}\!]* ]] && deny "an argument has an expansion, a pattern or a space"
    [[ $x == ^* ]] && deny "a negative refspec ($x)"
  done
  [ "$gdir" != UNKNOWN ] || deny "the hook cannot tell which repository pushes (cd or -C to an expanded path)"
  local pd rp mm br="" r src dst
  pd=$(git -C "$gdir" config --get push.default 2>/dev/null) || pd=""
  rp=$(git -C "$gdir" config --get-regexp '^remote\..*\.push$' 2>/dev/null) || rp=""
  mm=$(git -C "$gdir" config --get-regexp '^remote\..*\.mirror$' 2>/dev/null) || mm=""
  case "${pd,,}" in "" | simple | current) ;; *) deny "push.default is '$pd', so the destination depends on config" ;; esac
  [ -z "$rp" ] || deny "remote.*.push is configured, so the destination depends on config"
  [ -z "$mm" ] || deny "remote.*.mirror is configured"
  if ((${#pos[@]})); then
    r=${pos[0]}
    [[ $r == [+:]* ]] && deny "the repository argument '$r' looks like a refspec"
    case "${r,,}" in main | master | head | @) deny "the repository argument '$r' looks like a refspec" ;; esac
    if [[ $r == *:* ]]; then
      src=${r%%:*} dst=${r##*:}; src=${src,,} dst=${dst,,}; dst=${dst#refs/heads/}
      [[ $src == head || $src == @ || $dst == main || $dst == master ]] && deny "the repository argument looks like a refspec to main or from HEAD"
    fi
  fi
  if ((${#pos[@]} <= 1)); then
    current_branch "$gdir"
    is_main "$br" && deny "it has no refspec and the current branch is $br"
    return 0
  fi
  for ((k = 1; k < ${#pos[@]}; k++)); do
    r=${pos[k]}
    [ "$r" = tag ] && deny "it pushes a tag (tag ${pos[k+1]:-})"
    [[ $r == +* ]] && deny "it forces ($r)"
    [[ $r == :* ]] && deny "it deletes a remote ref or pushes matching branches ($r)"
    if [[ $r == *:* ]]; then
      src=${r%%:*} dst=${r#*:}
      [[ -n $dst && $dst != *:* ]] || deny "the hook cannot parse the refspec $r"
      [[ ${src,,} == refs/tags/* ]] && deny "it pushes a tag ($r)"
    else
      src=$r
      case "${src,,}" in
        head | @) current_branch "$gdir"; dst=$br ;;
        refs/heads/*) dst=$src ;;
        refs/*) deny "it pushes $src, which is not a branch" ;;
        *)
          git -C "$gdir" show-ref --verify -q "refs/tags/$src" 2>/dev/null && deny "$src is a tag"
          dst=$src ;;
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
