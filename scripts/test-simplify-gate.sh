#!/usr/bin/env bash
# Table test for .claude/hooks/simplify-gate.sh: feeds it SubagentStop JSON and checks pass (exit 0)
# or block (exit 2, message on stderr). Usage: scripts/test-simplify-gate.sh
set -euo pipefail
cd "$(dirname "$0")/.."
hook=$PWD/.claude/hooks/simplify-gate.sh
if ! [ -s "$hook" ] || ! [ -x "$hook" ]; then
  echo "FAIL  $hook is missing, empty or not executable" >&2
  exit 1
fi
pass=0 fail=0
# check EXPECT LABEL INPUT
check() {
  local want=$1 rc got err
  err=$(printf '%s' "$3" | "$hook" 2>&1 >/dev/null) && rc=0 || rc=$?
  case $rc in 0) got=pass ;; 2) got=block ;; *) got="exit-$rc" ;; esac
  [ "$got" = block ] && [ -z "$err" ] && got="block-without-message"
  if [ "$got" = "$want" ]; then
    pass=$((pass + 1)); printf 'ok    %-5s %s\n' "$want" "$2"
  else
    fail=$((fail + 1)); printf 'FAIL  %-5s %s   (got %s)\n' "$want" "$2" "$got"
  fi
  return 0
}
# t EXPECT AGENT_TYPE REPORT [STOP_HOOK_ACTIVE]
t() {
  check "$1" "[$2${4:+ active=$4}] ${3//$'\n'/'\n'}" \
    "$(jq -n --arg a "$2" --arg m "$3" --argjson s "${4:-false}" \
      '{hook_event_name:"SubagentStop",agent_id:"x",agent_type:$a,last_assistant_message:$m,stop_hook_active:$s}')"
}

# Other agents are not gated.
t pass  scout    'Found it in src/lib.rs.'
t pass  reviewer 'No findings.'
t pass  runner   'All tests passed.'
t pass  general-purpose 'Done.'
# implementer and senior without the section are blocked.
t block implementer 'Changed foo.rs. Tests pass.'
t block senior      'Fixed the race in store. Tests pass.'
t block implementer 'I did a simplify pass.'
t block implementer 'Notes: Simplify: inline, not at the start of a line'
t block implementer 'simplify: lower case'
t block implementer '- Simplify: after a dash'
t block implementer ''
# With the section, in a few spellings.
t pass  implementer 'Changed foo.rs.
Simplify: removed a duplicated check.'
t pass  senior      'Done.
## Simplify: nothing found'
t pass  implementer 'Done.
**Simplify:** merged two helpers'
t pass  implementer 'Done.
  * Simplify: no code changed'
t pass  senior      'Simplify: no code changed'
# Already continuing because of a stop hook: let it stop (warning only).
t pass  implementer 'Still no section.' true
t pass  implementer 'Simplify: done' true
# Bad or partial input never traps an agent.
check pass 'empty input' ''
check pass 'not JSON' 'Simplify'
check pass 'no agent_type' '{"last_assistant_message":"x"}'
check pass 'implementer, no message' '{"agent_type":"implementer"}'
check pass 'implementer, message null' '{"agent_type":"implementer","last_assistant_message":null}'
check pass 'implementer, message a number' '{"agent_type":"implementer","last_assistant_message":3}'
# No jq on PATH: pass, even for a report that would be blocked.
bin=$(mktemp -d)
trap 'rm -rf "$bin"' EXIT
for p in bash cat grep env; do ln -s "$(command -v "$p")" "$bin/$p"; done
PATH=$bin check pass 'no jq on PATH' '{"agent_type":"implementer","last_assistant_message":"no section"}'

echo "simplify-gate: $pass passed, $fail failed"
((fail == 0))
