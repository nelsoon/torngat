#!/usr/bin/env bash
# SubagentStop (implementer|senior): the agent that wrote a change does a simplify pass and says so
# in its report (CLAUDE.md, "Model routing"). If the final report has no line starting with
# `Simplify:` (after optional spaces, `#` or `*`), exit 2 keeps the agent running and sends it the
# message below. It checks that the section exists, not that the pass was done well: the
# orchestrator still reads it.
# When stop_hook_active is true the agent is already continuing because of a stop hook, and a
# stateless hook cannot tell how many times it blocked; so it lets the agent stop, with a warning,
# instead of risking a loop. Bad input or no jq: exit 0, so this gate never traps an agent (unlike
# push-guard.sh, which fails closed). Tested by scripts/test-simplify-gate.sh.
set -uo pipefail
in=$(cat) || exit 0
command -v jq >/dev/null 2>&1 || exit 0
type=$(jq -r '.agent_type // empty' <<<"$in" 2>/dev/null) || exit 0
case "$type" in implementer | senior) ;; *) exit 0 ;; esac
# The final report; no string there means input this hook does not understand.
[[ $(jq -r '.last_assistant_message | type' <<<"$in" 2>/dev/null) == string ]] || exit 0
msg=$(jq -r '.last_assistant_message' <<<"$in" 2>/dev/null) || exit 0
grep -qE '^[[:space:]#*]*Simplify:' <<<"$msg" && exit 0
if [[ $(jq -r '.stop_hook_active // false' <<<"$in" 2>/dev/null) == true ]]; then
  echo "simplify-gate: warning: the $type report still has no Simplify: section; letting it stop to avoid a loop." >&2
  exit 0
fi
echo "simplify-gate: your report has no Simplify: section. Do the simplify pass on the code you" \
  "changed (reuse of what exists, simpler forms, dead code, wasted work) without changing behaviour" \
  "or weakening a test, re-run the tests, and add a 'Simplify:' section to the report saying what" \
  "changed or that nothing was found ('Simplify: no code changed' for a task without code)." >&2
exit 2
