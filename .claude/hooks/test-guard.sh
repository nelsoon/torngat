#!/usr/bin/env bash
# PreToolUse (Edit|Write|MultiEdit) on .rs files: if the change removes tests or asserts, or adds
# #[ignore]/#[should_panic]/todo!/unimplemented!, ask the user instead of applying it silently.
set -euo pipefail
in=$(cat)
f=$(jq -r '.tool_input.file_path // empty' <<<"$in")
[[ "$f" == *.rs ]] || exit 0
tool=$(jq -r '.tool_name' <<<"$in")
case "$tool" in
  Edit)      old=$(jq -r '.tool_input.old_string' <<<"$in"); new=$(jq -r '.tool_input.new_string' <<<"$in") ;;
  MultiEdit) old=$(jq -r '[.tool_input.edits[].old_string]|join("\n")' <<<"$in"); new=$(jq -r '[.tool_input.edits[].new_string]|join("\n")' <<<"$in") ;;
  Write)     old=$([[ -f "$f" ]] && cat "$f" || true); new=$(jq -r '.tool_input.content' <<<"$in") ;;
  *) exit 0 ;;
esac
n() { grep -cE "$1" <<<"$2" || true; }
reasons=()
for p in '#\[(tokio::)?test' 'assert(_eq|_ne|_matches)?!' 'prop_assert'; do
  (( $(n "$p" "$new") < $(n "$p" "$old") )) && reasons+=("removes '$p'")
done
for p in '#\[ignore' '#\[should_panic' 'todo!\(' 'unimplemented!\('; do
  (( $(n "$p" "$new") > $(n "$p" "$old") )) && reasons+=("adds '$p'")
done
[[ "$f" == */store/tests/sim.rs ]] && ! grep -q '(0\.\.8)' <<<"$new" && grep -q '(0\.\.8)' <<<"$old" && reasons+=("changes the default sim seeds")
(( ${#reasons[@]} == 0 )) && exit 0
msg="Possible test weakening in $f: ${reasons[*]}. CLAUDE.md forbids weakening tests; approve only if intended."
jq -n --arg m "$msg" '{hookSpecificOutput:{hookEventName:"PreToolUse",permissionDecision:"ask",permissionDecisionReason:$m}}'
