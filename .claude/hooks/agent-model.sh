#!/usr/bin/env bash
# PreToolUse (Agent|Task): the session's model orchestrates, subagents run on a lower one.
# Allowed: an agent defined in .claude/agents/ (its model is fixed there; `architect` is on fable,
# for design only), or another agent type with an explicit lower model. Refused: `model: fable`
# passed on the call, and a fork (it runs on the session's model). See "Model routing" in
# CLAUDE.md.
set -euo pipefail
in=$(cat)
type=$(jq -r '.tool_input.subagent_type // "general-purpose"' <<<"$in")
model=$(jq -r '.tool_input.model // empty' <<<"$in")
dir=${CLAUDE_PROJECT_DIR:-$(cd "$(dirname "$0")/../.." && pwd)}/.claude/agents
deny() {
  echo "agent-model: $1 Use one of: $(cd "$dir" && ls ./*.md | sed 's|^\./||; s|\.md$||' | paste -sd' '), or pass model sonnet, haiku or opus." >&2
  exit 2
}
case "$model" in
  "" | sonnet | haiku | opus) ;;
  *) deny "model '$model' is not allowed for a subagent." ;;
esac
[ "$type" != fork ] || deny "a fork runs on the session's model."
# The project's own agents; built-in ones that only fetch a page or answer about the tool.
if [[ "$type" =~ ^[a-z0-9-]+$ ]] && [ -f "$dir/$type.md" ]; then exit 0; fi
case "$type" in web-fetch | claude-code-guide | statusline-setup) exit 0 ;; esac
[ -n "$model" ] || deny "agent type '$type' without a model would run on the session's model."
