#!/usr/bin/env bash
# Cursor command hook: JSON in, JSON decision out.
if script_dir="$(dirname -- "${BASH_SOURCE[0]}")" &&
    guard_dir="$(cd -- "$script_dir" && pwd)"; then
  output="$(python3 "$guard_dir/credential_guard.py")"
  status=$?
  # The engine emits one canonical allow object, with no variable fields.
  if [ "$status" -eq 0 ] && [ "$output" = '{"permission": "allow"}' ]; then
    printf '%s\n' "$output"
    exit 0
  fi
  if [ "$status" -eq 2 ] && python3 -S -c '
import json
import sys

try:
    decision = json.load(sys.stdin)
except ValueError:
    raise SystemExit(1)
valid = (
    isinstance(decision, dict)
    and set(decision) == {"permission", "user_message", "agent_message"}
    and decision["permission"] == "deny"
    and isinstance(decision["user_message"], str)
    and isinstance(decision["agent_message"], str)
)
if not valid:
    raise SystemExit(1)
print(json.dumps(decision))
' <<< "$output"; then
    exit 2
  fi
fi
# Cursor fails open on unexpected hook exits unless failClosed is configured.
# Normalize engine/interpreter failures to its explicit denial contract.
printf '%s\n' '{"permission":"deny","user_message":"Blocked: credential guard could not check this action.","agent_message":"Credential guard failed closed. Ask the operator to inspect the hook installation."}'
exit 2
