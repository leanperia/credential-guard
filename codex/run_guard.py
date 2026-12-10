#!/usr/bin/env python3
"""Adapt the shared credential guard to Codex's tool hook protocol."""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

PATCH_PATH = re.compile(r"^\*\*\* (?:Add File|Update File|Delete File|Move to): (.+)$", re.M)
SHELL_WORD = re.compile(r"""[^\s"';|&<>]+""")
ASSIGNMENT = re.compile(
    r"""(?:^|[\s:])(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*"""
    r"""("[^"\n]*"|'[^'\n]*'|[^\s'";]+)"""
)


def block(message: str) -> int:
    print(message, file=sys.stderr)
    return 2


def is_codex_auth(candidate: str, cwd: Path, store: Path) -> bool:
    try:
        path = Path(os.path.expandvars(candidate)).expanduser()
        return (cwd / path).resolve() == store
    except (OSError, RuntimeError, ValueError):
        return False


def pre_tool(event: dict, guard) -> int:
    tool = event["tool_name"]
    arguments = event["tool_input"]
    policy_input = {"tool_name": tool, "tool_input": arguments, "cwd": event.get("cwd")}

    command = arguments.get("command", "") if isinstance(arguments, dict) else ""
    if tool == "apply_patch":
        # Patch bodies contain prose and code. Screen the actual file headers.
        policy_input["tool_input"] = {
            "files": [{"file_path": path} for path in PATCH_PATH.findall(command)]
        }
    elif tool == "Bash":
        if not isinstance(command, str) or not command.strip():
            raise ValueError("Missing shell command")
        policy_input["command"] = command
        policy_input["tool_input"] = {key: value for key, value in arguments.items() if key != "command"}

    cwd = Path(event.get("cwd") or Path.cwd())
    store = (Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex") / "auth.json").resolve()
    candidates = guard._paths_from_payload(policy_input)
    if tool == "Bash":
        candidates.extend(guard._shell_tokens(command))
        candidates.extend(SHELL_WORD.findall(command))

    if any(is_codex_auth(path, cwd, store) for path in candidates):
        return block("Credential guard blocked access to the Codex sign-in store.")
    decision = guard.decide(policy_input)
    if decision.get("permission") != "allow":
        return block(decision.get("agent_message") or "Credential guard blocked this call.")
    return 0


def text_parts(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from text_parts(item)
    elif isinstance(value, list):
        for item in value:
            yield from text_parts(item)


def post_tool(event: dict, guard) -> int:
    output = "\n".join(text_parts(event["tool_response"]))
    for name, raw in ASSIGNMENT.findall(output):
        value = guard._clean_value(raw)
        if (
            guard._is_secret_key(name)
            and guard._looks_secret(value)
            and not value.startswith(("$", "<", "/", "~/"))
        ):
            return block("Credential guard withheld shell output containing a possible credential assignment.")

    values = {
        value
        for name, value in os.environ.items()
        if guard._is_secret_key(name) and guard._keep_value(value) and guard._looks_secret(value)
    }
    _, matches = guard._redact_text(output, values)
    if matches:
        return block("Credential guard withheld shell output containing a credential from the environment.")
    return 0


def main() -> int:
    try:
        import credential_guard as guard

        # Withholding output is a backstop; pre-tool path decisions stay strict.
        event = json.load(sys.stdin)
        if event["hook_event_name"] == "PreToolUse":
            return pre_tool(event, guard)
        if event["hook_event_name"] == "PostToolUse":
            return post_tool(event, guard)
    except Exception:
        return block("Credential guard could not check this tool call or result.")
    return block("Credential guard received an unexpected hook event.")


if __name__ == "__main__":
    raise SystemExit(main())
