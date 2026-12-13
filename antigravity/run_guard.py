#!/usr/bin/env python3
"""Adapt the shared credential guard to Antigravity CLI PreToolUse hooks.

Antigravity user/workspace hooks fail open on non-zero exit codes or malformed
stdout. To fail closed whenever Python runs, this adapter always exits 0 and
emits a strict camelCase protojson decision object: ``{"decision": "allow"}``
or ``{"decision": "deny", "reason": "..."}``.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

SHELL_WORD = re.compile(r"""[^\s"';|&<>]+""")

# File-path keys used across Antigravity CLI and IDE tool schemas.
ANTIGRAVITY_PATH_KEYS = (
    "Path",
    "AbsolutePath",
    "TargetFile",
    "FilePath",
    "File",
    "DirectoryPath",
    "SearchPath",
    "SearchDirectory",
    "ScriptPath",
    "file_path",
    "filePath",
    "path",
)

# Edit/write tools carry code/prose bodies that may legitimately mention ".env".
# Screen only their target file paths so ordinary edits are not falsely blocked.
WRITE_TOOLS = frozenset({
    "write_file",
    "edit_file",
    "write_to_file",
    "replace_file_content",
    "multi_replace_file_content",
})

READ_TOOLS = frozenset({
    "read_file",
    "view_file",
    "view_file_outline",
    "view_code_item",
    "list_dir",
})

GREP_TOOLS = frozenset({"grep_search", "grep", "ripgrep"})
GLOB_TOOLS = frozenset({"find_by_name", "glob"})
COMMAND_TOOLS = frozenset({"run_command", "bash"})

ANTIGRAVITY_TOKEN_NAME = "antigravity-oauth-token"


def emit(payload: dict[str, Any]) -> int:
    print(json.dumps(payload))
    return 0


def allow() -> int:
    return emit({"decision": "allow"})


def deny(reason: str) -> int:
    return emit({"decision": "deny", "reason": reason})


def _first_str(mapping: dict[str, Any], keys: tuple[str, ...]) -> str | None:
    for key in keys:
        value = mapping.get(key)
        if isinstance(value, str) and value.strip():
            return value
    return None


def _resolve_cwd(event: dict[str, Any], args: dict[str, Any]) -> str | None:
    base = event.get("cwd") if isinstance(event.get("cwd"), str) and event.get("cwd") else None
    override = _first_str(args, ("Cwd", "cwd", "workdir"))
    if override:
        path = Path(os.path.expanduser(override))
        if path.is_absolute():
            return str(path)
        if base:
            return str(Path(base) / path)
        return str(path)
    return base


def _antigravity_auth_paths(event: dict[str, Any]) -> set[str]:
    """Resolved Antigravity OAuth token paths, including active app data dirs."""
    paths: set[str] = set()

    def add(candidate: Path) -> None:
        try:
            paths.add(os.path.realpath(candidate))
        except (OSError, RuntimeError, ValueError):
            return

    home = Path.home()
    for subdir in ("antigravity-cli", "antigravity", "antigravity-ide"):
        add(home / ".gemini" / subdir / ANTIGRAVITY_TOKEN_NAME)

    for key in ("transcriptPath", "artifactDirectoryPath"):
        raw = event.get(key)
        if not isinstance(raw, str) or not raw.strip():
            continue
        current = Path(raw)
        for parent in (current, *current.parents):
            if parent.name in ("antigravity-cli", "antigravity", "antigravity-ide", "antigravity-acp"):
                add(parent / ANTIGRAVITY_TOKEN_NAME)
                break
    return paths


def _is_antigravity_token(candidate: str, cwd: str | None, auth_paths: set[str]) -> bool:
    raw = candidate.strip().strip("\"'")
    if not raw:
        return False
    base = raw.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if base == ANTIGRAVITY_TOKEN_NAME:
        return True
    try:
        expanded = Path(os.path.expanduser(os.path.expandvars(raw)))
        if not expanded.is_absolute() and cwd:
            expanded = Path(cwd) / expanded
        return os.path.realpath(expanded) in auth_paths
    except (OSError, RuntimeError, ValueError):
        return False


def _translate_tool_call(event: dict[str, Any], tool_call: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
    """Translate an Antigravity ``toolCall`` into a shared ``credential_guard`` payload."""
    raw_name = tool_call.get("name")
    if not isinstance(raw_name, str) or not raw_name.strip():
        raise ValueError("Missing toolCall.name")
    name = raw_name.strip()
    lower = name.lower()

    raw_args = tool_call.get("args")
    if raw_args is None:
        args: dict[str, Any] = {}
    elif isinstance(raw_args, dict):
        args = raw_args
    else:
        raise ValueError("toolCall.args must be an object")

    cwd = _resolve_cwd(event, args)
    workspace_roots = event.get("workspacePaths")
    policy_input: dict[str, Any] = {
        "hook_event_name": "PreToolUse",
        "tool_name": name,
        "cwd": cwd,
    }
    if isinstance(workspace_roots, list):
        policy_input["workspace_roots"] = [r for r in workspace_roots if isinstance(r, str) and r]

    if lower in COMMAND_TOOLS:
        command = _first_str(args, ("CommandLine", "command"))
        if not command:
            raise ValueError("Missing CommandLine for command tool")
        policy_input["command"] = command
        policy_input["tool_input"] = {}
        return policy_input, command

    if lower in WRITE_TOOLS or lower in READ_TOOLS:
        target = _first_str(args, ANTIGRAVITY_PATH_KEYS)
        policy_input["tool_input"] = {"file_path": target} if target else {}
        return policy_input, None

    if lower in GREP_TOOLS:
        policy_input["tool_name"] = "grep"
        mapped: dict[str, Any] = {}
        search_path = _first_str(args, ("SearchPath", "path", "Path", "DirectoryPath"))
        if search_path:
            mapped["path"] = search_path
        query = _first_str(args, ("Query", "pattern"))
        if query:
            mapped["pattern"] = query
        includes = args.get("Includes")
        if isinstance(includes, list):
            clean = [item for item in includes if isinstance(item, str) and item.strip()]
            if len(clean) == 1:
                mapped["include"] = clean[0]
            elif len(clean) > 1:
                mapped["include"] = "{" + ",".join(clean) + "}"
        else:
            inc = _first_str(args, ("include", "glob", "glob_pattern", "globPattern"))
            if inc:
                mapped["include"] = inc
        policy_input["tool_input"] = mapped
        return policy_input, None

    if lower in GLOB_TOOLS:
        policy_input["tool_name"] = "glob"
        mapped = {}
        search_dir = _first_str(args, ("SearchDirectory", "path", "Path", "DirectoryPath"))
        if search_dir:
            mapped["path"] = search_dir
        pat = _first_str(args, ("Pattern", "pattern", "glob", "glob_pattern"))
        if pat:
            mapped["pattern"] = pat
        policy_input["tool_input"] = mapped
        return policy_input, None

    # Generic fallback for any other tool (e.g. run_workflow, MCP tools):
    # normalize known path keys and keep non-body arguments visible to the engine.
    normalized: dict[str, Any] = {}
    for key, value in args.items():
        if key in ("Content", "Script", "Prompt", "Message", "toolSummary"):
            continue
        if key in ANTIGRAVITY_PATH_KEYS and isinstance(value, str) and value.strip():
            normalized["file_path" if "file_path" not in normalized else key] = value
        else:
            normalized[key] = value
    policy_input["tool_input"] = normalized
    return policy_input, None


def pre_tool(event: dict[str, Any], guard: Any) -> int:
    tool_call = event.get("toolCall")
    if not isinstance(tool_call, dict):
        raise ValueError("Missing toolCall object")

    policy_input, command = _translate_tool_call(event, tool_call)
    cwd = policy_input.get("cwd")
    auth_paths = _antigravity_auth_paths(event)

    candidates = list(guard._paths_from_payload(policy_input))
    if command:
        candidates.extend(guard._shell_tokens(command))
        candidates.extend(SHELL_WORD.findall(command))
    if any(_is_antigravity_token(candidate, cwd, auth_paths) for candidate in candidates):
        return deny("Credential guard blocked access to the Antigravity sign-in token.")

    decision = guard.decide(policy_input)
    if decision.get("permission") == "allow":
        return allow()
    return deny(decision.get("agent_message") or "Credential guard blocked this tool call.")


def main() -> int:
    try:
        import credential_guard as guard

        event = json.load(sys.stdin)
        if not isinstance(event, dict):
            return deny("Credential guard received an invalid hook payload.")
        event_name = event.get("hookEventName")
        if event_name is not None and event_name != "PreToolUse":
            return emit({})
        return pre_tool(event, guard)
    except Exception:
        return deny("Credential guard could not check this tool call.")


if __name__ == "__main__":
    raise SystemExit(main())
