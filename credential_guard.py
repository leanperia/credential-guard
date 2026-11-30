#!/usr/bin/env python3
"""Deterministic Cursor credential guard (user-level hook).

Blocks reads / greps / shell dumps of credential files by path and by common
shell patterns. Content scanners (e.g. mintmcp) are complementary — this gate
is filename/command based so dummy secrets still get blocked.

Policy: the path block is the security boundary. Key-name-only greps,
non-printing file ops, and committed ``.env.example`` templates are allowed;
every content-producing read of a credential path is denied. The ``--redact``
scrubber is a best-effort backstop against accidental display, not an
exfiltration control.

Reads one JSON object from stdin; writes one JSON object to stdout.
Exit 0 = success (permission in JSON). Exit 2 = hard deny (Cursor-compatible).

Also exposes a standalone redactor:

    python3 credential_guard.py --redact [--cwd DIR] [--values-file PATH]

which reads arbitrary text on stdin and writes a scrubbed copy to stdout.
"""
from __future__ import annotations

import base64
import fnmatch
import json
import os
import re
import shlex
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote

# Basenames / globs we never allow the agent to read or dump.
SENSITIVE_BASENAMES = {
    ".env",
    "credentials.json",
    "secrets.json",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "id_dsa",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".htpasswd",
    "kubeconfig",
}

# Example/template files never hold real secrets — always allow.
SAFE_BASENAMES = frozenset({".env.example"})

SENSITIVE_BASENAME_RE = re.compile(
    r"^(?:"
    r"\.env(\..+)?"           # .env, .env.*, .env.local
    r"|.*credentials.*\.json"
    r"|.*secrets.*\.json"
    r"|id_rsa"
    r"|id_ed25519"
    r"|id_ecdsa"
    r"|id_dsa"
    r"|\.netrc"
    r"|\.npmrc"
    r"|\.pypirc"
    r"|\.htpasswd"
    r"|kubeconfig"
    r"|.*\.(pem|key|p12|pfx)$"
    r")$",
    re.IGNORECASE,
)

PATHISH_KEYS = {
    "file_path",
    "filePath",
    "path",
    "target_file",
    "targetFile",
    "target_directory",
    "targetDirectory",
    "glob",
    "glob_pattern",
    "globPattern",
}

# Shell verbs that dump file contents.
DUMP_VERBS = re.compile(
    r"(?i)(?:^|[;&|`\n]|\b(?:bash|sh|zsh|pwsh|powershell)\b[^;&|]*\s-c\s)"
    r".*?\b("
    r"type|cat|Get-Content|gc|more|less|head|tail|sed|awk|"
    r"xxd|od|hexdump|base64|"
    r"python(?:3)?|py|node|ruby|perl|"
    r"grep|rg|ripgrep|Select-String"
    r")\b"
)

ENV_DUMP_RE = re.compile(
    r"(?i)(^|[\s;&|])("
    r"printenv(\s|$)|"
    r"\benv(\s+-0|\s*$|\s*[|;])|"
    r"export\s+-p|"
    r"gci\s+Env:|"
    r"Get-ChildItem\s+Env:"
    r")"
)

# Verbs whose whole purpose is to print raw bytes to the terminal. Never
# relaxed by the redaction gate.
HARD_DUMP_VERBS = {
    "cat",
    "less",
    "more",
    "xxd",
    "hexdump",
    "od",
    "base64",
    "strings",
    "head",
    "tail",
    "type",
    "Get-Content",
    "gc",
}

GREP_VERBS = {"grep", "rg", "ripgrep"}

# --- glob pattern analysis -------------------------------------------------

# Extensions that can never be a sensitive basename (see SENSITIVE_BASENAME_RE).
SAFE_GLOB_EXTENSIONS = frozenset(
    {
        "py",
        "ts",
        "tsx",
        "js",
        "jsx",
        "mjs",
        "cjs",
        "md",
        "mdx",
        "rs",
        "go",
        "java",
        "kt",
        "c",
        "h",
        "cc",
        "cpp",
        "hpp",
        "css",
        "scss",
        "html",
        "vue",
        "svelte",
        "toml",
        "yml",
        "yaml",
        "sh",
        "bash",
        "zsh",
        "sql",
        "proto",
        "graphql",
        "txt",
    }
)

SENSITIVE_GLOB_EXTENSIONS = frozenset({"env", "key", "pem", "p12", "pfx"})

AGENT_MSG = (
    "Credential guard blocked this action: reading or printing credential "
    "files (.env*, *credentials*.json /*secrets*.json, *.pem/*.key, id_*) is "
    "not allowed.\n"
    "Sanctioned lanes:\n"
    "1) Key names only via shell: grep -oE '^[A-Za-z0-9_]+=' FILE | sort -u; "
    "grep -c '^KEY=' FILE; grep -q '^KEY=' FILE; grep PAT FILE | cut -d= -f1\n"
    "2) Ask the operator to run credential-file operations by hand."
)

USER_MSG = "Blocked: credential / env file access is not allowed for the agent."

AUDIT_LOG = Path(__file__).resolve().parent / ".local" / "hook_audit.log"


def _basename(path: str | None) -> str:
    if not path:
        return ""
    p = path.strip().strip("\"'")
    return Path(p.replace("\\", "/").split("/")[-1]).name


def _user_exists(user: str) -> bool:
    """True if ``user`` is a real local account (POSIX only)."""
    try:
        import pwd  # POSIX only; absent on Windows.
    except ImportError:
        return False
    try:
        pwd.getpwnam(user)
        return True
    except KeyError:
        return False


def _home_relative(raw: str) -> str | None:
    """Return ``raw`` if it denotes a home-relative path, else ``None``.

    Only exactly ``~``, ``~/...`` and ``~user/...`` for a *real* user are
    home-relative. Tokens like ``~7`` (from prose such as "Writes paused for
    ~7 minutes") are not paths and are left untouched.
    """
    if raw == "~":
        return raw
    if raw.startswith("~/"):
        return raw
    if raw.startswith("~"):
        user = raw[1:].split("/", 1)[0]
        if user and "/" in raw[1:] and _user_exists(user):
            return raw
    return None


def _expanduser_safe(raw: str) -> str:
    """``os.path.expanduser`` that never raises on odd ``~`` tokens.

    ``pathlib.Path('~7').expanduser()`` raises ``RuntimeError`` ("Could not
    determine home directory.") whereas ``os.path.expanduser('~7')`` returns
    the token unchanged. Belt-and-braces: even for a genuine home-relative
    path, a RuntimeError is swallowed and the original token returned — the
    guard fails open on that one token only, never as a whole.
    """
    if _home_relative(raw) is None:
        return raw
    try:
        return os.path.expanduser(raw)
    except (RuntimeError, OSError, KeyError, ValueError):
        return raw


def _name_is_sensitive(name: str, parent: str = "") -> bool:
    if not name:
        return False
    if name.lower() in SAFE_BASENAMES:
        return False
    if name in SENSITIVE_BASENAMES or SENSITIVE_BASENAME_RE.match(name):
        return True
    # .aws/credentials and .ssh/config — basename alone is too common.
    if name.lower() in {"credentials", "config"} and parent.lower() in {
        ".aws",
        ".ssh",
        ".azure",
        ".gcloud",
        ".kube",
        ".docker",
    }:
        return True
    return False


# Scoped rule: opencode's provider credential store. `auth.json` is a common
# project filename, so it is sensitive only at these exact home-relative
# locations — never by basename alone.
OPENCODE_AUTH_RELPATHS = {
    ".local/share/opencode/auth.json",
    ".config/opencode/auth.json",
}


def _is_opencode_auth(path: str | None) -> bool:
    """True only when ``path`` resolves into opencode's credential store."""
    if not path:
        return False
    raw = path.strip().strip("\"'")
    if not raw:
        return False
    try:
        home = os.path.realpath(os.path.expanduser("~"))
        resolved = os.path.realpath(_expanduser_safe(raw))
        if not resolved.startswith(home + os.sep):
            return False
        rel = os.path.relpath(resolved, home).replace(os.sep, "/")
    except (OSError, RuntimeError, ValueError):
        return False
    return rel in OPENCODE_AUTH_RELPATHS


def _is_sensitive_path(path: str | None) -> bool:
    """True for credential basenames, and for symlinks whose target is one."""
    if not path:
        return False
    if _is_opencode_auth(path):
        return True
    name = _basename(path)
    parent = ""
    try:
        parent = Path(path.strip().strip("\"'")).parent.name
    except Exception:
        parent = ""
    if _name_is_sensitive(name, parent):
        return True
    try:
        expanded = _expanduser_safe(path.strip().strip("\"'"))
        resolved = Path(expanded).resolve()
        if _name_is_sensitive(resolved.name, resolved.parent.name):
            return True
    except (OSError, RuntimeError):
        pass
    return False


def _is_sensitive_glob(pat: str | None) -> bool:
    if not isinstance(pat, str) or not pat.strip():
        return False
    p = pat.replace("\\", "/").lower()
    if p.split("/")[-1] in SAFE_BASENAMES:
        return False
    return (".env" in p) or ("credential" in p) or (
        "secret" in p and p.endswith(".json")
    )


SKIP_WALK_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "dist",
    "build",
    ".cache",
    ".turbo",
    "__pycache__",
    ".tox",
    ".mypy_cache",
    ".next",
}

# File globs that cannot match .env / key / pem credential basenames.
SAFE_GREP_GLOB = re.compile(
    r"(?i)^(?:\*\*/)?\*\.("
    r"py|ts|tsx|js|jsx|mjs|cjs|md|mdx|rs|go|java|kt|"
    r"c|h|cc|cpp|hpp|css|scss|html|vue|svelte|toml|yml|yaml|"
    r"sh|bash|zsh|sql|proto|graphql|txt"
    r")$"
)

WALK_BUDGET_S = 2.0


def _glob_excludes_sensitive(glob_pat: str | None) -> bool:
    if not isinstance(glob_pat, str) or not glob_pat.strip():
        return False
    base = glob_pat.replace("\\", "/").split("/")[-1]
    return bool(SAFE_GREP_GLOB.match(base))


def _brace_expand(pat: str) -> list[str]:
    """Expand a single level of ``{a,b}`` brace groups, recursively."""
    m = re.search(r"\{([^{}]*)\}", pat)
    if not m:
        return [pat]
    pre, post = pat[: m.start()], pat[m.end():]
    out: list[str] = []
    for option in m.group(1).split(","):
        out.extend(_brace_expand(pre + option + post))
    return out


# Representative sensitive basenames, one per branch of
# SENSITIVE_BASENAME_RE. Extension-less wildcard patterns are tested against
# these with fnmatch instead of being denied outright: ``*ses_example…*``
# cannot match any of them, while ``*`` matches ``.env`` (still denied).
_GLOB_SENSITIVITY_PROBES = (
    ".env",
    ".env.local",
    ".env.production",
    "my-credentials.json",
    "app-secrets.json",
    "id_rsa",
    "id_ed25519",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".htpasswd",
    "kubeconfig",
    "key.pem",
    "cert.key",
    "store.p12",
    "cert.pfx",
)


def _one_glob_can_match_sensitive(pat: str) -> bool:
    p = pat.replace("\\", "/").strip()
    if not p:
        return True
    base = p.split("/")[-1] or p
    low = base.lower()
    if low in SAFE_BASENAMES:
        return False
    if _name_is_sensitive(base):
        return True
    if SENSITIVE_BASENAME_RE.match(base):
        return True
    if low.startswith(".env"):
        return True
    if low in {n.lower() for n in SENSITIVE_BASENAMES}:
        return True
    if "." in base:
        ext = base.rsplit(".", 1)[1].lower()
        if any(c in ext for c in "*?[]"):
            return True
        if ext in SAFE_GLOB_EXTENSIONS:
            return False
        if ext in SENSITIVE_GLOB_EXTENSIONS:
            return True
        # Unknown extension (json, txt, ...): credentials/secrets live in
        # .json, so treat anything uncertain as sensitive.
        return True
    if not any(c in base for c in "*?[]"):
        # Literal extension-less basename (``README``, ``Makefile``):
        # sensitive literals already returned True above.
        return False
    # Extension-less wildcard: deny only if some sensitive basename
    # actually matches the pattern (``*`` matches ``.env`` -> deny;
    # ``*ses_example…*`` matches nothing sensitive -> allow).
    return any(fnmatch.fnmatchcase(probe, low) for probe in _GLOB_SENSITIVITY_PROBES)


def _glob_can_match_sensitive(pattern: str | None) -> bool:
    """True if ``pattern`` could possibly match a sensitive basename.

    Brace groups are expanded. Extension-less wildcards are tested
    precisely with fnmatch against representative sensitive names;
    unknown extensions stay conservative (deny) so the caller denies.
    """
    if not isinstance(pattern, str) or not pattern.strip():
        return True
    for expanded in _brace_expand(pattern):
        if _one_glob_can_match_sensitive(expanded):
            return True
    return False


def _resolve_existing(path: str, payload: dict) -> Path | None:
    raw = Path(path)
    candidates: list[Path] = []
    if raw.is_absolute():
        candidates.append(raw)
    else:
        cwd = payload.get("cwd")
        if isinstance(cwd, str) and cwd:
            candidates.append(Path(cwd) / raw)
        roots = payload.get("workspace_roots")
        if isinstance(roots, list):
            for r in roots:
                if isinstance(r, str) and r:
                    candidates.append(Path(r) / raw)
        candidates.append(Path.cwd() / raw)
        candidates.append(raw)
    for c in candidates:
        try:
            if c.exists():
                return c
        except OSError:
            continue
    return None


def _tree_has_sensitive(root: Path) -> bool:
    """True if root is a credential file, or a directory that contains one."""
    try:
        if _is_sensitive_path(str(root)):
            return True
        if root.is_file():
            return False
        if not root.is_dir():
            return False
        home = Path.home().resolve()
        auth_paths = {str(home / path) for path in OPENCODE_AUTH_RELPATHS}
        pending = [root.resolve()]
        deadline = time.monotonic() + WALK_BUDGET_S
        while pending:
            if time.monotonic() > deadline:
                return True
            directory = pending.pop()
            with os.scandir(directory) as entries:
                for entry in entries:
                    if time.monotonic() > deadline:
                        return True
                    if entry.is_dir(follow_symlinks=False):
                        if entry.name not in SKIP_WALK_DIRS:
                            pending.append(Path(entry.path))
                        continue
                    if _name_is_sensitive(entry.name, directory.name) or entry.path in auth_paths:
                        return True
                    if entry.is_symlink() and _is_sensitive_path(entry.path):
                        return True
    except (OSError, RuntimeError, ValueError):
        return True
    return False


def _tool_input_dict(tool_input: Any) -> dict:
    if isinstance(tool_input, str):
        try:
            tool_input = json.loads(tool_input)
        except json.JSONDecodeError:
            return {}
    return tool_input if isinstance(tool_input, dict) else {}


def _search_hits_sensitive(payload: dict, tool: str) -> str | None:
    """Return a rule name if the search call should be denied, else None.

    - glob tool: never tree-walk; judge only the file pattern.
    - grep/ripgrep tool: a safe file-selection pattern allows outright;
      otherwise fall back to the (rare) tree walk.
    """
    tl = tool.lower()
    if tl not in {"grep", "glob", "ripgrep"}:
        return None
    tool_input = _tool_input_dict(payload.get("tool_input"))
    pat = None
    for key in ("include", "glob", "glob_pattern"):
        v = tool_input.get(key)
        if isinstance(v, str) and v.strip():
            pat = v
            break
    if pat is None and tl == "glob":
        v = tool_input.get("pattern")
        if isinstance(v, str) and v.strip():
            pat = v
    if tl == "glob":
        if pat is None:
            return None
        return "sensitive_glob" if _glob_can_match_sensitive(pat) else None

    # grep / ripgrep: source-only file pattern selected -> no tree walk.
    if pat is not None and not _glob_can_match_sensitive(pat):
        return None

    paths = _paths_from_payload(payload)
    if not paths:
        cwd = payload.get("cwd")
        if isinstance(cwd, str) and cwd:
            paths = [cwd]
        else:
            roots = payload.get("workspace_roots") or []
            paths = [r for r in roots if isinstance(r, str)]
    for p in paths:
        resolved = _resolve_existing(p, payload)
        if resolved is not None and _tree_has_sensitive(resolved):
            return "search_tree"
    return None


def _walk_paths(obj: Any, out: list[str]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, str) and v:
                if k in PATHISH_KEYS or _is_sensitive_path(v):
                    out.append(v)
            _walk_paths(v, out)
    elif isinstance(obj, list):
        for item in obj:
            _walk_paths(item, out)


def _paths_from_payload(payload: dict) -> list[str]:
    out: list[str] = []
    for key in ("file_path", "path"):
        v = payload.get(key)
        if isinstance(v, str) and v:
            out.append(v)
    tool_input = payload.get("tool_input")
    if isinstance(tool_input, str):
        try:
            tool_input = json.loads(tool_input)
        except json.JSONDecodeError:
            tool_input = {}
    _walk_paths(tool_input, out)
    _walk_paths(payload.get("attachments"), out)
    return out


def _command_from_payload(payload: dict) -> str:
    cmd = payload.get("command")
    if isinstance(cmd, str) and cmd.strip():
        return cmd
    tool_input = payload.get("tool_input")
    if isinstance(tool_input, dict):
        c = tool_input.get("command")
        if isinstance(c, str):
            return c
    if isinstance(tool_input, str):
        try:
            obj = json.loads(tool_input)
            if isinstance(obj, dict) and isinstance(obj.get("command"), str):
                return obj["command"]
        except json.JSONDecodeError:
            pass
    return ""


# --- shell parsing helpers -------------------------------------------------


def _shell_tokens(command: str) -> list[str]:
    try:
        lex = shlex.shlex(command, posix=True, punctuation_chars="|&;<>")
        lex.whitespace_split = True
        lex.commenters = ""
        return list(lex)
    except ValueError:
        return command.split()


def _pipeline_stages(command: str) -> list[list[str]]:
    tokens = _shell_tokens(command)
    stages: list[list[str]] = [[]]
    for t in tokens:
        if t in ("|", ";", "&&", "||", "&"):
            stages.append([])
        else:
            stages[-1].append(t)
    return [s for s in stages if s]


def _is_single_command(command: str) -> bool:
    seps = {"|", ";", "&&", "||", "&", "<", ">", "<<", ">>"}
    return all(t not in seps for t in _shell_tokens(command))


_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


def _stage_head(toks: list[str]) -> str:
    i = 0
    if toks and toks[0] == "sudo":
        i = 1
    while i < len(toks):
        if _ASSIGN_RE.match(toks[i]):
            i += 1
            continue
        return toks[i].rsplit("/", 1)[-1]
    return ""


def _stage_head_index(toks: list[str]) -> int | None:
    i = 0
    if toks and toks[0] == "sudo":
        i = 1
    while i < len(toks):
        if _ASSIGN_RE.match(toks[i]):
            i += 1
            continue
        return i
    return None


def _short_flags(toks: list[str]) -> set[str]:
    flags: set[str] = set()
    for t in toks:
        if t.startswith("--") or not t.startswith("-") or len(t) < 2:
            continue
        for ch in t[1:]:
            flags.add(ch)
    return flags


def _token_matches_keyname_pattern(tok: str) -> bool:
    """``^[A-Za-z0-9_]+=`` style key-name regex, nothing after the ``=``."""
    t = tok.strip().strip("'\"")
    return bool(re.fullmatch(r"\^\[[A-Za-z0-9_\-]+\]\+=", t))


def _stage_mentions_sensitive(toks: list[str]) -> bool:
    return any(_is_sensitive_path(t) for t in toks)


def _stage_is_grep(toks: list[str]) -> bool:
    return _stage_head(toks) in GREP_VERBS


def _stage_is_keyname_grep(toks: list[str]) -> bool:
    if _stage_head(toks) not in GREP_VERBS:
        return False
    if "o" not in _short_flags(toks):
        return False
    return any(_token_matches_keyname_pattern(t) for t in toks)


def _stage_is_cut_field1(toks: list[str]) -> bool:
    idx = _stage_head_index(toks)
    if idx is None or toks[idx].rsplit("/", 1)[-1] != "cut":
        return False
    args = toks[idx + 1:]
    delim = field = False
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-d", "--delimiter"):
            if i + 1 < len(args) and args[i + 1] == "=":
                delim = True
            i += 2
            continue
        if a in ("-f", "--fields"):
            if i + 1 < len(args) and args[i + 1] == "1":
                field = True
            i += 2
            continue
        if a.startswith("--delimiter="):
            if a.split("=", 1)[1] == "=":
                delim = True
            i += 1
            continue
        if a.startswith("--fields="):
            if a.split("=", 1)[1] == "1":
                field = True
            i += 1
            continue
        if a.startswith("-d") and len(a) > 2:
            if a[2:] == "=":
                delim = True
            i += 1
            continue
        if a.startswith("-f") and len(a) > 2:
            if a[2:] == "1":
                field = True
            i += 1
            continue
        if a == "-s":
            i += 1
            continue
        return False
    return delim and field


def _stage_is_sort_unique(toks: list[str]) -> bool:
    idx = _stage_head_index(toks)
    if idx is None or toks[idx].rsplit("/", 1)[-1] != "sort":
        return False
    args = toks[idx + 1:]
    if not args:
        return False
    saw_u = False
    for a in args:
        if a in ("-u", "--unique"):
            saw_u = True
            continue
        if a.startswith("-") and not a.startswith("--") and "u" in a[1:]:
            saw_u = True
            continue
        return False
    return saw_u


def _is_blessed_keyname_pipeline(command: str) -> bool:
    if re.search(r"[<>]", command):
        return False
    stages = _pipeline_stages(command)
    if len(stages) < 2:
        return False
    final = stages[-1]
    if _stage_mentions_sensitive(final):
        return False
    if _stage_is_cut_field1(final):
        return all(_stage_is_grep(s) for s in stages[:-1])
    if _stage_is_sort_unique(final):
        return all(_stage_is_keyname_grep(s) for s in stages[:-1])
    return False


def _is_blessed_keyname_shell(command: str) -> bool:
    """Allow only non-printing / key-name-only grep style reads.

    - ``grep/rg -c|-q|-l|-L`` (count / boolean / filename output): any pattern.
    - ``grep/rg -o`` with a key-name-class regex (``^[A-Za-z0-9_]+=``).
    - ``... | cut -d= -f1`` where inputs are grep stages.
    - ``grep -oE '^[A-Za-z0-9_]+=' FILE | sort -u``.
    sed/awk/tee stages and redirections are never blessed.
    """
    if not command.strip():
        return False
    tokens = _shell_tokens(command)
    if not any(t.rsplit("/", 1)[-1] in GREP_VERBS for t in tokens):
        return False
    if re.search(r"(?i)Select-String", command):
        return False
    if _is_single_command(command):
        flags = _short_flags(tokens)
        if flags & {"c", "q", "l", "L"}:
            return True
        if "o" in flags and any(
            _token_matches_keyname_pattern(t) for t in tokens
        ):
            return True
        return False
    return _is_blessed_keyname_pipeline(command)


def _invokes_verb(command: str, verbs: set[str]) -> bool:
    for stage in _pipeline_stages(command):
        head = _stage_head(stage)
        if head in verbs:
            return True
    return False


def _command_mentions_sensitive(command: str) -> bool:
    for tok in re.findall(r"[^\s\"';|&<>]+", command):
        if ":" in tok and _is_sensitive_path(tok.split(":", 1)[-1]):
            return True
        if _is_sensitive_path(tok):
            return True
    return False


def _redirect_reads_sensitive(command: str) -> bool:
    toks = _shell_tokens(command)
    for i, t in enumerate(toks):
        if t == "<":
            if i + 1 < len(toks) and _is_sensitive_path(toks[i + 1]):
                return True
        elif t.startswith("<") and len(t) > 1 and not t.startswith("<<"):
            if _is_sensitive_path(t[1:]):
                return True
    return False


def _sed_scripts(args: list[str]) -> list[str] | None:
    scripts: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-e", "--expression"):
            if i + 1 < len(args):
                scripts.append(args[i + 1])
                i += 2
                continue
            return None
        if a.startswith("--expression="):
            scripts.append(a.split("=", 1)[1])
            i += 1
            continue
        if a.startswith("-"):
            i += 1
            continue
        scripts.append(a)
        break
    return scripts or None


def _invokes_inplace_safe_sed(command: str) -> bool:
    """True for ``sed -i`` whose script has no p/w/e/r command (unsure -> False)."""
    for stage in _pipeline_stages(command):
        if _stage_head(stage) != "sed":
            continue
        idx = _stage_head_index(stage)
        assert idx is not None
        args = stage[idx + 1:]
        if not any(
            a == "-i" or a.startswith("-i") or a == "--in-place" for a in args
        ):
            return False
        scripts = _sed_scripts(args)
        if scripts is None:
            return False
        for script in scripts:
            if re.search(r"(?<![A-Za-z])[0-9$,]*[pwer](?![A-Za-z])", script):
                return False
        return True
    return False


def _gate_active() -> bool:
    return os.environ.get("GUARD_REDACT_ACTIVE", "").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def _relaxable_mention(command: str) -> bool:
    """Mentions the redaction gate excuses — never content-producing reads.

    Key-name-only greps are handled earlier by ``_is_blessed_keyname_shell``
    (``blessed_allow``). Any other grep/ripgrep that touches a credential
    path stays denied: its output would carry secret *values*, and output
    masking is best-effort only (encodings like base64-of-a-line or ``rev``
    defeat plain-text scrubbing). The path block — not the scrubber — is
    the security boundary.
    """
    if _invokes_verb(command, {".", "source"}):
        return True
    if _invokes_inplace_safe_sed(command):
        return True
    if _invokes_verb(command, {"cp", "mv", "chmod", "touch", "rm", "mkdir"}):
        return True
    return False


def _is_filename_inventory(command: str) -> bool:
    """Recognize simple ripgrep file inventories with literal exclude globs."""
    if not command.startswith("rg ") or re.search(r"[$\x60;&|<>\\(){}\r\n]", command):
        return False
    try:
        head, mode, *args = shlex.split(command)
    except ValueError:
        return False
    if (head, mode) != ("rg", "--files"):
        return False
    args = iter(args)
    for arg in args:
        if arg in {"--hidden", "--no-config"}:
            continue
        if arg in {"-g", "--glob"}:
            if re.fullmatch(r"![a-zA-Z0-9_./*?-]+", next(args, "")) is None:
                return False
            continue
        if not re.fullmatch(r"[a-zA-Z0-9_./-]+", arg) or arg.startswith("-"):
            return False
        if _is_sensitive_path(arg):
            return False
    return True


def _classify_command(command: str) -> tuple[bool, str | None]:
    """Return ``(blocked, rule)`` for a shell command."""
    if not command.strip():
        return False, None
    if _is_blessed_keyname_shell(command):
        return False, "blessed_allow"
    if _is_filename_inventory(command):
        return False, "filename_inventory"
    if ENV_DUMP_RE.search(command):
        return True, "env_dump"

    if not _command_mentions_sensitive(command):
        if re.search(
            r"(?i)\b(type|cat|Get-Content|gc|more|less|head|tail)\b\s+[\"']?[^\s\"']*\.env(?!\.example\b)",
            command,
        ):
            return True, "path_read"
        return False, None

    # Always hard-deny raw content reads, remote mentions and stdin reads.
    if _invokes_verb(command, HARD_DUMP_VERBS):
        return True, "path_read"
    if _redirect_reads_sensitive(command):
        return True, "path_read"
    if re.search(r"(?i)\b(?:ssh|scp|rsync)\b", command):
        return True, "remote_mention"

    if _gate_active():
        if _relaxable_mention(command):
            return False, "gate_relaxed"
        return True, "command_mention"

    # Gate off: any mention of a local credential path is refused.
    if re.search(r"(?i)\b(grep|rg|ripgrep|Select-String)\b", command):
        return True, "command_mention"
    if DUMP_VERBS.search(command) or re.search(
        r"(?i)\b(open|ReadAllText|Get-Content|type|cat|read_text)\b", command
    ):
        return True, "command_mention"
    return True, "command_mention"


def _command_targets_sensitive(command: str) -> bool:
    """Back-compat shim: True when the command should be blocked."""
    return _classify_command(command)[0]


def _deny() -> dict:
    return {
        "permission": "deny",
        "user_message": USER_MSG,
        "agent_message": AGENT_MSG,
    }


def _allow() -> dict:
    return {"permission": "allow"}


def _tool_name(payload: dict) -> str:
    return str(payload.get("tool_name") or payload.get("tool") or "")


def _decide(payload: dict) -> tuple[dict, str | None]:
    """Return ``(decision, rule)`` where rule describes the fired policy."""
    tool = _tool_name(payload)

    for p in _paths_from_payload(payload):
        if _is_sensitive_path(p):
            return _deny(), "path_read"

    # Glob/Grep of credential files by pattern even when path is a directory.
    tool_input = _tool_input_dict(payload.get("tool_input"))
    for key in ("glob_pattern", "glob", "pattern"):
        v = tool_input.get(key)
        if isinstance(v, str) and _is_sensitive_glob(v) and key != "pattern":
            return _deny(), "sensitive_glob"

    rule = _search_hits_sensitive(payload, tool)
    if rule:
        return _deny(), rule

    attachments = payload.get("attachments")
    if isinstance(attachments, list):
        for att in attachments:
            if isinstance(att, dict) and _is_sensitive_path(att.get("file_path")):
                return _deny(), "path_read"

    command = _command_from_payload(payload)
    if command:
        blocked, crule = _classify_command(command)
        if blocked:
            return _deny(), crule
        if crule:
            rule = crule

    prompt_files = payload.get("files") or payload.get("file_paths")
    if isinstance(prompt_files, list):
        for p in prompt_files:
            if isinstance(p, str) and _is_sensitive_path(p):
                return _deny(), "path_read"

    return _allow(), rule


def decide(payload: dict) -> dict:
    return _decide(payload)[0]


# --- redaction mode --------------------------------------------------------

REDACT_WALK_BUDGET_S = 2.0
REDACT_MAX_DEPTH = 6
REDACT_MAX_FILE_BYTES = 2_000_000
REDACT_PLACEHOLDER = "***"

COMMON_VALUES = {
    "true",
    "false",
    "yes",
    "no",
    "on",
    "off",
    "null",
    "none",
    "password",
    "secret",
    "changeme",
    "example",
    "localhost",
    "default",
    "testing",
    "development",
    "production",
}

_KV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")


def _clean_value(raw: str) -> str:
    v = raw.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    if " #" in v:
        v = v.split(" #", 1)[0]
    return v.strip()


def _keep_value(value: str) -> bool:
    if not value or len(value) < 6:
        return False
    low = value.lower()
    if low in COMMON_VALUES:
        return False
    if re.fullmatch(r"[+-]?\d+", value):
        return False
    if re.fullmatch(r"[+-]?\d*\.\d+", value):
        return False
    return True


# Key names whose values are secrets by convention. Bare "auth" is excluded
# (it would match AUTHOR/AUTHORED); those keys still match via "token".
SECRET_KEY_RE = re.compile(
    r"(?i)(key|token|secret|passw|pwd|credential|private|bearer|cookie|"
    r"passphrase|salt|pin|otp)"
)

# A character that never appears in model ids, URLs, file paths or other
# plain config — its presence means "secret-looking", not "config-looking".
_SECRET_SYMBOL_RE = re.compile(r"[!@#$%^*()\[\]{}|<>~]")


def _is_secret_key(key: str) -> bool:
    """True when the env key name conventionally holds a secret."""
    return bool(SECRET_KEY_RE.search(key or ""))


def _looks_secret(value: str) -> bool:
    """True when the value itself looks like a secret, whatever the key.

    Deliberately conservative so plain config (model ids like
    ``example-chat-model``, ``http://host:port/v1`` URLs, file paths) is
    left readable instead of masked to ``***`` everywhere.
    """
    if len(value) >= 32:
        return True
    # URL with embedded credentials: scheme://user:pass@host
    if re.search(r"://[^/\s]*:[^/\s]*@", value):
        return True
    # Long hex token.
    if re.fullmatch(r"[0-9a-fA-F]{24,}", value):
        return True
    # Mixed-case alphanumerics with a digit: typical API-token shape.
    if (
        len(value) >= 12
        and re.search(r"[A-Z]", value)
        and re.search(r"[a-z]", value)
        and re.search(r"\d", value)
    ):
        return True
    # Secret-only punctuation (excludes - _ . : / = ? & used by config).
    if len(value) >= 12 and _SECRET_SYMBOL_RE.search(value):
        return True
    return False


def _scavenge_dir(root: str, out: set[str], deadline: float) -> None:
    if not os.path.isdir(root):
        return
    root = os.path.abspath(root)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        if time.monotonic() > deadline:
            return
        dirnames[:] = [d for d in dirnames if d not in SKIP_WALK_DIRS]
        try:
            depth = os.path.relpath(dirpath, root).count(os.sep)
        except ValueError:
            depth = 0
        if depth >= REDACT_MAX_DEPTH:
            dirnames[:] = []
        parent = os.path.basename(dirpath)
        for fn in filenames:
            if time.monotonic() > deadline:
                return
            if not _name_is_sensitive(fn, parent):
                continue
            path = os.path.join(dirpath, fn)
            try:
                if os.path.islink(path):
                    continue
                if os.path.getsize(path) > REDACT_MAX_FILE_BYTES:
                    continue
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    content = fh.read()
            except OSError:
                continue
            for line in content.splitlines():
                m = _KV_LINE_RE.match(line)
                if not m:
                    continue
                key = m.group(1)
                value = _clean_value(m.group(2))
                # Only secret-shaped entries are scrubbed: masking every
                # KEY=value (model ids, local URLs, paths) trains agents to
                # reach for encoding bypasses for plain config. The path
                # block — not this scrubber — is the security boundary.
                if _keep_value(value) and (
                    _is_secret_key(key) or _looks_secret(value)
                ):
                    out.add(value)


# Cache scavenged redaction values within one process. The fingerprint walk
# only stats sensitive basenames (no content reads, no symlink resolution),
# so repeat --redact calls on an unchanged tree skip the expensive scan.
# Bypass with CREDENTIAL_GUARD_NO_CACHE=1 (used by tests that mutate files).
_REDACT_CACHE: dict[tuple[str, str], tuple[tuple, frozenset[str]]] = {}
_REDACT_CACHE_MAX = 64


def _values_file_signature(path: str) -> tuple[int, int] | None:
    try:
        stat = os.stat(path)
    except OSError:
        return None
    return (stat.st_size, stat.st_mtime_ns)


def _sensitive_files_fingerprint(root: str, deadline: float) -> tuple | None:
    """Cheap fingerprint of sensitive files under ``root``.

    Returns a sorted tuple of ``(relpath, size, mtime_ns)`` entries, or
    ``None`` when the walk exceeds ``deadline`` (caller must not cache).
    """
    if not os.path.isdir(root):
        return ()
    root_abs = os.path.abspath(root)
    entries: list[tuple[str, int, int]] = []
    pending = [root_abs]
    while pending:
        if time.monotonic() > deadline:
            return None
        directory = pending.pop()
        try:
            with os.scandir(directory) as it:
                children = list(it)
        except OSError:
            continue
        try:
            depth = os.path.relpath(directory, root_abs).count(os.sep)
        except ValueError:
            depth = 0
        if depth >= REDACT_MAX_DEPTH:
            continue
        parent = os.path.basename(directory)
        for entry in children:
            if time.monotonic() > deadline:
                return None
            try:
                if entry.is_dir(follow_symlinks=False):
                    if entry.name not in SKIP_WALK_DIRS:
                        pending.append(entry.path)
                    continue
            except OSError:
                continue
            if not _name_is_sensitive(entry.name, parent):
                continue
            try:
                stat = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            try:
                rel = os.path.relpath(entry.path, root_abs)
            except ValueError:
                rel = entry.path
            entries.append((rel, stat.st_size, stat.st_mtime_ns))
    entries.sort()
    return tuple(entries)


def _collect_secret_values(cwd: str | None, values_file: str | None) -> set[str]:
    if os.environ.get("CREDENTIAL_GUARD_NO_CACHE") == "1":
        values: set[str] = set()
        deadline = time.monotonic() + REDACT_WALK_BUDGET_S
        if isinstance(cwd, str) and cwd:
            _scavenge_dir(cwd, values, deadline)
        if values_file:
            with open(values_file, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    value = line.rstrip("\n")
                    if _keep_value(value):
                        values.add(value)
        return values
    # Opt-out for latency-sensitive setups with an explicit values file:
    # CREDENTIAL_GUARD_PROJECT_SCAN=0 skips the project-tree scan and uses
    # only values from --values-file. Default scans the project (back-compat).
    if os.environ.get("CREDENTIAL_GUARD_PROJECT_SCAN") == "0":
        cwd_abs = ""
    else:
        cwd_abs = os.path.abspath(cwd) if isinstance(cwd, str) and cwd else ""
    vf_abs = os.path.abspath(values_file) if values_file else ""
    key = (cwd_abs, vf_abs)
    fingerprint_deadline = time.monotonic() + REDACT_WALK_BUDGET_S
    fingerprint = (
        _sensitive_files_fingerprint(cwd_abs, fingerprint_deadline)
        if cwd_abs
        else ()
    )
    vf_sig = _values_file_signature(vf_abs) if vf_abs else None
    if fingerprint is not None:
        cached = _REDACT_CACHE.get(key)
        if cached is not None and cached[0] == (fingerprint, vf_sig):
            return set(cached[1])
    values = set()
    deadline = time.monotonic() + REDACT_WALK_BUDGET_S
    if cwd_abs:
        _scavenge_dir(cwd_abs, values, deadline)
    if vf_abs:
        with open(vf_abs, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                value = line.rstrip("\n")
                if _keep_value(value):
                    values.add(value)
    if fingerprint is not None:
        if len(_REDACT_CACHE) >= _REDACT_CACHE_MAX:
            _REDACT_CACHE.pop(next(iter(_REDACT_CACHE)))
        _REDACT_CACHE[key] = ((fingerprint, vf_sig), frozenset(values))
    return values


def _value_variants(value: str) -> set[str]:
    out = {value}
    if len(value) <= 512:
        try:
            out.add(base64.b64encode(value.encode()).decode())
        except Exception:
            pass
        try:
            out.add(quote(value, safe=""))
        except Exception:
            pass
        try:
            out.add(value.encode("utf-8").hex())
        except Exception:
            pass
        # ``rev``-style whole-line reversal keeps the value contiguous.
        if len(value) >= 8:
            out.add(value[::-1])
    return out


_B64_BLOB_RE = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")
_HEX_BLOB_RE = re.compile(r"(?:[0-9a-fA-F]{2}){8,}")


def _mask_encoded_blobs(text: str, values: set[str]) -> tuple[str, int]:
    """Mask base64/hex blobs whose *decoding* reveals a scavenged value.

    Plain-text replacement cannot catch ``<whole line> | base64`` output:
    base64 framing shifts with alignment, so the value's own base64 form
    never appears. Decoding candidate blobs and re-scanning raises that
    bar. Best-effort only — a motivated encoding (rot13, gzip+base64,
    ...) still defeats it, which is why content-producing reads of
    credential paths are denied outright instead of "allowed but
    scrubbed".
    """
    if not values:
        return text, 0
    count = 0

    def _blob_holds_secret(blob: str, decode) -> bool:
        try:
            decoded = decode(blob).decode("utf-8", errors="strict")
        except Exception:
            return False
        return any(v in decoded for v in values if v)

    def _b64_decode(blob: str) -> bytes:
        pad = "=" * (-len(blob) % 4)
        return base64.b64decode(blob + pad, validate=True)

    for match in set(_B64_BLOB_RE.findall(text)):
        if _blob_holds_secret(match, _b64_decode):
            count += text.count(match)
            text = text.replace(match, REDACT_PLACEHOLDER)
    for match in set(_HEX_BLOB_RE.findall(text)):
        try:
            raw = bytes.fromhex(match)
        except ValueError:
            continue
        try:
            decoded = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            continue
        if any(v in decoded for v in values if v):
            count += text.count(match)
            text = text.replace(match, REDACT_PLACEHOLDER)
    return text, count


def _redact_text(text: str, values: set[str]) -> tuple[str, int]:
    variants: set[str] = set()
    for value in values:
        variants.update(_value_variants(value))
    ordered = sorted((v for v in variants if v), key=len, reverse=True)
    count = 0
    for variant in ordered:
        if variant in text:
            hits = text.count(variant)
            text = text.replace(variant, REDACT_PLACEHOLDER)
            count += hits
    text, blob_count = _mask_encoded_blobs(text, values)
    return text, count + blob_count


def _redact_json(value: Any, values: set[str]) -> tuple[Any, int]:
    if isinstance(value, str):
        return _redact_text(value, values)
    if isinstance(value, list):
        items = [_redact_json(item, values) for item in value]
        return [item for item, _ in items], sum(count for _, count in items)
    if isinstance(value, dict):
        result = {}
        substitutions = 0
        for key, item in value.items():
            safe_key, key_count = _redact_text(key, values)
            result[safe_key], value_count = _redact_json(item, values)
            substitutions += key_count + value_count
        return result, substitutions
    return value, 0


def _audit_redact(n_substitutions: int) -> None:
    if os.environ.get("CREDENTIAL_GUARD_AUDIT") != "1":
        return
    try:
        AUDIT_LOG.parent.mkdir(mode=0o700, exist_ok=True)
        rec = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "tool": "redact",
            "n_substitutions": int(n_substitutions),
        }
        with AUDIT_LOG.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")
    except Exception:
        pass


def _parse_redact_args(args: list[str]) -> tuple[str, str | None]:
    cwd = os.getcwd()
    values_file: str | None = None
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--cwd":
            if i + 1 < len(args):
                cwd = args[i + 1]
            i += 2
            continue
        if a.startswith("--cwd="):
            cwd = a.split("=", 1)[1]
            i += 1
            continue
        if a == "--values-file":
            if i + 1 < len(args):
                values_file = args[i + 1]
            i += 2
            continue
        if a.startswith("--values-file="):
            values_file = a.split("=", 1)[1]
            i += 1
            continue
        i += 1
    return cwd, values_file


def _redact_main(args: list[str]) -> int:
    try:
        cwd, values_file = _parse_redact_args(args)
        data = sys.stdin.buffer.read()
        text = data.decode("utf-8", errors="replace")
        values = _collect_secret_values(cwd, values_file)
        if "--redact-json" in args:
            result, n = _redact_json(json.loads(text), values)
            scrubbed = json.dumps(result)
        else:
            scrubbed, n = _redact_text(text, values)
        sys.stdout.write(scrubbed)
        sys.stdout.flush()
        _audit_redact(n)
        return 0
    except Exception:
        sys.stdout.write("[redaction-failed: output withheld]\n")
        sys.stdout.flush()
        return 1


def _audit(payload: dict, decision: dict, rule: str | None) -> None:
    if os.environ.get("CREDENTIAL_GUARD_AUDIT") != "1":
        return
    try:
        AUDIT_LOG.parent.mkdir(mode=0o700, exist_ok=True)
        rec = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "event": payload.get("hook_event_name"),
            "tool": _tool_name(payload),
            "permission": decision.get("permission"),
            "rule": rule,
            "has_command": bool(_command_from_payload(payload)),
        }
        with AUDIT_LOG.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")
    except Exception:
        pass


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if "--redact" in args or "--redact-json" in args:
        return _redact_main(args)

    raw = sys.stdin.buffer.read()
    if not raw.strip():
        print(json.dumps(_deny()))
        return 2
    try:
        text = raw.decode("utf-8-sig", errors="replace")
        payload = json.loads(text)
    except Exception:
        print(json.dumps(_deny()))
        return 2
    if not isinstance(payload, dict):
        print(json.dumps(_deny()))
        return 2

    # Never persist payload bodies — they can contain file contents.
    decision, rule = _decide(payload)
    _audit(payload, decision, rule)
    print(json.dumps(decision))
    if decision.get("permission") == "deny":
        return 2
    return 0


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    except Exception:
        pass
    raise SystemExit(main())
