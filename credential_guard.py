#!/usr/bin/env python3
"""Deterministic Cursor credential guard (user-level hook).

Blocks reads / greps / shell dumps of credential files by path and by common
shell patterns. Content scanners (e.g. mintmcp) are complementary — this gate
is filename/command based so dummy secrets still get blocked.

Policy: the path block is the security boundary. Only non-printing key-name
greps and committed ``.env.example`` templates are allowed; every other
shell command mentioning a credential path is denied. The ``--redact``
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
from pathlib import Path, PurePosixPath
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

FILE_PATH_KEYS = {
    "file_path",
    "filePath",
    "path",
    "target_file",
    "targetFile",
    "target_directory",
    "targetDirectory",
}
PATHISH_KEYS = FILE_PATH_KEYS | {"glob", "glob_pattern", "globPattern"}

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
    "grep -c '^KEY=' FILE; grep -q '^KEY=' FILE\n"
    "2) Ask the operator to run credential-file operations by hand."
)

USER_MSG = "Blocked: credential / env file access is not allowed for the agent."

SEARCH_AGENT_MSG = (
    "Credential guard blocked this search because its file filter could include "
    "credential files. Retry with a file filter for the source you need, such as "
    "`[!.]*.js` for JavaScript or `[!.]*.py` for Python."
)
SEARCH_USER_MSG = (
    "Credential search blocked because its file filter could include "
    "credential files. Scope the file filter to your source, e.g. `[!.]*.js` or `[!.]*.py`."
)

AUDIT_LOG = Path(__file__).resolve().parent / ".local" / "hook_audit.log"


def _basename(path: str | None) -> str:
    if not path:
        return ""
    p = path.strip().strip("\"'")
    return PurePosixPath(p.replace("\\", "/").split("/")[-1]).name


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


SCOPED_SENSITIVE_DIRS = frozenset({
    ".aws",
    ".ssh",
    ".azure",
    ".gcloud",
    ".kube",
    ".docker",
})
SCOPED_SENSITIVE_NAMES = frozenset({"credentials", "config"})


def _name_is_sensitive(name: str, parent: str = "") -> bool:
    if not name:
        return False
    if name.lower() in SAFE_BASENAMES:
        return False
    if name in SENSITIVE_BASENAMES or SENSITIVE_BASENAME_RE.match(name):
        return True
    # .aws/credentials and .ssh/config — basename alone is too common.
    if name.lower() in SCOPED_SENSITIVE_NAMES and parent.lower() in SCOPED_SENSITIVE_DIRS:
        return True
    return False


# Scoped rule: opencode's provider credential store. `auth.json` is a common
# project filename, so it is sensitive only at these exact home-relative
# locations — never by basename alone.
OPENCODE_AUTH_RELPATHS = {
    ".local/share/opencode/auth.json",
    ".config/opencode/auth.json",
}


def _client_credential_paths() -> set[str]:
    """Resolved active client stores and the explicit redaction values file."""
    paths: set[str] = set()

    def add(path: str | None) -> None:
        if not path:
            return
        try:
            paths.add(os.path.realpath(_expanduser_safe(path)))
        except (OSError, RuntimeError, ValueError):
            return

    home = os.path.expanduser("~")
    for rel in OPENCODE_AUTH_RELPATHS:
        add(os.path.join(home, rel))
    for env_name in ("XDG_DATA_HOME", "XDG_CONFIG_HOME"):
        root = os.environ.get(env_name)
        if root:
            add(os.path.join(root, "opencode", "auth.json"))
    agent_dirs = [os.path.join(home, ".pi", "agent")]
    if os.environ.get("PI_CODING_AGENT_DIR"):
        agent_dirs.append(os.environ["PI_CODING_AGENT_DIR"])
    for directory in agent_dirs:
        add(os.path.join(directory, "auth.json"))
        add(os.path.join(directory, "mcp-auth.json"))
    for subdir in ("antigravity-cli", "antigravity", "antigravity-ide"):
        add(os.path.join(home, ".gemini", subdir, "antigravity-oauth-token"))
    add(os.environ.get("CREDENTIAL_GUARD_VALUES_FILE"))
    return paths


# URL schemes have at least 2 characters before "://" (RFC 3986), so single-letter
# Windows drive prefixes like "C://..." are not mistaken for URLs.
_URL_SCHEME_RE = re.compile(r"(?:^|=)[A-Za-z][A-Za-z0-9+.-]+://")
_WIN_EXTENDED_DRIVE_RE = re.compile(r"^[\\/]{2}[?.][\\/][A-Za-z]:")
_IS_WINDOWS = os.name == "nt"


def _file_url_to_local_path(raw: str) -> str | None:
    """Convert a local ``file:///...`` URL to a filesystem path, else ``None``."""
    if raw.lower().startswith("file:///"):
        rest = raw[7:]
        if _IS_WINDOWS and len(rest) >= 3 and rest[1].isalpha() and rest[2] == ":":
            return rest[1:]
        return rest
    return None


def _is_unc_path(raw: str) -> bool:
    """True for Windows UNC / network share paths (e.g. ``//host/share``, ``\\\\host\\share``).

    On Windows, passing a UNC path to ``os.path.realpath()`` / ``Path.resolve()`` /
    ``Path.exists()`` triggers a synchronous SMB/MUP network lookup that can hang
    until TCP timeout. Local extended-length drive paths (``\\\\?\\C:\\...``) stay
    resolvable. On POSIX, ``//path`` is a local path and must still be resolved.
    """
    if not _IS_WINDOWS or len(raw) < 2:
        return False
    if raw[0] in "/\\" and raw[1] in "/\\":
        return not bool(_WIN_EXTENDED_DRIVE_RE.match(raw))
    return False


def _skip_fs_resolve(raw: str) -> bool:
    """True when ``raw`` is a URL or Windows UNC path that must not hit the filesystem."""
    return bool(_URL_SCHEME_RE.search(raw)) or _is_unc_path(raw)


def _is_client_credential_path(path: str | None) -> bool:
    if not path:
        return False
    raw = path.strip().strip("\"'")
    if not raw:
        return False
    local_from_file_url = _file_url_to_local_path(raw)
    if local_from_file_url is not None:
        raw = local_from_file_url
    if _skip_fs_resolve(raw):
        return False
    try:
        resolved = os.path.realpath(_expanduser_safe(raw))
    except (OSError, RuntimeError, ValueError):
        return False
    return resolved in _client_credential_paths()


def _is_sensitive_path(path: str | None) -> bool:
    """True for credential basenames, and for symlinks whose target is one."""
    if not path:
        return False
    if _is_client_credential_path(path):
        return True
    raw = path.strip().strip("\"'")
    name = _basename(path)
    parts = [part for part in raw.replace("\\", "/").split("/") if part]
    parent = parts[-2] if len(parts) >= 2 else ""
    if _name_is_sensitive(name, parent):
        return True
    local_from_file_url = _file_url_to_local_path(raw)
    if local_from_file_url is not None:
        raw = local_from_file_url
    if not raw or _skip_fs_resolve(raw):
        return False
    try:
        expanded = _expanduser_safe(raw)
        resolved = Path(expanded).resolve()
        if _name_is_sensitive(resolved.name, resolved.parent.name):
            return True
    except (OSError, RuntimeError, ValueError):
        pass
    return False


def _is_sensitive_path_in_context(path: str | None, payload: dict | None) -> bool:
    """Check a path as written and relative to the caller's workspace."""
    if _is_sensitive_path(path):
        return True
    if not path or payload is None:
        return False
    raw = path.strip().strip("\"'")
    if not raw or _skip_fs_resolve(raw) or Path(raw).is_absolute():
        return False
    bases: list[str] = []
    cwd = payload.get("cwd")
    if isinstance(cwd, str) and cwd:
        bases.append(cwd)
    roots = payload.get("workspace_roots")
    if isinstance(roots, list):
        bases.extend(root for root in roots if isinstance(root, str) and root)
    return any(
        _is_sensitive_path(str(Path(base) / raw)) for base in bases
    )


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
) + tuple(f".env.{extension}" for extension in sorted(SAFE_GLOB_EXTENSIONS))


def _one_glob_can_match_sensitive(pat: str) -> bool:
    p = pat.replace("\\", "/").strip()
    if not p:
        return True
    base = p.split("/")[-1] or p
    low = base.lower()
    # Tool backends such as ripgrep interpret a leading '!' as negation:
    # ``!*.txt`` includes nearly everything else, including credential files.
    if p.startswith("!") or low.startswith("!"):
        return True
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
    # A safe final extension is insufficient: ``*.txt`` also matches the
    # protected basename ``.env.txt``. Check actual glob semantics first;
    # ``[!.]*.txt`` excludes that overlap and remains useful.
    if any(c in base for c in "*?[]") and any(
        fnmatch.fnmatchcase(probe, low) for probe in _GLOB_SENSITIVITY_PROBES
    ):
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
    raw_str = _expanduser_safe(path.strip().strip("\"'"))
    if not raw_str or _skip_fs_resolve(raw_str):
        return None
    raw = Path(raw_str)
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
        except (OSError, ValueError):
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
        auth_paths = _client_credential_paths()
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


def _glob_matches_name(pattern: str, name: str) -> bool:
    """True if ``pattern`` (after brace expansion) can match basename ``name``."""
    low_name = name.lower()
    for expanded in _brace_expand(pattern):
        p = expanded.replace("\\", "/").strip()
        if not p or p.startswith("!"):
            return True
        base = p.split("/")[-1] or p
        if fnmatch.fnmatchcase(low_name, base.lower()):
            return True
    return False


def _search_paths(payload: dict, tool_input: dict) -> list[str]:
    paths = [
        value
        for source in (payload, tool_input)
        for key in FILE_PATH_KEYS
        if isinstance(value := source.get(key), str) and value
    ]
    if not paths:
        cwd = payload.get("cwd")
        if isinstance(cwd, str) and cwd:
            paths = [cwd]
        else:
            roots = payload.get("workspace_roots") or []
            paths = [r for r in roots if isinstance(r, str)] or [str(Path.cwd())]
    return paths


def _search_hits_configured_path(
    paths: list[str], payload: dict, pat: str
) -> str | None:
    """Block filtered searches whose root and glob reach a scoped/configured secret."""
    protected_paths = [Path(p) for p in _client_credential_paths()]
    matched_scoped_names = [n for n in SCOPED_SENSITIVE_NAMES if _glob_matches_name(pat, n)]
    for p in paths:
        resolved = _resolve_existing(p, payload)
        try:
            if resolved is not None:
                root = resolved.resolve()
            else:
                raw_str = _expanduser_safe(p.strip().strip("\"'"))
                if not raw_str or _skip_fs_resolve(raw_str):
                    continue
                raw = Path(raw_str)
                if raw.is_absolute():
                    root = raw.resolve()
                elif isinstance(payload.get("cwd"), str) and payload["cwd"]:
                    root = (Path(payload["cwd"]) / raw).resolve()
                else:
                    continue
        except (OSError, RuntimeError, ValueError):
            return "sensitive_glob"
        for protected in protected_paths:
            if protected == root or protected.is_relative_to(root):
                if _glob_matches_name(pat, protected.name):
                    return "sensitive_glob"
        if matched_scoped_names:
            if root.name.lower() in SCOPED_SENSITIVE_DIRS:
                return "sensitive_glob"
            if root.is_dir():
                for d in SCOPED_SENSITIVE_DIRS:
                    for n in matched_scoped_names:
                        if (root / d / n).exists():
                            return "sensitive_glob"
    return None


def _search_hits_sensitive(payload: dict, tool: str) -> str | None:
    """Return a rule name if the search call should be denied, else None.

    - glob tool: never tree-walk; judge the file pattern and configured paths.
    - grep/ripgrep tool: when a safe file-selection pattern is present, check
      configured protected paths and otherwise allow without a tree walk;
      unfiltered or unsafe-pattern searches fall back to the tree walk.
    """
    tl = tool.lower()
    if tl not in {"grep", "glob", "ripgrep"}:
        return None
    tool_input = _tool_input_dict(payload.get("tool_input"))
    pat = None
    for key in ("include", "glob", "glob_pattern", "globPattern"):
        v = tool_input.get(key)
        if isinstance(v, str) and v.strip():
            pat = v
            break
    if pat is None and tl == "glob":
        v = tool_input.get("pattern")
        if isinstance(v, str) and v.strip():
            pat = v

    paths = _search_paths(payload, tool_input)

    if tl == "glob":
        if pat is None:
            return None
        if _glob_can_match_sensitive(pat):
            return "sensitive_glob"
        return _search_hits_configured_path(paths, payload, pat)

    # grep / ripgrep: source-only file pattern selected -> check configured
    # protected paths without walking the whole tree.
    if pat is not None and not _glob_can_match_sensitive(pat):
        return _search_hits_configured_path(paths, payload, pat)

    for p in paths:
        resolved = _resolve_existing(p, payload)
        if resolved is not None and _tree_has_sensitive(resolved):
            return "search_tree"
    return None


def _walk_paths(
    obj: Any, out: list[str], *, skip_keys: frozenset[str] = frozenset()
) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in skip_keys:
                continue
            if isinstance(v, str) and v:
                if k in PATHISH_KEYS or _is_sensitive_path(v):
                    out.append(v)
            _walk_paths(v, out, skip_keys=skip_keys)
    elif isinstance(obj, list):
        for item in obj:
            _walk_paths(item, out, skip_keys=skip_keys)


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
    # In grep/ripgrep, ``pattern`` is the searched text regex, not a file path.
    skip = frozenset({"pattern"}) if _tool_name(payload).lower() in {"grep", "ripgrep"} else frozenset()
    _walk_paths(tool_input, out, skip_keys=skip)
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


def _token_matches_keyname_pattern(tok: str) -> bool:
    """``^[A-Za-z0-9_]+=`` style key-name regex, nothing after the ``=``."""
    t = tok.strip().strip("'\"")
    return bool(re.fullmatch(r"\^\[[A-Za-z0-9_\-]+\]\+=", t))


def _stage_is_keyname_grep(toks: list[str], *, allow_nonprinting: bool = False) -> bool:
    """Recognize only ``grep [output flags] KEYNAME_RE FILE...``.

    The key-name expression must be the pattern operand, not an additional
    filename. Options taking separate arguments (notably ``-e`` and ``-f``)
    are outside this deliberately small sanctioned grammar.
    """
    idx = _stage_head_index(toks)
    verb = _stage_head(toks)
    if idx is None or verb not in GREP_VERBS:
        return False
    long_flags = {
        "--only-matching": "o", "--extended-regexp": "E", "--ignore-case": "i",
        "--fixed-strings": "F", "--count": "c", "--quiet": "q",
        "--files-with-matches": "l", "--files-without-match": "L",
    }
    flags: set[str] = set()
    args = toks[idx + 1:]
    i = 0
    while i < len(args) and args[i].startswith("-"):
        arg = args[i]
        if arg == "--":
            i += 1
            break
        if arg.startswith("--"):
            if arg not in long_flags:
                return False
            flags.add(long_flags[arg])
        elif re.fullmatch(r"-[oEiFcqlL]+", arg) and ("L" not in arg or verb == "grep"):
            flags.update(arg[1:])
        else:
            return False
        i += 1
    if i >= len(args) or args[i].startswith("-"):
        return False
    files = args[i + 1:]
    if files[:1] == ["--"]:
        files = files[1:]
    if any(file.startswith("-") for file in files):
        return False
    if allow_nonprinting and flags & {"c", "q", "l", "L"}:
        return True
    return "o" in flags and bool(files) and _token_matches_keyname_pattern(args[i])


def _stage_is_sort_unique(toks: list[str]) -> bool:
    idx = _stage_head_index(toks)
    if idx is None or toks[idx].rsplit("/", 1)[-1] != "sort":
        return False
    args = toks[idx + 1:]
    return bool(args) and all(arg in {"-u", "--unique"} for arg in args)


def _is_blessed_keyname_pipeline(command: str) -> bool:
    if re.search(r"[<>]", command):
        return False
    stages = _pipeline_stages(command)
    if len(stages) < 2:
        return False
    final = stages[-1]
    if _stage_is_sort_unique(final):
        return all(_stage_is_keyname_grep(s) for s in stages[:-1])
    return False


def _is_blessed_keyname_shell(command: str) -> bool:
    """Allow only non-printing / key-name-only grep style reads.

    - ``grep/rg -c|-q|-l|-L`` (count / boolean / filename output): any pattern.
    - ``grep/rg -o`` with the key-name regex as its actual pattern operand.
    - ``grep -oE '^[A-Za-z0-9_]+=' FILE | sort -u``.
    Other pipelines, including ``cut``, and redirections are never blessed.
    """
    if not command.strip():
        return False
    tokens = _shell_tokens(command)
    if not any(t.rsplit("/", 1)[-1] in GREP_VERBS for t in tokens):
        return False
    if re.search(r"(?i)Select-String", command):
        return False
    if _is_single_command(command):
        return _stage_is_keyname_grep(tokens, allow_nonprinting=True)
    return _is_blessed_keyname_pipeline(command)


def _invokes_verb(command: str, verbs: set[str]) -> bool:
    for stage in _pipeline_stages(command):
        head = _stage_head(stage)
        if head in verbs:
            return True
    return False


def _command_mentions_sensitive(command: str, payload: dict | None = None) -> bool:
    tokens = set(_shell_tokens(command))
    tokens.update(re.findall(r"[^\s\"';|&<>]+", command))
    for tok in tokens:
        if (
            ":" in tok
            and not _URL_SCHEME_RE.search(tok)
            and _is_sensitive_path_in_context(tok.split(":", 1)[-1], payload)
        ):
            return True
        if _is_sensitive_path_in_context(tok, payload):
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


def _is_filename_inventory(command: str) -> bool:
    """Recognize simple ripgrep file inventories with literal exclude globs."""
    if not command.startswith("rg ") or re.search(r"[$\x60;&|<>\\(){}\r\n]", command):
        return False
    try:
        args = iter(shlex.split(command))
    except ValueError:
        return False
    if next(args, None) != "rg":
        return False
    inventory_flags = {"--hidden", "--no-config"}
    mode = next(args, None)
    while mode in inventory_flags:
        mode = next(args, None)
    if mode != "--files":
        return False
    for arg in args:
        if arg in inventory_flags:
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


def _classify_command(command: str, payload: dict | None = None) -> tuple[bool, str | None]:
    """Return ``(blocked, rule)`` for a shell command."""
    if not command.strip():
        return False, None
    if _is_blessed_keyname_shell(command):
        return False, "blessed_allow"
    if _is_filename_inventory(command):
        return False, "filename_inventory"
    if ENV_DUMP_RE.search(command):
        return True, "env_dump"

    if not _command_mentions_sensitive(command, payload):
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

    # Output masking is only a backstop. Every other command mentioning a
    # credential path is denied, including compound commands and file
    # operations that could move the value source out of the redactor's view.
    return True, "command_mention"


def _command_targets_sensitive(command: str) -> bool:
    """Back-compat shim: True when the command should be blocked."""
    return _classify_command(command)[0]


def _deny(reason: str | None = None) -> dict:
    search_denial = reason in {"search_tree", "sensitive_glob"}
    return {
        "permission": "deny",
        "user_message": SEARCH_USER_MSG if search_denial else USER_MSG,
        "agent_message": SEARCH_AGENT_MSG if search_denial else AGENT_MSG,
    }


def _allow() -> dict:
    return {"permission": "allow"}


def _tool_name(payload: dict) -> str:
    return str(payload.get("tool_name") or payload.get("tool") or "")


def _decide(payload: dict) -> tuple[dict, str | None]:
    """Return ``(decision, rule)`` where rule describes the fired policy."""
    tool = _tool_name(payload)

    tool_input = _tool_input_dict(payload.get("tool_input"))
    for p in _paths_from_payload(payload):
        if _is_sensitive_path_in_context(p, payload):
            # Some adapters expose a search filter as a path-like nested
            # string. Keep the original path_read audit rule, but give a
            # useful file-filter retry when that exact string is the filter.
            if tool.lower() in {"grep", "glob", "ripgrep"}:
                fields = ("include", "glob", "glob_pattern", "globPattern")
                if tool.lower() == "glob":
                    fields += ("pattern",)
                if any(p == tool_input.get(field) for field in fields):
                    return _deny("sensitive_glob"), "path_read"
            return _deny("path_read"), "path_read"

    # Glob/Grep of credential files by pattern even when path is a directory.
    for key in ("glob_pattern", "glob", "pattern"):
        v = tool_input.get(key)
        if isinstance(v, str) and _is_sensitive_glob(v) and key != "pattern":
            return _deny("sensitive_glob"), "sensitive_glob"

    rule = _search_hits_sensitive(payload, tool)
    if rule:
        return _deny(rule), rule

    attachments = payload.get("attachments")
    if isinstance(attachments, list):
        for att in attachments:
            if isinstance(att, dict) and _is_sensitive_path(att.get("file_path")):
                return _deny("path_read"), "path_read"

    command = _command_from_payload(payload)
    if command:
        blocked, crule = _classify_command(command, payload)
        if blocked:
            return _deny(crule), crule
        if crule:
            rule = crule

    prompt_files = payload.get("files") or payload.get("file_paths")
    if isinstance(prompt_files, list):
        for p in prompt_files:
            if isinstance(p, str) and _is_sensitive_path_in_context(p, payload):
                return _deny("path_read"), "path_read"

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


def _is_plain_path(value: str) -> bool:
    """True for a filesystem path. A path is not itself a credential.

    ``PWD`` and ``OLDPWD`` are long paths whose names also contain ``pwd``,
    so without this check every ``pwd`` result is treated as a leaked secret.
    """
    if value.startswith(("~/", "/", "./", "../")):
        return True
    return len(value) >= 3 and value[0].isalpha() and value[1] == ":" and value[2] in "\\/"


def _looks_secret(value: str) -> bool:
    """True when the value itself looks like a secret, whatever the key.

    Deliberately conservative so plain config (model ids like
    ``example-chat-model``, ``http://host:port/v1`` URLs, file paths) is
    left readable instead of masked to ``***`` everywhere.
    """
    if _is_plain_path(value):
        return False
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
            # Only secret-shaped entries are scrubbed: masking every
            # KEY=value (model ids, local URLs, paths) trains agents to
            # reach for encoding bypasses for plain config. The path
            # block — not this scrubber — is the security boundary.
            _absorb_kv_file(os.path.join(dirpath, fn), out)


# Each hook is a fresh process, so an in-memory value cache cannot hit.
# CREDENTIAL_GUARD_NO_CACHE remains an accepted legacy no-op.


def _absorb_kv_file(path: str, out: set[str]) -> None:
    try:
        if os.path.islink(path) or not os.path.isfile(path):
            return
        if os.path.getsize(path) > REDACT_MAX_FILE_BYTES:
            return
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            content = fh.read()
    except OSError:
        return
    for line in content.splitlines():
        m = _KV_LINE_RE.match(line)
        if not m:
            continue
        key = m.group(1)
        value = _clean_value(m.group(2))
        if _keep_value(value) and (_is_secret_key(key) or _looks_secret(value)):
            out.add(value)


def _collect_secret_values(cwd: str | None, values_file: str | None) -> set[str]:
    scan_project = os.environ.get("CREDENTIAL_GUARD_PROJECT_SCAN") != "0"
    if not scan_project and not values_file:
        raise ValueError(
            "CREDENTIAL_GUARD_PROJECT_SCAN=0 requires an explicit values file"
        )
    values: set[str] = set()
    deadline = time.monotonic() + REDACT_WALK_BUDGET_S
    if scan_project and isinstance(cwd, str) and cwd:
        _scavenge_dir(os.path.abspath(cwd), values, deadline)
    if values_file:
        with open(os.path.abspath(values_file), "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                value = line.rstrip("\n")
                if _keep_value(value):
                    values.add(value)
    # Environment values are never cached or persisted. Keep this collection
    # consistent with Codex's post-tool withholding policy.
    for name, value in os.environ.items():
        if _is_secret_key(name) and _keep_value(value) and _looks_secret(value):
            values.add(value)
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
