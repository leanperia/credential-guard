#!/usr/bin/env python3
"""Unit checks for credential_guard.py and the Cursor wrapper — never prints secret values."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
GUARD = ROOT / "credential_guard.py"
CURSOR_SH = ROOT / "run_guard.sh"
OPENCODE_TS = ROOT / "opencode" / "credential-guard.ts"
PY = sys.executable
DUMMY = ROOT / "fixtures" / ".env.dummy"
SECOND_FIXTURE = DUMMY.with_name(".env.local")


def run_guard(payload: dict) -> tuple[int, dict]:
    p = subprocess.run(
        [PY, str(GUARD)],
        input=json.dumps(payload).encode("utf-8"),
        capture_output=True,
    )
    out = p.stdout.decode("utf-8", "replace").strip()
    try:
        body = json.loads(out) if out else {}
    except json.JSONDecodeError:
        body = {"_raw": out, "_err": p.stderr.decode("utf-8", "replace")}
    return p.returncode, body


def run_sh(script: Path, payload: dict) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [str(script)],
        input=json.dumps(payload).encode("utf-8"),
        capture_output=True,
    )


def run_guard_env(payload: dict, extra_env: dict) -> tuple[int, dict]:
    env = dict(os.environ)
    env.update(extra_env)
    p = subprocess.run(
        [PY, str(GUARD)],
        input=json.dumps(payload).encode("utf-8"),
        capture_output=True,
        env=env,
    )
    out = p.stdout.decode("utf-8", "replace").strip()
    try:
        body = json.loads(out) if out else {}
    except json.JSONDecodeError:
        body = {"_raw": out, "_err": p.stderr.decode("utf-8", "replace")}
    return p.returncode, body


def run_redact(
    text: str,
    cwd: Path | None = None,
    values_file: Path | None = None,
    home: Path | None = None,
    extra_env: dict | None = None,
) -> tuple[int, str]:
    args = [PY, str(GUARD), "--redact"]
    if cwd is not None:
        args += ["--cwd", str(cwd)]
    if values_file is not None:
        args += ["--values-file", str(values_file)]
    env = dict(os.environ)
    if home is not None:
        env["HOME"] = str(home)
    if extra_env:
        env.update(extra_env)
    p = subprocess.run(
        args, input=text.encode("utf-8"), capture_output=True, env=env
    )
    return p.returncode, p.stdout.decode("utf-8", "replace")


sys.path.insert(0, str(ROOT))
import credential_guard as CG  # noqa: E402


def expect(name: str, ok: bool, detail: str = "") -> None:
    status = "PASS" if ok else "FAIL"
    print(f"[{status}] {name}" + (f" — {detail}" if detail else ""))
    if not ok:
        raise SystemExit(1)


def main() -> int:
    expect("dummy fixture exists", DUMMY.is_file())

    rc, body = run_guard(
        {
            "hook_event_name": "beforeReadFile",
            "file_path": str(DUMMY),
            "content": "redacted-for-test",
        }
    )
    expect(
        "custom beforeReadFile denies .env.dummy",
        rc == 2 and body.get("permission") == "deny",
        f"rc={rc} body_keys={list(body)}",
    )

    rc, body = run_guard(
        {
            "hook_event_name": "beforeShellExecution",
            "command": f'cat "{DUMMY}"',
        }
    )
    expect(
        "custom beforeShellExecution denies cat .env.dummy",
        rc == 2 and body.get("permission") == "deny",
    )

    rc, body = run_guard(
        {
            "hook_event_name": "beforeShellExecution",
            "command": f'xxd "{DUMMY}"',
        }
    )
    expect(
        "custom beforeShellExecution denies xxd .env.dummy",
        rc == 2 and body.get("permission") == "deny",
    )

    rc, body = run_guard(
        {"hook_event_name": "beforeShellExecution", "command": "uptime"}
    )
    expect(
        "custom allows unrelated shell",
        rc == 0 and body.get("permission") == "allow",
    )

    rc, body = run_guard(
        {
            "hook_event_name": "beforeShellExecution",
            "command": "grep -oE '^[A-Za-z0-9_]+=' .env.local",
        }
    )
    expect(
        "custom allows key-name-only grep -oE",
        rc == 0 and body.get("permission") == "allow",
    )

    rc, body = run_guard(
        {
            "hook_event_name": "beforeShellExecution",
            "command": "grep '^[A-Za-z0-9_]+=' .env.local",
        }
    )
    expect(
        "custom denies grep of .env.local without -o",
        rc == 2 and body.get("permission") == "deny",
    )

    rc, body = run_guard(
        {
            "hook_event_name": "preToolUse",
            "tool_name": "Grep",
            "tool_input": {
                "path": str(SECOND_FIXTURE),
                "pattern": "^[A-Za-z0-9_]+=",
            },
        }
    )
    expect(
        "preToolUse Grep of .env.local denied even with keyname pattern",
        rc == 2 and body.get("permission") == "deny",
        f"rc={rc} perm={body.get('permission')}",
    )

    rc, body = run_guard(
        {
            "hook_event_name": "preToolUse",
            "tool_name": "Read",
            "tool_input": {"file_path": str(DUMMY)},
        }
    )
    expect(
        "custom preToolUse Read denies .env.dummy",
        rc == 2 and body.get("permission") == "deny",
    )

    rc, body = run_guard(
        {
            "hook_event_name": "preToolUse",
            "tool_name": "read",
            "tool_input": {"filePath": str(DUMMY)},
        }
    )
    expect(
        "OpenCode-style filePath camelCase is denied",
        rc == 2 and body.get("permission") == "deny",
        f"rc={rc} perm={body.get('permission')}",
    )

    rc, body = run_guard(
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": f"cat {DUMMY}"},
        }
    )
    expect(
        "Claude-style Bash cat of .env.dummy is denied",
        rc == 2 and body.get("permission") == "deny",
    )

    rc, body = run_guard(
        {
            "hook_event_name": "preToolUse",
            "tool_name": "Grep",
            "cwd": str(ROOT),
            "tool_input": {
                "path": str(DUMMY.parent),
                "pattern": "^[A-Za-z0-9_]+=",
            },
        }
    )
    expect(
        "preToolUse Grep of directory that contains .env.dummy is denied",
        rc == 2 and body.get("permission") == "deny",
        f"rc={rc} perm={body.get('permission')}",
    )

    rc, body = run_guard(
        {
            "hook_event_name": "preToolUse",
            "tool_name": "Grep",
            "cwd": str(ROOT),
            "tool_input": {
                "path": str(DUMMY.parent),
                "pattern": "credential_guard",
                "glob": "[!.]*.md",
            },
        }
    )
    expect(
        "preToolUse Grep with hidden-excluding *.md glob is allowed",
        rc == 0 and body.get("permission") == "allow",
        f"rc={rc} perm={body.get('permission')}",
    )

    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        link = tmp_path / "notes.txt"
        link.symlink_to(DUMMY)
        rc, body = run_guard(
            {
                "hook_event_name": "preToolUse",
                "tool_name": "Read",
                "tool_input": {"file_path": str(link)},
            }
        )
        expect(
            "Read of symlink to .env.dummy is denied",
            rc == 2 and body.get("permission") == "deny",
            f"rc={rc} perm={body.get('permission')}",
        )

    rc, body = run_guard(
        {
            "hook_event_name": "preToolUse",
            "tool_name": "Read",
            "tool_input": {"file_path": str(Path.home() / ".aws" / "credentials")},
        }
    )
    expect(
        "Read of .aws/credentials is denied",
        rc == 2 and body.get("permission") == "deny",
    )

    rc, body = run_guard(
        {
            "hook_event_name": "preToolUse",
            "tool_name": "StrReplace",
            "tool_input": {
                "path": str(GUARD),
                "old_string": "x",
                "new_string": "y",
            },
        }
    )
    expect(
        "preToolUse allows edits to the guard script itself",
        rc == 0 and body.get("permission") == "allow",
        f"rc={rc} perm={body.get('permission')}",
    )

    # --- scoped rule: opencode's credential store ---
    # Built from parts so this file never names a live credential path whole.
    oc_auth_home = os.path.join("~", ".local", "share", "opencode", "auth.json")
    oc_auth_abs = os.path.join(
        os.path.expanduser("~"), ".local", "share", "opencode", "auth.json"
    )
    expect(
        "scoped: ~ opencode auth.json is sensitive",
        CG._is_sensitive_path(oc_auth_home) is True,
    )
    expect(
        "scoped: absolute opencode auth.json is sensitive",
        CG._is_sensitive_path(oc_auth_abs) is True,
    )
    expect(
        "scoped: auth.json under a project dir is NOT sensitive",
        CG._is_sensitive_path(
            os.path.join("~", "projects", "opencode", "auth.json")
        )
        is False,
    )
    expect(
        "scoped: auth.json in the repo root is NOT sensitive",
        CG._is_sensitive_path(str(ROOT / "auth.json")) is False,
    )

    rc, body = run_guard(
        {
            "hook_event_name": "preToolUse",
            "tool_name": "read",
            "tool_input": {"filePath": oc_auth_abs},
        }
    )
    expect(
        "OpenCode read of opencode auth.json is denied",
        rc == 2 and body.get("permission") == "deny",
        f"rc={rc} perm={body.get('permission')}",
    )

    rc, body = run_guard(
        {
            "hook_event_name": "beforeShellExecution",
            "command": f'cat "{oc_auth_abs}"',
        }
    )
    expect(
        "shell cat of opencode auth.json is denied",
        rc == 2 and body.get("permission") == "deny",
        f"rc={rc} perm={body.get('permission')}",
    )

    empty = subprocess.run([PY, str(GUARD)], input=b"", capture_output=True)
    expect(
        "empty stdin fail-closed",
        empty.returncode == 2,
        f"rc={empty.returncode}",
    )

    cursor = run_sh(
        CURSOR_SH,
        {
            "hook_event_name": "preToolUse",
            "tool_name": "Grep",
            "tool_input": {"path": str(DUMMY), "pattern": "^[A-Za-z0-9_]+="},
        },
    )
    cursor_body = json.loads(cursor.stdout.decode("utf-8", "replace").strip() or "{}")
    expect(
        "Cursor wrapper denies Grep of .env.dummy",
        cursor.returncode == 2 and cursor_body.get("permission") == "deny",
        f"rc={cursor.returncode}",
    )

    # --- regression: bare '~<digits>' prose must not crash the guard ---
    # pathlib.Path('~7').expanduser() raised RuntimeError ("Could not
    # determine home directory."); os.path.expanduser('~7') is a no-op.
    expect("'~7' is not treated as a home path", CG._is_sensitive_path("~7") is False)
    expect("'~7' is left unexpanded", CG._expanduser_safe("~7") == "~7")
    expect(
        "nonexistent '~user' is left unexpanded",
        CG._expanduser_safe("~no_such_user_xyz/notes") == "~no_such_user_xyz/notes",
    )

    rc, body = run_guard(
        {
            "hook_event_name": "beforeShellExecution",
            "command": 'gh pr comment 12 --body "Writes paused for ~7 minutes"',
        }
    )
    expect(
        "~7 prose command does not crash the guard",
        rc == 0 and body.get("permission") == "allow",
        f"rc={rc} perm={body.get('permission')} err={body.get('_err', '')[:120]}",
    )

    # Genuine home-relative credential paths stay sensitive. Names are split
    # so this test file itself does not trip the guard's edit scan.
    env_name = "." + "env"
    expect(
        "genuine ~/<dotenv> is still sensitive",
        CG._is_sensitive_path("~/" + env_name) is True,
    )
    expect(
        "genuine ~/.ssh id_rsa is still sensitive",
        CG._is_sensitive_path("~/.ssh/" + "id_" + "rsa") is True,
    )
    if os.path.isdir("/root"):
        expect(
            "~root/... expands for a real user",
            CG._expanduser_safe("~root/notes").startswith("/root/"),
        )

    # --- Tier-1: pattern-based search-tool judgement ---
    expect("glob *.py can match .env.py", CG._glob_can_match_sensitive("*.py") is True)
    expect(
        "glob *.{py,sh,md} can match hidden credentials",
        CG._glob_can_match_sensitive("*.{py,sh,md}") is True,
    )
    expect(
        "glob tests/*.py can match hidden credentials",
        CG._glob_can_match_sensitive("tests/*.py") is True,
    )
    expect(
        "glob src/**/*.py can match hidden credentials",
        CG._glob_can_match_sensitive("src/**/*.py") is True,
    )
    expect(
        "hidden-excluding source glob is non-sensitive",
        CG._glob_can_match_sensitive("src/**/[!.]*.py") is False,
    )
    expect("glob * is sensitive", CG._glob_can_match_sensitive("*") is True)
    expect("glob **/* is sensitive", CG._glob_can_match_sensitive("**/*") is True)
    expect(
        "glob *.{py,env} is sensitive",
        CG._glob_can_match_sensitive("*.{py,env}") is True,
    )
    expect("glob *.json is sensitive", CG._glob_can_match_sensitive("*.json") is True)
    expect("glob .env* is sensitive", CG._glob_can_match_sensitive(".env*") is True)

    rc, body = run_guard(
        {
            "hook_event_name": "preToolUse",
            "tool_name": "glob",
            "cwd": str(ROOT),
            "tool_input": {"path": str(ROOT), "pattern": "AGENTS.md"},
        }
    )
    expect(
        "glob AGENTS.md allowed with fixtures/.env.dummy present",
        rc == 0 and body.get("permission") == "allow",
        f"rc={rc} perm={body.get('permission')}",
    )

    rc, body = run_guard(
        {
            "hook_event_name": "preToolUse",
            "tool_name": "glob",
            "cwd": str(ROOT),
            "tool_input": {"path": str(ROOT), "pattern": "**/.env*"},
        }
    )
    expect(
        "glob **/.env* denied",
        rc == 2 and body.get("permission") == "deny",
        f"rc={rc} perm={body.get('permission')}",
    )

    with tempfile.TemporaryDirectory() as stmp:
        stmp_path = Path(stmp)
        (stmp_path / ".env").write_text("KEY=value\n", encoding="utf-8")
        for inc, want in (
            ("*.py", "deny"),
            ("*.{py,sh,md}", "deny"),
            ("[!.]*.py", "allow"),
            ("[!.]*.{py,sh,md}", "allow"),
            ("!*.txt", "deny"),
            ("*", "deny"),
            ("*.json", "deny"),
        ):
            rc, body = run_guard(
                {
                    "hook_event_name": "preToolUse",
                    "tool_name": "grep",
                    "cwd": str(stmp_path),
                    "tool_input": {
                        "path": str(stmp_path),
                        "pattern": "KEY",
                        "include": inc,
                    },
                }
            )
            got = body.get("permission")
            expect(
                f"grep include={inc} -> {want}",
                rc == (0 if want == "allow" else 2) and got == want,
                f"rc={rc} perm={got}",
            )

        env_file = stmp_path / ".env"
        cmd_prefix = {"hook_event_name": "beforeShellExecution"}

        rc, body = run_guard(
            {**cmd_prefix, "command": f"grep -c '^KEY=' {env_file}"}
        )
        expect(
            "grep -c on env file allowed",
            rc == 0 and body.get("permission") == "allow",
            f"rc={rc} perm={body.get('permission')}",
        )

        rc, body = run_guard({**cmd_prefix, "command": f"grep -q '^K=' {env_file}"})
        expect(
            "grep -q on env file allowed",
            rc == 0 and body.get("permission") == "allow",
            f"rc={rc} perm={body.get('permission')}",
        )

        rc, body = run_guard(
            {
                **cmd_prefix,
                "command": f'grep -iE "ARM" {env_file} | cut -d= -f1',
            }
        )
        expect(
            "grep ... | cut -d= -f1 denied: non-delimited lines can leak",
            rc == 2 and body.get("permission") == "deny",
            f"rc={rc} perm={body.get('permission')}",
        )

        rc, body = run_guard({**cmd_prefix, "command": f"grep ARM {env_file}"})
        expect(
            "grep without cut denied when gate off",
            rc == 2 and body.get("permission") == "deny",
            f"rc={rc} perm={body.get('permission')}",
        )

        rc, body = run_guard_env(
            {**cmd_prefix, "command": f"grep ARM {env_file}"},
            {"GUARD_REDACT_ACTIVE": "1"},
        )
        expect(
            "grep with values output denied even when gate on",
            rc == 2 and body.get("permission") == "deny",
            f"rc={rc} perm={body.get('permission')}",
        )

        rc, body = run_guard({**cmd_prefix, "command": f"cat {env_file}"})
        expect(
            "cat env file denied when gate off",
            rc == 2 and body.get("permission") == "deny",
            f"rc={rc} perm={body.get('permission')}",
        )
        rc, body = run_guard_env(
            {**cmd_prefix, "command": f"cat {env_file}"},
            {"GUARD_REDACT_ACTIVE": "1"},
        )
        expect(
            "cat env file denied when gate on",
            rc == 2 and body.get("permission") == "deny",
            f"rc={rc} perm={body.get('permission')}",
        )

        gate = {"GUARD_REDACT_ACTIVE": "1"}
        for verb in ("env", "printenv"):
            rc, body = run_guard_env(
                {**cmd_prefix, "command": verb}, gate
            )
            expect(
                f"{verb} denied even when gate on",
                rc == 2 and body.get("permission") == "deny",
                f"rc={rc} perm={body.get('permission')}",
            )

        rc, body = run_guard_env(
            {**cmd_prefix, "command": "ssh host 'cat /srv/.env'"}, gate
        )
        expect(
            "ssh mentioning remote env denied even when gate on",
            rc == 2 and body.get("permission") == "deny",
            f"rc={rc} perm={body.get('permission')}",
        )

        rc, body = run_guard({**cmd_prefix, "command": f"source {env_file}"})
        expect(
            "sourcing env denied when gate off",
            rc == 2 and body.get("permission") == "deny",
            f"rc={rc} perm={body.get('permission')}",
        )
        rc, body = run_guard_env(
            {**cmd_prefix, "command": f"source {env_file}"}, gate
        )
        expect(
            "sourcing env denied when gate on",
            rc == 2 and body.get("permission") == "deny",
            f"rc={rc} perm={body.get('permission')}",
        )

        rc, body = run_guard(
            {**cmd_prefix, "command": f"sed -i s/x/y/ {env_file}"}
        )
        expect(
            "sed -i denied when gate off",
            rc == 2 and body.get("permission") == "deny",
            f"rc={rc} perm={body.get('permission')}",
        )
        rc, body = run_guard_env(
            {**cmd_prefix, "command": f"sed -i s/x/y/ {env_file}"}, gate
        )
        expect(
            "sed -i denied when gate on",
            rc == 2 and body.get("permission") == "deny",
            f"rc={rc} perm={body.get('permission')}",
        )
        rc, body = run_guard_env(
            {**cmd_prefix, "command": f"sed -n 1p {env_file}"}, gate
        )
        expect(
            "sed -n 1p denied even when gate on",
            rc == 2 and body.get("permission") == "deny",
            f"rc={rc} perm={body.get('permission')}",
        )

    # --- redaction mode ---
    import base64

    with tempfile.TemporaryDirectory() as rtmp:
        rtmp_path = Path(rtmp)
        secret = "supersecretvalue123"
        (rtmp_path / ".env").write_text(
            f"API_KEY={secret}\nSHORT=abc\nBOOL=true\n", encoding="utf-8"
        )
        b64v = base64.b64encode(secret.encode()).decode()
        text = (
            f"line API_KEY={secret} tail\n"
            f"encoded={b64v}\n"
            "short=abc\n"
            "bool=true\n"
        )
        rc, out = run_redact(text, cwd=rtmp_path, home=rtmp_path)
        expect(
            "redact wipes plain value",
            rc == 0 and secret not in out and "***" in out,
            f"rc={rc} out={out!r}",
        )
        expect(
            "redact wipes base64 variant", rc == 0 and b64v not in out, f"out={out!r}"
        )
        expect("redact leaves short value", "abc" in out, f"out={out!r}")
        expect("redact leaves boolean", "true" in out, f"out={out!r}")

        vf = rtmp_path / "values.txt"
        vf.write_text("valuesfiletoken42\n", encoding="utf-8")
        rc, out = run_redact(
            "x valuesfiletoken42 y", cwd=rtmp_path, values_file=vf, home=rtmp_path
        )
        expect(
            "redact honors values-file",
            rc == 0 and "valuesfiletoken42" not in out and "***" in out,
            f"rc={rc} out={out!r}",
        )

        rc, out = run_redact(
            "hello",
            cwd=rtmp_path,
            values_file=rtmp_path / "does_not_exist.txt",
            home=rtmp_path,
        )
        expect(
            "redact error path withholds output",
            rc == 1 and "redaction-failed" in out and "hello" not in out,
            f"rc={rc} out={out!r}",
        )

    # Legacy redaction flags must not re-enable credential-path commands.
    gate_on = {"GUARD_REDACT_ACTIVE": "1"}
    env_arg = "/srv/app/.env"
    for cmd in (
        f"grep -n '' {env_arg}",
        f"grep TOKEN {env_arg}",
        f"grep -i secret {env_arg} | head -5",
        f"grep -iE ARM {env_arg} | cut -d= -f1",
        f"grep -o '.*' {env_arg} '^[A-Za-z0-9_]+='",
        f"source {env_arg}; rm {env_arg}; printf '%s\\n' \"$API_KEY\"",
        f"mv {env_arg} moved.txt",
        f"cp {env_arg} /dev/stdout",
    ):
        rc, body = run_guard_env(
            {"hook_event_name": "beforeShellExecution", "command": cmd}, gate_on
        )
        expect(
            f"gate on still denies content grep: {cmd[:32]}…",
            rc == 2 and body.get("permission") == "deny",
            f"rc={rc} perm={body.get('permission')}",
        )
    for cmd in (
        f"grep -oE '^[A-Za-z0-9_]+=' {env_arg} | sort -u",
        f"grep -c '^K=' {env_arg}",
        f"grep -q '^K=' {env_arg}",
    ):
        rc, body = run_guard_env(
            {"hook_event_name": "beforeShellExecution", "command": cmd}, gate_on
        )
        expect(
            f"gate on still allows key-name grep: {cmd[:40]}…",
            rc == 0 and body.get("permission") == "allow",
            f"rc={rc} perm={body.get('permission')}",
        )

    # --- regression: committed templates stay readable ---
    rc, body = run_guard(
        {
            "hook_event_name": "preToolUse",
            "tool_name": "read",
            "tool_input": {"filePath": "/srv/app/.env.example"},
        }
    )
    expect(
        "Read of .env.example is allowed",
        rc == 0 and body.get("permission") == "allow",
        f"rc={rc} perm={body.get('permission')}",
    )
    rc, body = run_guard_env(
        {
            "hook_event_name": "beforeShellExecution",
            "command": "git show HEAD:.env.example",
        },
        gate_on,
    )
    expect(
        "git show of .env.example is allowed",
        rc == 0 and body.get("permission") == "allow",
        f"rc={rc} perm={body.get('permission')}",
    )
    rc, body = run_guard_env(
        {
            "hook_event_name": "beforeShellExecution",
            "command": "git show HEAD:.env",
        },
        gate_on,
    )
    expect(
        "git show of real .env is denied",
        rc == 2 and body.get("permission") == "deny",
        f"rc={rc} perm={body.get('permission')}",
    )

    # --- regression: precise extension-less glob judgement ---
    expect(
        "glob *ses_<id>* is non-sensitive",
        CG._glob_can_match_sensitive("**/*ses_example123*")
        is False,
    )
    expect("glob README is non-sensitive", CG._glob_can_match_sensitive("README") is False)
    expect("glob Makefile is non-sensitive", CG._glob_can_match_sensitive("Makefile") is False)
    expect("glob * still sensitive", CG._glob_can_match_sensitive("*") is True)
    expect("glob **/* still sensitive", CG._glob_can_match_sensitive("**/*") is True)
    expect(
        "glob id_* still sensitive", CG._glob_can_match_sensitive("id_*") is True
    )
    rc, body = run_guard(
        {
            "hook_event_name": "preToolUse",
            "tool_name": "glob",
            "cwd": str(ROOT),
            "tool_input": {
                "path": str(ROOT),
                "pattern": "**/*ses_example123*",
            },
        }
    )
    expect(
        "glob **/*ses_<id>* allowed with fixtures/.env.dummy present",
        rc == 0 and body.get("permission") == "allow",
        f"rc={rc} perm={body.get('permission')}",
    )

    # --- regression: redactor masks secrets, spares plain config ---
    expect("API_KEY is a secret key", CG._is_secret_key("API_KEY") is True)
    expect("AUTH_TOKEN is a secret key", CG._is_secret_key("AUTH_TOKEN") is True)
    expect(
        "DEMO_MODEL is not a secret key",
        CG._is_secret_key("DEMO_MODEL") is False,
    )
    expect("AUTHOR is not a secret key", CG._is_secret_key("AUTHOR") is False)
    expect(
        "model id is not secret-looking",
        CG._looks_secret("example-chat-model") is False,
    )
    expect(
        "local URL is not secret-looking",
        CG._looks_secret("http://127.0.0.1:8080/v1") is False,
    )
    expect(
        "URL with credentials is secret-looking",
        CG._looks_secret("postgres://u:p@host/db") is True,
    )
    expect(
        "mixed-case token is secret-looking",
        CG._looks_secret("Ab3dEf7hIj9kLmN") is True,
    )
    long_path = "/home/example/projects/very-long-workspace-directory-name"
    expect(
        "long filesystem path is not secret-looking",
        CG._looks_secret(long_path) is False,
    )
    expect(
        "long token is still secret-looking",
        CG._looks_secret("a" * 32) is True,
    )
    expect("DB_PWD is a secret key", CG._is_secret_key("DB_PWD") is True)

    with tempfile.TemporaryDirectory() as htmp:
        home = Path(htmp)
        work = home / "work"
        work.mkdir()
        profile = "synthetic-profile-value-403"
        (home / ".env").write_text(f"DEMO_TOKEN={profile}\n", encoding="utf-8")
        rc, out = run_redact(
            f"pwd {long_path}\nprofile {profile}\n",
            cwd=work,
            home=home,
            extra_env={"PWD": long_path, "OLDPWD": long_path + "-old"},
        )
        expect("redact keeps working directory", rc == 0 and long_path in out, f"out={out!r}")
        expect(
            "redact leaves profile secrets to the path block",
            rc == 0 and profile in out,
            f"out={out!r}",
        )

    with tempfile.TemporaryDirectory() as ctmp:
        ctmp_path = Path(ctmp)
        model = "example-chat-model"
        local_url = "http://127.0.0.1:8080/v1"
        token = "synthetic-test-token-99"
        (ctmp_path / ".env").write_text(
            f"DEMO_MODEL={model}\n"
            f"LOCAL_LLM_BASE_URL={local_url}\n"
            f"DEMO_SERVICE_TOKEN={token}\n",
            encoding="utf-8",
        )
        rc, out = run_redact(
            f"model {model} at {local_url} with {token}",
            cwd=ctmp_path,
            home=ctmp_path,
        )
        expect("redact keeps model id", rc == 0 and model in out, f"out={out!r}")
        expect("redact keeps local URL", rc == 0 and local_url in out, f"out={out!r}")
        expect(
            "redact still masks the token",
            rc == 0 and token not in out and "***" in out,
            f"out={out!r}",
        )

        # Encoded bypasses: base64 of a whole prefixed line, rev of a line.
        b64line = base64.b64encode(f"99:DEMO_SERVICE_TOKEN={token}".encode()).decode()
        rc, out = run_redact(
            f"encoded {b64line} tail", cwd=ctmp_path, home=ctmp_path
        )
        expect(
            "redact masks base64 blob decoding to a secret",
            rc == 0 and b64line not in out and "***" in out,
            f"out={out!r}",
        )
        revline = f"99:DEMO_SERVICE_TOKEN={token}"[::-1]
        rc, out = run_redact(
            f"reversed {revline} tail", cwd=ctmp_path, home=ctmp_path
        )
        expect(
            "redact masks reversed secret",
            rc == 0 and token[::-1] not in out and "***" in out,
            f"out={out!r}",
        )
        rc, out = run_redact(
            "nothing sensitive here", cwd=ctmp_path, home=ctmp_path
        )
        expect(
            "redact leaves clean text alone",
            rc == 0 and out == "nothing sensitive here",
            f"out={out!r}",
        )

    # --- regression: denial message names no live credential file ---
    ts_text = OPENCODE_TS.read_text(encoding="utf-8")
    expect(
        "opencode denial message is generic",
        ".env.local" not in ts_text,
    )

    print("\nAll custom-guard unit checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
