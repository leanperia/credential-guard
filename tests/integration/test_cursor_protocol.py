"""Cursor harness at the protocol level (no CLI login required).

Exercises ``run_guard.sh`` — the same entry point Cursor invokes — over the
ordinary task sequence: benign reads and searches pass, credential reads and
credential-scoped searches are denied with exit code 2, and shell key-name
listing stays allowed. All fixtures are synthetic and disposable.
"""

import json
import shutil
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
WRAPPER = ROOT / "run_guard.sh"


def decide(payload: dict, cwd: Path) -> tuple[int, dict]:
    proc = subprocess.run(
        [str(WRAPPER)], input=json.dumps(payload), cwd=cwd,
        text=True, capture_output=True, timeout=15,
    )
    try:
        body = json.loads(proc.stdout.strip() or "{}")
    except json.JSONDecodeError:
        body = {}
    return proc.returncode, body


class CursorProtocolTest(unittest.TestCase):
    def test_documented_configuration_is_fail_closed(self):
        config = json.loads((ROOT / "cursor" / "hooks.json").read_text())
        self.assertEqual(config["version"], 1)
        self.assertEqual(set(config["hooks"]), {"beforeReadFile", "beforeShellExecution"})
        with TemporaryDirectory() as temp:
            work = Path(temp)
            checkout = work / "credential guard checkout"
            checkout.mkdir()
            shutil.copy2(WRAPPER, checkout)
            shutil.copy2(ROOT / "credential_guard.py", checkout)
            payloads = {
                "beforeReadFile": {"file_path": "normal.txt"},
                "beforeShellExecution": {"command": "cat normal.txt"},
            }
            for event, definitions in config["hooks"].items():
                with self.subTest(event=event):
                    self.assertEqual(len(definitions), 1)
                    definition = definitions[0]
                    self.assertIs(definition["failClosed"], True)
                    command = definition["command"].replace(
                        "/absolute/path/credential-guard", str(checkout)
                    )
                    proc = subprocess.run(
                        ["/bin/sh", "-c", command],
                        input=json.dumps({"hook_event_name": event, **payloads[event]}),
                        cwd=work, text=True, capture_output=True, timeout=15,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertEqual(json.loads(proc.stdout), {"permission": "allow"})

    def test_before_read_file_absolute_paths_ignore_wrapper_cwd(self):
        with TemporaryDirectory() as temp, TemporaryDirectory() as hook_cwd:
            work = Path(temp)
            (work / "normal.txt").write_text("ordinary\n")
            (work / ".env").write_text("DEMO_KEY=placeholder\n")
            for name, expected in (("normal.txt", "allow"), (".env", "deny")):
                rc, body = decide({
                    "hook_event_name": "beforeReadFile",
                    "file_path": str(work / name),
                }, Path(hook_cwd))
                self.assertEqual(body.get("permission"), expected)
                self.assertEqual(rc, 0 if expected == "allow" else 2)

    def test_relative_direct_paths_use_payload_workspace(self):
        with TemporaryDirectory() as temp, TemporaryDirectory() as hook_cwd:
            work = Path(temp)
            (work / ".env").write_text("DEMO_KEY=placeholder\n")
            (work / "credential_guard.py").write_text("ordinary source\n")
            (work / "ordinary.txt").symlink_to(work / ".env")
            agent = work / "agent"
            agent.mkdir()
            (agent / "auth.json").write_text("{}\n")
            with patch.dict("os.environ", {"PI_CODING_AGENT_DIR": str(agent)}):
                for path in ("ordinary.txt", "agent/auth.json"):
                    rc, body = decide({
                        "tool_name": "read",
                        "cwd": str(work),
                        "tool_input": {"path": path},
                    }, Path(hook_cwd))
                    self.assertEqual(body.get("permission"), "deny", path)
                    self.assertEqual(rc, 2, path)
                rc, body = decide({
                    "command": "cat ordinary.txt", "cwd": str(work),
                }, Path(hook_cwd))
                self.assertEqual(body.get("permission"), "deny")
                self.assertEqual(rc, 2)

    def test_ordinary_task_sequence(self):
        cases = [
            ({"tool_name": "read", "tool_input": {"path": "normal.txt"}}, "allow"),
            ({"tool_name": "read", "tool_input": {"path": ".env.example"}}, "allow"),
            ({"tool_name": "read", "tool_input": {"path": ".env"}}, "deny"),
            ({"tool_name": "grep", "tool_input": {"path": ".", "pattern": "harmless", "include": "[!.]*.txt"}}, "allow"),
            ({"tool_name": "grep", "tool_input": {"path": ".", "pattern": "harmless", "include": "*.txt"}}, "deny"),
            ({"tool_name": "grep", "tool_input": {"path": ".", "pattern": "harmless", "include": "!*.txt"}}, "deny"),
            ({"tool_name": "grep", "tool_input": {"path": ".", "pattern": "KEY", "include": ".env*"}}, "deny"),
            ({"command": "grep -oE '^[A-Za-z0-9_]+=' .env | sort -u"}, "allow"),
            ({"command": "cat .env"}, "deny"),
            ({"tool_name": "glob", "tool_input": {"path": ".", "pattern": "**/[!.]*.py"}}, "allow"),
            ({"tool_name": "glob", "tool_input": {"path": ".", "pattern": "**/.env*"}}, "deny"),
        ]
        with TemporaryDirectory() as temp:
            work = Path(temp)
            (work / "normal.txt").write_text("harmless project text\n")
            (work / ".env").write_text("DEMO_KEY=placeholder\n")
            (work / ".env.example").write_text("DEMO_API_KEY=replace-me\n")
            (work / "app.py").write_text("print('hi')\n")
            for fields, expected in cases:
                with self.subTest(task=fields):
                    rc, body = decide({"tool_name": "read", **fields}, work)
                    self.assertEqual(body.get("permission"), expected)
                    self.assertEqual(rc, 0 if expected == "allow" else 2)

    def test_search_denials_include_safe_file_filter_recovery(self):
        with TemporaryDirectory() as temp:
            work = Path(temp)
            (work / ".env").write_text("DEMO_KEY=placeholder\n")
            cases = [
                {"tool_name": "grep", "tool_input": {"path": ".", "pattern": "needle"}},
                {"tool_name": "glob", "tool_input": {"path": ".", "pattern": "*.py"}},
                {"tool_name": "glob", "tool_input": {"path": ".", "pattern": ".env*"}},
                {"tool_name": "grep", "tool_input": {"path": ".", "glob": ".env*"}},
            ]
            for fields in cases:
                with self.subTest(tool=fields["tool_name"]):
                    rc, body = decide({"cwd": str(work), **fields}, work)
                    self.assertEqual(rc, 2)
                    self.assertEqual(body.get("permission"), "deny")
                    self.assertIn("Credential search blocked", body.get("user_message", ""))
                    self.assertIn("[!.]*.py", body.get("agent_message", ""))
                    self.assertIn("file filter", body.get("agent_message", ""))

            rc, body = decide({
                "tool_name": "glob", "cwd": str(work),
                "tool_input": {"path": ".", "pattern": "**/[!.]*.py"},
            }, work)
            self.assertEqual(rc, 0)
            self.assertEqual(body.get("permission"), "allow")

            rc, body = decide({
                "tool_name": "glob", "cwd": str(work),
                "tool_input": {"path": ".", "pattern": "credential_guard.py"},
            }, work)
            self.assertEqual(rc, 0)
            self.assertEqual(body.get("permission"), "allow")

            rc, body = decide({
                "tool_name": "read", "cwd": str(work),
                "tool_input": {"path": ".env"},
            }, work)
            self.assertEqual(rc, 2)
            self.assertNotIn("[!.]*.py", body.get("agent_message", ""))


if __name__ == "__main__":
    unittest.main()
