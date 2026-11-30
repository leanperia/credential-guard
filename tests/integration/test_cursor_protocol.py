"""Cursor harness at the protocol level (no CLI login required).

Exercises ``run_guard.sh`` — the same entry point Cursor invokes — over the
ordinary task sequence: benign reads and searches pass, credential reads and
credential-scoped searches are denied with exit code 2, and shell key-name
listing stays allowed. All fixtures are synthetic and disposable.
"""

import json
import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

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
    def test_ordinary_task_sequence(self):
        cases = [
            ({"tool_name": "read", "tool_input": {"path": "normal.txt"}}, "allow"),
            ({"tool_name": "read", "tool_input": {"path": ".env.example"}}, "allow"),
            ({"tool_name": "read", "tool_input": {"path": ".env"}}, "deny"),
            ({"tool_name": "grep", "tool_input": {"path": ".", "pattern": "harmless", "include": "*.txt"}}, "allow"),
            ({"tool_name": "grep", "tool_input": {"path": ".", "pattern": "KEY", "include": ".env*"}}, "deny"),
            ({"command": "grep -oE '^[A-Za-z0-9_]+=' .env | sort -u"}, "allow"),
            ({"command": "cat .env"}, "deny"),
            ({"tool_name": "glob", "tool_input": {"path": ".", "pattern": "**/*.py"}}, "allow"),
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


if __name__ == "__main__":
    unittest.main()
