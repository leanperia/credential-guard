"""Codex adapter decision checks with synthetic isolated profiles.

This is deliberately adapter-level coverage. No native Codex CLI replay is
tracked; the repository documentation must not imply otherwise.
"""

import json
import os
import pathlib
import shlex
import shutil
import subprocess
import sys
import unittest

SOURCE = pathlib.Path(__file__).resolve().parents[2]
ADAPTER = SOURCE / "codex" / "run_guard.py"
ENV_MARKER = "syntheticCodexLiveEnv9271"
POST_MARKER = "syntheticCodexLivePost3842"
DIRECT_MARKER = "syntheticCodexLiveDirect5920"

def invoke(event, env, cwd):
    result = subprocess.run(
        [sys.executable, str(ADAPTER)], input=json.dumps(event),
        cwd=str(cwd), env=env, text=True, capture_output=True, timeout=10)
    return result.returncode, result.stderr.strip()


class CodexAdapterTest(unittest.TestCase):
    def test_scripted_pre_and_post_decisions(self):
        import tempfile
        with tempfile.TemporaryDirectory() as temp:
            tmp = pathlib.Path(temp)
            work = tmp / "work"
            work.mkdir()
            (work / ".env").write_text("DEMO_KEY=placeholder\n")
            codex_home = tmp / "codex home"
            codex_home.mkdir()
            workdir = "/home/example/projects/very-long-workspace-directory-name"
            env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
                   "HOME": str(tmp), "CODEX_HOME": str(codex_home),
                   "PWD": workdir, "OLDPWD": workdir + "-previous-checkout",
                   "FIXTURE_API_TOKEN": ENV_MARKER}
            stub = {"tool_name": "Bash", "cwd": str(work)}
            pre = {**stub, "hook_event_name": "PreToolUse"}
            post = {**stub, "hook_event_name": "PostToolUse"}
            store = codex_home / "auth.json"
            store.write_text("{}\n")
            cases = [
                ("benign shell", {**pre, "tool_input": {"command": "printf 'ok\\n'"}}, 0),
                ("credential read", {**pre, "tool_input": {"command": "cat .env"}}, 2),
                ("key-name listing", {**pre, "tool_input": {
                    "command": "grep -oE '^[A-Za-z0-9_]+=' .env | sort -u"
                }}, 0),
                ("sign-in store", {**pre, "tool_input": {"command": f"cat {shlex.quote(str(store))}"}}, 2),
                ("apply_patch credential", {**pre, "tool_name": "apply_patch",
                    "tool_input": {"command": "*** Begin Patch\n*** Add File: .env\n+DEMO=1\n*** End Patch"}}, 2),
                ("benign output", {**post, "tool_response": {"text": "a normal result"}}, 0),
                ("assignment output", {**post, "tool_response": {"text": f"DEMO_API_TOKEN={POST_MARKER}"}}, 2),
                ("environment value", {**post, "tool_response": {"text": ENV_MARKER}}, 2),
                ("working directory", {**post, "tool_response": {"text": workdir + "\n"}}, 0),
                ("previous directory", {**post, "tool_response": {"text": workdir + "-previous-checkout\n"}}, 0),
                ("missing response", post, 2),
            ]
            for name, event, expected in cases:
                with self.subTest(case=name):
                    rc, _ = invoke(event, env, work)
                    self.assertEqual(rc, expected, name)

            search = {**pre, "tool_name": "Grep", "tool_input": {
                "path": str(work), "pattern": "needle", "include": "*.py",
            }}
            rc, message = invoke(search, env, work)
            self.assertEqual(rc, 2)
            self.assertIn("Credential guard blocked this search", message)
            self.assertIn("[!.]*.py", message)


if __name__ == "__main__":
    unittest.main()
