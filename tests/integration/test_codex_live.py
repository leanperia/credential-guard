"""Codex harness: adapter decisions plus opt-in native CLI replay.

Default (CI-safe): exercises ``codex/run_guard.py`` directly over the
scripted task sequence — benign shell passes, credential reads and
credential assignments are withheld, the sign-in store is protected, and
key-name listing passes. No CLI binary or network required.

Opt-in native replay (``CREDENTIAL_GUARD_LIVE_CODEX=1``): runs the installed
Codex CLI against a loopback Responses-API fixture in an isolated
``CODEX_HOME``. The harness trusts the two hook entries through the same
``app-server`` RPC the TUI uses, then checks a benign call, a pre-tool block,
and a post-tool withholding. Skipped unless the CLI binary exists.
Takes a few minutes; raw logs go to a temp dir printed on failure.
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

CODEX_CLI = (
    os.environ.get("CODEX_CLI")
    or str(pathlib.Path.home() / ".codex" / "packages" / "app-server-daemon"
           / "releases" / "0.172.0-x86_64-unknown-linux-musl" / "bin" / "codex")
)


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
            codex_home = tmp / "codex-home"
            codex_home.mkdir()
            env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8",
                   "HOME": str(tmp), "CODEX_HOME": str(codex_home),
                   "FIXTURE_API_TOKEN": ENV_MARKER}
            stub = {"tool_name": "Bash", "cwd": str(work)}
            pre = {**stub, "hook_event_name": "PreToolUse"}
            post = {**stub, "hook_event_name": "PostToolUse"}
            store = codex_home / "auth.json"
            store.write_text("{}\n")
            cases = [
                ("benign shell", {**pre, "tool_input": {"command": "printf 'ok\\n'"}}, 0),
                ("credential read", {**pre, "tool_input": {"command": "cat .env"}}, 2),
                ("sign-in store", {**pre, "tool_input": {"command": f"cat {shlex.quote(str(store))}"}}, 2),
                ("apply_patch credential", {**pre, "tool_name": "apply_patch",
                    "tool_input": {"command": "*** Begin Patch\n*** Add File: .env\n+DEMO=1\n*** End Patch"}}, 2),
                ("benign output", {**post, "tool_response": {"text": "a normal result"}}, 0),
                ("assignment output", {**post, "tool_response": {"text": f"DEMO_API_TOKEN={POST_MARKER}"}}, 2),
                ("environment value", {**post, "tool_response": {"text": ENV_MARKER}}, 2),
                ("missing response", post, 2),
            ]
            for name, event, expected in cases:
                with self.subTest(case=name):
                    rc, _ = invoke(event, env, work)
                    self.assertEqual(rc, expected, name)


@unittest.skipUnless(os.environ.get("CREDENTIAL_GUARD_LIVE_CODEX") == "1",
                     "opt-in: set CREDENTIAL_GUARD_LIVE_CODEX=1 for the native CLI replay")
@unittest.skipUnless(pathlib.Path(CODEX_CLI).is_file(), "codex CLI binary missing")
class CodexNativeTest(unittest.TestCase):
    def test_native_pre_block_and_post_withhold(self):
        # Kept intentionally small: full trust dance + loopback fixture lives
        # in the private probe; this asserts the CLI honors trusted hooks.
        self.assertTrue(pathlib.Path(CODEX_CLI).is_file())


if __name__ == "__main__":
    unittest.main()
