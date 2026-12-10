"""Failure injection for asynchronous adapters and the Cursor wrapper."""

import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
NODE = shutil.which("node")


class AdapterFailureTest(unittest.TestCase):
    @unittest.skipUnless(NODE, "Node.js is required for the TypeScript adapters")
    def test_early_stdin_close_returns_a_denial_not_a_node_crash(self):
        feature = subprocess.run(
            [NODE, "--experimental-strip-types", "-e", ""], capture_output=True, timeout=10,
        )
        if feature.returncode != 0:
            self.skipTest("Node.js does not support --experimental-strip-types")
        with tempfile.TemporaryDirectory(prefix="credential-guard-epipe-") as temp:
            root = Path(temp)
            bindir = root / "bin"
            bindir.mkdir()
            python = bindir / "python3"
            python.write_text("#!/bin/sh\nexit 0\n")
            python.chmod(0o755)
            work = root / "work"
            work.mkdir()
            env = {
                "PATH": f"{bindir}:/usr/bin:/bin",
                "HOME": str(root),
                "PROBE_CWD": str(work),
                "LANG": "C.UTF-8",
            }
            sources = {
                "pi": f'''import CredentialGuard from "file://{ROOT}/pi/credential-guard.ts";
const handlers = new Map();
CredentialGuard({{ on(name, handler) {{ handlers.set(name, handler) }} }});
const result = await handlers.get("tool_call")({{ toolName: "read", input: {{ path: "notes.txt", padding: "x".repeat(32 * 1024 * 1024) }} }}, {{ cwd: process.env.PROBE_CWD }});
console.log(JSON.stringify({{ blocked: result?.block === true && result.reason.includes("policy check failed") }}));''',
                "opencode": f'''import CredentialGuard from "file://{ROOT}/opencode/credential-guard.ts";
const hooks = await CredentialGuard({{ directory: process.env.PROBE_CWD }});
let blocked = false;
try {{
  await hooks["tool.execute.before"]({{ tool: "read" }}, {{ args: {{ path: "notes.txt", padding: "x".repeat(32 * 1024 * 1024) }} }});
}} catch (error) {{
  blocked = error instanceof Error && error.message.includes("policy check failed");
}}
console.log(JSON.stringify({{ blocked }}));''',
            }
            for name, source in sources.items():
                with self.subTest(adapter=name):
                    result = subprocess.run(
                        [NODE, "--experimental-strip-types", "--input-type=module", "-e", source],
                        text=True, capture_output=True, env=env, timeout=30,
                    )
                    self.assertEqual(result.returncode, 0, result.stderr[-1000:])
                    self.assertEqual(json.loads(result.stdout), {"blocked": True})

    def test_cursor_missing_engine_returns_structured_deny(self):
        with tempfile.TemporaryDirectory(prefix="credential-guard-cursor-engine-") as temp:
            wrapper = Path(temp) / "run_guard.sh"
            wrapper.write_text((ROOT / "run_guard.sh").read_text())
            result = subprocess.run(
                ["/bin/bash", str(wrapper)], input="{}", text=True,
                capture_output=True, env={"PATH": "/usr/bin:/bin"}, timeout=10,
            )
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertEqual(json.loads(result.stdout)["permission"], "deny")

    def test_cursor_missing_python_returns_structured_deny(self):
        with tempfile.TemporaryDirectory(prefix="credential-guard-cursor-failure-") as temp:
            bindir = Path(temp) / "bin"
            bindir.mkdir()
            (bindir / "dirname").symlink_to("/usr/bin/dirname")
            result = subprocess.run(
                ["/bin/bash", str(ROOT / "run_guard.sh")],
                input="{}", text=True, capture_output=True,
                env={"PATH": str(bindir)}, timeout=10,
            )
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertEqual(json.loads(result.stdout)["permission"], "deny")

    def test_cursor_malformed_engine_responses_return_structured_deny(self):
        with tempfile.TemporaryDirectory(prefix="credential-guard-cursor-malformed-") as temp:
            root = Path(temp)
            wrapper = root / "run_guard.sh"
            wrapper.write_text((ROOT / "run_guard.sh").read_text())
            for status, decision in ((0, "allow"), (2, "deny")):
                with self.subTest(status=status):
                    malformed = 'debug: ' + json.dumps({"permission": decision})
                    (root / "credential_guard.py").write_text(
                        f"print({malformed!r})\nraise SystemExit({status})\n"
                    )
                    result = subprocess.run(
                        ["/bin/bash", str(wrapper)], input="{}", text=True, capture_output=True,
                        env={"PATH": "/usr/bin:/bin"}, timeout=10,
                    )
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertEqual(json.loads(result.stdout)["permission"], "deny")


if __name__ == "__main__":
    unittest.main()
