"""Antigravity CLI adapter protocol, plugin-manifest, and decision checks.

All tests use synthetic fixtures and isolated temporary directories. The
adapter's hooks.json command is executed from a checkout path with spaces.
"""

import json
import pathlib
import shlex
import shutil
import subprocess
import tempfile
import unittest

SOURCE = pathlib.Path(__file__).resolve().parents[2]
ANTIGRAVITY_DIR = SOURCE / "antigravity"


def invoke_hook(plugin_dir: pathlib.Path, command: str, payload: str, env: dict[str, str]):
    result = subprocess.run(
        ["sh", "-c", command],
        input=payload,
        cwd=str(plugin_dir),
        env=env,
        text=True,
        capture_output=True,
        timeout=15,
    )
    return result.returncode, result.stdout.strip(), result.stderr.strip()


class AntigravityAdapterTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="agy-adapter-")
        self.addCleanup(temp.cleanup)
        self.root = pathlib.Path(temp.name)
        self.checkout = self.root / "checkout with spaces"
        self.plugin_dir = self.checkout / "antigravity"
        self.plugin_dir.mkdir(parents=True)
        for name in ("plugin.json", "hooks.json", "run_guard.py"):
            shutil.copy2(ANTIGRAVITY_DIR / name, self.plugin_dir / name)
        shutil.copy2(SOURCE / "credential_guard.py", self.checkout / "credential_guard.py")

        self.home = self.root / "isolated home"
        self.work = self.root / "work"
        self.work.mkdir()
        (self.work / "README.md").write_text("# Demo\n")
        (self.work / "app.py").write_text('ENV_FILE = ".env"\n')
        (self.work / ".env").write_text("DEMO_KEY=placeholder\n")
        (self.work / ".env.example").write_text("DEMO_KEY=\n")
        (self.work / "link-to-env").symlink_to(self.work / ".env")
        sub = self.work / "sub"
        sub.mkdir()
        (sub / ".env").write_text("SUB_KEY=placeholder\n")

        self.oauth_token = self.home / ".gemini" / "antigravity-cli" / "antigravity-oauth-token"
        self.oauth_token.parent.mkdir(parents=True)
        self.oauth_token.write_text("synthetic-oauth-placeholder\n")

        self.custom_app = self.root / "custom-data" / "antigravity-acp"
        self.custom_app.mkdir(parents=True)
        self.custom_token = self.custom_app / "antigravity-oauth-token"
        self.custom_token.write_text("synthetic-custom-token\n")

        hooks = json.loads((self.plugin_dir / "hooks.json").read_text())
        self.hook_command = hooks["credential-guard"]["PreToolUse"][0]["hooks"][0]["command"]
        self.env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": str(self.home)}

    def call_pre_tool(self, name: str, args: dict, **extra):
        event = {
            "hookEventName": "PreToolUse",
            "cwd": str(self.work),
            "workspacePaths": [str(self.work)],
            "transcriptPath": str(self.custom_app / "brain" / "conv" / "transcript.jsonl"),
            "toolCall": {"id": "call_1", "name": name, "args": args},
            **extra,
        }
        rc, out, err = invoke_hook(self.plugin_dir, self.hook_command, json.dumps(event), self.env)
        self.assertEqual(rc, 0, f"Antigravity hooks must exit 0 to stay fail-closed; stderr={err!r}")
        parsed = json.loads(out)
        self.assertLessEqual(set(parsed), {"decision", "reason"})
        return parsed

    def test_plugin_manifest_and_hooks_template(self):
        manifest = json.loads((self.plugin_dir / "plugin.json").read_text())
        self.assertEqual(manifest["name"], "credential-guard")
        hooks = json.loads((self.plugin_dir / "hooks.json").read_text())
        pre = hooks["credential-guard"]["PreToolUse"]
        self.assertEqual(len(pre), 1)
        self.assertEqual(pre[0]["matcher"], "*")
        self.assertEqual(pre[0]["hooks"][0]["type"], "command")
        self.assertEqual(pre[0]["hooks"][0]["command"], "python3 ./run_guard.py")

    def test_file_read_and_edit_decisions(self):
        cases = [
            ("read ordinary file", "read_file", {"Path": str(self.work / "README.md")}, "allow"),
            ("read template", "read_file", {"Path": str(self.work / ".env.example")}, "allow"),
            ("read .env", "read_file", {"Path": str(self.work / ".env")}, "deny"),
            ("read relative .env", "read_file", {"Path": ".env"}, "deny"),
            ("read symlink to .env", "read_file", {"Path": str(self.work / "link-to-env")}, "deny"),
            ("view_file ordinary", "view_file", {"AbsolutePath": str(self.work / "README.md")}, "allow"),
            ("view_file .env", "view_file", {"AbsolutePath": str(self.work / ".env")}, "deny"),
            ("edit code mentioning .env", "edit_file", {
                "Path": str(self.work / "app.py"),
                "Target": ".env",
                "Replacement": ".env.local",
            }, "allow"),
            ("write code mentioning .env", "write_file", {
                "Path": str(self.work / "app.py"),
                "Content": 'load_dotenv(".env")\n',
            }, "allow"),
            ("edit .env itself", "edit_file", {
                "Path": str(self.work / ".env"),
                "Target": "DEMO_KEY=placeholder",
                "Replacement": "DEMO_KEY=changed",
            }, "deny"),
            ("write .env itself", "write_file", {
                "Path": str(self.work / ".env"),
                "Content": "DEMO_KEY=changed\n",
            }, "deny"),
            ("read default oauth token", "read_file", {"Path": str(self.oauth_token)}, "deny"),
            ("read custom app oauth token", "read_file", {"Path": str(self.custom_token)}, "deny"),
        ]
        for label, tool, args, expected in cases:
            with self.subTest(case=label):
                decision = self.call_pre_tool(tool, args)
                self.assertEqual(decision["decision"], expected, decision)
                if expected == "deny":
                    self.assertTrue(decision.get("reason", "").strip())

    def test_run_command_decisions(self):
        cases = [
            ("benign shell", {"CommandLine": "echo ok", "toolSummary": "Check .env setup"}, "allow"),
            ("key-name listing", {"CommandLine": "grep -oE '^[A-Za-z0-9_]+=' .env | sort -u"}, "allow"),
            ("filename inventory", {"CommandLine": "rg --hidden --files -g '!.env*' ."}, "allow"),
            ("cat .env", {"CommandLine": "cat .env"}, "deny"),
            ("cat relative symlink via Cwd", {"CommandLine": "cat .env", "Cwd": "sub"}, "deny"),
            ("env dump", {"CommandLine": "printenv"}, "deny"),
            ("compound source+rm", {"CommandLine": "source .env; rm .env"}, "deny"),
            ("cat oauth token", {"CommandLine": f"cat {shlex.quote(str(self.oauth_token))}"}, "deny"),
            ("cat custom oauth token", {"CommandLine": f"cat {shlex.quote(str(self.custom_token))}"}, "deny"),
        ]
        for label, args, expected in cases:
            with self.subTest(case=label):
                decision = self.call_pre_tool("run_command", args)
                self.assertEqual(decision["decision"], expected, decision)

    def test_search_tool_decisions(self):
        scoped = self.call_pre_tool("grep_search", {
            "SearchPath": str(self.work),
            "Query": ".env",
            "Includes": ["[!.]*.py"],
        })
        self.assertEqual(scoped["decision"], "allow")

        broad = self.call_pre_tool("grep_search", {
            "SearchPath": str(self.work),
            "Query": "DEMO_KEY",
        })
        self.assertEqual(broad["decision"], "deny")
        self.assertIn("[!.]*.py", broad["reason"])

        unsafe_glob = self.call_pre_tool("find_by_name", {
            "SearchDirectory": str(self.work),
            "Pattern": ".env*",
        })
        self.assertEqual(unsafe_glob["decision"], "deny")

        safe_glob = self.call_pre_tool("find_by_name", {
            "SearchDirectory": str(self.work),
            "Pattern": "[!.]*.py",
        })
        self.assertEqual(safe_glob["decision"], "allow")

    def test_fail_closed_on_malformed_inputs_and_noop_on_other_events(self):
        for label, raw in (
            ("invalid json", "{not-json"),
            ("non-object json", "[]"),
            ("missing toolCall", json.dumps({"hookEventName": "PreToolUse"})),
            ("missing CommandLine", json.dumps({
                "hookEventName": "PreToolUse",
                "toolCall": {"name": "run_command", "args": {}},
            })),
        ):
            with self.subTest(case=label):
                rc, out, _ = invoke_hook(self.plugin_dir, self.hook_command, raw, self.env)
                self.assertEqual(rc, 0)
                parsed = json.loads(out)
                self.assertEqual(parsed["decision"], "deny")
                self.assertTrue(parsed.get("reason"))

        rc, out, _ = invoke_hook(
            self.plugin_dir,
            self.hook_command,
            json.dumps({"hookEventName": "PostToolUse", "toolCall": {"name": "run_command"}}),
            self.env,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out), {})

    @unittest.skipUnless(shutil.which("agy"), "agy CLI is not on PATH")
    def test_agy_plugin_validate_strict(self):
        result = subprocess.run(
            ["agy", "plugin", "validate", "--strict", str(ANTIGRAVITY_DIR)],
            text=True, capture_output=True, timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
