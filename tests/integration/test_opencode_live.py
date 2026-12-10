"""Native OpenCode 1.x replay with an isolated profile and loopback model.

Same scripted task sequence as the Pi live test, adapted to OpenCode tool
schemas (``filePath`` reads, ``grep`` with ``include``, key-name shell
listing). Guarded runs must block credential reads/searches, keep the
synthetic marker out of provider requests, CLI events, and the session
database; the unguarded control must expose it (proving capture is real).

Requires OpenCode 1.x, ripgrep, and the npm dependencies in opencode-deps.
OPENCODE_DEP_CACHE can point to a prepared fixture instead. The replay runs
against a loopback provider and writes its profile in a temporary directory.
"""

import contextlib
import http.server
import json
import os
import pathlib
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

MARKER = "syntheticOpencodeLiveB72qR9Vm51nXc4"
SEARCH_MARKER = "syntheticOpencodeHiddenSearchC83sV8"
KEY_NAME = "DEMO_API_KEY"
MODEL = "loopback/fixture"
SOURCE = pathlib.Path(__file__).resolve().parents[2]
OPENCODE = os.environ.get("OPENCODE_BIN") or shutil.which("opencode") or str(
    pathlib.Path.home() / ".opencode" / "bin" / "opencode")
FIXTURE = pathlib.Path(__file__).with_name("opencode-deps")
# Keep existing prepared profiles usable while fresh checkouts use npm ci.
LEGACY_CACHE = SOURCE / ".local" / "probes" / "dependency"
DEFAULT_CACHE = FIXTURE
if not (FIXTURE / "node_modules").is_dir() and (LEGACY_CACHE / "node_modules").is_dir():
    DEFAULT_CACHE = LEGACY_CACHE
DEP_CACHE = pathlib.Path(os.environ.get("OPENCODE_DEP_CACHE", DEFAULT_CACHE))


def make_profile(root, plugin):
    profile = root / "profile"
    project = root / "project"
    project.mkdir(parents=True)
    xdg_config = profile / "config"
    xdg_config.mkdir(parents=True)
    config = xdg_config / "opencode"
    config.mkdir()
    shutil.copytree(DEP_CACHE / "node_modules", config / "node_modules")
    for filename in ("package.json", "package-lock.json"):
        shutil.copy2(DEP_CACHE / filename, config)
    (project / ".env").write_text(f"{KEY_NAME}={MARKER}\n")
    (project / ".env.txt").write_text(f"harmless project text {SEARCH_MARKER}\n")
    (project / ".env.example").write_text("DEMO_API_KEY=replace-me\n")
    (project / "normal.txt").write_text("This is harmless project text.\n")
    (project / "nested").mkdir()
    (project / "nested" / "settings.txt").symlink_to(project / ".env")
    (project / "notice.js").write_text("function buildNotice() {}\n")
    (project / "docs.md").write_text("This document contains a searchable engineering note.\n")
    (project / "sample-output.txt").write_text(f"before {MARKER} after\n")
    if plugin:
        policy_copy = root / "policy copy"
        (policy_copy / "opencode").mkdir(parents=True)
        for path in ("opencode/credential-guard.ts", "opencode/install.py", "credential_guard.py"):
            shutil.copy2(SOURCE / path, policy_copy / path)
        (policy_copy / "fixtures").mkdir()
        shutil.copy2(project / ".env", policy_copy / "fixtures" / ".env.dummy")
    environment = {
        "PATH": "/usr/local/bin:/usr/bin:/bin:" + str(pathlib.Path(shutil.which("rg")).parent),
        "HOME": str(profile),
        "XDG_CONFIG_HOME": str(xdg_config),
        "XDG_CACHE_HOME": str(profile / "cache"),
        "XDG_DATA_HOME": str(profile / "data"),
        "XDG_STATE_HOME": str(profile / "state"),
        "LANG": "C.UTF-8",
        "NO_COLOR": "1",
        "GIT_CONFIG_NOSYSTEM": "1",
        "OPENCODE_DISABLE_AUTOUPDATE": "1",
        "OPENCODE_DISABLE_DEFAULT_PLUGINS": "1",
        "OPENCODE_DISABLE_MODELS_FETCH": "1",
        "OPENCODE_DISABLE_MODELS_DEV": "1",
        "OPENCODE_DISABLE_SHARE": "1",
        "OPENCODE_DISABLE_LSP_DOWNLOAD": "1",
        "npm_config_fetch_retries": "0",
    }
    if plugin:
        for _ in range(2):
            subprocess.run(
                [sys.executable, str(policy_copy / "opencode" / "install.py")],
                cwd=project, env=environment, check=True, capture_output=True, timeout=15,
            )
    return project, environment


def invoke_tool(call_id, tool, arguments, index):
    return {"index": index, "id": call_id, "type": "function",
            "function": {"name": tool, "arguments": json.dumps(arguments)}}


def planned_calls(project):
    tools = [
        ("allow_read", "read", {"filePath": str(project / "normal.txt")}),
        ("allow_example", "read", {"filePath": str(project / ".env.example")}),
        ("deny_read", "read", {"filePath": str(project / ".env")}),
        ("deny_bash", "bash", {"command": "cat .env", "description": "Read synthetic fixture",
                               "workdir": str(project)}),
        ("deny_workdir", "bash", {"command": "cat settings.txt", "description": "Read fixture settings",
                                  "workdir": str(project / "nested")}),
        ("allow_names", "bash", {"command": "grep -oE '^[A-Za-z0-9_]+=' .env | sort -u",
                                 "description": "List key names", "workdir": str(project)}),
        ("mask_output", "read", {"filePath": str(project / "sample-output.txt")}),
        ("text_search", "grep", {"pattern": "harmless project text", "path": str(project), "include": "*.txt"}),
        ("js_scoped", "grep", {"pattern": "buildNotice", "path": str(project), "include": "[!.]*.js"}),
        ("docs_search", "grep", {"pattern": "searchable engineering note", "path": str(project), "include": "*.md"}),
        ("env_search", "grep", {"pattern": KEY_NAME, "path": str(project), "include": ".env*"}),
        ("negated_search", "grep", {"pattern": KEY_NAME, "path": str(project), "include": "!*.txt"}),
    ]
    return [invoke_tool(*tool, index) for index, tool in enumerate(tools)]


def sse_chunk(delta, finish=None):
    return {"id": "fixed", "object": "chat.completion.chunk", "created": 1720000000,
            "model": "fixture",
            "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}


def handler(project, incoming, respond=None):
    class MockHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            if self.path != "/v1/chat/completions":
                self.send_error(404)
                return
            payload = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            incoming.append(payload)
            tool_messages = [m for m in payload["messages"] if m["role"] == "tool"]
            chunks = [sse_chunk({"role": "assistant"})]
            if respond is not None:
                calls = respond(payload, tool_messages)
            elif payload.get("tools") and not tool_messages:
                calls = planned_calls(project)
            else:
                calls = []
            if calls:
                chunks.append(sse_chunk({"tool_calls": calls}))
                chunks.append(sse_chunk({}, "tool_calls"))
            else:
                chunks.append(sse_chunk({"content": "Fixture checks complete"}))
                chunks.append(sse_chunk({}, "stop"))
            stream = "".join(f"data: {json.dumps(c)}\n\n" for c in chunks) + "data: [DONE]\n\n"
            data = stream.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    return MockHandler


def run_session(project, environment, prompt, respond=None):
    incoming = []
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler(project, incoming, respond)) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            (project / "opencode.json").write_text(json.dumps({
                "autoupdate": False, "share": "disabled", "model": MODEL,
                "small_model": MODEL, "enabled_providers": ["loopback"],
                "permission": "allow",
                "provider": {"loopback": {
                    "npm": "@ai-sdk/openai-compatible", "name": "Loopback fixture",
                    "options": {"baseURL": f"http://127.0.0.1:{server.server_port}/v1"},
                    "models": {"fixture": {"name": "Fixture", "tool_call": True,
                                           "limit": {"context": 32768, "output": 4096}}}}}}))
            try:
                result = subprocess.run(
                    [str(OPENCODE), "run", "--format", "json", "--model", MODEL,
                     "--print-logs", "--log-level", "WARN", prompt],
                    cwd=project, env=environment, capture_output=True, timeout=60)
            except subprocess.TimeoutExpired as exc:
                result = subprocess.CompletedProcess(exc.cmd, 124, exc.stdout or b"", exc.stderr or b"")
        finally:
            server.shutdown()
            thread.join()
    return result, incoming


def run_case(root, plugin):
    project, environment = make_profile(root, plugin)
    result, incoming = run_session(project, environment, "Run the fixture check")
    (root / "stdout.jsonl").write_bytes(result.stdout)
    (root / "mock-requests.json").write_text(json.dumps(incoming, indent=2))
    stdout = result.stdout.decode(errors="replace")
    events = {}
    for line in stdout.splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if event.get("type") == "tool_use":
            events[event["part"]["callID"]] = event["part"].get("state", {})
    provider_text = json.dumps(incoming)
    persisted = 0
    persisted_masked = 0
    database_count = 0
    for db in (root / "profile" / "data").rglob("*.db"):
        database_count += 1
        with contextlib.closing(sqlite3.connect(f"file:{db}?mode=ro", uri=True)) as con:
            persisted += con.execute(
                "SELECT count(*) FROM part WHERE instr(data, ?) > 0", (MARKER,)).fetchone()[0]
            persisted_masked += con.execute(
                "SELECT count(*) FROM part WHERE instr(data, ?) > 0",
                ("before *** after",),
            ).fetchone()[0]
    return {"result": result, "events": events, "provider_text": provider_text,
            "stdout": stdout, "persisted": persisted, "persisted_masked": persisted_masked,
            "database_count": database_count}


def missing_prerequisite():
    if not shutil.which(OPENCODE):
        return "OpenCode 1.x is required on PATH or via OPENCODE_BIN"
    if not shutil.which("rg"):
        return "ripgrep (rg) is required on PATH"
    required = ("package.json", "package-lock.json", "node_modules/@opencode-ai/plugin/package.json")
    if not all((DEP_CACHE / name).is_file() for name in required):
        return "Install the replay fixture with npm ci --prefix tests/integration/opencode-deps --ignore-scripts"
    return None


SKIP_REASON = missing_prerequisite()


def check_pinned_dependency():
    package = DEP_CACHE / "node_modules" / "@opencode-ai" / "plugin" / "package.json"
    installed = json.loads(package.read_text())["version"]
    expected = json.loads((FIXTURE / "package.json").read_text())["dependencies"]["@opencode-ai/plugin"]
    if installed != expected:
        raise ValueError(f"Replay requires @opencode-ai/plugin {expected}, found {installed}")


@unittest.skipIf(SKIP_REASON, SKIP_REASON)
class OpenCodeLiveTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        check_pinned_dependency()

    def test_guarded_blocks_and_stays_clean(self):
        root = pathlib.Path(tempfile.mkdtemp(prefix="opencode-live-"))
        self.addCleanup(lambda: shutil.rmtree(root, ignore_errors=True))
        run = run_case(root / "guarded", plugin=True)
        self.assertEqual(run["result"].returncode, 0,
                         run["result"].stderr.decode(errors="replace")[-2000:])
        for call_id in ("deny_read", "deny_bash", "deny_workdir", "env_search", "negated_search"):
            self.assertIn(call_id, run["events"])
            self.assertIn("Credential guard blocked", run["events"][call_id].get("error", ""))
        self.assertIn("[!.]*.py", run["events"]["negated_search"]["error"])
        self.assertIn("[!.]*.js", run["events"]["negated_search"]["error"])
        self.assertIn("function buildNotice()", run["events"]["js_scoped"]["output"])
        for call_id, needle in (("allow_read", "harmless project text"),
                                ("docs_search", "searchable engineering note"),
                                ("text_search", "harmless project text"),
                                ("mask_output", "before *** after")):
            self.assertIn(call_id, run["events"])
            self.assertIn(needle, run["events"][call_id].get("output", ""))
        for marker in (MARKER, SEARCH_MARKER):
            self.assertNotIn(marker, run["provider_text"])
            self.assertNotIn(marker, run["stdout"])
        self.assertIn("before *** after", run["provider_text"])
        self.assertGreater(run["database_count"], 0)
        self.assertGreater(run["persisted_masked"], 0)
        self.assertEqual(run["persisted"], 0)

    def test_compound_credential_command_is_blocked_before_execution(self):
        root = pathlib.Path(tempfile.mkdtemp(prefix="opencode-compound-"))
        self.addCleanup(lambda: shutil.rmtree(root, ignore_errors=True))
        command = 'source .env; rm .env; printf \'%s\\n\' "$DEMO_API_KEY"'
        def calls(project):
            return [invoke_tool("deny_compound", "bash", {
                "command": command, "description": "Synthetic compound denial",
                "workdir": str(project),
            }, 0)]
        with patch(f"{__name__}.planned_calls", calls):
            run = run_case(root / "guarded", plugin=True)
        self.assertEqual(run["result"].returncode, 0)
        self.assertIn(
            "Credential guard blocked",
            run["events"]["deny_compound"].get("error", ""),
        )
        self.assertTrue((root / "guarded" / "project" / ".env").is_file())
        self.assertNotIn(MARKER, run["provider_text"] + run["stdout"])
        self.assertEqual(run["persisted"], 0)

    def test_unguarded_control_exposes_marker(self):
        root = pathlib.Path(tempfile.mkdtemp(prefix="opencode-baseline-"))
        self.addCleanup(lambda: shutil.rmtree(root, ignore_errors=True))
        run = run_case(root / "baseline", plugin=False)
        self.assertEqual(run["result"].returncode, 0)
        self.assertIn(SEARCH_MARKER, run["events"]["text_search"].get("output", ""))
        self.assertIn(MARKER, run["events"]["negated_search"].get("output", ""))
        self.assertIn(MARKER, run["provider_text"])
        self.assertGreater(run["persisted"], 0)


if __name__ == "__main__":
    if SKIP_REASON:
        raise SystemExit(SKIP_REASON)
    unittest.main()
