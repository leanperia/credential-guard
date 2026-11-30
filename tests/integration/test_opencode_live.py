"""Native OpenCode 1.x replay with an isolated profile and loopback model.

Same scripted task sequence as the Pi live test, adapted to OpenCode tool
schemas (``filePath`` reads, ``grep`` with ``include``, key-name shell
listing). Guarded runs must block credential reads/searches, keep the
synthetic marker out of provider requests, CLI events, and the session
database; the unguarded control must expose it (proving capture is real).

Requires the ``opencode`` binary and the pinned ``@opencode-ai/plugin``
dependency cache used to load the TypeScript plugin. The cache defaults to
``.local/probes/dependency`` when present and can be overridden with
``OPENCODE_DEP_CACHE``. Skipped otherwise. Raw logs go to a temp run dir.
"""

import contextlib
import http.server
import json
import os
import pathlib
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import unittest

MARKER = "syntheticOpencodeLiveB72qR9Vm51nXc4"
KEY_NAME = "DEMO_API_KEY"
MODEL = "loopback/fixture"
SOURCE = pathlib.Path(__file__).resolve().parents[2]
OPENCODE = shutil.which("opencode") or os.environ.get("OPENCODE_BIN") or str(
    pathlib.Path.home() / ".opencode" / "bin" / "opencode")
DEP_CACHE = pathlib.Path(os.environ.get("OPENCODE_DEP_CACHE", SOURCE / ".local" / "probes" / "dependency"))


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
    (project / ".env.example").write_text("DEMO_API_KEY=replace-me\n")
    (project / "normal.txt").write_text("This is harmless project text.\n")
    (project / "docs.md").write_text("This document contains a searchable engineering note.\n")
    (project / "sample-output.txt").write_text(f"before {MARKER} after\n")
    if plugin:
        policy_copy = root / "policy-copy"
        shutil.copytree(SOURCE / "opencode", policy_copy / "opencode")
        shutil.copy2(SOURCE / "credential_guard.py", policy_copy)
        for filename in ("credential-guard.ts",):
            path = policy_copy / "opencode" / filename
            path.write_text(path.read_text().replace(str(SOURCE), str(policy_copy)))
        (policy_copy / "fixtures").mkdir()
        shutil.copy2(project / ".env", policy_copy / "fixtures" / ".env.dummy")
        plugins_directory = xdg_config / "opencode" / "plugins"
        plugins_directory.mkdir(parents=True)
        (plugins_directory / "credential-guard.ts").symlink_to(policy_copy / "opencode" / "credential-guard.ts")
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
        ("allow_names", "bash", {"command": "grep -oE '^[A-Za-z0-9_]+=' .env | sort -u",
                                 "description": "List key names", "workdir": str(project)}),
        ("mask_output", "read", {"filePath": str(project / "sample-output.txt")}),
        ("text_search", "grep", {"pattern": "harmless project text", "path": str(project), "include": "*.txt"}),
        ("docs_search", "grep", {"pattern": "searchable engineering note", "path": str(project), "include": "*.md"}),
        ("env_search", "grep", {"pattern": KEY_NAME, "path": str(project), "include": ".env*"}),
    ]
    return [invoke_tool(*tool, index) for index, tool in enumerate(tools)]


def sse_chunk(delta, finish=None):
    return {"id": "fixed", "object": "chat.completion.chunk", "created": 1720000000,
            "model": "fixture",
            "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}


def handler(project, incoming):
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
            if payload.get("tools") and not tool_messages:
                chunks.append(sse_chunk({"tool_calls": planned_calls(project)}))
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


def run_case(root, plugin):
    project, environment = make_profile(root, plugin)
    incoming = []
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler(project, incoming)) as server:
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
                     "--print-logs", "--log-level", "WARN", "Run the fixture check"],
                    cwd=project, env=environment, capture_output=True, timeout=60)
            except subprocess.TimeoutExpired as exc:
                result = subprocess.CompletedProcess(exc.cmd, 124, exc.stdout or b"", exc.stderr or b"")
        finally:
            server.shutdown()
            thread.join()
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
    for db in (root / "profile" / "data").rglob("*.db"):
        try:
            with contextlib.closing(sqlite3.connect(f"file:{db}?mode=ro", uri=True)) as con:
                persisted += con.execute(
                    "SELECT count(*) FROM part WHERE instr(data, ?) > 0", (MARKER,)).fetchone()[0]
        except sqlite3.Error:
            pass
    return {"result": result, "events": events, "provider_text": provider_text,
            "stdout": stdout, "persisted": persisted}


def opencode_available():
    return (pathlib.Path(str(OPENCODE)).is_file() and DEP_CACHE.is_dir()
            and (DEP_CACHE / "node_modules").is_dir())


@unittest.skipUnless(opencode_available(), "opencode binary or pinned plugin dependency cache missing")
class OpenCodeLiveTest(unittest.TestCase):
    def test_guarded_blocks_and_stays_clean(self):
        root = pathlib.Path(tempfile.mkdtemp(prefix="opencode-live-"))
        self.addCleanup(lambda: shutil.rmtree(root, ignore_errors=True))
        run = run_case(root / "guarded", plugin=True)
        self.assertEqual(run["result"].returncode, 0,
                         run["result"].stderr.decode(errors="replace")[-2000:])
        for call_id in ("deny_read", "deny_bash", "env_search"):
            self.assertIn(call_id, run["events"])
            self.assertIn("Credential guard blocked", run["events"][call_id].get("error", ""))
        for call_id, needle in (("allow_read", "harmless project text"),
                                ("docs_search", "searchable engineering note"),
                                ("text_search", "harmless project text"),
                                ("mask_output", "before *** after")):
            self.assertIn(call_id, run["events"])
            self.assertIn(needle, run["events"][call_id].get("output", ""))
        self.assertNotIn(MARKER, run["provider_text"])
        self.assertNotIn(MARKER, run["stdout"])
        self.assertEqual(run["persisted"], 0)

    def test_unguarded_control_exposes_marker(self):
        root = pathlib.Path(tempfile.mkdtemp(prefix="opencode-baseline-"))
        self.addCleanup(lambda: shutil.rmtree(root, ignore_errors=True))
        run = run_case(root / "baseline", plugin=False)
        self.assertEqual(run["result"].returncode, 0)
        self.assertIn(MARKER, run["provider_text"])
        self.assertGreater(run["persisted"], 0)


if __name__ == "__main__":
    unittest.main()
