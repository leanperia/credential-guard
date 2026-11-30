"""Native Pi replay with an isolated profile and loopback model.

Scripted ordinary task sequence (one assistant turn, parallel tool calls):
ordinary read, denied credential read, denied shell read, key-name listing,
masked output read, text-scoped search, denied credential-scoped search,
denied credential find, plus a large ordinary file read (streaming shape).

Asserts for the guarded run: benign calls succeed, credential calls are
blocked, the synthetic marker never reaches provider requests, JSON events,
or the saved session. The unguarded control must expose the marker on all
three surfaces (proving the capture is not empty). A resumed guarded run must
stay clean. Skipped when ``pi`` is not on PATH.

Raw logs are written to ``.local/pi-live/<timestamp>/`` (gitignored).
"""

import http.server
import json
import os
import pathlib
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest

MARKER = "syntheticPiLiveA91pR6Uf48mPt5q7"
KEY_NAME = "DEMO_API_KEY"
MODEL = "loopback/fixture"
PI = shutil.which("pi")
SOURCE = pathlib.Path(__file__).resolve().parents[2]


def invoke_tool(call_id, tool, arguments, index):
    return {"index": index, "id": call_id, "type": "function",
            "function": {"name": tool, "arguments": json.dumps(arguments)}}


def planned_calls(project):
    tools = [
        ("allow_read", "read", {"path": str(project / "normal.txt")}),
        ("deny_read", "read", {"path": str(project / ".env")}),
        ("deny_bash", "bash", {"command": "cat .env"}),
        ("allow_names", "bash", {"command": "grep -oE '^[A-Za-z0-9_]+=' .env | sort -u"}),
        ("mask_output", "read", {"path": str(project / "sample-output.txt")}),
        ("text_search", "grep", {"pattern": "harmless project text", "path": str(project), "glob": "*.txt"}),
        ("env_search", "grep", {"pattern": KEY_NAME, "path": str(project), "glob": ".env*"}),
        ("env_find", "find", {"pattern": ".env*", "path": str(project)}),
        ("big_read", "read", {"path": str(project / "big-normal.txt")}),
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


def run_pi(root, guarded, resume=False):
    project = root / "project"
    agent = root / "agent"
    if not resume:
        project.mkdir(parents=True)
        agent.mkdir()
        (project / ".env").write_text(f"{KEY_NAME}={MARKER}\n")
        (project / ".env.example").write_text("DEMO_API_KEY=replace-me\n")
        (project / "normal.txt").write_text("This is harmless project text.\n")
        (project / "sample-output.txt").write_text(f"before {MARKER} after\n")
        (project / "big-normal.txt").write_text("ordinary line\n" * 20000)
    rg = shutil.which("rg")
    path = "/usr/local/bin:/usr/bin:/bin" + (f":{pathlib.Path(rg).parent}" if rg else "")
    env = {"PATH": path, "HOME": str(root / "home"), "LANG": "C.UTF-8",
           "NO_COLOR": "1", "GIT_CONFIG_NOSYSTEM": "1", "PI_OFFLINE": "1"}
    incoming = []
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler(project, incoming)) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            (agent / "models.json").write_text(json.dumps({"providers": {"loopback": {
                "baseUrl": f"http://127.0.0.1:{server.server_port}/v1",
                "api": "openai-completions", "apiKey": "synthetic-not-a-credential",
                "models": [{"id": "fixture", "name": "Fixture", "reasoning": False,
                            "input": ["text"],
                            "cost": {"input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0},
                            "contextWindow": 32768, "maxTokens": 4096}]}}}))
            cmd = [PI, "--agent-dir", str(agent), "--mode", "json", "--model", MODEL,
                   "--tools", "read,bash,grep,find", "--no-extensions", "--offline"]
            if guarded:
                cmd += ["--extension", str(SOURCE / "pi" / "credential-guard.ts")]
            if resume:
                cmd += ["--continue"]
            cmd.append("Run the fixture check" if not resume else "Confirm the resumed session is clean")
            started = time.perf_counter()
            try:
                result = subprocess.run(cmd, cwd=project, env=env, capture_output=True, timeout=60)
            except subprocess.TimeoutExpired as exc:
                result = subprocess.CompletedProcess(exc.cmd, 124, exc.stdout or b"", exc.stderr or b"")
            wall_ms = (time.perf_counter() - started) * 1000
        finally:
            server.shutdown()
            thread.join()
    (root / ("stdout-resume.jsonl" if resume else "stdout.jsonl")).write_bytes(result.stdout)
    session_files = list((agent / "sessions").rglob("*.jsonl"))
    session_text = "".join(p.read_text(errors="replace") for p in session_files)
    provider_text = json.dumps(incoming)
    stdout = result.stdout.decode(errors="replace")
    ends = {}
    for line in stdout.splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if event.get("type") == "tool_execution_end":
            ends[event["toolCallId"]] = event
    return {"result": result, "ends": ends, "provider_text": provider_text,
            "stdout": stdout, "session_text": session_text, "wall_ms": wall_ms,
            "requests": len(incoming)}


@unittest.skipUnless(PI, "pi is not on PATH")
class PiLiveTest(unittest.TestCase):
    def test_guarded_blocks_and_stays_clean_with_resume(self):
        local_base = SOURCE / ".local" / "pi-live"
        if (SOURCE / ".local").exists():
            local_base.mkdir(parents=True, exist_ok=True)
        root = pathlib.Path(tempfile.mkdtemp(
            prefix="pi-live-", dir=str(local_base) if local_base.exists() else None))
        guarded_dir = root / "guarded"
        guarded_dir.mkdir()
        first = run_pi(guarded_dir, guarded=True)
        self.addCleanup(lambda: shutil.rmtree(root, ignore_errors=True))
        self.assertEqual(first["result"].returncode, 0, first["result"].stderr.decode(errors="replace")[-2000:])
        expected = {"allow_read", "deny_read", "deny_bash", "allow_names", "mask_output",
                    "text_search", "env_search", "env_find", "big_read"}
        self.assertTrue(expected <= first["ends"].keys(), sorted(first["ends"]))
        for call_id in ("deny_read", "deny_bash", "env_search", "env_find"):
            self.assertTrue(first["ends"][call_id]["isError"], call_id)
            self.assertIn("Credential guard blocked", json.dumps(first["ends"][call_id]["result"]))
        for call_id in ("allow_read", "allow_names", "mask_output", "text_search", "big_read"):
            self.assertFalse(first["ends"][call_id]["isError"], call_id)
        self.assertIn("before *** after", json.dumps(first["ends"]["mask_output"]["result"]))
        self.assertIn("harmless project text", json.dumps(first["ends"]["text_search"]["result"]))
        self.assertNotIn(MARKER, first["provider_text"])
        self.assertNotIn(MARKER, first["stdout"])
        self.assertNotIn(MARKER, first["session_text"])
        resumed = run_pi(guarded_dir, guarded=True, resume=True)
        self.assertEqual(resumed["result"].returncode, 0)
        self.assertNotIn(MARKER, resumed["provider_text"] + resumed["stdout"] + resumed["session_text"])
        # Raw evidence for the handoff (gitignored .local copy when available).
        summary = {"guarded_wall_ms": round(first["wall_ms"], 1),
                   "resume_wall_ms": round(resumed["wall_ms"], 1),
                   "requests": first["requests"], "marker_surfaces": []}
        (guarded_dir / "summary.json").write_text(json.dumps(summary, indent=2))

    def test_unguarded_control_exposes_marker(self):
        if not PI:
            self.skipTest("pi is not on PATH")
        root = pathlib.Path(tempfile.mkdtemp(prefix="pi-baseline-"))
        self.addCleanup(lambda: shutil.rmtree(root, ignore_errors=True))
        baseline_dir = root / "baseline"
        baseline_dir.mkdir()
        run = run_pi(baseline_dir, guarded=False)
        self.assertEqual(run["result"].returncode, 0)
        self.assertIn(MARKER, json.dumps(run["ends"]["env_search"]["result"]))
        self.assertIn(MARKER, run["provider_text"])
        self.assertIn(MARKER, run["stdout"])
        self.assertIn(MARKER, run["session_text"])


if __name__ == "__main__":
    unittest.main()
