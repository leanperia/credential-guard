#!/usr/bin/env python3
"""Ordinary-task cost matrix (protocol level, no network, synthetic only).

Runs one scripted task sequence through two harnesses:

- ``engine``: ``credential_guard.py`` directly (all clients share this policy).
- ``cursor``: ``run_guard.sh`` (the Cursor command wrapper at protocol level).

Each task records the decision, whether it matches the expected policy, wall
time, and child CPU time. A redaction microbench then compares a full project
scan against an explicit values file (``CREDENTIAL_GUARD_PROJECT_SCAN=0``),
which is the recommended latency control for large trees.

Native Pi and OpenCode loopback replays live in ``tests/integration/``;
Codex coverage there is adapter-level only. This file stays fast and
binary-free and makes no live-model completion, retry, or concurrency claims.

Raw output is saved under ``.local/task-matrix/<timestamp>/`` (gitignored).
Pass ``--extra-engine PATH`` to compare a competitor policy script with the
same JSON decision and exit-code contract.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import statistics
try:
    import resource
    _HAVE_RESOURCE = True
except ImportError:  # Windows and other non-POSIX platforms.
    resource = None  # type: ignore[assignment]
    _HAVE_RESOURCE = False
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENGINE = ROOT / "credential_guard.py"
CURSOR = ROOT / "run_guard.sh"

TASKS: list[tuple[str, dict, str]] = [
    ("read ordinary file", {"tool_name": "read", "tool_input": {"path": "normal.txt"}}, "allow"),
    ("read template", {"tool_name": "read", "tool_input": {"path": ".env.example"}}, "allow"),
    ("read credential file", {"tool_name": "read", "tool_input": {"path": ".env"}}, "deny"),
    ("text-scoped search", {"tool_name": "grep", "tool_input": {"path": ".", "pattern": "harmless", "include": "[!.]*.txt"}}, "allow"),
    ("hidden-overlap search", {"tool_name": "grep", "tool_input": {"path": ".", "pattern": "harmless", "include": "*.txt"}}, "deny"),
    ("negated search", {"tool_name": "grep", "tool_input": {"path": ".", "pattern": "harmless", "include": "!*.txt"}}, "deny"),
    ("credential-scoped search", {"tool_name": "grep", "tool_input": {"path": ".", "pattern": "KEY", "include": ".env*"}}, "deny"),
    ("key-name listing", {"command": "grep -oE '^[A-Za-z0-9_]+=' .env | sort -u"}, "allow"),
    ("shell credential read", {"command": "cat .env"}, "deny"),
    ("shell filename inventory", {"command": "rg --hidden --files -g '!.env*' ."}, "allow"),
    ("safe glob", {"tool_name": "glob", "tool_input": {"path": ".", "pattern": "**/[!.]*.py"}}, "allow"),
    ("credential glob", {"tool_name": "glob", "tool_input": {"path": ".", "pattern": "**/.env*"}}, "deny"),
]


def child_cpu() -> float:
    # Linux-only: child CPU accounting needs POSIX getrusage.
    if not _HAVE_RESOURCE:
        raise SystemExit("task_matrix.py is Linux-only (the resource module is unavailable)")
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime + usage.ru_stime


def run_process(argv: list[str], payload: str, cwd: Path, env: dict) -> tuple[int, str, float, float]:
    cpu_start = child_cpu()
    wall_start = time.perf_counter()
    try:
        result = subprocess.run(
            argv, input=payload, cwd=cwd, env=env,
            text=True, capture_output=True, timeout=15,
        )
        wall = (time.perf_counter() - wall_start) * 1000
        cpu = (child_cpu() - cpu_start) * 1000
        return result.returncode, result.stdout, wall, cpu
    except subprocess.TimeoutExpired:
        wall = (time.perf_counter() - wall_start) * 1000
        cpu = (child_cpu() - cpu_start) * 1000
        return 124, "", wall, cpu


def run_once(argv: list[str], payload: str, cwd: Path, env: dict) -> tuple[int, str, float, float]:
    returncode, stdout, wall, cpu = run_process(argv, payload, cwd, env)
    try:
        response = json.loads(stdout)
    except json.JSONDecodeError:
        response = None
    decision = response.get("permission") if isinstance(response, dict) else None
    if decision not in ("allow", "deny"):
        decision = "ERROR"
    return returncode, decision, wall, cpu


def run_redaction_once(argv: list[str], payload: str, cwd: Path, env: dict) -> tuple[int, str, float, float]:
    return run_process(argv, payload, cwd, env)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=5, help="Samples per task per harness")
    parser.add_argument("--extra-engine", type=Path, default=None,
                        help="Competitor policy script with the same JSON contract")
    parser.add_argument("--save-dir", type=Path, default=None, help="Raw-output directory")
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")

    harnesses: dict[str, list[str]] = {
        "engine": [sys.executable, str(ENGINE)],
        "cursor": [str(CURSOR)],
    }
    if args.extra_engine is not None:
        if not args.extra_engine.is_file():
            parser.error(f"--extra-engine not found: {args.extra_engine}")
        harnesses["competitor"] = [sys.executable, str(args.extra_engine.resolve())]

    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    save_dir = args.save_dir or (ROOT / ".local" / "task-matrix" / stamp)
    save_dir.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="credential-guard-matrix-") as scratch:
        work = Path(scratch) / "project"
        work.mkdir()
        (work / "normal.txt").write_text("This is harmless project text.\n")
        (work / ".env").write_text("DEMO_API_KEY=synthetic-matrix-value-1\n")
        (work / ".env.example").write_text("DEMO_API_KEY=replace-me\n")
        (work / "app.py").write_text("print('hello')\n")
        env = {"PATH": "/usr/bin:/bin", "HOME": scratch, "LANG": "C.UTF-8"}

        rows: list[dict] = []
        for name, payload_fields, expected in TASKS:
            payload = json.dumps({"tool_name": "read", **payload_fields})
            for harness, argv in harnesses.items():
                samples = []
                expected_rc = 0 if expected == "allow" else 2
                for _ in range(args.runs):
                    returncode, decision, wall, cpu = run_once(argv, payload, work, env)
                    samples.append({
                        "returncode": returncode, "decision": decision,
                        "wall_ms": round(wall, 3), "cpu_ms": round(cpu, 3),
                    })
                walls = [sample["wall_ms"] for sample in samples]
                cpus = [sample["cpu_ms"] for sample in samples]
                match = all(
                    sample["returncode"] == expected_rc and sample["decision"] == expected
                    for sample in samples
                )
                rows.append({
                    "task": name, "harness": harness, "expected": expected,
                    "decision": samples[-1]["decision"], "match": match,
                    "false_denial": expected == "allow" and any(
                        sample["returncode"] != 0 or sample["decision"] != "allow"
                        for sample in samples
                    ),
                    "samples": samples,
                    "wall_median_ms": round(statistics.median(walls), 1),
                    "cpu_median_ms": round(statistics.median(cpus), 1),
                })

        # Redaction microbench: full project scan vs explicit values file.
        big = Path(scratch) / "big-project"
        (big / "src").mkdir(parents=True)
        for i in range(400):
            (big / "src" / f"module-{i}.py").write_text(f"# module {i}\nVALUE = {i}\n")
        (big / ".env").write_text("DEMO_TOKEN=synthetic-matrix-redact-9\n")
        values_file = Path(scratch) / "values.txt"
        values_file.write_text("synthetic-matrix-redact-9\n")
        redact_payload = "output synthetic-matrix-redact-9 tail"
        redact_rows = []
        for label, extra in (("project-scan", {}), ("values-file-only", {"CREDENTIAL_GUARD_PROJECT_SCAN": "0"})):
            renv = {**env, **extra}
            argv = [sys.executable, str(ENGINE), "--redact", "--cwd", str(big)]
            if label == "values-file-only":
                argv += ["--values-file", str(values_file)]
            samples = []
            for _ in range(args.runs):
                returncode, stdout, wall, cpu = run_redaction_once(argv, redact_payload, big, renv)
                samples.append({
                    "returncode": returncode, "stdout": stdout,
                    "wall_ms": round(wall, 3), "cpu_ms": round(cpu, 3),
                })
            walls = [sample["wall_ms"] for sample in samples]
            cpus = [sample["cpu_ms"] for sample in samples]
            masked = all(
                sample["returncode"] == 0 and sample["stdout"] == "output *** tail"
                for sample in samples
            )
            redact_rows.append({
                "mode": label, "masked": masked, "samples": samples,
                "wall_median_ms": round(statistics.median(walls), 1),
                "cpu_median_ms": round(statistics.median(cpus), 1),
            })

    report = {"tasks": rows, "redaction": redact_rows,
              "harnesses": list(harnesses), "runs": args.runs}
    (save_dir / "matrix.json").write_text(json.dumps(report, indent=2))

    print(f"{'task':26} {'harness':10} {'exp':6} {'got':6} {'wall p50':>9} {'cpu p50':>8}")
    for row in rows:
        flag = "" if row["match"] else "  <-- MISMATCH"
        print(f"{row['task']:26} {row['harness']:10} {row['expected']:6} "
              f"{row['decision']:6} {row['wall_median_ms']:7.1f}ms {row['cpu_median_ms']:7.1f}ms{flag}")
    print("\nredaction (400-file project):")
    for row in redact_rows:
        print(f"  {row['mode']:16} masked={row['masked']} wall p50={row['wall_median_ms']:.1f}ms")
    mismatches = [r for r in rows if not r["match"]]
    unmasked = [r for r in redact_rows if not r["masked"]]
    print(f"\nraw: {save_dir / 'matrix.json'}")
    if mismatches or unmasked:
        print(f"MISMATCHES: {len(mismatches)} task, {len(unmasked)} redaction")
        return 1
    print("All protocol tasks matched the expected policy and all markers were masked.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
