"""Measure the pre-hook cost of searching a synthetic tree on POSIX."""

import argparse
import json
from pathlib import Path
import resource
import statistics
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter


def child_cpu():
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime + usage.ru_stime


def measure(engine, tree, profile, tool_input):
    payload = json.dumps({"tool_name": "grep", "tool_input": tool_input})
    cpu_start = child_cpu()
    wall_start = perf_counter()
    result = subprocess.run(
        [sys.executable, str(engine)],
        input=payload,
        cwd=tree,
        env={"HOME": str(profile)},
        text=True,
        capture_output=True,
        timeout=10,
        check=True,
    )
    wall, cpu = perf_counter() - wall_start, child_cpu() - cpu_start
    if json.loads(result.stdout) != {"permission": "allow"}:
        raise RuntimeError("The synthetic search must be allowed")
    return wall * 1000, cpu * 1000


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, help="Path to an earlier credential_guard.py")
    parser.add_argument("--runs", type=int, default=12)
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")
    engines = {"current": Path(__file__).resolve().parents[1] / "credential_guard.py"}
    if args.baseline:
        engines["baseline"] = args.baseline.resolve()

    with TemporaryDirectory(prefix="credential-guard-bench-") as scratch:
        tree = Path(scratch) / "source"
        profile = Path(scratch) / "profile"
        profile.mkdir()
        for group in range(30):
            for unit in range(50):
                unit_dir = tree / f"group-{group}" / f"unit-{unit}"
                unit_dir.mkdir(parents=True)
                for file in range(8):
                    (unit_dir / f"source-{file}.py").touch()
        print(f"12,000 files, warm caches, {args.runs} samples per case")
        for search, include in (("broad", {}), ("source-scoped", {"include": "[!.]*.py"})):
            tool_input = {"path": str(tree), "pattern": "setting", **include}
            samples = {name: [] for name in engines}
            for engine in engines.values():
                measure(engine, tree, profile, tool_input)
            for run in range(args.runs):
                order = list(engines) if run % 2 == 0 else reversed(engines)
                for name in order:
                    samples[name].append(measure(engines[name], tree, profile, tool_input))
            for name, values in samples.items():
                walls, cpus = zip(*values)
                print(
                    f"{search:13} {name:8} "
                    f"median wall {statistics.median(walls):6.1f} ms, "
                    f"median child CPU {statistics.median(cpus):6.1f} ms"
                )


if __name__ == "__main__":
    main()
