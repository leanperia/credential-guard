# Windows support (not started)

Credential Guard is **Linux-only** for now, including the Linux side of WSL2.
No harness has ever run on native Windows, and Windows support is untested
by every suite in this repo.

This folder is the designated home for Windows-related material so it stays
out of the way of the supported platform: future wrappers (`.cmd` / `.ps1`),
Windows CI configuration, and port notes live here. It is git-tracked
deliberately, so the scope decision and the gap list travel with the repo.

## What already works cross-platform

- `credential_guard.py` recognizes PowerShell verbs (`Get-Content`, `gc`,
  `Select-String`, `ReadAllText`, `type`) and PowerShell environment dumps
  (`gci Env:`, `Get-ChildItem Env:`) in addition to POSIX verbs. `pwsh`
  exists on Linux, so these patterns are live on the supported platform,
  and a future Windows port reuses the policy unchanged.
- Backslash path separators are normalized before basename checks.

## Known gaps (verified by inspection, December 2026)

1. **No Windows entry point.** `run_guard.sh` is bash-only. Cursor on
   Windows would need Git Bash/WSL or a native wrapper here.
2. **Interpreter discovery.** The TypeScript adapters (`opencode/`,
   `pi/`) spawn `python3`, which is usually absent on Windows (`py` /
   `python` instead). The fail-closed design turns that into denying
   everything — the worst way to discover the problem.
3. **POSIX-only measurement.** `benchmarks/task_matrix.py` uses the
   `resource` module for child CPU times; it refuses to run elsewhere.
4. **POSIX-only test plumbing.** Live tests assume POSIX shells and
   paths; Windows runs have never been attempted.
5. **Untested path semantics.** Drive letters (`C:\...`), `%APPDATA%`
   credential-store locations, Windows symlink privilege behavior, and
   plugin loading under the Windows builds of Pi, OpenCode, and Codex
   are all unexercised.

## What a port needs

- A native wrapper in this folder plus interpreter discovery shared by
  all three TypeScript/Python adapters (prefer `sys.executable`-style
  resolution over a hardcoded binary name).
- A `resource` fallback (wall-time-only) in the benchmark harness.
- A Windows CI leg (or a recorded manual pass) running at least
  `test_guard.py`, `test_regressions.py`, and the protocol tests.
- Per-client credential-store paths for Windows (`%APPDATA%`-based
  `auth.json` locations) added to the scoped rules with paired tests.
