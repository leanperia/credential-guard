# Credential Guard

Credential Guard checks supported coding-agent tool calls for accidental credential reads. The Python policy recognizes common credential files, distinguishes key-name checks from value reads, and rejects searches that may include credential files. The adapters can also filter certain tool results before they reach the model.

Use the client's filesystem sandbox and permissions to enforce access. The hooks inspect tool arguments and have bounded coverage. Codex can withhold a supported Bash result from the next model request after the command has run. Raw output can still appear in local command events and saved sessions.

## Supported platform

**Linux only**, including the Linux side of WSL2. Windows is untested: no suite runs there, `run_guard.sh` needs bash, and the benchmark harness requires POSIX CPU accounting. Windows-related material and the full gap list live in `windows/` (git-tracked) until a port is started.

## Codex CLI

The adapter was tested with Codex CLI 0.169.0 and 0.172.0. Add these entries to the top-level `hooks` object in your user `hooks.json`. Merge with any existing entries and replace `/absolute/path` with the checkout's location.

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "python3 '/absolute/path/credential-guard/codex/run_guard.py'"
          }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "^Bash$",
        "hooks": [
          {
            "type": "command",
            "command": "python3 '/absolute/path/credential-guard/codex/run_guard.py'"
          }
        ]
      }
    ]
  }
}
```

Use `/hooks` to review and trust the entries, or re-review them after updates. [Codex hook configuration and trust](https://learn.chatgpt.com/docs/hooks#review-and-trust-hooks)

## OpenCode 1.x

The plugin was tested on OpenCode 1.19.6. With Python 3 on your path, add a symlink to the plugin in your user plugin directory.

```sh
mkdir -p ~/.config/opencode/plugins
ln -s /absolute/path/credential-guard/opencode/credential-guard.ts ~/.config/opencode/plugins/credential-guard.ts
```

Restart OpenCode and verify both an ordinary read and a denied credential read using the synthetic fixture. OpenCode 2 uses a newer plugin API and needs its own compatibility check.

The plugin masks known values in output, titles, and metadata. It looks for values in the project directory. To include values from another source, start OpenCode with `CREDENTIAL_GUARD_VALUES_FILE` pointing to an explicit file with one value per line. Keep that file outside the repository. Both adapters launch the engine asynchronously and fail closed on timeout or error, so concurrent tool calls do not serialize on one blocking subprocess.

For latency-sensitive setups with an explicit values file, set `CREDENTIAL_GUARD_PROJECT_SCAN=0` to skip the project-tree scan during redaction and use only the values file. The path block is unchanged; only the value-collection scope narrows.

## Pi

The extension was tested with Pi 1.7.0. With Python 3 on your path, add a symlink in Pi's user extension directory.

```sh
mkdir -p ~/.pi/agent/extensions
ln -s /absolute/path/credential-guard/pi/credential-guard.ts ~/.pi/agent/extensions/credential-guard.ts
```

Restart Pi or run `/reload`, then verify both an ordinary read and a denied credential read using synthetic values. For a one-off check, use `pi --extension /absolute/path/credential-guard/pi/credential-guard.ts`.

The extension checks agent tool calls, maps Pi's `find` tool to the guard's glob policy, and redacts tool-result content, details, and structured content before the next provider request and session persistence. It looks for values in the project directory. `CREDENTIAL_GUARD_VALUES_FILE` can add an explicit file with one value per line; keep that file outside the repository. With an explicit values file, `CREDENTIAL_GUARD_PROJECT_SCAN=0` skips the project-tree scan during redaction for lower latency; the path block is unchanged.

The native 1.7.0 replay used synthetic values and a loopback provider. Guarded runs kept the marker out of provider requests, JSON tool events, and saved sessions; the unguarded control exposed it on all three surfaces.

## Cursor

The Cursor command wrapper is included and tested at the protocol level (`tests/integration/test_cursor_protocol.py`).

## Local checks

```sh
python3 test_guard.py
python3 -m unittest test_regressions
python3 -m unittest discover -s tests
# Optional direct adapter check (Node.js 22.19+):
node --experimental-strip-types pi/credential-guard.test.mjs
```

`tests/integration/` holds tracked loopback replays with synthetic fixtures: Pi (blocked reads/searches, clean provider requests/events/sessions, resume stays clean), OpenCode 1.x (same surfaces plus the session database), Codex adapter decisions, the Cursor protocol sequence, and an OpenCode version/API compatibility record. Live CLI tests skip when the binary (or the pinned OpenCode plugin dependency cache) is unavailable; the Codex native replay is additionally opt-in via `CREDENTIAL_GUARD_LIVE_CODEX=1`.

The fixtures contain synthetic values. `.local/` is gitignored for private notes and optional local audit data. Set `CREDENTIAL_GUARD_AUDIT=1` when running the Python entry point to record event names and decisions locally.

## Search benchmark

```sh
python3 benchmarks/search.py
```

On a warm synthetic tree containing 12,000 ordinary files, the broad search pre-check took **59 ms median CPU**, down from **803 ms** before the directory-walk change. A source-scoped search stayed near **28 ms**. The measurement covers the hook subprocess and excludes the search itself and model latency. Pass `--baseline` with a path to an earlier copy of `credential_guard.py` to repeat the paired comparison.

## Ordinary-task cost matrix

```sh
python3 benchmarks/task_matrix.py --runs 5
# Compare a competitor policy script with the same JSON contract:
python3 benchmarks/task_matrix.py --extra-engine /path/to/policy.py
```

The matrix runs one scripted ordinary-task sequence (reads, template, credential reads, text- and credential-scoped searches, key-name listing, globs) through the shared engine and the Cursor wrapper, recording expected vs. actual decisions, false denials, wall time, and child CPU. A redaction microbench compares a full project scan against `CREDENTIAL_GUARD_PROJECT_SCAN=0` with an explicit values file. Recent protocol medians are near **30 ms** per decision for both harnesses (interpreter startup dominates on small trees). Live task cost — completion, retries, wall time, and marker surfaces for stock vs. guarded runs — is covered by `tests/integration/` against real CLIs. Raw logs stay in `.local/`; pass `--save-dir` to redirect them.
