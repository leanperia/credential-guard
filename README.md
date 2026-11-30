# Credential Guard

Credential Guard checks supported coding-agent tool calls for accidental credential reads. The Python policy recognizes common credential files, distinguishes key-name checks from value reads, and rejects searches that may include credential files. The adapters can also filter certain tool results before they reach the model.

Use the client's filesystem sandbox and permissions to enforce access. The hooks inspect tool arguments and have bounded coverage. Codex can withhold a supported Bash result from the next model request after the command has run. Raw output can still appear in local command events and saved sessions.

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

The plugin masks known values in output, titles, and metadata. It looks for values in the project directory. To include values from another source, start OpenCode with `CREDENTIAL_GUARD_VALUES_FILE` pointing to an explicit file with one value per line. Keep that file outside the repository.

## Pi

The extension was tested with Pi 1.7.0. With Python 3 on your path, add a symlink in Pi's user extension directory.

```sh
mkdir -p ~/.pi/agent/extensions
ln -s /absolute/path/credential-guard/pi/credential-guard.ts ~/.pi/agent/extensions/credential-guard.ts
```

Restart Pi or run `/reload`, then verify both an ordinary read and a denied credential read using synthetic values. For a one-off check, use `pi --extension /absolute/path/credential-guard/pi/credential-guard.ts`.

The extension checks agent tool calls, maps Pi's `find` tool to the guard's glob policy, and redacts tool-result content, details, and structured content before the next provider request and session persistence. It looks for values in the project directory. `CREDENTIAL_GUARD_VALUES_FILE` can add an explicit file with one value per line; keep that file outside the repository.

The native 1.7.0 replay used synthetic values and a loopback provider. Guarded runs kept the marker out of provider requests, JSON tool events, and saved sessions; the unguarded control exposed it on all three surfaces.

## Cursor

The Cursor command wrapper is included and tested at the protocol level.

## Local checks

```sh
python3 test_guard.py
python3 -m unittest test_regressions
# Optional direct adapter check (Node.js 22.19+):
node --experimental-strip-types pi/credential-guard.test.mjs
```

The fixtures contain synthetic values. `.local/` is gitignored for private notes and optional local audit data. Set `CREDENTIAL_GUARD_AUDIT=1` when running the Python entry point to record event names and decisions locally.

## Search benchmark

```sh
python3 benchmarks/search.py
```

On a warm synthetic tree containing 12,000 ordinary files, the broad search pre-check took **59 ms median CPU**, down from **803 ms** before the directory-walk change. A source-scoped search stayed near **28 ms**. The measurement covers the hook subprocess and excludes the search itself and model latency. Pass `--baseline` with a path to an earlier copy of `credential_guard.py` to repeat the paired comparison.
