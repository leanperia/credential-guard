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

The Cursor command wrapper is included and tested at the protocol level.

## Local checks

```sh
python3 test_guard.py
```

The fixtures contain synthetic values. `.local/` is gitignored for private notes and optional local audit data. Set `CREDENTIAL_GUARD_AUDIT=1` when running the Python entry point to record event names and decisions locally.
