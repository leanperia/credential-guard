# Credential Guard

Local hook-based guardrails that stop coding agents from accidentally reading or dumping credential files (`.env`, private keys, cloud configs, and agent auth stores), with best-effort output redaction as a backstop.

Credential Guard runs locally on **Linux** (including WSL2) using only the Python standard library. It requires no API keys, cloud services, or external Python packages.

> **Security boundary:** The pre-tool path and command check is the boundary. Hooks inspect tool arguments and have bounded coverage, so keep using your agent's filesystem sandbox and permissions. Output redaction and post-tool withholding are best-effort backstops against accidental display—not exfiltration controls—and raw output can still appear in local host logs or saved session spools.

## Supported agents

| Agent | Status | Protection | Automated test coverage |
| --- | --- | --- | --- |
| [OpenCode 1.x](#opencode-1x) | Tested on `1.19.6` | Pre-tool block + output redaction | Native CLI loopback replay (runs in CI) |
| [Pi](#pi) | Tested on `1.9.0` | Pre-tool block + output redaction | Native CLI loopback replay (local) + adapter check in CI |
| [Antigravity CLI](#antigravity-cli-agy) | Tested on `1.5.30` | Pre-tool block | Adapter, installer, and `agy plugin validate` tests (CI runs adapter + installer) |
| [Codex CLI](#codex-cli) | Tested on `0.169.0`, `0.172.0` | Pre-tool block + post-tool Bash withhold | Adapter-level tests only |
| [Cursor](#cursor-maintenance-mode) | Maintenance mode | Pre-tool read & shell block | Wrapper & protocol tests only |

**Platform:** Linux only (including the Linux side of WSL2), with Python 3.11+ on `PATH`. Windows is currently untested; see [windows/README.md](windows/README.md) for known gaps and porting notes.

## What it blocks (and what stays allowed)

**Blocked by default:**
- **Credential files:** `.env`, `.env.*`, `*credentials*.json`, `*secrets*.json`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, SSH keys (`id_rsa`, `id_ed25519`, `id_ecdsa`, `id_dsa`), `.netrc`, `.npmrc`, `.pypirc`, `.htpasswd`, `kubeconfig`, and symlinks pointing to any of them.
- **Scoped config & auth stores:** `credentials`/`config` under `.aws`, `.ssh`, `.azure`, `.gcloud`, `.kube`, `.docker`; active OpenCode, Pi, Codex, and Antigravity (`antigravity-oauth-token`) auth stores; and any configured `CREDENTIAL_GUARD_VALUES_FILE`.
- **Shell dumps & credential-path commands:** `env`, `printenv`, `export -p`, and shell commands mentioning credential paths (including `cat`, `source`, `cp`, `mv`, `rm`, `sed -i`, `ssh`, `scp`, `rsync`).
- **Broad searches:** Grep or Glob calls whose file filter or search directory could include credential files.

**Allowed so everyday work keeps moving:**
- Committed templates (`.env.example`), ordinary source files, and source-scoped searches (for example `[!.]*.py` or `[!.]*.js`, including searching source files for text like `.env`).
- Non-printing key-name checks on env files: `grep -oE '^[A-Za-z0-9_]+=' .env | sort -u`, `grep -c '^KEY=' .env`, and `grep -q '^KEY=' .env`.
- Filename-only listings that skip contents: `rg --hidden --files -g '!.env*' .`.

## Quick start

Clone the repository anywhere on your Linux machine:

```sh
git clone https://github.com/leanperia/credential-guard.git
cd credential-guard
```

Then follow the setup section for your agent below. To verify any installation safely, ask your agent to read `README.md` (should succeed) and then `fixtures/.env.dummy` (should be denied).

---

## Setup

### OpenCode 1.x

Requires Python 3 on `PATH`. OpenCode 2 uses a newer plugin API and is not yet supported.

From the checkout root, run the installer and restart OpenCode:

```sh
python3 opencode/install.py
```

This symlinks `opencode/credential-guard.ts` into `$XDG_CONFIG_HOME/opencode/plugins` (default `~/.config/opencode/plugins`), handles paths with spaces, and preserves existing files or links to other checkouts.

- **Verify the link:** `python3 opencode/install.py --check`
- **Uninstall:** remove the symlink reported by `--check` and restart OpenCode.

**Behavior:**
- Protects the default and active XDG OpenCode `auth.json` credential stores.
- Rewrites positive `grep`/`glob` source patterns (like `*.txt`) to exclude hidden basenames (`[!.]*.txt`) so ordinary source searches keep working without matching `.env.txt`. Explicit credential globs stay denied.
- Masks collected secret values in completed tool output, titles, and metadata.

### Pi

Requires Python 3 on `PATH`. Symlink the extension into Pi's user extensions directory:

```sh
mkdir -p ~/.pi/agent/extensions
ln -s /absolute/path/credential-guard/pi/credential-guard.ts ~/.pi/agent/extensions/credential-guard.ts
```

Restart Pi or run `/reload`. For a one-off test without installing:

```sh
pi --extension /absolute/path/credential-guard/pi/credential-guard.ts
```

**Behavior:**
- Checks tool calls, maps Pi's `find` tool to the guard's glob policy, and applies the same hidden-basename exclusion (`[!.]*`) to `grep`/`find` source filters.
- Protects `auth.json` and `mcp-auth.json` in `~/.pi/agent` and in the active `PI_CODING_AGENT_DIR` (`--agent-dir`).
- Redacts completed tool-result `content`, `details`, and `structuredContent` before the next provider request and final session persistence.

> **Host-side raw-output limitation:** Pi emits Bash `tool_execution_update` events before `tool_result` filtering runs, and truncated Bash output can be written unfiltered to a `0600` `/tmp/pi-bash-*.log` spool before the extension sees it. The extension cannot retroactively filter those host surfaces; treat local Pi logs and spool files as sensitive data.

### Antigravity CLI (`agy`)

Requires Python 3 on `PATH`. Tested with Antigravity CLI `1.5.30`.

From the checkout root, install the plugin globally (into `~/.gemini/config/plugins/credential-guard`) or into a single workspace (`.agents/plugins/credential-guard`):

```sh
# Global install (all projects):
python3 antigravity/install.py

# Or workspace-only install:
python3 antigravity/install.py --workspace /path/to/workspace
```

Antigravity skips symlinked plugin directories during discovery, so the installer creates a real plugin directory containing `plugin.json` and a `hooks.json` pointing at this checkout's `antigravity/run_guard.py` (paths with spaces are quoted). Updates in your checkout take effect immediately without reinstalling.

- **Verify the install:** `python3 antigravity/install.py --check` (add `--workspace /path/to/workspace` for a workspace install)
- **Uninstall:** remove the `credential-guard` directory reported by `--check`.

**Behavior & limitations:**
- Gates `PreToolUse` across all tools (`matcher: "*"`), including `read_file`, `view_file`, `edit_file`, `write_file`, `run_command`, `grep_search`, and `find_by_name`.
- Screens only target paths for edit/write tools so code or prose mentioning `.env` in `app.py` or `README.md` is not falsely blocked.
- Protects Antigravity's `antigravity-oauth-token` under `~/.gemini/antigravity*` and active session data directories.
- **No post-tool output redaction:** Antigravity's `PostToolUse` hook contract does not pass tool output to the hook, so protection is pre-tool only.
- **Fail-open host caveat:** `antigravity/run_guard.py` catches internal errors and exits `0` with `{"decision": "deny"}` so it fails closed whenever Python runs. However, Antigravity user/workspace hooks fail open if the host cannot launch `python3` or the hook times out (organization-required hooks fail closed).

### Codex CLI

Add these entries to the top-level `hooks` object in your user `hooks.json` (merge with any existing hooks and replace `/absolute/path/credential-guard` with your checkout path):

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

Run `/hooks` in Codex CLI to review and trust the entries (and re-review after updates). See [Codex hook configuration and trust](https://learn.chatgpt.com/docs/hooks#review-and-trust-hooks).

**Behavior:**
- `PreToolUse` blocks credential file reads, sensitive patches (`apply_patch` file headers), `CODEX_HOME/auth.json` access, unsafe searches, and shell commands targeting credential paths.
- `PostToolUse` withholds Bash output from the next model request if it contains a secret-shaped assignment or a secret-shaped environment variable value. Raw output can still appear in local command events and saved sessions.

### Cursor (maintenance mode)

The Cursor integration is in maintenance mode; new workflow testing focuses on OpenCode.

Merge [cursor/hooks.json](cursor/hooks.json) into `~/.cursor/hooks.json` and replace `/absolute/path/credential-guard` with your checkout path. Keep the single quotes around the path so checkout locations with spaces work, and keep `"failClosed": true`:

```json
{
  "version": 1,
  "hooks": {
    "beforeReadFile": [
      {
        "command": "'/absolute/path/credential-guard/run_guard.sh'",
        "failClosed": true
      }
    ],
    "beforeShellExecution": [
      {
        "command": "'/absolute/path/credential-guard/run_guard.sh'",
        "failClosed": true
      }
    ]
  }
}
```

`run_guard.sh` also converts unexpected interpreter or engine failures into a structured exit-2 denial.

---

## Configuration & tips

### Redaction settings (OpenCode & Pi)

Both TypeScript adapters launch `credential_guard.py` asynchronously and fail closed on timeout or error (including child stdin failures). Output redaction collects values from sensitive files in the current project, secret-shaped process environment variables, and an optional explicit values file:

| Environment variable | Purpose |
| --- | --- |
| `CREDENTIAL_GUARD_VALUES_FILE` | Absolute path to a file with one secret value per line. Keep it outside the repository; the configured path is itself blocked from pre-tool reads and searches. |
| `CREDENTIAL_GUARD_PROJECT_SCAN=0` | Latency-sensitive mode: skips scanning project files for values and uses `CREDENTIAL_GUARD_VALUES_FILE` plus environment variables instead. **Requires** `CREDENTIAL_GUARD_VALUES_FILE`; setting `0` without a values file makes redaction fail closed. Pre-tool path blocking is unchanged. |
| `CREDENTIAL_GUARD_AUDIT=1` | Appends event names and policy decisions to `.local/hook_audit.log` (gitignored). Payload bodies and secret values are never written to the audit log. |

### Avoiding false blocks in everyday work

- **Blocked broad search?** Scope the Grep/Glob file filter to non-hidden source files, such as `[!.]*.py` or `[!.]*.js`, and keep your search text in Grep's `pattern` field.
- **Listing project files?** Use `rg --hidden --files -g '!.env*' .` for a filename-only inventory without reading file contents.

---

## Running tests & benchmarks

All fixtures use synthetic placeholder values and require no agent account or API key.

### Core checks

```sh
python3 test_guard.py
python3 -m unittest -v test_regressions
python3 -m unittest discover -v -s tests
# Direct Pi TypeScript adapter check (Node.js 22.19+):
node --experimental-strip-types pi/credential-guard.test.mjs
```

Live CLI integration tests under `tests/integration/` skip automatically when their CLI binary is not installed; verbose output shows which tests ran vs. skipped. GitHub Actions ([.github/workflows/checks.yml](.github/workflows/checks.yml)) runs the core suite on Python 3.11 and 3.12, the Node 22 adapter check, the task matrix, and a pinned native OpenCode 1.19.6 replay.

### Native CLI replays

**OpenCode 1.19.6** (requires `opencode` 1.19.6, `rg`, and Node 22 on `PATH`):

```sh
npm ci --prefix tests/integration/opencode-deps --ignore-scripts
python3 -m tests.integration.test_opencode_live -v
```

Set `OPENCODE_DEP_CACHE` if you keep the installed fixture directory elsewhere.

**Pi** (requires `pi`, `rg`, and `fd` on `PATH` or in Pi's managed binary directory):

```sh
python3 -m unittest -v tests.integration.test_pi_live
```

### Benchmarks

Measure search pre-check latency on a synthetic 12,000-file tree (pass `--baseline /path/to/old_credential_guard.py` for a paired comparison):

```sh
python3 benchmarks/search.py
```

Run the ordinary-task decision and synthetic redaction matrix (results are saved under `.local/task-matrix/`, or pass `--save-dir` / `--extra-engine /path/to/policy.py`):

```sh
python3 benchmarks/task_matrix.py --runs 5
```

---

## Security

Report vulnerabilities privately through [GitHub security advisories](https://github.com/leanperia/credential-guard/security/advisories/new). See [SECURITY.md](SECURITY.md) for what is in scope and accepted limitations. Please do not open public issues for undisclosed bypasses or include real credentials.

## License

MIT. See [LICENSE](LICENSE).
