import { spawnSync } from "node:child_process"
import { fileURLToPath } from "node:url"

const GUARD = fileURLToPath(new URL("../credential_guard.py", import.meta.url))
const PYTHON = "python3"
const MSG =
  "Credential guard blocked this action. Do not read, Grep, or print " +
  "credential files (.env*, *credentials*.json, *secrets*.json, *.pem/*.key). " +
  "Key names only via SHELL: grep -oE '^[A-Za-z0-9_]+=' FILE | sort -u"

// Output redaction is wired below (tool.execute.after), so the second line of
// defence is live. Activate the engine's redaction gate for every pre-tool
// decision: path-mentioning commands without content output (source,
// sed -i, cp/mv/...) are relaxed, while content reads (cat/head/base64/env/ssh
// and any non-keyname grep of a credential file) stay blocked. Without this
// the gate is off and every mention is denied.
const GATE_ENV: Record<string, string> = { GUARD_REDACT_ACTIVE: "1" }

const DECIDE_TIMEOUT_MS = 10_000
const REDACT_TIMEOUT_MS = 15_000
const REDACT_MAX_BUFFER = 64 * 1024 * 1024
const WITHHELD = "[redaction-failed: output withheld]"

type Decision = "allow" | "deny"

function decide(tool: string, args: Record<string, unknown>): Decision {
  const toolInput = args ?? {}
  const hook: Record<string, unknown> = {
    hook_event_name: "preToolUse",
    tool_name: tool,
    tool_input: toolInput,
  }
  // OpenCode nests shell args under tool_input, but the engine reads the
  // command from the top level. Worse, its path scan would treat the whole
  // command string as a credential path (basename ".env") and deny before the
  // redaction gate can relax a grep/source/sed. Hoist the command and drop
  // the duplicate so `_classify_command` decides instead.
  if (typeof toolInput.command === "string" && toolInput.command.trim()) {
    hook.command = toolInput.command
    const rest: Record<string, unknown> = { ...toolInput }
    delete rest.command
    hook.tool_input = rest
  }
  const payload = JSON.stringify(hook)
  const proc = spawnSync(PYTHON, [GUARD], {
    input: payload,
    encoding: "utf8",
    timeout: DECIDE_TIMEOUT_MS,
    env: { ...process.env, ...GATE_ENV },
  })
  if (proc.error || proc.status === null) {
    return "deny"
  }
  let body: { permission?: string } = {}
  try {
    body = JSON.parse((proc.stdout || "").trim() || "{}") as { permission?: string }
  } catch {
    return "deny"
  }
  if (proc.status === 2 || body.permission === "deny") {
    return "deny"
  }
  return "allow"
}

/**
 * Scrub known credential values out of arbitrary tool output.
 *
 * Fail closed: on spawn error/timeout — or any non-zero exit that produced no
 * stdout — the caller must never see the original text, so a withheld
 * placeholder is returned instead.
 */
function redact(text: string, cwd?: string): string {
  const args = [GUARD, "--redact"]
  if (cwd) {
    args.push("--cwd", cwd)
  }
  const proc = spawnSync(PYTHON, args, {
    input: text,
    encoding: "utf8",
    timeout: REDACT_TIMEOUT_MS,
    maxBuffer: REDACT_MAX_BUFFER,
  })
  if (proc.error || proc.status === null) {
    return WITHHELD
  }
  // The engine writes the scrubbed text — or its own withholding notice — to
  // stdout on every path, so trust any stdout it produced.
  if (typeof proc.stdout === "string" && proc.stdout.length > 0) {
    return proc.stdout
  }
  return proc.status === 0 ? "" : WITHHELD
}

const CredentialGuard = async (input?: {
  directory?: string | null
  worktree?: string | null
}) => {
  // Plugin init hands us the project directory; use it so the redactor
  // scavenges the same tree the tool ran in (it always scans $HOME too).
  const cwd = (input && (input.directory || input.worktree)) || undefined
  return {
    "tool.execute.before": async (
      hookInput: { tool: string },
      output: { args?: Record<string, unknown> },
    ) => {
      if (decide(hookInput.tool, output.args || {}) === "deny") {
        throw new Error(MSG)
      }
    },
    "tool.execute.after": async (
      _hookInput: { tool: string; args?: Record<string, unknown> },
      output: { title?: string; output?: string; metadata?: unknown },
    ) => {
      if (typeof output.output === "string" && output.output.length > 0) {
        output.output = redact(output.output, cwd)
      }
    },
  }
}

export default CredentialGuard
