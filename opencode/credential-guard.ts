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

type ToolResult = { title?: string; output?: string; metadata?: unknown }

function allows(tool: string, args: Record<string, unknown>, cwd?: string): boolean {
  const toolInput = args ?? {}
  const hook: Record<string, unknown> = {
    hook_event_name: "preToolUse",
    tool_name: tool,
    tool_input: toolInput,
    cwd,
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
    cwd,
    env: { ...process.env, ...GATE_ENV },
  })
  if (proc.error || proc.status !== 0) {
    return false
  }
  try {
    return JSON.parse(proc.stdout)?.permission === "allow"
  } catch {
    return false
  }
}

// Send all display fields in one call so the project's values are collected once.
function redact(result: ToolResult, cwd?: string): ToolResult {
  const args = [GUARD, "--redact-json"]
  if (cwd) {
    args.push("--cwd", cwd)
  }
  const valuesFile = process.env.CREDENTIAL_GUARD_VALUES_FILE
  if (valuesFile) {
    args.push("--values-file", valuesFile)
  }
  try {
    const proc = spawnSync(PYTHON, args, {
      input: JSON.stringify(result),
      encoding: "utf8",
      timeout: REDACT_TIMEOUT_MS,
      maxBuffer: REDACT_MAX_BUFFER,
    })
    if (!proc.error && proc.status === 0) {
      const checked = JSON.parse(proc.stdout)
      if (
        checked && typeof checked === "object" && !Array.isArray(checked) &&
        typeof checked.output === typeof result.output &&
        typeof checked.title === typeof result.title &&
        (result.metadata === undefined || "metadata" in checked)
      ) {
        return checked as ToolResult
      }
    }
  } catch {
    // A failed check must not return the original display fields.
  }
  return { title: "Credential guard", output: WITHHELD, metadata: {} }
}

const CredentialGuard = async (input?: {
  directory?: string | null
  worktree?: string | null
}) => {
  const cwd = (input && (input.directory || input.worktree)) || undefined
  return {
    "tool.execute.before": async (
      hookInput: { tool: string },
      output: { args?: Record<string, unknown> },
    ) => {
      if (!allows(hookInput.tool, output.args || {}, cwd)) {
        throw new Error(MSG)
      }
    },
    "tool.execute.after": async (
      _hookInput: { tool: string; args?: Record<string, unknown> },
      output: ToolResult,
    ) => {
      const { title, output: text, metadata } = output
      if (title !== undefined || text !== undefined || metadata !== undefined) {
        Object.assign(output, redact({ title, output: text, metadata }, cwd))
      }
    },
  }
}

export default CredentialGuard
