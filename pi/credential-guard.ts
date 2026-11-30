import { spawnSync } from "node:child_process"
import { fileURLToPath } from "node:url"
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent"

const GUARD = fileURLToPath(new URL("../credential_guard.py", import.meta.url))
const PYTHON = "python3"
const MSG =
  "Credential guard blocked this action. Do not read, search, or print " +
  "credential files (.env*, *credentials*.json, *secrets*.json, *.pem/*.key). " +
  "Key names only via SHELL: grep -oE '^[A-Za-z0-9_]+=' FILE | sort -u"

const DECIDE_TIMEOUT_MS = 10_000
const REDACT_TIMEOUT_MS = 15_000
const REDACT_MAX_BUFFER = 64 * 1024 * 1024
const WITHHELD = "[redaction-failed: output withheld]"

type ToolResult = {
  content?: unknown
  details?: unknown
  structuredContent?: unknown
}

function allows(tool: string, input: Record<string, unknown>, cwd: string): boolean {
  const toolInput = input ?? {}
  const hook: Record<string, unknown> = {
    hook_event_name: "tool_call",
    tool_name: tool === "find" ? "glob" : tool,
    tool_input: toolInput,
    cwd,
  }
  // Let the shell classifier see one command string instead of treating the
  // nested command as a path during the generic recursive path scan.
  if (typeof toolInput.command === "string" && toolInput.command.trim()) {
    hook.command = toolInput.command
    const rest: Record<string, unknown> = { ...toolInput }
    delete rest.command
    hook.tool_input = rest
  }
  const proc = spawnSync(PYTHON, [GUARD], {
    input: JSON.stringify(hook),
    encoding: "utf8",
    timeout: DECIDE_TIMEOUT_MS,
    cwd,
    env: { ...process.env, GUARD_REDACT_ACTIVE: "1" },
  })
  if (proc.error || proc.status !== 0) return false
  try {
    return JSON.parse(proc.stdout)?.permission === "allow"
  } catch {
    return false
  }
}

// Redact every model-facing tool-result field in one engine invocation. Pi
// applies tool_result patches before tool_execution_end and session persistence.
function redact(result: ToolResult, cwd: string): ToolResult {
  const args = [GUARD, "--redact-json", "--cwd", cwd]
  const valuesFile = process.env.CREDENTIAL_GUARD_VALUES_FILE
  if (valuesFile) args.push("--values-file", valuesFile)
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
        (result.content === undefined || Array.isArray(checked.content)) &&
        (result.details === undefined || "details" in checked) &&
        (result.structuredContent === undefined || "structuredContent" in checked)
      ) {
        const patch: ToolResult = {}
        if (result.content !== undefined) patch.content = checked.content
        if (result.details !== undefined) patch.details = checked.details
        if (result.structuredContent !== undefined) {
          patch.structuredContent = checked.structuredContent
        }
        return patch
      }
    }
  } catch {
    // A failed check must not return the original model-facing fields.
  }
  return {
    content: [{ type: "text", text: WITHHELD }],
    details: {},
    structuredContent: null,
  }
}

export default function CredentialGuard(pi: ExtensionAPI) {
  pi.on("tool_call", async (event, ctx) => {
    const input = (event.input || {}) as Record<string, unknown>
    if (!allows(event.toolName, input, ctx.cwd)) {
      return { block: true, reason: MSG }
    }
  })

  pi.on("tool_result", async (event, ctx) => {
    return redact({
      content: event.content,
      details: event.details,
      structuredContent: event.structuredContent,
    }, ctx.cwd)
  })
}
