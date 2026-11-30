import { spawn } from "node:child_process"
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

// Asynchronous subprocess launch: concurrent tool calls no longer serialize
// on one blocking spawnSync, and a slow scan cannot stall the event loop.
function runGuard(
  args: string[],
  input: string,
  options: { timeoutMs: number; maxBuffer: number; cwd?: string; env?: NodeJS.ProcessEnv },
): Promise<{ status: number | null; stdout: string }> {
  return new Promise((resolve) => {
    let stdout = ""
    let settled = false
    const finish = (status: number | null) => {
      if (settled) return
      settled = true
      resolve({ status, stdout })
    }
    let child
    try {
      child = spawn(PYTHON, args, {
        cwd: options.cwd,
        env: options.env,
        stdio: ["pipe", "pipe", "ignore"],
      })
    } catch {
      finish(null)
      return
    }
    const timer = setTimeout(() => {
      try {
        child.kill("SIGKILL")
      } catch {
        // Already exited; finish() below reports the timeout.
      }
      finish(null)
    }, options.timeoutMs)
    timer.unref?.()
    child.stdout.setEncoding("utf8")
    child.stdout.on("data", (chunk: string) => {
      stdout += chunk
      if (stdout.length > options.maxBuffer) {
        try {
          child.kill("SIGKILL")
        } catch {
          // Ignored: finish() reports the over-limit run as failed.
        }
        finish(null)
      }
    })
    child.on("error", () => {
      clearTimeout(timer)
      finish(null)
    })
    child.on("close", (code) => {
      clearTimeout(timer)
      finish(code)
    })
    try {
      child.stdin.write(input)
      child.stdin.end()
    } catch {
      clearTimeout(timer)
      finish(null)
    }
  })
}

async function allows(tool: string, input: Record<string, unknown>, cwd: string): Promise<boolean> {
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
  const proc = await runGuard([GUARD], JSON.stringify(hook), {
    timeoutMs: DECIDE_TIMEOUT_MS,
    maxBuffer: 1024 * 1024,
    cwd,
    env: { ...process.env, GUARD_REDACT_ACTIVE: "1" },
  })
  if (proc.status !== 0) return false
  try {
    return JSON.parse(proc.stdout)?.permission === "allow"
  } catch {
    return false
  }
}

// Redact every model-facing tool-result field in one engine invocation. Pi
// applies tool_result patches before tool_execution_end and session persistence.
async function redact(result: ToolResult, cwd: string): Promise<ToolResult> {
  const args = [GUARD, "--redact-json", "--cwd", cwd]
  const valuesFile = process.env.CREDENTIAL_GUARD_VALUES_FILE
  if (valuesFile) args.push("--values-file", valuesFile)
  try {
    const proc = await runGuard(args, JSON.stringify(result), {
      timeoutMs: REDACT_TIMEOUT_MS,
      maxBuffer: REDACT_MAX_BUFFER,
    })
    if (proc.status === 0) {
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
    if (!(await allows(event.toolName, input, ctx.cwd))) {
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
