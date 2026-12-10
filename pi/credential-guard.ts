import { spawn } from "node:child_process"
import { fileURLToPath } from "node:url"
import { basename, dirname, resolve } from "node:path"
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent"

const GUARD = fileURLToPath(new URL("../credential_guard.py", import.meta.url))
const PYTHON = "python3"
const CHECK_FAILED =
  "Credential guard blocked this action because the policy check failed. " +
  "Check that Python 3 and the policy engine are available."

const DECIDE_TIMEOUT_MS = 10_000
const REDACT_TIMEOUT_MS = 15_000
const REDACT_MAX_BUFFER = 64 * 1024 * 1024
const WITHHELD = "[redaction-failed: output withheld]"

// Ripgrep enables hidden files in Pi. A positive source glob such as *.txt
// would otherwise include .env.txt; exclude hidden basenames while retaining
// the ordinary source search. The shared engine still rejects unsafe globs.
function excludeHiddenBasenames(pattern: string): string {
  const slash = pattern.lastIndexOf("/")
  const base = pattern.slice(slash + 1)
  if (pattern.startsWith("!") || base.startsWith("!")) return pattern
  const replacement = base === "*" ? "[!.]*" : base.startsWith("*.") ? `[!.]${base}` : base
  return replacement === base ? pattern : `${pattern.slice(0, slash + 1)}${replacement}`
}

function scopeSearchInput(tool: string, input: Record<string, unknown>): void {
  const key = tool === "grep" ? "glob" : tool === "find" ? "pattern" : undefined
  if (key && typeof input[key] === "string") input[key] = excludeHiddenBasenames(input[key])
}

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
    child.stdin.on("error", () => {
      try {
        child.kill("SIGKILL")
      } catch {
        // Already exited; the result is still a failed guard invocation.
      }
      clearTimeout(timer)
      finish(null)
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

type AgentDirectoryContext = {
  cwd: string
  sessionManager?: { getSessionDir?: () => string }
}

function activeAgentDirectory(ctx: AgentDirectoryContext): string | undefined {
  if (process.env.PI_CODING_AGENT_DIR) return process.env.PI_CODING_AGENT_DIR
  const sessionDir = ctx.sessionManager?.getSessionDir?.()
  if (!sessionDir) return undefined
  // createAgentSession({agentDir}) does not set the CLI environment variable.
  // Recover the directory only from Pi's exact default session-path layout.
  const encodedCwd = `--${resolve(ctx.cwd).replace(/^[/\\]/, "").replace(/[/\\:]/g, "-")}--`
  if (basename(sessionDir) !== encodedCwd || basename(dirname(sessionDir)) !== "sessions") {
    return undefined
  }
  return dirname(dirname(sessionDir))
}

async function denialReason(
  tool: string,
  input: Record<string, unknown>,
  cwd: string,
  agentDir?: string,
): Promise<string | undefined> {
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
    env: {
      ...process.env,
      ...(agentDir ? { PI_CODING_AGENT_DIR: agentDir } : {}),
    },
  })
  try {
    const decision = JSON.parse(proc.stdout)
    if (proc.status === 0 && decision?.permission === "allow") return undefined
    if (
      proc.status === 2 && decision?.permission === "deny" &&
      typeof decision.agent_message === "string" && decision.agent_message.trim()
    ) {
      return decision.agent_message
    }
  } catch {
    // Incomplete output or a failed engine must block the action.
  }
  return CHECK_FAILED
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
    scopeSearchInput(event.toolName, input)
    const reason = await denialReason(event.toolName, input, ctx.cwd, activeAgentDirectory(ctx))
    if (reason) return { block: true, reason }
  })

  pi.on("tool_result", async (event, ctx) => {
    return redact({
      content: event.content,
      details: event.details,
      structuredContent: event.structuredContent,
    }, ctx.cwd)
  })
}
