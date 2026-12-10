import { spawn } from "node:child_process"
import { resolve } from "node:path"
import { fileURLToPath } from "node:url"

const GUARD = fileURLToPath(new URL("../credential_guard.py", import.meta.url))
const PYTHON = "python3"
const CHECK_FAILED =
  "Credential guard blocked this action because the policy check failed. " +
  "Check that Python 3 and the policy engine are available."

const DECIDE_TIMEOUT_MS = 10_000
const REDACT_TIMEOUT_MS = 15_000
const REDACT_MAX_BUFFER = 64 * 1024 * 1024
const WITHHELD = "[redaction-failed: output withheld]"

// A positive source glob such as *.txt can otherwise include .env.txt when
// the backend includes hidden files. Keep benign searches but exclude hidden
// basenames; the shared engine remains the final policy check.
function excludeHiddenBasenames(pattern: string): string {
  const slash = pattern.lastIndexOf("/")
  const base = pattern.slice(slash + 1)
  if (pattern.startsWith("!") || base.startsWith("!")) return pattern
  const replacement = base === "*" ? "[!.]*" : base.startsWith("*.") ? `[!.]${base}` : base
  return replacement === base ? pattern : `${pattern.slice(0, slash + 1)}${replacement}`
}

function scopeSearchInput(tool: string, input: Record<string, unknown>): void {
  const key = tool === "grep" ? "include" : tool === "glob" ? "pattern" : undefined
  if (key && typeof input[key] === "string") input[key] = excludeHiddenBasenames(input[key])
}

type ToolResult = { title?: string; output?: string; metadata?: unknown }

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

async function denialReason(tool: string, args: Record<string, unknown>, cwd?: string): Promise<string | undefined> {
  const toolInput = args ?? {}
  const hook: Record<string, unknown> = {
    hook_event_name: "preToolUse",
    tool_name: tool,
    tool_input: toolInput,
    cwd,
  }
  // Keep the shell command out of the engine's direct file-argument scan.
  if (typeof toolInput.command === "string" && toolInput.command.trim()) {
    hook.command = toolInput.command
    const rest: Record<string, unknown> = { ...toolInput }
    delete rest.command
    hook.tool_input = rest
  }
  const payload = JSON.stringify(hook)
  const proc = await runGuard([GUARD], payload, {
    timeoutMs: DECIDE_TIMEOUT_MS,
    maxBuffer: 1024 * 1024,
    cwd,
    env: { ...process.env },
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

// Send all display fields in one call so the project's values are collected once.
async function redact(result: ToolResult, cwd?: string): Promise<ToolResult> {
  const args = [GUARD, "--redact-json"]
  if (cwd) {
    args.push("--cwd", cwd)
  }
  const valuesFile = process.env.CREDENTIAL_GUARD_VALUES_FILE
  if (valuesFile) {
    args.push("--values-file", valuesFile)
  }
  try {
    const proc = await runGuard(args, JSON.stringify(result), {
      timeoutMs: REDACT_TIMEOUT_MS,
      maxBuffer: REDACT_MAX_BUFFER,
    })
    if (proc.status === 0) {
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
      const args = output.args || {}
      scopeSearchInput(hookInput.tool, args)
      const toolCwd = hookInput.tool === "bash" && typeof args.workdir === "string" && args.workdir
        ? resolve(cwd ?? process.cwd(), args.workdir)
        : cwd
      const reason = await denialReason(hookInput.tool, args, toolCwd)
      if (reason) throw new Error(reason)
    },
    "tool.execute.after": async (
      _hookInput: { tool: string; args?: Record<string, unknown> },
      output: ToolResult,
    ) => {
      const { title, output: text, metadata } = output
      if (title !== undefined || text !== undefined || metadata !== undefined) {
        Object.assign(output, await redact({ title, output: text, metadata }, cwd))
      }
    },
  }
}

export default CredentialGuard
