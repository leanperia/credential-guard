import assert from "node:assert/strict"
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import CredentialGuard from "./credential-guard.ts"

const root = mkdtempSync(join(tmpdir(), "credential-guard-pi-"))
const marker = "syntheticPiFixtureA91pR6Uf48mPt5q7"
const handlers = new Map()
const pi = { on(name, handler) { handlers.set(name, handler) } }
const ctx = { cwd: root }
const savedAgentDir = process.env.PI_CODING_AGENT_DIR
delete process.env.PI_CODING_AGENT_DIR

try {
  writeFileSync(join(root, ".env"), `DEMO_API_KEY=${marker}\n`)
  writeFileSync(join(root, "notes.txt"), "ordinary engineering note\n")
  CredentialGuard(pi)
  const before = handlers.get("tool_call")
  const after = handlers.get("tool_result")
  assert.equal(typeof before, "function")
  assert.equal(typeof after, "function")

  assert.equal(await before({ toolName: "read", input: { path: join(root, "notes.txt") } }, ctx), undefined)
  assert.equal((await before({ toolName: "read", input: { path: join(root, ".env") } }, ctx))?.block, true)
  assert.equal((await before({ toolName: "bash", input: { command: "cat .env" } }, ctx))?.block, true)
  const searchInput = { pattern: "ordinary", path: root, glob: "*.txt" }
  assert.equal(await before({ toolName: "grep", input: searchInput }, ctx), undefined)
  assert.equal(searchInput.glob, "[!.]*.txt")
  const findInput = { pattern: "**/*.txt", path: root }
  assert.equal(await before({ toolName: "find", input: findInput }, ctx), undefined)
  assert.equal(findInput.pattern, "**/[!.]*.txt")
  assert.equal((await before({ toolName: "find", input: { pattern: ".env*", path: root } }, ctx))?.block, true)

  const sdkAgent = join(root, "sdk-agent")
  mkdirSync(sdkAgent, { recursive: true })
  const sdkAuth = join(sdkAgent, "auth.json")
  writeFileSync(sdkAuth, JSON.stringify({ loopback: { type: "api_key", key: marker } }))
  const encodedCwd = `--${root.replace(/^\//, "").replace(/[/\\:]/g, "-")}--`
  const sdkCtx = {
    cwd: root,
    sessionManager: { getSessionDir: () => join(sdkAgent, "sessions", encodedCwd) },
  }
  assert.equal((await before({ toolName: "read", input: { path: sdkAuth } }, sdkCtx))?.block, true)

  const clean = await after({
    content: [{ type: "text", text: `before ${marker} after` }],
    details: { nested: marker },
    structuredContent: { display: marker },
  }, ctx)
  assert.equal(JSON.stringify(clean).includes(marker), false)
  assert.equal(clean.content[0].text, "before *** after")
  assert.equal(clean.details.nested, "***")
  assert.equal(clean.structuredContent.display, "***")

  process.env.CREDENTIAL_GUARD_VALUES_FILE = join(root, "missing-values.txt")
  const withheld = await after({
    content: [{ type: "text", text: marker }],
    details: { value: marker },
    structuredContent: { value: marker },
  }, ctx)
  assert.equal(JSON.stringify(withheld).includes(marker), false)
  assert.equal(withheld.content[0].text, "[redaction-failed: output withheld]")
  assert.deepEqual(withheld.details, {})
  assert.equal(withheld.structuredContent, null)
  console.log("Pi adapter checks passed")
} finally {
  delete process.env.CREDENTIAL_GUARD_VALUES_FILE
  if (savedAgentDir === undefined) delete process.env.PI_CODING_AGENT_DIR
  else process.env.PI_CODING_AGENT_DIR = savedAgentDir
  rmSync(root, { recursive: true, force: true })
}
