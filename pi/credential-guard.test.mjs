import assert from "node:assert/strict"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import CredentialGuard from "./credential-guard.ts"

const root = mkdtempSync(join(tmpdir(), "credential-guard-pi-"))
const marker = "syntheticPiFixtureA91pR6Uf48mPt5q7"
const handlers = new Map()
const pi = { on(name, handler) { handlers.set(name, handler) } }
const ctx = { cwd: root }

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
  assert.equal(await before({ toolName: "grep", input: { pattern: "ordinary", path: root, glob: "*.txt" } }, ctx), undefined)
  assert.equal((await before({ toolName: "find", input: { pattern: ".env*", path: root } }, ctx))?.block, true)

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
  rmSync(root, { recursive: true, force: true })
}
