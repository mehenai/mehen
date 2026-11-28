import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { join } from "node:path"
import { parseJson } from "../setup/formats.ts"
import { runJv, safeTempBase, tempDir } from "../testing/run-mehen.ts"
import { GEMINI_TOOLS, geminiAnswer, geminiToolCall } from "./gemini.ts"
import { SESSION_CONTEXT } from "./index.ts"
import { installGeminiGuard } from "./install.ts"

const HOME = "/home/a"
const CWD = "/home/a/code/app"
const block = { HOME, MEHEN_GUARD: "block" }
const warn = { HOME, MEHEN_GUARD: "warn" }
const KEY = "sk_live_51Hab12CDef34GHij56KLmn"
const BIN = "/Users/a/.local/bin/mehen"

describe("Gemini CLI guard hook", () => {
  test("maps read, shell, write, grep_search and glob calls and denies secrets", () => {
    expect(geminiToolCall({ cwd: CWD, tool_name: "read_file", tool_input: { file_path: ".env" } }, HOME)).toEqual({ tool: "read", path: ".env", cwd: CWD })
    expect(geminiToolCall({ cwd: CWD, tool_name: "run_shell_command", tool_input: { command: "cat .env" } }, HOME)).toEqual({ tool: "shell", command: "cat .env", cwd: CWD })
    expect(geminiToolCall({ cwd: CWD, tool_name: "glob", tool_input: { pattern: "**/.env*" } }, HOME)).toEqual({ tool: "read", glob: "**/.env*", cwd: CWD })
    expect(geminiToolCall({ cwd: CWD, tool_name: "glob", tool_input: { path: ".", pattern: "**/.env*" } }, HOME)).toEqual({ tool: "read", path: ".", glob: "**/.env*", cwd: CWD })
    expect(geminiToolCall({ cwd: CWD, tool_name: "grep_search", tool_input: { path: ".", include: ".env*" } }, HOME)).toEqual({ tool: "read", path: ".", glob: ".env*", cwd: CWD })
    expect(geminiToolCall({ cwd: CWD, tool_name: "grep_search", tool_input: { pattern: ".env" } }, HOME)).toEqual({ tool: "other", cwd: CWD })
    expect(geminiAnswer({ hook_event_name: "BeforeTool", cwd: CWD, tool_name: "glob", tool_input: { path: ".", pattern: "**/.env*" } }, block)).toMatchObject({ decision: "deny" })
    expect(geminiAnswer({ hook_event_name: "BeforeTool", cwd: CWD, tool_name: "grep_search", tool_input: { path: ".", include: ".env*" } }, block)).toMatchObject({ decision: "deny" })
    expect(geminiAnswer({ hook_event_name: "BeforeTool", cwd: CWD, tool_name: "grep_search", tool_input: { pattern: ".env" } }, block)).toBeNull()
    expect(geminiAnswer({ hook_event_name: "BeforeTool", cwd: CWD, tool_name: "read_file", tool_input: { file_path: ".env" } }, block)).toMatchObject({ decision: "deny", reason: expect.stringContaining(".env") })
    expect(geminiAnswer({ hook_event_name: "BeforeTool", cwd: CWD, tool_name: "write_file", tool_input: { file_path: "src/a.ts", content: KEY } }, block)).toMatchObject({ decision: "deny" })
    expect(geminiAnswer({ hook_event_name: "BeforeTool", cwd: CWD, tool_name: "read_file", tool_input: { file_path: ".env" } }, warn)).toMatchObject({ decision: "allow", systemMessage: expect.stringContaining("mehen guard block") })
    expect(geminiAnswer({ hook_event_name: "SessionStart" }, block)).toEqual({ hookSpecificOutput: { hookEventName: "SessionStart", additionalContext: SESSION_CONTEXT } })
  })

  test("mehen hook gemini process exits 2 on bad JSON and logs guard-events.jsonl on deny", async () => {
    const dir = await tempDir()
    const env = { HOME: dir.path, MEHEN_HOME: join(dir.path, "mehen") }
    try {
      const denied = await runJv(["hook", "gemini"], env, JSON.stringify({ hook_event_name: "BeforeTool", cwd: CWD, tool_name: "run_shell_command", tool_input: { command: "cat .env" } }))
      expect(denied.code).toBe(0)
      expect(JSON.parse(denied.stdout)).toMatchObject({ decision: "deny" })
      const log = await readFile(join(dir.path, "mehen", "guard-events.jsonl"), "utf8")
      expect(JSON.parse(log.trim())).toMatchObject({ harness: "gemini", tool: "shell", rule: "secret-file", action: "deny" })
      const broken = await runJv(["hook", "gemini"], env, "not json")
      expect(broken.code).toBe(2)
    } finally {
      await dir.remove()
    }
  })

  let home: string
  beforeEach(async () => {
    home = await mkdtemp(join(safeTempBase(), "mehen-gemini-"))
  })
  afterEach(async () => {
    await rm(home, { recursive: true, force: true })
  })

  test("installGeminiGuard preserves JSONC comments and installs/removes BeforeTool + SessionStart", async () => {
    await mkdir(join(home, ".gemini"))
    const file = join(home, ".gemini", "settings.json")
    await writeFile(file, '{\n  // user comment\n  "theme": "dark"\n}\n')
    expect(await installGeminiGuard({ home, binary: BIN, remove: false, dryRun: false })).toMatchObject({ agent: "gemini", status: "added" })
    const installed = await readFile(file, "utf8")
    expect(installed).toContain("// user comment")
    expect(parseJson(installed)).toMatchObject({ theme: "dark", hooks: { BeforeTool: [{ matcher: GEMINI_TOOLS }] } })
    expect(await installGeminiGuard({ home, binary: BIN, remove: true, dryRun: false })).toMatchObject({ status: "removed" })
    expect(parseJson(await readFile(file, "utf8"))).toEqual({ theme: "dark" })
  })
})
