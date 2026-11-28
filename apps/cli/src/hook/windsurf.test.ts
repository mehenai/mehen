import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { join } from "node:path"
import { parseJson } from "../setup/formats.ts"
import { runJv, safeTempBase, tempDir } from "../testing/run-mehen.ts"
import { installWindsurfGuard } from "./install.ts"
import { windsurfAnswer, windsurfToolCall } from "./windsurf.ts"

const HOME = "/home/a"
const CWD = "/home/a/code/app"
const block = { HOME, MEHEN_GUARD: "block" }
const warn = { HOME, MEHEN_GUARD: "warn" }
const KEY = "sk_live_51Hab12CDef34GHij56KLmn"
const BIN = "/Users/a/.local/bin/mehen"

describe("Windsurf Cascade guard hook", () => {
  test("maps pre_read_code, pre_write_code and pre_run_command", () => {
    expect(windsurfToolCall({ agent_action_name: "pre_read_code", cwd: CWD, tool_info: { file_path: ".env" } })).toEqual({ tool: "read", path: ".env", cwd: CWD })
    expect(windsurfToolCall({ agent_action_name: "pre_write_code", cwd: CWD, tool_info: { file_path: "a.ts", edits: [{ new_string: KEY }] } })).toEqual({ tool: "write", path: "a.ts", content: KEY, cwd: CWD })
    expect(windsurfToolCall({ agent_action_name: "pre_run_command", cwd: CWD, tool_info: { command_line: "cat .env" } })).toEqual({ tool: "shell", command: "cat .env", cwd: CWD })
    expect(windsurfAnswer({ agent_action_name: "pre_read_code", cwd: CWD, tool_info: { file_path: ".env" } }, block)).toMatchObject({ decision: "deny" })
    expect(windsurfAnswer({ agent_action_name: "pre_write_code", cwd: CWD, tool_info: { file_path: "~/.codeium/windsurf/hooks.json", content: "{}" } }, block)).toMatchObject({ decision: "deny" })
    expect(windsurfAnswer({ agent_action_name: "pre_run_command", cwd: CWD, tool_info: { command_line: "cat .env" } }, warn)).toMatchObject({ decision: "warn" })
    expect(windsurfAnswer({ agent_action_name: "pre_run_command", cwd: CWD, tool_info: { command_line: "npm test" } }, block)).toEqual({ decision: "allow", message: null })
  })

  test("mehen hook windsurf exits 2 on deny or malformed JSON and exits 0 on allow", async () => {
    const dir = await tempDir()
    const env = { HOME: dir.path, MEHEN_HOME: join(dir.path, "mehen") }
    try {
      const denied = await runJv(["hook", "windsurf"], env, JSON.stringify({ agent_action_name: "pre_run_command", cwd: CWD, tool_info: { command_line: "cat .env" } }))
      expect(denied.code).toBe(2)
      expect(denied.stderr).toContain(".env")
      const allowed = await runJv(["hook", "windsurf"], env, JSON.stringify({ agent_action_name: "pre_run_command", cwd: CWD, tool_info: { command_line: "ls" } }))
      expect(allowed.code).toBe(0)
      const broken = await runJv(["hook", "windsurf"], env, "not json")
      expect(broken.code).toBe(2)
    } finally {
      await dir.remove()
    }
  })

  let home: string
  beforeEach(async () => {
    home = await mkdtemp(join(safeTempBase(), "mehen-windsurf-"))
  })
  afterEach(async () => {
    await rm(home, { recursive: true, force: true })
  })

  test("installWindsurfGuard writes and removes hooks in ~/.codeium/windsurf/hooks.json", async () => {
    await mkdir(join(home, ".codeium", "windsurf"), { recursive: true })
    const file = join(home, ".codeium", "windsurf", "hooks.json")
    await writeFile(file, '{\n  // cascade\n  "hooks": {}\n}\n')
    expect(await installWindsurfGuard({ home, binary: BIN, remove: false, dryRun: false })).toMatchObject({ agent: "windsurf", status: "added" })
    const installed = await readFile(file, "utf8")
    expect(installed).toContain("// cascade")
    expect(parseJson(installed)).toMatchObject({
      hooks: {
        pre_read_code: [{ command: `${BIN} hook windsurf`, show_output: true }],
        pre_write_code: [{ command: `${BIN} hook windsurf`, show_output: true }],
        pre_run_command: [{ command: `${BIN} hook windsurf`, show_output: true }],
      },
    })
    expect(await installWindsurfGuard({ home, binary: BIN, remove: true, dryRun: false })).toMatchObject({ status: "removed" })
    expect(parseJson(await readFile(file, "utf8"))).toEqual({})
  })
})
