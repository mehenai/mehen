import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { join } from "node:path"
import { safeTempBase } from "../testing/run-mehen.ts"
import { installOpenCodeGuard } from "./install.ts"
import { OPENCODE_MARKER, OPENCODE_PLUGIN_FILE, opencodePlugin } from "./opencode.ts"
import { SESSION_CONTEXT } from "./index.ts"

const BIN = "/Users/a/.local/bin/mehen"

describe("OpenCode guard plugin", () => {
  let home: string
  beforeEach(async () => {
    home = await mkdtemp(join(safeTempBase(), "mehen-opencode-"))
  })
  afterEach(async () => {
    await rm(home, { recursive: true, force: true })
  })

  test("generates a marker-owned async plugin hooking tool.execute.before and system transform", () => {
    const src = opencodePlugin(BIN)
    expect(src.startsWith(OPENCODE_MARKER)).toBe(true)
    expect(src).toContain("tool.execute.before")
    expect(src).toContain("experimental.chat.system.transform")
    expect(src).toContain(JSON.stringify(SESSION_CONTEXT))
    expect(src).toContain('spawn(MEHEN, ["hook", "check"]')
    expect(src).toContain('name === "grep"')
    expect(src).toContain('name === "glob"')
  })

  test("installs, updates, preserves foreign plugin, respects XDG_CONFIG_HOME, and removes cleanly", async () => {
    expect(await installOpenCodeGuard({ home, binary: BIN, remove: false, dryRun: false })).toMatchObject({ agent: "opencode", status: "skipped", absent: true })
    const dir = join(home, ".config", "opencode")
    await mkdir(dir, { recursive: true })
    const file = join(dir, "plugins", OPENCODE_PLUGIN_FILE)
    expect(await installOpenCodeGuard({ home, binary: BIN, remove: false, dryRun: false })).toMatchObject({ agent: "opencode", status: "added", file })
    expect(await readFile(file, "utf8")).toBe(opencodePlugin(BIN))
    expect(await installOpenCodeGuard({ home, binary: BIN, remove: false, dryRun: false })).toMatchObject({ status: "unchanged" })
    expect(await installOpenCodeGuard({ home, binary: "/opt/bin/mehen", remove: false, dryRun: false })).toMatchObject({ status: "updated" })
    expect(await installOpenCodeGuard({ home, binary: "/opt/bin/mehen", remove: true, dryRun: false })).toMatchObject({ status: "removed" })
    expect(await Bun.file(file).exists()).toBe(false)

    // Foreign plugin left untouched
    await mkdir(join(dir, "plugins"), { recursive: true })
    await writeFile(file, "// custom user plugin\n")
    expect(await installOpenCodeGuard({ home, binary: BIN, remove: false, dryRun: false })).toMatchObject({ status: "skipped", reason: expect.stringContaining("not mehen's") })

    // XDG_CONFIG_HOME override
    const xdg = join(home, "xdg-cfg")
    await mkdir(join(xdg, "opencode"), { recursive: true })
    const xdgFile = join(xdg, "opencode", "plugins", OPENCODE_PLUGIN_FILE)
    expect(await installOpenCodeGuard({ home, binary: BIN, remove: false, dryRun: false, xdgConfigHome: xdg })).toMatchObject({ status: "added", file: xdgFile })
  })
})
