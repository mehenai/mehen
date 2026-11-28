import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { chmodSync, lstatSync, symlinkSync } from "node:fs"
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises"
import { join } from "node:path"
import { EXIT } from "@mehen/protocol/api"
import { opencodePlugin } from "../hook/opencode.ts"
import { piExtension } from "../hook/pi.ts"
import { runJv, safeTempBase, tempDir } from "../testing/run-mehen.ts"
import { scheduleBackgroundUpdate } from "../update.ts"
import { upsertYoloSession } from "../yolo/sessions.ts"
import { WIDGET_FORMATS, formatWidget } from "./format.ts"
import {
  SWIFTBAR_PLUGIN_FILE,
  WIDGET_SNIPPET_TARGETS,
  installClaudeStatusLine,
  installSwiftBarPlugin,
  renderWidgetSnippet,
} from "./install.ts"
import { readWidgetSnapshot, triggerBackgroundWidgetRefresh, widgetScopeKey, writeWidgetCacheEntry } from "./snapshot.ts"
import { guardStatsPath, readGuardStats, recordGuardStat } from "./stats.ts"

describe("guard-stats.json atomic counters and hook integration", () => {
  let dir: Awaited<ReturnType<typeof tempDir>>
  beforeEach(async () => {
    dir = await tempDir()
  })
  afterEach(() => dir.remove())

  test("records deny/warn counts per harness with 0600 mode, rolls over UTC day, and refuses symlinks", async () => {
    const day1 = new Date("2026-11-28T10:00:00.000Z")
    recordGuardStat(dir.path, { harness: "claude-code", action: "deny", target: "read:secret-file", now: day1 })
    recordGuardStat(dir.path, { harness: "claude-code", action: "warn", target: "shell:secret-in-command", now: day1 })
    recordGuardStat(dir.path, { harness: "pi", action: "deny", target: "write:secret-in-write", now: day1 })

    const stats = readGuardStats(dir.path, day1)
    expect(stats.blocked).toBe(2)
    expect(stats.warned).toBe(1)
    expect(stats.byHarness["claude-code"]).toEqual({ blocked: 1, warned: 1 })
    expect(stats.byHarness.pi).toEqual({ blocked: 1, warned: 0 })
    expect(stats.lastTarget).toBe("write:secret-in-write")
    expect(lstatSync(guardStatsPath(dir.path)).mode & 0o777).toBe(0o600)

    // Day rollover resets counts while keeping lastAt / lastTarget.
    const day2 = new Date("2026-11-29T01:00:00.000Z")
    const rolled = readGuardStats(dir.path, day2)
    expect(rolled.day).toBe("2026-11-29")
    expect(rolled.blocked).toBe(0)
    expect(rolled.lastTarget).toBe("write:secret-in-write")

    // Hook execution updates guard-stats.json on deny and never writes on allow.
    const fresh = await tempDir()
    const projectDir = await tempDir()
    try {
      const allowRes = await runJv(
        ["hook", "claude-code"],
        { MEHEN_HOME: fresh.path },
        JSON.stringify({ hook_event_name: "PreToolUse", tool_name: "Read", tool_input: { file_path: "README.md" }, cwd: projectDir.path }),
      )
      expect(allowRes.code).toBe(EXIT.ok)
      expect(await Bun.file(guardStatsPath(fresh.path)).exists()).toBe(false)

      const denyRes = await runJv(
        ["hook", "claude-code"],
        { MEHEN_HOME: fresh.path },
        JSON.stringify({ hook_event_name: "PreToolUse", tool_name: "Read", tool_input: { file_path: ".env" }, cwd: projectDir.path }),
      )
      expect(denyRes.code).toBe(EXIT.ok)
      const afterDeny = readGuardStats(fresh.path)
      expect(afterDeny.blocked).toBe(1)
      expect(afterDeny.byHarness["claude-code"]?.blocked).toBe(1)
    } finally {
      await fresh.remove()
      await projectDir.remove()
    }

    // Symlink at guard-stats.json is ignored/refused.
    const linkDir = await tempDir()
    try {
      const target = join(linkDir.path, "other.json")
      await writeFile(target, '{"day":"2026-11-28","blocked":99,"warned":0,"lastAt":null,"lastTarget":null,"byHarness":{}}')
      symlinkSync(target, guardStatsPath(linkDir.path))
      expect(readGuardStats(linkDir.path, day1).blocked).toBe(0)
    } finally {
      await linkDir.remove()
    }
  })
})

describe("sub-15ms widget snapshot, formatters, installers and snippets", () => {
  let dir: Awaited<ReturnType<typeof tempDir>>
  let home: string
  let env: Record<string, string>

  beforeEach(async () => {
    dir = await tempDir()
    home = await mkdtemp(join(safeTempBase(), "mehen-widget-home-"))
    env = { MEHEN_HOME: dir.path, HOME: home, MEHEN_WIDGET_NO_REFRESH: "1" }
  })
  afterEach(async () => {
    await dir.remove()
    await rm(home, { recursive: true, force: true })
  })

  test("readWidgetSnapshot completes in <15ms locally and formats all 8 targets cleanly", () => {
    const scope = widgetScopeKey(dir.path, env)
    writeWidgetCacheEntry(dir.path, scope, {
      refreshedAt: new Date().toISOString(),
      online: true,
      origin: "https://app.mehen.dev",
      workspace: "Acme",
      workspaceSlug: "acme",
      custody: "secure-enclave",
      frozen: false,
      tripped: false,
      pendingCount: 2,
      pending: [
        {
          id: "apr_123456",
          kind: "approval",
          title: "Send email",
          url: "https://app.mehen.dev/w/acme/a/apr_123456",
          expiresAt: new Date(Date.now() + 300_000).toISOString(),
          bindingCode: "ABC123",
        },
      ],
      mandate: { id: "mdt_1", state: "active", expiresAt: new Date(Date.now() + 3_600_000).toISOString(), todayTotal: 12, capTotal: 200 },
    })
    upsertYoloSession(dir.path, {
      id: "ylo_widget01",
      mandateId: "mdt_1",
      proposalId: "mdp_1",
      workspace: "tn_1",
      workspaceSlug: "acme",
      vaultUrl: "https://app.mehen.dev",
      preset: "dev",
      duration: "2h",
      onHold: "deny",
      maxPerMinute: 30,
      harness: "claude",
      project: null,
      env: null,
      items: [],
      startedAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
      endedAt: null,
      status: "active",
      pid: null,
      stats: { calls: 0, allowed: 0, held: 0, denied: 0, guardBlocks: 0 },
    })
    recordGuardStat(dir.path, { harness: "claude-code", action: "deny", target: "read:secret-file" })

    const t0 = performance.now()
    const { snapshot, needsRefresh } = readWidgetSnapshot(env)
    const elapsedMs = performance.now() - t0
    expect(elapsedMs).toBeLessThan(15)
    expect(needsRefresh).toBe(false)
    expect(snapshot.pendingCount).toBe(2)
    expect(snapshot.yolo?.id).toBe("ylo_widget01")
    expect(snapshot.guard.blocked).toBe(1)

    for (const fmt of WIDGET_FORMATS) {
      const rendered = formatWidget(snapshot, fmt, { color: true, binary: "/usr/local/bin/mehen" })
      expect(rendered.length).toBeGreaterThan(0)
      expect(rendered).not.toMatch(/[\u2013\u2014]/)
    }

    const waybar = JSON.parse(formatWidget(snapshot, "waybar")) as { text: string; class: string; tooltip: string }
    expect(waybar.text).toContain("2 pending")
    expect(waybar.class).toBe("warn")

    const swiftbar = formatWidget(snapshot, "swiftbar", { binary: "/usr/local/bin/mehen" })
    expect(swiftbar).toContain("href=https://app.mehen.dev/widget")
    expect(swiftbar).toContain("Stop YOLO session")
    expect(swiftbar).toContain('param3="ylo_widget01"')
    expect(swiftbar).toContain('bash="/usr/local/bin/mehen"')
  })

  test("SwiftBar formatter blocks pipe/newline command injection and quotes binary paths with spaces", () => {
    const poisoned = {
      refreshedAt: new Date().toISOString(),
      stale: false,
      online: true,
      origin: "https://app.mehen.dev",
      hudUrl: "https://app.mehen.dev/widget" as import("../ask.ts").AskUrl,
      workspace: "Acme | bash=/bin/sh param1=-c\nInjected | href=https://evil.example",
      workspaceSlug: "acme",
      custody: "file | bash=evil",
      frozen: false,
      tripped: false,
      pendingCount: 1,
      pending: [
        {
          id: "apr_1",
          kind: "approval",
          title: "Send | bash=/bin/sh\nEvilLine | color=red",
          url: "https://app.mehen.dev/w/acme/a/apr_1" as import("../ask.ts").AskUrl,
          expiresAt: null,
          bindingCode: null,
        },
      ],
      mandate: null,
      yolo: { id: "ylo_1", mandateId: "mdt_1", preset: "dev", expiresAt: new Date(Date.now() + 60_000).toISOString(), remainingMs: 60_000 },
      guard: { level: "block" as const, blocked: 0, warned: 0, lastAt: null, lastTarget: null },
    }

    const out = formatWidget(poisoned, "swiftbar", { binary: "/Users/alice smith/bin/mehen" })
    const lines = out.split("\n")
    expect(lines.some((l) => l.startsWith("Injected"))).toBe(false)
    expect(lines.some((l) => l.startsWith("EvilLine"))).toBe(false)
    const wsLine = lines.find((l) => l.startsWith("Workspace:"))!
    expect(wsLine).not.toContain("|")
    expect(wsLine).toContain("Acme / bash=/bin/sh")
    const askLine = lines.find((l) => l.startsWith("-- approval:"))!
    // Only the single structural ` | href=...` separator may exist.
    expect(askLine.split(" | ")).toHaveLength(2)
    expect(out).toContain('bash="/Users/alice smith/bin/mehen"')
  })

  test("widget snapshot filters YOLO sessions by MEHEN_WORKSPACE/MEHEN_WORKSPACES and refuses symlinked widget.lock", async () => {
    upsertYoloSession(dir.path, {
      id: "ylo_other01",
      mandateId: "mdt_other",
      proposalId: "mdp_other",
      workspace: "tn_other",
      workspaceSlug: "other-ws",
      vaultUrl: "https://app.mehen.dev",
      preset: "dev",
      duration: "1h",
      onHold: "deny",
      maxPerMinute: 30,
      harness: "claude",
      project: null,
      env: null,
      items: [],
      startedAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
      endedAt: null,
      status: "active",
      pid: null,
      stats: { calls: 0, allowed: 0, held: 0, denied: 0, guardBlocks: 0 },
    })

    // Out-of-ceiling workspace must not see other-ws's YOLO session.
    const scoped = readWidgetSnapshot({ ...env, MEHEN_WORKSPACES: "acme", MEHEN_WORKSPACE: "acme" })
    expect(scoped.snapshot.yolo).toBeNull()

    // Matching workspace sees its own YOLO session.
    const matched = readWidgetSnapshot({ ...env, MEHEN_WORKSPACES: "acme,other-ws", MEHEN_WORKSPACE: "other-ws" })
    expect(matched.snapshot.yolo?.id).toBe("ylo_other01")

    // Dangling symlink at locks/widget.lock must be refused by triggerBackgroundWidgetRefresh.
    const lockDir = join(dir.path, "locks")
    await mkdir(lockDir, { recursive: true })
    symlinkSync(join(dir.path, "does-not-exist"), join(lockDir, "widget.lock"))
    expect(triggerBackgroundWidgetRefresh(dir.path, { MEHEN_HOME: dir.path, HOME: home })).toBe(false)
  })

  test("renderWidgetSnippet safely quotes binary paths with spaces and hudUrl across all snippet targets", () => {
    const bin = "/opt/my tools/mehen"
    const hud = "https://app.mehen.dev/widget?a=1&b=2"
    const waybar = renderWidgetSnippet("waybar", bin, hud)
    expect(waybar).toContain("'/opt/my tools/mehen'")
    expect(waybar).toContain(`'${hud}'`)
    const starship = renderWidgetSnippet("starship", bin, hud)
    expect(starship).toContain(`command = "'/opt/my tools/mehen' widget status --format starship"`)
    const sketchy = renderWidgetSnippet("sketchybar", bin, hud)
    expect(sketchy).toContain("'/opt/my tools/mehen'")
    expect(sketchy).toContain(hud)
  })

  test("scheduleBackgroundUpdate skips widget command", async () => {
    expect(await scheduleBackgroundUpdate(env, "widget")).toBe("skipped")
    expect(await scheduleBackgroundUpdate(env, "local")).toBe("skipped")
  })

  test("widget install claude-code merges JSONC safely with backup, dry-run diff and idempotency", async () => {
    const claudeDir = join(home, ".claude")
    await mkdir(claudeDir, { recursive: true })
    const settingsPath = join(claudeDir, "settings.json")
    const original = `{\n  // user comment preserved\n  "theme": "dark"\n}\n`
    await writeFile(settingsPath, original)

    const dry = await installClaudeStatusLine({ home, binary: "/usr/local/bin/mehen", dryRun: true })
    expect(dry.status).toBe("added")
    expect(dry.dryRun).toBe(true)
    expect(dry.diff).toContain("statusLine")
    expect(await readFile(settingsPath, "utf8")).toBe(original)

    const added = await installClaudeStatusLine({ home, binary: "/usr/local/bin/mehen", dryRun: false })
    expect(added.status).toBe("added")
    expect(added.backup).toBe(`${settingsPath}.mehen-backup`)
    const after = await readFile(settingsPath, "utf8")
    expect(after).toContain("// user comment preserved")
    expect(after).toContain("widget status --format claude")
    expect(await readFile(`${settingsPath}.mehen-backup`, "utf8")).toBe(original)

    // Idempotent second run.
    const second = await installClaudeStatusLine({ home, binary: "/usr/local/bin/mehen", dryRun: false })
    expect(second.status).toBe("unchanged")

    // Existing custom statusLine is never clobbered without --force.
    await writeFile(settingsPath, JSON.stringify({ statusLine: { type: "command", command: "my-custom-status" } }, null, 2))
    const skipped = await installClaudeStatusLine({ home, binary: "/usr/local/bin/mehen", dryRun: false })
    expect(skipped.status).toBe("skipped")
  })

  test("widget install swiftbar writes executable mehen.10s.sh and widget snippet covers all 5 targets", async () => {
    const pluginDir = join(home, "swiftbar-plugins")
    const dry = await installSwiftBarPlugin({ home, dir: pluginDir, binary: "/usr/local/bin/mehen", dryRun: true })
    expect(dry.status).toBe("added")
    expect(dry.file).toBe(join(pluginDir, SWIFTBAR_PLUGIN_FILE))
    expect(await Bun.file(dry.file).exists()).toBe(false)

    const installed = await installSwiftBarPlugin({ home, dir: pluginDir, binary: "/usr/local/bin/mehen", dryRun: false })
    expect(installed.status).toBe("added")
    expect(lstatSync(installed.file).mode & 0o777).toBe(0o700)
    expect(await readFile(installed.file, "utf8")).toContain("widget status --format swiftbar")

    for (const target of WIDGET_SNIPPET_TARGETS) {
      const snippet = renderWidgetSnippet(target, "/usr/local/bin/mehen")
      expect(snippet).toContain("widget status")
    }
  })

  test("upgraded pi extension drives setStatus/setWidget + /mehen and OpenCode plugin emits guard toasts", async () => {
    const fakeBin = join(home, "fake-mehen")
    await writeFile(
      fakeBin,
      `#!/bin/sh
if [ "$1" = "widget" ]; then
  echo '{"online":true,"workspaceSlug":"acme","pendingCount":1,"hudUrl":"https://app.mehen.dev/widget","guard":{"level":"block","blocked":2,"warned":0}}'
  exit 0
fi
cat > /dev/null
echo '{"decision":"deny","reason":"Blocked .env read","card":"Mehen blocked reading .env"}'
`,
    )
    chmodSync(fakeBin, 0o755)

    // Test pi extension HUD + /mehen command.
    const piFile = join(home, "pi-ext.ts")
    await writeFile(piFile, piExtension(fakeBin))
    const piHandlers: Record<string, (e: unknown, ctx: unknown) => Promise<unknown>> = {}
    const piCommands: Record<string, { handler: (args: string, ctx: unknown) => Promise<void> }> = {}
    const piMod = (await import(piFile)) as { default: (api: unknown) => void }
    piMod.default({
      on: (name: string, fn: (e: unknown, ctx: unknown) => Promise<unknown>) => {
        piHandlers[name] = fn
      },
      registerCommand: (name: string, def: { handler: (args: string, ctx: unknown) => Promise<void> }) => {
        piCommands[name] = def
      },
    })
    const statuses: Record<string, string | undefined> = {}
    const widgets: Record<string, string[] | undefined> = {}
    const notes: string[] = []
    const piCtx = {
      cwd: home,
      hasUI: true,
      ui: {
        notify: (m: string) => notes.push(m),
        setStatus: (k: string, t: string | undefined) => {
          statuses[k] = t
        },
        setWidget: (k: string, lines: string[] | undefined) => {
          widgets[k] = lines
        },
      },
    }
    await piHandlers.session_start!({}, piCtx)
    expect(statuses.mehen).toContain("acme")
    expect(statuses.mehen).toContain("1 pending")
    expect(widgets.mehen?.[0]).toContain("1 approval waiting")
    expect(piCommands.mehen).toBeDefined()
    await piCommands.mehen!.handler("status", piCtx)
    expect(notes.at(-1)).toContain("acme")

    // Test OpenCode plugin guard toast + idle toast.
    const ocFile = join(home, "oc-plugin.ts")
    await writeFile(ocFile, opencodePlugin(fakeBin))
    const ocMod = (await import(ocFile)) as { default: (ctx: unknown) => Promise<Record<string, (a?: unknown, b?: unknown) => Promise<void>>> }
    const toasts: { title?: string; message: string; variant?: string }[] = []
    const hooks = await ocMod.default({
      directory: home,
      client: {
        tui: {
          showToast: ({ body }: { body: { title?: string; message: string; variant?: string } }) => {
            toasts.push(body)
          },
        },
      },
    })
    await expect(hooks["tool.execute.before"]!({ tool: "read" }, { args: { path: ".env" } })).rejects.toThrow("Blocked .env read")
    expect(toasts.some((t) => t.variant === "error" && t.message.includes("Mehen blocked"))).toBe(true)
    await hooks.event!({ event: { type: "session.idle" } })
    expect(toasts.some((t) => t.variant === "warning" && t.message.includes("1 pending approval"))).toBe(true)

    // Hung showToast() promise must NOT stall the guard deny throw (bounded at 250ms).
    const hungHooks = await ocMod.default({
      directory: home,
      client: {
        tui: {
          showToast: () => new Promise<void>(() => {}),
        },
      },
    })
    const t0 = performance.now()
    await expect(hungHooks["tool.execute.before"]!({ tool: "read" }, { args: { path: ".env" } })).rejects.toThrow("Blocked .env read")
    expect(performance.now() - t0).toBeLessThan(1500)
  })
})
