import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, test } from "bun:test"
import { writeFile } from "node:fs/promises"
import { join } from "node:path"
import { EXIT } from "@mehen/protocol/api"
import { appendGuardLog, guardLogPath } from "../hook/guard-log.ts"
import { openSession } from "../session.ts"
import { MockVault, vaultError } from "../testing/mock-vault.ts"
import { runJv, tempDir } from "../testing/run-mehen.ts"
import { YOLO_PRESET_POLICY } from "../vault-extended.ts"
import { expandHarnessCommand, readYoloSessions, upsertYoloSession } from "../yolo/sessions.ts"
import { buildYoloChildEnv, executeYolo, parseYoloArgs } from "./yolo.ts"

describe("mehen yolo argument parsing and security bounds", () => {
  test("accepts bounded durations 30m..8h (default 2h) and rejects unbounded or >8h durations", () => {
    expect(parseYoloArgs(["claude"], false)).toMatchObject({ kind: "run", duration: "2h", preset: "dev" })
    for (const d of ["30m", "1h", "2h", "4h", "8h"] as const) {
      expect(parseYoloArgs(["--for", d, "claude"], false)).toMatchObject({ duration: d })
    }
    for (const bad of ["forever", "9h", "24h", "1d", "10m", "0", "-1h", "inf"]) {
      expect(() => parseYoloArgs(["--for", bad, "claude"], false)).toThrow(/30m.*8h/i)
    }
  })

  test("presets read-only and dev NEVER allow delete and burst defaults/caps align with vault schema", () => {
    expect(YOLO_PRESET_POLICY["read-only"].classes).not.toContain("delete")
    expect(YOLO_PRESET_POLICY["read-only"].caps.delete).toBe(0)
    expect(YOLO_PRESET_POLICY["read-only"].maxPerMinute).toBe(60)
    expect(YOLO_PRESET_POLICY.dev.classes).not.toContain("delete")
    expect(YOLO_PRESET_POLICY.dev.caps.delete).toBe(0)
    expect(YOLO_PRESET_POLICY.dev.maxPerMinute).toBe(30)
    expect(YOLO_PRESET_POLICY.ship.caps.delete).toBe(0)
    expect(YOLO_PRESET_POLICY.ship.maxPerMinute).toBe(15)
    expect(() => parseYoloArgs(["--preset", "root", "claude"], false)).toThrow(/--preset/)
    expect(() => parseYoloArgs(["--max-per-minute", "121", "claude"], false)).toThrow(/1 to 120/)
    expect(() => parseYoloArgs(["--max-per-minute", "300", "claude"], false)).toThrow(/1 to 120/)
    expect(parseYoloArgs(["--max-per-minute", "120", "claude"], false)).toMatchObject({ maxPerMinute: 120 })
  })

  test("expands built-in harness shortcuts and supports -- pass-through", () => {
    expect(expandHarnessCommand("claude", ["-p", "fix tests"])).toEqual({
      harness: "claude",
      command: ["claude", "--dangerously-skip-permissions", "-p", "fix tests"],
    })
    // Avoids duplicating flag if already present.
    expect(expandHarnessCommand("claude", ["--dangerously-skip-permissions", "-p", "hi"]).command).toEqual([
      "claude",
      "--dangerously-skip-permissions",
      "-p",
      "hi",
    ])
    expect(expandHarnessCommand("codex", ["fix lint"])).toEqual({
      harness: "codex",
      command: ["codex", "--full-auto", "fix lint"],
    })
    expect(expandHarnessCommand("pi", ["--model", "sonnet"])).toEqual({
      harness: "pi",
      command: ["pi", "--model", "sonnet"],
    })
    expect(expandHarnessCommand("opencode", ["run"])).toEqual({
      harness: "opencode",
      command: ["opencode", "run"],
    })

    // Trailing mehen flags after shortcut + arbitrary harness flags.
    const parsedCodex = parseYoloArgs(["codex", "--for", "1h", "--preset", "read-only", "task"], false)
    expect(parsedCodex).toMatchObject({
      kind: "run",
      duration: "1h",
      preset: "read-only",
      harness: "codex",
      command: ["codex", "--full-auto", "task"],
    })

    // Pass-through after `--`.
    const pass = parseYoloArgs(["--for", "30m", "--preset", "ship", "--", "my-agent", "--for", "999h"], false)
    expect(pass).toMatchObject({
      kind: "run",
      duration: "30m",
      preset: "ship",
      command: ["my-agent", "--for", "999h"],
    })
  })

  test("refuses --inherit-secrets and --allow-lease in YOLO mode", () => {
    expect(() => parseYoloArgs(["--inherit-secrets", "claude"], false)).toThrow(/scrubs ambient/i)
    expect(() => parseYoloArgs(["--allow-lease", "claude"], false)).toThrow(/--no-lease/i)
  })

  test("buildYoloChildEnv scrubs ambient secrets, enforces --no-lease and forces MEHEN_GUARD=block", () => {
    const stderrChunks: string[] = []
    const fakeStripe = ["sk", "live", "1234567890abcdefghijklmnop"].join("_")
    const fakeAnthropic = ["sk", "ant", "api03-aaaaaaaaaaaaaaaaaaaaaaaaaaaa"].join("-")
    const childEnv = buildYoloChildEnv(
      {
        PATH: "/usr/bin",
        HOME: "/home/alice",
        GITHUB_SHA: "abc1234",
        MEHEN_GUARD: "off",
        OPENAI_API_KEY: "should-never-leak",
        ANTHROPIC_API_KEY: fakeAnthropic,
        STRIPE_SECRET_KEY: fakeStripe,
        DATABASE_URL: "postgres://user:pass@host/db",
      },
      {
        declaredNames: [],
        items: [],
        deliveredVars: [{ name: "API_TOKEN", delivery: "placeholder", value: "mehen_ph_1234" }],
        sessionId: "ylo_test123456",
        preset: "dev",
        onHold: "deny",
        stderr: { write: (s) => stderrChunks.push(s) },
      },
    )
    expect(childEnv.PATH).toBe("/usr/bin")
    expect(childEnv.GITHUB_SHA).toBe("abc1234")
    expect(childEnv.API_TOKEN).toBe("mehen_ph_1234")
    expect(childEnv.OPENAI_API_KEY).toBeUndefined()
    expect(childEnv.ANTHROPIC_API_KEY).toBeUndefined()
    expect(childEnv.STRIPE_SECRET_KEY).toBeUndefined()
    expect(childEnv.DATABASE_URL).toBeUndefined()
    expect(childEnv.MEHEN_GUARD).toBe("block")
    expect(childEnv.MEHEN_SESSION).toBe("yolo:ylo_test123456")
    expect(childEnv.MEHEN_YOLO_PRESET).toBe("dev")
    expect(stderrChunks.join("")).toContain("OPENAI_API_KEY")
    expect(stderrChunks.join("")).not.toContain("should-never-leak")

    // --no-lease invariant: any lease variable MUST throw mode_refused.
    expect(() =>
      buildYoloChildEnv(
        { PATH: "/usr/bin" },
        {
          declaredNames: [],
          items: [],
          deliveredVars: [{ name: "RAW_SECRET", delivery: "lease", value: "secret-val" }],
          sessionId: "ylo_test123456",
          preset: "dev",
          onHold: "deny",
          stderr: { write: () => {} },
        },
      ),
    ).toThrow(/placeholders and base URLs only/i)
  })
})

describe("mehen yolo end-to-end lifecycle, revocation and audit", () => {
  let vault: MockVault
  let dir: Awaited<ReturnType<typeof tempDir>>
  let workDir: Awaited<ReturnType<typeof tempDir>>
  let env: Record<string, string>

  beforeAll(() => {
    vault = new MockVault()
  })
  afterAll(() => vault.stop())
  beforeEach(async () => {
    dir = await tempDir()
    workDir = await tempDir()
    env = {
      MEHEN_HOME: dir.path,
      MEHEN_VAULT_URL: vault.url,
      MEHEN_POLL_INTERVAL_MS: "10",
      PATH: process.env.PATH ?? "",
    }
    vault.overrides.clear()
    await vault.enrolSoftware(dir.path)
  })
  afterEach(async () => {
    await dir.remove()
    await workDir.remove()
  })

  const mockMandateView = (id: string, expiresAt: string) => ({
    mandate: {
      id,
      device: { id: "dev_mock0001", name: "test-machine" },
      signer: { name: "Test Owner" },
      state: "stopped",
      rev: 2,
      items: "all",
      hiddenItems: 0,
      classes: ["change", "read"],
      caps: { read: 500, change: 100, send: 0, delete: 0 },
      today: { read: 0, change: 0, send: 0, delete: 0 },
      ttlDays: 1,
      duration: "1h",
      preset: "dev",
      sessionId: "ylo_test0001",
      maxPerMinute: 30,
      schedule: null,
      note: "YOLO session",
      createdAt: new Date(Date.now() - 60_000).toISOString(),
      expiresAt,
      endedReason: "stopped",
      proposal: null,
    },
  })

  test("requires human approval, enforces MEHEN_GUARD=block, scrubs secrets, revokes mandate on exit, and prints Session Receipt", async () => {
    let proposedPayload: Record<string, unknown> | null = null
    let polls = 0
    const revokedIds: string[] = []
    const expiresAt = new Date(Date.now() + 7_200_000).toISOString()

    vault.overrides.set("POST /v1/mandates/yolo", (_req, seen) => {
      proposedPayload = JSON.parse(seen.body) as Record<string, unknown>
      return Response.json({
        id: "mdp_yolo0001",
        url: `${vault.url}/w/mock-space/sign-mandate?proposal=mdp_yolo0001`,
        expiresAt,
        sessionId: String(proposedPayload.sessionId ?? "ylo_test0001"),
        preset: String(proposedPayload.preset ?? "dev"),
        duration: String(proposedPayload.duration ?? "1h"),
        maxPerMinute: Number(proposedPayload.maxPerMinute ?? 30),
      })
    })
    vault.overrides.set("GET /v1/mandates/proposals/mdp_yolo0001", () => {
      polls++
      if (polls < 2) return Response.json({ proposal: "mdp_yolo0001", state: "open", mandate: null, expiresAt })
      return Response.json({ proposal: "mdp_yolo0001", state: "signed", mandate: "mdt_yolo0001", expiresAt })
    })
    vault.overrides.set("POST /v1/mandates/mdt_yolo0001/revoke", () => {
      revokedIds.push("mdt_yolo0001")
      return Response.json(mockMandateView("mdt_yolo0001", expiresAt))
    })

    const outFile = join(workDir.path, "child-env.json")
    const childScript = `const fs=require("fs");fs.writeFileSync(${JSON.stringify(outFile)},JSON.stringify({guard:process.env.MEHEN_GUARD,session:process.env.MEHEN_SESSION,openai:process.env.OPENAI_API_KEY||null}));`
    const runEnv: Record<string, string> = {
      ...env,
      MEHEN_GUARD: "off",
      OPENAI_API_KEY: "ambient-key-must-be-scrubbed",
    }

    const code = await executeYolo(
      ["--for", "1h", "--preset", "dev", "--on-hold", "deny", "--no-open", "--json", "--", process.execPath, "-e", childScript],
      runEnv,
      {
        cwd: workDir.path,
        isTty: false,
        openSession: (e) => openSession(e),
      },
    )

    expect(code).toBe(EXIT.ok)
    expect(proposedPayload).not.toBeNull()
    expect(Object.keys(proposedPayload!).sort()).toEqual(["duration", "items", "maxPerMinute", "note", "preset", "reason", "sessionId"])
    expect(proposedPayload!.preset).toBe("dev")
    expect(proposedPayload!.duration).toBe("1h")
    expect(proposedPayload!.maxPerMinute).toBe(30)
    expect(polls).toBeGreaterThanOrEqual(2)
    expect(revokedIds).toEqual(["mdt_yolo0001"])

    const captured = JSON.parse(await Bun.file(outFile).text()) as { guard: string; session: string; openai: string | null }
    expect(captured.guard).toBe("block")
    expect(captured.session).toStartWith("yolo:ylo_")
    expect(captured.openai).toBeNull()

    const sessions = readYoloSessions(dir.path)
    expect(sessions).toHaveLength(1)
    expect(sessions[0]!.status).toBe("stopped")
    expect(sessions[0]!.mandateId).toBe("mdt_yolo0001")
  })

  test("SIGINT immediately terminates child, revokes session mandate and prints Session Receipt", async () => {
    const revokedIds: string[] = []
    const expiresAt = new Date(Date.now() + 7_200_000).toISOString()

    vault.overrides.set("POST /v1/mandates/yolo", (_req, seen) => {
      const body = JSON.parse(seen.body) as Record<string, unknown>
      return Response.json({
        id: "mdp_sig0001",
        url: `${vault.url}/w/mock-space/sign-mandate?proposal=mdp_sig0001`,
        expiresAt,
        sessionId: String(body.sessionId ?? "ylo_sig0001"),
        preset: String(body.preset ?? "read-only"),
        duration: String(body.duration ?? "30m"),
        maxPerMinute: Number(body.maxPerMinute ?? 60),
      })
    })
    vault.overrides.set("GET /v1/mandates/proposals/mdp_sig0001", () =>
      Response.json({ proposal: "mdp_sig0001", state: "signed", mandate: "mdt_sig0001", expiresAt }),
    )
    vault.overrides.set("POST /v1/mandates/mdt_sig0001/revoke", () => {
      revokedIds.push("mdt_sig0001")
      return Response.json(mockMandateView("mdt_sig0001", expiresAt))
    })

    const proc = Bun.spawn(
      [
        process.execPath,
        join(import.meta.dir, "../testing/main-under-test.ts"),
        "yolo",
        "--for",
        "30m",
        "--preset",
        "read-only",
        "--no-open",
        "--",
        process.execPath,
        "-e",
        "setTimeout(() => {}, 15000)",
      ],
      {
        cwd: workDir.path,
        env: { ...env, HOME: workDir.path },
        stdin: "ignore",
        stdout: "pipe",
        stderr: "pipe",
      },
    )

    // Wait until the YOLO session becomes active in yolo-sessions.json, then send SIGINT.
    const deadline = Date.now() + 8000
    while (Date.now() < deadline) {
      const live = readYoloSessions(dir.path).find((s) => s.status === "active")
      if (live) break
      await Bun.sleep(40)
    }
    proc.kill("SIGINT")
    const [, stderr] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text()])
    await proc.exited

    expect(revokedIds).toEqual(["mdt_sig0001"])
    expect(stderr).toContain("Mehen YOLO Session Receipt")
    expect(stderr).toContain("mdt_sig0001 (revoked)")
    expect(stderr).toContain("mehen yolo audit ylo_")
  })

  test("refuses unretired .env in cwd unless --allow-dotenv is passed", async () => {
    await writeFile(join(workDir.path, ".env"), "FOO=bar\n", { mode: 0o600 })
    await expect(
      executeYolo(["--for", "30m", "--", process.execPath, "-e", "process.exit(0)"], env, { cwd: workDir.path, isTty: false }),
    ).rejects.toThrow(/unretired \.env/i)
  })

  test("mehen yolo stop revokes all active local YOLO session mandates, and mehen yolo audit correlates guard events", async () => {
    const revokedIds: string[] = []
    vault.overrides.set("POST /v1/mandates/mdt_live0001/revoke", () => {
      revokedIds.push("mdt_live0001")
      return Response.json(mockMandateView("mdt_live0001", new Date(Date.now() + 3_600_000).toISOString()))
    })
    vault.overrides.set("GET /v1/audit", () => Response.json({ events: [], next: null, head: null, verified: true, filtered: false }))
    vault.overrides.set("GET /v1/mandates/mdt_live0001/uses", () => Response.json({ receipts: [], next: null }))

    const started = new Date(Date.now() - 10_000).toISOString()
    upsertYoloSession(dir.path, {
      id: "ylo_active001",
      mandateId: "mdt_live0001",
      proposalId: "mdp_live0001",
      workspace: "tn_mock0000000001",
      workspaceSlug: "mock-space",
      vaultUrl: vault.url,
      preset: "dev",
      duration: "2h",
      onHold: "deny",
      maxPerMinute: 30,
      harness: "claude",
      project: null,
      env: null,
      items: [],
      startedAt: started,
      expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
      endedAt: null,
      status: "active",
      pid: null,
      stats: { calls: 4, allowed: 3, held: 1, denied: 0, guardBlocks: 1 },
    })
    appendGuardLog(guardLogPath(dir.path), {
      at: new Date().toISOString(),
      harness: "claude-code",
      tool: "read",
      rule: "secret-file",
      action: "deny",
    })

    const stopRes = await runJv(["yolo", "stop", "--json"], env)
    expect(stopRes.code).toBe(EXIT.ok)
    expect(revokedIds).toEqual(["mdt_live0001"])
    expect(JSON.parse(stopRes.stdout)).toMatchObject({
      stopped: [{ session: "ylo_active001", mandate: "mdt_live0001", revoked: true }],
    })

    const auditRes = await runJv(["yolo", "audit", "ylo_active001", "--json"], env)
    expect(auditRes.code).toBe(EXIT.ok)
    const auditBody = JSON.parse(auditRes.stdout) as { session: { id: string }; guardEvents: unknown[] }
    expect(auditBody.session.id).toBe("ylo_active001")
    expect(auditBody.guardEvents.length).toBeGreaterThanOrEqual(1)
  })

  test("fails closed when POST /v1/mandates/yolo returns 404 (never falls back to 24h standing mandate)", async () => {
    let fallbackCalled = false
    vault.overrides.set("POST /v1/mandates/yolo", () => vaultError("not_found", "missing"))
    vault.overrides.set("POST /v1/mandates/proposals", () => {
      fallbackCalled = true
      return Response.json({ id: "mdp_bad", url: `${vault.url}/w/mock-space/sign-mandate?proposal=mdp_bad`, expiresAt: new Date(Date.now() + 60_000).toISOString() })
    })

    await expect(
      executeYolo(["--for", "30m", "--no-open", "--", process.execPath, "-e", "process.exit(0)"], env, {
        cwd: workDir.path,
        isTty: false,
        openSession: (e) => openSession(e),
      }),
    ).rejects.toThrow(/does not support bounded YOLO/i)
    expect(fallbackCalled).toBe(false)
  })

  test("awaits delayed revoke before exiting and reports mandateRevoked=false if revoke fails", async () => {
    const expiresAt = new Date(Date.now() + 7_200_000).toISOString()
    let revokeFinished = false
    vault.overrides.set("POST /v1/mandates/yolo", (_req, seen) => {
      const body = JSON.parse(seen.body) as Record<string, unknown>
      return Response.json({
        id: "mdp_delay01",
        url: `${vault.url}/w/mock-space/sign-mandate?proposal=mdp_delay01`,
        expiresAt,
        sessionId: String(body.sessionId ?? "ylo_delay01"),
        preset: String(body.preset ?? "dev"),
        duration: String(body.duration ?? "30m"),
        maxPerMinute: Number(body.maxPerMinute ?? 30),
      })
    })
    vault.overrides.set("GET /v1/mandates/proposals/mdp_delay01", () =>
      Response.json({ proposal: "mdp_delay01", state: "signed", mandate: "mdt_delay01", expiresAt }),
    )
    vault.overrides.set("POST /v1/mandates/mdt_delay01/revoke", async () => {
      await Bun.sleep(120)
      revokeFinished = true
      return Response.json(mockMandateView("mdt_delay01", expiresAt))
    })

    const code = await executeYolo(["--for", "30m", "--no-open", "--json", "--", process.execPath, "-e", "process.exit(0)"], env, {
      cwd: workDir.path,
      isTty: false,
      openSession: (e) => openSession(e),
    })
    expect(code).toBe(EXIT.ok)
    expect(revokeFinished).toBe(true)

    // When revoke returns 500, receipt must NOT falsely claim "(revoked)".
    let revokeAttempts = 0
    vault.overrides.set("POST /v1/mandates/mdt_delay01/revoke", () => {
      revokeAttempts++
      return Response.json({ error: "internal", message: "boom" }, { status: 500, headers: { "mehen-error": "1" } })
    })
    const res = await runJv(["yolo", "--for", "30m", "--no-open", "--json", "--", process.execPath, "-e", "process.exit(0)"], env, undefined, workDir.path)
    expect(res.code).toBe(EXIT.ok)
    expect(revokeAttempts).toBeGreaterThanOrEqual(1)
    const lines = res.stdout.trim().split("\n").map((l) => JSON.parse(l) as { event?: string; receipt?: { mandateRevoked?: boolean } })
    const receiptEvent = lines.find((l) => l.event === "receipt")
    expect(receiptEvent?.receipt?.mandateRevoked).toBe(false)
  })

  test("early SIGINT right after approval (before child spawn) still revokes the mandate cleanly", async () => {
    const expiresAt = new Date(Date.now() + 7_200_000).toISOString()
    const revokedIds: string[] = []
    let spawned = false

    // Create a minimal mehen.toml so executeYolo calls POST /v1/runs before spawn.
    await writeFile(join(workDir.path, "mehen.toml"), `version = 1\nproject = "demo"\n\n[vars]\nAPP_KEY = "ok"\n`)

    vault.overrides.set("POST /v1/mandates/yolo", (_req, seen) => {
      const body = JSON.parse(seen.body) as Record<string, unknown>
      return Response.json({
        id: "mdp_early01",
        url: `${vault.url}/w/mock-space/sign-mandate?proposal=mdp_early01`,
        expiresAt,
        sessionId: String(body.sessionId ?? "ylo_early01"),
        preset: String(body.preset ?? "dev"),
        duration: String(body.duration ?? "30m"),
        maxPerMinute: Number(body.maxPerMinute ?? 30),
      })
    })
    vault.overrides.set("GET /v1/mandates/proposals/mdp_early01", () =>
      Response.json({ proposal: "mdp_early01", state: "signed", mandate: "mdt_early01", expiresAt }),
    )
    vault.overrides.set("POST /v1/runs", async () => {
      // Simulate SIGINT arriving right after mandate approval while setting up the run.
      process.emit("SIGINT")
      return Response.json({ run: "run_early01", env: "dev", vars: [], interceptHosts: [], fencedHosts: [] })
    })
    vault.overrides.set("POST /v1/mandates/mdt_early01/revoke", () => {
      revokedIds.push("mdt_early01")
      return Response.json(mockMandateView("mdt_early01", expiresAt))
    })

    const code = await executeYolo(["--for", "30m", "--env", "dev", "--no-open", "--json", "--", process.execPath, "-e", "process.exit(0)"], env, {
      cwd: workDir.path,
      isTty: false,
      openSession: (e) => openSession(e),
      spawn: ((...args: Parameters<typeof Bun.spawn>) => {
        spawned = true
        return Bun.spawn(...args)
      }) as typeof Bun.spawn,
    })

    expect(spawned).toBe(false)
    expect(code).toBe(130)
    expect(revokedIds).toEqual(["mdt_early01"])
  })
})
