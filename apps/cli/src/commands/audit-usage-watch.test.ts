import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, test } from "bun:test"
import { writeFile } from "node:fs/promises"
import { join } from "node:path"
import { EXIT } from "@mehen/protocol/api"
import { appendGuardLog, guardLogPath } from "../hook/guard-log.ts"
import { openSession } from "../session.ts"
import { MockVault, MOCK_OWNER, MOCK_WORKSPACE } from "../testing/mock-vault.ts"
import { runJv, tempDir } from "../testing/run-mehen.ts"
import { AUDIT_GENESIS, auditRowHash, classifyAuditOutcome, verifyAuditRowsLocally } from "../vault-extended.ts"
import { STATIC_OSASCRIPT_NOTIFY, buildNotifyPlan, validateNotifyUrl } from "../widget/notify.ts"
import { formatSlaMs, sparkline } from "./usage.ts"
import { type WatchEvent, runWatchLoop } from "./watch.ts"

function buildChainedAuditRows() {
  const r1Base = { seq: 1, at: 1700000001000, actor: "device:dev_1", action: "relay.allow", target: "openai-personal", detail: '{"outcome":"allowed"}' }
  const h1 = auditRowHash(AUDIT_GENESIS, r1Base)
  const r2Base = { seq: 2, at: 1700000002000, actor: "device:dev_1", action: "relay.echo", target: "openai-personal", detail: '{"outcome":"echo"}' }
  const h2 = auditRowHash(h1, r2Base)
  return [
    { ...r1Base, prev: AUDIT_GENESIS, hash: h1 },
    { ...r2Base, prev: h1, hash: h2 },
  ]
}

describe("audit chain verification, usage formatting and safe desktop notifier", () => {
  test("classifyAuditOutcome distinguishes relay.echo alerts and refused item.fill", () => {
    expect(classifyAuditOutcome("relay.echo", '{"outcome":"echo"}')).toBe("alert")
    expect(classifyAuditOutcome("relay.tripwire", "{}")).toBe("alert")
    expect(classifyAuditOutcome("item.fill", '{"outcome":"refused:origin_mismatch"}')).toBe("refused")
    expect(classifyAuditOutcome("mandate.use", "{}")).toBe("auto")
    expect(classifyAuditOutcome("approval.create", "{}")).toBe("pending")
    expect(classifyAuditOutcome("relay.allow", '{"outcome":"allowed"}')).toBe("allowed")
  })

  test("verifyAuditRowsLocally verifies valid chains and catches tampered rows or sequence gaps", () => {
    const rows = buildChainedAuditRows()
    expect(verifyAuditRowsLocally(rows)).toMatchObject({ verified: true, checked: 2, headSeq: 2 })

    const tampered = [rows[0]!, { ...rows[1]!, action: "relay.tampered" }]
    expect(verifyAuditRowsLocally(tampered)).toMatchObject({ verified: false, firstFailure: { seq: 2 } })

    const gapped = [rows[0]!, { ...rows[1]!, seq: 3 }]
    expect(verifyAuditRowsLocally(gapped)).toMatchObject({ verified: false, firstFailure: { seq: 3 } })
  })

  test("usage sparkline and SLA helpers format cleanly with zero em/en dashes", () => {
    const sp = sparkline([0, 2, 5, 10, 4])
    expect(sp.length).toBe(5)
    expect(sp).not.toMatch(/[\u2013\u2014]/)
    expect(formatSlaMs(null)).toBe("-")
    expect(formatSlaMs(450)).toBe("450ms")
    expect(formatSlaMs(14_000)).toBe("14s")
    expect(formatSlaMs(92_000)).toBe("1m 32s")
  })

  test("buildNotifyPlan validates URLs through askUrl() and uses argv-safe osascript/notify-send", () => {
    const vaultScope = { vaultUrl: "https://app.mehen.dev", workspaceSlug: "acme" }
    const goodUrl = "https://app.mehen.dev/w/acme/a/apr_12345678"
    const evilUrl = "https://evil.example/w/acme/a/apr_12345678"

    expect(validateNotifyUrl(goodUrl, vaultScope, "ask")).toBe(goodUrl)
    expect(validateNotifyUrl(evilUrl, vaultScope, "ask")).toBeNull()
    expect(validateNotifyUrl("https://app.mehen.dev/widget", vaultScope, "widget")).toBe("https://app.mehen.dev/widget")

    // macOS terminal-notifier passes safe URL via argv and drops foreign URLs.
    const tnPlan = buildNotifyPlan(
      { title: 'Approve "test"\n$(whoami)', body: "Check code ABC123", url: goodUrl, vault: vaultScope },
      { platform: "darwin", env: {}, which: (b) => (b === "terminal-notifier" ? "/opt/homebrew/bin/terminal-notifier" : null) },
    )
    expect(tnPlan).not.toBeNull()
    expect(tnPlan!.binary).toBe("/opt/homebrew/bin/terminal-notifier")
    expect(tnPlan!.args).toContain("-open")
    expect(tnPlan!.args).toContain(goodUrl)

    const tnEvil = buildNotifyPlan(
      { title: "Alert", body: "Body", url: evilUrl, vault: vaultScope },
      { platform: "darwin", env: {}, which: (b) => (b === "terminal-notifier" ? "/opt/homebrew/bin/terminal-notifier" : null) },
    )
    expect(tnEvil!.args).not.toContain("-open")
    expect(tnEvil!.url).toBeNull()

    // macOS osascript fallback uses STATIC script and passes untrusted text strictly via argv!
    const osaPlan = buildNotifyPlan(
      { title: 'Quote " & do shell script "id"', body: "Untrusted body", url: goodUrl, vault: vaultScope },
      { platform: "darwin", env: {}, which: (b) => (b.endsWith("osascript") ? "/usr/bin/osascript" : null) },
    )
    expect(osaPlan!.binary).toBe("/usr/bin/osascript")
    expect(osaPlan!.args[0]).toBe("-e")
    expect(osaPlan!.args[1]).toBe(STATIC_OSASCRIPT_NOTIFY)
    expect(osaPlan!.args[2]).toBe("--")
    expect(osaPlan!.args[3]).toContain("Quote")

    // Linux notify-send uses `--` separator, strips control chars, and escapes Pango markup.
    const linuxPlan = buildNotifyPlan(
      {
        title: "--malicious-flag",
        body: 'Alert\x1b[31mred <a href="https://evil.example">click</a> & more',
        urgency: "critical",
        url: goodUrl,
        vault: vaultScope,
      },
      { platform: "linux", env: { DISPLAY: ":0" }, which: (b) => (b === "notify-send" ? "/usr/bin/notify-send" : null) },
    )
    expect(linuxPlan!.binary).toBe("/usr/bin/notify-send")
    expect(linuxPlan!.args.slice(0, 3)).toEqual(["--app-name=Mehen", "--urgency=critical", "--"])
    expect(linuxPlan!.args[4]).not.toContain("\x1b")
    expect(linuxPlan!.args[4]).toContain("&lt;a href=")
    expect(linuxPlan!.args[4]).toContain("&amp; more")
    expect(linuxPlan!.args[4]).not.toContain("<a ")

    // macOS terminal-notifier escapes leading `-` on title/body and restricts group tokens.
    const tnDash = buildNotifyPlan(
      { title: "-execute", body: "-open https://evil.example", group: "-bad-group", vault: vaultScope },
      { platform: "darwin", env: {}, which: (b) => (b === "terminal-notifier" ? "/opt/homebrew/bin/terminal-notifier" : null) },
    )
    expect(tnDash!.args[1]).toBe("\\-execute")
    expect(tnDash!.args[3]).toBe("\\-open https://evil.example")
    expect(tnDash!.args).not.toContain("-group")

    const tnGoodGroup = buildNotifyPlan(
      { title: "Mehen", body: "Ready", group: "mehen-approval:apr_01", vault: vaultScope },
      { platform: "darwin", env: {}, which: (b) => (b === "terminal-notifier" ? "/opt/homebrew/bin/terminal-notifier" : null) },
    )
    expect(tnGoodGroup!.args).toContain("-group")
    expect(tnGoodGroup!.args).toContain("mehen-approval:apr_01")
  })
})

describe("mehen audit, usage and watch CLI commands", () => {
  let vault: MockVault
  let dir: Awaited<ReturnType<typeof tempDir>>
  let env: Record<string, string>

  beforeAll(() => {
    vault = new MockVault()
  })
  afterAll(() => vault.stop())
  beforeEach(async () => {
    dir = await tempDir()
    env = { MEHEN_HOME: dir.path, MEHEN_VAULT_URL: vault.url }
    vault.overrides.clear()
    await vault.enrolSoftware(dir.path)
  })
  afterEach(async () => dir.remove())

  test("mehen audit lists events, supports --ndjson and --local, and verifies online + offline chains", async () => {
    const rows = buildChainedAuditRows()
    vault.overrides.set("GET /v1/audit", () =>
      Response.json({
        events: rows,
        next: null,
        head: { seq: 2, hash: rows[1]!.hash },
        verified: true,
        filtered: false,
      }),
    )
    vault.overrides.set("POST /v1/audit/verify", () =>
      Response.json({
        verified: true,
        checked: 2,
        headSeq: 2,
        headHash: rows[1]!.hash,
        partial: false,
      }),
    )

    appendGuardLog(guardLogPath(dir.path), {
      at: new Date().toISOString(),
      harness: "claude-code",
      tool: "read",
      rule: "secret-file",
      action: "deny",
    })

    const nd = await runJv(["audit", "--limit", "10", "--ndjson"], env)
    expect(nd.code).toBe(EXIT.ok)
    const lines = nd.stdout.trim().split("\n").map((l) => JSON.parse(l) as { seq: number })
    expect(lines).toHaveLength(2)

    const localRes = await runJv(["audit", "--local", "--json"], env)
    expect(localRes.code).toBe(EXIT.ok)
    const localEntries = (JSON.parse(localRes.stdout) as { entries: { source: string }[] }).entries
    expect(localEntries.some((e) => e.source === "guard")).toBe(true)

    const onlineVerify = await runJv(["audit", "verify", "--json"], env)
    expect(onlineVerify.code).toBe(EXIT.ok)
    expect(JSON.parse(onlineVerify.stdout)).toMatchObject({ verified: true, checked: 2 })

    // Offline verification: valid file passes, tampered file exits 1.
    const validFile = join(dir.path, "audit-valid.ndjson")
    await writeFile(validFile, rows.map((r) => JSON.stringify(r)).join("\n") + "\n")
    const offOk = await runJv(["audit", "verify", "--file", validFile, "--json"], env)
    expect(offOk.code).toBe(EXIT.ok)
    expect(JSON.parse(offOk.stdout)).toMatchObject({ verified: true, checked: 2 })

    const badFile = join(dir.path, "audit-bad.ndjson")
    await writeFile(badFile, [rows[0], { ...rows[1], target: "tampered" }].map((r) => JSON.stringify(r)).join("\n") + "\n")
    const offBad = await runJv(["audit", "verify", "--file", badFile, "--json"], env)
    expect(offBad.code).toBe(EXIT.error)
    expect(JSON.parse(offBad.stdout)).toMatchObject({ verified: false, firstFailure: { seq: 2 } })
  })

  test("mehen audit sends canonical --outcome values (allowed|denied|held|error) and normalizes pending/refused aliases", async () => {
    const seenOutcomes: (string | null)[] = []
    vault.overrides.set("GET /v1/audit", (req) => {
      seenOutcomes.push(new URL(req.url).searchParams.get("outcome"))
      return Response.json({ events: [], next: null, head: null, verified: true, filtered: false })
    })

    for (const [flagVal, expected] of [
      ["allowed", "allowed"],
      ["denied", "denied"],
      ["held", "held"],
      ["error", "error"],
      ["pending", "held"],
      ["refused", "denied"],
    ] as const) {
      const res = await runJv(["audit", "--outcome", flagVal, "--json"], env)
      expect(res.code).toBe(EXIT.ok)
      expect(seenOutcomes.at(-1)).toBe(expected)
    }

    const bad = await runJv(["audit", "--outcome", "bogus"], env)
    expect(bad.code).toBe(EXIT.usage)
  })

  test("mehen usage renders terminal analytics with sparklines and JSON output without em/en dashes", async () => {
    vault.overrides.set("GET /v1/usage", () =>
      Response.json({
        range: "7d",
        generatedAt: new Date().toISOString(),
        totals: { allowed: 42, denied: 2, held: 5, error: 1, total: 50 },
        days: [
          { day: "2026-11-22", allowed: 5, denied: 0, held: 1, error: 0 },
          { day: "2026-11-23", allowed: 12, denied: 1, held: 2, error: 0 },
          { day: "2026-11-24", allowed: 25, denied: 1, held: 2, error: 1 },
        ],
        topItems: [
          { slug: "openai-personal", name: "openai-personal", total: 35, allowed: 30, denied: 1, held: 3, error: 1, lastUsedAt: "2026-11-24T12:00:00Z", days: [5, 10, 20] },
        ],
        topActors: [],
        approvals: { approved: 4, denied: 1, expired: 0, pending: 1, medianMs: 12000, p95Ms: 45000 },
        mandates: [{ id: "mdt_demo1", name: "test-machine", rev: 1, preset: "dev", paused: false, counts: { read: 10, change: 2 }, caps: { read: 500, change: 100 }, expiresAt: "2026-11-29T12:00:00Z" }],
        runs: { active: 1, recent: 4, placeholderRatio: 1 },
        hygiene: { idleCount: 1, neverUsedCount: 0, reviewCount: 1, items: [] },
      }),
    )

    const txt = await runJv(["usage", "--days", "7"], env)
    expect(txt.code).toBe(EXIT.ok)
    expect(txt.stdout).toContain("Mehen Usage (7d)")
    expect(txt.stdout).toContain("openai-personal")
    expect(txt.stdout).toContain("median 12s, p95 45s")
    expect(txt.stdout).toContain("2 attention")
    expect(txt.stdout).not.toMatch(/[\u2013\u2014]/)

    const js = await runJv(["usage", "--days", "30", "--json"], env)
    expect(js.code).toBe(EXIT.ok)
    expect(JSON.parse(js.stdout)).toMatchObject({ totals: { total: 50 }, approvals: { medianMs: 12000 } })
  })

  test("mehen watch polls with ETag If-None-Match (304), streams guard events, and triggers safe notifications", async () => {
    const etagsSeen: (string | null)[] = []
    let pendingHits = 0
    vault.overrides.set("GET /v1/pending", (req, seen) => {
      pendingHits++
      const inm = req.headers.get("if-none-match")
      etagsSeen.push(inm)
      if (inm === '"p-v1"') return new Response(null, { status: 304, headers: { etag: '"p-v1"' } })
      return Response.json(
        {
          pending: [
            {
              workspace: MOCK_WORKSPACE,
              owner: MOCK_OWNER,
              view: "detail",
              detail: {
                kind: "approval",
                id: "apr_watch001",
                title: "Send invoice",
                item: null,
                requestedBy: { device: seen.claims.dev, deviceName: "test-machine", session: null },
                bindingCode: "K7Q2MX",
                url: `${vault.url}/w/mock-space/a/apr_watch001`,
                expiresAt: new Date(Date.now() + 600_000).toISOString(),
              },
            },
          ],
          notices: [],
        },
        { headers: { etag: '"p-v1"' } },
      )
    })
    vault.overrides.set("GET /v1/audit", () => Response.json({ events: [], next: null, head: null, verified: true, filtered: false }, { headers: { etag: '"a-v1"' } }))

    const emitted: WatchEvent[] = []
    const notifications: unknown[] = []
    const controller = new AbortController()
    let sleeps = 0

    const tally = await runWatchLoop(
      { notify: true, notifyGuard: true, intervalSec: 0.5, pendingOnly: false, once: false, json: true },
      env,
      {
        openSession: (e) => openSession(e),
        signal: controller.signal,
        emit: (ev) => emitted.push(ev),
        notify: (n) => {
          notifications.push(n)
          return { sent: true }
        },
        sleep: async () => {
          sleeps++
          if (sleeps === 1) {
            // Write a guard event before the second poll.
            appendGuardLog(guardLogPath(dir.path), {
              at: new Date().toISOString(),
              harness: "claude-code",
              tool: "read",
              rule: "secret-file",
              action: "deny",
            })
          } else {
            controller.abort()
          }
        },
      },
    )

    expect(pendingHits).toBe(2)
    expect(etagsSeen).toEqual([null, '"p-v1"'])
    expect(tally.pendingSeen).toBe(1)
    expect(tally.guardSeen).toBe(1)
    expect(emitted.map((e) => e.type)).toEqual(["pending", "guard"])
    expect(notifications).toHaveLength(2)
  })
})
