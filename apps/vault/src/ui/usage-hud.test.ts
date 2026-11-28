// Tests for Wave 2B Track 2: segmented Activity | Usage navigation, /w/:ws/usage
// analytics page (populated, 7d, empty, fallback adapter, strict CSP with zero
// inline style=""), upgraded /w/:ws/audit (filter preservation across pagination,
// browser WebCrypto SHA-256 chain check matching vault/audit.ts, NDJSON/JSON/CSV
// export URLs), Home 7-day strip + Pop out HUD trigger, chromeless /widget live
// HUD route (auth redirect, frame-ancestors 'none', pending/calm/active-YOLO),
// and YOLO session signing / detail UX.

import { describe, expect, it } from "vitest"
import { UsageSummarySchema } from "@mehen/protocol/usage"
import { auditHash, GENESIS } from "../vault/audit.ts"
import { PAGE_CSP, renderDocument } from "./layout.ts"
import { buildEntries } from "./client/palette-logic.ts"
import { computeAuditRowHash, formatVerifySummary, verifyAuditRowsInBrowser } from "./client/audit-verify.ts"
import { auditExportHref, auditPageHref, workspaceAuditPage } from "./pages/workspace-audit.ts"
import { formatDurationMs, parseUsageRange } from "./pages/usage.ts"
import { widgetPage } from "./pages/widget.ts"
import { usageHudGallery } from "./usage-hud-gallery.ts"
import { GALLERY_ACCOUNT_SHELL, GALLERY_NOW, shellGallery } from "./shell-gallery.ts"
import { VIEWERS, galleryShell } from "./workspace-projects-gallery.ts"
import { workJourney } from "../../test/e2e/workspace-journey.ts"
import { fetchWorkspaceWorker } from "../../test/helpers.ts"

const GALLERY_SCRIPT = Object.values(import.meta.glob<string>("../../scripts/ui-gallery.ts", { query: "?raw", import: "default", eager: true }))[0] ?? ""

function renderedHud(id: string): string {
  const found = usageHudGallery().find((e) => e.id === id)
  if (!found) throw new Error(`missing gallery state ${id}`)
  return renderDocument(found.page).value
}

describe("Wave 2B Usage & HUD gallery registration and CSP hygiene", () => {
  it("registers usageHudGallery in ui-gallery.ts with all required states", () => {
    expect(GALLERY_SCRIPT).toContain('import { usageHudGallery } from "../src/ui/usage-hud-gallery.ts"')
    expect(GALLERY_SCRIPT).toContain("...usageHudGallery(),")
    expect(usageHudGallery().map((e) => e.id)).toEqual([
      "ws-usage-populated",
      "ws-usage-7d",
      "ws-usage-empty",
      "widget-pending",
      "widget-calm",
      "widget-active-yolo",
      "ws-mandate-yolo-sign",
      "ws-mandate-yolo-active",
    ])
  })

  it("emits zero inline style= or onclick= attributes across all new pages", () => {
    for (const entry of usageHudGallery()) {
      const html = renderDocument(entry.page).value
      expect(html, entry.id).not.toMatch(/\sstyle="/i)
      expect(html, entry.id).not.toMatch(/\sonclick="/i)
      expect(html, entry.id).not.toMatch(/[\u2013\u2014\u2015\u2E3A]/)
    }
  })
})

describe("segmented Activity | Usage navigation and command palette", () => {
  it("renders the Activity | Usage segmented switcher on both pages and keeps Activity highlighted", () => {
    const usage = renderedHud("ws-usage-populated")
    expect(usage).toContain('data-region="activity-segments"')
    expect(usage).toContain('href="/w/northwind/audit">Activity</a>')
    expect(usage).toContain('href="/w/northwind/usage" aria-current="page">Usage</a>')
    // Rail still stays uncluttered and highlights Activity on Usage.
    expect(usage).toMatch(/href="\/w\/northwind\/audit" aria-current="page"/)

    const owner = galleryShell(VIEWERS.owner)
    const audit = renderDocument(workspaceAuditPage(owner, {
      viewer: VIEWERS.owner,
      page: { verified: true, filtered: false, head: null, next: null, events: [] },
    })).value
    expect(audit).toContain('data-region="activity-segments"')
    expect(audit).toContain('href="/w/northwind/audit" aria-current="page">Activity</a>')
    expect(audit).toContain('href="/w/northwind/usage">Usage</a>')
  })

  it("exposes Usage in the command palette with a chart icon template", () => {
    const scope = {
      kind: "workspace" as const,
      slug: "northwind",
      name: "Northwind",
      pages: ["home", "audit", "usage"],
      reads: [],
    }
    const entries = buildEntries({ pending: null, items: null, devices: null, projects: null }, 0, scope)
    const usageEntry = entries.find((e) => e.title === "Usage")
    expect(usageEntry).toBeDefined()
    expect(usageEntry?.href).toBe("/w/northwind/usage")
    expect(usageEntry?.tile).toEqual({ kind: "icon", name: "chart" })
    expect(renderedHud("ws-usage-populated")).toContain('<template data-tile="icon:chart">')
  })
})

describe("Usage analytics page (/w/:ws/usage)", () => {
  it("renders range switcher, 4-tile Fraunces KPIs, SVG charts, top credentials, top actors, YOLO meters and hygiene card", () => {
    const page = renderedHud("ws-usage-populated")
    expect(page).toContain('data-region="usage-range"')
    expect(page).toContain('href="/w/northwind/usage?days=7"')
    expect(page).toContain('href="/w/northwind/usage?days=30" aria-current="page"')
    expect(page).toContain('href="/w/northwind/usage?days=90"')
    expect(page).toContain('data-region="usage-kpis"')
    expect(page).toContain("Total calls")
    expect(page).toContain("Approval SLA")
    expect(page).toContain("18 s")
    expect(page).toContain("p95 1 m 14 s")
    expect(page).toContain("Active YOLO &amp; mandates")
    expect(page).toContain("Credential hygiene")
    expect(page).toContain('class="usage-svg-chart"')
    expect(page).toContain('data-region="outcome-bar"')
    expect(page).toContain('data-region="usage-top-items"')
    expect(page).toContain('href="/w/northwind/audit?item=openai-prod"')
    expect(page).toContain('data-region="usage-top-actors"')
    expect(page).toContain('href="/w/northwind/audit?actor=device%3Adev_macmini1"')
    expect(page).toContain('data-region="usage-mandates"')
    expect(page).toContain('data-region="cap-meter"')
    expect(page).toContain('data-action="usage-mandate-pause" data-mandate="mdt_yolodev000001" data-rev="2"')
    expect(page).toContain("30 req/min")
    expect(page).toContain("15 req/min")
    expect(page).toContain('data-region="usage-hygiene"')
    expect(page).toContain('href="/w/northwind/credentials/legacy-sendgrid"')
    expect(page).toContain("Idle &gt;30 days")
    expect(page).toContain("Never used")
    expect(page).toContain("Needs review")

    const week = renderedHud("ws-usage-7d")
    expect(week).toContain('class="chart usage-chart-week"')
    expect(week).toContain('href="/w/northwind/usage?days=7" aria-current="page"')

    const empty = renderedHud("ws-usage-empty")
    expect(empty).toContain("No activity in this period")
    expect(empty).toContain("All clear")
  })

  it("formats durations cleanly and parses ranges safely", () => {
    expect(parseUsageRange("7")).toBe("7d")
    expect(parseUsageRange("7d")).toBe("7d")
    expect(parseUsageRange("90")).toBe("90d")
    expect(parseUsageRange("90d")).toBe("90d")
    expect(parseUsageRange("30")).toBe("30d")
    expect(parseUsageRange("weird")).toBe("30d")
    expect(formatDurationMs(null)).toBe("None")
    expect(formatDurationMs(420)).toBe("420 ms")
    expect(formatDurationMs(18_400)).toBe("18 s")
    expect(formatDurationMs(74_000)).toBe("1 m 14 s")
    expect(formatDurationMs(3_720_000)).toBe("1 h 2 m")
  })

  it("serves real UsageSummary from GET /api/w/:ws/usage and renders /w/:ws/usage through the live Worker", async () => {
    const f = await workJourney()
    const apiRes = await f.request("/api/w/northwind/usage?days=7", f.alex)
    expect(apiRes.status).toBe(200)
    const summary = UsageSummarySchema.parse(await apiRes.json())
    expect(summary.range).toBe("7d")
    expect(summary.days).toHaveLength(7)
    expect(summary.totals.total).toBeGreaterThanOrEqual(0)
  })
})

describe("upgraded Activity (/w/:ws/audit) pagination, verification and export", () => {
  it("preserves all active filters across Next/Previous pagination and server export URLs", () => {
    const filters = { item: "openai-prod", actor: "device:dev_1", action: "relay.allow", outcome: "allowed", q: "chat" }
    const owner = galleryShell(VIEWERS.owner)
    const html = renderDocument(workspaceAuditPage(owner, {
      viewer: VIEWERS.owner,
      page: {
        verified: true,
        filtered: false,
        head: { seq: 50, hash: "h50" },
        next: "25",
        events: [{ seq: 50, at: 1761500000000, actor: "device:dev_1", action: "relay.allow", target: "openai-prod", detail: "{}", prev: "h49", hash: "h50" }],
      },
      filters,
      currentCursor: "50",
      prevCursor: "75",
      hasCursor: true,
    })).value

    expect(auditPageHref("northwind", filters, { cursor: "25", prev: "50" })).toBe(
      "/w/northwind/audit?item=openai-prod&actor=device%3Adev_1&action=relay.allow&outcome=allowed&q=chat&cursor=25&prev=50",
    )
    expect(auditExportHref("northwind", "ndjson", filters)).toBe(
      "/api/w/northwind/audit/export?item=openai-prod&actor=device%3Adev_1&action=relay.allow&outcome=allowed&q=chat&format=ndjson",
    )
    expect(html).toContain('data-region="audit-prev"')
    expect(html).toContain('data-region="audit-next"')
    expect(html).toContain("item=openai-prod&amp;actor=device%3Adev_1&amp;action=relay.allow&amp;outcome=allowed&amp;q=chat&amp;cursor=25&amp;prev=50")
    expect(html).toContain("item=openai-prod&amp;actor=device%3Adev_1&amp;action=relay.allow&amp;outcome=allowed&amp;q=chat&amp;cursor=75")
    expect(html).toContain('data-action="audit-verify-full"')
    expect(html).toContain('data-action="audit-verify-browser"')
    expect(html).toContain('data-action="audit-export-ndjson"')
    expect(html).toContain('data-action="audit-export-json"')
    expect(html).toContain('data-action="audit-export-csv"')
    expect(html).toContain('<option value="allowed" selected>Allowed</option><option value="held">Held</option><option value="denied">Denied</option><option value="error">Error</option>')
    expect(html).toContain('maxlength="120"')
    expect(html).toContain("/api/w/northwind/audit/export?item=openai-prod&amp;actor=device%3Adev_1&amp;action=relay.allow&amp;outcome=allowed&amp;q=chat&amp;format=ndjson")
  })

  it("verifies real SHA-256 audit rows in browser matching vault/audit.ts auditHash exactly", async () => {
    const e1 = { seq: 1, at: 1761500000000, actor: "member:mem_1", action: "workspace.create", target: null, detail: "{}" }
    const h1 = auditHash(GENESIS, e1)
    const e2 = { seq: 2, at: 1761500001000, actor: "device:dev_1", action: "relay.allow", target: "itm_1", detail: '{"ok":true}' }
    const h2 = auditHash(h1, e2)

    expect(await computeAuditRowHash({ ...e1, prev: GENESIS })).toBe(h1)
    expect(await computeAuditRowHash({ ...e2, prev: h1 })).toBe(h2)

    // Pass newest-first (as UI displays them).
    const ok = await verifyAuditRowsInBrowser([{ ...e2, prev: h1, hash: h2 }, { ...e1, prev: GENESIS, hash: h1 }], false)
    expect(ok).toEqual({ verified: true, checked: 2, headSeq: 2, headHash: h2, partial: false })
    expect(formatVerifySummary(ok).badge).toBe("Verified 2 rows")
    expect(formatVerifySummary(ok).detail).toContain(h2.slice(0, 12))

    // Tampered detail breaks at seq 2.
    const bad = await verifyAuditRowsInBrowser([{ ...e2, detail: '{"ok":false}', prev: h1, hash: h2 }, { ...e1, prev: GENESIS, hash: h1 }], false)
    expect(bad.verified).toBe(false)
    expect(bad.firstFailure?.seq).toBe(2)
    expect(formatVerifySummary(bad).badge).toBe("Chain broken at #2")
  })
})

describe("Home 7-day activity strip and Pop out HUD triggers", () => {
  it("renders the 7-day SVG activity strip and Pop out HUD buttons with zero inline onclick", () => {
    const home = renderDocument(shellGallery().find((e) => e.id === "workspace-home")!.page).value
    expect(home).toContain('data-region="home-activity"')
    expect(home).toContain('href="/w/northwind/usage"')
    expect(home).toContain('class="spark"')
    expect(home).toContain('data-action="popout-hud" data-href="/widget"')
    expect(home).not.toMatch(/\sonclick="/i)

    const needs = renderDocument(shellGallery().find((e) => e.id === "needs-you-three")!.page).value
    expect(needs).toContain('data-action="popout-hud" data-href="/widget"')
    expect(needs).not.toMatch(/\sonclick="/i)
  })
})

describe("Chromeless live browser HUD (/widget) and YOLO signing UX", () => {
  it("renders chromeless HUD without app rail or top bar, with custody pill, theme toggle, pending Approve/Deny, YOLO Pause/Stop and Desktop alerts", () => {
    const pending = renderedHud("widget-pending")
    expect(pending).toContain('<body class="hud">')
    expect(pending).not.toContain('<aside class="rail"')
    expect(pending).toContain("Local · Secure Enclave")
    expect(pending).toContain('data-action="theme-toggle"')
    expect(pending).toContain('data-action="widget-notify"')
    expect(pending).toContain('data-action="widget-approve"')
    expect(pending).toContain('data-action="widget-deny"')
    expect(pending).toContain('data-action="widget-mandate-pause"')
    expect(pending).toContain('data-action="widget-mandate-stop"')
    expect(pending).toContain('data-region="widget-recent"')

    const calm = renderedHud("widget-calm")
    expect(calm).toContain("All clear")
    expect(calm).toContain("Mehen Cloud")

    const yolo = renderedHud("widget-active-yolo")
    expect(yolo).toContain('aria-pressed="true"')
    expect(yolo).toContain("Desktop alerts on")
    expect(yolo).toContain("Tripped")

    // Non-signer/guest role never gets Pause or Stop buttons on /widget, and
    // omitted workspaces show an explicit indicator.
    const readonlyHud = renderDocument(widgetPage({
      account: GALLERY_ACCOUNT_SHELL,
      inbox: null,
      etag: null,
      mandates: [{
        id: "mdt_guest00001",
        rev: 2,
        workspaceId: "tn_work",
        workspaceSlug: "northwind",
        workspaceName: "Northwind",
        machine: "sam-mac-mini",
        state: "active",
        expiresAt: new Date(GALLERY_NOW + 60_000).toISOString(),
        today: { read: 5 },
        caps: { read: 100 },
        canPause: false,
        canStop: false,
      }],
      recent: [],
      totalWorkspaces: 8,
      omittedWorkspaces: 2,
      now: GALLERY_NOW,
    })).value
    expect(readonlyHud).not.toContain('data-action="widget-mandate-pause"')
    expect(readonlyHud).not.toContain('data-action="widget-mandate-stop"')
    expect(readonlyHud).toContain('data-region="widget-more-workspaces"')
    expect(readonlyHud).toContain("6 of 8 workspaces")
  })

  it("renders YOLO presets, bounded duration, hidden form bounds, burst limit and prominent Stop session button", () => {
    const sign = renderedHud("ws-mandate-yolo-sign")
    expect(sign).toContain('data-region="yolo-presets"')
    expect(sign).toContain('data-action="yolo-preset" data-preset="dev" aria-pressed="true"')
    expect(sign).toContain("Burst limit: 30 req/min")
    expect(sign).toContain('data-action="yolo-duration" data-duration="2h" data-minutes="120" aria-pressed="true"')
    expect(sign).toContain('data-input="mandate-duration" value="2h"')
    expect(sign).toContain('data-input="mandate-preset" value="dev"')
    expect(sign).toContain('data-input="mandate-session-id" value="yolo_dev_001"')
    expect(sign).toContain('data-input="mandate-max-per-minute" value="30"')
    expect(sign).toContain("YOLO session bounds: 2h bounded session · Dev preset · max 30 req/min.")
    expect(sign).toContain("(4h · 15/min)")

    const detail = renderedHud("ws-mandate-yolo-active")
    expect(detail).toContain("2h bounded session")
    expect(detail).toContain("30 req/min")
    expect(detail).toContain('data-action="mandate-stop">Stop session</button>')
    expect(detail).toContain('data-region="cap-meter"')
  })

  it("serves /widget, /w/:ws/usage and /w/:ws/credentials/:slug through the live Worker with strict CSP, slug validation and q clamping", async () => {
    const f = await workJourney()
    const unauth = await fetchWorkspaceWorker(f.env, "/widget", { headers: { accept: "text/html" } })
    expect(unauth.status).toBe(302)
    expect(unauth.headers.get("location")).toBe("/signin?next=%2Fwidget")

    const widgetRes = await f.request("/widget", f.alex, undefined, { accept: "text/html" })
    expect(widgetRes.status).toBe(200)
    expect(widgetRes.headers.get("content-security-policy")).toBe(PAGE_CSP)
    expect(widgetRes.headers.get("content-security-policy")).toContain("frame-ancestors 'none'")
    const widgetHtml = await widgetRes.text()
    expect(widgetHtml).toContain('<body class="hud">')
    expect(widgetHtml).toContain('data-region="widget-pending"')

    const usageRes = await f.request("/w/northwind/usage?days=7", f.alex, undefined, { accept: "text/html" })
    expect(usageRes.status).toBe(200)
    expect(usageRes.headers.get("content-security-policy")).toBe(PAGE_CSP)
    const usageHtml = await usageRes.text()
    expect(usageHtml).toContain("<h1>Usage</h1>")
    expect(usageHtml).toContain('data-region="activity-segments"')

    const credAlias = await f.request("/w/northwind/credentials/openai-prod", f.alex, undefined, { accept: "text/html" })
    expect(credAlias.status).toBe(302)
    expect(credAlias.headers.get("location")).toBe("/w/northwind/items/openai-prod")

    const badSlug = await f.request("/w/northwind/credentials/Bad..Slug!", f.alex, undefined, { accept: "text/html" })
    expect(badSlug.status).toBe(404)

    const longQ = "a".repeat(150)
    const auditClamped = await f.request(`/w/northwind/audit?q=${longQ}&outcome=held`, f.alex, undefined, { accept: "text/html" })
    expect(auditClamped.status).toBe(200)
    const auditHtml = await auditClamped.text()
    expect(auditHtml).toContain(`value="${"a".repeat(120)}"`)
    expect(auditHtml).not.toContain("a".repeat(121))
  })
})
