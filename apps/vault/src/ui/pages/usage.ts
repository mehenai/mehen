// Workspace Usage Analytics (/w/:ws/usage): pure-SVG daily activity charts,
// outcome breakdown, Fraunces KPI strip, top credentials with inline trend
// sparklines, top machines and workloads, active YOLO / mandate capacity
// meters with 1-click pause, and secret hygiene / idle watch.
// Every visual bar uses pure SVG attributes and CSS classes (zero inline
// style="") to keep strict PAGE_CSP at 'self'.

import {
  USAGE_RANGES,
  USAGE_RANGE_DAYS,
  type UsageApprovals,
  type UsageDay,
  type UsageHygieneItem,
  type UsageHygieneReason,
  type UsageMandate,
  type UsageRange,
  type UsageRuns,
  type UsageSummary,
  type UsageTopActor,
  type UsageTopItem,
  parseUsageRange as parseProtocolUsageRange,
  usageRangeDays,
} from "@mehen/protocol/usage"
import {
  capMeter,
  cardHead,
  cardText,
  emptyState,
  outcomeBar,
  pageHead,
  pill,
  responsiveTable,
  timeTag,
  usageChartLegend,
  usageSparkline,
  usageStackChart,
} from "../components.ts"
import { type Html, html } from "../html.ts"
import { type IconName, icon } from "../icons.ts"
import type { PageInput } from "../layout.ts"
import { type WorkspaceShell, workspaceHref } from "../shell.ts"
import { relativeAgo } from "../wording.ts"
import type { Viewer } from "../workspace-rights.ts"

export {
  USAGE_RANGES,
  USAGE_RANGE_DAYS,
  usageRangeDays,
  type UsageApprovals,
  type UsageDay,
  type UsageHygieneItem,
  type UsageHygieneReason,
  type UsageMandate,
  type UsageRange,
  type UsageRuns,
  type UsageSummary,
  type UsageTopActor,
  type UsageTopItem,
}

export type UsagePageData = {
  viewer: Viewer
  range: UsageRange
  summary: UsageSummary
  now: number
}

export function parseUsageRange(raw: string | number | null | undefined): UsageRange {
  if (raw === null || raw === undefined || raw === "") return "30d"
  return parseProtocolUsageRange(raw) ?? "30d"
}

export function formatDurationMs(ms: number | null): string {
  if (ms === null || !Number.isFinite(ms) || ms < 0) return "None"
  if (ms < 1_000) return `${Math.round(ms)} ms`
  const sec = Math.round(ms / 1_000)
  if (sec < 60) return `${sec} s`
  const min = Math.floor(sec / 60)
  const rem = sec % 60
  if (min < 60) return rem > 0 ? `${min} m ${rem} s` : `${min} m`
  const hr = Math.floor(min / 60)
  const remMin = min % 60
  return remMin > 0 ? `${hr} h ${remMin} m` : `${hr} h`
}

const PRESET_LABELS: Readonly<Record<string, string>> = {
  "read-only": "Read-only",
  dev: "Dev",
  ship: "Ship",
}

function presetPill(preset: string | null | undefined): Html {
  if (!preset) return html``
  const key = preset.toLowerCase()
  const label = PRESET_LABELS[key] ?? preset
  const tone = key === "ship" ? "warn" : key === "dev" ? "accent" : "ok"
  return pill(label, tone, false)
}

function rangeSwitcher(ws: string, current: UsageRange): Html {
  return html`<nav class="segments usage-range" aria-label="Time range" data-region="usage-range">${USAGE_RANGES.map((r) => {
    const days = usageRangeDays(r)
    return html`<a href="${workspaceHref(ws, `/usage?days=${days}`)}"${r === current ? html` aria-current="page"` : ""}>${days} days</a>`
  })}</nav>`
}

function kpiTile(label: string, value: string, iconName: IconName, note: string, href?: string): Html {
  const inner = html`<span class="kpi-head">${icon(iconName)}<span>${label}</span></span><b class="kpi-value">${value}</b><span class="stat-note">${note}</span>`
  return href !== undefined ? html`<a class="stat" href="${href}">${inner}</a>` : html`<span class="stat">${inner}</span>`
}

function kpiStrip(summary: UsageSummary, ws: string): Html {
  const { totals, approvals, mandates, runs, hygiene } = summary
  const allowedPct = totals.total > 0 ? Math.round((totals.allowed / totals.total) * 100) : 0
  const callsNote =
    totals.total === 0
      ? "No calls in this window"
      : totals.denied + totals.error > 0
        ? `${allowedPct}% allowed · ${(totals.denied + totals.error).toLocaleString("en-GB")} blocked or error`
        : `${allowedPct}% allowed`

  const decided = approvals.approved + approvals.denied + approvals.expired
  const slaValue = formatDurationMs(approvals.medianMs)
  const slaNote =
    decided === 0 && approvals.pending === 0
      ? "No approvals in window"
      : approvals.p95Ms !== null
        ? `p95 ${formatDurationMs(approvals.p95Ms)} · ${decided} decided`
        : `${decided} decided${approvals.pending > 0 ? ` · ${approvals.pending} waiting` : ""}`

  const activeSessions = mandates.filter((m) => !m.paused).length
  const pausedSessions = mandates.filter((m) => m.paused).length
  const sessionParts: string[] = []
  if (pausedSessions > 0) sessionParts.push(`${pausedSessions} paused`)
  if (runs.active > 0) sessionParts.push(`${runs.active} live run${runs.active === 1 ? "" : "s"}`)
  else if (runs.recent > 0) sessionParts.push(`${runs.recent} recent runs`)
  const sessionNote = sessionParts.length > 0 ? sessionParts.join(" · ") : "No active YOLO sessions"

  const hygieneTotal = hygiene.idleCount + hygiene.neverUsedCount + hygiene.reviewCount
  const hygieneParts = [
    hygiene.idleCount > 0 ? `${hygiene.idleCount} idle` : "",
    hygiene.neverUsedCount > 0 ? `${hygiene.neverUsedCount} unused` : "",
    hygiene.reviewCount > 0 ? `${hygiene.reviewCount} review` : "",
  ].filter(Boolean)
  const hygieneNote = hygieneParts.length > 0 ? hygieneParts.join(" · ") : "All credentials healthy"

  return html`<section class="card" data-region="usage-kpis" aria-label="Usage summary">
    <div class="stats home-stats usage-kpis">
      ${kpiTile("Total calls", totals.total.toLocaleString("en-GB"), "chart", callsNote, workspaceHref(ws, "/audit"))}
      ${kpiTile("Approval SLA", slaValue, "clock", slaNote)}
      ${kpiTile("Active YOLO & mandates", String(activeSessions), "zap", sessionNote, workspaceHref(ws, "/mandates"))}
      ${kpiTile("Credential hygiene", String(hygieneTotal), "shield", hygieneNote, "#hygiene")}
    </div>
  </section>`
}

function activityCard(ws: string, summary: UsageSummary, range: UsageRange): Html {
  const { totals, days, runs } = summary
  const daysCount = usageRangeDays(range)
  const ratioText = runs.active > 0 || runs.recent > 0 ? `${Math.round(runs.placeholderRatio * 100)}% proxy placeholder delivery` : null
  const runLine =
    runs.active > 0 || runs.recent > 0 || ratioText !== null
      ? html`<p class="small muted usage-runs-line" data-region="usage-runs">${[
          runs.active > 0 ? `${runs.active} active run${runs.active === 1 ? "" : "s"}` : "",
          runs.recent > 0 ? `${runs.recent} recent run${runs.recent === 1 ? "" : "s"}` : "",
          ratioText ?? "",
        ]
          .filter(Boolean)
          .join(" · ")}</p>`
      : html``

  return html`<section class="card" data-region="usage-activity">
    ${cardHead(`Daily activity (${daysCount} days)`, html`<a class="more-link" href="${workspaceHref(ws, "/audit")}">Full log${icon("chevronRight")}</a>`)}
    ${totals.total === 0
      ? emptyState("chart", "No activity in this period", "Requests, approvals and denials appear here once machines use credentials in this workspace.")
      : html`${usageStackChart(days, `Daily calls across ${daysCount} days: ${totals.total.toLocaleString("en-GB")}`)}${usageChartLegend()}${outcomeBar(totals)}`}
    ${runLine}
  </section>`
}

function lastUsedCell(at: string | null, now: number): Html {
  if (at === null) return html`<span class="muted">Never</span>`
  const rel = relativeAgo(at, now)
  return html`<span title="${at}">${rel ?? timeTag(at)}</span>`
}

function topItemsCard(ws: string, items: readonly UsageTopItem[], now: number): Html {
  if (items.length === 0) {
    return html`<section class="card" data-region="usage-top-items">
      ${cardHead("Top credentials")}
      ${emptyState("key", "No credential calls yet", "Credentials used during this period appear here with their trend and activity link.")}
    </section>`
  }
  const rows = items.map((item): readonly (Html | string)[] => {
    const flags = html`${item.denied > 0 ? html` ${pill(`${item.denied} denied`, "danger", false)}` : ""}${item.held > 0 ? html` ${pill(`${item.held} held`, "warn", false)}` : ""}${item.error > 0 ? html` ${pill(`${item.error} err`, "warn", false)}` : ""}`
    const credLabel = item.name && item.name !== item.slug
      ? html`<a href="${workspaceHref(ws, `/credentials/${encodeURIComponent(item.slug)}`)}"><code>${cardText(item.slug)}</code></a> <span class="small muted">${cardText(item.name)}</span>`
      : html`<a href="${workspaceHref(ws, `/credentials/${encodeURIComponent(item.slug)}`)}"><code>${cardText(item.slug)}</code></a>`
    return [
      credLabel,
      usageSparkline(item.days, `${item.slug} trend: ${item.total} calls`),
      html`<b class="mono">${item.total.toLocaleString("en-GB")}</b>${flags}`,
      lastUsedCell(item.lastUsedAt, now),
      html`<a class="small" href="${workspaceHref(ws, `/audit?item=${encodeURIComponent(item.slug)}`)}">Activity</a>`,
    ]
  })
  return html`<section class="card" data-region="usage-top-items">
    ${cardHead("Top credentials", html`<a class="more-link" href="${workspaceHref(ws, "/credentials")}">All credentials${icon("chevronRight")}</a>`)}
    ${responsiveTable(["Credential", "Trend", "Calls", "Last used", "Log"], rows)}
  </section>`
}

function actorKindPill(kind: string): Html {
  const lower = kind.toLowerCase()
  if (lower === "workload" || lower === "task") return pill("Workload", "accent", false)
  if (lower === "member" || lower === "human") return pill("Person", "muted", false)
  return pill("Machine", "muted", false)
}

function topActorsCard(ws: string, actors: readonly UsageTopActor[], now: number): Html {
  if (actors.length === 0) {
    return html`<section class="card" data-region="usage-top-actors">
      ${cardHead("Top machines and workloads")}
      ${emptyState("cpu", "No machine activity yet", "Machines and workloads that call the vault appear here with their volume and refusals.")}
    </section>`
  }
  const rows = actors.map((a): readonly (Html | string)[] => [
    html`<span class="usage-actor-name">${cardText(a.label)}</span> ${actorKindPill(a.kind)}`,
    html`<b class="mono">${a.total.toLocaleString("en-GB")}</b>`,
    a.denied > 0 ? pill(`${a.denied} refused`, "danger", false) : html`<span class="muted mono">0</span>`,
    lastUsedCell(a.lastSeenAt, now),
    html`<a class="small" href="${workspaceHref(ws, `/audit?actor=${encodeURIComponent(a.actor)}`)}">Activity</a>`,
  ])
  return html`<section class="card" data-region="usage-top-actors">
    ${cardHead("Top machines and workloads", html`<a class="more-link" href="${workspaceHref(ws, "/devices")}">Machines${icon("chevronRight")}</a>`)}
    ${responsiveTable(["Machine or workload", "Calls", "Refusals", "Last seen", "Log"], rows)}
  </section>`
}

const CLASS_LABELS: Readonly<Record<string, string>> = {
  read: "Read",
  change: "Change",
  send: "Send",
  delete: "Delete",
}

function mandatesCard(ws: string, mandates: readonly UsageMandate[], viewer: Viewer): Html {
  const canPause = viewer.role !== "guest"
  return html`<section class="card" data-region="usage-mandates">
    ${cardHead("Active YOLO and mandate capacity", html`<a class="more-link" href="${workspaceHref(ws, "/mandates")}">Manage${icon("chevronRight")}</a>`)}
    ${mandates.length === 0
      ? emptyState("zap", "No active YOLO sessions or mandates", "Active session mandates show their daily cap burn-down, burst limits and pause control here.")
      : html`<ul class="usage-mandate-list">${mandates.map((m) => {
          const classes = ["read", "change", "send", "delete"].filter((c) => (m.caps[c] ?? 0) > 0)
          const extraClasses = Object.keys(m.caps).filter((c) => !classes.includes(c) && (m.caps[c] ?? 0) > 0)
          const allClasses = [...classes, ...extraClasses]
          return html`<li class="usage-mandate-item" data-region="usage-mandate" data-mandate="${m.id}" data-rev="${String(m.rev ?? 1)}">
            <div class="usage-mandate-head">
              <div class="usage-mandate-title">
                <a href="${workspaceHref(ws, `/mandates/${encodeURIComponent(m.id)}`)}"><b>${cardText(m.name)}</b></a>
                ${presetPill(m.preset)}
                ${m.paused ? pill("Paused", "warn") : pill("Active", "ok")}
                ${m.maxPerMinute !== undefined && m.maxPerMinute !== null ? pill(`${m.maxPerMinute} req/min`, "muted", false) : ""}
              </div>
              <div class="usage-mandate-actions">
                <span class="small muted">Ends ${timeTag(m.expiresAt)}</span>
                ${canPause && !m.paused ? html`<button type="button" class="btn secondary sm" data-action="usage-mandate-pause" data-mandate="${m.id}" data-rev="${String(m.rev ?? 1)}">Pause</button>` : ""}
              </div>
            </div>
            ${allClasses.length > 0
              ? html`<div class="usage-cap-grid">${allClasses.map((cls) => capMeter(CLASS_LABELS[cls] ?? cls, m.counts[cls] ?? 0, m.caps[cls] ?? 0))}</div>`
              : html`<p class="small muted">No per-class caps recorded yet.</p>`}
          </li>`
        })}</ul>`}
  </section>`
}

function hygieneReasonPill(reason: UsageHygieneReason): Html {
  if (reason === "review") return pill("Needs review", "danger", false)
  if (reason === "idle") return pill("Idle >30 days", "warn", false)
  return pill("Never used", "muted", false)
}

function hygieneCard(ws: string, hygiene: UsageSummary["hygiene"], now: number): Html {
  const pills = [
    hygiene.idleCount > 0 ? pill(`${hygiene.idleCount} idle`, "warn", false) : "",
    hygiene.neverUsedCount > 0 ? pill(`${hygiene.neverUsedCount} never used`, "muted", false) : "",
    hygiene.reviewCount > 0 ? pill(`${hygiene.reviewCount} review`, "danger", false) : "",
  ]
  const total = hygiene.idleCount + hygiene.neverUsedCount + hygiene.reviewCount
  return html`<section class="card" id="hygiene" data-region="usage-hygiene">
    ${cardHead("Secret hygiene and idle watch", total === 0 ? pill("All clear", "ok") : html`<span class="usage-hygiene-pills">${pills}</span>`)}
    ${hygiene.items.length === 0
      ? emptyState("shield", "No stale or flagged credentials", "Credentials unused for over 30 days, never used, or flagged for review appear here.")
      : html`<ul class="rows compact">${hygiene.items.map((item) => {
          const href = workspaceHref(ws, `/credentials/${encodeURIComponent(item.slug)}`)
          const sub = item.lastUsedAt !== null ? html`Last used ${relativeAgo(item.lastUsedAt, now) ?? timeTag(item.lastUsedAt)}` : "Never used"
          return html`<li class="row">
            <a class="row-main" href="${href}"><span class="row-title"><code>${cardText(item.slug)}</code>${item.name && item.name !== item.slug ? html` <span class="small muted">${cardText(item.name)}</span>` : ""}</span><span class="row-sub">${sub}</span></a>
            <span class="row-side">${hygieneReasonPill(item.reason)}</span>
          </li>`
        })}</ul>`}
  </section>`
}

export function usagePage(shell: WorkspaceShell, data: UsagePageData): PageInput {
  const ws = shell.identity.workspace.slug
  return {
    title: "Usage",
    viewer: null,
    workspace: shell,
    current: "usage",
    boot: { page: "ws-usage", workspace: ws, range: data.range },
    body: html`${pageHead({
        title: "Usage",
        lead: "Call volume, approval speed, active YOLO sessions and credential hygiene.",
        actions: rangeSwitcher(ws, data.range),
      })}
      ${kpiStrip(data.summary, ws)}
      ${activityCard(ws, data.summary, data.range)}
      ${topItemsCard(ws, data.summary.topItems, data.now)}
      ${topActorsCard(ws, data.summary.topActors, data.now)}
      ${mandatesCard(ws, data.summary.mandates, data.viewer)}
      ${hygieneCard(ws, data.summary.hygiene, data.now)}`,
  }
}
