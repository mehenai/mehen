// Chromeless 400px live browser HUD (/widget): single-column, strict CSP
// (frame-ancestors 'none', zero inline styles/scripts), Papyrus/Lapis theme
// toggle, Vault connection + custody pill, Pending Approvals with 1-click
// Approve/Deny, Active YOLO / Mandates with 1-click Pause/Stop emergency
// brake, Recent Activity (last 5 events), and opt-in Desktop alerts toggle.

import type { InboxItem, InboxResponse, InboxWorkspace } from "@mehen/protocol/inbox"
import { capMeter, cardText, countdownTimer, notice, pill } from "../components.ts"
import { type Html, html } from "../html.ts"
import { icon, themeIcon, vaultMark } from "../icons.ts"
import { type PageInput, WORDMARK } from "../layout.ts"
import { type InboxRowAction, inboxRowOf } from "../inbox-row.ts"
import { type AccountShell, workspaceHref } from "../shell.ts"
import { relativeAgo } from "../wording.ts"
import { SESSION_ENDED_WORDS, inboxItemKey, needsYouTitle } from "../client/pages/needs-you-logic.ts"
import type { HomeCustody } from "./workspaces.ts"

export const WIDGET_PATH = "/widget"

export type WidgetMandate = {
  id: string
  rev: number
  workspaceId: string
  workspaceSlug: string
  workspaceName: string
  machine: string
  state: "active" | "paused" | "tripped"
  preset?: string | null
  maxPerMinute?: number | null
  expiresAt: string
  today: Record<string, number>
  caps: Record<string, number>
  canPause?: boolean
  canStop?: boolean
}

export type WidgetRecentEvent = {
  seq: number
  at: number
  workspaceSlug: string
  workspaceName: string
  outcome: "allowed" | "denied" | "held" | "error"
  sentence: string
}

export type WidgetPageData = {
  account: AccountShell
  inbox: InboxResponse | null
  etag: string | null
  custody?: HomeCustody
  mandates: readonly WidgetMandate[]
  recent: readonly WidgetRecentEvent[]
  frozenWorkspaces?: readonly { slug: string; name: string }[]
  primaryWorkspaceSlug?: string | null
  totalWorkspaces?: number
  omittedWorkspaces?: number
  notifyEnabled?: boolean
  now: number
}

const CUSTODY_LABELS: Readonly<Record<HomeCustody, { label: string; tone: "ok" | "accent" | "warn" }>> = {
  "secure-enclave": { label: "Local · Secure Enclave", tone: "ok" },
  keychain: { label: "Local · Keychain", tone: "ok" },
  keyring: { label: "Local · Keyring", tone: "ok" },
  "kek-file": { label: "Local · KEK file", tone: "accent" },
  file: { label: "Local · File 0600", tone: "warn" },
  cloud: { label: "Mehen Cloud", tone: "ok" },
}

function custodyPill(custody: HomeCustody | undefined): Html {
  const info = custody !== undefined ? CUSTODY_LABELS[custody] : { label: "Connected", tone: "ok" as const }
  return html`<span data-region="widget-conn">${pill(info.label, info.tone)}</span>`
}

function presetBadge(preset: string | null | undefined): Html {
  if (!preset) return html``
  const key = preset.toLowerCase()
  const label = key === "read-only" ? "Read-only" : key === "dev" ? "Dev" : key === "ship" ? "Ship" : preset
  const tone = key === "ship" ? "warn" : key === "dev" ? "accent" : "ok"
  return pill(label, tone, false)
}

function askActionButtons(item: InboxItem, action: InboxRowAction): Html {
  const href = action.href ?? "/needs-you"
  if (item.kind === "ask" && item.ask.view === "detail" && item.ask.detail.kind === "approval") {
    return html`<a class="btn primary sm" href="${href}" target="_blank" rel="noopener" data-action="widget-approve">Approve</a><button type="button" class="btn danger-quiet sm" data-action="widget-deny" data-ws="${item.workspace.slug}" data-workspace="${item.workspace.id}" data-id="${item.ask.detail.id}">Deny</button>`
  }
  if (action.cancel !== undefined) {
    const kind = action.cancel.kind === "connect" ? "connect" : "intakes"
    return html`<button type="button" class="btn danger-quiet sm" data-action="widget-cancel" data-ws="${item.workspace.slug}" data-workspace="${item.workspace.id}" data-kind="${kind}" data-id="${action.cancel.id}">Stop</button>`
  }
  return html`<a class="btn primary sm" href="${href}" target="_blank" rel="noopener">${action.label}</a>`
}

function totalSecondsOf(startedAt: string | null, expiresAt: string | null): number {
  if (startedAt === null || expiresAt === null) return 600
  const span = Math.round((Date.parse(expiresAt) - Date.parse(startedAt)) / 1_000)
  return Number.isFinite(span) && span > 0 ? span : 600
}

function pendingItemRow(item: InboxItem, wsById: ReadonlyMap<string, InboxWorkspace>, now: number): Html {
  const ws = wsById.get(item.workspace.id) ?? { workspace: item.workspace, role: null, state: "ok" as const, reason: null, count: null, truncated: false }
  const row = inboxRowOf(item, ws)
  const key = inboxItemKey(item)
  const code = item.kind === "ask" && item.ask.view === "detail" ? item.ask.detail.bindingCode : undefined
  const timer = row.expiresAt !== null ? countdownTimer(row.expiresAt, totalSecondsOf(row.startedAt, row.expiresAt), now) : html``
  return html`<li class="hud-ask-item" data-region="widget-ask" data-key="${key}" data-workspace="${item.workspace.id}" data-ws="${item.workspace.slug}">
    <div class="hud-ask-main">
      <p class="hud-ask-title">${row.title}</p>
      <p class="hud-ask-sub small muted"><code>${item.workspace.slug}</code>${row.who.value !== "" ? html` · ${row.who}` : ""}${code ? html` · code <code class="code-inline">${cardText(code)}</code>` : ""}</p>
    </div>
    <div class="hud-ask-foot">
      <span class="hud-ask-timer small muted">${timer}</span>
      <span class="hud-ask-actions">${askActionButtons(item, row.action)}</span>
    </div>
  </li>`
}

function pendingSection(inbox: InboxResponse | null, now: number): Html {
  if (inbox === null) {
    return html`<section class="card hud-card" data-region="widget-pending">
      <div class="card-head"><h2>Pending approvals</h2>${pill("Offline", "warn")}</div>
      <p class="small muted">Could not read pending approvals just now; retrying.</p>
    </section>`
  }
  const wsById = new Map(inbox.workspaces.map((w) => [w.workspace.id, w]))
  const badge = inbox.count > 0
    ? pill(inbox.complete ? `${inbox.count} waiting` : `${inbox.count}+ waiting`, "accent", false)
    : inbox.complete
      ? pill("All clear", "ok")
      : pill("Partial", "warn", false)
  return html`<section class="card hud-card" data-region="widget-pending" data-count="${inbox.count}" data-complete="${inbox.complete ? "true" : "false"}">
    <div class="card-head"><h2>Pending approvals</h2>${badge}</div>
    ${inbox.items.length > 0
      ? html`<ul class="hud-list">${inbox.items.slice(0, 8).map((item) => pendingItemRow(item, wsById, now))}</ul>`
      : html`<p class="small muted hud-empty">${inbox.complete ? "Nothing waiting right now. New asks appear here automatically." : "Some workspaces could not be checked; open Needs you for details."}</p>`}
    ${inbox.items.length > 8 ? html`<p class="small muted hud-more"><a href="/needs-you" target="_blank" rel="noopener">View all ${inbox.count} in Needs you</a></p>` : ""}
  </section>`
}

const CLASS_NAMES: Readonly<Record<string, string>> = { read: "Read", change: "Change", send: "Send", delete: "Delete" }

function mandatesSection(mandates: readonly WidgetMandate[]): Html {
  const activeCount = mandates.filter((m) => m.state === "active").length
  const badge = activeCount > 0 ? pill(`${activeCount} active`, "ok") : mandates.length > 0 ? pill(`${mandates.length} paused`, "warn") : pill("None", "muted", false)
  return html`<section class="card hud-card" data-region="widget-mandates">
    <div class="card-head"><h2>Active YOLO &amp; mandates</h2>${badge}</div>
    ${mandates.length === 0
      ? html`<p class="small muted hud-empty">No active YOLO sessions or mandates.</p>`
      : html`<ul class="hud-list">${mandates.map((m) => {
          const stateTone = m.state === "active" ? "ok" : m.state === "tripped" ? "danger" : "warn"
          const stateLabel = m.state === "active" ? "Active" : m.state === "tripped" ? "Tripped" : "Paused"
          const capped = ["read", "change", "send", "delete"].filter((c) => (m.caps[c] ?? 0) > 0).slice(0, 2)
          const href = workspaceHref(m.workspaceSlug, `/mandates/${encodeURIComponent(m.id)}`)
          return html`<li class="hud-mandate-item" data-region="widget-mandate" data-mandate="${m.id}" data-rev="${String(m.rev)}" data-ws="${m.workspaceSlug}" data-workspace="${m.workspaceId}">
            <div class="hud-mandate-top">
              <div class="hud-mandate-name">
                <a href="${href}" target="_blank" rel="noopener"><b>${cardText(m.machine)}</b></a>
                <code class="small">${m.workspaceSlug}</code>
              </div>
              <span class="hud-mandate-pills">${presetBadge(m.preset)}${pill(stateLabel, stateTone)}${m.maxPerMinute !== undefined && m.maxPerMinute !== null ? pill(`${m.maxPerMinute}/min`, "muted", false) : ""}</span>
            </div>
            ${capped.length > 0 ? html`<div class="hud-meters">${capped.map((c) => capMeter(CLASS_NAMES[c] ?? c, m.today[c] ?? 0, m.caps[c] ?? 0))}</div>` : ""}
            <div class="hud-mandate-actions">
              ${m.canPause === true && m.state === "active" ? html`<button type="button" class="btn secondary sm" data-action="widget-mandate-pause" data-mandate="${m.id}" data-rev="${String(m.rev)}" data-ws="${m.workspaceSlug}" data-workspace="${m.workspaceId}">Pause</button>` : html`<a class="btn secondary sm" href="${href}" target="_blank" rel="noopener">Open</a>`}
              ${m.canStop === true ? html`<button type="button" class="btn danger-quiet sm" data-action="widget-mandate-stop" data-mandate="${m.id}" data-rev="${String(m.rev)}" data-ws="${m.workspaceSlug}" data-workspace="${m.workspaceId}">Stop</button>` : ""}
            </div>
          </li>`
        })}</ul>`}
  </section>`
}

function recentSection(recent: readonly WidgetRecentEvent[], primarySlug: string | null | undefined, now: number): Html {
  const auditLink = primarySlug
    ? html`<a class="more-link" href="${workspaceHref(primarySlug, "/audit")}" target="_blank" rel="noopener">Log${icon("chevronRight")}</a>`
    : html``
  return html`<section class="card hud-card" data-region="widget-recent">
    <div class="card-head"><h2>Recent activity</h2>${auditLink}</div>
    ${recent.length === 0
      ? html`<p class="small muted hud-empty">No recent events yet.</p>`
      : html`<ul class="hud-events">${recent.slice(0, 5).map((ev) => {
          const tone = ev.outcome === "denied" || ev.outcome === "error" ? "danger" : ev.outcome === "held" ? "warn" : "ok"
          const ago = relativeAgo(new Date(ev.at).toISOString(), now) ?? "just now"
          return html`<li class="hud-event-item">
            <span class="hud-dot ${tone}" aria-hidden="true"></span>
            <span class="hud-event-body"><span class="hud-event-text">${cardText(ev.sentence)}</span><span class="small muted"><code>${ev.workspaceSlug}</code> · ${ago}</span></span>
          </li>`
        })}</ul>`}
  </section>`
}

function frozenBanner(frozen: readonly { slug: string; name: string }[] | undefined): Html {
  if (!frozen || frozen.length === 0) return html``
  const names = frozen.map((w) => cardText(w.name))
  return html`<div data-region="widget-frozen">${notice("error", html`Workspace frozen: ${names.flatMap((n, i) => (i === 0 ? [n] : [html`, `, n]))}`, "Every machine use is refused until an owner unfreezes it.")}</div>`
}

export function widgetPage(data: WidgetPageData): PageInput {
  const inbox = data.inbox
  const title = inbox !== null && inbox.count > 0 ? `${needsYouTitle(inbox.count, inbox.complete)} HUD` : "Mehen HUD"
  return {
    title,
    viewer: null,
    account: data.account,
    chromeless: true,
    boot: { page: "widget", account: data.account.account, etag: data.etag },
    body: html`<header class="hud-top">
        <a class="brand hud-brand" href="/needs-you" target="_blank" rel="noopener">${vaultMark()}<span class="brand-name">${WORDMARK}</span></a>
        <div class="hud-top-tools">
          ${custodyPill(data.custody)}
          <button type="button" class="icon-btn theme-toggle" data-action="theme-toggle" aria-label="Appearance: Light. Switch to Dark." title="Appearance: Light">${themeIcon()}</button>
          <a class="icon-btn" href="/needs-you" target="_blank" rel="noopener" aria-label="Open full vault" title="Open full vault">${icon("external")}</a>
        </div>
      </header>
      <div class="hud-controls" data-region="widget-controls">
        <button type="button" class="btn quiet sm hud-notify-btn" data-action="widget-notify" aria-pressed="${data.notifyEnabled === true ? "true" : "false"}">${icon("bell")}<span data-region="widget-notify-label">${data.notifyEnabled === true ? "Desktop alerts on" : "Desktop alerts"}</span></button>
        <span class="small muted hud-status"><span data-region="widget-updated">Updated just now</span><span data-region="widget-checking" hidden> · Checking...</span></span>
        <button type="button" class="icon-btn" data-action="widget-refresh" aria-label="Refresh now" title="Refresh now">${icon("refresh")}</button>
      </div>
      <p class="small muted" data-region="widget-retrying" role="status" hidden>Connection interrupted; retrying every 5 seconds.</p>
      <section class="card hud-card" data-region="widget-ended" hidden>${notice("warn", SESSION_ENDED_WORDS, undefined, html`<a class="btn primary sm" href="/signin?next=${encodeURIComponent(WIDGET_PATH)}">Sign in</a>`)}</section>
      <div class="hud-body" data-region="widget-body">
        ${frozenBanner(data.frozenWorkspaces)}
        ${pendingSection(data.inbox, data.now)}
        ${mandatesSection(data.mandates)}
        ${recentSection(data.recent, data.primaryWorkspaceSlug, data.now)}
        ${(data.omittedWorkspaces ?? 0) > 0 ? html`<p class="small muted hud-more" data-region="widget-more-workspaces">Showing mandates and activity for ${(data.totalWorkspaces ?? 0) - (data.omittedWorkspaces ?? 0)} of ${data.totalWorkspaces ?? 0} workspaces. <a href="/workspaces" target="_blank" rel="noopener">All workspaces</a></p>` : ""}
      </div>`,
  }
}
