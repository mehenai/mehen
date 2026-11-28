// A workspace's audit log, from its filtered reader (GET /api/w/:ws/audit):
// each row as the vault's own audit sentence (ui/wording.ts), its time, and folded beneath it the exact stored
// action, target, detail, prev and hash, so a reader can check each row they
// were shown. Visibility chooses which rows come back, never their bytes;
// a private credential's rows are already minimal for every reader, its
// owner included. Only owners and admins can verify the whole chain.

import { PrivateEventSchema, type WorkspaceAuditEvent, type WorkspaceAuditPage } from "@mehen/protocol/workspace"
import { type UsageOutcome, classifyAuditOutcome } from "@mehen/protocol/usage"
import { spellCardText } from "../../relay/spelling.ts"
import { type AuditFilterValues, buildAuditSearchParams } from "../client/audit-verify.ts"
import { cardText, emptyState, kv, pageHead, pill, timeTag } from "../components.ts"
import { type Html, html } from "../html.ts"
import { icon } from "../icons.ts"
import type { PageInput } from "../layout.ts"
import { type WorkspaceShell, workspaceHref } from "../shell.ts"
import { type AuditActorContext, type AuditLine, auditLine } from "../wording.ts"
import type { Viewer } from "../workspace-rights.ts"

export type { WorkspaceAuditPage }
export type { AuditFilterValues as AuditFilters }

export const FILTERED_VIEW_WORDS = "Filtered view: only owners and admins can verify the whole chain."

// The pages a sentence may link to, under this workspace; any other link
// the shared sentences carry (an unprefixed place) is left out.
const LINKED = /^\/(items|a|i|c|projects)\//

function sentence(line: AuditLine, ws: string): Html {
  const pieces = line.pieces.map((p) => (p.as === "code" ? html`<code>${cardText(p.text)}</code>` : p.as === "name" ? html`<b>${cardText(p.text)}</b>` : p.as === "danger" ? html`<span class="refused">${cardText(p.text)}</span>` : p.as === "ok" ? html`<span class="ok">${cardText(p.text)}</span>` : cardText(p.text)))
  const link = line.link !== null && LINKED.test(line.link.href) ? html` <a class="small" href="${workspaceHref(ws, line.link.href)}">${line.link.label}</a>` : ""
  return html`${cardText(line.actor)}${pieces}${link}`
}

// The row's own private-event slug names it in the sentence, never its id.
function minimalSlug(event: WorkspaceAuditEvent): string | null {
  try {
    const parsed = PrivateEventSchema.safeParse(JSON.parse(event.detail))
    return parsed.success ? parsed.data.slug : null
  } catch {
    return null
  }
}

export type AuditOutcome = UsageOutcome

// Delegates canonical outcome classification to @mehen/protocol/usage, adding
// UI-facing hints for lifecycle actions (revocations, freezes, proposals).
export function auditOutcome(action: string, detail?: string): AuditOutcome {
  const canonical = classifyAuditOutcome(action, detail)
  if (canonical !== "allowed") return canonical
  const lower = action.toLowerCase()
  if (/(?:^|[._-])(deny|denied|refuse|refused|reject|rejected|fail|failed|mismatch|revoke|revoked|freeze|frozen|block|blocked|cancel|cancelled|expire|expired|stop|stopped|trip|tripwire|not_sent|aborted|broken|needs_reauth|miss_limit)(?:$|[._-])/.test(lower)) {
    return "denied"
  }
  if (/(?:^|[._-])(hold|held|request|requested|propose|proposed|pending)(?:$|[._-])/.test(lower) || /^(?:intake|adoption|oauth\.connect)[._]create$/.test(lower)) {
    return "held"
  }
  return "allowed"
}

export function auditPageHref(ws: string, filters: AuditFilterValues, extra: Record<string, string | null | undefined> = {}): string {
  const qs = buildAuditSearchParams(filters, extra).toString()
  return workspaceHref(ws, qs ? `/audit?${qs}` : "/audit")
}

export function auditExportHref(ws: string, format: "ndjson" | "json" | "csv", filters: AuditFilterValues): string {
  const qs = buildAuditSearchParams(filters, { format }).toString()
  return `/api/w/${encodeURIComponent(ws)}/audit/export?${qs}`
}

function eventRow(event: WorkspaceAuditEvent, words: AuditActorContext, ws: string): Html {
  const slug = minimalSlug(event)
  const minimal = slug !== null
  const target = minimal ? slug : event.target
  const line = auditLine({ actor: event.actor, action: event.action, target, detail: event.detail }, words)
  const outcome = auditOutcome(event.action, event.detail)
  const actorLabel = spellCardText(line.actor)
  const search = spellCardText(`${line.actor} ${event.actor} ${event.action} ${target ?? ""} ${event.detail}`).toLowerCase()
  return html`<li class="audit-row" data-row data-event="${String(event.seq)}" data-at="${String(event.at)}" data-actor="${event.actor}" data-actor-label="${actorLabel}" data-action-name="${event.action}" data-outcome="${outcome}" data-target="${target ?? ""}" data-raw-target="${event.target ?? ""}"${event.target === null ? html` data-target-null="1"` : ""} data-detail="${event.detail}" data-prev="${event.prev}" data-hash="${event.hash}" data-search="${search}"${minimal ? html` data-minimal="1"` : ""}>
    <p class="audit-sentence">${sentence(line, ws)}${minimal ? html` ${pill("private, minimal", "muted", false)}` : ""}</p>
    <p class="small muted">${timeTag(event.at)}</p>
    <details class="fold"><summary>${icon("chevronRight")}<span>Stored event ${String(event.seq)}</span></summary><dl class="kv small">
      <dt>Action</dt><dd><code>${cardText(event.action)}</code></dd>
      <dt>Actor</dt><dd><code>${cardText(event.actor)}</code></dd>
      <dt>Target</dt><dd><code>${cardText(event.target ?? "none")}</code></dd>
      <dt>Detail</dt><dd><code>${cardText(event.detail)}</code></dd>
      <dt>Prev</dt><dd><code class="hash">${event.prev}</code></dd>
      <dt>Hash</dt><dd><code class="hash">${event.hash}</code></dd>
    </dl></details>
  </li>`
}

// The page's lead: the chain's state as a pill and one sentence, or the
// filtered view's words.
function chainLine(page: WorkspaceAuditPage): Html {
  if (page.filtered) return html`<span data-region="filtered">${FILTERED_VIEW_WORDS}</span>`
  return html`<span data-region="chain">${page.verified ? html`${pill("Chain verified", "ok")} Every stored event links to the one before it.` : html`${pill("Chain not verified", "danger")} The stored events do not link up; tell the other owners.`}</span>`
}

// The chain's newest stored event, for checking against a copy: folded.
function chainHead(page: WorkspaceAuditPage): Html {
  if (page.filtered || page.head === null) return html``
  return html`<details class="fold" data-region="chain-head"><summary>${icon("chevronRight")}<span>Newest event in the chain</span></summary>${kv([["Event", String(page.head.seq)], ["Hash", html`<code class="hash">${page.head.hash}</code>`]], "small")}</details>`
}

function verifyBar(page: WorkspaceAuditPage): Html {
  if (page.events.length === 0 && page.head === null) return html``
  const defaultHint = page.filtered
    ? "Check each shown event's SHA-256 hash directly in this browser."
    : "Run a full server-side chain proof or verify the shown rows with WebCrypto in this browser."
  return html`<section class="card audit-verify-bar" data-region="audit-verify" aria-label="Chain verification">
    <div class="audit-verify-status" data-region="audit-verify-status" role="status" aria-live="polite">
      <span class="small muted">${defaultHint}</span>
    </div>
    <div class="audit-verify-actions">
      ${!page.filtered ? html`<button type="button" class="btn secondary sm" data-action="audit-verify-full">${icon("shield")}<span>Verify full chain</span></button>` : ""}
      ${page.events.length > 0 ? html`<button type="button" class="btn quiet sm" data-action="audit-verify-browser">Verify shown in browser</button>` : ""}
    </div>
  </section>`
}

export type AuditPageData = {
  viewer: Viewer
  page: WorkspaceAuditPage
  names?: { members?: ReadonlyMap<string, string>; devices?: ReadonlyMap<string, string> }
  item?: string | null
  filters?: AuditFilterValues
  currentCursor?: string | null
  prevCursor?: string | null
  hasCursor?: boolean
}

function hasAnyFilter(filters: AuditFilterValues): boolean {
  return Boolean(filters.item || filters.actor || filters.action || filters.outcome || filters.q)
}

function auditToolbar(
  events: readonly WorkspaceAuditEvent[],
  words: AuditActorContext,
  ws: string,
  filters: AuditFilterValues,
  hasCursor: boolean,
): Html {
  const activeFilters = hasAnyFilter(filters)
  if (events.length === 0 && !activeFilters && !hasCursor) return html``
  const actors = new Map<string, string>()
  const actions = new Set<string>()
  const targets = new Set<string>()
  for (const e of events) {
    const slug = minimalSlug(e)
    const target = slug ?? e.target
    const line = auditLine({ actor: e.actor, action: e.action, target, detail: e.detail }, words)
    if (!actors.has(e.actor)) actors.set(e.actor, spellCardText(line.actor))
    actions.add(e.action)
    if (target) targets.add(target)
  }
  if (filters.actor && !actors.has(filters.actor)) actors.set(filters.actor, filters.actor)
  if (filters.action) actions.add(filters.action)
  if (filters.item) targets.add(filters.item)
  const sortedActions = [...actions].sort()
  const sortedTargets = [...targets].sort()
  const showControls = events.length > 0 || activeFilters
  return html`<div class="toolbar audit-toolbar" data-region="audit-toolbar">
    ${showControls ? html`<label class="search">${icon("search")}<input type="search" data-input="search" maxlength="120" value="${filters.q ?? ""}" placeholder="Filter activity" aria-label="Filter activity by actor, action, credential or detail" autocomplete="off"><kbd>/</kbd></label>
      <select data-filter="outcome" aria-label="Filter by outcome"><option value="">All outcomes</option><option value="allowed"${filters.outcome === "allowed" ? html` selected` : ""}>Allowed</option><option value="held"${filters.outcome === "held" ? html` selected` : ""}>Held</option><option value="denied"${filters.outcome === "denied" ? html` selected` : ""}>Denied</option><option value="error"${filters.outcome === "error" ? html` selected` : ""}>Error</option></select>
      <select data-filter="actor" aria-label="Filter by actor"><option value="">All actors</option>${[...actors.entries()].map(([id, label]) => html`<option value="${id}"${filters.actor === id ? html` selected` : ""}>${label}</option>`)}</select>
      <select data-filter="action" aria-label="Filter by action"><option value="">All actions</option>${sortedActions.map((a) => html`<option value="${a}"${filters.action === a ? html` selected` : ""}>${spellCardText(a)}</option>`)}</select>
      ${sortedTargets.length > 0 ? html`<select data-filter="target" aria-label="Filter by credential"><option value="">All credentials</option>${sortedTargets.map((t) => html`<option value="${t}"${filters.item === t ? html` selected` : ""}>${spellCardText(t)}</option>`)}</select>` : ""}
      <button type="button" class="btn quiet sm" data-action="audit-clear"${activeFilters ? "" : html` hidden`}>Clear filters</button>
      <span class="audit-export-group" data-region="audit-export">
        <button type="button" class="btn secondary sm" data-action="audit-export-ndjson" data-export-format="ndjson" data-export-href="${auditExportHref(ws, "ndjson", filters)}">Export NDJSON</button>
        <button type="button" class="btn secondary sm" data-action="audit-export-json" data-export-format="json" data-export-href="${auditExportHref(ws, "json", filters)}">Export JSON</button>
        <button type="button" class="btn secondary sm" data-action="audit-export-csv" data-export-format="csv" data-export-href="${auditExportHref(ws, "csv", filters)}">Export CSV</button>
      </span>` : ""}
    ${activeFilters || hasCursor ? html`<a class="btn quiet sm" href="${workspaceHref(ws, "/audit")}" data-region="audit-newest">Back to newest</a>` : ""}
  </div>`
}

function auditPager(ws: string, filters: AuditFilterValues, next: string | null, currentCursor: string | null, prevCursor: string | null, hasCursor: boolean): Html {
  if (!hasCursor && next === null) return html``
  const prevHref = hasCursor
    ? auditPageHref(ws, filters, prevCursor !== null ? { cursor: prevCursor } : {})
    : null
  const nextHref = next !== null
    ? auditPageHref(ws, filters, { cursor: next, ...(currentCursor !== null ? { prev: currentCursor } : {}) })
    : null
  return html`<nav class="audit-pager" aria-label="Activity pages" data-region="audit-pager">
    ${prevHref !== null ? html`<a class="btn secondary sm" href="${prevHref}" data-region="audit-prev" data-cursor="${prevCursor ?? ""}">${icon("chevronLeft")}<span>Previous</span></a>` : ""}
    ${nextHref !== null ? html`<a class="btn secondary sm" href="${nextHref}" data-region="audit-next" data-cursor="${next}" data-prev="${currentCursor ?? ""}"><span>Older events</span>${icon("chevronRight")}</a>` : ""}
  </nav>`
}

export function workspaceAuditPage(shell: WorkspaceShell, data: AuditPageData): PageInput {
  const words: AuditActorContext = { self: data.viewer.member, members: data.names?.members ?? new Map(), devices: data.names?.devices ?? new Map() }
  const ws = shell.identity.workspace.slug
  const item = data.filters?.item ?? data.item ?? null
  const filters: AuditFilterValues = {
    item,
    actor: data.filters?.actor ?? null,
    action: data.filters?.action ?? null,
    outcome: data.filters?.outcome ?? null,
    q: data.filters?.q ?? null,
  }
  const currentCursor = data.currentCursor ?? null
  const prevCursor = data.prevCursor ?? null
  const hasCursor = data.hasCursor === true || currentCursor !== null
  return {
    title: "Activity",
    viewer: null,
    workspace: shell,
    current: "audit",
    boot: { page: "ws-audit", workspace: ws },
    body: html`${pageHead({ title: html`Activity${item !== null ? html` <code>${cardText(item)}</code>` : ""}`, lead: chainLine(data.page) })}
      ${chainHead(data.page)}
      ${verifyBar(data.page)}
      <p class="small muted">Events about a private credential keep only who, when, which credential and the outcome, for every reader.</p>
      ${auditToolbar(data.page.events, words, ws, filters, hasCursor)}
      <p class="small muted" data-region="audit-count" hidden></p>
      <section class="card">${data.page.events.length ? html`<ol class="audit-list" data-region="list">${data.page.events.map((e) => eventRow(e, words, ws))}</ol><div data-region="no-match" hidden>${emptyState("search", "No matching events", "Clear a filter or try another word.")}</div>` : emptyState("list", "Nothing yet", "Events appear here as people and machines act in this workspace.")}</section>
      ${auditPager(ws, filters, data.page.next, currentCursor, prevCursor, hasCursor)}`,
  }
}
