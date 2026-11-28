// Shared query parsing, strong ETag 304 handling, and bounded CSV/NDJSON/JSON
// streaming export helpers for workspace, device, and native-app audit/usage routes.

import {
  AuditExportFormatSchema,
  AuditScopeSchema,
  UsageOutcomeSchema,
  canonicalJson,
  classifyAuditOutcome,
  parseUsageRange,
  type AuditExportFormat,
  type AuditScope,
  type UsageRange,
  type WorkspaceAuditEvent,
  type WorkspaceAuditPage,
} from "@mehen/protocol"
import { sha256Text } from "../directory/session.ts"
import { VaultError, json } from "../http.ts"

// If-None-Match against our tag, tolerating a weak prefix a proxy may add or strip.
export function etagMatches(header: string | null, etag: string): boolean {
  if (header === null) return false
  const bare = (tag: string) => tag.trim().replace(/^W\//, "")
  return header.split(",").some((tag) => tag.trim() === "*" || bare(tag) === bare(etag))
}

export const MAX_AUDIT_EXPORT_ROWS = 10_000
const EXPORT_PAGE_SIZE = 200
const RELATIVE_DURATION = /^([1-9][0-9]{0,3})(m|h|d)$/

const UNIT_MS: Record<string, number> = {
  m: 60_000,
  h: 3_600_000,
  d: 86_400_000,
}

export function parseTimestampParam(raw: string, name: string, now = Date.now()): number {
  const trimmed = raw.trim()
  if (/^[0-9]{1,16}$/.test(trimmed)) {
    const value = Number(trimmed)
    if (Number.isSafeInteger(value) && value >= 0) return value
  }
  const rel = RELATIVE_DURATION.exec(trimmed)
  if (rel) {
    const amount = Number(rel[1])
    const unit = UNIT_MS[rel[2]!]!
    return Math.max(0, now - amount * unit)
  }
  const parsed = Date.parse(trimmed)
  if (!Number.isNaN(parsed) && parsed >= 0) return parsed
  throw new VaultError("bad_request", `Invalid ${name} timestamp: use Unix milliseconds, ISO-8601, or a relative window such as 24h or 7d.`)
}

function parseOptionalInt(raw: string | null, name: string): number | undefined {
  if (raw === null || raw === "") return undefined
  if (!/^[0-9]{1,16}$/.test(raw.trim())) {
    throw new VaultError("bad_request", `Invalid ${name} parameter.`)
  }
  const value = Number(raw.trim())
  if (!Number.isSafeInteger(value)) throw new VaultError("bad_request", `Invalid ${name} parameter.`)
  return value
}

export function parseAuditQueryParams(searchParams: URLSearchParams, allowScope = false, now = Date.now()): Record<string, unknown> {
  const query: Record<string, unknown> = {}
  const cursor = searchParams.get("cursor")
  if (cursor !== null && cursor !== "") query.cursor = cursor
  const before = parseOptionalInt(searchParams.get("before"), "before")
  if (before !== undefined) query.before = before
  const after = parseOptionalInt(searchParams.get("after"), "after")
  if (after !== undefined) query.after = after
  const limit = parseOptionalInt(searchParams.get("limit"), "limit")
  if (limit !== undefined) query.limit = limit
  const item = searchParams.get("item")
  if (item !== null && item !== "") query.item = item
  const actor = searchParams.get("actor")
  if (actor !== null && actor !== "") query.actor = actor
  const action = searchParams.get("action")
  if (action !== null && action !== "") query.action = action
  const outcome = searchParams.get("outcome")
  if (outcome !== null && outcome !== "") {
    const normalized = outcome === "pending" ? "held" : outcome === "refused" ? "denied" : outcome
    const parsed = UsageOutcomeSchema.safeParse(normalized)
    if (!parsed.success) throw new VaultError("bad_request", "Invalid outcome filter: use allowed, denied, held, or error.")
    query.outcome = parsed.data
  }
  const since = searchParams.get("since") ?? searchParams.get("from")
  if (since !== null && since !== "") query.since = parseTimestampParam(since, "since", now)
  const until = searchParams.get("until") ?? searchParams.get("to")
  if (until !== null && until !== "") query.until = parseTimestampParam(until, "until", now)
  const q = searchParams.get("q")
  if (q !== null && q !== "") query.q = q
  if (allowScope) {
    const scope = searchParams.get("scope")
    if (scope !== null && scope !== "") {
      const parsed = AuditScopeSchema.safeParse(scope)
      if (!parsed.success) throw new VaultError("bad_request", "Invalid scope: use self or workspace.")
      query.scope = parsed.data
    }
  }
  return query
}

export function parseUsageQueryParams(searchParams: URLSearchParams, allowScope = false): { range: UsageRange; scope?: AuditScope } {
  const raw = searchParams.get("range") ?? searchParams.get("days")
  const range = parseUsageRange(raw)
  if (range === null) {
    throw new VaultError("bad_request", "Invalid usage range: use days=7, 30, or 90 (or range=7d, 30d, or 90d).")
  }
  if (!allowScope) return { range }
  const rawScope = searchParams.get("scope")
  if (rawScope === null || rawScope === "") return { range }
  const parsed = AuditScopeSchema.safeParse(rawScope)
  if (!parsed.success) throw new VaultError("bad_request", "Invalid scope: use self or workspace.")
  return { range, scope: parsed.data }
}

// Strong quoted ETag derived from the canonical JSON representation.
export async function strongEtag(payload: unknown): Promise<string> {
  return `"${(await sha256Text(canonicalJson(payload))).slice(0, 32)}"`
}

export async function conditionalJson(request: Request, payload: unknown, status = 200): Promise<Response> {
  const etag = await strongEtag(payload)
  if (etagMatches(request.headers.get("if-none-match"), etag)) {
    return new Response(null, {
      status: 304,
      headers: {
        etag,
        "cache-control": "no-store",
      },
    })
  }
  return json(payload, status, { etag })
}

// Neutralizes spreadsheet formula injection (CSV/Excel DDE) by prefixing cells
// that begin with =, +, -, @, tab, or CR (including after leading whitespace)
// with a leading single quote, then applies RFC 4180 quoting.
const FORMULA_PREFIX = /^[\s]*[=+\-@\t\r]/

export function csvEscape(value: string): string {
  const neutralized = FORMULA_PREFIX.test(value) ? `'${value}` : value
  if (/[",\n\r]/.test(neutralized) || neutralized !== value) {
    return `"${neutralized.replaceAll('"', '""')}"`
  }
  return neutralized
}

const CSV_HEADER = "seq,at,actor,action,target,outcome,detail,prev,hash\n"

export function formatAuditCsvRow(event: WorkspaceAuditEvent): string {
  const outcome = classifyAuditOutcome(event.action, event.detail)
  return [
    String(event.seq),
    new Date(event.at).toISOString(),
    event.actor,
    event.action,
    event.target ?? "",
    outcome,
    event.detail,
    event.prev,
    event.hash,
  ]
    .map(csvEscape)
    .join(",") + "\n"
}

export function parseExportFormat(searchParams: URLSearchParams): AuditExportFormat {
  const raw = searchParams.get("format") ?? "ndjson"
  const parsed = AuditExportFormatSchema.safeParse(raw)
  if (!parsed.success) {
    throw new VaultError("bad_request", "Invalid export format: use ndjson, json, or csv.")
  }
  return parsed.data
}

function safeFilenameSlug(slug: string): string {
  return slug.replace(/[^a-zA-Z0-9_-]/g, "_").slice(0, 48) || "workspace"
}

export async function buildAuditExportResponse(
  workspaceSlug: string,
  searchParams: URLSearchParams,
  fetchPage: (query: Record<string, unknown>) => Promise<WorkspaceAuditPage>,
  now = Date.now(),
): Promise<Response> {
  const format = parseExportFormat(searchParams)
  const baseQuery = parseAuditQueryParams(searchParams, false, now)
  const requestedLimit = typeof baseQuery.limit === "number" ? baseQuery.limit : MAX_AUDIT_EXPORT_ROWS
  if (requestedLimit < 1 || requestedLimit > MAX_AUDIT_EXPORT_ROWS) {
    throw new VaultError("bad_request", `Export limit must be between 1 and ${MAX_AUDIT_EXPORT_ROWS}.`)
  }
  delete baseQuery.limit
  delete baseQuery.cursor
  delete baseQuery.before

  const dateStamp = new Date(now).toISOString().slice(0, 10)
  const ext = format === "ndjson" ? "ndjson" : format === "csv" ? "csv" : "json"
  const filename = `mehen-audit-${safeFilenameSlug(workspaceSlug)}-${dateStamp}.${ext}`
  const disposition = `attachment; filename="${filename}"`

  // Fetch the first page upfront so auth/validation errors return proper HTTP status codes.
  const firstLimit = Math.min(EXPORT_PAGE_SIZE, requestedLimit)
  const firstPage = await fetchPage({ ...baseQuery, limit: firstLimit })

  if (format === "json") {
    const events: WorkspaceAuditEvent[] = [...firstPage.events]
    let nextCursor = firstPage.next
    let verified = firstPage.verified
    while (nextCursor !== null && events.length < requestedLimit) {
      const take = Math.min(EXPORT_PAGE_SIZE, requestedLimit - events.length)
      const page = await fetchPage({ ...baseQuery, cursor: nextCursor, limit: take })
      events.push(...page.events)
      verified = verified && page.verified
      nextCursor = page.next
    }
    return json(
      {
        workspace: workspaceSlug,
        exportedAt: new Date(now).toISOString(),
        verified,
        filtered: firstPage.filtered,
        head: firstPage.head,
        count: events.length,
        truncated: nextCursor !== null,
        events,
      },
      200,
      {
        "content-disposition": disposition,
        "cache-control": "no-store",
      },
    )
  }

  const encoder = new TextEncoder()
  const contentType = format === "csv" ? "text/csv; charset=utf-8" : "application/x-ndjson; charset=utf-8"
  let sent = 0
  let current: WorkspaceAuditPage | null = firstPage
  let headerEmitted = false

  const stream = new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (format === "csv" && !headerEmitted) {
        headerEmitted = true
        controller.enqueue(encoder.encode(CSV_HEADER))
      }
      if (current === null) {
        controller.close()
        return
      }
      const page = current
      let chunk = ""
      for (const event of page.events) {
        if (sent >= requestedLimit) break
        chunk += format === "csv" ? formatAuditCsvRow(event) : `${JSON.stringify(event)}\n`
        sent++
      }
      if (chunk.length > 0) controller.enqueue(encoder.encode(chunk))

      if (page.next === null || sent >= requestedLimit) {
        current = null
        controller.close()
        return
      }
      const remaining = requestedLimit - sent
      current = await fetchPage({
        ...baseQuery,
        cursor: page.next,
        limit: Math.min(EXPORT_PAGE_SIZE, remaining),
      })
    },
  })

  return new Response(stream, {
    status: 200,
    headers: {
      "content-type": contentType,
      "content-disposition": disposition,
      "cache-control": "no-store",
    },
  })
}
