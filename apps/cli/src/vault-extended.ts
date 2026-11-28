// Typed helpers for Wave 2B vault endpoints (/v1/audit, /v1/audit/verify,
// /v1/usage, conditional /v1/pending, and YOLO session mandate draft/poll/revoke),
// delegating directly to @mehen/client whenever the session exposes sdkClient().

import { createHash } from "node:crypto"
import { canonicalJson } from "@mehen/protocol/api"
import { type MandateCaps, type MandateClass, MandateIdSchema, MandateProposalIdSchema } from "@mehen/protocol/mandate-terms"
import {
  type AuditVerifyResponse as ProtocolAuditVerifyResponse,
  type UsageOutcome,
  type UsageSummary,
  UsageSummarySchema,
  YOLO_DURATION_MINUTES,
  YOLO_PRESET_DEFAULTS,
  YOLO_PRESETS,
  type YoloDuration,
  type YoloPreset,
} from "@mehen/protocol/usage"
import { z } from "zod"
import { type AskUrl, type AskVault, askUrl, mandateProposalUrlFor, refusedLinkWarning } from "./ask.ts"
import type { ServerPending } from "./commands/pending.ts"
import { CliError } from "./errors.ts"
import { rethrowSdkError } from "./http-client.ts"
import type { ConditionalResult, VaultApi, VaultRequestOptions } from "./vault-api.ts"
import { VaultApiError } from "./vault-api.ts"

export const AUDIT_GENESIS = "mehen/audit/v1"

export { YOLO_PRESETS, UsageSummarySchema, type UsageSummary, type YoloDuration, type YoloPreset }

// ---- Audit types and helpers ------------------------------------------------

export const AuditEntrySchema = z.object({
  seq: z.number().int().min(1),
  at: z.union([z.number().int(), z.string()]),
  actor: z.string(),
  action: z.string(),
  target: z.string().nullable().default(null),
  detail: z.union([z.string(), z.record(z.string(), z.unknown())]).default("{}"),
  prev: z.string().optional(),
  hash: z.string().optional(),
  outcome: z.string().optional(),
})
export type AuditEntry = z.infer<typeof AuditEntrySchema>

export type AuditQuery = {
  limit?: number
  item?: string
  action?: string
  actor?: string
  outcome?: UsageOutcome
  since?: string
  until?: string
  after?: number
  cursor?: string
  scope?: "self" | "workspace"
}

export type AuditPage = {
  entries: AuditEntry[]
  nextCursor: string | null
  head: { seq: number; hash: string } | null
  genesis: string | null
  verified: boolean | null
  verificationMode: string | null
  etag: string | null
}

export type AuditVerifyResponse = Omit<ProtocolAuditVerifyResponse, "headSeq"> & {
  headSeq: number | null
  genesis?: string | null
}

export type AuditOutcome = "allowed" | "auto" | "pending" | "refused" | "alert"

function parsedDetailObject(detail: string | Record<string, unknown>): Record<string, unknown> {
  if (typeof detail === "object" && detail !== null) return detail
  try {
    const parsed: unknown = JSON.parse(detail)
    return typeof parsed === "object" && parsed !== null && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : {}
  } catch {
    return {}
  }
}

// Classifies an audit row using both action and detail.outcome, properly
// distinguishing relay.echo / tripwire alerts and refused fills.
export function classifyAuditOutcome(action: string, detail: string | Record<string, unknown>): AuditOutcome {
  const obj = parsedDetailObject(detail)
  const rawOutcome = typeof obj.outcome === "string" ? obj.outcome : ""
  if (
    action === "relay.tripwire" ||
    action === "relay.echo" ||
    action === "mandate.trip" ||
    action === "workspace.freeze" ||
    action === "management_guard.leftover" ||
    rawOutcome === "tripwire" ||
    rawOutcome === "echo"
  ) {
    return "alert"
  }
  if (rawOutcome.startsWith("refused") || rawOutcome === "denied" || action.endsWith(".deny") || action.endsWith(".refuse") || action === "relay.refuse" || action === "relay.upstream_error" || action === "approval.deny") {
    return "refused"
  }
  if (rawOutcome === "pending" || rawOutcome === "held" || action === "approval.create" || action === "relay.hold") {
    return "pending"
  }
  if (rawOutcome === "auto" || action === "mandate.use" || action.includes(".auto") || typeof obj.mandate === "string" || typeof obj.rule === "string") {
    return "auto"
  }
  return "allowed"
}

export function auditEntryIsoTime(at: number | string): string {
  if (typeof at === "number") return new Date(at).toISOString()
  const ms = Date.parse(at)
  return Number.isFinite(ms) ? new Date(ms).toISOString() : at
}

export function auditEntryMs(at: number | string): number {
  return typeof at === "number" ? at : Date.parse(at)
}

export function auditRowHash(
  prev: string,
  entry: { seq: number; at: number; actor: string; action: string; target: string | null; detail: string },
): string {
  return createHash("sha256").update(prev).update("\n").update(canonicalJson(entry)).digest("base64url")
}

export type LocalChainVerifyOptions = {
  genesis?: string
  anchor?: { seq: number; hash: string }
  allowGaps?: boolean
}

// Independently verifies audit entries using the exact SHA-256 chain formula
// from apps/vault/src/vault/audit.ts.
export function verifyAuditRowsLocally(rows: readonly AuditEntry[], options: LocalChainVerifyOptions = {}): AuditVerifyResponse {
  const sorted = [...rows].sort((a, b) => a.seq - b.seq)
  const genesis = options.genesis ?? AUDIT_GENESIS
  if (sorted.length === 0) {
    return {
      verified: true,
      checked: 0,
      headSeq: options.anchor?.seq ?? null,
      headHash: options.anchor?.hash ?? null,
      partial: options.anchor !== undefined || options.allowGaps === true,
      genesis,
    }
  }

  let expectedPrev = options.anchor ? options.anchor.hash : genesis
  let expectedSeq = options.anchor ? options.anchor.seq + 1 : 1
  let checked = 0
  let headSeq: number | null = null
  let headHash: string | null = null

  for (let i = 0; i < sorted.length; i++) {
    const row = sorted[i]!
    if (typeof row.prev !== "string" || typeof row.hash !== "string") {
      return {
        verified: false,
        checked,
        headSeq,
        headHash,
        partial: options.allowGaps === true || options.anchor !== undefined,
        genesis,
        firstFailure: { seq: row.seq, reason: "missing prev or hash field" },
      }
    }
    const atMs = auditEntryMs(row.at)
    if (!Number.isFinite(atMs)) {
      return {
        verified: false,
        checked,
        headSeq,
        headHash,
        partial: options.allowGaps === true || options.anchor !== undefined,
        genesis,
        firstFailure: { seq: row.seq, reason: "invalid timestamp" },
      }
    }
    const detail = typeof row.detail === "string" ? row.detail : canonicalJson(row.detail)
    if (!options.allowGaps) {
      if (row.seq !== expectedSeq) {
        return {
          verified: false,
          checked,
          headSeq,
          headHash,
          partial: options.anchor !== undefined,
          genesis,
          firstFailure: { seq: row.seq, reason: `sequence gap: expected seq ${expectedSeq}, got ${row.seq}` },
        }
      }
      if (row.prev !== expectedPrev) {
        return {
          verified: false,
          checked,
          headSeq,
          headHash,
          partial: options.anchor !== undefined,
          genesis,
          firstFailure: { seq: row.seq, reason: "prev hash mismatch" },
        }
      }
    } else if (i > 0 && sorted[i - 1]!.seq + 1 === row.seq && row.prev !== expectedPrev) {
      return {
        verified: false,
        checked,
        headSeq,
        headHash,
        partial: true,
        genesis,
        firstFailure: { seq: row.seq, reason: "adjacent prev hash mismatch" },
      }
    }
    const computed = auditRowHash(row.prev, {
      seq: row.seq,
      at: atMs,
      actor: row.actor,
      action: row.action,
      target: row.target ?? null,
      detail,
    })
    if (computed !== row.hash) {
      return {
        verified: false,
        checked,
        headSeq,
        headHash,
        partial: options.allowGaps === true || options.anchor !== undefined,
        genesis,
        firstFailure: { seq: row.seq, reason: "row hash mismatch (entry tampered)" },
      }
    }
    expectedPrev = row.hash
    expectedSeq = row.seq + 1
    headSeq = row.seq
    headHash = row.hash
    checked++
  }

  return {
    verified: true,
    checked,
    headSeq,
    headHash,
    partial: options.allowGaps === true || options.anchor !== undefined,
    genesis,
  }
}

function buildAuditPath(query: AuditQuery): string {
  const params = new URLSearchParams()
  if (query.limit !== undefined) params.set("limit", String(query.limit))
  if (query.item) params.set("item", query.item)
  if (query.action) params.set("action", query.action)
  if (query.actor) params.set("actor", query.actor)
  if (query.outcome) params.set("outcome", query.outcome)
  if (query.since) params.set("since", query.since)
  if (query.until) params.set("until", query.until)
  if (query.after !== undefined) params.set("after", String(query.after))
  if (query.cursor) params.set("cursor", query.cursor)
  if (query.scope) params.set("scope", query.scope)
  const qs = params.toString()
  return `/v1/audit${qs ? `?${qs}` : ""}`
}

function parseAuditPageBody(raw: unknown, etag: string | null): AuditPage {
  if (typeof raw !== "object" || raw === null) {
    throw new CliError("internal", "The vault returned an invalid audit response.")
  }
  const body = raw as Record<string, unknown>
  const list = Array.isArray(body.events) ? body.events : Array.isArray(body.entries) ? body.entries : []
  const entries: AuditEntry[] = []
  for (const item of list) {
    const parsed = AuditEntrySchema.safeParse(item)
    if (parsed.success) entries.push(parsed.data)
  }
  const nextRaw = body.next ?? body.nextCursor ?? body.before
  const nextCursor = typeof nextRaw === "string" || typeof nextRaw === "number" ? String(nextRaw) : null
  let head: { seq: number; hash: string } | null = null
  if (typeof body.head === "object" && body.head !== null) {
    const h = body.head as Record<string, unknown>
    if (typeof h.seq === "number" && typeof h.hash === "string") head = { seq: h.seq, hash: h.hash }
  }
  const genesis = typeof body.genesis === "string" ? body.genesis : AUDIT_GENESIS
  const verified = typeof body.verified === "boolean" ? body.verified : null
  const verificationMode = typeof body.verificationMode === "string" ? body.verificationMode : null
  return { entries, nextCursor, head, genesis, verified, verificationMode, etag }
}

export async function fetchAudit(
  api: VaultApi,
  query: AuditQuery = {},
  options: VaultRequestOptions = {},
): Promise<ConditionalResult<AuditPage>> {
  if (api.sdkClient) {
    const client = api.sdkClient(options.signal ? { signal: options.signal } : undefined)
    const auditOpts = {
      ...(query.cursor !== undefined ? { cursor: query.cursor } : {}),
      ...(query.after !== undefined ? { after: query.after } : {}),
      ...(query.limit !== undefined ? { limit: query.limit } : {}),
      ...(query.item !== undefined ? { item: query.item } : {}),
      ...(query.actor !== undefined ? { actor: query.actor } : {}),
      ...(query.action !== undefined ? { action: query.action } : {}),
      ...(query.outcome !== undefined ? { outcome: query.outcome } : {}),
      ...(query.since !== undefined ? { since: query.since } : {}),
      ...(query.until !== undefined ? { until: query.until } : {}),
      ...(query.scope !== undefined ? { scope: query.scope } : {}),
    }
    try {
      if (options.ifNoneMatch !== undefined) {
        const res = await client.audit({ ...auditOpts, ifNoneMatch: options.ifNoneMatch })
        if (res.notModified) return { notModified: true, etag: res.etag }
        return {
          notModified: false,
          etag: res.etag,
          data: {
            entries: res.events,
            nextCursor: res.next,
            head: res.head,
            genesis: AUDIT_GENESIS,
            verified: res.verified,
            verificationMode: null,
            etag: res.etag,
          },
        }
      }
      const page = await client.audit(auditOpts)
      const etag = page.etag ?? null
      return {
        notModified: false,
        etag,
        data: {
          entries: page.events,
          nextCursor: page.next,
          head: page.head,
          genesis: AUDIT_GENESIS,
          verified: page.verified,
          verificationMode: null,
          etag,
        },
      }
    } catch (error) {
      rethrowSdkError(error, api.context ?? null)
    }
  }
  const path = buildAuditPath(query)
  if (api.requestConditional) {
    const res = await api.requestConditional<unknown>(path, options)
    if (res.notModified) return res
    return { notModified: false, etag: res.etag, data: parseAuditPageBody(res.data, res.etag) }
  }
  const data = await api.request<unknown>("GET", path, undefined, options)
  return { notModified: false, etag: null, data: parseAuditPageBody(data, null) }
}

export async function verifyAuditRemote(
  api: VaultApi,
  options: { scope?: "self" | "workspace"; signal?: AbortSignal } = {},
): Promise<AuditVerifyResponse> {
  if (api.sdkClient) {
    const client = api.sdkClient(options.signal ? { signal: options.signal } : undefined)
    try {
      const res = await client.auditVerify(options.scope ? { scope: options.scope } : {})
      return { ...res, genesis: AUDIT_GENESIS }
    } catch (error) {
      rethrowSdkError(error, api.context ?? null)
    }
  }
  const qs = options.scope ? `?scope=${encodeURIComponent(options.scope)}` : ""
  const reqOpts = options.signal ? { signal: options.signal } : undefined
  const raw = await api.request<ProtocolAuditVerifyResponse>(
    "POST",
    `/v1/audit/verify${qs}`,
    options.scope ? { scope: options.scope } : {},
    reqOpts,
  )
  return { ...raw, genesis: AUDIT_GENESIS }
}

// ---- Usage helpers ----------------------------------------------------------

export async function fetchUsage(
  api: VaultApi,
  options: { days: 7 | 30 | 90; scope?: "self" | "workspace"; signal?: AbortSignal },
): Promise<UsageSummary> {
  if (api.sdkClient) {
    const client = api.sdkClient(options.signal ? { signal: options.signal } : undefined)
    try {
      return await client.usage({ days: options.days, ...(options.scope ? { scope: options.scope } : {}) })
    } catch (error) {
      rethrowSdkError(error, api.context ?? null)
    }
  }
  const params = new URLSearchParams({ days: String(options.days) })
  if (options.scope) params.set("scope", options.scope)
  const raw = await api.request<unknown>("GET", `/v1/usage?${params.toString()}`, undefined, options.signal ? { signal: options.signal } : undefined)
  const parsed = UsageSummarySchema.safeParse(raw)
  if (!parsed.success) {
    throw new CliError("internal", "The vault returned an invalid usage summary.")
  }
  return parsed.data
}

// ---- Conditional /v1/pending (ETag / 304) -----------------------------------

export async function fetchPendingConditional(
  api: VaultApi,
  options: VaultRequestOptions = {},
): Promise<ConditionalResult<ServerPending>> {
  if (api.sdkClient) {
    const client = api.sdkClient(options.signal ? { signal: options.signal } : undefined)
    try {
      const res = await client.pending(options.ifNoneMatch !== undefined ? { ifNoneMatch: options.ifNoneMatch } : {})
      if (res.notModified) return { notModified: true, etag: res.etag }
      return {
        notModified: false,
        etag: res.etag,
        data: { pending: res.pending, notices: res.notices },
      }
    } catch (error) {
      rethrowSdkError(error, api.context ?? null)
    }
  }
  if (api.requestConditional) {
    return api.requestConditional<ServerPending>("/v1/pending", options)
  }
  const data = await api.request<ServerPending>("GET", "/v1/pending", undefined, options)
  return { notModified: false, etag: null, data }
}

// ---- YOLO session mandate draft / poll / revoke -----------------------------

export const YOLO_DURATION_SECONDS: Readonly<Record<YoloDuration, number>> = {
  "30m": YOLO_DURATION_MINUTES["30m"] * 60,
  "1h": YOLO_DURATION_MINUTES["1h"] * 60,
  "2h": YOLO_DURATION_MINUTES["2h"] * 60,
  "4h": YOLO_DURATION_MINUTES["4h"] * 60,
  "8h": YOLO_DURATION_MINUTES["8h"] * 60,
}

export const YOLO_PRESET_POLICY: Readonly<
  Record<YoloPreset, { classes: readonly MandateClass[]; caps: MandateCaps; maxPerMinute: number; label: string }>
> = {
  "read-only": {
    classes: ["read"],
    caps: { ...YOLO_PRESET_DEFAULTS["read-only"].caps },
    maxPerMinute: YOLO_PRESET_DEFAULTS["read-only"].maxPerMinute,
    label: "Read-only (no writes, sends or deletes)",
  },
  dev: {
    classes: ["read", "change"],
    caps: { ...YOLO_PRESET_DEFAULTS.dev.caps },
    maxPerMinute: YOLO_PRESET_DEFAULTS.dev.maxPerMinute,
    label: "Dev (reads and routine changes, no sends or deletes)",
  },
  ship: {
    classes: ["read", "change", "send"],
    caps: { ...YOLO_PRESET_DEFAULTS.ship.caps },
    maxPerMinute: YOLO_PRESET_DEFAULTS.ship.maxPerMinute,
    label: "Ship (reads, changes and bounded sends, no deletes)",
  },
}

export type YoloDraftInput = {
  sessionId: string
  preset: YoloPreset
  duration: YoloDuration
  items: readonly string[] | "all"
  maxPerMinute: number
  note: string
  reason?: string
}

export type YoloDraftResult = {
  proposalId: string
  url: AskUrl
  expiresAt: string
  warning: string | null
}

const yoloDraftResponseSchema = z.object({
  id: MandateProposalIdSchema,
  url: z.string(),
  expiresAt: z.string(),
})

function validateProposalUrl(vault: AskVault, id: string, rawUrl: unknown): { url: AskUrl; warning: string | null } {
  const given = askUrl(rawUrl, vault)
  const matching = given?.route?.prefix === "sign-mandate" && given.route.id === id ? given : null
  const link = matching ?? mandateProposalUrlFor(vault, id)
  if (!link) {
    throw new CliError("internal", "The vault returned no valid approval link for this YOLO session.", {
      say: "Check the workspace slug and vault URL with `mehen status` before trying again.",
    })
  }
  const vaultUrl = typeof vault === "string" ? vault : vault.vaultUrl
  return { url: link.url, warning: matching ? null : refusedLinkWarning(vaultUrl) }
}

export async function proposeYoloMandate(
  api: VaultApi,
  vault: AskVault,
  input: YoloDraftInput,
): Promise<YoloDraftResult> {
  const payload = {
    preset: input.preset,
    duration: input.duration,
    items: input.items === "all" ? ("all" as const) : [...input.items],
    sessionId: input.sessionId,
    maxPerMinute: input.maxPerMinute,
    note: input.note,
    reason: input.reason ?? input.note,
  }

  let created: { id: string; url: string; expiresAt: string }
  try {
    if (api.sdkClient) {
      const client = api.sdkClient()
      try {
        created = await client.proposeYoloMandate(payload)
      } catch (error) {
        rethrowSdkError(error, api.context ?? null)
      }
    } else {
      const raw = await api.request<unknown>("POST", "/v1/mandates/yolo", payload)
      const parsed = yoloDraftResponseSchema.safeParse(raw)
      if (!parsed.success) {
        throw new CliError("internal", "The vault returned an invalid YOLO mandate draft response.")
      }
      created = parsed.data
    }
  } catch (error) {
    // Fail closed if the vault does not support bounded YOLO session mandates;
    // never downgrade a bounded 30m..8h YOLO session into a 24h standing mandate.
    if (error instanceof VaultApiError && error.status === 404) {
      throw new CliError("not_found", "This vault does not support bounded YOLO session mandates (/v1/mandates/yolo) yet.", {
        say: "Upgrade the vault before running `mehen yolo`; mehen never falls back to a 24-hour standing mandate.",
      })
    }
    throw error
  }

  const { url, warning } = validateProposalUrl(vault, created.id, created.url)
  return {
    proposalId: created.id,
    url,
    expiresAt: created.expiresAt,
    warning,
  }
}

export type YoloPollState =
  | { status: "pending" }
  | { status: "approved"; mandateId: string; expiresAt: string | null }
  | { status: "expired" | "denied" | "rejected"; reason: string }

export async function pollYoloProposal(
  api: VaultApi,
  proposalId: string,
  signal?: AbortSignal,
): Promise<YoloPollState> {
  if (api.sdkClient) {
    const client = api.sdkClient(signal ? { signal } : undefined)
    try {
      const status = await client.mandateProposalStatus(proposalId)
      if (status.state === "open") return { status: "pending" }
      if (status.state === "signed") {
        if (!status.mandate || !MandateIdSchema.safeParse(status.mandate).success) {
          throw new CliError("internal", "The vault approved the YOLO session without returning a valid mandate id.")
        }
        return { status: "approved", mandateId: status.mandate, expiresAt: status.expiresAt }
      }
      return { status: "expired", reason: `YOLO session mandate proposal ${proposalId} expired without being signed.` }
    } catch (error) {
      rethrowSdkError(error, api.context ?? null)
    }
  }
  const reqOpts = signal ? { signal } : undefined
  const raw = await api.request<Record<string, unknown>>("GET", `/v1/mandates/proposals/${encodeURIComponent(proposalId)}`, undefined, reqOpts)
  const state = typeof raw.state === "string" ? raw.state : typeof raw.status === "string" ? raw.status : "pending"
  if (state === "open" || state === "pending") return { status: "pending" }
  if (state === "signed" || state === "approved" || state === "active") {
    const mandateField = raw.mandate
    const id =
      typeof mandateField === "string"
        ? mandateField
        : typeof mandateField === "object" && mandateField !== null && typeof (mandateField as { id?: unknown }).id === "string"
          ? (mandateField as { id: string }).id
          : typeof raw.mandateId === "string"
            ? raw.mandateId
            : null
    if (!id || !MandateIdSchema.safeParse(id).success) {
      throw new CliError("internal", "The vault approved the YOLO session without returning a valid mandate id.")
    }
    const expiresAt =
      typeof mandateField === "object" && mandateField !== null && typeof (mandateField as { expiresAt?: unknown }).expiresAt === "string"
        ? (mandateField as { expiresAt: string }).expiresAt
        : typeof raw.expiresAt === "string"
          ? raw.expiresAt
          : null
    return { status: "approved", mandateId: id, expiresAt }
  }
  if (state === "denied" || state === "rejected") {
    return { status: state, reason: `YOLO session mandate proposal ${proposalId} was ${state}.` }
  }
  return { status: "expired", reason: `YOLO session mandate proposal ${proposalId} expired without being signed.` }
}

export type YoloRevokeResult = { revoked: boolean; method: "revoke" | "pause" | "already-ended" }

export async function revokeYoloMandate(
  api: VaultApi,
  mandateId: string,
  signal?: AbortSignal,
): Promise<YoloRevokeResult> {
  if (!MandateIdSchema.safeParse(mandateId).success) {
    throw new CliError("usage", `Invalid mandate id ${JSON.stringify(mandateId)}.`)
  }
  try {
    if (api.sdkClient) {
      const client = api.sdkClient(signal ? { signal } : undefined)
      try {
        await client.revokeMandate(mandateId)
        return { revoked: true, method: "revoke" }
      } catch (error) {
        rethrowSdkError(error, api.context ?? null)
      }
    }
    const reqOpts = signal ? { signal } : undefined
    await api.request<unknown>("POST", `/v1/mandates/${encodeURIComponent(mandateId)}/revoke`, {}, reqOpts)
    return { revoked: true, method: "revoke" }
  } catch (error) {
    if (error instanceof VaultApiError && (error.status === 404 || error.status === 405)) {
      const reqOpts = signal ? { signal } : undefined
      const view = await api.request<{ state?: string; rev?: number }>("GET", `/v1/mandates/${encodeURIComponent(mandateId)}`, undefined, reqOpts)
      if (view.state === "stopped" || view.state === "expired") {
        return { revoked: true, method: "already-ended" }
      }
      if (view.state === "paused" || view.state === "tripped") {
        return { revoked: true, method: "pause" }
      }
      if (api.sdkClient) {
        const client = api.sdkClient(signal ? { signal } : undefined)
        try {
          await client.pauseMandate(mandateId, view.rev ?? 1)
          return { revoked: true, method: "pause" }
        } catch (pauseErr) {
          rethrowSdkError(pauseErr, api.context ?? null)
        }
      }
      await api.request<unknown>("POST", `/v1/mandates/${encodeURIComponent(mandateId)}/pause`, { rev: view.rev ?? 1 }, reqOpts)
      return { revoked: true, method: "pause" }
    }
    if (error instanceof VaultApiError && error.body.error === "conflict") {
      return { revoked: true, method: "already-ended" }
    }
    throw error
  }
}
