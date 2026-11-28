// Workspace freeze, audit projections, usage analytics, and root-key rotation.

import { Slug } from "@mehen/protocol/api"
import { z } from "zod"
import {
  AuditScopeSchema,
  AuditVerifyResponseSchema,
  PrivateEventSchema,
  UsageOutcomeSchema,
  UsageRangeSchema,
  UsageSummarySchema,
  WorkspaceAuditPageSchema,
  base64UrlDecode,
  base64UrlEncode,
  classifyAuditOutcome,
  usageRangeDays,
  type AuditVerifyResponse,
  type MandateCounts,
  type MandateTerms,
  type UsageActorKind,
  type UsageDay,
  type UsageHygieneItem,
  type UsageMandate,
  type UsageRange,
  type UsageSummary,
} from "@mehen/protocol"
import { can, effectiveAccess, type AccessPrincipal, type AccessState } from "../access.ts"
import { accessState, authorise, eligibilityState } from "./workspace-runtime.ts"
import {
  INLINE_AUDIT_VERIFY_MAX_SEQ,
  advanceAuditCheckpoint,
  auditHash,
  auditNamesItem,
  backfillUsageDailyIfNeeded,
  hasFreshAuditCheckpoint,
  utcDayKey,
  verifyAuditChainFull,
  verifyAuditChainStreaming,
  verifyAuditTail,
} from "../audit.ts"
import { VaultError } from "../../http.ts"
import type { AuditRow } from "../audit.ts"
import { type Area, type VaultContext, blob, one, rows } from "../core.ts"
import { auditGenesisOf } from "../managed-platform.ts"
import { fingerprint, secretRef } from "./items.ts"

export const AUDIT_PAGE_SIZE = 50
const DAY_MS = 86_400_000
const IDLE_CREDENTIAL_MS = 30 * DAY_MS

const AUDIT_COLUMNS = "seq, at, actor, action, target, detail, prev, hash"
const AUDIT_JOIN_COLUMNS = "a.seq, a.at, a.actor, a.action, a.target, a.detail, a.prev, a.hash, p.member AS private_owner"

import { workspaceMemberOps } from "./workspace-members.ts"

const AuditBaseQuery = z.strictObject({
  cursor: z.string().regex(/^[1-9][0-9]*$/).refine(value => Number.isSafeInteger(Number(value))).optional(),
  before: z.number().int().positive().max(Number.MAX_SAFE_INTEGER).optional(),
  after: z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER).optional(),
  item: Slug.optional(),
  actor: z.string().min(1).max(128).optional(),
  action: z.string().min(1).max(128).optional(),
  outcome: UsageOutcomeSchema.optional(),
  since: z.number().int().nonnegative().optional(),
  until: z.number().int().nonnegative().optional(),
  q: z.string().min(1).max(120).optional(),
  limit: z.number().int().min(1).max(200).default(AUDIT_PAGE_SIZE),
})

// Cursor and legacy before are exclusive, stable sequence bounds, not offsets.
export const WorkspaceAuditQuery = AuditBaseQuery.refine(
  q => q.cursor === undefined || q.before === undefined,
  "Use one audit cursor.",
)

const DeviceAuditQuery = AuditBaseQuery.extend({
  scope: AuditScopeSchema.default("self"),
}).refine(
  q => q.cursor === undefined || q.before === undefined,
  "Use one audit cursor.",
)

const DeviceAuditVerifyQuery = z.strictObject({
  scope: AuditScopeSchema.default("self"),
})

const UsageQuery = z.strictObject({
  range: UsageRangeSchema.optional(),
  days: z.union([z.literal(7), z.literal(30), z.literal(90)]).optional(),
})

const DeviceUsageQuery = UsageQuery.extend({
  scope: AuditScopeSchema.default("self"),
})

type ParsedAuditQuery = z.infer<typeof WorkspaceAuditQuery>

function auditObject(row: AuditRow): Record<string, unknown> | null {
  try { const detail: unknown = JSON.parse(row.detail); return typeof detail === "object" && detail !== null && !Array.isArray(detail) ? detail as Record<string, unknown> : null } catch { return null }
}

type JoinedAuditRow = AuditRow & { private_owner: string | null }

function stripOwner(row: JoinedAuditRow): AuditRow {
  return { seq: row.seq, at: row.at, actor: row.actor, action: row.action, target: row.target, detail: row.detail, prev: row.prev, hash: row.hash }
}

export const AUDIT_CHECKPOINT_ALARM_KEY = "audit-checkpoint"

function verifyForRead(ctx: VaultContext, head: { seq: number; hash: string } | null, pageRows: AuditRow[]): boolean {
  if (!head) return true
  const genesis = auditGenesisOf(ctx)
  if (head.seq <= INLINE_AUDIT_VERIFY_MAX_SEQ) {
    const res = verifyAuditChainStreaming(ctx.sql, genesis)
    return res.ok && res.head !== null && res.head.seq === head.seq && res.head.hash === head.hash
  }
  if (!hasFreshAuditCheckpoint(ctx.sql, head.seq)) {
    const scheduled = one(ctx.sql.exec<{ due_at: number }>("SELECT due_at FROM schedule WHERE area = 'tenant' AND key = ?", AUDIT_CHECKPOINT_ALARM_KEY))
    if (!scheduled) ctx.schedule("tenant", AUDIT_CHECKPOINT_ALARM_KEY, ctx.now())
    return false
  }
  return verifyAuditTail(ctx.sql, genesis, pageRows)
}

function buildSqlFilter(alias: string, q: ParsedAuditQuery, scanBound: number): { where: string; params: SqlStorageValue[] } {
  const col = (name: string) => (alias ? `${alias}.${name}` : name)
  const clauses: string[] = [`${col("seq")} < ?`]
  const params: SqlStorageValue[] = [scanBound]
  if (q.after !== undefined) {
    clauses.push(`${col("seq")} > ?`)
    params.push(q.after)
  }
  if (q.since !== undefined) {
    clauses.push(`${col("at")} >= ?`)
    params.push(q.since)
  }
  if (q.until !== undefined) {
    clauses.push(`${col("at")} <= ?`)
    params.push(q.until)
  }
  if (q.actor !== undefined) {
    clauses.push(`${col("actor")} = ?`)
    params.push(q.actor)
  }
  if (q.action !== undefined) {
    if (q.action.endsWith("*")) {
      const prefix = q.action.slice(0, -1)
      clauses.push(`${col("action")} >= ? AND ${col("action")} < ?`)
      params.push(prefix, `${prefix}\uffff`)
    } else if (q.action.endsWith(".")) {
      clauses.push(`${col("action")} >= ? AND ${col("action")} < ?`)
      params.push(q.action, `${q.action}\uffff`)
    } else {
      clauses.push(`${col("action")} = ?`)
      params.push(q.action)
    }
  }
  return { where: clauses.join(" AND "), params }
}

function matchesNonSqlFilters(
  row: AuditRow,
  detail: Record<string, unknown> | null,
  q: ParsedAuditQuery,
  matchesItem: (row: AuditRow, detail: Record<string, unknown> | null) => boolean,
): boolean {
  if (!matchesItem(row, detail)) return false
  if (q.outcome !== undefined && classifyAuditOutcome(row.action, detail ?? row.detail) !== q.outcome) return false
  if (q.q !== undefined) {
    const needle = q.q.toLowerCase()
    const haystack = `${row.action} ${row.actor} ${row.target ?? ""} ${row.detail}`.toLowerCase()
    if (!haystack.includes(needle)) return false
  }
  return true
}

function hasPostFilters(q: ParsedAuditQuery): boolean {
  return q.item !== undefined || q.outcome !== undefined || q.q !== undefined
}

function queryElevatedAudit(ctx: VaultContext, state: AccessState, q: ParsedAuditQuery): ReturnType<typeof WorkspaceAuditPageSchema.parse> {
  const head = one(ctx.sql.exec<{ seq: number; hash: string }>("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1")) ?? null
  const bound = q.cursor === undefined ? q.before ?? Number.MAX_SAFE_INTEGER : Number(q.cursor)
  const targetItemIds = q.item === undefined ? null : new Set(state.credentials.filter(c => c.slug === q.item).map(c => c.id))
  const matchesItem = (row: AuditRow, detail: Record<string, unknown> | null): boolean => {
    if (q.item === undefined) return true
    if (auditNamesItem(row, q.item)) return true
    if (targetItemIds === null || targetItemIds.size === 0) return false
    return (row.target !== null && targetItemIds.has(row.target)) || (typeof detail?.item === "string" && targetItemIds.has(detail.item))
  }

  let events: AuditRow[] = []
  let hasMore = false
  if (!hasPostFilters(q)) {
    const filter = buildSqlFilter("", q, bound)
    const fetched = ctx.sql.exec<AuditRow>(
      `SELECT ${AUDIT_COLUMNS} FROM audit WHERE ${filter.where} ORDER BY seq DESC LIMIT ?`,
      ...filter.params,
      q.limit + 1,
    ).toArray()
    hasMore = fetched.length > q.limit
    events = hasMore ? fetched.slice(0, q.limit) : fetched
  } else {
    const chunkSize = Math.min(Math.max(q.limit * 2, 100), 200)
    let scanBound = bound
    const collected: AuditRow[] = []
    while (collected.length <= q.limit) {
      const filter = buildSqlFilter("", q, scanBound)
      const chunk = ctx.sql.exec<AuditRow>(
        `SELECT ${AUDIT_COLUMNS} FROM audit WHERE ${filter.where} ORDER BY seq DESC LIMIT ?`,
        ...filter.params,
        chunkSize,
      ).toArray()
      if (chunk.length === 0) break
      for (const row of chunk) {
        if (matchesNonSqlFilters(row, auditObject(row), q, matchesItem)) {
          collected.push(row)
          if (collected.length > q.limit) break
        }
      }
      if (chunk.length < chunkSize) break
      scanBound = chunk.at(-1)!.seq
    }
    hasMore = collected.length > q.limit
    events = hasMore ? collected.slice(0, q.limit) : collected
  }
  return WorkspaceAuditPageSchema.parse({
    events,
    head: head ? { seq: head.seq, hash: head.hash } : null,
    verified: verifyForRead(ctx, head, events),
    filtered: false,
    next: hasMore ? String(events.at(-1)!.seq) : null,
  })
}

function workspaceAudit(ctx: VaultContext, raw: unknown, invocation: import("./workspace-runtime.ts").WorkspaceInvocationContext) {
  const decision = authorise(ctx, invocation, { type: "audit.read" }, {}, ctx.now())
  if (decision.principal.kind !== "member") throw new VaultError("forbidden", "Only people read audit events.")
  const q = WorkspaceAuditQuery.parse(raw ?? {}), state = eligibilityState(ctx, invocation), now = ctx.now()
  const principal = decision.principal, member = state.members.find(m => m.id === principal.memberId)!
  const elevated = member.standing.effectiveRole === "owner" || member.standing.effectiveRole === "admin"
  if (elevated) return queryElevatedAudit(ctx, state, q)

  const head = one(ctx.sql.exec<{ seq: number; hash: string }>("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1")) ?? null
  const bound = q.cursor === undefined ? q.before ?? Number.MAX_SAFE_INTEGER : Number(q.cursor)
  const targetItemIds = q.item === undefined ? null : new Set(state.credentials.filter(c => c.slug === q.item).map(c => c.id))
  const matchesItem = (row: AuditRow, detail: Record<string, unknown> | null): boolean => {
    if (q.item === undefined) return true
    if (auditNamesItem(row, q.item)) return true
    if (targetItemIds === null || targetItemIds.size === 0) return false
    return (row.target !== null && targetItemIds.has(row.target)) || (typeof detail?.item === "string" && targetItemIds.has(detail.item))
  }

  const ownDevices = new Set(state.devices.filter(d => d.owner.kind === "member" && d.owner.id === member.id).map(d => `device:${d.id}`))
  const ownTeams = new Set(state.teams.filter(t => t.members.includes(member.id)).map(t => t.id))
  const editedProjects = new Set(state.projects.filter(p => ["edit", "manage"].includes(effectiveAccess(state, { kind: "member", id: member.id }, p.id, now).level ?? "")).map(p => p.id))
  const credById = new Map(state.credentials.map(c => [c.id, c]))
  const credBySlug = new Map(state.credentials.flatMap(c => c.slug !== undefined ? [[c.slug, c] as const] : []))
  const projectById = new Map(state.projects.map(p => [p.id, p]))
  const workspaceItemReadable = new Map<string, boolean>()
  const canReadCredential = (credentialId: string): boolean => {
    let allowed = workspaceItemReadable.get(credentialId)
    if (allowed === undefined) {
      allowed = can(state, principal, { type: "item.read" }, { credential: credentialId }, now).allowed
      workspaceItemReadable.set(credentialId, allowed)
    }
    return allowed
  }

  const isReadable = (row: JoinedAuditRow, detail: Record<string, unknown> | null): boolean => {
    const minimal = PrivateEventSchema.safeParse(detail)
    // Private ownership precedes actor/project filters, even after a purge,
    // rehome or the former admin actor's later demotion. Missing index closes.
    if (minimal.success || row.private_owner !== null) {
      return row.private_owner === member.id && (member.standing.effectiveRole !== "guest" || row.actor === `member:${member.id}` || ownDevices.has(row.actor))
    }
    if (!detail) return false
    const detailItem = typeof detail.item === "string" ? detail.item : null
    const credential =
      (row.target !== null ? credById.get(row.target) ?? credBySlug.get(row.target) : undefined) ??
      (detailItem !== null ? credById.get(detailItem) ?? credBySlug.get(detailItem) : undefined)
    if (credential?.home.kind === "member") return credential.home.member === member.id
    if (row.actor === `member:${member.id}` || ownDevices.has(row.actor)) return true
    if (member.standing.effectiveRole === "guest") return false
    const detailProject = typeof detail.project === "string" ? detail.project : null
    const project = (row.target !== null ? projectById.get(row.target) : undefined) ?? (detailProject !== null ? projectById.get(detailProject) : undefined)
    if (project && editedProjects.has(project.id)) return true
    if (credential?.home.kind === "project" && editedProjects.has(credential.home.project)) return true
    if (credential?.home.kind === "workspace" && canReadCredential(credential.id)) return true
    return ownTeams.has(row.target ?? "") || typeof detail.team === "string" && ownTeams.has(detail.team)
  }

  const visibleItem = q.item === undefined || state.credentials.some(c => c.slug === q.item && canReadCredential(c.id))
  const chunkSize = Math.min(Math.max(q.limit * 2, 100), 200)
  const collected: AuditRow[] = []
  let sawHidden = false
  let exhausted = false
  const hasSqlConstraints = q.after !== undefined || q.since !== undefined || q.until !== undefined || q.actor !== undefined || q.action !== undefined

  if (visibleItem && head !== null) {
    let scanBound = bound
    while (collected.length <= q.limit) {
      const filter = buildSqlFilter("a", q, scanBound)
      const chunk = ctx.sql.exec<JoinedAuditRow>(
        `SELECT ${AUDIT_JOIN_COLUMNS} FROM audit a LEFT JOIN audit_private_owners p ON p.seq = a.seq WHERE ${filter.where} ORDER BY a.seq DESC LIMIT ?`,
        ...filter.params,
        chunkSize,
      ).toArray()
      if (chunk.length === 0) { exhausted = true; break }
      for (const row of chunk) {
        const detail = auditObject(row)
        if (!isReadable(row, detail)) {
          sawHidden = true
          continue
        }
        if (matchesNonSqlFilters(row, detail, q, matchesItem)) {
          collected.push(stripOwner(row))
          if (collected.length > q.limit) break
        }
      }
      if (chunk.length < chunkSize) { exhausted = true; break }
      scanBound = chunk.at(-1)!.seq
    }
  }

  let filtered: boolean
  if (head === null) filtered = false
  else if (sawHidden) filtered = true
  else if (visibleItem && !hasSqlConstraints && exhausted && bound > head.seq) filtered = false
  else {
    // Bounded probe independent of q.item so hidden vs absent item queries answer identically,
    // without falsely marking large chains as filtered when zero rows are hidden.
    const otherPrivate = one(ctx.sql.exec<{ seq: number }>("SELECT seq FROM audit_private_owners WHERE member != ? LIMIT 1", member.id))
    if (otherPrivate) {
      filtered = true
    } else {
      const recentProbe = ctx.sql.exec<JoinedAuditRow>(`SELECT ${AUDIT_JOIN_COLUMNS} FROM audit a LEFT JOIN audit_private_owners p ON p.seq = a.seq ORDER BY a.seq DESC LIMIT 100`).toArray()
      if (recentProbe.some(row => !isReadable(row, auditObject(row)))) {
        filtered = true
      } else if (recentProbe.length === 100 && (recentProbe.at(-1)?.seq ?? 0) > 1) {
        const oldestProbe = ctx.sql.exec<JoinedAuditRow>(`SELECT ${AUDIT_JOIN_COLUMNS} FROM audit a LEFT JOIN audit_private_owners p ON p.seq = a.seq ORDER BY a.seq ASC LIMIT 20`).toArray()
        filtered = oldestProbe.some(row => !isReadable(row, auditObject(row)))
      } else {
        filtered = false
      }
    }
  }

  const hasMore = collected.length > q.limit
  const events = hasMore ? collected.slice(0, q.limit) : collected
  return WorkspaceAuditPageSchema.parse({
    events,
    head: null,
    verified: verifyForRead(ctx, head, events),
    filtered,
    next: hasMore ? String(events.at(-1)!.seq) : null,
  })
}

function workspaceAuditVerify(ctx: VaultContext, invocation: import("./workspace-runtime.ts").WorkspaceInvocationContext): AuditVerifyResponse {
  const decision = authorise(ctx, invocation, { type: "audit.read" }, {}, ctx.now())
  if (decision.principal.kind !== "member") throw new VaultError("forbidden", "Only people verify audit chains.")
  const memberId = decision.principal.memberId
  const state = eligibilityState(ctx, invocation)
  const member = state.members.find(m => m.id === memberId)!
  const elevated = member.standing.effectiveRole === "owner" || member.standing.effectiveRole === "admin"
  if (!elevated) {
    throw new VaultError("forbidden", "Only workspace owners and admins can verify the full audit chain.")
  }
  return AuditVerifyResponseSchema.parse(verifyAuditChainFull(ctx.sql, auditGenesisOf(ctx), ctx.now()))
}

function assertDeviceWorkspaceAuditScope(state: AccessState, principal: Extract<AccessPrincipal, { kind: "device" }>): AccessState["devices"][number] {
  if (principal.workload !== undefined) {
    throw new VaultError("forbidden", "Workloads cannot read workspace-wide audit or usage data.")
  }
  const device = state.devices.find(d => d.id === principal.deviceId && d.status === "active")
  if (!device) throw new VaultError("not_found", "No such machine.")
  if (device.scope.auditRead !== true) {
    throw new VaultError("forbidden", "This machine does not hold workspace audit read scope.")
  }
  if (device.owner.kind !== "member") {
    throw new VaultError("forbidden", "Only an owner or admin machine can read workspace-wide audit data.")
  }
  const owner = state.members.find(m => m.id === device.owner.id && m.status === "active")
  if (!owner || (owner.standing.effectiveRole !== "owner" && owner.standing.effectiveRole !== "admin")) {
    throw new VaultError("forbidden", "Only an active owner or admin machine can read workspace-wide audit data.")
  }
  return device
}

function rowWorkloadId(detail: Record<string, unknown> | null): string | null {
  if (!detail) return null
  const by = detail.by
  if (typeof by === "object" && by !== null && !Array.isArray(by)) {
    const wl = (by as Record<string, unknown>).workload
    if (typeof wl === "object" && wl !== null && !Array.isArray(wl) && typeof (wl as Record<string, unknown>).id === "string") {
      return (wl as Record<string, unknown>).id as string
    }
  }
  const actor = detail.actor
  if (typeof actor === "object" && actor !== null && !Array.isArray(actor)) {
    const wl = (actor as Record<string, unknown>).workload
    if (typeof wl === "object" && wl !== null && !Array.isArray(wl) && typeof (wl as Record<string, unknown>).id === "string") {
      return (wl as Record<string, unknown>).id as string
    }
  }
  return null
}

function deviceRowReadable(
  state: AccessState,
  principal: Extract<AccessPrincipal, { kind: "device" }>,
  device: AccessState["devices"][number],
  row: JoinedAuditRow,
  detail: Record<string, unknown> | null,
  now: number,
  credById: Map<string, AccessState["credentials"][number]>,
  credBySlug: Map<string, AccessState["credentials"][number]>,
  canReadCredential: (credentialId: string) => boolean,
): boolean {
  if (row.actor !== `device:${principal.deviceId}`) return false
  if (principal.workload !== undefined && rowWorkloadId(detail) !== principal.workload) return false
  const minimal = PrivateEventSchema.safeParse(detail)
  if (minimal.success || row.private_owner !== null) {
    if (!device.scope.privateCredentials || device.owner.kind !== "member" || row.private_owner !== device.owner.id) return false
    if (minimal.success) return canReadCredential(minimal.data.item)
    return false
  }
  const detailItem = typeof detail?.item === "string" ? detail.item : null
  const credential =
    (row.target !== null ? credById.get(row.target) ?? credBySlug.get(row.target) : undefined) ??
    (detailItem !== null ? credById.get(detailItem) ?? credBySlug.get(detailItem) : undefined)
  if (credential) return canReadCredential(credential.id)
  return true
}

function deviceAudit(
  ctx: VaultContext,
  principal: import("./workspace-runtime.ts").WorkspaceRuntimePrincipal,
  raw: unknown,
  invocation: import("./workspace-runtime.ts").WorkspaceInvocationContext,
) {
  if (principal.kind !== "device") throw new VaultError("forbidden", "Only an enrolled machine can call this operation.")
  authorise(ctx, invocation, { type: "device.read_self" }, { device: principal.deviceId }, ctx.now())
  const q = DeviceAuditQuery.parse(raw ?? {})
  const state = accessState(ctx), now = ctx.now()
  if (q.scope === "workspace") {
    assertDeviceWorkspaceAuditScope(state, principal)
    return queryElevatedAudit(ctx, state, q)
  }
  const device = state.devices.find(d => d.id === principal.deviceId && d.status === "active")
  if (!device) throw new VaultError("not_found", "No such machine.")

  const selfActor = `device:${principal.deviceId}`
  if (q.actor !== undefined && q.actor !== selfActor) {
    return WorkspaceAuditPageSchema.parse({ events: [], head: null, verified: true, filtered: true, next: null })
  }
  const scopedQuery: ParsedAuditQuery = { ...q, actor: selfActor }
  const bound = scopedQuery.cursor === undefined ? scopedQuery.before ?? Number.MAX_SAFE_INTEGER : Number(scopedQuery.cursor)
  const credById = new Map(state.credentials.map(c => [c.id, c]))
  const credBySlug = new Map(state.credentials.flatMap(c => c.slug !== undefined ? [[c.slug, c] as const] : []))
  const readableCache = new Map<string, boolean>()
  const canReadCredential = (credentialId: string): boolean => {
    let allowed = readableCache.get(credentialId)
    if (allowed === undefined) {
      allowed = can(state, principal, { type: "item.read" }, { credential: credentialId }, now).allowed
      readableCache.set(credentialId, allowed)
    }
    return allowed
  }
  const targetItemIds = scopedQuery.item === undefined ? null : new Set(state.credentials.filter(c => c.slug === scopedQuery.item).map(c => c.id))
  const matchesItem = (row: AuditRow, detail: Record<string, unknown> | null): boolean => {
    if (scopedQuery.item === undefined) return true
    if (auditNamesItem(row, scopedQuery.item)) return true
    if (targetItemIds === null || targetItemIds.size === 0) return false
    return (row.target !== null && targetItemIds.has(row.target)) || (typeof detail?.item === "string" && targetItemIds.has(detail.item))
  }

  const visibleItem = scopedQuery.item === undefined || state.credentials.some(c => c.slug === scopedQuery.item && canReadCredential(c.id))
  const chunkSize = Math.min(Math.max(scopedQuery.limit * 2, 100), 200)
  const collected: AuditRow[] = []
  if (visibleItem) {
    let scanBound = bound
    while (collected.length <= scopedQuery.limit) {
      const filter = buildSqlFilter("a", scopedQuery, scanBound)
      const chunk = ctx.sql.exec<JoinedAuditRow>(
        `SELECT ${AUDIT_JOIN_COLUMNS} FROM audit a LEFT JOIN audit_private_owners p ON p.seq = a.seq WHERE ${filter.where} ORDER BY a.seq DESC LIMIT ?`,
        ...filter.params,
        chunkSize,
      ).toArray()
      if (chunk.length === 0) break
      for (const row of chunk) {
        const detail = auditObject(row)
        if (!deviceRowReadable(state, principal, device, row, detail, now, credById, credBySlug, canReadCredential)) continue
        if (matchesNonSqlFilters(row, detail, scopedQuery, matchesItem)) {
          collected.push(stripOwner(row))
          if (collected.length > scopedQuery.limit) break
        }
      }
      if (chunk.length < chunkSize) break
      scanBound = chunk.at(-1)!.seq
    }
  }
  const hasMore = collected.length > scopedQuery.limit
  const events = hasMore ? collected.slice(0, scopedQuery.limit) : collected
  let verified = true
  for (const row of events) {
    const { hash, prev, ...entry } = row
    if (auditHash(prev, entry) !== hash) {
      verified = false
      break
    }
  }
  return WorkspaceAuditPageSchema.parse({
    events,
    head: null,
    verified,
    filtered: true,
    next: hasMore ? String(events.at(-1)!.seq) : null,
  })
}

function deviceAuditVerify(
  ctx: VaultContext,
  principal: import("./workspace-runtime.ts").WorkspaceRuntimePrincipal,
  raw: unknown,
  invocation: import("./workspace-runtime.ts").WorkspaceInvocationContext,
): AuditVerifyResponse {
  if (principal.kind !== "device") throw new VaultError("forbidden", "Only an enrolled machine can call this operation.")
  authorise(ctx, invocation, { type: "device.read_self" }, { device: principal.deviceId }, ctx.now())
  const q = DeviceAuditVerifyQuery.parse(raw ?? {})
  const state = accessState(ctx), now = ctx.now()
  if (q.scope === "workspace") {
    assertDeviceWorkspaceAuditScope(state, principal)
    return AuditVerifyResponseSchema.parse(verifyAuditChainFull(ctx.sql, auditGenesisOf(ctx), now))
  }
  const device = state.devices.find(d => d.id === principal.deviceId && d.status === "active")
  if (!device) throw new VaultError("not_found", "No such machine.")

  const selfActor = `device:${principal.deviceId}`
  const credById = new Map(state.credentials.map(c => [c.id, c]))
  const credBySlug = new Map(state.credentials.flatMap(c => c.slug !== undefined ? [[c.slug, c] as const] : []))
  const readableCache = new Map<string, boolean>()
  const canReadCredential = (credentialId: string): boolean => {
    let allowed = readableCache.get(credentialId)
    if (allowed === undefined) {
      allowed = can(state, principal, { type: "item.read" }, { credential: credentialId }, now).allowed
      readableCache.set(credentialId, allowed)
    }
    return allowed
  }

  let checked = 0
  let cursor = 0
  const batchSize = 500
  for (;;) {
    const batch = ctx.sql.exec<JoinedAuditRow>(
      `SELECT ${AUDIT_JOIN_COLUMNS} FROM audit a LEFT JOIN audit_private_owners p ON p.seq = a.seq WHERE a.actor = ? AND a.seq > ? ORDER BY a.seq ASC LIMIT ?`,
      selfActor,
      cursor,
      batchSize,
    ).toArray()
    if (batch.length === 0) break
    for (const row of batch) {
      cursor = row.seq
      const detail = auditObject(row)
      if (!deviceRowReadable(state, principal, device, row, detail, now, credById, credBySlug, canReadCredential)) continue
      const { hash, prev, private_owner: _owner, ...entry } = row
      if (auditHash(prev, entry) !== hash) {
        return AuditVerifyResponseSchema.parse({
          verified: false,
          checked,
          headSeq: 0,
          headHash: null,
          partial: true,
          firstFailure: { seq: row.seq, reason: "hash_mismatch" },
        })
      }
      checked++
    }
    if (batch.length < batchSize) break
  }
  return AuditVerifyResponseSchema.parse({
    verified: true,
    checked,
    headSeq: 0,
    headHash: null,
    partial: true,
  })
}

function resolveUsageRange(input: z.infer<typeof UsageQuery>): UsageRange {
  if (input.range !== undefined) return input.range
  if (input.days === 90) return "90d"
  if (input.days === 30) return "30d"
  return "7d"
}

function actorKindOf(actor: string): UsageActorKind {
  if (actor.startsWith("device:")) return "device"
  if (actor.startsWith("workload:")) return "workload"
  if (actor.startsWith("member:")) return "member"
  if (actor.startsWith("platform:")) return "platform"
  if (actor.startsWith("enrolment:")) return "enrolment"
  if (actor === "system") return "system"
  return "other"
}

function percentileMs(sorted: number[], p: number): number | null {
  if (sorted.length === 0) return null
  if (p === 0.5 && sorted.length % 2 === 0) {
    const mid = sorted.length / 2
    return Math.round((sorted[mid - 1]! + sorted[mid]!) / 2)
  }
  const index = Math.min(sorted.length - 1, Math.max(0, Math.ceil(sorted.length * p) - 1))
  return Math.round(sorted[index]!)
}

type UsageBucketRow = { day: string; item: string; actor: string; outcome: string; n: number }
type ItemMetaRow = { id: string; slug: string; status: string; review_reason: string | null; last_used_at: number | null; home_kind: string; home_id: string | null }

function buildUsageSummary(
  ctx: VaultContext,
  state: AccessState,
  range: UsageRange,
  now: number,
  viewer:
    | { kind: "elevated"; memberId: string | null }
    | { kind: "member"; memberId: string; guest: boolean; principal: Extract<AccessPrincipal, { kind: "member" }> }
    | { kind: "device-self"; principal: Extract<AccessPrincipal, { kind: "device" }>; device: AccessState["devices"][number] },
): UsageSummary {
  // One-time lazy 90d backfill gated exclusively on tenant_state.usage_daily_backfilled
  // so a post-upgrade append never permanently skips historical audit rows.
  const alreadyBackfilled = one(ctx.sql.exec<{ value: string }>("SELECT value FROM tenant_state WHERE key = 'usage_daily_backfilled'"))
  if (!alreadyBackfilled) {
    ctx.storage.transactionSync(() => {
      backfillUsageDailyIfNeeded(ctx.sql, now)
    })
  }

  const numDays = usageRangeDays(range)
  const todayIndex = Math.floor(now / DAY_MS)
  const dayKeys: string[] = []
  const dayIndexByKey = new Map<string, number>()
  for (let offset = numDays - 1; offset >= 0; offset--) {
    const key = utcDayKey((todayIndex - offset) * DAY_MS)
    dayIndexByKey.set(key, dayKeys.length)
    dayKeys.push(key)
  }
  const fromDay = dayKeys[0]!
  const sinceMs = (todayIndex - (numDays - 1)) * DAY_MS

  // Load item metadata in one query and compute caller-visible item set.
  const allItems = rows(ctx.sql.exec<ItemMetaRow>("SELECT id, slug, status, review_reason, last_used_at, home_kind, home_id FROM items"))
  const itemById = new Map<string, ItemMetaRow>()
  const itemBySlug = new Map<string, ItemMetaRow>()
  for (const item of allItems) {
    itemById.set(item.id, item)
    itemBySlug.set(item.slug, item)
  }

  const visibleItems: ItemMetaRow[] = []
  const visibleItemIds = new Set<string>()
  const visibleItemSlugs = new Set<string>()
  const privateItemKeysOfOthers = new Set<string>()
  for (const item of allItems) {
    let visible = false
    if (viewer.kind === "elevated") {
      visible = item.home_kind !== "member" || (viewer.memberId !== null && item.home_id === viewer.memberId)
    } else if (viewer.kind === "member") {
      visible = can(state, viewer.principal, { type: "item.read" }, { credential: item.id }, now).allowed
    } else {
      visible = can(state, viewer.principal, { type: "item.read" }, { credential: item.id }, now).allowed
    }
    if (visible) {
      visibleItems.push(item)
      visibleItemIds.add(item.id)
      visibleItemSlugs.add(item.slug)
    } else if (item.home_kind === "member") {
      privateItemKeysOfOthers.add(item.id)
      privateItemKeysOfOthers.add(item.slug)
    }
  }

  // Load device and workload metadata for actor labels and lastSeenAt.
  const deviceRows = rows(ctx.sql.exec<{ id: string; name: string; last_seen_at: number | null; owner_kind: string | null; owner_id: string | null }>(
    "SELECT id, name, last_seen_at, owner_kind, owner_id FROM devices",
  ))
  const deviceById = new Map(deviceRows.map(d => [d.id, d]))
  const memberById = new Map(state.members.map(m => [m.id, m]))
  const workloadRows = rows(ctx.sql.exec<{ id: string; label: string; device: string; last_seen_at: number | null }>(
    "SELECT id, label, device, last_seen_at FROM workloads",
  ))
  const workloadById = new Map(workloadRows.map(w => [w.id, w]))

  const ownDeviceIds = viewer.kind === "member"
    ? new Set(state.devices.filter(d => d.owner.kind === "member" && d.owner.id === viewer.memberId).map(d => d.id))
    : viewer.kind === "device-self"
      ? new Set([viewer.principal.deviceId])
      : null
  const ownDeviceActors = ownDeviceIds ? new Set([...ownDeviceIds].map(id => `device:${id}`)) : null

  const usageRows: UsageBucketRow[] = []
  if (viewer.kind === "device-self" && viewer.principal.workload !== undefined) {
    // Workloads are strictly scoped to their own workload id inside audit rows.
    const selfActor = `device:${viewer.principal.deviceId}`
    const wlId = viewer.principal.workload
    const rawRows = rows(ctx.sql.exec<JoinedAuditRow>(
      `SELECT ${AUDIT_JOIN_COLUMNS} FROM audit a LEFT JOIN audit_private_owners p ON p.seq = a.seq WHERE a.actor = ? AND a.at >= ? ORDER BY a.seq ASC`,
      selfActor,
      sinceMs,
    ))
    const credById = new Map(state.credentials.map(c => [c.id, c]))
    const credBySlug = new Map(state.credentials.flatMap(c => c.slug !== undefined ? [[c.slug, c] as const] : []))
    const canReadCred = (id: string) => visibleItemIds.has(id)
    for (const row of rawRows) {
      const detail = auditObject(row)
      if (!deviceRowReadable(state, viewer.principal, viewer.device, row, detail, now, credById, credBySlug, canReadCred)) continue
      const itemKey = row.target && (visibleItemSlugs.has(row.target) || visibleItemIds.has(row.target))
        ? (itemById.get(row.target)?.slug ?? row.target)
        : typeof detail?.slug === "string" && visibleItemSlugs.has(detail.slug)
          ? detail.slug
          : ""
      usageRows.push({
        day: utcDayKey(row.at),
        item: itemKey,
        actor: `workload:${wlId}`,
        outcome: classifyAuditOutcome(row.action, detail ?? row.detail),
        n: 1,
      })
    }
  } else if (viewer.kind === "device-self") {
    const selfActor = `device:${viewer.principal.deviceId}`
    for (const r of rows(ctx.sql.exec<UsageBucketRow>(
      "SELECT day, item, actor, outcome, n FROM usage_daily WHERE actor = ? AND day >= ?",
      selfActor,
      fromDay,
    ))) {
      if (r.item !== "" && !visibleItemSlugs.has(r.item) && !visibleItemIds.has(r.item)) continue
      usageRows.push(r)
    }
    if (viewer.device.scope.privateCredentials && viewer.device.owner.kind === "member") {
      for (const r of rows(ctx.sql.exec<UsageBucketRow>(
        "SELECT day, item, actor, outcome, n FROM usage_daily_private WHERE owner = ? AND actor = ? AND day >= ?",
        viewer.device.owner.id,
        selfActor,
        fromDay,
      ))) {
        if (r.item !== "" && !visibleItemSlugs.has(r.item) && !visibleItemIds.has(r.item)) continue
        usageRows.push(r)
      }
    }
  } else {
    // Workspace account viewer (elevated or member/guest)
    for (const r of rows(ctx.sql.exec<UsageBucketRow>(
      "SELECT day, item, actor, outcome, n FROM usage_daily WHERE day >= ?",
      fromDay,
    ))) {
      if (viewer.kind === "member") {
        const isOwnActor = r.actor === `member:${viewer.memberId}` || (ownDeviceActors?.has(r.actor) ?? false)
        if (viewer.guest) {
          if (!isOwnActor) continue
        } else {
          const itemVisible = r.item !== "" && (visibleItemSlugs.has(r.item) || visibleItemIds.has(r.item))
          if (!isOwnActor && !itemVisible) continue
        }
      }
      if (r.item !== "" && privateItemKeysOfOthers.has(r.item)) continue
      usageRows.push(r)
    }
    const ownerMemberId = viewer.kind === "elevated" ? viewer.memberId : viewer.memberId
    if (ownerMemberId !== null) {
      for (const r of rows(ctx.sql.exec<UsageBucketRow>(
        "SELECT day, item, actor, outcome, n FROM usage_daily_private WHERE owner = ? AND day >= ?",
        ownerMemberId,
        fromDay,
      ))) {
        if (viewer.kind === "member" && viewer.guest) {
          const isOwnActor = r.actor === `member:${viewer.memberId}` || (ownDeviceActors?.has(r.actor) ?? false)
          if (!isOwnActor) continue
        }
        usageRows.push(r)
      }
    }
  }

  // Aggregate daily series, totals, topItems, and topActors.
  const days: UsageDay[] = dayKeys.map(day => ({ day, allowed: 0, denied: 0, held: 0, error: 0 }))
  const totals = { allowed: 0, denied: 0, held: 0, error: 0, total: 0 }
  const itemAgg = new Map<string, { slug: string; name: string; total: number; allowed: number; denied: number; held: number; error: number; lastUsedAt: string | null; days: number[] }>()
  const actorAgg = new Map<string, { actor: string; label: string; kind: UsageActorKind; total: number; denied: number; lastSeenAt: string | null }>()

  for (const row of usageRows) {
    const idx = dayIndexByKey.get(row.day)
    if (idx === undefined) continue
    const bucket = days[idx]!
    const outcome = row.outcome === "denied" || row.outcome === "held" || row.outcome === "error" ? row.outcome : "allowed"
    bucket[outcome] += row.n
    totals[outcome] += row.n
    totals.total += row.n

    if (row.item !== "") {
      const resolved = itemBySlug.get(row.item) ?? itemById.get(row.item)
      const slug = resolved?.slug ?? row.item
      const allowedToList = resolved ? visibleItemIds.has(resolved.id) : viewer.kind === "elevated"
      if (allowedToList) {
        let entry = itemAgg.get(slug)
        if (!entry) {
          entry = {
            slug,
            name: slug,
            total: 0,
            allowed: 0,
            denied: 0,
            held: 0,
            error: 0,
            lastUsedAt: resolved?.last_used_at ? new Date(resolved.last_used_at).toISOString() : null,
            days: new Array<number>(numDays).fill(0),
          }
          itemAgg.set(slug, entry)
        }
        entry.total += row.n
        entry[outcome] += row.n
        entry.days[idx] = (entry.days[idx] ?? 0) + row.n
      }
    }

    let actorEntry = actorAgg.get(row.actor)
    if (!actorEntry) {
      const kind = actorKindOf(row.actor)
      let label = row.actor
      let lastSeenAt: string | null = null
      if (kind === "device") {
        const id = row.actor.slice("device:".length)
        const d = deviceById.get(id)
        if (d) {
          label = d.name
          lastSeenAt = d.last_seen_at !== null ? new Date(d.last_seen_at).toISOString() : null
        }
      } else if (kind === "workload") {
        const id = row.actor.slice("workload:".length)
        const w = workloadById.get(id)
        if (w) {
          label = w.label
          lastSeenAt = w.last_seen_at !== null ? new Date(w.last_seen_at).toISOString() : null
        }
      } else if (kind === "member") {
        const id = row.actor.slice("member:".length)
        const m = memberById.get(id)
        if (m) label = m.name
      } else if (kind === "system") {
        label = "System"
      }
      actorEntry = { actor: row.actor, label, kind, total: 0, denied: 0, lastSeenAt }
      actorAgg.set(row.actor, actorEntry)
    }
    actorEntry.total += row.n
    if (outcome === "denied") actorEntry.denied += row.n
  }

  const topItems = [...itemAgg.values()]
    .sort((a, b) => b.total - a.total || (a.slug < b.slug ? -1 : a.slug > b.slug ? 1 : 0))
    .slice(0, 10)
  const topActors = [...actorAgg.values()]
    .sort((a, b) => b.total - a.total || (a.actor < b.actor ? -1 : a.actor > b.actor ? 1 : 0))
    .slice(0, 10)

  // Approvals SLA & breakdown
  const approvalRows = rows(ctx.sql.exec<{ device: string; workload: string | null; item: string; status: string; created_at: number; expires_at: number; decided_at: number | null }>(
    "SELECT device, workload, item, status, created_at, expires_at, decided_at FROM approvals WHERE created_at >= ? OR (status = 'pending' AND expires_at > ?)",
    sinceMs,
    now,
  ))
  let approved = 0, denied = 0, expired = 0, pending = 0
  const latencies: number[] = []
  for (const row of approvalRows) {
    if (privateItemKeysOfOthers.has(row.item)) continue
    if (viewer.kind === "device-self") {
      if (row.device !== viewer.principal.deviceId) continue
      if (viewer.principal.workload !== undefined && row.workload !== viewer.principal.workload) continue
    } else if (viewer.kind === "member") {
      const ownDev = ownDeviceIds?.has(row.device) ?? false
      if (viewer.guest && !ownDev) continue
      if (!viewer.guest && !ownDev && !visibleItemSlugs.has(row.item) && !visibleItemIds.has(row.item)) continue
    }
    if (row.status === "pending") {
      if (row.expires_at > now) pending++
      else if (row.created_at >= sinceMs) expired++
    } else if (row.created_at >= sinceMs) {
      if (row.status === "approved") approved++
      else if (row.status === "denied") denied++
      if (row.decided_at !== null && row.decided_at >= row.created_at) {
        latencies.push(row.decided_at - row.created_at)
      }
    }
  }
  latencies.sort((a, b) => a - b)

  // Live mandates capacity breakdown
  const mandates: UsageMandate[] = []
  const canReadMandates = !(viewer.kind === "device-self" && viewer.principal.workload !== undefined)
  if (canReadMandates) {
    const mandateRows = rows(ctx.sql.exec<{ id: string; device: string; terms: string; state: string; rev: number; expires_at: number }>(
      "SELECT id, device, terms, state, rev, expires_at FROM mandates WHERE state IN ('active', 'paused', 'tripped') AND expires_at > ? ORDER BY created_at DESC LIMIT 50",
      now,
    ))
    const countMap = new Map<string, MandateCounts>()
    if (mandateRows.length > 0) {
      for (const c of rows(ctx.sql.exec<{ mandate_id: string; cls: string; n: number }>("SELECT mandate_id, cls, n FROM mandate_counts WHERE day = ?", todayIndex))) {
        let entry = countMap.get(c.mandate_id)
        if (!entry) {
          entry = { read: 0, change: 0, send: 0, delete: 0 }
          countMap.set(c.mandate_id, entry)
        }
        if (c.cls === "read" || c.cls === "change" || c.cls === "send" || c.cls === "delete") {
          entry[c.cls] = c.n
        }
      }
    }
    for (const row of mandateRows) {
      if (viewer.kind === "device-self" && row.device !== viewer.principal.deviceId) continue
      if (viewer.kind === "member" && !(ownDeviceIds?.has(row.device) ?? false)) continue
      const terms = JSON.parse(row.terms) as MandateTerms
      const counts: Record<string, number> = countMap.get(row.id) ?? { read: 0, change: 0, send: 0, delete: 0 }
      mandates.push({
        id: row.id,
        name: terms.note || deviceById.get(row.device)?.name || row.device,
        rev: row.rev,
        ...(terms.preset !== undefined ? { preset: terms.preset } : {}),
        expiresAt: new Date(row.expires_at).toISOString(),
        paused: row.state === "paused" || row.state === "tripped",
        counts,
        caps: { ...terms.caps },
        ...(terms.maxPerMinute !== undefined ? { maxPerMinute: terms.maxPerMinute } : {}),
      })
    }
  }

  // Runs telemetry
  const runRows = rows(ctx.sql.exec<{ id: string; device: string; workload: string | null; leased_vars: string; created_at: number; expires_at: number; ended_at: number | null }>(
    "SELECT id, device, workload, leased_vars, created_at, expires_at, ended_at FROM runs WHERE created_at >= ? OR (ended_at IS NULL AND expires_at > ?)",
    sinceMs,
    now,
  ))
  let activeRuns = 0, recentRuns = 0, leasedCount = 0
  const matchedRunIds = new Set<string>()
  for (const row of runRows) {
    if (viewer.kind === "device-self") {
      if (row.device !== viewer.principal.deviceId) continue
      if (viewer.principal.workload !== undefined && row.workload !== viewer.principal.workload) continue
    } else if (viewer.kind === "member") {
      if (!(ownDeviceIds?.has(row.device) ?? false)) continue
    }
    matchedRunIds.add(row.id)
    if (row.ended_at === null && row.expires_at > now) activeRuns++
    if (row.created_at >= sinceMs) recentRuns++
    try {
      const parsed: unknown = JSON.parse(row.leased_vars)
      if (Array.isArray(parsed)) leasedCount += parsed.length
    } catch {
      // Ignore malformed legacy rows
    }
  }
  let placeholderCount = 0
  if (matchedRunIds.size > 0) {
    for (const p of rows(ctx.sql.exec<{ run: string; n: number }>("SELECT run, COUNT(*) AS n FROM run_placeholders GROUP BY run"))) {
      if (matchedRunIds.has(p.run)) placeholderCount += p.n
    }
  }
  const totalDelivered = placeholderCount + leasedCount
  const placeholderRatio = totalDelivered > 0
    ? Number((placeholderCount / totalDelivered).toFixed(4))
    : (recentRuns > 0 || activeRuns > 0 ? 1 : 0)

  // Credential hygiene (visible credentials ONLY)
  let idleCount = 0, neverUsedCount = 0, reviewCount = 0
  const hygieneItems: UsageHygieneItem[] = []
  for (const item of visibleItems) {
    const lastUsedIso = item.last_used_at !== null ? new Date(item.last_used_at).toISOString() : null
    if (item.review_reason !== null || item.status === "needs_reauth" || item.status === "refresh_retrying") {
      reviewCount++
      hygieneItems.push({ slug: item.slug, name: item.slug, reason: "review", lastUsedAt: lastUsedIso, status: item.status })
    } else if (item.last_used_at === null) {
      neverUsedCount++
      hygieneItems.push({ slug: item.slug, name: item.slug, reason: "never-used", lastUsedAt: null, status: item.status })
    } else if (now - item.last_used_at >= IDLE_CREDENTIAL_MS) {
      idleCount++
      hygieneItems.push({ slug: item.slug, name: item.slug, reason: "idle", lastUsedAt: lastUsedIso, status: item.status })
    }
  }
  const reasonRank: Record<UsageHygieneItem["reason"], number> = { review: 0, idle: 1, "never-used": 2 }
  hygieneItems.sort((a, b) => reasonRank[a.reason] - reasonRank[b.reason] || (a.slug < b.slug ? -1 : a.slug > b.slug ? 1 : 0))

  return UsageSummarySchema.parse({
    range,
    generatedAt: new Date(now).toISOString(),
    totals,
    days,
    topItems,
    topActors,
    approvals: {
      approved,
      denied,
      expired,
      pending,
      medianMs: percentileMs(latencies, 0.5),
      p95Ms: percentileMs(latencies, 0.95),
    },
    mandates,
    runs: {
      active: activeRuns,
      recent: recentRuns,
      placeholderRatio,
    },
    hygiene: {
      idleCount,
      neverUsedCount,
      reviewCount,
      items: hygieneItems.slice(0, 50),
    },
  })
}

function workspaceUsageSummary(ctx: VaultContext, raw: unknown, invocation: import("./workspace-runtime.ts").WorkspaceInvocationContext): UsageSummary {
  const decision = authorise(ctx, invocation, { type: "audit.read" }, {}, ctx.now())
  if (decision.principal.kind !== "member") throw new VaultError("forbidden", "Only people read workspace usage.")
  const input = UsageQuery.parse(raw ?? {})
  const range = resolveUsageRange(input)
  const state = eligibilityState(ctx, invocation), now = ctx.now()
  const principal = decision.principal
  const member = state.members.find(m => m.id === principal.memberId)!
  const elevated = member.standing.effectiveRole === "owner" || member.standing.effectiveRole === "admin"
  if (elevated) {
    return buildUsageSummary(ctx, state, range, now, { kind: "elevated", memberId: member.id })
  }
  return buildUsageSummary(ctx, state, range, now, {
    kind: "member",
    memberId: member.id,
    guest: member.standing.effectiveRole === "guest",
    principal,
  })
}

function deviceUsageSummary(
  ctx: VaultContext,
  principal: import("./workspace-runtime.ts").WorkspaceRuntimePrincipal,
  raw: unknown,
  invocation: import("./workspace-runtime.ts").WorkspaceInvocationContext,
): UsageSummary {
  if (principal.kind !== "device") throw new VaultError("forbidden", "Only an enrolled machine can call this operation.")
  authorise(ctx, invocation, { type: "device.read_self" }, { device: principal.deviceId }, ctx.now())
  const input = DeviceUsageQuery.parse(raw ?? {})
  const range = resolveUsageRange(input)
  const state = accessState(ctx), now = ctx.now()
  if (input.scope === "workspace") {
    const device = assertDeviceWorkspaceAuditScope(state, principal)
    const ownerMemberId = device.scope.privateCredentials && device.owner.kind === "member" ? device.owner.id : null
    return buildUsageSummary(ctx, state, range, now, { kind: "elevated", memberId: ownerMemberId })
  }
  const device = state.devices.find(d => d.id === principal.deviceId && d.status === "active")
  if (!device) throw new VaultError("not_found", "No such machine.")
  return buildUsageSummary(ctx, state, range, now, { kind: "device-self", principal, device })
}

// A managed workspace's audit as its platform reads it: newest first,
// indexed backward scan, verified from the platform's own first link.
export function platformAuditPage(ctx: VaultContext, query: { cursor?: string | undefined; limit?: number | undefined }) {
  const limit = query.limit ?? AUDIT_PAGE_SIZE
  const bound = query.cursor === undefined ? Number.MAX_SAFE_INTEGER : Number(query.cursor)
  const head = one(ctx.sql.exec<{ seq: number; hash: string }>("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1")) ?? null
  const fetched = ctx.sql.exec<AuditRow>(`SELECT ${AUDIT_COLUMNS} FROM audit WHERE seq < ? ORDER BY seq DESC LIMIT ?`, bound, limit + 1).toArray()
  const hasMore = fetched.length > limit
  const events = hasMore ? fetched.slice(0, limit) : fetched
  return WorkspaceAuditPageSchema.parse({
    events,
    head: head ? { seq: head.seq, hash: head.hash } : null,
    verified: verifyForRead(ctx, head, events),
    filtered: false,
    next: hasMore ? String(events.at(-1)!.seq) : null,
  })
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false
  let diff = 0
  for (let i = 0; i < a.byteLength; i++) diff |= a[i]! ^ b[i]!
  return diff === 0
}

async function rewrapAndVerify(
  ctx: VaultContext,
  ref: { type: string; id: string },
  sealed: { rootVersion: number; wrappedDek: Uint8Array<ArrayBuffer>; ciphertext: Uint8Array<ArrayBuffer> },
  onPlaintext?: (plain: Uint8Array<ArrayBuffer>) => Promise<void>,
) {
  const plain = await ctx.openField(ref, sealed)
  let roundTrip: Uint8Array<ArrayBuffer> | null = null
  try {
    const fresh = await ctx.sealField(ref, plain)
    roundTrip = await ctx.openField(ref, fresh)
    if (!bytesEqual(plain, roundTrip)) throw new VaultError("internal", "Root key rotation round-trip verification failed.")
    if (onPlaintext) await onPlaintext(plain)
    return fresh
  } finally {
    plain.fill(0)
    roundTrip?.fill(0)
  }
}

type StoredVerifier = { root: number; dek: string; ct: string }

function isStoredVerifier(value: unknown): value is StoredVerifier {
  if (typeof value !== "object" || value === null) return false
  const v = value as Record<string, unknown>
  return typeof v.root === "number" && Number.isInteger(v.root) && v.root >= 1 && typeof v.dek === "string" && typeof v.ct === "string"
}

const RotateRootKeyInput = z.strictObject({ verifyOnly: z.boolean().optional() }).optional()

async function openAndZero(
  ctx: VaultContext,
  ref: { type: string; id: string },
  sealed: { rootVersion: number; wrappedDek: Uint8Array<ArrayBuffer>; ciphertext: Uint8Array<ArrayBuffer> },
): Promise<void> {
  const plain = await ctx.openField(ref, sealed)
  plain.fill(0)
}

async function verifyWorkspaceRootKey(ctx: VaultContext): Promise<{
  rootVersion: number
  rewrapped: { itemSecrets: number; itemSecretHistory: number; adoptionSecrets: number; oauthVerifiers: number }
  verified: true
}> {
  const targetVersion = ctx.rootVersion
  const itemSecretRows = rows(
    ctx.sql.exec<{ item: string; name: string; root_version: number; wrapped_dek: ArrayBuffer; ciphertext: ArrayBuffer; fp_version: number | null }>(
      "SELECT item, name, root_version, wrapped_dek, ciphertext, fp_version FROM item_secrets",
    ),
  )
  for (const row of itemSecretRows) {
    if (row.root_version !== targetVersion || row.fp_version !== targetVersion) {
      throw new VaultError("conflict", `Secret ${row.item}/${row.name} is not wrapped under root key version ${targetVersion}.`)
    }
    await openAndZero(ctx, secretRef({ id: row.item }, row.name), {
      rootVersion: row.root_version,
      wrappedDek: blob(row.wrapped_dek),
      ciphertext: blob(row.ciphertext),
    })
  }
  const historyRows = rows(
    ctx.sql.exec<{ item: string; name: string; root_version: number; wrapped_dek: ArrayBuffer; ciphertext: ArrayBuffer; fp_version: number | null }>(
      "SELECT item, name, root_version, wrapped_dek, ciphertext, fp_version FROM item_secret_history",
    ),
  )
  for (const row of historyRows) {
    if (row.root_version !== targetVersion || row.fp_version !== targetVersion) {
      throw new VaultError("conflict", `Secret history ${row.item}/${row.name} is not wrapped under root key version ${targetVersion}.`)
    }
    await openAndZero(ctx, secretRef({ id: row.item }, row.name), {
      rootVersion: row.root_version,
      wrappedDek: blob(row.wrapped_dek),
      ciphertext: blob(row.ciphertext),
    })
  }
  const adoptionRows = rows(
    ctx.sql.exec<{ adoption: string; ref: string; field: string; root_version: number; wrapped_dek: ArrayBuffer; ciphertext: ArrayBuffer; fp_version: number }>(
      "SELECT adoption, ref, field, root_version, wrapped_dek, ciphertext, fp_version FROM adoption_secrets",
    ),
  )
  for (const row of adoptionRows) {
    if (row.root_version !== targetVersion || row.fp_version !== targetVersion) {
      throw new VaultError("conflict", `Adoption secret ${row.adoption}/${row.ref}/${row.field} is not wrapped under root key version ${targetVersion}.`)
    }
    await openAndZero(ctx, { type: "adoption-secret", id: `${row.adoption}/${row.ref}/${row.field}` }, {
      rootVersion: row.root_version,
      wrappedDek: blob(row.wrapped_dek),
      ciphertext: blob(row.ciphertext),
    })
  }
  const oauthRows = rows(
    ctx.sql.exec<{ id: string; payload: string }>(
      "SELECT id, payload FROM workspace_credential_requests WHERE status = 'open' AND payload LIKE '%\"verifier\"%'",
    ),
  )
  for (const row of oauthRows) {
    let parsed: Record<string, unknown>
    try {
      const value: unknown = JSON.parse(row.payload)
      if (typeof value !== "object" || value === null || Array.isArray(value)) continue
      parsed = value as Record<string, unknown>
    } catch {
      continue
    }
    for (const branch of ["started", "platformStarted"] as const) {
      const holder = parsed[branch]
      if (typeof holder !== "object" || holder === null || Array.isArray(holder)) continue
      const verifier = (holder as Record<string, unknown>).verifier
      if (!isStoredVerifier(verifier)) continue
      if (verifier.root !== targetVersion) {
        throw new VaultError("conflict", `OAuth verifier ${row.id} is not wrapped under root key version ${targetVersion}.`)
      }
      await openAndZero(ctx, { type: "workspace-oauth-verifier", id: row.id }, {
        rootVersion: verifier.root,
        wrappedDek: base64UrlDecode(verifier.dek),
        ciphertext: base64UrlDecode(verifier.ct),
      })
    }
  }
  return {
    rootVersion: targetVersion,
    rewrapped: { itemSecrets: 0, itemSecretHistory: 0, adoptionSecrets: 0, oauthVerifiers: 0 },
    verified: true,
  }
}

// Re-wraps every root-key-encrypted ciphertext in this workspace object under
// the current (highest) root key version in env.ROOT_KEYS, verifying round-trip
// decryption of every re-wrapped record before committing transactionally.
// With verifyOnly: true, performs a read-only decryption check under the active
// keyring with zero writes or audit entries.
export async function rotateWorkspaceRootKey(ctx: VaultContext, raw?: unknown): Promise<{
  rootVersion: number
  rewrapped: { itemSecrets: number; itemSecretHistory: number; adoptionSecrets: number; oauthVerifiers: number }
  verified: true
}> {
  const options = RotateRootKeyInput.parse(raw)
  if (options?.verifyOnly) return verifyWorkspaceRootKey(ctx)
  const targetVersion = ctx.rootVersion
  const decoder = new TextDecoder()

  const itemSecretRows = rows(
    ctx.sql.exec<{ item: string; name: string; root_version: number; wrapped_dek: ArrayBuffer; ciphertext: ArrayBuffer; fp_version: number | null }>(
      "SELECT item, name, root_version, wrapped_dek, ciphertext, fp_version FROM item_secrets WHERE root_version != ? OR fp_version IS NULL OR fp_version != ?",
      targetVersion,
      targetVersion,
    ),
  )
  const nextItemSecrets: { item: string; name: string; rootVersion: number; wrappedDek: Uint8Array<ArrayBuffer>; ciphertext: Uint8Array<ArrayBuffer>; fingerprint: string }[] = []
  for (const row of itemSecretRows) {
    let fp = ""
    const fresh = await rewrapAndVerify(
      ctx,
      secretRef({ id: row.item }, row.name),
      { rootVersion: row.root_version, wrappedDek: blob(row.wrapped_dek), ciphertext: blob(row.ciphertext) },
      async (plain) => { fp = await fingerprint(ctx, row.item, decoder.decode(plain), targetVersion) },
    )
    nextItemSecrets.push({ item: row.item, name: row.name, rootVersion: fresh.rootVersion, wrappedDek: fresh.wrappedDek, ciphertext: fresh.ciphertext, fingerprint: fp })
  }

  const historyRows = rows(
    ctx.sql.exec<{ item: string; name: string; root_version: number; wrapped_dek: ArrayBuffer; ciphertext: ArrayBuffer; fp_version: number | null }>(
      "SELECT item, name, root_version, wrapped_dek, ciphertext, fp_version FROM item_secret_history WHERE root_version != ? OR fp_version IS NULL OR fp_version != ?",
      targetVersion,
      targetVersion,
    ),
  )
  const nextHistory: { item: string; name: string; rootVersion: number; wrappedDek: Uint8Array<ArrayBuffer>; ciphertext: Uint8Array<ArrayBuffer>; fingerprint: string }[] = []
  for (const row of historyRows) {
    let fp = ""
    const fresh = await rewrapAndVerify(
      ctx,
      secretRef({ id: row.item }, row.name),
      { rootVersion: row.root_version, wrappedDek: blob(row.wrapped_dek), ciphertext: blob(row.ciphertext) },
      async (plain) => { fp = await fingerprint(ctx, row.item, decoder.decode(plain), targetVersion) },
    )
    nextHistory.push({ item: row.item, name: row.name, rootVersion: fresh.rootVersion, wrappedDek: fresh.wrappedDek, ciphertext: fresh.ciphertext, fingerprint: fp })
  }

  const adoptionRows = rows(
    ctx.sql.exec<{ adoption: string; ref: string; field: string; root_version: number; wrapped_dek: ArrayBuffer; ciphertext: ArrayBuffer; fp_version: number; item_id: string | null }>(
      "SELECT s.adoption, s.ref, s.field, s.root_version, s.wrapped_dek, s.ciphertext, s.fp_version, i.item_id FROM adoption_secrets s LEFT JOIN adoption_items i ON i.adoption = s.adoption AND i.ref = s.ref WHERE s.root_version != ? OR s.fp_version != ?",
      targetVersion,
      targetVersion,
    ),
  )
  const nextAdoptions: { adoption: string; ref: string; field: string; rootVersion: number; wrappedDek: Uint8Array<ArrayBuffer>; ciphertext: Uint8Array<ArrayBuffer>; fingerprint: string | null }[] = []
  for (const row of adoptionRows) {
    let fp: string | null = null
    const fresh = await rewrapAndVerify(
      ctx,
      { type: "adoption-secret", id: `${row.adoption}/${row.ref}/${row.field}` },
      { rootVersion: row.root_version, wrappedDek: blob(row.wrapped_dek), ciphertext: blob(row.ciphertext) },
      row.item_id ? async (plain) => { fp = await fingerprint(ctx, row.item_id!, decoder.decode(plain), targetVersion) } : undefined,
    )
    nextAdoptions.push({ adoption: row.adoption, ref: row.ref, field: row.field, rootVersion: fresh.rootVersion, wrappedDek: fresh.wrappedDek, ciphertext: fresh.ciphertext, fingerprint: fp })
  }

  const oauthRows = rows(
    ctx.sql.exec<{ id: string; payload: string }>(
      "SELECT id, payload FROM workspace_credential_requests WHERE status = 'open' AND payload LIKE '%\"verifier\"%'",
    ),
  )
  const nextOauth: { id: string; payload: string }[] = []
  let oauthVerifiers = 0
  for (const row of oauthRows) {
    let parsed: Record<string, unknown>
    try {
      const value: unknown = JSON.parse(row.payload)
      if (typeof value !== "object" || value === null || Array.isArray(value)) continue
      parsed = value as Record<string, unknown>
    } catch {
      continue
    }
    let changed = false
    for (const branch of ["started", "platformStarted"] as const) {
      const holder = parsed[branch]
      if (typeof holder !== "object" || holder === null || Array.isArray(holder)) continue
      const verifier = (holder as Record<string, unknown>).verifier
      if (!isStoredVerifier(verifier) || verifier.root === targetVersion) continue
      const fresh = await rewrapAndVerify(
        ctx,
        { type: "workspace-oauth-verifier", id: row.id },
        { rootVersion: verifier.root, wrappedDek: base64UrlDecode(verifier.dek), ciphertext: base64UrlDecode(verifier.ct) },
      )
      ;(holder as Record<string, unknown>).verifier = {
        root: fresh.rootVersion,
        dek: base64UrlEncode(fresh.wrappedDek),
        ct: base64UrlEncode(fresh.ciphertext),
      }
      changed = true
      oauthVerifiers++
    }
    if (changed) nextOauth.push({ id: row.id, payload: JSON.stringify(parsed) })
  }

  const rewrapped = {
    itemSecrets: nextItemSecrets.length,
    itemSecretHistory: nextHistory.length,
    adoptionSecrets: nextAdoptions.length,
    oauthVerifiers,
  }

  const totalRewrapped =
    rewrapped.itemSecrets + rewrapped.itemSecretHistory + rewrapped.adoptionSecrets + rewrapped.oauthVerifiers

  if (totalRewrapped > 0) {
    ctx.storage.transactionSync(() => {
      for (const s of nextItemSecrets) {
        ctx.sql.exec(
          "UPDATE item_secrets SET root_version = ?, wrapped_dek = ?, ciphertext = ?, fingerprint = ?, fp_version = ? WHERE item = ? AND name = ?",
          s.rootVersion,
          s.wrappedDek,
          s.ciphertext,
          s.fingerprint,
          targetVersion,
          s.item,
          s.name,
        )
      }
      for (const h of nextHistory) {
        ctx.sql.exec(
          "UPDATE item_secret_history SET root_version = ?, wrapped_dek = ?, ciphertext = ?, fingerprint = ?, fp_version = ? WHERE item = ? AND name = ?",
          h.rootVersion,
          h.wrappedDek,
          h.ciphertext,
          h.fingerprint,
          targetVersion,
          h.item,
          h.name,
        )
      }
      for (const a of nextAdoptions) {
        if (a.fingerprint !== null) {
          ctx.sql.exec(
            "UPDATE adoption_secrets SET root_version = ?, wrapped_dek = ?, ciphertext = ?, fingerprint = ?, fp_version = ? WHERE adoption = ? AND ref = ? AND field = ?",
            a.rootVersion,
            a.wrappedDek,
            a.ciphertext,
            a.fingerprint,
            targetVersion,
            a.adoption,
            a.ref,
            a.field,
          )
        } else {
          ctx.sql.exec(
            "UPDATE adoption_secrets SET root_version = ?, wrapped_dek = ?, ciphertext = ?, fp_version = ? WHERE adoption = ? AND ref = ? AND field = ?",
            a.rootVersion,
            a.wrappedDek,
            a.ciphertext,
            targetVersion,
            a.adoption,
            a.ref,
            a.field,
          )
        }
      }
      for (const o of nextOauth) {
        ctx.sql.exec("UPDATE workspace_credential_requests SET payload = ? WHERE id = ?", o.payload, o.id)
      }
      ctx.audit({ actor: "system", action: "vault.root_key_rotated", target: ctx.tenant, detail: { rootVersion: targetVersion, rewrapped } })
    })
  }

  return { rootVersion: targetVersion, rewrapped, verified: true }
}

export const tenantArea: Area = {
  workspaceOps: {
    "tenant.freeze": workspaceMemberOps["access.freeze"]!,
    "tenant.audit": { auth: ["account"], handler(ctx, _p, raw, invocation) { return workspaceAudit(ctx, raw, invocation) } },
    "tenant.audit_verify": { auth: ["account"], handler(ctx, _p, _raw, invocation) { return workspaceAuditVerify(ctx, invocation) } },
    "tenant.auditVerify": { auth: ["account"], handler(ctx, _p, _raw, invocation) { return workspaceAuditVerify(ctx, invocation) } },
    "tenant.usage": { auth: ["account"], handler(ctx, _p, raw, invocation) { return workspaceUsageSummary(ctx, raw, invocation) } },
    "tenant.usageSummary": { auth: ["account"], handler(ctx, _p, raw, invocation) { return workspaceUsageSummary(ctx, raw, invocation) } },
    "tenant.device_audit": { auth: ["device"], handler(ctx, p, raw, invocation) { return deviceAudit(ctx, p, raw, invocation) } },
    "tenant.device_audit_verify": { auth: ["device"], handler(ctx, p, raw, invocation) { return deviceAuditVerify(ctx, p, raw, invocation) } },
    "tenant.device_usage": { auth: ["device"], handler(ctx, p, raw, invocation) { return deviceUsageSummary(ctx, p, raw, invocation) } },
    "vault.rotateRootKey": { auth: ["system"], handler(ctx, _p, raw) { return rotateWorkspaceRootKey(ctx, raw) } },
  },
  async alarm(ctx, key) {
    if (key !== AUDIT_CHECKPOINT_ALARM_KEY) return
    const head = one(ctx.sql.exec<{ seq: number }>("SELECT seq FROM audit ORDER BY seq DESC LIMIT 1"))
    if (!head) return
    const result = advanceAuditCheckpoint(ctx.sql, auditGenesisOf(ctx), ctx.now(), INLINE_AUDIT_VERIFY_MAX_SEQ)
    if (result.ok && result.head !== null && result.head.seq < head.seq) {
      ctx.schedule("tenant", AUDIT_CHECKPOINT_ALARM_KEY, ctx.now())
    }
  },
  name: "tenant",
  migrations: [],
}
