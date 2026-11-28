// Workspace freeze, audit projections and root-key rotation.

import { Slug } from "@mehen/protocol/api"
import { z } from "zod"
import { PrivateEventSchema, WorkspaceAuditPageSchema, base64UrlDecode, base64UrlEncode } from "@mehen/protocol"
import { can, effectiveAccess } from "../access.ts"
import { authorise, eligibilityState } from "./workspace-runtime.ts"
import { INLINE_AUDIT_VERIFY_MAX_SEQ, advanceAuditCheckpoint, auditNamesItem, hasFreshAuditCheckpoint, verifyAuditChainStreaming, verifyAuditTail } from "../audit.ts"
import { VaultError } from "../../http.ts"
import type { AuditRow } from "../audit.ts"
import { type Area, type VaultContext, blob, one, rows } from "../core.ts"
import { auditGenesisOf } from "../managed-platform.ts"
import { fingerprint, secretRef } from "./items.ts"

export const AUDIT_PAGE_SIZE = 50

const AUDIT_COLUMNS = "seq, at, actor, action, target, detail, prev, hash"
const AUDIT_JOIN_COLUMNS = "a.seq, a.at, a.actor, a.action, a.target, a.detail, a.prev, a.hash, p.member AS private_owner"

import { workspaceMemberOps } from "./workspace-members.ts"

// Cursor and legacy before are exclusive, stable sequence bounds, not offsets.
export const WorkspaceAuditQuery = z.strictObject({ cursor: z.string().regex(/^[1-9][0-9]*$/).refine(value => Number.isSafeInteger(Number(value))).optional(), before: z.number().int().positive().max(Number.MAX_SAFE_INTEGER).optional(), item: Slug.optional(), limit: z.number().int().min(1).max(200).default(AUDIT_PAGE_SIZE) }).refine(q => q.cursor === undefined || q.before === undefined, "Use one audit cursor.")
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

function workspaceAudit(ctx: VaultContext, raw: unknown, invocation: import("./workspace-runtime.ts").WorkspaceInvocationContext) {
  const decision = authorise(ctx, invocation, { type: "audit.read" }, {}, ctx.now())
  if (decision.principal.kind !== "member") throw new VaultError("forbidden", "Only people read audit events.")
  const q = WorkspaceAuditQuery.parse(raw ?? {}), state = eligibilityState(ctx, invocation), now = ctx.now()
  const principal = decision.principal, member = state.members.find(m => m.id === principal.memberId)!
  const elevated = member.standing.effectiveRole === "owner" || member.standing.effectiveRole === "admin"
  const head = one(ctx.sql.exec<{ seq: number; hash: string }>("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1")) ?? null
  const bound = q.cursor === undefined ? q.before ?? Number.MAX_SAFE_INTEGER : Number(q.cursor)
  const targetItemIds = q.item === undefined ? null : new Set(state.credentials.filter(c => c.slug === q.item).map(c => c.id))
  const matchesItem = (row: AuditRow, detail: Record<string, unknown> | null): boolean => {
    if (q.item === undefined) return true
    if (auditNamesItem(row, q.item)) return true
    if (targetItemIds === null || targetItemIds.size === 0) return false
    return (row.target !== null && targetItemIds.has(row.target)) || (typeof detail?.item === "string" && targetItemIds.has(detail.item))
  }

  if (elevated) {
    let events: AuditRow[] = []
    let hasMore = false
    if (q.item === undefined) {
      const fetched = ctx.sql.exec<AuditRow>(`SELECT ${AUDIT_COLUMNS} FROM audit WHERE seq < ? ORDER BY seq DESC LIMIT ?`, bound, q.limit + 1).toArray()
      hasMore = fetched.length > q.limit
      events = hasMore ? fetched.slice(0, q.limit) : fetched
    } else {
      const chunkSize = Math.min(Math.max(q.limit * 2, 100), 200)
      let scanBound = bound
      const collected: AuditRow[] = []
      while (collected.length <= q.limit) {
        const chunk = ctx.sql.exec<AuditRow>(`SELECT ${AUDIT_COLUMNS} FROM audit WHERE seq < ? ORDER BY seq DESC LIMIT ?`, scanBound, chunkSize).toArray()
        if (chunk.length === 0) break
        for (const row of chunk) {
          if (matchesItem(row, auditObject(row))) {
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

  if (visibleItem && head !== null) {
    let scanBound = bound
    while (collected.length <= q.limit) {
      const chunk = ctx.sql.exec<JoinedAuditRow>(`SELECT ${AUDIT_JOIN_COLUMNS} FROM audit a LEFT JOIN audit_private_owners p ON p.seq = a.seq WHERE a.seq < ? ORDER BY a.seq DESC LIMIT ?`, scanBound, chunkSize).toArray()
      if (chunk.length === 0) { exhausted = true; break }
      for (const row of chunk) {
        const detail = auditObject(row)
        if (!isReadable(row, detail)) {
          sawHidden = true
          continue
        }
        if (matchesItem(row, detail)) {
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
  else if (visibleItem && exhausted && bound > head.seq) filtered = false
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
