// The audit chain: every event carries the hash of the one before it, so
// rewriting history means rewriting every later hash, and the head hash is
// published in each audit read for an outside copy to compare against.

import { createHash } from "node:crypto"
import { canonicalJson } from "@mehen/protocol/api"
import { ERROR_CODES, PrivateEventSchema } from "@mehen/protocol"
import type { PrivateEvent } from "@mehen/protocol"
import type { VaultContext } from "./core.ts"
import type { AuditEvent } from "./core.ts"

export const AUDIT_MIGRATIONS = [
  `CREATE TABLE audit (
     seq INTEGER PRIMARY KEY,
     at INTEGER NOT NULL,
     actor TEXT NOT NULL,
     action TEXT NOT NULL,
     target TEXT,
     detail TEXT NOT NULL,
     prev TEXT NOT NULL,
     hash TEXT NOT NULL
   );
   CREATE INDEX audit_target ON audit (target, seq);`,
  // Time-bounded reads (the activity counts) without a scan of the whole chain.
  `CREATE INDEX audit_at ON audit (at);`,
  `CREATE TABLE audit_private_owners(seq INTEGER PRIMARY KEY,member TEXT NOT NULL);`,
  `CREATE INDEX audit_at_seq ON audit (at DESC, seq DESC);
   CREATE INDEX audit_actor_seq ON audit (actor, seq DESC);
   CREATE INDEX audit_action_seq ON audit (action, seq DESC);
   CREATE TABLE audit_checkpoints (
     seq INTEGER PRIMARY KEY,
     hash TEXT NOT NULL,
     verified_at INTEGER NOT NULL
   );`,
]

export const INLINE_AUDIT_VERIFY_MAX_SEQ = 2000
export const AUDIT_CHECKPOINT_INTERVAL = 500
const AUDIT_VERIFY_BATCH_SIZE = 1000
const AUDIT_ROW_COLUMNS = "seq, at, actor, action, target, detail, prev, hash"

export const GENESIS = "mehen/audit/v1"
// A managed workspace's chain starts from a value binding its platform and
// the workspace, so a chain copied from one workspace never passes for
// another platform's, or another workspace's.
export function managedAuditGenesis(platform: string, tenant: string): string {
  return `${GENESIS}/platform/${platform}/${tenant}`
}

export type AuditRow = {
  seq: number
  at: number
  actor: string
  action: string
  target: string | null
  detail: string
  prev: string
  hash: string
}

export function auditHash(prev: string, entry: Omit<AuditRow, "hash" | "prev">): string {
  return createHash("sha256").update(prev).update("\n").update(canonicalJson(entry)).digest("base64url")
}

// Synchronous on purpose: no await between reading the head and writing the
// next row, so concurrent requests on the DO cannot fork the chain.
function privateOutcomeValid(outcome: string): boolean { return /^[a-z_]+$/.test(outcome) || /^refused:[a-z_]+$/.test(outcome) && (ERROR_CODES as readonly string[]).includes(outcome.slice(8)) }

export function appendAudit(sql: SqlStorage, at: number, event: AuditEvent, genesis = GENESIS): void {
  if (event.private && !privateOutcomeValid(event.private.outcome)) throw new Error("Invalid private audit outcome.")
  const head = sql.exec<{ seq: number; hash: string }>("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1").toArray()[0]
  const seq = (head?.seq ?? 0) + 1
  const prev = head?.hash ?? genesis
  const entry = {
    seq,
    at,
    actor: event.actor,
    action: event.action,
    target: event.target ?? null,
    detail: canonicalJson(event.private ? PrivateEventSchema.parse({ ...event.private, action: event.action, at }) : event.detail ?? {}),
  }
  sql.exec(
    "INSERT INTO audit (seq, at, actor, action, target, detail, prev, hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    seq,
    at,
    entry.actor,
    entry.action,
    entry.target,
    entry.detail,
    prev,
    auditHash(prev, entry),
  )
  if (event.private && event.privateOwner) sql.exec("INSERT INTO audit_private_owners(seq,member) VALUES (?,?)", seq, event.privateOwner)
  if (seq % AUDIT_CHECKPOINT_INTERVAL === 0) maybeCheckpointOnAppend(sql, genesis, at, seq)
}

function maybeCheckpointOnAppend(sql: SqlStorage, genesis: string, at: number, seq: number): void {
  const prevCk = sql
    .exec<{ seq: number; hash: string }>("SELECT seq, hash FROM audit_checkpoints WHERE seq < ? ORDER BY seq DESC LIMIT 1", seq)
    .toArray()[0]
  const startSeq = prevCk ? prevCk.seq : 0
  if (seq - startSeq > AUDIT_CHECKPOINT_INTERVAL) return
  if (prevCk) {
    const anchor = sql.exec<{ hash: string }>("SELECT hash FROM audit WHERE seq = ?", prevCk.seq).toArray()[0]
    if (!anchor || anchor.hash !== prevCk.hash) return
  }
  const result = verifyAuditChainStreaming(sql, prevCk ? prevCk.hash : genesis, startSeq, AUDIT_CHECKPOINT_INTERVAL)
  if (result.ok && result.head !== null && result.head.seq === seq) {
    sql.exec(
      "INSERT INTO audit_checkpoints (seq, hash, verified_at) VALUES (?, ?, ?) ON CONFLICT (seq) DO UPDATE SET hash = excluded.hash, verified_at = excluded.verified_at",
      result.head.seq,
      result.head.hash,
      at,
    )
  }
}

export function verifyAuditChain(rowsInOrder: AuditRow[], startPrev = GENESIS): { ok: true } | { ok: false; seq: number } {
  let prev = startPrev
  for (const row of rowsInOrder) {
    const { hash, prev: rowPrev, ...entry } = row
    if (rowPrev !== prev || auditHash(prev, entry) !== hash) return { ok: false, seq: row.seq }
    prev = hash
  }
  return { ok: true }
}

export type StreamAuditVerifyResult =
  | { ok: true; checked: number; head: { seq: number; hash: string } | null }
  | { ok: false; seq: number; checked: number }

// Streams the audit chain in fixed-size batches (O(1) memory) from afterSeq
// forward, verifying exact sequence continuity (no gaps), prev pointer, and
// SHA-256 hash. Stops after maxRows when specified for bounded incremental work.
export function verifyAuditChainStreaming(
  sql: SqlStorage,
  startPrev = GENESIS,
  afterSeq = 0,
  maxRows = Number.POSITIVE_INFINITY,
): StreamAuditVerifyResult {
  let prev = startPrev
  let cursor = afterSeq
  let checked = 0
  let head: { seq: number; hash: string } | null = null
  while (checked < maxRows) {
    const take = Math.min(AUDIT_VERIFY_BATCH_SIZE, maxRows - checked)
    const batch = sql
      .exec<AuditRow>(`SELECT ${AUDIT_ROW_COLUMNS} FROM audit WHERE seq > ? ORDER BY seq ASC LIMIT ?`, cursor, take)
      .toArray()
    if (batch.length === 0) break
    for (const row of batch) {
      const { hash, prev: rowPrev, ...entry } = row
      if (row.seq !== cursor + 1 || rowPrev !== prev || auditHash(prev, entry) !== hash) {
        return { ok: false, seq: row.seq, checked }
      }
      prev = hash
      cursor = row.seq
      head = { seq: row.seq, hash: row.hash }
      checked++
    }
    if (batch.length < take) break
  }
  return { ok: true, checked, head }
}

export function hasFreshAuditCheckpoint(sql: SqlStorage, headSeq: number): boolean {
  const checkpoint = sql
    .exec<{ seq: number }>("SELECT seq FROM audit_checkpoints ORDER BY seq DESC LIMIT 1")
    .toArray()[0]
  return checkpoint !== undefined && checkpoint.seq <= headSeq && headSeq - checkpoint.seq <= INLINE_AUDIT_VERIFY_MAX_SEQ
}

// Verifies every returned page row (including cross-page and cross-filter
// seq-1 / seq+1 linkage in SQLite) AND verifies continuity from the latest
// verified checkpoint through head.seq. Never reports true across an unverified
// gap when no checkpoint covers head.seq within INLINE_AUDIT_VERIFY_MAX_SEQ.
export function verifyAuditTail(sql: SqlStorage, genesis = GENESIS, pageRowsDesc: AuditRow[] = []): boolean {
  const head = sql.exec<{ seq: number; hash: string }>("SELECT seq, hash FROM audit ORDER BY seq DESC LIMIT 1").toArray()[0]
  if (!head) {
    const stale = sql.exec<{ seq: number }>("SELECT seq FROM audit_checkpoints ORDER BY seq DESC LIMIT 1").toArray()[0]
    return stale === undefined
  }
  for (let i = 0; i < pageRowsDesc.length; i++) {
    const row = pageRowsDesc[i]!
    const { hash, prev: rowPrev, ...entry } = row
    if (auditHash(rowPrev, entry) !== hash) return false
    if (row.seq === 1) {
      if (rowPrev !== genesis) return false
    } else {
      const older = pageRowsDesc[i + 1]
      if (older !== undefined && older.seq === row.seq - 1) {
        if (rowPrev !== older.hash) return false
      } else {
        const prevRow = sql.exec<{ hash: string }>("SELECT hash FROM audit WHERE seq = ?", row.seq - 1).toArray()[0]
        if (!prevRow || prevRow.hash !== rowPrev) return false
      }
    }
    if (row.seq < head.seq) {
      const newer = i > 0 ? pageRowsDesc[i - 1] : undefined
      if (newer !== undefined && newer.seq === row.seq + 1) {
        if (newer.prev !== hash) return false
      } else {
        const nextRow = sql.exec<{ prev: string }>("SELECT prev FROM audit WHERE seq = ?", row.seq + 1).toArray()[0]
        if (!nextRow || nextRow.prev !== hash) return false
      }
    } else if (row.seq === head.seq && row.hash !== head.hash) {
      return false
    }
  }
  const checkpoint = sql
    .exec<{ seq: number; hash: string }>("SELECT seq, hash FROM audit_checkpoints ORDER BY seq DESC LIMIT 1")
    .toArray()[0]
  if (!checkpoint || checkpoint.seq > head.seq || head.seq - checkpoint.seq > INLINE_AUDIT_VERIFY_MAX_SEQ) return false
  const anchor = sql.exec<{ hash: string }>("SELECT hash FROM audit WHERE seq = ?", checkpoint.seq).toArray()[0]
  if (!anchor || anchor.hash !== checkpoint.hash) return false
  if (head.seq === checkpoint.seq) return anchor.hash === head.hash
  const tail = verifyAuditChainStreaming(sql, checkpoint.hash, checkpoint.seq)
  return tail.ok && tail.head !== null && tail.head.seq === head.seq && tail.head.hash === head.hash
}

// Advances audit_checkpoints incrementally by up to maxRows verified links from
// the latest checkpoint (or genesis if none exists yet).
export function advanceAuditCheckpoint(
  sql: SqlStorage,
  genesis = GENESIS,
  now = Date.now(),
  maxRows = INLINE_AUDIT_VERIFY_MAX_SEQ,
): StreamAuditVerifyResult {
  const latest = sql
    .exec<{ seq: number; hash: string }>("SELECT seq, hash FROM audit_checkpoints ORDER BY seq DESC LIMIT 1")
    .toArray()[0]
  if (latest) {
    const anchor = sql.exec<{ hash: string }>("SELECT hash FROM audit WHERE seq = ?", latest.seq).toArray()[0]
    if (!anchor || anchor.hash !== latest.hash) return { ok: false, seq: latest.seq, checked: 0 }
  }
  const startSeq = latest?.seq ?? 0
  const startPrev = latest?.hash ?? genesis
  const result = verifyAuditChainStreaming(sql, startPrev, startSeq, maxRows)
  if (result.ok && result.head !== null) {
    sql.exec(
      "INSERT INTO audit_checkpoints (seq, hash, verified_at) VALUES (?, ?, ?) ON CONFLICT (seq) DO UPDATE SET hash = excluded.hash, verified_at = excluded.verified_at",
      result.head.seq,
      result.head.hash,
      now,
    )
  }
  return result
}

export function checkpointAuditChain(sql: SqlStorage, genesis = GENESIS, now = Date.now()): StreamAuditVerifyResult {
  const result = verifyAuditChainStreaming(sql, genesis, 0)
  if (result.ok && result.head !== null) {
    sql.exec(
      "INSERT INTO audit_checkpoints (seq, hash, verified_at) VALUES (?, ?, ?) ON CONFLICT (seq) DO UPDATE SET hash = excluded.hash, verified_at = excluded.verified_at",
      result.head.seq,
      result.head.hash,
      now,
    )
  }
  return result
}

// The resource owner supplies the privacy marker; arbitrary rich detail never
// reaches the stored private record, even for the credential's own member.
export function auditPrivateEvent(ctx: VaultContext, event: PrivateEvent, privateOwner: string): void {
  const { action, at: _at, ...minimal } = PrivateEventSchema.parse(event)
  if (!privateOutcomeValid(minimal.outcome)) throw new Error("Invalid private audit outcome.")
  const actor = minimal.actor.kind === "member" ? `member:${minimal.actor.member}` : minimal.actor.kind === "device" ? `device:${minimal.actor.device}` : `enrolment:${minimal.actor.enrolment}`
  ctx.audit({ actor, action, target: minimal.item, private: minimal, privateOwner })
}

// Whether an audit row is part of an item's history: the item is its
// target, or its detail names it as an approval's or a grant's item, among
// a refusal's or a tripwire's items, or as a run's delivered var.
export function auditNamesItem(row: { target: string | null; detail: string }, slug: string): boolean {
  if (row.target === slug) return true
  if (!row.detail.includes(slug)) return false
  let detail: unknown
  try {
    detail = JSON.parse(row.detail)
  } catch {
    return false
  }
  if (typeof detail !== "object" || detail === null) return false
  const minimal = PrivateEventSchema.safeParse(detail)
  if (minimal.success) return minimal.data.slug === slug
  const { item, items, vars } = detail as { item?: unknown; items?: unknown; vars?: unknown }
  if (item === slug) return true
  if (Array.isArray(items) && items.includes(slug)) return true
  if (typeof vars === "object" && vars !== null) return Object.values(vars).some((v) => typeof v === "string" && v.endsWith(`:${slug}`))
  return false
}
