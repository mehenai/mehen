// Pure browser-side WebCrypto SHA-256 verification for audit rows and
// filter-preserving query helpers, matching vault/audit.ts's exact hash
// preimage: SHA-256(prev + "\n" + canonicalJson({ seq, at, actor, action, target, detail })).

import { canonicalJson } from "@mehen/protocol/canonical-json"
import type { AuditVerifyResponse } from "@mehen/protocol/usage"

export type { AuditVerifyResponse }

export type AuditRowInput = {
  seq: number
  at: number
  actor: string
  action: string
  target: string | null
  detail: string
  prev: string
  hash: string
}

export type AuditFilterValues = {
  item?: string | null
  actor?: string | null
  action?: string | null
  outcome?: string | null
  q?: string | null
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = ""
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i] as number)
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "")
}

export async function sha256Base64Url(input: string): Promise<string> {
  const data = new TextEncoder().encode(input)
  const digest = await crypto.subtle.digest("SHA-256", data)
  return toBase64Url(new Uint8Array(digest))
}

export async function computeAuditRowHash(row: Omit<AuditRowInput, "hash">): Promise<string> {
  const entry = {
    seq: row.seq,
    at: row.at,
    actor: row.actor,
    action: row.action,
    target: row.target,
    detail: row.detail,
  }
  return sha256Base64Url(`${row.prev}\n${canonicalJson(entry)}`)
}

// Verifies each shown row's SHA-256 hash and consecutive prev->hash linkage
// (when two adjacent rows have consecutive sequence numbers). Rows may arrive
// newest-first or oldest-first.
export async function verifyAuditRowsInBrowser(rows: readonly AuditRowInput[], partial = true): Promise<AuditVerifyResponse> {
  if (rows.length === 0) {
    return { verified: true, checked: 0, headSeq: 0, headHash: null, partial }
  }
  const asc = [...rows].sort((a, b) => a.seq - b.seq)
  let prevRow: AuditRowInput | null = null
  let checked = 0
  for (const row of asc) {
    if (prevRow !== null && row.seq === prevRow.seq + 1 && row.prev !== prevRow.hash) {
      return {
        verified: false,
        checked,
        headSeq: asc[asc.length - 1]?.seq ?? 0,
        headHash: asc[asc.length - 1]?.hash ?? null,
        partial,
        firstFailure: { seq: row.seq, reason: "prev hash does not match previous event" },
      }
    }
    const expected = await computeAuditRowHash(row)
    checked++
    if (expected !== row.hash) {
      return {
        verified: false,
        checked,
        headSeq: asc[asc.length - 1]?.seq ?? 0,
        headHash: asc[asc.length - 1]?.hash ?? null,
        partial,
        firstFailure: { seq: row.seq, reason: "hash mismatch" },
      }
    }
    prevRow = row
  }
  const head = asc[asc.length - 1] ?? null
  return {
    verified: true,
    checked,
    headSeq: head?.seq ?? 0,
    headHash: head?.hash ?? null,
    partial,
  }
}

export function formatVerifySummary(res: AuditVerifyResponse): { tone: "ok" | "danger"; badge: string; detail: string } {
  if (!res.verified) {
    const seq = res.firstFailure?.seq
    const reason = res.firstFailure?.reason ?? "hash linkage failed"
    return {
      tone: "danger",
      badge: seq !== undefined ? `Chain broken at #${seq}` : "Chain broken",
      detail: `Checked ${res.checked.toLocaleString("en-GB")} row${res.checked === 1 ? "" : "s"}: ${reason}.`,
    }
  }
  const prefix = res.headHash ? res.headHash.slice(0, 12) : null
  const parts = [
    res.headSeq > 0 ? `head #${res.headSeq.toLocaleString("en-GB")}` : "",
    prefix !== null ? `hash ${prefix}` : "",
    res.partial ? "shown rows only" : "full chain",
  ].filter(Boolean)
  return {
    tone: "ok",
    badge: `Verified ${res.checked.toLocaleString("en-GB")} row${res.checked === 1 ? "" : "s"}`,
    detail: parts.join(" · "),
  }
}

export function buildAuditSearchParams(
  filters: AuditFilterValues,
  extra: Record<string, string | null | undefined> = {},
): URLSearchParams {
  const params = new URLSearchParams()
  const add = (key: string, value: string | null | undefined) => {
    if (value !== null && value !== undefined && value !== "") params.set(key, value)
  }
  add("item", filters.item)
  add("actor", filters.actor)
  add("action", filters.action)
  add("outcome", filters.outcome)
  add("q", filters.q)
  for (const [k, v] of Object.entries(extra)) add(k, v)
  return params
}
