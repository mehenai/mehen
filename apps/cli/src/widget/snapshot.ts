// Sub-15ms cached snapshot engine for `mehen widget status`.
//
// Latency budget: `readWidgetSnapshot()` performs ONLY local synchronous file
// reads (widget-cache.json, guard.json, guard-stats.json, yolo-sessions.json,
// local-vault.json) so statuslines (Claude Code, tmux, Starship, Waybar)
// complete in <15ms and NEVER hang when the vault is offline.
//
// If the cache is stale (> maxAgeMs) and not offline, `triggerBackgroundRefresh()`
// spawns a detached single-flight `mehen widget refresh` process guarded by
// locks/widget.lock (non-blocking) and returns immediately.

import { spawn } from "node:child_process"
import { createHash, randomBytes } from "node:crypto"
import { closeSync, constants, fchmodSync, fstatSync, lstatSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, writeSync } from "node:fs"
import { dirname, join } from "node:path"
import type { Me } from "@mehen/protocol/api"
import { z } from "zod"
import { type AskUrl, askUrl, askUrlFor } from "../ask.ts"
import type { Env } from "../config.ts"
import { LOCKS_DIR, resolveHome } from "../home.ts"
import { type GuardLevel, guardLevel } from "../hook/index.ts"
import { listMandates } from "../mandate-operations.ts"
import { normaliseWorkspacePending } from "../pending-workspace.ts"
import { openContext } from "../session.ts"
import { listActive, selectSlot } from "../slots.ts"
import { readLocalRecord, selfCommand } from "../up/index.ts"
import { localControlHeaders } from "../up/local-auth.ts"
import { fetchPendingConditional } from "../vault-extended.ts"
import { activeYoloSessions } from "../yolo/sessions.ts"
import { type GuardStats, readGuardStats } from "./stats.ts"

export const WIDGET_CACHE_FILE = "widget-cache.json"
export const DEFAULT_WIDGET_MAX_AGE_SEC = 15
const WIDGET_LOCK_STALE_MS = 30_000
const REFRESH_HTTP_TIMEOUT_MS = 1800

const CachedPendingItemSchema = z.object({
  id: z.string(),
  kind: z.string(),
  title: z.string(),
  url: z.string().nullable(),
  expiresAt: z.string().nullable(),
  bindingCode: z.string().nullable(),
})

const CachedMandateSchema = z.object({
  id: z.string(),
  state: z.string(),
  expiresAt: z.string(),
  todayTotal: z.number().int().min(0),
  capTotal: z.number().int().min(0),
})

const CachedVaultStateSchema = z.object({
  refreshedAt: z.string(),
  online: z.boolean(),
  origin: z.string().nullable(),
  workspace: z.string().nullable(),
  workspaceSlug: z.string().nullable(),
  custody: z.string().nullable(),
  frozen: z.boolean(),
  pendingCount: z.number().int().min(0),
  pending: z.array(CachedPendingItemSchema),
  mandate: CachedMandateSchema.nullable(),
  tripped: z.boolean(),
})
export type CachedVaultState = z.infer<typeof CachedVaultStateSchema>

const WidgetCacheFileSchema = z.object({
  v: z.literal(1),
  scopes: z.record(z.string(), CachedVaultStateSchema),
})

export type WidgetActiveYolo = {
  id: string
  mandateId: string | null
  preset: string
  expiresAt: string
  remainingMs: number
}

export type WidgetSnapshot = {
  refreshedAt: string | null
  stale: boolean
  online: boolean
  origin: string | null
  hudUrl: AskUrl | null
  workspace: string | null
  workspaceSlug: string | null
  custody: string | null
  frozen: boolean
  tripped: boolean
  pendingCount: number
  pending: { id: string; kind: string; title: string; url: AskUrl | null; expiresAt: string | null; bindingCode: string | null }[]
  mandate: { id: string; state: string; expiresAt: string; todayTotal: number; capTotal: number } | null
  yolo: WidgetActiveYolo | null
  guard: {
    level: GuardLevel
    blocked: number
    warned: number
    lastAt: string | null
    lastTarget: string | null
  }
}

export function widgetCachePath(root: string): string {
  return join(root, WIDGET_CACHE_FILE)
}

// Scope key isolates cached vault state by root + workspace ceiling so a
// restricted agent (MEHEN_WORKSPACES) never reads out-of-ceiling data.
export function widgetScopeKey(root: string, env: Env): string {
  const material = `${root}|${env.MEHEN_WORKSPACES ?? ""}|${env.MEHEN_WORKSPACE ?? ""}`
  return createHash("sha256").update(material).digest("hex").slice(0, 24)
}

function readCacheFile(root: string): z.infer<typeof WidgetCacheFileSchema> {
  const path = widgetCachePath(root)
  try {
    const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW)
    try {
      if (!fstatSync(fd).isFile()) return { v: 1, scopes: {} }
      const raw = readFileSync(fd, "utf8")
      const parsed = WidgetCacheFileSchema.safeParse(JSON.parse(raw))
      return parsed.success ? parsed.data : { v: 1, scopes: {} }
    } finally {
      closeSync(fd)
    }
  } catch {
    return { v: 1, scopes: {} }
  }
}

export function writeWidgetCacheEntry(root: string, scopeKey: string, entry: CachedVaultState): void {
  const path = widgetCachePath(root)
  const existing = readCacheFile(root)
  const scopes = { ...existing.scopes, [scopeKey]: entry }
  // Bound cache file to at most 16 scope keys.
  const keys = Object.keys(scopes)
  if (keys.length > 16) {
    for (const k of keys.slice(0, keys.length - 16)) delete scopes[k]
  }
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  const payload = `${JSON.stringify({ v: 1, scopes })}\n`
  const temp = `${path}.tmp-${randomBytes(6).toString("hex")}`
  const fd = openSync(temp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600)
  try {
    fchmodSync(fd, 0o600)
    writeSync(fd, payload)
  } finally {
    closeSync(fd)
  }
  try {
    renameSync(temp, path)
  } catch (error) {
    rmSync(temp, { force: true })
    throw error
  }
}

function validatedHudUrl(origin: string | null): AskUrl | null {
  if (!origin) return null
  return askUrl(`${origin.replace(/\/+$/, "")}/widget`, origin, { purpose: "widget" })?.url ?? null
}

function parseWorkspaceCeiling(env: Env): Set<string> | null {
  const raw = env.MEHEN_WORKSPACES?.trim()
  if (!raw) return null
  const entries = raw
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean)
  return entries.length > 0 ? new Set(entries) : null
}

function yoloMatchesScope(
  session: { workspace: string | null; workspaceSlug: string | null },
  env: Env,
  cached: CachedVaultState | null,
): boolean {
  const ceiling = parseWorkspaceCeiling(env)
  const selected = env.MEHEN_WORKSPACE?.trim().toLowerCase() || null
  const ids = [session.workspace?.toLowerCase(), session.workspaceSlug?.toLowerCase()].filter((x): x is string => Boolean(x))

  if (ceiling !== null) {
    if (ids.length === 0 || !ids.some((id) => ceiling.has(id))) return false
  }
  if (selected !== null) {
    if (ids.length === 0 || !ids.includes(selected)) return false
  } else if (cached?.workspaceSlug) {
    if (session.workspaceSlug && session.workspaceSlug.toLowerCase() !== cached.workspaceSlug.toLowerCase()) return false
  }
  return true
}

// Fast local-only snapshot assembly (<15ms). Merges cached vault state with
// live local guard.json, guard-stats.json, yolo-sessions.json and local-vault.json.
export function readWidgetSnapshot(
  env: Env,
  options: { maxAgeSec?: number; now?: number } = {},
): { snapshot: WidgetSnapshot; needsRefresh: boolean; root: string | null } {
  const now = options.now ?? Date.now()
  const maxAgeMs = (options.maxAgeSec ?? DEFAULT_WIDGET_MAX_AGE_SEC) * 1000

  let root: string | null = null
  try {
    root = resolveHome(env).root
  } catch {
    root = null
  }

  const level = guardLevel(env)
  const stats: GuardStats = root ? readGuardStats(root, new Date(now)) : { day: new Date(now).toISOString().slice(0, 10), blocked: 0, warned: 0, lastAt: null, lastTarget: null, byHarness: {} }
  const localRec = root ? readLocalRecord(root).record : null
  const scopeKey = root ? widgetScopeKey(root, env) : ""
  const cached = root ? readCacheFile(root).scopes[scopeKey] ?? null : null
  const activeYolo = root
    ? activeYoloSessions(root, now)
        .filter((s) => yoloMatchesScope(s, env, cached))
        .at(-1) ?? null
    : null
  const yolo: WidgetActiveYolo | null = activeYolo
    ? {
        id: activeYolo.id,
        mandateId: activeYolo.mandateId,
        preset: activeYolo.preset,
        expiresAt: activeYolo.expiresAt,
        remainingMs: Math.max(0, Date.parse(activeYolo.expiresAt) - now),
      }
    : null

  const refreshedMs = cached ? Date.parse(cached.refreshedAt) : Number.NaN
  const stale = !cached || !Number.isFinite(refreshedMs) || now - refreshedMs > maxAgeMs

  const origin = cached?.origin ?? localRec?.origin ?? activeYolo?.vaultUrl ?? null
  const workspaceSlug = cached?.workspaceSlug ?? activeYolo?.workspaceSlug ?? null
  const vaultScope = origin ? { vaultUrl: origin, workspaceSlug } : null

  const pending = (cached?.pending ?? []).map((p) => {
    const checked = p.url && vaultScope ? askUrl(p.url, vaultScope)?.url ?? null : null
    return {
      id: p.id,
      kind: p.kind,
      title: p.title,
      url: checked,
      expiresAt: p.expiresAt,
      bindingCode: p.bindingCode,
    }
  })

  const snapshot: WidgetSnapshot = {
    refreshedAt: cached?.refreshedAt ?? null,
    stale,
    online: cached?.online ?? false,
    origin,
    hudUrl: validatedHudUrl(origin),
    workspace: cached?.workspace ?? activeYolo?.workspaceSlug ?? null,
    workspaceSlug,
    custody: cached?.custody ?? null,
    frozen: cached?.frozen ?? false,
    tripped: cached?.tripped ?? false,
    pendingCount: cached?.pendingCount ?? 0,
    pending,
    mandate: cached?.mandate ?? null,
    yolo,
    guard: {
      level,
      blocked: stats.blocked,
      warned: stats.warned,
      lastAt: stats.lastAt,
      lastTarget: stats.lastTarget,
    },
  }

  return { snapshot, needsRefresh: stale && root !== null, root }
}

// Spawns a single-flight detached `mehen widget refresh` if no refresh lock is
// currently live. Never blocks the statusline caller.
export function triggerBackgroundWidgetRefresh(root: string, env: Env): boolean {
  if (env.MEHEN_WIDGET_NO_REFRESH === "1") return false
  const lockDir = join(root, LOCKS_DIR)
  const lockPath = join(lockDir, "widget.lock")
  try {
    mkdirSync(lockDir, { recursive: true, mode: 0o700 })
    const st = lstatSync(lockPath, { throwIfNoEntry: false })
    if (st) {
      if (st.isSymbolicLink() || !st.isFile()) {
        // Refuse to follow a planted or dangling symlink at locks/widget.lock.
        return false
      }
      if (Date.now() - st.mtimeMs < WIDGET_LOCK_STALE_MS) return false
      rmSync(lockPath, { force: true })
    }
    const fd = openSync(lockPath, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600)
    try {
      writeSync(fd, `${process.pid}\n`)
    } finally {
      closeSync(fd)
    }
  } catch {
    return false
  }

  try {
    const cmd = selfCommand(env)
    const childEnv: Record<string, string> = {}
    for (const [k, v] of Object.entries(env)) {
      if (v !== undefined) childEnv[k] = v
    }
    childEnv.MEHEN_WIDGET_NO_REFRESH = "1"
    const child = spawn(cmd[0]!, [...cmd.slice(1), "widget", "refresh"], {
      env: childEnv,
      detached: true,
      stdio: "ignore",
    })
    child.on("error", () => {
      rmSync(lockPath, { force: true })
    })
    child.unref()
    return true
  } catch {
    rmSync(lockPath, { force: true })
    return false
  }
}

// Performs a bounded refresh of vault/local-vault state and atomically updates
// widget-cache.json. Never throws when the vault is offline.
export async function refreshWidgetCache(env: Env, now = Date.now()): Promise<CachedVaultState> {
  const { root } = resolveHome(env)
  const lockPath = join(root, LOCKS_DIR, "widget.lock")
  const scopeKey = widgetScopeKey(root, env)
  const localRec = readLocalRecord(root).record

  let custody: string | null = null
  let localOrigin: string | null = localRec?.origin ?? null
  let online = false

  if (localRec) {
    try {
      const resp = await fetch(`${localRec.origin}/local/v1/state`, {
        headers: localControlHeaders(localRec.data),
        signal: AbortSignal.timeout(REFRESH_HTTP_TIMEOUT_MS),
      })
      if (resp.ok) {
        const body = (await resp.json()) as { custody?: unknown; origin?: unknown }
        if (typeof body.custody === "string") custody = body.custody
        if (typeof body.origin === "string") localOrigin = body.origin
        online = true
      }
    } catch {
      // Local vault offline; keep going cleanly.
    }
  }

  let workspace: string | null = null
  let workspaceSlug: string | null = null
  let origin: string | null = localOrigin
  let frozen = false
  let tripped = false
  let pendingCount = 0
  const pending: CachedVaultState["pending"] = []
  let mandate: CachedVaultState["mandate"] = null

  try {
    let targetSlot: { dir: string; config: import("../config.ts").Config } | null = null
    if (env.MEHEN_WORKSPACE?.trim()) {
      // Strictly honour MEHEN_WORKSPACE / --workspace via selectSlot so we
      // never contaminate a workspace's cache key with another slot's data.
      const selected = await selectSlot(env, { manifest: null })
      if (selected.config) targetSlot = { dir: selected.dir, config: selected.config }
    } else {
      const slots = await listActive(env)
      targetSlot = slots[0] ?? null
    }
    if (targetSlot) {
      origin = targetSlot.config.vault
      workspaceSlug = targetSlot.config.workspaceSlug ?? null
      workspace = targetSlot.config.workspaceName ?? workspaceSlug ?? targetSlot.config.tenant
      const vaultScope = { vaultUrl: origin, workspaceSlug }

      try {
        const session = await openContext(env, { ...targetSlot, reason: "workspace" }, { observe: true })
        const signal = AbortSignal.timeout(REFRESH_HTTP_TIMEOUT_MS)

        const [meResult, pendingResult, mandatesResult] = await Promise.allSettled([
          session.api.request<Me>("GET", "/v1/me", undefined, { signal }),
          fetchPendingConditional(session.api, { signal }),
          listMandates(session, signal),
        ])

        if (meResult.status === "fulfilled") {
          online = true
          const me = meResult.value as Me & { frozen?: boolean; workspace?: { slug?: string; name?: string } }
          if (me.frozen === true) frozen = true
          if (me.workspace?.slug) workspaceSlug = me.workspace.slug
          if (me.workspace?.name) workspace = me.workspace.name
        }

        if (pendingResult.status === "fulfilled" && !pendingResult.value.notModified) {
          online = true
          const rawList = Array.isArray(pendingResult.value.data.pending) ? pendingResult.value.data.pending : []
          const list = normaliseWorkspacePending(rawList, session.context)
          for (const raw of list) {
            if (typeof raw !== "object" || raw === null) continue
            const e = raw as Record<string, unknown>
            if (typeof e.id !== "string" || typeof e.kind !== "string") continue
            const checkedUrl =
              (typeof e.url === "string" ? askUrl(e.url, vaultScope)?.url : null) ??
              (e.kind === "approval" || e.kind === "intake" || e.kind === "connect" || e.kind === "policy" || e.kind === "adoption"
                ? askUrlFor(vaultScope, e.kind, e.id)?.url ?? null
                : null)
            pending.push({
              id: e.id,
              kind: e.kind,
              title: typeof e.title === "string" ? e.title : `Pending ${e.kind}`,
              url: checkedUrl,
              expiresAt: typeof e.expiresAt === "string" ? e.expiresAt : null,
              bindingCode: typeof e.bindingCode === "string" ? e.bindingCode : null,
            })
          }
          pendingCount = pending.length
        }

        if (mandatesResult.status === "fulfilled") {
          online = true
          const live = mandatesResult.value.mandates.find((m) => m.state === "active" || m.state === "paused" || m.state === "tripped")
          if (live) {
            if (live.state === "tripped") tripped = true
            const todayTotal = live.today.read + live.today.change + live.today.send + live.today.delete
            const capTotal = live.caps.read + live.caps.change + live.caps.send + live.caps.delete
            mandate = {
              id: live.id,
              state: live.state,
              expiresAt: live.expiresAt,
              todayTotal,
              capTotal,
            }
          }
        }
      } catch {
        // Offline or unreadable key; write offline snapshot without throwing.
      }
    }
  } catch {
    // No enrolled slots yet.
  }

  const entry: CachedVaultState = {
    refreshedAt: new Date(now).toISOString(),
    online,
    origin,
    workspace,
    workspaceSlug,
    custody,
    frozen,
    pendingCount,
    pending,
    mandate,
    tripped,
  }

  try {
    writeWidgetCacheEntry(root, scopeKey, entry)
  } finally {
    rmSync(lockPath, { force: true })
  }

  return entry
}
