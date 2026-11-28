// mehen watch: live stream of pending approvals, vault audit events (using
// ETag If-None-Match conditional polling) and local guard-events.jsonl, with
// optional safe native desktop notifications (--notify, --notify-guard).

import { EXIT } from "@mehen/protocol/api"
import { type AskUrl, askUrl, askUrlFor } from "../ask.ts"
import type { Command } from "../command.ts"
import type { Env } from "../config.ts"
import { usageError } from "../errors.ts"
import { resolveHome } from "../home.ts"
import { type GuardEvent, guardLogPath, readGuardLog } from "../hook/guard-log.ts"
import { parseSince } from "../mandate-operations.ts"
import { normaliseWorkspacePending } from "../pending-workspace.ts"
import { note, printJson, printLine } from "../output.ts"
import { type VaultSession, openSession } from "../session.ts"
import { colourEnabled, segments, styler, visibleText } from "../tty.ts"
import { VaultApiError } from "../vault-api.ts"
import {
  type AuditEntry,
  auditEntryIsoTime,
  classifyAuditOutcome,
  fetchAudit,
  fetchPendingConditional,
} from "../vault-extended.ts"
import { type DesktopNotification, sendDesktopNotification } from "../widget/notify.ts"
import type { ServerPendingEntry } from "./pending.ts"

const USAGE =
  "mehen watch [--notify] [--notify-guard] [--interval <seconds>] [--pending-only] [--item <slug>] [--since <5m|iso>] [--once] [--json]"
const HELP = "mehen watch --help"

export type WatchEvent =
  | {
      type: "pending"
      id: string
      kind: string
      title: string
      item: string | null
      bindingCode: string | null
      url: AskUrl | null
      expiresAt: string | null
    }
  | {
      type: "audit"
      seq: number
      at: string
      actor: string
      action: string
      target: string | null
      outcome: string
    }
  | {
      type: "guard"
      at: string
      harness: string
      tool: string
      rule: string
      action: "deny" | "warn"
    }

export type WatchRunDeps = {
  openSession?: (env: Env) => Promise<VaultSession>
  notify?: (notification: DesktopNotification) => { sent: boolean }
  sleep?: (ms: number, signal?: AbortSignal) => Promise<void>
  signal?: AbortSignal
  emit?: (event: WatchEvent) => void
}

function parseIntervalSeconds(raw: string | null): number {
  if (raw === null) return 3
  const n = /^\d+(?:\.\d+)?$/.test(raw.trim()) ? Number(raw.trim()) : Number.NaN
  if (!Number.isFinite(n) || n < 0.5 || n > 60) {
    throw usageError("--interval takes seconds from 0.5 to 60.", HELP)
  }
  return n
}

function defaultSleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) return Promise.resolve()
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort)
      resolve()
    }, ms)
    const onAbort = () => {
      clearTimeout(timer)
      resolve()
    }
    signal?.addEventListener("abort", onAbort, { once: true })
  })
}

function extractPendingEntries(raw: unknown): ServerPendingEntry[] {
  if (!Array.isArray(raw)) return []
  const out: ServerPendingEntry[] = []
  for (const item of raw) {
    if (typeof item !== "object" || item === null) continue
    const e = item as Record<string, unknown>
    if (typeof e.id === "string" && typeof e.kind === "string") {
      out.push(e as unknown as ServerPendingEntry)
    }
  }
  return out
}

function safePendingUrl(entry: ServerPendingEntry, vaultScope: { vaultUrl: string; workspaceSlug: string | null }): AskUrl | null {
  const checked = entry.url ? askUrl(entry.url, vaultScope) : null
  if (checked) return checked.url
  if (entry.kind === "intake" || entry.kind === "connect" || entry.kind === "approval" || entry.kind === "policy" || entry.kind === "adoption") {
    return askUrlFor(vaultScope, entry.kind, entry.id)?.url ?? null
  }
  return null
}

function printWatchEvent(event: WatchEvent, json: boolean, s: ReturnType<typeof styler>): void {
  if (json) {
    printJson(event)
    return
  }
  if (event.type === "pending") {
    const code = event.bindingCode ? ` [code ${visibleText(event.bindingCode)}]` : ""
    const link = event.url ? ` ${event.url}` : ""
    printLine(
      segments(
        s.warn("PENDING"),
        ` ${visibleText(event.kind)} ${visibleText(event.id)}: ${visibleText(event.title)}${code}${link}`,
      ),
    )
    return
  }
  if (event.type === "guard") {
    const badge = event.action === "deny" ? s.danger("GUARD BLOCK") : s.warn("GUARD WARN")
    printLine(
      segments(
        badge,
        ` ${event.at.slice(11, 19)} ${visibleText(event.harness)} ${visibleText(event.tool)} (${visibleText(event.rule)})`,
      ),
    )
    return
  }
  const badge =
    event.outcome === "alert" || event.outcome === "refused"
      ? s.danger(event.outcome.toUpperCase())
      : event.outcome === "pending"
        ? s.warn("HELD")
        : event.outcome === "auto"
          ? s.accent("AUTO")
          : s.ok("OK")
  printLine(
    segments(
      badge,
      ` #${event.seq} ${event.at.slice(11, 19)} ${visibleText(event.action)} ${visibleText(event.target ?? "-")} (${visibleText(event.actor)})`,
    ),
  )
}

export async function runWatchLoop(
  options: {
    notify: boolean
    notifyGuard: boolean
    intervalSec: number
    pendingOnly: boolean
    item?: string
    sinceIso?: string
    once: boolean
    json: boolean
  },
  env: Env,
  deps: WatchRunDeps = {},
): Promise<{ pendingSeen: number; auditSeen: number; guardSeen: number }> {
  const session = await (deps.openSession ?? openSession)(env)
  const vaultScope = { vaultUrl: session.vaultUrl, workspaceSlug: session.config.workspaceSlug ?? null }
  const notifyFn =
    deps.notify ??
    ((n: DesktopNotification) => sendDesktopNotification(n, { env }))
  const sleepFn = deps.sleep ?? defaultSleep
  const s = styler(colourEnabled(process.stdout, env))
  const emitEvent =
    deps.emit ??
    ((ev: WatchEvent) => {
      printWatchEvent(ev, options.json, s)
    })

  const controller = new AbortController()
  const externalSignal = deps.signal
  if (externalSignal) {
    if (externalSignal.aborted) controller.abort()
    else externalSignal.addEventListener("abort", () => controller.abort(), { once: true })
  }
  const onSig = () => controller.abort()
  process.on("SIGINT", onSig)
  process.on("SIGTERM", onSig)

  const seenPending = new Set<string>()
  const seenAudit = new Set<number>()
  let lastAuditSeq: number | undefined
  let pendingEtag: string | undefined
  let auditEtag: string | undefined
  let auditSupported = !options.pendingOnly

  let guardPath: string | null = null
  let guardCursor = 0
  try {
    guardPath = guardLogPath(resolveHome(env).root)
    // Only stream new guard events from start unless --since was requested.
    const initialGuards = readGuardLog(guardPath)
    if (options.sinceIso) {
      const sinceMs = Date.parse(options.sinceIso)
      guardCursor = initialGuards.findIndex((g) => Date.parse(g.at) >= sinceMs)
      if (guardCursor === -1) guardCursor = initialGuards.length
    } else {
      guardCursor = initialGuards.length
    }
  } catch {
    guardPath = null
  }

  let pendingSeen = 0
  let auditSeen = 0
  let guardSeen = 0

  if (!options.json && !options.once) {
    note(`Watching ${session.vaultUrl} (interval ${options.intervalSec}s${options.notify ? ", desktop alerts on" : ""}; Ctrl-C to stop)...`)
  }

  try {
    while (!controller.signal.aborted) {
      // 1. Poll /v1/pending with ETag If-None-Match.
      try {
        const res = await fetchPendingConditional(session.api, {
          ...(pendingEtag ? { ifNoneMatch: pendingEtag } : {}),
          signal: controller.signal,
        })
        if (res.etag) pendingEtag = res.etag
        if (!res.notModified) {
          const normalised = Array.isArray(res.data.pending) ? normaliseWorkspacePending(res.data.pending, session.context) : []
          const entries = extractPendingEntries(normalised)
          for (const entry of entries) {
            if (options.item && entry.item !== options.item) continue
            if (seenPending.has(entry.id)) continue
            seenPending.add(entry.id)
            pendingSeen++
            const url = safePendingUrl(entry, vaultScope)
            const title = entry.title ?? `Pending ${entry.kind}`
            const ev: WatchEvent = {
              type: "pending",
              id: entry.id,
              kind: entry.kind,
              title,
              item: entry.item ?? null,
              bindingCode: entry.bindingCode ?? null,
              url,
              expiresAt: entry.expiresAt ?? null,
            }
            emitEvent(ev)
            if (options.notify) {
              const codeText = entry.bindingCode ? ` (code ${entry.bindingCode})` : ""
              notifyFn({
                title: `Mehen: ${entry.kind} needs approval`,
                body: `${title}${codeText}`,
                urgency: "normal",
                group: `mehen-pending-${entry.id}`,
                url,
                urlPurpose: "ask",
                vault: vaultScope,
              })
            }
          }
        }
      } catch (error) {
        if (controller.signal.aborted) break
        if (!(error instanceof VaultApiError && error.status === 404)) {
          if (!options.json) note(`mehen watch: pending poll error: ${error instanceof Error ? error.message : String(error)}`)
        }
      }

      // 2. Poll /v1/audit with ETag If-None-Match + `after` cursor.
      if (auditSupported && !controller.signal.aborted) {
        try {
          const res = await fetchAudit(
            session.api,
            {
              limit: 50,
              ...(options.item ? { item: options.item } : {}),
              ...(lastAuditSeq !== undefined ? { after: lastAuditSeq } : options.sinceIso ? { since: options.sinceIso } : {}),
            },
            {
              ...(auditEtag ? { ifNoneMatch: auditEtag } : {}),
              signal: controller.signal,
            },
          )
          if (res.etag) auditEtag = res.etag
          if (!res.notModified) {
            const ordered: AuditEntry[] = [...res.data.entries].sort((a, b) => a.seq - b.seq)
            for (const entry of ordered) {
              if (lastAuditSeq === undefined || entry.seq > lastAuditSeq) lastAuditSeq = entry.seq
              if (seenAudit.has(entry.seq)) continue
              seenAudit.add(entry.seq)
              auditSeen++
              const outcome = entry.outcome ?? classifyAuditOutcome(entry.action, entry.detail)
              const ev: WatchEvent = {
                type: "audit",
                seq: entry.seq,
                at: auditEntryIsoTime(entry.at),
                actor: entry.actor,
                action: entry.action,
                target: entry.target ?? null,
                outcome,
              }
              emitEvent(ev)
              if (options.notify && outcome === "alert") {
                notifyFn({
                  title: `Mehen alert: ${entry.action}`,
                  body: `${entry.target ?? "vault"} (${entry.actor})`,
                  urgency: "critical",
                  group: `mehen-alert-${entry.seq}`,
                  url: `${session.vaultUrl}/widget`,
                  urlPurpose: "widget",
                  vault: vaultScope,
                })
              }
            }
          }
        } catch (error) {
          if (controller.signal.aborted) break
          if (error instanceof VaultApiError && error.status === 404) {
            auditSupported = false
          } else if (!options.json) {
            note(`mehen watch: audit poll error: ${error instanceof Error ? error.message : String(error)}`)
          }
        }
      }

      // 3. Tail local guard-events.jsonl.
      if (guardPath !== null && !controller.signal.aborted) {
        try {
          const allGuards: GuardEvent[] = readGuardLog(guardPath)
          if (allGuards.length < guardCursor) guardCursor = 0
          const fresh = allGuards.slice(guardCursor)
          guardCursor = allGuards.length
          for (const g of fresh) {
            guardSeen++
            const ev: WatchEvent = {
              type: "guard",
              at: g.at,
              harness: g.harness,
              tool: g.tool,
              rule: g.rule,
              action: g.action,
            }
            emitEvent(ev)
            if (options.notifyGuard && g.action === "deny") {
              notifyFn({
                title: "Mehen Guard blocked a tool call",
                body: `${g.harness} ${g.tool} (${g.rule})`,
                urgency: "normal",
                group: "mehen-guard",
              })
            }
          }
        } catch {
          // Non-fatal if guard log rotates mid-read.
        }
      }

      if (options.once) break
      await sleepFn(Math.round(options.intervalSec * 1000), controller.signal)
    }
  } finally {
    process.off("SIGINT", onSig)
    process.off("SIGTERM", onSig)
  }

  return { pendingSeen, auditSeen, guardSeen }
}

export const watchCommand: Command = {
  summary: "stream live pending approvals, vault audit events and local guard blocks, with optional native desktop notifications (mehen watch [--notify])",
  spec: {
    usage: USAGE,
    flags: {
      notify: { type: "boolean" },
      "notify-guard": { type: "boolean" },
      interval: { type: "string" },
      "pending-only": { type: "boolean" },
      item: { type: "string" },
      since: { type: "string" },
      once: { type: "boolean" },
    },
    positionals: { min: 0, max: 0 },
  },
  examples: [
    ["watch"],
    ["watch", "--notify", "--interval", "3"],
    ["watch", "--notify", "--notify-guard", "--pending-only"],
    ["watch", "--once", "--json"],
  ],
  notes: [
    "Uses ETag If-None-Match conditional polling on /v1/pending and /v1/audit so idle watches cost minimal bandwidth and zero redraws.",
    "`--notify` sends safe native desktop alerts (terminal-notifier or argv-only osascript on macOS; notify-send on Linux) with askUrl()-validated click links.",
    "`--notify-guard` also alerts when local Mehen Guard blocks an agent from reading or writing a secret file.",
  ],
  async run({ args, json, env }) {
    const intervalSec = parseIntervalSeconds(args.string("interval"))
    const sinceRaw = args.string("since")
    const sinceIso = sinceRaw !== null ? new Date(parseSince(sinceRaw, "--since", HELP)).toISOString() : undefined
    const tally = await runWatchLoop(
      {
        notify: args.bool("notify"),
        notifyGuard: args.bool("notify-guard"),
        intervalSec,
        pendingOnly: args.bool("pending-only"),
        ...(args.string("item") ? { item: args.string("item")! } : {}),
        ...(sinceIso ? { sinceIso } : {}),
        once: args.bool("once"),
        json,
      },
      env,
    )
    if (!json && !args.bool("once")) {
      note(`mehen watch stopped (${tally.pendingSeen} pending, ${tally.auditSeen} audit, ${tally.guardSeen} guard events seen).`)
    }
    return EXIT.ok
  },
}
