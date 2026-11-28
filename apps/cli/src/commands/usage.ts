// mehen usage: clean terminal analytics for credential calls, sparklines,
// top credentials, approval SLA, active YOLO/mandate burn-down, hygiene
// alerts and local guard counters. Zero em/en dashes.

import { EXIT } from "@mehen/protocol/api"
import type { Command } from "../command.ts"
import { CliError, usageError } from "../errors.ts"
import { resolveHome } from "../home.ts"
import { printJson, printLine, table } from "../output.ts"
import { openSession } from "../session.ts"
import { type Text, colourEnabled, segments, styler, visibleText } from "../tty.ts"
import { VaultApiError } from "../vault-api.ts"
import { type UsageSummary, fetchUsage } from "../vault-extended.ts"
import { readGuardStats } from "../widget/stats.ts"

const USAGE = "mehen usage [--days 7|30|90] [--scope self|workspace] [--json]"
const HELP = "mehen usage --help"

const SPARK_BLOCKS = [" ", "\u2581", "\u2582", "\u2583", "\u2584", "\u2585", "\u2586", "\u2587", "\u2588"] as const

export function sparkline(values: readonly number[]): string {
  if (values.length === 0) return "-"
  const max = Math.max(...values, 0)
  if (max === 0) return "\u2581".repeat(values.length)
  return values
    .map((v) => {
      if (v <= 0) return SPARK_BLOCKS[0]
      const idx = Math.max(1, Math.min(8, Math.round((v / max) * 8)))
      return SPARK_BLOCKS[idx]!
    })
    .join("")
}

export function formatSlaMs(ms: number | null): string {
  if (ms === null || !Number.isFinite(ms) || ms < 0) return "-"
  if (ms < 1000) return `${Math.round(ms)}ms`
  const sec = Math.round(ms / 1000)
  if (sec < 60) return `${sec}s`
  const min = Math.floor(sec / 60)
  const rem = sec % 60
  if (min < 60) return rem > 0 ? `${min}m ${rem}s` : `${min}m`
  const hrs = Math.floor(min / 60)
  const remMin = min % 60
  return remMin > 0 ? `${hrs}h ${remMin}m` : `${hrs}h`
}

function parseDays(raw: string | null): 7 | 30 | 90 {
  if (raw === null) return 7
  const clean = raw.trim().replace(/d$/i, "")
  if (clean === "7") return 7
  if (clean === "30") return 30
  if (clean === "90") return 90
  throw usageError("--days must be 7, 30 or 90.", HELP)
}

export function renderUsageLines(
  summary: UsageSummary,
  guard: { blocked: number; warned: number },
  s: ReturnType<typeof styler>,
): Text[] {
  const lines: Text[] = []
  const dailyTotals = summary.days.map((d) => d.allowed + d.denied + d.held + d.error)
  const spark = sparkline(dailyTotals)
  const total = summary.totals.total || dailyTotals.reduce((a, b) => a + b, 0)

  lines.push(segments(s.bold(`Mehen Usage (${summary.range})`)))
  lines.push(
    segments(
      `  calls:     ${total} total (`,
      s.ok(`${summary.totals.allowed} allowed`),
      ", ",
      s.warn(`${summary.totals.held} held`),
      ", ",
      summary.totals.denied > 0 ? s.danger(`${summary.totals.denied} denied`) : `${summary.totals.denied} denied`,
      ", ",
      summary.totals.error > 0 ? s.danger(`${summary.totals.error} error`) : `${summary.totals.error} error`,
      ")",
    ),
  )
  lines.push(`  trend:     ${spark}  (${summary.days.length}d)`)

  const ap = summary.approvals
  lines.push(
    `  approvals: ${ap.approved} approved, ${ap.denied} denied, ${ap.expired} expired, ${ap.pending} pending (median ${formatSlaMs(ap.medianMs)}, p95 ${formatSlaMs(ap.p95Ms)})`,
  )

  const h = summary.hygiene
  const hygieneTotal = h.idleCount + h.neverUsedCount + h.reviewCount
  lines.push(
    segments(
      "  hygiene:   ",
      hygieneTotal > 0 ? s.warn(`${hygieneTotal} attention`) : s.ok("0 issues"),
      ` (${h.idleCount} idle, ${h.neverUsedCount} never-used, ${h.reviewCount} review)`,
    ),
  )

  const ratio = summary.runs.active > 0 || summary.runs.recent > 0 ? `${Math.round(summary.runs.placeholderRatio * 100)}% placeholder` : "n/a"
  lines.push(`  runs:      ${summary.runs.active} active, ${summary.runs.recent} recent (${ratio})`)
  lines.push(
    segments(
      "  guard:     ",
      guard.blocked > 0 ? s.warn(`${guard.blocked} blocked today`) : "0 blocked today",
      `, ${guard.warned} warned`,
    ),
  )

  if (summary.topItems.length > 0) {
    lines.push("")
    lines.push(segments(s.bold("Top credentials")))
    const rows: Text[][] = [["CREDENTIAL", "CALLS", "ALLOWED", "HELD", "DENIED", "TREND", "LAST USED"]]
    for (const item of summary.topItems.slice(0, 10)) {
      rows.push([
        visibleText(item.slug),
        String(item.total),
        String(item.allowed),
        String(item.held),
        item.denied > 0 ? s.danger(String(item.denied)) : "0",
        sparkline(item.days),
        item.lastUsedAt ? item.lastUsedAt.slice(0, 10) : "never",
      ])
    }
    for (const row of table(rows)) lines.push(row)
  }

  if (summary.mandates.length > 0) {
    lines.push("")
    lines.push(segments(s.bold("Active mandates / YOLO")))
    const rows: Text[][] = [["MANDATE", "PRESET", "STATE", "USAGE", "EXPIRES"]]
    for (const m of summary.mandates) {
      const parts = Object.entries(m.caps)
        .filter(([, cap]) => cap > 0)
        .map(([cls, cap]) => `${cls} ${m.counts[cls] ?? 0}/${cap}`)
      rows.push([
        visibleText(m.id),
        visibleText(m.preset ?? "standard"),
        m.paused ? s.warn("paused") : s.ok("active"),
        parts.join(", ") || "-",
        m.expiresAt ? m.expiresAt.slice(0, 16).replace("T", " ") : "-",
      ])
    }
    for (const row of table(rows)) lines.push(row)
  }

  return lines
}

export const usageCommand: Command = {
  summary: "show credential usage analytics, sparklines, approval SLA, active mandates and hygiene counts (mehen usage [--days 7|30|90])",
  spec: {
    usage: USAGE,
    flags: {
      days: { type: "string" },
      scope: { type: "string" },
    },
    positionals: { min: 0, max: 0 },
  },
  examples: [["usage"], ["usage", "--days", "30"], ["usage", "--days", "90", "--json"]],
  notes: [
    "Shows calls, outcomes, daily sparkline, top credentials, approval decision SLA (median and p95), active YOLO/mandate burn-down, hygiene alerts and local guard counters.",
    "By default shows this device's usage on /v1/usage. Pass `--scope workspace` on a machine granted workspace auditRead scope.",
  ],
  async run({ args, json, env }) {
    const days = parseDays(args.string("days"))
    const scopeRaw = args.string("scope")
    if (scopeRaw !== null && scopeRaw !== "self" && scopeRaw !== "workspace") {
      throw usageError("--scope must be self or workspace.", HELP)
    }
    const scope = (scopeRaw as "self" | "workspace" | null) ?? undefined
    const session = await openSession(env)

    let summary: UsageSummary
    try {
      summary = await fetchUsage(session.api, { days, ...(scope ? { scope } : {}) })
    } catch (error) {
      if (error instanceof VaultApiError && error.status === 404) {
        throw new CliError("not_found", "This vault does not expose /v1/usage yet.", {
          say: "Upgrade the vault or check usage in the web UI.",
        })
      }
      throw error
    }

    let guard = { blocked: 0, warned: 0 }
    try {
      const stats = readGuardStats(resolveHome(env).root)
      guard = { blocked: stats.blocked, warned: stats.warned }
    } catch {
      // Best effort local guard counter read.
    }

    if (json) {
      printJson({ ...summary, localGuard: guard })
      return EXIT.ok
    }

    const s = styler(colourEnabled(process.stdout, env))
    for (const line of renderUsageLines(summary, guard, s)) printLine(line)
    return EXIT.ok
  },
}
