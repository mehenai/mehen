// Lightweight atomic guard counter file (<MEHEN_HOME>/guard-stats.json):
// updated ONLY on guard deny/warn decisions (zero I/O on the allow hot path)
// so sub-15ms widgets and usage summaries can read guard counts without
// scanning guard-events.jsonl. Never stores secrets or raw file paths.

import { randomBytes } from "node:crypto"
import { closeSync, constants, fchmodSync, fstatSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, writeSync } from "node:fs"
import { dirname, join } from "node:path"
import { z } from "zod"

export const GUARD_STATS_FILE = "guard-stats.json"

const HarnessCountSchema = z.strictObject({
  blocked: z.number().int().min(0),
  warned: z.number().int().min(0),
})

export const GuardStatsSchema = z.strictObject({
  day: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
  blocked: z.number().int().min(0),
  warned: z.number().int().min(0),
  lastAt: z.string().nullable(),
  lastTarget: z.string().max(96).nullable(),
  byHarness: z.record(z.string(), HarnessCountSchema),
})
export type GuardStats = z.infer<typeof GuardStatsSchema>

export function guardStatsPath(root: string): string {
  return join(root, GUARD_STATS_FILE)
}

export function utcDayKey(now: Date = new Date()): string {
  return now.toISOString().slice(0, 10)
}

export function emptyGuardStats(now: Date = new Date()): GuardStats {
  return {
    day: utcDayKey(now),
    blocked: 0,
    warned: 0,
    lastAt: null,
    lastTarget: null,
    byHarness: {},
  }
}

export function readGuardStats(root: string, now: Date = new Date()): GuardStats {
  const path = guardStatsPath(root)
  const today = utcDayKey(now)
  let raw: string
  try {
    const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW)
    try {
      if (!fstatSync(fd).isFile()) return emptyGuardStats(now)
      raw = readFileSync(fd, "utf8")
    } finally {
      closeSync(fd)
    }
  } catch {
    return emptyGuardStats(now)
  }
  try {
    const parsed = GuardStatsSchema.safeParse(JSON.parse(raw))
    if (!parsed.success) return emptyGuardStats(now)
    if (parsed.data.day !== today) {
      return {
        day: today,
        blocked: 0,
        warned: 0,
        lastAt: parsed.data.lastAt,
        lastTarget: parsed.data.lastTarget,
        byHarness: {},
      }
    }
    return parsed.data
  } catch {
    return emptyGuardStats(now)
  }
}

function writeGuardStatsAtomic(path: string, stats: GuardStats): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  const payload = `${JSON.stringify(GuardStatsSchema.parse(stats))}\n`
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

// Increments today's atomic counter for one guard deny/warn decision.
// `target` must be a non-secret rule/tool label (e.g. "read:secret-file"),
// never a secret value or raw file path.
export function recordGuardStat(
  root: string,
  input: { harness: string; action: "deny" | "warn"; target: string; now?: Date },
): GuardStats {
  const now = input.now ?? new Date()
  const current = readGuardStats(root, now)
  const harness = input.harness.slice(0, 32) || "unknown"
  const existingHarness = current.byHarness[harness] ?? { blocked: 0, warned: 0 }
  const next: GuardStats = {
    day: utcDayKey(now),
    blocked: current.blocked + (input.action === "deny" ? 1 : 0),
    warned: current.warned + (input.action === "warn" ? 1 : 0),
    lastAt: now.toISOString(),
    lastTarget: input.target.slice(0, 96),
    byHarness: {
      ...current.byHarness,
      [harness]: {
        blocked: existingHarness.blocked + (input.action === "deny" ? 1 : 0),
        warned: existingHarness.warned + (input.action === "warn" ? 1 : 0),
      },
    },
  }
  writeGuardStatsAtomic(guardStatsPath(root), next)
  return next
}
