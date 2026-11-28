// Local YOLO session registry (<MEHEN_HOME>/yolo-sessions.json) and pure
// preset/duration/harness helpers. Keeps non-secret session metadata only
// (never secret values or raw command arguments) in a 0600 O_NOFOLLOW file so
// `mehen yolo stop`, `mehen yolo audit` and `mehen widget status` can inspect
// active and recent YOLO sessions offline in <5ms.

import { randomBytes } from "node:crypto"
import { closeSync, constants, fchmodSync, fstatSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, writeSync } from "node:fs"
import { dirname, join } from "node:path"
import { z } from "zod"
import { usageError } from "../errors.ts"
import { YOLO_DURATION_SECONDS, YOLO_PRESETS, type YoloDuration, type YoloPreset } from "../vault-extended.ts"

export const YOLO_SESSIONS_FILE = "yolo-sessions.json"
const MAX_STORED_SESSIONS = 100

export const YoloSessionStatsSchema = z.strictObject({
  calls: z.number().int().min(0).default(0),
  allowed: z.number().int().min(0).default(0),
  held: z.number().int().min(0).default(0),
  denied: z.number().int().min(0).default(0),
  guardBlocks: z.number().int().min(0).default(0),
})
export type YoloSessionStats = z.infer<typeof YoloSessionStatsSchema>

export const YoloSessionRecordSchema = z.strictObject({
  id: z.string().regex(/^ylo_[A-Za-z0-9_-]{6,64}$/),
  mandateId: z.string().nullable(),
  proposalId: z.string().nullable(),
  workspace: z.string().nullable(),
  workspaceSlug: z.string().nullable(),
  vaultUrl: z.string(),
  preset: z.enum(YOLO_PRESETS),
  duration: z.enum(["30m", "1h", "2h", "4h", "8h"]),
  onHold: z.enum(["wait", "deny"]),
  maxPerMinute: z.number().int().min(1),
  harness: z.string().max(64),
  project: z.string().nullable(),
  env: z.string().nullable(),
  items: z.array(z.string()),
  startedAt: z.iso.datetime(),
  expiresAt: z.iso.datetime(),
  endedAt: z.iso.datetime().nullable(),
  status: z.enum(["pending", "active", "stopped", "expired"]),
  pid: z.number().int().nullable(),
  stats: YoloSessionStatsSchema,
})
export type YoloSessionRecord = z.infer<typeof YoloSessionRecordSchema>

const YoloSessionsFileSchema = z.strictObject({
  v: z.literal(1),
  sessions: z.array(YoloSessionRecordSchema),
})

export function yoloSessionsPath(root: string): string {
  return join(root, YOLO_SESSIONS_FILE)
}

export function newYoloSessionId(): string {
  return `ylo_${randomBytes(9).toString("base64url")}`
}

export const YOLO_HARNESS_SHORTCUTS = ["claude", "codex", "pi", "opencode"] as const
export type YoloHarnessShortcut = (typeof YOLO_HARNESS_SHORTCUTS)[number]

// Expands built-in harness shortcuts into their bounded auto-approve invocation.
// These flags are ONLY applied inside a Mehen bounded YOLO session (ambient
// secrets scrubbed, --no-lease enforced, MEHEN_GUARD=block forced).
export function expandHarnessCommand(shortcut: string, extraArgs: readonly string[]): { harness: string; command: string[] } {
  switch (shortcut) {
    case "claude": {
      const hasFlag = extraArgs.includes("--dangerously-skip-permissions")
      return {
        harness: "claude",
        command: hasFlag ? ["claude", ...extraArgs] : ["claude", "--dangerously-skip-permissions", ...extraArgs],
      }
    }
    case "codex": {
      const hasFlag = extraArgs.includes("--full-auto")
      return {
        harness: "codex",
        command: hasFlag ? ["codex", ...extraArgs] : ["codex", "--full-auto", ...extraArgs],
      }
    }
    case "pi":
      return { harness: "pi", command: ["pi", ...extraArgs] }
    case "opencode":
      return { harness: "opencode", command: ["opencode", ...extraArgs] }
    default:
      return { harness: shortcut, command: [shortcut, ...extraArgs] }
  }
}

export function parseYoloDuration(raw: string | null, help: string): YoloDuration {
  if (raw === null) return "2h"
  const value = raw.trim().toLowerCase()
  if (Object.hasOwn(YOLO_DURATION_SECONDS, value)) return value as YoloDuration
  throw usageError(
    `--for must be one of 30m, 1h, 2h, 4h or 8h (strictly bounded to 30m..8h; unbounded durations such as ${JSON.stringify(raw)} are refused).`,
    help,
  )
}

export function parseYoloPreset(raw: string | null, help: string): YoloPreset {
  if (raw === null) return "dev"
  const value = raw.trim().toLowerCase()
  if ((YOLO_PRESETS as readonly string[]).includes(value)) return value as YoloPreset
  throw usageError(`--preset must be one of ${YOLO_PRESETS.join(", ")}, not ${JSON.stringify(raw)}.`, help)
}

export function parseOnHold(raw: string | null, isTty: boolean, help: string): "wait" | "deny" {
  if (raw === null) return isTty ? "wait" : "deny"
  const value = raw.trim().toLowerCase()
  if (value === "wait" || value === "deny") return value
  throw usageError(`--on-hold must be wait or deny, not ${JSON.stringify(raw)}.`, help)
}

export function parseMaxPerMinute(raw: string | null, defaultValue: number, help: string): number {
  if (raw === null) return defaultValue
  const value = /^\d+$/.test(raw.trim()) ? Number(raw.trim()) : Number.NaN
  if (!Number.isInteger(value) || value < 1 || value > 120) {
    throw usageError("--max-per-minute takes a whole number from 1 to 120.", help)
  }
  return value
}

export function readYoloSessions(root: string): YoloSessionRecord[] {
  const path = yoloSessionsPath(root)
  let bytes: Buffer
  try {
    const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW)
    try {
      if (!fstatSync(fd).isFile()) return []
      bytes = readFileSync(fd)
    } finally {
      closeSync(fd)
    }
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return []
    return []
  }
  try {
    const parsed = YoloSessionsFileSchema.safeParse(JSON.parse(bytes.toString("utf8")))
    return parsed.success ? parsed.data.sessions : []
  } catch {
    return []
  }
}

export function writeYoloSessions(root: string, sessions: readonly YoloSessionRecord[]): void {
  const path = yoloSessionsPath(root)
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  const trimmed = sessions.slice(-MAX_STORED_SESSIONS)
  const payload = `${JSON.stringify({ v: 1, sessions: trimmed }, null, 2)}\n`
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

export function upsertYoloSession(root: string, record: YoloSessionRecord): void {
  const existing = readYoloSessions(root).filter((s) => s.id !== record.id)
  writeYoloSessions(root, [...existing, record])
}

export function activeYoloSessions(root: string, now = Date.now()): YoloSessionRecord[] {
  return readYoloSessions(root).filter((s) => {
    if (s.status !== "active") return false
    const exp = Date.parse(s.expiresAt)
    return !Number.isFinite(exp) || exp > now
  })
}

export function formatDurationMs(ms: number): string {
  const totalSeconds = Math.max(0, Math.round(ms / 1000))
  if (totalSeconds < 60) return `${totalSeconds}s`
  const hours = Math.floor(totalSeconds / 3600)
  const minutes = Math.floor((totalSeconds % 3600) / 60)
  const seconds = totalSeconds % 60
  if (hours > 0) return minutes > 0 ? `${hours}h ${minutes}m` : `${hours}h`
  return seconds > 0 ? `${minutes}m ${seconds}s` : `${minutes}m`
}
