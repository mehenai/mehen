// Usage analytics, audit chain verification, audit filtering/export, and
// bounded YOLO session mandate presets/durations shared by the vault,
// client SDK, and CLI.

import { z } from "zod"
import { PolicySlugSchema } from "./policy-mode.ts"
import type { MandateCaps, MandateClass } from "./mandate-terms.ts"

const Iso = z.iso.datetime()
const NonNegInt = z.number().int().nonnegative()
const DayKey = z.string().regex(/^\d{4}-\d{2}-\d{2}$/)

// ---------------------------------------------------------------- YOLO session mandates

export const YOLO_PRESETS = ["read-only", "dev", "ship"] as const
export const YoloPresetSchema = z.enum(YOLO_PRESETS)
export type YoloPreset = z.infer<typeof YoloPresetSchema>

export const YOLO_DURATIONS = ["30m", "1h", "2h", "4h", "8h"] as const
export const YoloDurationSchema = z.enum(YOLO_DURATIONS)
export type YoloDuration = z.infer<typeof YoloDurationSchema>

export const YOLO_DURATION_MINUTES: Readonly<Record<YoloDuration, number>> = {
  "30m": 30,
  "1h": 60,
  "2h": 120,
  "4h": 240,
  "8h": 480,
}

export const YOLO_DURATION_MS: Readonly<Record<YoloDuration, number>> = {
  "30m": 30 * 60_000,
  "1h": 60 * 60_000,
  "2h": 2 * 60 * 60_000,
  "4h": 4 * 60 * 60_000,
  "8h": 8 * 60 * 60_000,
}

export const YOLO_MAX_PER_MINUTE_MIN = 1
export const YOLO_MAX_PER_MINUTE_MAX = 120
export const YoloMaxPerMinuteSchema = z.number().int().min(YOLO_MAX_PER_MINUTE_MIN).max(YOLO_MAX_PER_MINUTE_MAX)
export const YoloSessionIdSchema = z.string().regex(/^[A-Za-z0-9:_-]{1,80}$/)

export type YoloPresetSpec = {
  preset: YoloPreset
  classes: MandateClass[]
  caps: MandateCaps
  defaultDuration: YoloDuration
  maxPerMinute: number
}

// Presets pre-fill bounded session drafts; human passkey signing is always
// required, and read-only and dev presets never permit delete.
export const YOLO_PRESET_DEFAULTS: Readonly<Record<YoloPreset, YoloPresetSpec>> = {
  "read-only": {
    preset: "read-only",
    classes: ["read"],
    caps: { read: 1000, change: 0, send: 0, delete: 0 },
    defaultDuration: "4h",
    maxPerMinute: 60,
  },
  dev: {
    preset: "dev",
    classes: ["change", "read"],
    caps: { read: 500, change: 100, send: 0, delete: 0 },
    defaultDuration: "2h",
    maxPerMinute: 30,
  },
  ship: {
    preset: "ship",
    classes: ["change", "read", "send"],
    caps: { read: 500, change: 200, send: 10, delete: 0 },
    defaultDuration: "4h",
    maxPerMinute: 15,
  },
}

export function isYoloDuration(value: string): value is YoloDuration {
  return (YOLO_DURATIONS as readonly string[]).includes(value)
}

export function yoloDurationMinutes(duration: YoloDuration): number {
  return YOLO_DURATION_MINUTES[duration]
}

export function yoloDurationMs(duration: YoloDuration): number {
  return YOLO_DURATION_MS[duration]
}

export function yoloPresetSpec(preset: YoloPreset): YoloPresetSpec {
  const base = YOLO_PRESET_DEFAULTS[preset]
  return {
    preset: base.preset,
    classes: [...base.classes],
    caps: { ...base.caps },
    defaultDuration: base.defaultDuration,
    maxPerMinute: base.maxPerMinute,
  }
}

export function yoloPresetClassesValid(preset: YoloPreset | undefined, classes: readonly MandateClass[]): boolean {
  if (preset === "read-only") return classes.every((c) => c === "read")
  if (preset === "dev") return !classes.includes("delete")
  return true
}

export const YoloMandateProposeSchema = z.strictObject({
  preset: YoloPresetSchema.default("dev"),
  duration: YoloDurationSchema.optional(),
  items: z.union([z.literal("all"), z.array(PolicySlugSchema).min(1).max(200)]).optional(),
  sessionId: YoloSessionIdSchema.optional(),
  maxPerMinute: YoloMaxPerMinuteSchema.optional(),
  note: z.string().min(1).max(200).optional(),
  reason: z.string().min(1).max(200).optional(),
})
export type YoloMandatePropose = z.input<typeof YoloMandateProposeSchema>
export type YoloMandateProposeParsed = z.infer<typeof YoloMandateProposeSchema>

export type YoloMandateProposalCreated = {
  id: string
  url: string
  expiresAt: string
  sessionId: string
  preset: YoloPreset
  duration: YoloDuration
  maxPerMinute: number
  existing?: true | undefined
}

export const YoloMandateRevokeSchema = z.strictObject({
  rev: z.number().int().min(1).optional(),
})
export type YoloMandateRevoke = z.infer<typeof YoloMandateRevokeSchema>

// ---------------------------------------------------------------- usage analytics

export const USAGE_RANGES = ["7d", "30d", "90d"] as const
export const UsageRangeSchema = z.enum(USAGE_RANGES)
export type UsageRange = z.infer<typeof UsageRangeSchema>

export const USAGE_RANGE_DAYS: Readonly<Record<UsageRange, 7 | 30 | 90>> = {
  "7d": 7,
  "30d": 30,
  "90d": 90,
}

export function usageRangeDays(range: UsageRange): 7 | 30 | 90 {
  return USAGE_RANGE_DAYS[range]
}

export function parseUsageRange(raw: string | number | null | undefined): UsageRange | null {
  if (raw === null || raw === undefined || raw === "") return "7d"
  if (raw === 7 || raw === "7" || raw === "7d") return "7d"
  if (raw === 30 || raw === "30" || raw === "30d") return "30d"
  if (raw === 90 || raw === "90" || raw === "90d") return "90d"
  return null
}

export const USAGE_OUTCOMES = ["allowed", "denied", "held", "error"] as const
export const UsageOutcomeSchema = z.enum(USAGE_OUTCOMES)
export type UsageOutcome = z.infer<typeof UsageOutcomeSchema>

function detailRecord(detail: string | Record<string, unknown> | null | undefined): Record<string, unknown> | null {
  if (!detail) return null
  if (typeof detail === "string") {
    try {
      const parsed: unknown = JSON.parse(detail)
      return typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)
        ? (parsed as Record<string, unknown>)
        : null
    } catch {
      return null
    }
  }
  return detail
}

// Maps any stored audit action + detail into the 4 rollup outcome buckets.
// Correctly classifies relay.echo and relay.upstream_error as "error" and
// refused item.fill / tripwires / mandate trips as "denied".
export function classifyAuditOutcome(action: string, detail?: string | Record<string, unknown> | null): UsageOutcome {
  const obj = detailRecord(detail)
  const outcome = typeof obj?.outcome === "string" ? obj.outcome : null

  if (
    action === "relay.upstream_error" ||
    action === "relay.echo" ||
    action === "management_guard.leftover" ||
    outcome === "error" ||
    outcome === "upstream_error" ||
    outcome === "scrubbed"
  ) {
    return "error"
  }

  if (
    action === "relay.deny" ||
    action === "relay.refuse" ||
    action === "relay.tripwire" ||
    action === "mandate.trip" ||
    outcome === "denied" ||
    (outcome !== null && outcome.startsWith("refused:"))
  ) {
    return "denied"
  }

  if (action === "approval.decide") {
    if (obj?.decision === "deny" || outcome === "denied") return "denied"
    return "allowed"
  }

  if (
    action === "approval.request" ||
    action.endsWith(".hold") ||
    outcome === "held" ||
    outcome === "pending"
  ) {
    return "held"
  }

  if (action === "approval.bundle" && typeof obj?.asked === "number" && obj.asked > 0) {
    return "held"
  }

  return "allowed"
}

export const UsageDaySchema = z.strictObject({
  day: DayKey,
  allowed: NonNegInt,
  denied: NonNegInt,
  held: NonNegInt,
  error: NonNegInt,
})
export type UsageDay = z.infer<typeof UsageDaySchema>

export const UsageTotalsSchema = z.strictObject({
  allowed: NonNegInt,
  denied: NonNegInt,
  held: NonNegInt,
  error: NonNegInt,
  total: NonNegInt,
})
export type UsageTotals = z.infer<typeof UsageTotalsSchema>

export const UsageTopItemSchema = z.strictObject({
  slug: z.string(),
  name: z.string(),
  total: NonNegInt,
  allowed: NonNegInt,
  denied: NonNegInt,
  held: NonNegInt,
  error: NonNegInt,
  lastUsedAt: Iso.nullable(),
  days: z.array(NonNegInt),
})
export type UsageTopItem = z.infer<typeof UsageTopItemSchema>

export const UsageActorKindSchema = z.enum(["device", "workload", "member", "system", "platform", "enrolment", "other"])
export type UsageActorKind = z.infer<typeof UsageActorKindSchema>

export const UsageTopActorSchema = z.strictObject({
  actor: z.string(),
  label: z.string(),
  kind: UsageActorKindSchema,
  total: NonNegInt,
  denied: NonNegInt,
  lastSeenAt: Iso.nullable(),
})
export type UsageTopActor = z.infer<typeof UsageTopActorSchema>

export const UsageApprovalsSchema = z.strictObject({
  approved: NonNegInt,
  denied: NonNegInt,
  expired: NonNegInt,
  pending: NonNegInt,
  medianMs: z.number().int().nonnegative().nullable(),
  p95Ms: z.number().int().nonnegative().nullable(),
})
export type UsageApprovals = z.infer<typeof UsageApprovalsSchema>

export const UsageMandateSchema = z.strictObject({
  id: z.string(),
  name: z.string(),
  rev: z.number().int().min(1),
  preset: YoloPresetSchema.optional(),
  expiresAt: Iso,
  paused: z.boolean(),
  counts: z.record(z.string(), NonNegInt),
  caps: z.record(z.string(), NonNegInt),
  maxPerMinute: z.number().int().positive().optional(),
})
export type UsageMandate = z.infer<typeof UsageMandateSchema>

export const UsageRunsSchema = z.strictObject({
  active: NonNegInt,
  recent: NonNegInt,
  placeholderRatio: z.number().min(0).max(1),
})
export type UsageRuns = z.infer<typeof UsageRunsSchema>

export const UsageHygieneReasonSchema = z.enum(["idle", "never-used", "review"])
export type UsageHygieneReason = z.infer<typeof UsageHygieneReasonSchema>

export const UsageHygieneItemSchema = z.strictObject({
  slug: z.string(),
  name: z.string(),
  reason: UsageHygieneReasonSchema,
  lastUsedAt: Iso.nullable(),
  status: z.string(),
})
export type UsageHygieneItem = z.infer<typeof UsageHygieneItemSchema>

export const UsageHygieneSchema = z.strictObject({
  idleCount: NonNegInt,
  neverUsedCount: NonNegInt,
  reviewCount: NonNegInt,
  items: z.array(UsageHygieneItemSchema),
})
export type UsageHygiene = z.infer<typeof UsageHygieneSchema>

export const UsageSummarySchema = z.strictObject({
  range: UsageRangeSchema,
  generatedAt: Iso,
  totals: UsageTotalsSchema,
  days: z.array(UsageDaySchema),
  topItems: z.array(UsageTopItemSchema),
  topActors: z.array(UsageTopActorSchema),
  approvals: UsageApprovalsSchema,
  mandates: z.array(UsageMandateSchema),
  runs: UsageRunsSchema,
  hygiene: UsageHygieneSchema,
})
export type UsageSummary = z.infer<typeof UsageSummarySchema>

// ---------------------------------------------------------------- audit verify & export

export const AuditVerifyFailureSchema = z.strictObject({
  seq: z.number().int().positive(),
  reason: z.string().min(1),
})
export type AuditVerifyFailure = z.infer<typeof AuditVerifyFailureSchema>

export const AuditVerifyResponseSchema = z.strictObject({
  verified: z.boolean(),
  checked: NonNegInt,
  headSeq: NonNegInt,
  headHash: z.string().nullable(),
  partial: z.boolean(),
  firstFailure: AuditVerifyFailureSchema.optional(),
})
export type AuditVerifyResponse = z.infer<typeof AuditVerifyResponseSchema>

export const AUDIT_EXPORT_FORMATS = ["ndjson", "json", "csv"] as const
export const AuditExportFormatSchema = z.enum(AUDIT_EXPORT_FORMATS)
export type AuditExportFormat = z.infer<typeof AuditExportFormatSchema>

export const AUDIT_SCOPES = ["self", "workspace"] as const
export const AuditScopeSchema = z.enum(AUDIT_SCOPES)
export type AuditScope = z.infer<typeof AuditScopeSchema>
