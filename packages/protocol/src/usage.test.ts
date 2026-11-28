import { describe, expect, it } from "bun:test"
import {
  AuditExportFormatSchema,
  AuditScopeSchema,
  AuditVerifyResponseSchema,
  MandateTermsSchema,
  UsageRangeSchema,
  UsageSummarySchema,
  WorkspaceDeviceScopeSchema,
  YoloDurationSchema,
  YoloMandateProposeSchema,
  YoloPresetSchema,
  classifyAuditOutcome,
  isYoloDuration,
  parseUsageRange,
  scopeChangeIsNarrowing,
  usageRangeDays,
  yoloDurationMinutes,
  yoloDurationMs,
  yoloPresetClassesValid,
  yoloPresetSpec,
} from "./index.ts"

describe("usage analytics protocol schemas and helpers", () => {
  it("parses ranges and maps them to day counts", () => {
    expect(UsageRangeSchema.parse("7d")).toBe("7d")
    expect(UsageRangeSchema.parse("30d")).toBe("30d")
    expect(UsageRangeSchema.parse("90d")).toBe("90d")
    expect(UsageRangeSchema.safeParse("14d").success).toBe(false)
    expect(usageRangeDays("7d")).toBe(7)
    expect(usageRangeDays("30d")).toBe(30)
    expect(usageRangeDays("90d")).toBe(90)
    expect(parseUsageRange(undefined)).toBe("7d")
    expect(parseUsageRange("")).toBe("7d")
    expect(parseUsageRange(7)).toBe("7d")
    expect(parseUsageRange("30")).toBe("30d")
    expect(parseUsageRange("90d")).toBe("90d")
    expect(parseUsageRange("365")).toBeNull()
  })

  it("classifies audit actions and details into the four outcome buckets", () => {
    expect(classifyAuditOutcome("relay.allow", { outcome: "allowed" })).toBe("allowed")
    expect(classifyAuditOutcome("mandate.use", { outcome: "allowed" })).toBe("allowed")
    expect(classifyAuditOutcome("relay.upstream_error", { status: 502 })).toBe("error")
    expect(classifyAuditOutcome("relay.echo", { outcome: "scrubbed" })).toBe("error")
    expect(classifyAuditOutcome("management_guard.leftover", {})).toBe("error")
    expect(classifyAuditOutcome("relay.deny", {})).toBe("denied")
    expect(classifyAuditOutcome("relay.refuse", { outcome: "refused:forbidden" })).toBe("denied")
    expect(classifyAuditOutcome("item.fill", { outcome: "refused:rate_limited" })).toBe("denied")
    expect(classifyAuditOutcome("mandate.trip", {})).toBe("denied")
    expect(classifyAuditOutcome("approval.decide", { decision: "deny" })).toBe("denied")
    expect(classifyAuditOutcome("approval.decide", { decision: "approve" })).toBe("allowed")
    expect(classifyAuditOutcome("approval.request", {})).toBe("held")
    expect(classifyAuditOutcome("relay.hold", {})).toBe("held")
    expect(classifyAuditOutcome("approval.bundle", { asked: 2 })).toBe("held")
    expect(classifyAuditOutcome("approval.bundle", { asked: 0 })).toBe("allowed")
    expect(classifyAuditOutcome("relay.refuse", JSON.stringify({ outcome: "refused:policy_denied" }))).toBe("denied")
  })

  it("validates UsageSummary and AuditVerifyResponse strictly", () => {
    const summary = UsageSummarySchema.parse({
      range: "7d",
      generatedAt: "2026-11-28T00:00:00.000Z",
      totals: { allowed: 12, denied: 2, held: 1, error: 1, total: 16 },
      days: [{ day: "2026-11-28", allowed: 12, denied: 2, held: 1, error: 1 }],
      topItems: [{ slug: "github", name: "github", total: 10, allowed: 8, denied: 1, held: 1, error: 0, lastUsedAt: "2026-11-28T00:00:00.000Z", days: [10] }],
      topActors: [{ actor: "device:dev_1", label: "laptop", kind: "device", total: 10, denied: 1, lastSeenAt: "2026-11-28T00:00:00.000Z" }],
      approvals: { approved: 3, denied: 1, expired: 0, pending: 1, medianMs: 1200, p95Ms: 4500 },
      mandates: [{ id: "mdt_1", name: "laptop", rev: 2, preset: "dev", expiresAt: "2026-11-28T02:00:00.000Z", paused: false, counts: { read: 5 }, caps: { read: 500 }, maxPerMinute: 30 }],
      runs: { active: 1, recent: 4, placeholderRatio: 0.75 },
      hygiene: { idleCount: 1, neverUsedCount: 1, reviewCount: 0, items: [{ slug: "old-key", name: "old-key", reason: "idle", lastUsedAt: "2026-09-01T00:00:00.000Z", status: "active" }] },
    })
    expect(summary.totals.total).toBe(16)
    expect(UsageSummarySchema.safeParse({ ...summary, extraField: 1 }).success).toBe(false)

    expect(AuditVerifyResponseSchema.parse({
      verified: true,
      checked: 42,
      headSeq: 42,
      headHash: "abc123",
      partial: false,
    })).toMatchObject({ verified: true, checked: 42 })

    expect(AuditVerifyResponseSchema.parse({
      verified: false,
      checked: 10,
      headSeq: 42,
      headHash: "abc123",
      partial: false,
      firstFailure: { seq: 11, reason: "hash mismatch" },
    })).toMatchObject({ verified: false, firstFailure: { seq: 11, reason: "hash mismatch" } })

    expect(AuditExportFormatSchema.parse("ndjson")).toBe("ndjson")
    expect(AuditExportFormatSchema.parse("csv")).toBe("csv")
    expect(AuditScopeSchema.parse("self")).toBe("self")
    expect(AuditScopeSchema.parse("workspace")).toBe("workspace")
  })
})

describe("YOLO session mandate helpers and constraints", () => {
  it("validates presets, durations, and class safety rules", () => {
    expect(YoloPresetSchema.options).toEqual(["read-only", "dev", "ship"])
    expect(YoloDurationSchema.options).toEqual(["30m", "1h", "2h", "4h", "8h"])
    expect(isYoloDuration("30m")).toBe(true)
    expect(isYoloDuration("24h")).toBe(false)
    expect(yoloDurationMinutes("30m")).toBe(30)
    expect(yoloDurationMinutes("8h")).toBe(480)
    expect(yoloDurationMs("2h")).toBe(2 * 60 * 60_000)

    expect(yoloPresetSpec("read-only")).toMatchObject({ classes: ["read"], maxPerMinute: 60 })
    expect(yoloPresetSpec("dev")).toMatchObject({ classes: ["change", "read"], maxPerMinute: 30 })
    expect(yoloPresetSpec("ship")).toMatchObject({ classes: ["change", "read", "send"], maxPerMinute: 15 })

    expect(yoloPresetClassesValid("read-only", ["read"])).toBe(true)
    expect(yoloPresetClassesValid("read-only", ["read", "change"])).toBe(false)
    expect(yoloPresetClassesValid("read-only", ["read", "delete"])).toBe(false)
    expect(yoloPresetClassesValid("dev", ["read", "change"])).toBe(true)
    expect(yoloPresetClassesValid("dev", ["read", "delete"])).toBe(false)
    expect(yoloPresetClassesValid("ship", ["read", "change", "send"])).toBe(true)
  })

  it("enforces preset class safety and burst bounds in MandateTermsSchema and YoloMandateProposeSchema", () => {
    const base = {
      device: "dev_abc1234567",
      items: "all" as const,
      caps: { read: 100, change: 50, send: 0, delete: 0 },
      ttlDays: 1 as const,
      schedule: null,
      note: "YOLO session",
    }

    expect(MandateTermsSchema.safeParse({ ...base, classes: ["read"], caps: { read: 100, change: 0, send: 0, delete: 0 }, preset: "read-only", duration: "1h", maxPerMinute: 30, sessionId: "yolo-1" }).success).toBe(true)
    expect(MandateTermsSchema.safeParse({ ...base, classes: ["change", "read"], preset: "read-only", duration: "1h" }).success).toBe(false)
    expect(MandateTermsSchema.safeParse({ ...base, classes: ["delete", "read"], preset: "dev", duration: "2h", caps: { read: 100, change: 0, send: 0, delete: 1 } }).success).toBe(false)
    expect(MandateTermsSchema.safeParse({ ...base, classes: ["read"], caps: { read: 100, change: 0, send: 0, delete: 0 }, preset: "dev", duration: "2h", maxPerMinute: 0 }).success).toBe(false)
    expect(MandateTermsSchema.safeParse({ ...base, classes: ["read"], caps: { read: 100, change: 0, send: 0, delete: 0 }, preset: "dev", duration: "2h", maxPerMinute: 121 }).success).toBe(false)

    expect(YoloMandateProposeSchema.parse({})).toEqual({ preset: "dev" })
    expect(YoloMandateProposeSchema.parse({ preset: "ship", duration: "4h", maxPerMinute: 45, sessionId: "cli-sess-1" })).toEqual({
      preset: "ship",
      duration: "4h",
      maxPerMinute: 45,
      sessionId: "cli-sess-1",
    })
    expect(YoloMandateProposeSchema.safeParse({ duration: "12h" }).success).toBe(false)
    expect(YoloMandateProposeSchema.safeParse({ maxPerMinute: 500 }).success).toBe(false)
  })

  it("treats granting auditRead as a widening device scope change", () => {
    const before = WorkspaceDeviceScopeSchema.parse({
      tags: [],
      projects: [],
      maxEnvironment: "unprotected",
      modes: ["relay"],
      privateCredentials: false,
    })
    const widened = WorkspaceDeviceScopeSchema.parse({ ...before, auditRead: true })
    expect(scopeChangeIsNarrowing(before, widened)).toBe(false)
    expect(scopeChangeIsNarrowing(widened, before)).toBe(true)
    expect(scopeChangeIsNarrowing(widened, { ...widened })).toBe(true)
  })
})
