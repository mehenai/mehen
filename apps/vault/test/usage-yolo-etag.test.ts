// End-to-end and Durable Object tests for Wave 2B Track 1:
// usage_daily rollups + lazy backfill + member-private isolation,
// relay.upstream_error telemetry, workspace/device/app audit & usage routes,
// CSV formula-injection neutralization, strong ETag 304 on /v1/pending & /v1/audit,
// device auditRead opt-in + workload refusal, and YOLO bounded session mandates.

import { env } from "cloudflare:workers"
import { runInDurableObject } from "cloudflare:test"
import { afterEach, describe, expect, it } from "vitest"
import {
  AuditVerifyResponseSchema,
  UsageSummarySchema,
  WorkspaceAuditPageSchema,
  createProof,
  webCryptoSigner,
  type AuditVerifyResponse,
  type MandateList,
  type MandateProposalStatus,
  type MandateView,
  type UsageSummary,
  type WorkspaceAuditPage,
  type WorkspaceDeviceScope,
  type WorkspaceStepUpAction,
  type YoloMandateProposalCreated,
} from "@mehen/protocol"
import { mandateDigest } from "@mehen/protocol/mandates"
import { setUpstreamFetch } from "../src/relay/upstream.ts"
import { newDeviceKey, publicJwk } from "./devices.ts"
import { ORIGIN } from "./helpers.ts"
import { body, workJourney, type Machine, type Person } from "./e2e/workspace-journey.ts"
import { nativeSession } from "./e2e/oidc-journey.ts"

afterEach(() => setUpstreamFetch(null))

async function rescopeDevice(
  f: Awaited<ReturnType<typeof workJourney>>,
  person: Person,
  machine: Machine,
  patch: Partial<WorkspaceDeviceScope>,
): Promise<Response> {
  const current = await body<{ scope: WorkspaceDeviceScope }>(await f.deviceCall(machine, "/v1/me"))
  const after: WorkspaceDeviceScope = { ...current.scope, ...patch }
  const base = `/api/w/${f.work.slug}/devices/${machine.device}`
  const actRes = await f.request(`${base}/action`, person, { change: { kind: "rescope_propose", before: current.scope, after } })
  if (actRes.status !== 200) return actRes
  const { action } = await body<{ action: WorkspaceStepUpAction }>(actRes)
  const propRes = await f.signed(`${base}/rescope`, person, { before: current.scope, after }, action, f.work.slug)
  if (propRes.status !== 200) return propRes
  const proposal = await body<{ id: string }>(propRes)
  const acceptAct = await body<{ action: WorkspaceStepUpAction }>(await f.request(`${base}/action`, person, { change: { kind: "rescope_accept", proposal: proposal.id } }))
  return f.signed(`${base}/rescope-accept`, person, { proposal: proposal.id }, acceptAct.action, f.work.slug)
}

async function deviceGetWithHeaders(
  f: Awaited<ReturnType<typeof workJourney>>,
  machine: Machine,
  path: string,
  extraHeaders: Record<string, string> = {},
): Promise<Response> {
  const url = `${ORIGIN}${path}`
  const signedProof = await createProof(webCryptoSigner(machine.device, machine.keys.privateKey), { method: "GET", url, body: null }, { tenant: machine.workspace.id })
  return f.request(path, undefined, undefined, { "Mehen-Proof": signedProof, ...extraHeaders }, "GET")
}

async function workloadCall(
  f: Awaited<ReturnType<typeof workJourney>>,
  machine: Machine,
  workloadId: string,
  workloadKey: CryptoKeyPair,
  path: string,
  input?: unknown,
  methodOverride?: string,
): Promise<Response> {
  const method = methodOverride ?? (input === undefined ? "GET" : "POST")
  const encoded = input === undefined ? null : JSON.stringify(input)
  const url = `${ORIGIN}${path}`
  const signedProof = await createProof(
    { ...webCryptoSigner(machine.device, workloadKey.privateKey), workloadId },
    { method, url, body: encoded },
    { tenant: machine.workspace.id },
  )
  return f.request(path, undefined, input, { "Mehen-Proof": signedProof }, method)
}

describe("usage_daily rollups, backfill, private isolation, and upstream error telemetry", () => {
  it("updates usage_daily synchronously, lazily backfills when empty, isolates private credentials, and logs relay.upstream_error", async () => {
    const f = await workJourney()
    const mia = await f.guest(f.alex, f.work, f.project.id, "Mia")
    await body(await f.memberChange(f.alex, f.work, mia.member!, "role", "member"))

    await f.credential(f.alex, f.work, "shared-openai", { kind: "workspace" })
    await f.credential(mia, f.work, "mia-private-key", { kind: "member", member: mia.member! })

    const alexMachine = await f.machine(f.alex, f.work)
    const miaMachine = await f.machine(mia, f.work)

    // 1. Relay 200 -> allowed (no upstream_error row).
    setUpstreamFetch(async () => new Response(JSON.stringify({ ok: true }), { status: 200 }))
    const okRes = await f.deviceCall(alexMachine, "/v1/relay", {
      item: "shared-openai",
      method: "GET",
      url: "https://api.openai.com/v1/models",
      headers: [],
    })
    expect(okRes.status).toBe(200)

    // 2. Relay 503 -> upstream_error recorded via waitUntil with no response body or secret.
    const sensitiveUpstreamBody = ["sensitive", "upstream", "payload", "marker"].join("_")
    setUpstreamFetch(async () => new Response(sensitiveUpstreamBody, { status: 503 }))
    const errRes = await f.deviceCall(alexMachine, "/v1/relay", {
      item: "shared-openai",
      method: "GET",
      url: "https://api.openai.com/v1/models",
      headers: [],
    })
    expect(errRes.status).toBe(503)

    // 3. Relay network failure -> upstream_error recorded with network_error code.
    setUpstreamFetch(async () => {
      throw new Error("connection reset")
    })
    const netRes = await f.deviceCall(alexMachine, "/v1/relay", {
      item: "shared-openai",
      method: "GET",
      url: "https://api.openai.com/v1/models",
      headers: [],
    })
    expect(netRes.status).toBe(502)

    // 4. Mia uses her own private credential -> recorded in usage_daily_private only.
    setUpstreamFetch(async () => new Response(JSON.stringify({ ok: true }), { status: 200 }))
    const miaOk = await f.deviceCall(miaMachine, "/v1/relay", {
      item: "mia-private-key",
      method: "GET",
      url: "https://api.openai.com/v1/models",
      headers: [],
    })
    expect(miaOk.status).toBe(200)

    // Inspect audit rows for relay.upstream_error.
    const upstreamRows = await f.sql<{ action: string; target: string | null; detail: string }>(
      f.work,
      "SELECT action, target, detail FROM audit WHERE action='relay.upstream_error' ORDER BY seq",
    )
    expect(upstreamRows).toHaveLength(2)
    expect(JSON.parse(upstreamRows[0]!.detail)).toMatchObject({
      item: "shared-openai",
      status: 503,
      errorCode: "http_503",
      latencyBucket: expect.any(String),
    })
    expect(JSON.parse(upstreamRows[1]!.detail)).toMatchObject({
      item: "shared-openai",
      status: null,
      errorCode: "network",
      latencyBucket: expect.any(String),
    })
    expect(JSON.stringify(upstreamRows)).not.toContain(sensitiveUpstreamBody)
    expect(JSON.stringify(upstreamRows)).not.toContain(["sk", "integration", "not-a-real-secret"].join("-"))

    // Verify usage_daily was populated synchronously, and private usage is strictly in usage_daily_private.
    const dailyShared = await f.sql<{ item: string; outcome: string; n: number }>(f.work, "SELECT item, outcome, n FROM usage_daily")
    expect(dailyShared.some((r) => r.item === "shared-openai" && r.outcome === "error" && r.n === 2)).toBe(true)
    expect(dailyShared.some((r) => r.item === "mia-private-key")).toBe(false)

    const dailyPriv = await f.sql<{ owner: string; item: string; outcome: string; n: number }>(f.work, "SELECT owner, item, outcome, n FROM usage_daily_private")
    expect(dailyPriv.some((r) => r.owner === mia.member && r.item === "mia-private-key" && r.outcome === "allowed")).toBe(true)

    // Check GET /api/w/:ws/usage isolation between owner Alex and member Mia.
    const alexUsage = UsageSummarySchema.parse(await body<UsageSummary>(await f.request(`/api/w/${f.work.slug}/usage?days=7`, f.alex)))
    expect(alexUsage.range).toBe("7d")
    expect(alexUsage.days).toHaveLength(7)
    expect(alexUsage.totals.error).toBeGreaterThanOrEqual(2)
    expect(alexUsage.topItems.some((i) => i.slug === "shared-openai" && i.error >= 2)).toBe(true)
    expect(alexUsage.topItems.some((i) => i.slug === "mia-private-key")).toBe(false)
    expect(alexUsage.hygiene.items.some((i) => i.slug === "mia-private-key")).toBe(false)

    const miaUsage = UsageSummarySchema.parse(await body<UsageSummary>(await f.request(`/api/w/${f.work.slug}/usage?days=30`, mia)))
    expect(miaUsage.range).toBe("30d")
    expect(miaUsage.days).toHaveLength(30)
    expect(miaUsage.topItems.some((i) => i.slug === "mia-private-key" && i.allowed >= 1)).toBe(true)

    // 90d range works; invalid days value is refused 400.
    const usage90 = UsageSummarySchema.parse(await body<UsageSummary>(await f.request(`/api/w/${f.work.slug}/usage?days=90`, f.alex)))
    expect(usage90.days).toHaveLength(90)
    expect((await f.request(`/api/w/${f.work.slug}/usage?days=14`, f.alex)).status).toBe(400)

    // Test one-time lazy backfill even when 1 post-upgrade write already populated usage_daily:
    // wipe usage_daily + flag, write 1 new post-upgrade audit event (making usage_daily non-empty!),
    // then read usage and verify BOTH historical audit rows AND the post-upgrade row are counted without double-counting.
    await runInDurableObject(env.TENANT_VAULT.getByName(f.work.id), (instance) => {
      instance.context.sql.exec("DELETE FROM usage_daily")
      instance.context.sql.exec("DELETE FROM usage_daily_private")
      instance.context.sql.exec("DELETE FROM tenant_state WHERE key='usage_daily_backfilled'")
      instance.context.audit({
        actor: `device:${alexMachine.device}`,
        action: "relay.deny",
        target: "shared-openai",
        detail: { item: "shared-openai", outcome: "denied" },
      })
    })
    const backfilledAlex = UsageSummarySchema.parse(await body<UsageSummary>(await f.request(`/api/w/${f.work.slug}/usage?days=7`, f.alex)))
    expect(backfilledAlex.totals.allowed).toBe(alexUsage.totals.allowed)
    expect(backfilledAlex.totals.error).toBe(alexUsage.totals.error)
    expect(backfilledAlex.totals.denied).toBe(alexUsage.totals.denied + 1)
    expect(backfilledAlex.totals.total).toBe(alexUsage.totals.total + 1)
    expect(backfilledAlex.topItems.find((i) => i.slug === "shared-openai")?.error).toBe(2)
    expect(backfilledAlex.topItems.find((i) => i.slug === "shared-openai")?.denied).toBe(1)

    const flag = await f.sql<{ value: string }>(f.work, "SELECT value FROM tenant_state WHERE key='usage_daily_backfilled'")
    expect(flag[0]?.value).toBe("1")
  }, 120_000)
})

describe("workspace & app audit APIs, verification, and CSV/NDJSON/JSON export", () => {
  it("filters audit, verifies chain + detects tamper, neutralizes CSV formulas, and mirrors /app/v1/w/:ws/*", async () => {
    const f = await workJourney()
    const mia = await f.guest(f.alex, f.work, f.project.id, "Mia")
    await body(await f.memberChange(f.alex, f.work, mia.member!, "role", "member"))
    await f.credential(f.alex, f.work, "export-key", { kind: "workspace" })
    const alexMachine = await f.machine(f.alex, f.work)

    // Produce an allowed relay event and a held approval event.
    setUpstreamFetch(async () => new Response("ok", { status: 200 }))
    expect((await f.deviceCall(alexMachine, "/v1/relay", { item: "export-key", method: "GET", url: "https://api.openai.com/v1/models", headers: [] })).status).toBe(200)
    expect((await f.deviceCall(alexMachine, "/v1/relay", { item: "export-key", method: "POST", url: "https://api.openai.com/v1/assistants", headers: [] })).status).toBe(409)

    // Inject a formula-bearing audit row cleanly through ctx.audit so the hash chain remains valid.
    await runInDurableObject(env.TENANT_VAULT.getByName(f.work.id), (instance) => {
      instance.context.audit({
        actor: "member:mem_owner",
        action: "formula.probe",
        target: "=CMD|' /C calc'!A0",
        detail: { formula: "+SUM(A1:A2)", note: "@evil" },
      })
    })

    // 1. Filtered GET /api/w/:ws/audit.
    const filtered = WorkspaceAuditPageSchema.parse(
      await body<WorkspaceAuditPage>(await f.request(`/api/w/${f.work.slug}/audit?action=formula.probe&limit=10`, f.alex)),
    )
    expect(filtered.events).toHaveLength(1)
    expect(filtered.events[0]?.action).toBe("formula.probe")

    const heldOnly = WorkspaceAuditPageSchema.parse(
      await body<WorkspaceAuditPage>(await f.request(`/api/w/${f.work.slug}/audit?outcome=held&limit=20`, f.alex)),
    )
    expect(heldOnly.events.length).toBeGreaterThanOrEqual(1)
    // Backwards-friendly outcome aliases: pending -> held, refused -> denied.
    const pendingAlias = WorkspaceAuditPageSchema.parse(
      await body<WorkspaceAuditPage>(await f.request(`/api/w/${f.work.slug}/audit?outcome=pending&limit=20`, f.alex)),
    )
    expect(pendingAlias.events).toEqual(heldOnly.events)
    expect((await f.request(`/api/w/${f.work.slug}/audit?outcome=refused&limit=20`, f.alex)).status).toBe(200)

    const searched = WorkspaceAuditPageSchema.parse(
      await body<WorkspaceAuditPage>(await f.request(`/api/w/${f.work.slug}/audit?q=export-key&since=24h`, f.alex)),
    )
    expect(searched.events.length).toBeGreaterThanOrEqual(1)

    // 2. POST /api/w/:ws/audit/verify: owner succeeds, member refused 403.
    const verified = AuditVerifyResponseSchema.parse(
      await body<AuditVerifyResponse>(await f.request(`/api/w/${f.work.slug}/audit/verify`, f.alex, {})),
    )
    expect(verified.verified).toBe(true)
    expect(verified.checked).toBeGreaterThan(0)
    expect(verified.partial).toBe(false)
    expect(verified.headSeq).toBe(verified.checked)
    expect((await f.request(`/api/w/${f.work.slug}/audit/verify`, mia, {})).status).toBe(403)

    // 3. GET /api/w/:ws/audit/export in csv, ndjson, json.
    const csvRes = await f.request(`/api/w/${f.work.slug}/audit/export?format=csv&action=formula.probe`, f.alex)
    expect(csvRes.status).toBe(200)
    expect(csvRes.headers.get("content-disposition")).toContain("attachment;")
    expect(csvRes.headers.get("content-disposition")).toContain(".csv")
    const csvText = await csvRes.text()
    expect(csvText).toContain("seq,at,actor,action,target,outcome,detail,prev,hash")
    // Formula prefix "=" is neutralized with a leading apostrophe.
    expect(csvText).toContain("\"'=CMD")

    const ndjsonRes = await f.request(`/api/w/${f.work.slug}/audit/export?format=ndjson&action=formula.probe`, f.alex)
    expect(ndjsonRes.status).toBe(200)
    expect(ndjsonRes.headers.get("content-disposition")).toContain(".ndjson")
    const ndLines = (await ndjsonRes.text()).trim().split("\n")
    expect(ndLines).toHaveLength(1)
    expect(JSON.parse(ndLines[0]!).action).toBe("formula.probe")

    const jsonRes = await f.request(`/api/w/${f.work.slug}/audit/export?format=json&action=formula.probe`, f.alex)
    expect(jsonRes.status).toBe(200)
    const exportedJson = JSON.parse(await jsonRes.text()) as { events: { action: string }[]; truncated: boolean }
    expect(exportedJson.events).toHaveLength(1)
    expect(exportedJson.truncated).toBe(false)

    // 4. Native app bearer mirror: /app/v1/w/:ws/{audit,audit/verify,usage}.
    const app = await nativeSession(f)
    expect((await f.request(`/app/v1/w/${f.work.slug}/audit`, f.alex)).status).toBe(401)
    const appAudit = WorkspaceAuditPageSchema.parse(await body(await f.request(`/app/v1/w/${f.work.slug}/audit?limit=5`, undefined, undefined, app.headers)))
    expect(appAudit.events.length).toBeGreaterThan(0)
    const appVerify = AuditVerifyResponseSchema.parse(await body(await f.request(`/app/v1/w/${f.work.slug}/audit/verify`, undefined, {}, app.headers)))
    expect(appVerify.verified).toBe(true)
    const appUsage = UsageSummarySchema.parse(await body(await f.request(`/app/v1/w/${f.work.slug}/usage?days=7`, undefined, undefined, app.headers)))
    expect(appUsage.range).toBe("7d")

    // 5. Tamper detection: corrupt one row and verify POST /api/w/:ws/audit/verify flags firstFailure.
    await runInDurableObject(env.TENANT_VAULT.getByName(f.work.id), (instance) => {
      instance.context.sql.exec("UPDATE audit SET detail='{\"tampered\":true}' WHERE action='formula.probe'")
    })
    const failedVerify = AuditVerifyResponseSchema.parse(
      await body<AuditVerifyResponse>(await f.request(`/api/w/${f.work.slug}/audit/verify`, f.alex, {})),
    )
    expect(failedVerify.verified).toBe(false)
    expect(failedVerify.firstFailure).toBeDefined()
    expect(failedVerify.firstFailure?.reason).toContain("hash")
  }, 120_000)
})

describe("device /v1/{audit,audit/verify,usage,pending} scoping, auditRead opt-in, workload refusal, and ETag 304", () => {
  it("enforces self-scoping by default, passkey-gated auditRead for owners only, never for workloads, and strong ETag 304", async () => {
    const f = await workJourney()
    const mia = await f.guest(f.alex, f.work, f.project.id, "Mia")
    await body(await f.memberChange(f.alex, f.work, mia.member!, "role", "member"))
    await f.credential(f.alex, f.work, "etag-openai", { kind: "workspace" })

    const alexMachine = await f.machine(f.alex, f.work)
    const miaMachine = await f.machine(mia, f.work)

    setUpstreamFetch(async () => new Response("ok", { status: 200 }))
    expect((await f.deviceCall(alexMachine, "/v1/relay", { item: "etag-openai", method: "GET", url: "https://api.openai.com/v1/models", headers: [] })).status).toBe(200)
    expect((await f.deviceCall(miaMachine, "/v1/relay", { item: "etag-openai", method: "GET", url: "https://api.openai.com/v1/models", headers: [] })).status).toBe(200)

    // 1. Default GET /v1/audit is strictly self-scoped (never leaks Mia's device events to Alex's machine).
    const selfAuditRes = await deviceGetWithHeaders(f, alexMachine, "/v1/audit")
    expect(selfAuditRes.status).toBe(200)
    const auditEtag = selfAuditRes.headers.get("etag")
    expect(auditEtag).toMatch(/^"[A-Za-z0-9_-]{32}"$/)
    const selfAudit = WorkspaceAuditPageSchema.parse(await selfAuditRes.json())
    expect(selfAudit.head).toBeNull()
    expect(selfAudit.events.every((e) => !e.actor.includes(miaMachine.device))).toBe(true)

    // Strong ETag 304 on GET /v1/audit!
    const audit304 = await deviceGetWithHeaders(f, alexMachine, "/v1/audit", { "If-None-Match": auditEtag! })
    expect(audit304.status).toBe(304)
    expect(audit304.headers.get("etag")).toBe(auditEtag)

    // Strong ETag 304 on GET /v1/pending, then 200 with a new ETag once a pending approval is created!
    const pend1 = await deviceGetWithHeaders(f, alexMachine, "/v1/pending")
    expect(pend1.status).toBe(200)
    const pendEtag1 = pend1.headers.get("etag")
    expect(pendEtag1).toMatch(/^"[A-Za-z0-9_-]{32}"$/)
    const pend304 = await deviceGetWithHeaders(f, alexMachine, "/v1/pending", { "If-None-Match": pendEtag1! })
    expect(pend304.status).toBe(304)

    // Trigger an approval ask -> changes both /v1/pending and /v1/audit ETags.
    expect((await f.deviceCall(alexMachine, "/v1/relay", { item: "etag-openai", method: "POST", url: "https://api.openai.com/v1/assistants", headers: [] })).status).toBe(409)
    const pend2 = await deviceGetWithHeaders(f, alexMachine, "/v1/pending", { "If-None-Match": pendEtag1! })
    expect(pend2.status).toBe(200)
    expect(pend2.headers.get("etag")).not.toBe(pendEtag1)
    const audit2 = await deviceGetWithHeaders(f, alexMachine, "/v1/audit", { "If-None-Match": auditEtag! })
    expect(audit2.status).toBe(200)
    expect(audit2.headers.get("etag")).not.toBe(auditEtag)

    // 2. Without auditRead, scope=workspace is refused across /v1/audit, /v1/audit/verify, and /v1/usage.
    expect((await f.deviceCall(alexMachine, "/v1/audit?scope=workspace")).status).toBe(403)
    expect((await f.deviceCall(alexMachine, "/v1/audit/verify", { scope: "workspace" })).status).toBe(403)
    expect((await f.deviceCall(alexMachine, "/v1/usage?scope=workspace")).status).toBe(403)

    // Self-scoped /v1/usage and /v1/audit/verify succeed without auditRead.
    const selfUsage = UsageSummarySchema.parse(await body(await f.deviceCall(alexMachine, "/v1/usage?days=7")))
    expect(selfUsage.range).toBe("7d")
    const selfVerify = AuditVerifyResponseSchema.parse(await body(await f.deviceCall(alexMachine, "/v1/audit/verify", {})))
    expect(selfVerify.verified).toBe(true)

    // 3. Non-admin member machine CANNOT be rescoped to auditRead: true.
    const miaRescope = await rescopeDevice(f, mia, miaMachine, { auditRead: true })
    expect(miaRescope.status).toBe(403)

    // 4. Owner machine CAN be rescoped to auditRead: true via passkey step-up -> workspace scope now succeeds!
    expect((await rescopeDevice(f, f.alex, alexMachine, { auditRead: true })).status).toBe(200)
    const wsAudit = WorkspaceAuditPageSchema.parse(await body(await f.deviceCall(alexMachine, "/v1/audit?scope=workspace")))
    expect(wsAudit.head).not.toBeNull()
    expect(wsAudit.events.some((e) => e.actor === `device:${miaMachine.device}`)).toBe(true)
    const wsVerify = AuditVerifyResponseSchema.parse(await body(await f.deviceCall(alexMachine, "/v1/audit/verify", { scope: "workspace" })))
    expect(wsVerify.verified).toBe(true)
    const wsUsage = UsageSummarySchema.parse(await body(await f.deviceCall(alexMachine, "/v1/usage?days=7&scope=workspace")))
    expect(wsUsage.totals.total).toBeGreaterThanOrEqual(selfUsage.totals.total)

    // 5. A workload minted under that SAME auditRead:true owner machine is NEVER granted workspace audit/usage!
    const wlKey = await newDeviceKey()
    const wl = await body<{ workload: string }>(
      await f.deviceCall(alexMachine, "/v1/workloads", {
        jwk: await publicJwk(wlKey),
        label: "task:audit-test",
        ttlSeconds: 3600,
        scope: { items: ["etag-openai"], modes: ["relay"] },
      }),
      201,
    )
    expect((await workloadCall(f, alexMachine, wl.workload, wlKey, "/v1/audit?scope=workspace")).status).toBe(403)
    expect((await workloadCall(f, alexMachine, wl.workload, wlKey, "/v1/audit/verify", { scope: "workspace" })).status).toBe(403)
    expect((await workloadCall(f, alexMachine, wl.workload, wlKey, "/v1/usage?scope=workspace")).status).toBe(403)
    // Self-scoped audit/usage works for the workload.
    expect((await workloadCall(f, alexMachine, wl.workload, wlKey, "/v1/audit")).status).toBe(200)
    expect((await workloadCall(f, alexMachine, wl.workload, wlKey, "/v1/usage?days=7")).status).toBe(200)
  }, 120_000)
})

describe("YOLO bounded session mandates end-to-end", () => {
  it("proposes cold-start YOLO draft, requires passkey sign, enforces preset/maxPerMinute/duration, and halts instantly on device revoke", async () => {
    const f = await workJourney()
    await f.credential(f.alex, f.work, "yolo-openai", { kind: "workspace" })
    const alexMachine = await f.machine(f.alex, f.work)
    const otherMachine = await f.machine(f.alex, f.work)

    // 1. Cold-start POST /v1/mandates/yolo succeeds without any prior 30d asks, creating an OPEN proposal (never active!).
    const proposed = await body<YoloMandateProposalCreated>(
      await f.deviceCall(alexMachine, "/v1/mandates/yolo", {
        preset: "dev",
        duration: "30m",
        sessionId: "yolo-sess-01",
        maxPerMinute: 2,
        reason: "Fast local iteration",
      }),
      201,
    )
    expect(proposed).toMatchObject({
      id: expect.stringMatching(/^mdp_/),
      url: expect.stringContaining(`/w/${f.work.slug}/sign-mandate?proposal=${proposed.id}`),
      sessionId: "yolo-sess-01",
      preset: "dev",
      duration: "30m",
      maxPerMinute: 2,
    })

    // Idempotent repeat returns existing: true (200) instead of creating duplicate drafts.
    const repeat = await body<YoloMandateProposalCreated>(
      await f.deviceCall(alexMachine, "/v1/mandates/yolo", {
        preset: "dev",
        duration: "30m",
        sessionId: "yolo-sess-01",
        maxPerMinute: 2,
        reason: "Fast local iteration",
      }),
      200,
    )
    expect(repeat.id).toBe(proposed.id)
    expect(repeat.existing).toBe(true)

    // Poll status: open, mandate null.
    const openStatus = await body<MandateProposalStatus>(await f.deviceCall(alexMachine, `/v1/mandates/proposals/${proposed.id}`))
    expect(openStatus).toMatchObject({ proposal: proposed.id, state: "open", mandate: null })

    // Before human signs, POST /v1/relay still asks for approval (agent CANNOT self-activate!).
    expect((await f.deviceCall(alexMachine, "/v1/relay", { item: "yolo-openai", method: "POST", url: "https://api.openai.com/v1/assistants", headers: [] })).status).toBe(409)

    // 2. Human reads proposal and signs it with a passkey.
    const propView = await body<{
      id: string
      device: { id: string }
      classes: ("read" | "change" | "send" | "delete")[]
      caps: { read: number; change: number; send: number; delete: number }
      ttlDays: 1 | 7 | 30
      duration: "30m"
      preset: "dev"
      sessionId: string
      maxPerMinute: number
      note: string
    }>(await f.request(`/api/w/${f.work.slug}/mandate-proposals/${proposed.id}`, f.alex))

    const signTerms = {
      device: alexMachine.device,
      items: "all" as const,
      classes: propView.classes,
      caps: propView.caps,
      ttlDays: propView.ttlDays,
      duration: propView.duration,
      preset: propView.preset,
      sessionId: propView.sessionId,
      maxPerMinute: propView.maxPerMinute,
      schedule: null,
      note: propView.note,
    }
    const signerMember = await f.member(f.alex, f.work)
    const digest = await mandateDigest({ terms: signTerms, workspace: f.work.id, signer: signerMember })
    const signed = await body<{ mandate: MandateView }>(
      await f.signed(
        `/api/w/${f.work.slug}/mandates`,
        f.alex,
        { terms: signTerms, proposal: proposed.id },
        { type: "mandate.sign", device: alexMachine.device, digest },
        f.work.slug,
      ),
      201,
    )
    expect(signed.mandate).toMatchObject({
      state: "active",
      duration: "30m",
      preset: "dev",
      sessionId: "yolo-sess-01",
      maxPerMinute: 2,
    })
    // Expiry is exactly 30m from createdAt (not 1 day!).
    expect(Date.parse(signed.mandate.expiresAt) - Date.parse(signed.mandate.createdAt)).toBe(30 * 60_000)

    // Poll status now reports signed with the mandate id.
    const signedStatus = await body<MandateProposalStatus>(await f.deviceCall(alexMachine, `/v1/mandates/proposals/${proposed.id}`))
    expect(signedStatus).toMatchObject({ proposal: proposed.id, state: "signed", mandate: signed.mandate.id })

    // 3. Under active dev YOLO mandate:
    // - DELETE is NEVER allowed by dev preset -> asks for approval (409).
    expect((await f.deviceCall(alexMachine, "/v1/relay", { item: "yolo-openai", method: "DELETE", url: "https://api.openai.com/v1/assistants/asst_1", headers: [] })).status).toBe(409)

    // - POST (change) passes without asking up to maxPerMinute (2), then 3rd call within 60s trips the mandate!
    setUpstreamFetch(async () => new Response(JSON.stringify({ id: "asst_ok" }), { status: 200 }))
    expect((await f.deviceCall(alexMachine, "/v1/relay", { item: "yolo-openai", method: "POST", url: "https://api.openai.com/v1/assistants", headers: [] })).status).toBe(200)
    expect((await f.deviceCall(alexMachine, "/v1/relay", { item: "yolo-openai", method: "POST", url: "https://api.openai.com/v1/assistants", headers: [] })).status).toBe(200)
    // 3rd call hits maxPerMinute: 2 -> mandate trips -> falls back to approval_required (409)!
    expect((await f.deviceCall(alexMachine, "/v1/relay", { item: "yolo-openai", method: "POST", url: "https://api.openai.com/v1/assistants", headers: [] })).status).toBe(409)
    const afterTrip = await body<MandateList>(await f.deviceCall(alexMachine, "/v1/mandates"))
    expect(afterTrip.mandates.find((m) => m.id === signed.mandate.id)?.state).toBe("tripped")

    // 4. Sign a second active YOLO mandate (maxPerMinute: 10) and test instant device-initiated revoke!
    const signTerms2 = { ...signTerms, sessionId: "yolo-sess-02", maxPerMinute: 10 }
    const digest2 = await mandateDigest({ terms: signTerms2, workspace: f.work.id, signer: signerMember })
    const signed2 = await body<{ mandate: MandateView }>(
      await f.signed(
        `/api/w/${f.work.slug}/mandates`,
        f.alex,
        { terms: signTerms2 },
        { type: "mandate.sign", device: alexMachine.device, digest: digest2 },
        f.work.slug,
      ),
      201,
    )
    expect((await f.deviceCall(alexMachine, "/v1/relay", { item: "yolo-openai", method: "POST", url: "https://api.openai.com/v1/assistants", headers: [] })).status).toBe(200)

    // Another device cannot revoke Alex's machine's session mandate (404).
    expect((await f.deviceCall(otherMachine, `/v1/mandates/${signed2.mandate.id}/revoke`, {})).status).toBe(404)

    // UsageSummary includes real mandate rev (and reflects incremented rev after pause/resume).
    const usageWithMandate = UsageSummarySchema.parse(await body<UsageSummary>(await f.request(`/api/w/${f.work.slug}/usage?days=7`, f.alex)))
    const listedMandate = usageWithMandate.mandates.find((m) => m.id === signed2.mandate.id)
    expect(listedMandate).toMatchObject({ id: signed2.mandate.id, rev: signed2.mandate.rev, preset: "dev", paused: false })

    // A workload minted under alexMachine CANNOT revoke its parent device's YOLO session mandate (403)!
    const wlKey = await newDeviceKey()
    const wl = await body<{ workload: string }>(
      await f.deviceCall(alexMachine, "/v1/workloads", {
        jwk: await publicJwk(wlKey),
        label: "task:yolo-no-revoke",
        ttlSeconds: 3600,
        scope: { items: ["yolo-openai"], modes: ["relay"] },
      }),
      201,
    )
    expect((await workloadCall(f, alexMachine, wl.workload, wlKey, `/v1/mandates/${signed2.mandate.id}/revoke`, {})).status).toBe(403)
    expect((await body<MandateList>(await f.deviceCall(alexMachine, "/v1/mandates"))).mandates.find((m) => m.id === signed2.mandate.id)?.state).toBe("active")

    // Originating device revokes its own YOLO session mandate -> immediately halts subsequent relay calls!
    const revoked = await body<{ mandate: MandateView }>(await f.deviceCall(alexMachine, `/v1/mandates/${signed2.mandate.id}/revoke`, {}))
    expect(revoked.mandate.state).toBe("stopped")
    expect(revoked.mandate.endedReason).toBe("stopped")
    expect((await f.deviceCall(alexMachine, "/v1/relay", { item: "yolo-openai", method: "POST", url: "https://api.openai.com/v1/assistants", headers: [] })).status).toBe(409)

    // 5. Device CANNOT revoke a standing (non-session) mandate via /v1/mandates/:id/revoke (403).
    const standingTerms = {
      device: alexMachine.device,
      items: "all" as const,
      classes: ["change", "read"] as ("change" | "read")[],
      caps: { read: 100, change: 20, send: 0, delete: 0 },
      ttlDays: 7 as const,
      schedule: null,
      note: "Standing mandate",
    }
    const standingDigest = await mandateDigest({ terms: standingTerms, workspace: f.work.id, signer: signerMember })
    const standing = await body<{ mandate: MandateView }>(
      await f.signed(
        `/api/w/${f.work.slug}/mandates`,
        f.alex,
        { terms: standingTerms },
        { type: "mandate.sign", device: alexMachine.device, digest: standingDigest },
        f.work.slug,
      ),
      201,
    )
    expect((await f.deviceCall(alexMachine, `/v1/mandates/${standing.mandate.id}/revoke`, {})).status).toBe(403)

    // 6. Expired YOLO mandate stops covering relay calls immediately.
    const signTerms3 = { ...signTerms, sessionId: "yolo-sess-03", maxPerMinute: 10 }
    const digest3 = await mandateDigest({ terms: signTerms3, workspace: f.work.id, signer: signerMember })
    const signed3 = await body<{ mandate: MandateView }>(
      await f.signed(
        `/api/w/${f.work.slug}/mandates`,
        f.alex,
        { terms: signTerms3 },
        { type: "mandate.sign", device: alexMachine.device, digest: digest3 },
        f.work.slug,
      ),
      201,
    )
    await f.sql(f.work, "UPDATE mandates SET expires_at=? WHERE id=?", Date.now() - 1000, signed3.mandate.id)
    expect((await f.deviceCall(alexMachine, "/v1/relay", { item: "yolo-openai", method: "POST", url: "https://api.openai.com/v1/assistants", headers: [] })).status).toBe(409)
  }, 120_000)
})
