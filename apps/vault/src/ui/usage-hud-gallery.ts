// Gallery fixtures for Wave 2B Track 2: /w/:ws/usage (populated 30d, 7d,
// empty), chromeless /widget live browser HUD (pending, calm, active YOLO),
// and YOLO session signing / detail states. Nothing here is imported by the
// Worker.

import { fingerprintWords } from "@mehen/protocol/fingerprint"
import type { InboxResponse } from "@mehen/protocol/inbox"
import type { MandateCandidates, MandateView } from "@mehen/protocol/mandate-terms"
import { GALLERY_MANDATE, GALLERY_RECEIPTS } from "./mandates-gallery.ts"
import { PEOPLE_DEVICE, peopleShell } from "./people-gallery.ts"
import { GALLERY_ACCOUNT_SHELL, GALLERY_NOW, type ShellGalleryEntry } from "./shell-gallery.ts"
import { VIEWERS, galleryShell } from "./workspace-projects-gallery.ts"
import { YOLO_PRESETS, mandatePage, mandateSignDefaults, mandateSignPage } from "./pages/mandates.ts"
import { type UsageSummary, usagePage } from "./pages/usage.ts"
import { type WidgetMandate, type WidgetRecentEvent, widgetPage } from "./pages/widget.ts"

const GROUP = "Usage analytics and live HUD"
const DAY = 86_400_000
const MIN = 60_000
const iso = (offset: number) => new Date(GALLERY_NOW + offset).toISOString()

function makeDays(count: number, seed: number): UsageSummary["days"] {
  const out: UsageSummary["days"] = []
  for (let i = count - 1; i >= 0; i--) {
    const day = new Date(GALLERY_NOW - i * DAY).toISOString().slice(0, 10)
    const wave = (i * 7 + seed) % 11
    const allowed = 18 + wave * 6
    const held = i % 3 === 0 ? 3 + (wave % 4) : 1
    const denied = i % 5 === 0 ? 2 : 0
    const error = i % 9 === 0 ? 1 : 0
    out.push({ day, allowed, denied, held, error })
  }
  return out
}

function sumTotals(days: UsageSummary["days"]): UsageSummary["totals"] {
  return days.reduce(
    (acc, d) => ({
      allowed: acc.allowed + d.allowed,
      denied: acc.denied + d.denied,
      held: acc.held + d.held,
      error: acc.error + d.error,
      total: acc.total + d.allowed + d.denied + d.held + d.error,
    }),
    { allowed: 0, denied: 0, held: 0, error: 0, total: 0 },
  )
}

const DAYS_30 = makeDays(30, 3)
const DAYS_7 = DAYS_30.slice(-7)

export const GALLERY_USAGE_POPULATED: UsageSummary = {
  range: "30d",
  generatedAt: iso(0),
  totals: sumTotals(DAYS_30),
  days: DAYS_30,
  topItems: [
    { slug: "openai-prod", name: "OpenAI", total: 642, allowed: 620, denied: 4, held: 16, error: 2, lastUsedAt: iso(-12 * MIN), days: [18, 22, 26, 20, 31, 28, 35] },
    { slug: "github-alex", name: "GitHub", total: 418, allowed: 392, denied: 8, held: 18, error: 0, lastUsedAt: iso(-45 * MIN), days: [12, 14, 19, 11, 21, 16, 24] },
    { slug: "stripe-test", name: "Stripe", total: 129, allowed: 112, denied: 5, held: 10, error: 2, lastUsedAt: iso(-4 * 60 * MIN), days: [4, 7, 5, 8, 6, 9, 5] },
  ],
  topActors: [
    { actor: "device:dev_macmini1", label: "sam-mac-mini", kind: "device", total: 812, denied: 7, lastSeenAt: iso(-4 * MIN) },
    { actor: "workload:wl_ci_release", label: "release-bot", kind: "workload", total: 294, denied: 2, lastSeenAt: iso(-28 * MIN) },
    { actor: "device:dev_linuxbox1", label: "linux-runner", kind: "device", total: 83, denied: 8, lastSeenAt: iso(-3 * 60 * MIN) },
  ],
  approvals: { approved: 34, denied: 5, expired: 2, pending: 2, medianMs: 18_400, p95Ms: 74_000 },
  mandates: [
    { id: "mdt_yolodev000001", name: "sam-mac-mini", preset: "dev", expiresAt: iso(95 * MIN), paused: false, rev: 2, counts: { read: 214, change: 42 }, caps: { read: 500, change: 100 }, maxPerMinute: 30 },
    { id: "mdt_yoloship00002", name: "release-bot", preset: "ship", expiresAt: iso(3 * 60 * MIN), paused: false, rev: 1, counts: { read: 420, change: 158, send: 8 }, caps: { read: 500, change: 200, send: 10 }, maxPerMinute: 15 },
    { id: "mdt_readonly00003", name: "linux-runner", preset: "read-only", expiresAt: iso(2 * DAY), paused: true, rev: 3, counts: { read: 88 }, caps: { read: 1000 }, maxPerMinute: 60 },
  ],
  runs: { active: 2, recent: 19, placeholderRatio: 0.94 },
  hygiene: {
    idleCount: 1,
    neverUsedCount: 1,
    reviewCount: 1,
    items: [
      { slug: "stripe-test", name: "Stripe", reason: "review", lastUsedAt: iso(-4 * 60 * MIN), status: "active" },
      { slug: "legacy-sendgrid", name: "SendGrid", reason: "idle", lastUsedAt: iso(-47 * DAY), status: "active" },
      { slug: "staging-cloudflare", name: "Cloudflare", reason: "never-used", lastUsedAt: null, status: "active" },
    ],
  },
}

export const GALLERY_USAGE_EMPTY: UsageSummary = {
  range: "30d",
  generatedAt: iso(0),
  totals: { allowed: 0, denied: 0, held: 0, error: 0, total: 0 },
  days: Array.from({ length: 30 }, (_, i) => ({
    day: new Date(GALLERY_NOW - (29 - i) * DAY).toISOString().slice(0, 10),
    allowed: 0,
    denied: 0,
    held: 0,
    error: 0,
  })),
  topItems: [],
  topActors: [],
  approvals: { approved: 0, denied: 0, expired: 0, pending: 0, medianMs: null, p95Ms: null },
  mandates: [],
  runs: { active: 0, recent: 0, placeholderRatio: 0 },
  hygiene: { idleCount: 0, neverUsedCount: 0, reviewCount: 0, items: [] },
}

const NORTHWIND = { id: "tn_8kQw2Lm4Zp7Rt5Vx", slug: "northwind", name: "Northwind" }

const HUD_INBOX_PENDING: InboxResponse = {
  workspaces: [{ workspace: NORTHWIND, role: "owner", state: "ok", reason: null, count: 2, truncated: false }],
  items: [
    {
      kind: "ask",
      workspace: NORTHWIND,
      href: "/w/northwind/a/apr_hud000001",
      createdAt: iso(-2 * MIN),
      expiresAt: iso(4 * MIN),
      action: "decide",
      ask: {
        view: "detail",
        workspace: NORTHWIND,
        owner: { kind: "member", member: "mem_alex0001", name: "Alex" },
        detail: {
          kind: "approval",
          id: "apr_hud000001",
          url: "https://app.mehen.dev/w/northwind/a/apr_hud000001",
          title: "POST api.github.com/repos/northwind/platform/releases",
          item: "github-alex",
          provider: "github",
          requestedBy: { device: "dev_macmini1", deviceName: "sam-mac-mini", session: "yolo:dev-42" },
          reason: "Publish v0.6.0 release notes",
          bindingCode: "482-917",
          createdAt: iso(-2 * MIN),
          expiresAt: iso(4 * MIN),
        },
      },
    },
    {
      kind: "enrol",
      workspace: NORTHWIND,
      href: "/w/northwind/e/enr_hud000002",
      createdAt: iso(-1 * MIN),
      expiresAt: iso(11 * MIN),
      action: "accept",
      enrol: {
        enrolment: "enr_hud000002",
        name: "build-agent-eu",
        host: "eu-builder-01",
        backend: "software",
        start: { at: iso(-1 * MIN), clientLabel: "mehen-cli 0.6.0", place: "London" },
        session: null,
        requestedOwner: { kind: "self" },
        owner: null,
        claimed: null,
        state: "pending_owner_acceptance",
        fingerprint: {
          groups: ["4F2A", null, "9C1E", "B804"],
          words: fingerprintWords("ZlSQ8zyOFnhkWls5Qf2JrXm9cTbA7hLp0eNvK1sYdGw"),
        },
        actions: ["accept", "reject"],
        hardExpiresAt: iso(25 * MIN),
      },
    },
  ],
  notices: [],
  count: 2,
  complete: true,
}

const HUD_INBOX_CALM: InboxResponse = {
  workspaces: [{ workspace: NORTHWIND, role: "owner", state: "ok", reason: null, count: 0, truncated: false }],
  items: [],
  notices: [],
  count: 0,
  complete: true,
}

const HUD_MANDATES_ACTIVE: WidgetMandate[] = [
  {
    id: "mdt_yolodev000001",
    rev: 2,
    workspaceId: NORTHWIND.id,
    workspaceSlug: NORTHWIND.slug,
    workspaceName: NORTHWIND.name,
    machine: "sam-mac-mini",
    state: "active",
    preset: "dev",
    maxPerMinute: 30,
    expiresAt: iso(95 * MIN),
    today: { read: 214, change: 42 },
    caps: { read: 500, change: 100 },
    canPause: true,
    canStop: true,
  },
]

const HUD_MANDATES_YOLO_MULTI: WidgetMandate[] = [
  ...HUD_MANDATES_ACTIVE,
  {
    id: "mdt_yoloship00002",
    rev: 3,
    workspaceId: NORTHWIND.id,
    workspaceSlug: NORTHWIND.slug,
    workspaceName: NORTHWIND.name,
    machine: "release-bot",
    state: "tripped",
    preset: "ship",
    maxPerMinute: 15,
    expiresAt: iso(160 * MIN),
    today: { read: 492, change: 184, send: 9 },
    caps: { read: 500, change: 200, send: 10 },
    canPause: false,
    canStop: true,
  },
]

const HUD_RECENT: WidgetRecentEvent[] = [
  { seq: 52, at: GALLERY_NOW - 2 * MIN, workspaceSlug: "northwind", workspaceName: "Northwind", outcome: "allowed", sentence: "sam-mac-mini used openai-prod via proxy" },
  { seq: 51, at: GALLERY_NOW - 7 * MIN, workspaceSlug: "northwind", workspaceName: "Northwind", outcome: "held", sentence: "sam-mac-mini asked to publish a release on github-alex" },
  { seq: 50, at: GALLERY_NOW - 19 * MIN, workspaceSlug: "northwind", workspaceName: "Northwind", outcome: "denied", sentence: "linux-runner refused on stripe-test (origin mismatch)" },
  { seq: 49, at: GALLERY_NOW - 42 * MIN, workspaceSlug: "northwind", workspaceName: "Northwind", outcome: "allowed", sentence: "release-bot used github-alex under Dev session" },
]

const YOLO_MANDATE_VIEW: MandateView = {
  ...GALLERY_MANDATE,
  id: "mdt_yolodev000001",
  classes: ["read", "change"],
  caps: { read: 500, change: 100, send: 0, delete: 0 },
  today: { read: 214, change: 42, send: 0, delete: 0 },
  ttlDays: 1,
  schedule: null,
  note: "YOLO Dev session on tom-laptop",
  expiresAt: iso(115 * MIN),
  duration: "2h",
  preset: "dev",
  sessionId: "yolo_dev_001",
  maxPerMinute: 30,
}

const YOLO_CANDIDATES: MandateCandidates = {
  items: [
    { id: "itm_githubtom0000001", slug: "github-tom", never: null },
    { id: "itm_openaitom000001", slug: "openai-tom", never: null },
    { id: "itm_stripelive00001", slug: "stripe-live", never: "live-key" },
  ],
}

export function usageHudGallery(): ShellGalleryEntry[] {
  const owner = galleryShell(VIEWERS.owner)
  const tom = { role: "member" as const, member: "mem_tom01" }
  return [
    {
      id: "ws-usage-populated",
      group: GROUP,
      title: "Usage dashboard, 30 days populated",
      note: "Segmented Activity | Usage nav, 7/30/90 range switcher, Fraunces 4-tile KPI strip, 30-day pure-SVG stacked chart, outcome bar, top credentials with sparklines, top machines, YOLO capacity meters and secret hygiene card.",
      page: usagePage(owner, { viewer: VIEWERS.owner, range: "30d", summary: GALLERY_USAGE_POPULATED, now: GALLERY_NOW }),
    },
    {
      id: "ws-usage-7d",
      group: GROUP,
      title: "Usage dashboard, 7 days",
      note: "Spacious 7-column pure-SVG stacked activity chart with daily totals and labels.",
      page: usagePage(owner, {
        viewer: VIEWERS.owner,
        range: "7d",
        summary: { ...GALLERY_USAGE_POPULATED, range: "7d", days: DAYS_7, totals: sumTotals(DAYS_7) },
        now: GALLERY_NOW,
      }),
    },
    {
      id: "ws-usage-empty",
      group: GROUP,
      title: "Usage dashboard, empty",
      note: "Calm zero-state workspace with healthy hygiene pill and no chart noise.",
      page: usagePage(owner, { viewer: VIEWERS.owner, range: "30d", summary: GALLERY_USAGE_EMPTY, now: GALLERY_NOW }),
    },
    {
      id: "widget-pending",
      group: GROUP,
      title: "Live browser HUD (/widget), pending approvals",
      note: "Chromeless 400px HUD with custody pill, theme toggle, Desktop alerts switch, pending approvals with countdown rings and 1-click Approve/Deny, active YOLO mandate and recent activity.",
      page: widgetPage({
        account: GALLERY_ACCOUNT_SHELL,
        inbox: HUD_INBOX_PENDING,
        etag: 'W/"hud-1"',
        custody: "secure-enclave",
        mandates: HUD_MANDATES_ACTIVE,
        recent: HUD_RECENT,
        primaryWorkspaceSlug: "northwind",
        now: GALLERY_NOW,
      }),
    },
    {
      id: "widget-calm",
      group: GROUP,
      title: "Live browser HUD (/widget), calm",
      note: "Chromeless 400px HUD on Mehen Cloud with nothing pending and no active mandates.",
      page: widgetPage({
        account: GALLERY_ACCOUNT_SHELL,
        inbox: HUD_INBOX_CALM,
        etag: 'W/"hud-2"',
        custody: "cloud",
        mandates: [],
        recent: HUD_RECENT.slice(0, 2),
        primaryWorkspaceSlug: "northwind",
        now: GALLERY_NOW,
      }),
    },
    {
      id: "widget-active-yolo",
      group: GROUP,
      title: "Live browser HUD (/widget), active and tripped YOLO",
      note: "Chromeless 400px HUD with Desktop alerts enabled, active Dev session and tripped Ship session showing capacity meters and Stop emergency brake.",
      page: widgetPage({
        account: GALLERY_ACCOUNT_SHELL,
        inbox: HUD_INBOX_CALM,
        etag: 'W/"hud-3"',
        custody: "keychain",
        mandates: HUD_MANDATES_YOLO_MULTI,
        recent: HUD_RECENT,
        primaryWorkspaceSlug: "northwind",
        notifyEnabled: true,
        now: GALLERY_NOW,
      }),
    },
    {
      id: "ws-mandate-yolo-sign",
      group: GROUP,
      title: "YOLO session signing, Dev preset (2h)",
      note: "Mandate signing pre-filled with the Dev YOLO preset: 2h bounded session, 30 req/min burst limit, read+change caps, passkey confirmation still required.",
      page: mandateSignPage(peopleShell("member", { member: tom.member }), {
        viewer: tom,
        device: PEOPLE_DEVICE,
        candidates: YOLO_CANDIDATES,
        start: {
          ...mandateSignDefaults(PEOPLE_DEVICE.name),
          classes: [...YOLO_PRESETS.dev.classes],
          caps: { ...YOLO_PRESETS.dev.caps },
          items: ["itm_githubtom0000001", "itm_openaitom000001"],
          ttlDays: 1,
          duration: "2h",
          preset: "dev",
          sessionId: "yolo_dev_001",
          maxPerMinute: 30,
          note: "YOLO Dev session on tom-laptop",
        },
        proposal: null,
        renews: null,
        replaces: null,
        yolo: { preset: "dev", duration: "2h", sessionId: "yolo_dev_001", maxPerMinute: 30 },
        now: GALLERY_NOW,
      }),
    },
    {
      id: "ws-mandate-yolo-active",
      group: GROUP,
      title: "Active YOLO session detail",
      note: "Detail view for a live Dev YOLO session showing preset badge, 2h duration, 30 req/min burst limit, SVG capacity meters and prominent Stop session button.",
      page: mandatePage(galleryShell(tom), {
        viewer: tom,
        mandate: YOLO_MANDATE_VIEW,
        receipts: GALLERY_RECEIPTS,
        now: GALLERY_NOW,
        others: [],
      }),
    },
  ]
}
