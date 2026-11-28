import { describe, expect, it } from "vitest"
import type { InboxResponse } from "@mehen/protocol/inbox"
import { WIDGET_BG_NOTIFY_POLL_MS, WIDGET_POLL_MS, extractAlertableAsks, nextWidgetPollMs, seedSeenKeys } from "./widget-logic.ts"

const WS = { id: "tn_ws1", slug: "northwind", name: "Northwind" }

function inboxWith(items: InboxResponse["items"]): InboxResponse {
  return {
    workspaces: [{ workspace: WS, role: "owner", state: "ok", reason: null, count: items.length, truncated: false }],
    items,
    notices: [],
    count: items.length,
    complete: true,
  }
}

describe("widget HUD polling rules", () => {
  it("polls every 5 seconds while visible, pauses when hidden unless desktop alerts are enabled", () => {
    expect(nextWidgetPollMs(false, true, false)).toBe(WIDGET_POLL_MS)
    expect(nextWidgetPollMs(false, true, true)).toBe(WIDGET_POLL_MS)
    expect(nextWidgetPollMs(false, false, false)).toBeNull()
    expect(nextWidgetPollMs(false, false, true)).toBe(WIDGET_BG_NOTIFY_POLL_MS)
    expect(nextWidgetPollMs(true, true, true)).toBeNull()
    expect(nextWidgetPollMs(true, false, true)).toBeNull()
  })

  it("deduplicates alertable pending items and emits only vault-local paths", () => {
    const inbox = inboxWith([
      {
        kind: "ask",
        workspace: WS,
        href: "/w/northwind/a/apr_001",
        createdAt: "2026-10-27T18:30:00.000Z",
        expiresAt: "2026-10-27T18:35:00.000Z",
        action: "decide",
        ask: {
          view: "detail",
          workspace: WS,
          owner: { kind: "member", member: "mem_1", name: "Alex" },
          detail: {
            kind: "approval",
            id: "apr_001",
            url: "https://app.mehen.dev/w/northwind/a/apr_001",
            title: "POST api.github.com/repos/northwind/app/releases",
            item: "github-prod",
            provider: "github",
            requestedBy: { device: "dev_1", deviceName: "mac-mini", session: null },
            reason: "Release",
            bindingCode: "123-456",
            createdAt: "2026-10-27T18:30:00.000Z",
            expiresAt: "2026-10-27T18:35:00.000Z",
          },
        },
      },
    ])

    const seen = new Set<string>()
    const first = extractAlertableAsks(inbox, seen)
    expect(first).toHaveLength(1)
    expect(first[0]).toEqual({
      key: "tn_ws1:apr_001",
      title: "POST api.github.com/repos/northwind/app/releases",
      body: "Northwind · Code 123-456",
      href: "/w/northwind/a/apr_001",
    })

    // Second pass with same item produces no duplicate alert.
    expect(extractAlertableAsks(inbox, seen)).toEqual([])

    // Seeding prevents initial-load items from alerting.
    const preseeded = seedSeenKeys(inbox)
    expect(extractAlertableAsks(inbox, preseeded)).toEqual([])
  })
})
