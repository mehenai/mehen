// Pure logic for the chromeless /widget live browser HUD (no DOM), so unit
// tests can verify polling intervals, hidden-tab pausing, desktop alert
// deduplication and vault-path safety directly.

import type { InboxItem, InboxResponse } from "@mehen/protocol/inbox"
import { isVaultPath } from "../../html.ts"
import { inboxItemKey } from "./needs-you-logic.ts"

// 5-second live polling while the HUD is visible; automatically pauses when
// hidden unless the user explicitly enabled Desktop alerts (Web Notifications),
// in which case background polling backs off gently to 10 seconds.
export const WIDGET_POLL_MS = 5_000
export const WIDGET_BG_NOTIFY_POLL_MS = 10_000
export const WIDGET_NOTIFY_STORAGE_KEY = "mehen.widget.notify"

export function nextWidgetPollMs(ended: boolean, visible: boolean, notifyEnabled: boolean): number | null {
  if (ended) return null
  if (visible) return WIDGET_POLL_MS
  return notifyEnabled ? WIDGET_BG_NOTIFY_POLL_MS : null
}

export type WidgetAlert = {
  key: string
  title: string
  body: string
  href: string
}

function itemHref(item: InboxItem): string {
  const ws = `/w/${encodeURIComponent(item.workspace.slug)}`
  switch (item.kind) {
    case "ask": {
      if (item.ask.view === "stop") return `${ws}/pending`
      const d = item.ask.detail
      const id = encodeURIComponent(d.id)
      switch (d.kind) {
        case "approval": return `${ws}/a/${id}`
        case "intake": return `${ws}/i/${id}`
        case "connect": return `${ws}/c/${id}`
        case "adoption": return `${ws}/b/${id}`
        case "policy": return `${ws}/p/${id}`
        case "reconnect":
        case "review": return `${ws}/items/${id}`
        case "policy-review": return `${ws}/pending`
      }
    }
    case "enrol": return `${ws}/e/${encodeURIComponent(item.enrol.enrolment)}`
    case "confirm": return `${ws}/people`
    case "rescope": return `${ws}/devices/${encodeURIComponent(item.rescope.device)}`
    case "group": return `${ws}/g/${encodeURIComponent(item.group.group)}`
  }
}

function itemSummary(item: InboxItem): { title: string; body: string } {
  const wsName = item.workspace.name
  switch (item.kind) {
    case "ask":
      if (item.ask.view === "stop") return { title: `Waiting in ${wsName}`, body: "An approval request is waiting." }
      return {
        title: item.ask.detail.title,
        body: [wsName, item.ask.detail.bindingCode ? `Code ${item.ask.detail.bindingCode}` : null].filter(Boolean).join(" · "),
      }
    case "enrol":
      return { title: `New machine: ${item.enrol.name}`, body: wsName }
    case "confirm":
      return { title: `Confirm member: ${item.confirm.name}`, body: wsName }
    case "rescope":
      return { title: `Scope change: ${item.rescope.deviceName}`, body: wsName }
    case "group":
      return { title: `${item.group.count} asks on ${item.group.item}`, body: wsName }
  }
}

// Returns newly arrived items not yet in `seen` (and adds them to `seen`),
// ensuring every navigation URL passes isVaultPath().
export function extractAlertableAsks(inbox: Pick<InboxResponse, "items">, seen: Set<string>): WidgetAlert[] {
  const alerts: WidgetAlert[] = []
  for (const item of inbox.items) {
    const key = `${item.workspace.id}:${inboxItemKey(item)}`
    if (seen.has(key)) continue
    seen.add(key)
    const rawHref = itemHref(item)
    const href = isVaultPath(rawHref) ? rawHref : "/needs-you"
    const { title, body } = itemSummary(item)
    alerts.push({ key, title, body, href })
  }
  return alerts
}

export function seedSeenKeys(inbox: Pick<InboxResponse, "items">): Set<string> {
  const seen = new Set<string>()
  for (const item of inbox.items) seen.add(`${item.workspace.id}:${inboxItemKey(item)}`)
  return seen
}
