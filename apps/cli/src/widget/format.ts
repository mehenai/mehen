// Pure widget formatters for claude, waybar, polybar, swiftbar, tmux,
// starship, plain and json. Zero em/en dashes; every untrusted string passes
// through visibleText().

import { visibleText } from "../tty.ts"
import { formatDurationMs } from "../yolo/sessions.ts"
import type { WidgetSnapshot } from "./snapshot.ts"

export const WIDGET_FORMATS = ["claude", "waybar", "polybar", "swiftbar", "tmux", "starship", "plain", "json"] as const
export type WidgetFormat = (typeof WIDGET_FORMATS)[number]

type WidgetSeverity = "alert" | "warn" | "ok" | "offline"

function custodyTag(custody: string | null): string {
  switch (custody) {
    case "secure-enclave":
      return "[SE]"
    case "keychain":
      return "[KC]"
    case "keyring":
      return "[KR]"
    case "kek-file":
      return "[KEK]"
    case "file":
      return "[file]"
    default:
      return ""
  }
}

export function widgetSeverity(snapshot: WidgetSnapshot): WidgetSeverity {
  if (snapshot.frozen || snapshot.tripped) return "alert"
  if (snapshot.pendingCount > 0 || snapshot.yolo !== null) return "warn"
  if (!snapshot.online && snapshot.refreshedAt !== null) return "offline"
  return "ok"
}

function statusParts(snapshot: WidgetSnapshot): string[] {
  const parts: string[] = [`mehen${custodyTag(snapshot.custody)}`]
  if (snapshot.workspaceSlug) parts.push(visibleText(snapshot.workspaceSlug))
  else if (snapshot.workspace) parts.push(visibleText(snapshot.workspace))

  if (snapshot.frozen) {
    parts.push("FROZEN")
    return parts
  }
  if (snapshot.tripped) {
    parts.push("MANDATE TRIPPED")
  }
  if (snapshot.pendingCount > 0) {
    parts.push(`${snapshot.pendingCount} pending`)
  }
  if (snapshot.yolo) {
    parts.push(`yolo:${visibleText(snapshot.yolo.preset)} (${formatDurationMs(snapshot.yolo.remainingMs)})`)
  } else if (snapshot.mandate && snapshot.mandate.state === "active") {
    parts.push(`mandate (${snapshot.mandate.todayTotal}/${snapshot.mandate.capTotal})`)
  }
  const blockedSuffix = snapshot.guard.blocked > 0 ? ` (${snapshot.guard.blocked} blocked)` : ""
  parts.push(`guard:${snapshot.guard.level}${blockedSuffix}`)
  if (!snapshot.online && snapshot.refreshedAt !== null) {
    parts.push("offline")
  }
  return parts
}

function swiftbarText(raw: string): string {
  return visibleText(raw).replace(/[\r\n]+/g, " ").replaceAll("|", "/")
}

function swiftbarQuote(raw: string): string {
  return `"${swiftbarText(raw).replaceAll("\\", "\\\\").replaceAll('"', '\\"')}"`
}

export function formatWidget(
  snapshot: WidgetSnapshot,
  format: WidgetFormat,
  options: { color?: boolean; onlyAlert?: boolean; binary?: string } = {},
): string {
  const sev = widgetSeverity(snapshot)
  const parts = statusParts(snapshot)
  const plainLine = parts.join(" | ")

  switch (format) {
    case "json":
      return JSON.stringify(snapshot)

    case "plain":
      return plainLine

    case "claude": {
      if (!options.color) return plainLine
      const code = sev === "alert" ? "31;1" : sev === "warn" ? "33" : sev === "offline" ? "2" : "32"
      return `\u001b[${code}m${plainLine}\u001b[0m`
    }

    case "starship": {
      if (options.onlyAlert && sev === "ok") return ""
      return plainLine
    }

    case "tmux": {
      const fg = sev === "alert" ? "colour196,bold" : sev === "warn" ? "colour214" : sev === "offline" ? "colour244" : "colour71"
      return `#[fg=${fg}]${plainLine}#[default]`
    }

    case "polybar": {
      const color = sev === "alert" ? "#E05252" : sev === "warn" ? "#D49B38" : sev === "offline" ? "#888888" : "#4E9A6F"
      return `%{F${color}}${plainLine}%{F-}`
    }

    case "waybar": {
      const compact = snapshot.frozen
        ? "mehen FROZEN"
        : snapshot.pendingCount > 0
          ? `mehen ${snapshot.pendingCount} pending`
          : snapshot.yolo
            ? `mehen yolo:${visibleText(snapshot.yolo.preset)}`
            : `mehen${custodyTag(snapshot.custody)}`
      const tooltipLines = [
        `Workspace: ${visibleText(snapshot.workspace ?? snapshot.workspaceSlug ?? "none")}`,
        `Vault: ${snapshot.online ? "online" : "offline"}${snapshot.custody ? ` (${snapshot.custody})` : ""}`,
        `Pending approvals: ${snapshot.pendingCount}`,
        ...(snapshot.yolo ? [`Active YOLO: ${visibleText(snapshot.yolo.preset)} (${formatDurationMs(snapshot.yolo.remainingMs)} left)`] : []),
        `Guard: ${snapshot.guard.level} (${snapshot.guard.blocked} blocked, ${snapshot.guard.warned} warned today)`,
      ]
      const pct = snapshot.mandate && snapshot.mandate.capTotal > 0 ? Math.min(100, Math.round((snapshot.mandate.todayTotal / snapshot.mandate.capTotal) * 100)) : 0
      return JSON.stringify({
        text: compact,
        alt: sev,
        tooltip: tooltipLines.join("\n"),
        class: sev,
        percentage: pct,
      })
    }

    case "swiftbar": {
      const bin = options.binary ?? "mehen"
      const quotedBin = swiftbarQuote(bin)
      const header = snapshot.frozen
        ? "Mehen FROZEN | color=red"
        : snapshot.pendingCount > 0
          ? `Mehen (${snapshot.pendingCount}) | color=orange`
          : snapshot.yolo
            ? "Mehen YOLO | color=orange"
            : "Mehen"
      const lines: string[] = [header, "---"]
      const safeCustody = snapshot.custody ? ` (${swiftbarText(snapshot.custody)})` : ""
      lines.push(`Vault: ${snapshot.online ? "Online" : "Offline"}${safeCustody}`)
      if (snapshot.workspaceSlug || snapshot.workspace) {
        lines.push(`Workspace: ${swiftbarText(snapshot.workspace ?? snapshot.workspaceSlug ?? "")}`)
      }
      if (snapshot.hudUrl) {
        lines.push(`Open Live HUD | href=${swiftbarText(snapshot.hudUrl)}`)
      }
      lines.push("---")
      if (snapshot.pendingCount === 0) {
        lines.push("Pending approvals: 0")
      } else {
        const defaultHref = snapshot.hudUrl ? ` | href=${swiftbarText(snapshot.hudUrl)}` : ""
        lines.push(`Pending approvals: ${snapshot.pendingCount}${defaultHref}`)
        for (const ask of snapshot.pending.slice(0, 6)) {
          const href = ask.url ?? snapshot.hudUrl
          const label = swiftbarText(`${ask.kind}: ${ask.title}`)
          lines.push(`-- ${label}${href ? ` | href=${swiftbarText(href)}` : ""}`)
        }
      }
      lines.push("---")
      if (snapshot.yolo) {
        lines.push(`YOLO session: ${swiftbarText(snapshot.yolo.preset)} (${formatDurationMs(snapshot.yolo.remainingMs)} left)`)
        lines.push(`Stop YOLO session | bash=${quotedBin} param1=yolo param2=stop param3=${swiftbarQuote(snapshot.yolo.id)} terminal=false refresh=true`)
      } else if (snapshot.mandate) {
        lines.push(`Mandate ${swiftbarText(snapshot.mandate.id)}: ${swiftbarText(snapshot.mandate.state)} (${snapshot.mandate.todayTotal}/${snapshot.mandate.capTotal})`)
      } else {
        lines.push("YOLO session: none")
      }
      lines.push("---")
      lines.push(`Guard: ${swiftbarText(snapshot.guard.level)} (${snapshot.guard.blocked} blocked today)`)
      lines.push(`-- Set guard block | bash=${quotedBin} param1=guard param2=block terminal=false refresh=true`)
      lines.push(`-- Set guard warn | bash=${quotedBin} param1=guard param2=warn terminal=false refresh=true`)
      lines.push("Refresh | refresh=true")
      return lines.join("\n")
    }
  }
}
