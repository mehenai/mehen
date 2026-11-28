// Safe cross-platform native desktop notifications for `mehen watch --notify`.
//
// Security invariants:
// 1. NEVER invokes a shell and NEVER concatenates untrusted strings into
//    AppleScript source. On macOS, uses `terminal-notifier` (argv-only) or
//    `/usr/bin/osascript` with a static `on run argv` script receiving title
//    and body strictly via argv!
// 2. Every string is sanitized through `visibleText()` and length-bounded.
// 3. Every click URL is validated through `askUrl()` against the active vault
//    scope (standard ask routes, security-notice, or /widget HUD); invalid or
//    foreign URLs are dropped and never handed to `-open`.

import { spawn } from "node:child_process"
import { existsSync } from "node:fs"
import { isAbsolute } from "node:path"
import { type AskVault, askUrl } from "../ask.ts"
import type { Env } from "../config.ts"
import { visibleText } from "../tty.ts"

export type NotifyUrgency = "low" | "normal" | "critical"

export type DesktopNotification = {
  title: string
  body: string
  urgency?: NotifyUrgency
  group?: string
  url?: string | null
  urlPurpose?: "ask" | "security-notice" | "widget"
  vault?: AskVault | null
}

export type NotifyPlan = {
  binary: string
  args: string[]
  url: string | null
}

export type WhichFn = (bin: string) => string | null
export type SpawnFn = (binary: string, args: string[]) => boolean

// Static AppleScript: receives title as item 1 of argv and body as item 2 of argv.
// Zero untrusted data is ever interpolated into this script string.
export const STATIC_OSASCRIPT_NOTIFY =
  'on run argv\n  set t to item 1 of argv\n  set b to item 2 of argv\n  display notification b with title t\nend run'

function defaultWhich(env: Env): WhichFn {
  return (bin: string) => {
    if (isAbsolute(bin)) return existsSync(bin) ? bin : null
    return Bun.which(bin, { PATH: env.PATH ?? process.env.PATH ?? "" })
  }
}

function defaultSpawn(binary: string, args: string[]): boolean {
  try {
    const child = spawn(binary, args, { detached: true, stdio: "ignore" })
    child.on("error", () => {})
    child.unref()
    return true
  } catch {
    return false
  }
}

function cleanText(raw: string, maxLen: number): string {
  return visibleText(raw).replace(/[\r\n]+/g, " ").trim().slice(0, maxLen)
}

// Escapes Pango/HTML markup characters for Linux notify-send daemons (GNOME,
// dunst, mako) so untrusted text cannot inject `<a href="...">` links.
function escapePangoMarkup(text: string): string {
  return text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;")
}

// Escapes a leading hyphen for terminal-notifier (NSUserDefaults parses
// arguments starting with `-` as option flags unless backslash-escaped).
function escapeTerminalNotifierArg(text: string): string {
  return text.startsWith("-") ? `\\${text}` : text
}

const SAFE_NOTIFY_GROUP = /^[A-Za-z0-9._:][A-Za-z0-9._:-]{0,63}$/

function sanitizeNotifyGroup(raw: string | undefined): string | null {
  if (!raw) return null
  const cleaned = cleanText(raw, 64)
  return SAFE_NOTIFY_GROUP.test(cleaned) ? cleaned : null
}

// Validates a notification click URL strictly via askUrl(). Returns null for
// any foreign origin, unexpected path, or missing vault scope.
export function validateNotifyUrl(
  rawUrl: string | null | undefined,
  vault: AskVault | null | undefined,
  purpose: "ask" | "security-notice" | "widget" = "ask",
): string | null {
  if (!rawUrl || !vault) return null
  if (purpose === "security-notice") return askUrl(rawUrl, vault, { purpose: "security-notice" })?.url ?? null
  if (purpose === "widget") return askUrl(rawUrl, vault, { purpose: "widget" })?.url ?? null
  return askUrl(rawUrl, vault)?.url ?? null
}

// Builds the argv-safe command plan for the host platform without executing it.
export function buildNotifyPlan(
  notification: DesktopNotification,
  options: { platform?: NodeJS.Platform; env?: Env; which?: WhichFn } = {},
): NotifyPlan | null {
  const platform = options.platform ?? process.platform
  const env = options.env ?? process.env
  const which = options.which ?? defaultWhich(env)

  if (env.SSH_CONNECTION || env.SSH_CLIENT) return null

  const title = cleanText(notification.title, 120) || "Mehen"
  const body = cleanText(notification.body, 300)
  const urgency: NotifyUrgency = notification.urgency ?? "normal"
  const safeUrl = validateNotifyUrl(notification.url, notification.vault, notification.urlPurpose ?? "ask")

  if (platform === "darwin") {
    const tn = which("terminal-notifier")
    if (tn) {
      const args = ["-title", escapeTerminalNotifierArg(title), "-message", escapeTerminalNotifierArg(body)]
      const group = sanitizeNotifyGroup(notification.group)
      if (group) args.push("-group", group)
      if (safeUrl) args.push("-open", safeUrl)
      return { binary: tn, args, url: safeUrl }
    }
    const osascript = which("/usr/bin/osascript") ?? which("osascript")
    if (!osascript) return null
    return {
      binary: osascript,
      args: ["-e", STATIC_OSASCRIPT_NOTIFY, "--", title, body],
      url: safeUrl,
    }
  }

  if (platform === "linux") {
    if (!env.DISPLAY && !env.WAYLAND_DISPLAY && !env.DBUS_SESSION_BUS_ADDRESS) return null
    const notifySend = which("notify-send")
    if (!notifySend) return null
    const safeBody = escapePangoMarkup(body)
    const bodyWithHint = safeUrl ? `${safeBody}\n${escapePangoMarkup(safeUrl)}` : safeBody
    return {
      binary: notifySend,
      args: ["--app-name=Mehen", `--urgency=${urgency}`, "--", title, bodyWithHint],
      url: safeUrl,
    }
  }

  return null
}

export function sendDesktopNotification(
  notification: DesktopNotification,
  options: { platform?: NodeJS.Platform; env?: Env; which?: WhichFn; spawn?: SpawnFn } = {},
): { sent: boolean; plan: NotifyPlan | null } {
  const plan = buildNotifyPlan(notification, options)
  if (!plan) return { sent: false, plan: null }
  const runner = options.spawn ?? defaultSpawn
  return { sent: runner(plan.binary, plan.args), plan }
}
