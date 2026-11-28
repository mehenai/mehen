// The guard and live HUD extension for pi: written to ~/.pi/agent/extensions
// ($PI_CODING_AGENT_DIR/extensions when set), which pi loads automatically.
// Uses async child_process.spawn (non-blocking), injects SESSION_CONTEXT on
// before_agent_start, drives ctx.ui.setStatus / ctx.ui.setWidget with a live
// Mehen badge, and registers `/mehen` for quick status / YOLO stop control.

import { SESSION_CONTEXT } from "./index.ts"

export const PI_MARKER = "// Written by mehen guard install. mehen guard remove takes it out; edits are lost on the next install."
export const PI_EXTENSION_FILE = "mehen-guard.ts"

export function piExtension(binary: string): string {
  return `${PI_MARKER}
import { spawn } from "node:child_process"

const MEHEN = ${JSON.stringify(binary)}
const SESSION_CONTEXT = ${JSON.stringify(SESSION_CONTEXT)}

type Verdict = { decision: "deny" | "warn" | "allow"; reason: string | null; card: string | null }
type WidgetStatus = {
  online?: boolean
  workspaceSlug?: string | null
  custody?: string | null
  frozen?: boolean
  tripped?: boolean
  pendingCount?: number
  hudUrl?: string | null
  yolo?: { id: string; preset: string; remainingMs: number } | null
  guard?: { level: string; blocked: number; warned: number }
}

interface PiExtensionContext {
  cwd: string
  hasUI?: boolean
  ui?: {
    notify(message: string, level: "info" | "warning" | "error"): void
    setStatus?(key: string, text: string | undefined): void
    setWidget?(key: string, lines: string[] | undefined): void
  }
}

interface PiToolCallEvent {
  toolName: string
  input: Record<string, unknown>
}

interface PiBeforeAgentStartEvent {
  systemPrompt?: string
}

interface PiCommandDef {
  description: string
  handler: (args: string, ctx: PiExtensionContext) => Promise<void> | void
}

interface PiExtensionAPI {
  on(event: "tool_call", handler: (event: PiToolCallEvent, ctx: PiExtensionContext) => Promise<{ block: true; reason: string } | void>): void
  on(event: "before_agent_start", handler: (event: PiBeforeAgentStartEvent, ctx: PiExtensionContext) => Promise<{ systemPrompt: string } | void>): void
  on(event: "session_start" | "turn_end", handler: (event: unknown, ctx: PiExtensionContext) => Promise<void> | void): void
  registerCommand?(name: string, def: PiCommandDef): void
}

function text(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined
}

// What pi's built-in tools carry, in the guard's neutral shape.
function call(toolName: string, input: Record<string, unknown>, cwd: string) {
  if (toolName === "bash") return { tool: "shell", command: text(input.command), cwd }
  if (toolName === "read" || toolName === "ls") {
    const path = text(input.path)
    return path ? { tool: "read", path, cwd } : null
  }
  if (toolName === "grep") {
    const path = text(input.path)
    const glob = text(input.glob) ?? text(input.include)
    return path || glob ? { tool: "read", ...(path ? { path } : {}), ...(glob ? { glob } : {}), cwd } : null
  }
  if (toolName === "find") {
    const path = text(input.path)
    const glob = text(input.pattern) ?? text(input.glob)
    return path || glob ? { tool: "read", ...(path ? { path } : {}), ...(glob ? { glob } : {}), cwd } : null
  }
  if (toolName === "write") return { tool: "write", path: text(input.path), content: text(input.content), cwd }
  if (toolName === "edit") {
    const edits = Array.isArray(input.edits) ? (input.edits as Record<string, unknown>[]) : [input]
    return { tool: "write", path: text(input.path), content: edits.map((e) => text(e.newText) ?? text(e.new_string) ?? "").join("\\n"), cwd }
  }
  return null
}

function runMehen(args: string[], stdinText: string | null, timeoutMs: number): Promise<{ code: number | null; stdout: string; enoent: boolean }> {
  return new Promise((resolve) => {
    const child = spawn(MEHEN, args, { stdio: [stdinText === null ? "ignore" : "pipe", "pipe", "ignore"] })
    let stdout = ""
    let done = false
    const finish = (result: { code: number | null; stdout: string; enoent: boolean }) => {
      if (done) return
      done = true
      clearTimeout(timer)
      resolve(result)
    }
    const timer = setTimeout(() => {
      try { child.kill("SIGKILL") } catch {}
      finish({ code: null, stdout, enoent: false })
    }, timeoutMs)
    child.stdout?.setEncoding("utf8")
    child.stdout?.on("data", (chunk: string) => { stdout += chunk })
    child.on("error", (err: NodeJS.ErrnoException) => finish({ code: null, stdout, enoent: err.code === "ENOENT" }))
    child.on("close", (code) => finish({ code, stdout, enoent: false }))
    if (stdinText !== null) child.stdin?.end(stdinText)
  })
}

function runCheck(payload: Record<string, unknown>) {
  return runMehen(["hook", "check"], JSON.stringify(payload), 10_000)
}

async function fetchStatus(): Promise<WidgetStatus | null> {
  const res = await runMehen(["widget", "status", "--format", "json"], null, 2000)
  if (res.code !== 0) return null
  try {
    return JSON.parse(res.stdout) as WidgetStatus
  } catch {
    return null
  }
}

function formatBadge(status: WidgetStatus): string {
  const parts = ["mehen"]
  if (status.workspaceSlug) parts.push(status.workspaceSlug)
  if (status.frozen) return \`\${parts.join(" | ")} | FROZEN\`
  if (status.pendingCount && status.pendingCount > 0) parts.push(\`\${status.pendingCount} pending\`)
  if (status.yolo) parts.push(\`yolo:\${status.yolo.preset}\`)
  if (status.guard) parts.push(\`guard:\${status.guard.level}\${status.guard.blocked > 0 ? \` (\${status.guard.blocked})\` : ""}\`)
  return parts.join(" | ")
}

async function refreshHud(ctx: PiExtensionContext): Promise<WidgetStatus | null> {
  if (!ctx.hasUI || !ctx.ui) return null
  const status = await fetchStatus()
  if (!status) return null
  ctx.ui.setStatus?.("mehen", formatBadge(status))
  const alerts: string[] = []
  if (status.frozen) alerts.push("Mehen vault is FROZEN: approvals and relays are paused.")
  if (status.tripped) alerts.push("Mehen mandate tripped: review in the vault before continuing.")
  if (status.pendingCount && status.pendingCount > 0) {
    alerts.push(\`Mehen: \${status.pendingCount} approval\${status.pendingCount === 1 ? "" : "s"} waiting\${status.hudUrl ? \` (\${status.hudUrl})\` : ""}\`)
  }
  if (status.yolo) {
    const mins = Math.max(1, Math.round(status.yolo.remainingMs / 60_000))
    alerts.push(\`Mehen YOLO active: \${status.yolo.preset} (\${mins}m left; run /mehen stop to revoke)\`)
  }
  ctx.ui.setWidget?.("mehen", alerts.length > 0 ? alerts : undefined)
  return status
}

export default function (pi: PiExtensionAPI) {
  let warned = false
  pi.on("before_agent_start", async (event) => {
    const existing = typeof event?.systemPrompt === "string" ? event.systemPrompt : ""
    if (existing.includes(SESSION_CONTEXT)) return
    return { systemPrompt: existing ? \`\${existing}\\n\\n\${SESSION_CONTEXT}\` : SESSION_CONTEXT }
  })
  pi.on("session_start", async (_event, ctx) => {
    await refreshHud(ctx)
  })
  pi.on("turn_end", async (_event, ctx) => {
    await refreshHud(ctx)
  })
  pi.registerCommand?.("mehen", {
    description: "Show Mehen vault status, pending approvals and YOLO session controls (/mehen [status|stop])",
    handler: async (rawArgs, ctx) => {
      const sub = (rawArgs ?? "").trim().toLowerCase()
      if (sub === "stop") {
        const res = await runMehen(["yolo", "stop", "--json"], null, 5000)
        if (ctx.hasUI && ctx.ui) {
          ctx.ui.notify(res.code === 0 ? "Mehen YOLO sessions stopped." : "Could not stop Mehen YOLO session.", res.code === 0 ? "info" : "error")
        }
        await refreshHud(ctx)
        return
      }
      const status = await refreshHud(ctx)
      if (ctx.hasUI && ctx.ui) {
        ctx.ui.notify(status ? formatBadge(status) : "Mehen status unavailable; run \`mehen doctor\`.", status ? "info" : "warning")
      }
    },
  })
  pi.on("tool_call", async (event, ctx) => {
    const neutral = call(event.toolName, (event.input ?? {}) as Record<string, unknown>, ctx.cwd)
    if (neutral === null) return
    const run = await runCheck(neutral)
    // mehen gone altogether: say so once and get out of the way.
    if (run.enoent) {
      if (!warned && ctx.hasUI && ctx.ui) ctx.ui.notify(\`Mehen is not installed at \${MEHEN} any more, so its guard is off. Remove ~/.pi/agent/extensions/mehen-guard.ts, or reinstall mehen.\`, "warning")
      warned = true
      return
    }
    // A guard that cannot answer blocks: it never lets a call through unseen.
    if (run.code !== 0) return { block: true, reason: "The Mehen guard could not check this call (mehen hook check failed); run \`mehen doctor\` to see why." }
    let verdict: Verdict
    try {
      verdict = JSON.parse(run.stdout) as Verdict
    } catch {
      return { block: true, reason: "The Mehen guard returned an unreadable verdict; run \`mehen doctor\` to see why." }
    }
    if (verdict.card && ctx.hasUI && ctx.ui) ctx.ui.notify(verdict.card, verdict.decision === "deny" ? "error" : "warning")
    if (verdict.decision === "deny" || verdict.decision === "warn") {
      void refreshHud(ctx)
    }
    if (verdict.decision === "deny") return { block: true, reason: verdict.reason ?? "Blocked by the Mehen guard." }
  })
}
`
}
