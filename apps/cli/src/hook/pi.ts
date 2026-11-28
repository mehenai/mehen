// The guard for pi: an extension file mehen writes to ~/.pi/agent/extensions
// ($PI_CODING_AGENT_DIR/extensions when set), which pi loads by itself.
// Uses async child_process.spawn (non-blocking), injects SESSION_CONTEXT on
// before_agent_start, and uses a structural PiExtensionAPI type so it has zero
// external package coupling.

import { SESSION_CONTEXT } from "./index.ts"

export const PI_MARKER = "// Written by mehen guard install. mehen guard remove takes it out; edits are lost on the next install."
export const PI_EXTENSION_FILE = "mehen-guard.ts"

export function piExtension(binary: string): string {
  return `${PI_MARKER}
import { spawn } from "node:child_process"

const MEHEN = ${JSON.stringify(binary)}
const SESSION_CONTEXT = ${JSON.stringify(SESSION_CONTEXT)}

type Verdict = { decision: "deny" | "warn" | "allow"; reason: string | null; card: string | null }

interface PiExtensionContext {
  cwd: string
  hasUI?: boolean
  ui?: {
    notify(message: string, level: "info" | "warning" | "error"): void
  }
}

interface PiToolCallEvent {
  toolName: string
  input: Record<string, unknown>
}

interface PiBeforeAgentStartEvent {
  systemPrompt?: string
}

interface PiExtensionAPI {
  on(event: "tool_call", handler: (event: PiToolCallEvent, ctx: PiExtensionContext) => Promise<{ block: true; reason: string } | void>): void
  on(event: "before_agent_start", handler: (event: PiBeforeAgentStartEvent, ctx: PiExtensionContext) => Promise<{ systemPrompt: string } | void>): void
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

function runCheck(payload: Record<string, unknown>): Promise<{ code: number | null; stdout: string; enoent: boolean }> {
  return new Promise((resolve) => {
    const child = spawn(MEHEN, ["hook", "check"], { stdio: ["pipe", "pipe", "ignore"] })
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
    }, 10_000)
    child.stdout?.setEncoding("utf8")
    child.stdout?.on("data", (chunk: string) => { stdout += chunk })
    child.on("error", (err: NodeJS.ErrnoException) => finish({ code: null, stdout, enoent: err.code === "ENOENT" }))
    child.on("close", (code) => finish({ code, stdout, enoent: false }))
    child.stdin?.end(JSON.stringify(payload))
  })
}

export default function (pi: PiExtensionAPI) {
  let warned = false
  pi.on("before_agent_start", async (event) => {
    const existing = typeof event?.systemPrompt === "string" ? event.systemPrompt : ""
    if (existing.includes(SESSION_CONTEXT)) return
    return { systemPrompt: existing ? \`\${existing}\\n\\n\${SESSION_CONTEXT}\` : SESSION_CONTEXT }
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
    if (verdict.decision === "deny") return { block: true, reason: verdict.reason ?? "Blocked by the Mehen guard." }
  })
}
`
}
