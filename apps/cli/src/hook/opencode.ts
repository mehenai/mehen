// The guard and toast plugin for OpenCode: a marker-owned plugin file mehen
// writes to ~/.config/opencode/plugins/mehen-guard.ts ($XDG_CONFIG_HOME when
// set). Hooks `tool.execute.before` (calling `mehen hook check` asynchronously,
// failing closed on error and showing clean TUI toast feedback on block/warn),
// injects SESSION_CONTEXT via `experimental.chat.system.transform`, and shows
// pending approval / tripped mandate toasts on idle events.

import { SESSION_CONTEXT } from "./index.ts"

export const OPENCODE_MARKER = "// Written by mehen guard install. mehen guard remove takes it out; edits are lost on the next install."
export const OPENCODE_PLUGIN_FILE = "mehen-guard.ts"

export function opencodePlugin(binary: string): string {
  return `${OPENCODE_MARKER}
import { spawn } from "node:child_process"

const MEHEN = ${JSON.stringify(binary)}
const SESSION_CONTEXT = ${JSON.stringify(SESSION_CONTEXT)}

type Verdict = { decision: "deny" | "warn" | "allow"; reason: string | null; card: string | null }
type ToastVariant = "info" | "warning" | "error" | "success"
type ToastClient = {
  tui?: {
    showToast?: (options: { body: { title?: string; message: string; variant?: ToastVariant } }) => Promise<unknown> | unknown
  }
}
type PluginContext = { directory?: string; worktree?: string; client?: ToastClient }
type BeforeInput = { tool?: string; args?: Record<string, unknown> }
type BeforeOutput = { args?: Record<string, unknown> }
type SystemOutput = { system?: string[] }
type PluginEvent = { event?: { type?: string } }

function text(value: unknown): string | undefined {
  return typeof value === "string" ? value : undefined
}

function neutralCall(toolName: string, args: Record<string, unknown>, cwd: string) {
  const name = toolName.toLowerCase()
  if (name === "bash" || name === "shell") return { tool: "shell", command: text(args.command), cwd }
  if (name === "read" || name === "list" || name === "ls") {
    const path = text(args.filePath) ?? text(args.file_path) ?? text(args.path)
    return path ? { tool: "read", path, cwd } : null
  }
  if (name === "grep") {
    const path = text(args.filePath) ?? text(args.file_path) ?? text(args.path)
    const glob = text(args.include) ?? text(args.glob)
    return path || glob ? { tool: "read", ...(path ? { path } : {}), ...(glob ? { glob } : {}), cwd } : null
  }
  if (name === "glob") {
    const path = text(args.filePath) ?? text(args.file_path) ?? text(args.path)
    const glob = text(args.pattern) ?? text(args.glob) ?? text(args.include)
    return path || glob ? { tool: "read", ...(path ? { path } : {}), ...(glob ? { glob } : {}), cwd } : null
  }
  if (name === "write" || name === "edit" || name === "patch" || name === "multiedit") {
    const path = text(args.filePath) ?? text(args.file_path) ?? text(args.path)
    const content = text(args.content) ?? text(args.newString) ?? text(args.new_string) ?? text(args.patchText) ?? ""
    return { tool: "write", ...(path ? { path } : {}), content, cwd }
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

function runWidgetStatus(): Promise<{ code: number | null; stdout: string }> {
  return new Promise((resolve) => {
    const child = spawn(MEHEN, ["widget", "status", "--format", "json"], { stdio: ["ignore", "pipe", "ignore"] })
    let stdout = ""
    let done = false
    const finish = (result: { code: number | null; stdout: string }) => {
      if (done) return
      done = true
      clearTimeout(timer)
      resolve(result)
    }
    const timer = setTimeout(() => {
      try { child.kill("SIGKILL") } catch {}
      finish({ code: null, stdout })
    }, 2000)
    child.stdout?.setEncoding("utf8")
    child.stdout?.on("data", (chunk: string) => { stdout += chunk })
    child.on("error", () => finish({ code: null, stdout }))
    child.on("close", (code) => finish({ code, stdout }))
  })
}

async function showToast(ctx: PluginContext, title: string, message: string, variant: ToastVariant): Promise<void> {
  const fn = ctx.client?.tui?.showToast
  if (typeof fn !== "function") return
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    await Promise.race([
      Promise.resolve(fn({ body: { title, message, variant } })),
      new Promise<void>((resolve) => {
        timer = setTimeout(resolve, 250)
      }),
    ])
  } catch {
    // Toast delivery is best effort and must never weaken or delay guard enforcement.
  } finally {
    if (timer !== undefined) clearTimeout(timer)
  }
}

export const MehenGuardPlugin = async (ctx: PluginContext = {}) => {
  const cwd = ctx.directory ?? ctx.worktree ?? process.cwd()
  let lastPendingToast = 0
  return {
    "experimental.chat.system.transform": async (_input: unknown, output: SystemOutput) => {
      if (Array.isArray(output.system) && !output.system.includes(SESSION_CONTEXT)) {
        output.system.push(SESSION_CONTEXT)
      }
    },
    "tool.execute.before": async (input: BeforeInput, output: BeforeOutput) => {
      const toolName = text(input.tool)
      if (!toolName) return
      const args = (output?.args ?? input.args ?? {}) as Record<string, unknown>
      const neutral = neutralCall(toolName, args, cwd)
      if (neutral === null) return
      const run = await runCheck(neutral)
      if (run.enoent) return
      if (run.code !== 0) {
        const msg = "The Mehen guard could not check this call (mehen hook check failed); run \`mehen doctor\` to see why."
        await showToast(ctx, "Mehen Guard Error", msg, "error")
        throw new Error(msg)
      }
      let verdict: Verdict
      try {
        verdict = JSON.parse(run.stdout) as Verdict
      } catch {
        const msg = "The Mehen guard returned an unreadable verdict; run \`mehen doctor\` to see why."
        await showToast(ctx, "Mehen Guard Error", msg, "error")
        throw new Error(msg)
      }
      if (verdict.decision === "warn" && verdict.card) {
        await showToast(ctx, "Mehen Guard Warning", verdict.card, "warning")
      }
      if (verdict.decision === "deny") {
        await showToast(ctx, "Mehen Guard Blocked", verdict.card ?? verdict.reason ?? "Blocked by the Mehen guard.", "error")
        throw new Error(verdict.reason ?? "Blocked by the Mehen guard.")
      }
    },
    event: async ({ event }: PluginEvent = {}) => {
      if (event?.type !== "session.idle") return
      const res = await runWidgetStatus()
      if (res.code !== 0) return
      try {
        const snap = JSON.parse(res.stdout) as { pendingCount?: number; frozen?: boolean; tripped?: boolean }
        const count = typeof snap.pendingCount === "number" ? snap.pendingCount : 0
        if (snap.frozen) {
          await showToast(ctx, "Mehen Vault Frozen", "Workspace is frozen. Unfreeze in the vault to continue.", "error")
        } else if (snap.tripped) {
          await showToast(ctx, "Mehen Mandate Tripped", "Rate limit tripped the active mandate. Review in the vault.", "warning")
        } else if (count > 0 && count !== lastPendingToast) {
          lastPendingToast = count
          await showToast(ctx, "Mehen Approvals Waiting", \`\${count} pending approval\${count === 1 ? "" : "s"} waiting in the vault.\`, "warning")
        } else if (count === 0) {
          lastPendingToast = 0
        }
      } catch {
        // Ignore unreadable status output.
      }
    },
  }
}

export default MehenGuardPlugin
`
}
