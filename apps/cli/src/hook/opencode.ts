// The guard for OpenCode: a marker-owned plugin file mehen writes to
// ~/.config/opencode/plugins/mehen-guard.ts ($XDG_CONFIG_HOME when set).
// Hooks `tool.execute.before` (calling `mehen hook check` asynchronously,
// failing closed on error) and injects SESSION_CONTEXT via
// `experimental.chat.system.transform`.

import { SESSION_CONTEXT } from "./index.ts"

export const OPENCODE_MARKER = "// Written by mehen guard install. mehen guard remove takes it out; edits are lost on the next install."
export const OPENCODE_PLUGIN_FILE = "mehen-guard.ts"

export function opencodePlugin(binary: string): string {
  return `${OPENCODE_MARKER}
import { spawn } from "node:child_process"

const MEHEN = ${JSON.stringify(binary)}
const SESSION_CONTEXT = ${JSON.stringify(SESSION_CONTEXT)}

type Verdict = { decision: "deny" | "warn" | "allow"; reason: string | null; card: string | null }
type PluginContext = { directory?: string; worktree?: string }
type BeforeInput = { tool?: string; args?: Record<string, unknown> }
type BeforeOutput = { args?: Record<string, unknown> }
type SystemOutput = { system?: string[] }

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

export const MehenGuardPlugin = async (ctx: PluginContext = {}) => {
  const cwd = ctx.directory ?? ctx.worktree ?? process.cwd()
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
        throw new Error("The Mehen guard could not check this call (mehen hook check failed); run \`mehen doctor\` to see why.")
      }
      let verdict: Verdict
      try {
        verdict = JSON.parse(run.stdout) as Verdict
      } catch {
        throw new Error("The Mehen guard returned an unreadable verdict; run \`mehen doctor\` to see why.")
      }
      if (verdict.decision === "deny") {
        throw new Error(verdict.reason ?? "Blocked by the Mehen guard.")
      }
    },
  }
}

export default MehenGuardPlugin
`
}
