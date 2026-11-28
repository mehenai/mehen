// mehen hook windsurf: the guard in Windsurf Cascade's hooks
// (~/.codeium/windsurf/hooks.json). Handles pre_read_code, pre_write_code and
// pre_run_command. Windsurf treats exit code 2 (with reason on stderr) as a
// block on pre-hooks; exit 0 allows the action to proceed.

import { type ToolCall, guardLevel, judge } from "./index.ts"

type Env = Record<string, string | undefined>
export type WindsurfInput = {
  agent_action_name?: unknown
  hook_event_name?: unknown
  cwd?: unknown
  workspace_roots?: unknown
  tool_info?: unknown
}
export type WindsurfVerdict = { decision: "deny" | "warn" | "allow"; message: string | null }

export const WINDSURF_EVENTS = ["pre_read_code", "pre_write_code", "pre_run_command"] as const

const str = (value: unknown): string | undefined => (typeof value === "string" ? value : undefined)

function strings(value: unknown): string[] {
  if (typeof value === "string") return [value]
  if (Array.isArray(value)) return value.flatMap(strings)
  if (typeof value === "object" && value !== null) return Object.values(value).flatMap(strings)
  return []
}

function cwdOf(input: WindsurfInput): string {
  const roots = Array.isArray(input.workspace_roots) ? input.workspace_roots : []
  return str(input.cwd) ?? str(roots[0]) ?? process.cwd()
}

function writeContent(info: Record<string, unknown>): string {
  if (Array.isArray(info.edits)) {
    return info.edits
      .map((edit) => {
        if (typeof edit !== "object" || edit === null) return ""
        const e = edit as Record<string, unknown>
        return str(e.new_string) ?? str(e.new_text) ?? str(e.content) ?? ""
      })
      .join("\n")
  }
  return str(info.content) ?? str(info.new_string) ?? strings(info).join("\n")
}

export function windsurfToolCall(input: WindsurfInput): ToolCall {
  const cwd = cwdOf(input)
  const event = str(input.agent_action_name) ?? str(input.hook_event_name)
  const info = typeof input.tool_info === "object" && input.tool_info !== null ? (input.tool_info as Record<string, unknown>) : {}
  switch (event) {
    case "pre_read_code":
      return { tool: "read", path: str(info.file_path) ?? str(info.path), cwd }
    case "pre_write_code":
      return { tool: "write", path: str(info.file_path) ?? str(info.path), content: writeContent(info), cwd }
    case "pre_run_command":
      return { tool: "shell", command: str(info.command_line) ?? str(info.command), cwd }
    default:
      return { tool: "other", cwd }
  }
}

export function windsurfAnswer(input: WindsurfInput, env: Env): WindsurfVerdict {
  const event = str(input.agent_action_name) ?? str(input.hook_event_name)
  if (!(WINDSURF_EVENTS as readonly unknown[]).includes(event)) return { decision: "allow", message: null }
  const verdict = judge(windsurfToolCall(input), guardLevel(env), env)
  if (verdict.decision === "deny") return { decision: "deny", message: verdict.reason ?? verdict.card ?? "Blocked by the Mehen guard." }
  if (verdict.decision === "warn") return { decision: "warn", message: verdict.card }
  return { decision: "allow", message: null }
}
