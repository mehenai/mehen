// mehen hook gemini: the guard in Gemini CLI's hooks (~/.gemini/settings.json).
// Handles BeforeTool (read_file, write_file, replace, run_shell_command,
// grep_search, glob) and SessionStart (SESSION_CONTEXT). On deny, outputs
// `{ decision: "deny", reason, systemMessage }`; on warn, `{ decision: "allow",
// systemMessage }`; unexpected hook errors fail closed with exit 2.

import { type ToolCall, SESSION_CONTEXT, guardLevel, judge } from "./index.ts"
import { homedir } from "node:os"

type Env = Record<string, string | undefined>
export type GeminiInput = { hook_event_name?: unknown; cwd?: unknown; tool_name?: unknown; tool_input?: unknown }
export type GeminiAnswer =
  | { decision: "deny" | "allow"; reason?: string; systemMessage?: string }
  | { hookSpecificOutput: { hookEventName: "SessionStart"; additionalContext: string } }

export const GEMINI_TOOLS = "read_file|write_file|replace|run_shell_command|grep_search|glob"

const str = (value: unknown): string | undefined => (typeof value === "string" ? value : undefined)

export function geminiToolCall(input: GeminiInput, _home = homedir()): ToolCall {
  const cwd = str(input.cwd) ?? process.cwd()
  const args = typeof input.tool_input === "object" && input.tool_input !== null ? (input.tool_input as Record<string, unknown>) : {}
  switch (input.tool_name) {
    case "read_file":
      return { tool: "read", path: str(args.file_path) ?? str(args.path) ?? str(args.absolute_path), cwd }
    case "grep_search": {
      const path = str(args.path) ?? str(args.dir_path) ?? str(args.file_path)
      const glob = str(args.include) ?? str(args.glob)
      return path || glob ? { tool: "read", ...(path ? { path } : {}), ...(glob ? { glob } : {}), cwd } : { tool: "other", cwd }
    }
    case "glob": {
      const path = str(args.path) ?? str(args.dir_path) ?? str(args.file_path)
      const glob = str(args.pattern) ?? str(args.glob) ?? str(args.include)
      return path || glob ? { tool: "read", ...(path ? { path } : {}), ...(glob ? { glob } : {}), cwd } : { tool: "other", cwd }
    }
    case "run_shell_command":
      return { tool: "shell", command: str(args.command), cwd }
    case "write_file":
      return { tool: "write", path: str(args.file_path) ?? str(args.path), content: str(args.content), cwd }
    case "replace":
      return { tool: "write", path: str(args.file_path) ?? str(args.path), content: str(args.new_string) ?? str(args.replacement), cwd }
    default:
      return { tool: "other", cwd }
  }
}

export function geminiAnswer(input: GeminiInput, env: Env): GeminiAnswer | null {
  if (input.hook_event_name === "SessionStart") {
    return { hookSpecificOutput: { hookEventName: "SessionStart", additionalContext: SESSION_CONTEXT } }
  }
  if (input.hook_event_name !== "BeforeTool") return null
  const home = env.HOME || homedir()
  const verdict = judge(geminiToolCall(input, home), guardLevel(env), env)
  if (verdict.decision === "deny") {
    return { decision: "deny", ...(verdict.reason ? { reason: verdict.reason } : {}), ...(verdict.card ? { systemMessage: verdict.card } : {}) }
  }
  if (verdict.decision === "warn") {
    return { decision: "allow", ...(verdict.card ? { systemMessage: verdict.card } : {}) }
  }
  return null
}
