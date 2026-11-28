// mehen hook: the guard an agent harness runs before each tool call. It
// reads the harness's hook JSON on stdin and answers in that harness's
// shape: deny (with the reason the model reads and a card the person
// sees), warn (the card only), or nothing. The guard level comes from
// MEHEN_GUARD, else <MEHEN_HOME>/guard.json, else block. A hook is never
// the security boundary (the vault's bindings are); it keeps the agent
// from reading or writing keys by accident or because a page told it to.

import { EXIT } from "@mehen/protocol/api"
import { existsSync, readFileSync } from "node:fs"
import { homedir } from "node:os"
import { join } from "node:path"
import { defaultDataDir } from "../../../local/src/config.ts"
import type { Command } from "../command.ts"
import { usageError } from "../errors.ts"
import { LOCKS_DIR, assertSafeRoot, ensureSafeRoot, resolveHome } from "../home.ts"
import { withSlotLocks } from "../slot-lock.ts"
import { printJson, printLine } from "../output.ts"
import { selfLaunchPath, writePrivateAtomic } from "../install-state.ts"
import { codexAnswer } from "./codex.ts"
import { cursorAnswer, cursorFailure } from "./cursor.ts"
import { geminiAnswer } from "./gemini.ts"
import { appendGuardLog, guardLogPath } from "./guard-log.ts"
import { recordGuardStat } from "../widget/stats.ts"
import { type GuardResult, installGuards } from "./install.ts"
import { type Finding, commandFindings, globMatchesSecret, protectedWritePath, secretFile, secretInText, toolPath } from "./rules.ts"
import { windsurfAnswer } from "./windsurf.ts"

export const GUARD_LEVELS = ["block", "warn", "off"] as const
export type GuardLevel = (typeof GUARD_LEVELS)[number]
export type ToolCall = { tool: "read" | "write" | "shell" | "other"; path?: string; glob?: string; content?: string; command?: string; cwd: string }
export type Verdict = { decision: "deny" | "warn" | "allow"; findings: Finding[]; reason: string | null; card: string | null }
type Env = Record<string, string | undefined>

const FIX = {
  "secret-file": "Use the keys through Mehen instead: `mehen ls` lists them, `mehen fetch <item> <METHOD> <url>` (or the vault_fetch tool) makes the call, and `mehen run -- <command>` gives a program its variables without them reaching you. To move this file's keys into the vault, ask the person to run `mehen adopt file <path>` (or `mehen adopt scan` for the whole machine).",
  "secret-in-command": "Put the key in the vault (`mehen request api-key --provider <id>`, a person fills it in) and make the call through `mehen fetch` or `mehen run`, so the value never appears in a command.",
  "secret-in-write": "Store the key in the vault (`mehen request api-key --provider <id>`) and write a reference to it instead (`mehen://<item>#key`).",
} as const

export function guardLevel(env: Env): GuardLevel {
  const fromEnv = env.MEHEN_GUARD
  if (fromEnv && (GUARD_LEVELS as readonly string[]).includes(fromEnv)) return fromEnv as GuardLevel
  try {
    const path = join(resolveHome(env).root, "guard.json")
    if (existsSync(path)) {
      const level = (JSON.parse(readFileSync(path, "utf8")) as { level?: unknown }).level
      if (typeof level === "string" && (GUARD_LEVELS as readonly string[]).includes(level)) return level as GuardLevel
    }
  } catch {
    return "block"
  }
  return "block"
}

// The folders the guard keeps the agent out of beyond the fixed ones: the
// local vault's data (the one mehen up recorded, and the default) and
// Mehen's own home, wherever MEHEN_HOME puts it.
export function vaultDirs(env: Env): string[] {
  const dirs = [defaultDataDir(env)]
  try {
    dirs.push(resolveHome(env).root)
  } catch {
    // A home that cannot be resolved has nothing in it to guard.
  }
  try {
    const record = join(resolveHome(env).root, "local-vault.json")
    if (existsSync(record)) {
      const data = (JSON.parse(readFileSync(record, "utf8")) as { data?: unknown }).data
      if (typeof data === "string") dirs.push(data)
    }
  } catch {
    // An unreadable record changes nothing: the default is still guarded.
  }
  return dirs
}

// Set during `mehen hook <harness>` invocations so every deny/warn decision is
// recorded to guard-events.jsonl without side-effecting pure unit tests.
let activeHarness: Harness | null = null

function recordGuardDecision(env: Env, harness: Harness, tool: ToolCall["tool"], verdict: Verdict): void {
  if (verdict.decision !== "deny" && verdict.decision !== "warn") return
  const first = verdict.findings[0]
  if (!first) return
  try {
    const { root } = resolveHome(env)
    const now = new Date()
    appendGuardLog(guardLogPath(root), {
      at: now.toISOString(),
      harness,
      tool,
      rule: first.rule,
      action: verdict.decision,
    })
    recordGuardStat(root, {
      harness,
      action: verdict.decision,
      target: `${tool}:${first.rule}`,
      now,
    })
  } catch {
    // Logging must never break or override a guard decision.
  }
}

export function judge(call: ToolCall, level: GuardLevel, env: Env): Verdict {
  if (level === "off" || call.tool === "other") return { decision: "allow", findings: [], reason: null, card: null }
  const home = env.HOME || homedir()
  const dirs = vaultDirs(env)
  const findings: Finding[] = []
  if (call.tool === "read") {
    if (call.path) {
      const resolved = toolPath(call.path, home)
      const why = secretFile(resolved, call.cwd, home, dirs)
      if (why) findings.push({ rule: "secret-file", reason: `reading ${call.path} would show you its contents: ${why}`, path: call.path })
      else if (globMatchesSecret(call.path)) findings.push({ rule: "secret-file", reason: `reading ${call.path} would match environment or key files`, path: call.path })
    }
    if (call.glob && findings.length === 0) {
      const resolvedGlob = toolPath(call.glob, home)
      const why = secretFile(resolvedGlob, call.cwd, home, dirs)
      if (why) findings.push({ rule: "secret-file", reason: `searching ${call.glob} would read secret files: ${why}`, path: call.glob })
      else if (globMatchesSecret(call.glob)) findings.push({ rule: "secret-file", reason: `searching ${call.glob} would match environment or key files`, path: call.glob })
    }
  }
  if (call.tool === "shell" && call.command) findings.push(...commandFindings(call.command, call.cwd, home, dirs, env))
  if (call.tool === "write") {
    if (call.path) {
      const protectedWhy = protectedWritePath(toolPath(call.path, home), call.cwd, home, dirs, env)
      if (protectedWhy) findings.push({ rule: "secret-file", reason: `writing ${call.path} is blocked: ${protectedWhy}`, path: call.path })
    }
    if (call.content) {
      const inText = secretInText(call.content)
      if (inText) findings.push({ rule: "secret-in-write", reason: `the write to ${call.path ?? "the file"} carries ${inText}`, path: call.path })
    }
  }
  if (findings.length === 0) return { decision: "allow", findings, reason: null, card: null }
  const first = findings[0] as Finding
  const reason = `Mehen ${level === "block" ? "blocked this" : "noticed this"}: ${first.reason}. ${FIX[first.rule]}`
  const card = level === "block" ? `Mehen blocked a tool call: ${first.reason}.` : `Mehen: ${first.reason}. Set the guard to block with \`mehen guard block\`.`
  const verdict: Verdict = { decision: level === "block" ? "deny" : "warn", findings, reason, card }
  if (activeHarness !== null) recordGuardDecision(env, activeHarness, call.tool, verdict)
  return verdict
}

// ---- Claude Code ------------------------------------------------------------

type ClaudeInput = { hook_event_name?: string; cwd?: string; tool_name?: string; tool_input?: Record<string, unknown> }

const str = (value: unknown): string | undefined => (typeof value === "string" ? value : undefined)

export function claudeToolCall(input: ClaudeInput, _home = homedir()): ToolCall {
  const cwd = str(input.cwd) ?? process.cwd()
  const args = input.tool_input ?? {}
  switch (input.tool_name) {
    case "Read":
      return { tool: "read", path: str(args.file_path), cwd }
    case "Grep": {
      const path = str(args.path)
      const glob = str(args.glob)
      return path || glob ? { tool: "read", ...(path ? { path } : {}), ...(glob ? { glob } : {}), cwd } : { tool: "other", cwd }
    }
    case "Glob": {
      const path = str(args.path)
      const glob = str(args.pattern)
      return path || glob ? { tool: "read", ...(path ? { path } : {}), ...(glob ? { glob } : {}), cwd } : { tool: "other", cwd }
    }
    case "Bash":
      return { tool: "shell", command: str(args.command), cwd }
    case "Write":
      return { tool: "write", path: str(args.file_path), content: str(args.content), cwd }
    case "Edit":
      return { tool: "write", path: str(args.file_path), content: str(args.new_string), cwd }
    case "MultiEdit": {
      const edits = Array.isArray(args.edits) ? (args.edits as { new_string?: unknown }[]) : []
      return { tool: "write", path: str(args.file_path), content: edits.map((e) => str(e.new_string) ?? "").join("\n"), cwd }
    }
    case "NotebookEdit":
      return { tool: "write", path: str(args.notebook_path), content: str(args.new_source), cwd }
    default:
      return { tool: "other", cwd }
  }
}

export const SESSION_CONTEXT = "Mehen is on this machine. Keys stay in its vault and are never shown to you. To call an API with one, use the vault_fetch tool or `mehen fetch <item> <METHOD> <url>`; to run a program that needs its variables, `mehen run -- <command>`; `mehen ls` lists the keys you may use. Do not read .env files or other key files, and never paste a key into a command or a file: ask the person to add it with `mehen request`."

export function claudeAnswer(input: ClaudeInput, env: Env): Record<string, unknown> | null {
  if (input.hook_event_name === "SessionStart") return { hookSpecificOutput: { hookEventName: "SessionStart", additionalContext: SESSION_CONTEXT } }
  if (input.hook_event_name !== "PreToolUse") return null
  const verdict = judge(claudeToolCall(input, env.HOME || homedir()), guardLevel(env), env)
  if (verdict.decision === "deny") return { hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: verdict.reason }, systemMessage: verdict.card }
  if (verdict.decision === "warn") return { systemMessage: verdict.card }
  return null
}

// ---- the neutral shape, for the pi extension and anything else -------------

type NeutralInput = { tool?: unknown; path?: unknown; glob?: unknown; content?: unknown; command?: unknown; cwd?: unknown }

export function neutralAnswer(input: NeutralInput, env: Env): Verdict {
  const tool = input.tool === "read" || input.tool === "write" || input.tool === "shell" ? input.tool : "other"
  return judge({ tool, path: str(input.path), glob: str(input.glob), content: str(input.content), command: str(input.command), cwd: str(input.cwd) ?? process.cwd() }, guardLevel(env), env)
}

export const HARNESSES = ["claude-code", "cursor", "codex", "gemini", "windsurf", "check"] as const
type Harness = (typeof HARNESSES)[number]

// Harnesses let a tool call through when a hook fails with exit 1, unless it
// answers a denial (Cursor) or exits 2 with the reason on stderr (Claude Code,
// Codex, Gemini CLI, Windsurf): so whatever goes wrong here, fail closed.
const BLOCK = EXIT.usage

async function readInput(): Promise<Record<string, unknown>> {
  let input: unknown
  try {
    input = JSON.parse(await Bun.stdin.text())
  } catch {
    throw usageError("mehen hook reads one JSON object on stdin.", "mehen hook --help")
  }
  if (typeof input !== "object" || input === null || Array.isArray(input)) throw usageError("mehen hook reads one JSON object on stdin.", "mehen hook --help")
  return input as Record<string, unknown>
}

function answerFor(harness: Harness, input: Record<string, unknown>, env: Env): unknown {
  switch (harness) {
    case "check":
      return neutralAnswer(input, env)
    case "claude-code":
      return claudeAnswer(input as ClaudeInput, env)
    case "cursor":
      return cursorAnswer(input, env)
    case "codex":
      return codexAnswer(input, env)
    case "gemini":
      return geminiAnswer(input, env)
    case "windsurf":
      return windsurfAnswer(input, env)
  }
}

export const hookCommand: Command = {
  summary: "the guard an agent harness runs before each tool call: reads its hook JSON on stdin, answers deny, warn or nothing (mehen hook claude-code|cursor|codex|gemini|windsurf|check)",
  spec: { usage: "mehen hook <claude-code|cursor|codex|gemini|windsurf|check>", flags: {}, positionals: { min: 1, max: 1 } },
  examples: [["hook", "claude-code"], ["hook", "cursor"], ["hook", "codex"], ["hook", "gemini"], ["hook", "windsurf"], ["hook", "check"]],
  notes: [
    "claude-code answers PreToolUse with permissionDecision deny and a systemMessage card, and SessionStart with a short note on using the vault; unexpected errors exit 2 to block.",
    "cursor answers beforeShellExecution, beforeReadFile and preToolUse (Write/StrReplace/Edit/MultiEdit/EditNotebook) with { permission, user_message, agent_message }, and sessionStart with additional_context; it answers a denial when it cannot check the call.",
    "codex answers PreToolUse (Bash, apply_patch) and SessionStart in Claude Code's shape; when it cannot check the call it exits 2 with the reason on stderr, which Codex reads as a block.",
    "gemini answers BeforeTool and SessionStart for Gemini CLI; unexpected errors exit 2 to block.",
    "windsurf answers pre_read_code, pre_write_code and pre_run_command for Windsurf Cascade, exiting 2 with the reason on stderr to block.",
    "check takes { tool: read|write|shell, path?, content?, command?, cwd } and prints { decision, reason, card, findings }, for pi, OpenCode and any other harness.",
    "The level is MEHEN_GUARD, else guard.json in the mehen home, else block; warn shows the card without blocking, off says nothing.",
  ],
  async run({ args, env }) {
    const wanted = args.positionals[0]
    if (!(HARNESSES as readonly unknown[]).includes(wanted)) throw usageError(`mehen hook knows ${HARNESSES.join(", ")}, not ${JSON.stringify(wanted)}.`, "mehen hook --help")
    const harness = wanted as Harness
    activeHarness = harness
    try {
      if (harness === "check") {
        const answer = answerFor(harness, await readInput(), env)
        if (answer !== null) process.stdout.write(`${JSON.stringify(answer)}\n`)
        return EXIT.ok
      }
      let answer: unknown
      try {
        answer = answerFor(harness, await readInput(), env)
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error)
        if (harness === "cursor") {
          process.stdout.write(`${JSON.stringify(cursorFailure(message))}\n`)
          return EXIT.ok
        }
        process.stderr.write(`The Mehen guard could not check this call (${message}); run \`mehen doctor\` to see why.\n`)
        return BLOCK
      }
      if (harness === "windsurf") {
        const verdict = answer as { decision: "deny" | "warn" | "allow"; message: string | null }
        if (verdict.decision === "deny") {
          if (verdict.message) process.stderr.write(`${verdict.message}\n`)
          return BLOCK
        }
        if (verdict.decision === "warn" && verdict.message) process.stderr.write(`${verdict.message}\n`)
        return EXIT.ok
      }
      if (answer !== null) process.stdout.write(`${JSON.stringify(answer)}\n`)
      return EXIT.ok
    } finally {
      activeHarness = null
    }
  },
}

const RESTART: Record<GuardResult["agent"], string> = {
  "claude-code": "restart Claude Code to pick it up",
  pi: "restart pi (or /reload) to pick it up",
  cursor: "Cursor reloads hooks.json by itself; restart it if the hooks do not show in its Hooks settings",
  codex: "restart Codex to pick it up",
  opencode: "restart OpenCode to pick it up",
  gemini: "restart Gemini CLI to pick it up",
  windsurf: "reload Windsurf to pick it up",
}

export const guardCommand: Command = {
  summary: "the guard hooks: put them into your agents or take them out (install, remove), or set what they do (block, warn, off)",
  spec: { usage: "mehen guard [install|remove|block|warn|off] [--dry-run]", flags: { "dry-run": { type: "boolean" } }, positionals: { min: 0, max: 1 } },
  examples: [["guard"], ["guard", "install", "--json"], ["guard", "warn"], ["guard", "remove", "--dry-run"]],
  notes: [
    "install adds mehen's PreToolUse and SessionStart hooks to ~/.claude/settings.json (and, when Claude Code's sandbox is on, keeps the agent's shell out of the vault's data folder), a guard extension to ~/.pi/agent/extensions, mehen's hooks to ~/.cursor/hooks.json, and its PreToolUse and SessionStart hooks to ~/.codex/hooks.json ($CODEX_HOME when set), which Codex runs once you trust them in /hooks. remove takes out only what mehen wrote.",
    "The level is kept in guard.json in the mehen home; MEHEN_GUARD overrides it for one process.",
  ],
  async run({ args, json, env }) {
    const wanted = args.positionals[0]
    if (wanted === "install" || wanted === "remove") {
      const binary = selfLaunchPath(env)
      if (binary === null) throw usageError("The guard hooks name the installed mehen, and this one runs from source. Install mehen with `curl -fsSL https://mehen.dev/install | sh`, then run `mehen guard install`.", "mehen guard --help")
      const options = { home: env.HOME || homedir(), binary, remove: wanted === "remove", dryRun: args.bool("dry-run") }
      const { root } = resolveHome(env)
      const run = () =>
        installGuards({
          ...options,
          vaultDirs: vaultDirs(env),
          ownedFile: join(root, "guard-installed.json"),
          codexHome: env.CODEX_HOME || undefined,
          claudeConfigDir: env.CLAUDE_CONFIG_DIR || undefined,
          piAgentDir: env.PI_CODING_AGENT_DIR || undefined,
          xdgConfigHome: env.XDG_CONFIG_HOME || undefined,
        })
      // A dry run only reads: the home is checked, never created, and no
      // lock is taken. A real one takes the guard lock, so two never read
      // the same file and both write it.
      let results: GuardResult[]
      if (options.dryRun) {
        assertSafeRoot(root)
        results = await run()
      } else {
        ensureSafeRoot(root)
        results = await withSlotLocks([join(root, LOCKS_DIR, "guard.lock")], run)
      }
      if (json) printJson({ agents: results, level: guardLevel(env), ...(options.dryRun ? { dryRun: true } : {}) })
      else for (const result of results) {
        printLine(`${result.agent.padEnd(16)} guard ${result.status}${result.reason ? `: ${result.reason}` : ""}`)
        if (result.sandbox === "protected") printLine("                 the sandbox keeps the agent's shell out of the vault's data folder")
        if (result.sandbox === "off" && wanted === "install") printLine("                 turn Claude Code's sandbox on (/sandbox) and run `mehen guard install` again to keep the agent's shell out of the vault's files too")
        if (result.status === "added" || result.status === "updated" || result.status === "removed") printLine(`                 ${RESTART[result.agent]}`)
        if (result.next) printLine(`                 ${result.next}`)
      }
      return EXIT.ok
    }
    if (wanted !== undefined) {
      if (!(GUARD_LEVELS as readonly string[]).includes(wanted)) throw usageError(`mehen guard takes install, remove, block, warn or off, not ${JSON.stringify(wanted)}.`, "mehen guard --help")
      const { root } = resolveHome(env)
      ensureSafeRoot(root)
      await writePrivateAtomic(join(root, "guard.json"), `${JSON.stringify({ level: wanted })}\n`, 0o600)
    }
    const level = guardLevel(env)
    if (json) printJson({ level, source: env.MEHEN_GUARD ? "MEHEN_GUARD" : "guard.json" })
    else printLine(`Guard: ${level}${env.MEHEN_GUARD ? " (from MEHEN_GUARD)" : ""}`)
    return EXIT.ok
  },
}
