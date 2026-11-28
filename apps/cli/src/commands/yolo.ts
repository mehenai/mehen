// mehen yolo: bounded, auditable autonomous agent sessions.
//
// Security invariants (non-negotiable):
// 1. Ambient secret scrubbing is ALWAYS ON (parent shell API keys are never inherited).
// 2. --no-lease is ALWAYS ON (placeholders/base-URLs only; leased secrets refuse launch).
// 3. MEHEN_GUARD=block is ALWAYS forced in the child environment.
// 4. Duration is strictly bounded to 30m..8h (default 2h; >8h or forever rejected).
// 5. read-only and dev presets NEVER allow delete.
// 6. Human passkey approval via an askUrl()-validated vault link is ALWAYS required.
// 7. Exit, Ctrl-C (SIGINT) or SIGTERM immediately revokes the session mandate
//    and prints a Session Receipt.

import { constants } from "node:os"
import { basename, dirname } from "node:path"
import * as tty from "node:tty"
import { EXIT, type RunCreated } from "@mehen/protocol/api"
import { type AskUrl, askUrl, mandateAsk, requestedBy, withContext } from "../ask.ts"
import type { Command } from "../command.ts"
import { type Env, configWorkspace } from "../config.ts"
import { CliError, toCliError, usageError } from "../errors.ts"
import { ensureSafeRoot, resolveHome } from "../home.ts"
import { guardLogPath, readGuardLog } from "../hook/guard-log.ts"
import { mandateUses } from "../mandate-operations.ts"
import { note, printAsk, printJson, printLine, table } from "../output.ts"
import type { RunRelay } from "../relay/index.ts"
import { type AdHocSpec, checkAdHocConflicts, checkItemSpecs, parseItemSpec, resolveAdHocItems } from "../run/ad-hoc.ts"
import { locateProjectManifest } from "../run/bound-project.ts"
import { inheritedEnv, resolveEnv } from "../run/environment.ts"
import { type Located, findManifest, gitFacts, locateManifest } from "../run/manifest.ts"
import { signalProcessGroup } from "../run/renewal.ts"
import { dotenvFiles } from "../run/run-warnings.ts"
import { type VaultSession, openSession, pollIntervalMs } from "../session.ts"
import { colourEnabled, segments, styler, visibleText } from "../tty.ts"
import { openUrl, sshTunnel, tunnelLine } from "../up/browser.ts"
import { VaultApiError } from "../vault-api.ts"
import {
  YOLO_DURATION_SECONDS,
  YOLO_PRESET_POLICY,
  type YoloDuration,
  type YoloPreset,
  fetchAudit,
  pollYoloProposal,
  proposeYoloMandate,
  revokeYoloMandate,
} from "../vault-extended.ts"
import {
  YOLO_HARNESS_SHORTCUTS,
  type YoloSessionRecord,
  activeYoloSessions,
  expandHarnessCommand,
  formatDurationMs,
  newYoloSessionId,
  parseMaxPerMinute,
  parseOnHold,
  parseYoloDuration,
  parseYoloPreset,
  readYoloSessions,
  upsertYoloSession,
} from "../yolo/sessions.ts"

export const YOLO_USAGE =
  "mehen yolo [--for 30m|1h|2h|4h|8h] [--preset read-only|dev|ship] [--on-hold wait|deny] [--item <slug>]... [--project <id>] [--env <env>] [--max-per-minute <n>] [--allow-dotenv] [--no-open] [--timeout <sec>] -- <command...> | mehen yolo claude|codex|pi|opencode [args...] | mehen yolo stop [<id>] | mehen yolo audit [<id>]"

const HELP = "mehen yolo --help"
const APPROVAL_WAIT_DEFAULT_SEC = 300
const APPROVAL_WAIT_MAX_SEC = 900

export type ParsedYoloAction =
  | {
      kind: "run"
      duration: YoloDuration
      preset: YoloPreset
      onHold: "wait" | "deny"
      items: AdHocSpec[]
      project: string | null
      env: string | null
      maxPerMinute: number
      allowDotenv: boolean
      noOpen: boolean
      timeoutSec: number
      json: boolean
      noQr: boolean
      harness: string
      command: string[]
    }
  | { kind: "stop"; id: string | null; json: boolean }
  | { kind: "audit"; id: string | null; json: boolean }

const VALUE_FLAGS = new Set(["--for", "--preset", "--on-hold", "--item", "--project", "--env", "--max-per-minute", "--timeout", "--workspace"])
const BOOL_FLAGS = new Set(["--allow-dotenv", "--no-open", "--json", "--no-qr"])

function takeFlagValue(argv: string[], i: number, flag: string): { value: string; nextIndex: number } {
  const arg = argv[i]!
  const eq = arg.indexOf("=")
  if (eq !== -1) return { value: arg.slice(eq + 1), nextIndex: i }
  const next = argv[i + 1]
  if (next === undefined || next.startsWith("--")) {
    throw usageError(`${flag} needs a value. Usage: ${YOLO_USAGE}`, HELP)
  }
  return { value: next, nextIndex: i + 1 }
}

function parseTimeoutSec(raw: string | null): number {
  if (raw === null) return APPROVAL_WAIT_DEFAULT_SEC
  const n = /^\d+$/.test(raw.trim()) ? Number(raw.trim()) : Number.NaN
  if (!Number.isInteger(n) || n < 1 || n > APPROVAL_WAIT_MAX_SEC) {
    throw usageError(`--timeout takes whole seconds from 1 to ${APPROVAL_WAIT_MAX_SEC}.`, HELP)
  }
  return n
}

// Custom argv parser that cleanly supports:
// - `mehen yolo --for 1h --preset dev -- my-agent --some-flag`
// - `mehen yolo claude -p "fix tests"` (harness flags pass through)
// - `mehen yolo codex --for 1h --preset read-only` (mehen flags after shortcut)
// - `mehen yolo stop [<id>]` and `mehen yolo audit [<id>]`
export function parseYoloArgs(argv: string[], isTty = tty.isatty(0)): ParsedYoloAction {
  let forRaw: string | null = null
  let presetRaw: string | null = null
  let onHoldRaw: string | null = null
  let project: string | null = null
  let envName: string | null = null
  let maxPerMinuteRaw: string | null = null
  let timeoutRaw: string | null = null
  let allowDotenv = false
  let noOpen = false
  let json = false
  let noQr = false
  const items: AdHocSpec[] = []
  let subcommand: "stop" | "audit" | null = null
  let subArg: string | null = null
  let shortcut: string | null = null
  let command: string[] = []

  const setFlag = (name: string, value: string): void => {
    switch (name) {
      case "--for":
        forRaw = value
        break
      case "--preset":
        presetRaw = value
        break
      case "--on-hold":
        onHoldRaw = value
        break
      case "--item":
        items.push(parseItemSpec(value))
        break
      case "--project":
        project = value
        break
      case "--env":
        envName = value
        break
      case "--max-per-minute":
        maxPerMinuteRaw = value
        break
      case "--timeout":
        timeoutRaw = value
        break
      case "--workspace":
        // Already folded into MEHEN_WORKSPACE by cli.ts.
        break
    }
  }

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!
    if (arg === "--") {
      const rest = argv.slice(i + 1)
      if (shortcut !== null) {
        command.push(...rest)
      } else {
        command = rest
      }
      break
    }

    const eq = arg.indexOf("=")
    const flagName = eq === -1 ? arg : arg.slice(0, eq)

    // When a built-in harness shortcut has already been seen, accept trailing
    // mehen YOLO flags before unknown child flags, then forward the rest as-is.
    if (shortcut !== null) {
      if (VALUE_FLAGS.has(flagName)) {
        const { value, nextIndex } = takeFlagValue(argv, i, flagName)
        setFlag(flagName, value)
        i = nextIndex
        continue
      }
      if (BOOL_FLAGS.has(arg)) {
        if (arg === "--allow-dotenv") allowDotenv = true
        else if (arg === "--no-open") noOpen = true
        else if (arg === "--json") json = true
        else if (arg === "--no-qr") noQr = true
        continue
      }
      command.push(...argv.slice(i))
      break
    }

    if (arg === "--inherit-secrets") {
      throw usageError("mehen yolo always scrubs ambient shell secrets; --inherit-secrets is not permitted in YOLO mode.", HELP)
    }
    if (arg === "--allow-lease" || arg === "--lease") {
      throw usageError("mehen yolo enforces --no-lease (placeholders only); raw leased secrets are not permitted in YOLO mode.", HELP)
    }

    if (VALUE_FLAGS.has(flagName)) {
      const { value, nextIndex } = takeFlagValue(argv, i, flagName)
      setFlag(flagName, value)
      i = nextIndex
      continue
    }
    if (BOOL_FLAGS.has(arg)) {
      if (arg === "--allow-dotenv") allowDotenv = true
      else if (arg === "--no-open") noOpen = true
      else if (arg === "--json") json = true
      else if (arg === "--no-qr") noQr = true
      continue
    }
    if (arg.startsWith("-")) {
      throw usageError(`Unknown option ${arg} for \`${YOLO_USAGE}\`.`, HELP)
    }

    if (subcommand === null && (arg === "stop" || arg === "audit")) {
      subcommand = arg
      continue
    }
    if (subcommand !== null) {
      if (subArg !== null) throw usageError(`mehen yolo ${subcommand} takes at most one session or mandate id.`, HELP)
      subArg = arg
      continue
    }
    if ((YOLO_HARNESS_SHORTCUTS as readonly string[]).includes(arg)) {
      shortcut = arg
      continue
    }
    // Plain command without `--` separator.
    command = argv.slice(i)
    break
  }

  if (subcommand === "stop") {
    return { kind: "stop", id: subArg, json }
  }
  if (subcommand === "audit") {
    return { kind: "audit", id: subArg, json }
  }

  const duration = parseYoloDuration(forRaw, HELP)
  const preset = parseYoloPreset(presetRaw, HELP)
  const onHold = parseOnHold(onHoldRaw, isTty, HELP)
  const maxPerMinute = parseMaxPerMinute(maxPerMinuteRaw, YOLO_PRESET_POLICY[preset].maxPerMinute, HELP)
  const timeoutSec = parseTimeoutSec(timeoutRaw)
  if (items.length > 0) checkItemSpecs(items)

  let finalCommand: string[]
  let harness: string
  if (shortcut !== null) {
    const expanded = expandHarnessCommand(shortcut, command)
    harness = expanded.harness
    finalCommand = expanded.command
  } else {
    finalCommand = command
    harness = finalCommand[0] ? basename(finalCommand[0]) : ""
  }

  if (finalCommand.length === 0) {
    throw usageError(`Name a harness shortcut (${YOLO_HARNESS_SHORTCUTS.join(", ")}) or a command after --. Usage: ${YOLO_USAGE}`, HELP)
  }

  return {
    kind: "run",
    duration,
    preset,
    onHold,
    items,
    project,
    env: envName,
    maxPerMinute,
    allowDotenv,
    noOpen,
    timeoutSec,
    json,
    noQr,
    harness,
    command: finalCommand,
  }
}

function optionalManifest(cwd: string): Located | null {
  const facts = gitFacts(cwd)
  return findManifest(cwd, facts.root) === null ? null : locateManifest(cwd, facts)
}

function exitCodeOf(exitCode: number | null, signalCode: string | null): number {
  if (exitCode !== null) return exitCode
  const number = signalCode === null ? undefined : constants.signals[signalCode as keyof typeof constants.signals]
  return 128 + (number ?? 1)
}

function countGuardBlocksInWindow(root: string, startMs: number, endMs: number): number {
  try {
    const events = readGuardLog(guardLogPath(root))
    return events.filter((e) => {
      const t = Date.parse(e.at)
      return e.action === "deny" && t >= startMs && t <= endMs
    }).length
  } catch {
    return 0
  }
}

export type SessionReceipt = {
  session: string
  mandate: string | null
  mandateRevoked: boolean
  preset: YoloPreset
  durationMs: number
  allowed: number
  held: number
  denied: number
  guardBlocks: number
  exitCode: number
  auditCommand: string
}

export function formatSessionReceiptLines(receipt: SessionReceipt): string[] {
  return [
    "",
    `Mehen YOLO Session Receipt (${receipt.session})`,
    `  preset:   ${receipt.preset}`,
    `  duration: ${formatDurationMs(receipt.durationMs)}`,
    `  mandate:  ${receipt.mandate ?? "none"} (${receipt.mandateRevoked ? "revoked" : "revoke pending - run mehen yolo stop"})`,
    `  calls:    ${receipt.allowed} allowed, ${receipt.held} held, ${receipt.denied} denied`,
    `  guard:    ${receipt.guardBlocks} blocked`,
    `  audit:    ${receipt.auditCommand}`,
  ]
}

export type YoloRunDeps = {
  openSession?: (env: Env) => Promise<VaultSession>
  cwd?: string
  isTty?: boolean
  openBrowser?: (url: string, env: Env) => boolean
  spawn?: typeof Bun.spawn
  now?: () => number
  sleep?: (ms: number) => Promise<void>
}

// Builds the child environment for a bounded YOLO session, enforcing all
// non-negotiable environment invariants: ambient secret scrubbing ON,
// MEHEN_GUARD=block forced, MEHEN_SESSION correlated.
export function buildYoloChildEnv(
  parentEnv: Env,
  options: {
    declaredNames: readonly string[]
    items: readonly { item: string; variable: string; standIn: string }[]
    plainVars?: readonly { name: string; value: string }[]
    deliveredVars?: readonly { name: string; value: string; delivery: string; item?: string }[]
    relayBaseUrls?: Map<string, string>
    relayEnv?: Record<string, string>
    sessionId: string
    preset: YoloPreset
    onHold: "wait" | "deny"
    stderr: { write(chunk: string): unknown }
  },
): Record<string, string> {
  // Invariant 1: Ambient secret scrubbing ALWAYS ON (never inheritSecrets).
  const childEnv = inheritedEnv(parentEnv, options.declaredNames, options.items, options.stderr, {
    inheritSecrets: false,
  })
  for (const v of options.plainVars ?? []) childEnv[v.name] = v.value
  for (const v of options.deliveredVars ?? []) {
    if (v.delivery === "lease") {
      // Invariant 2: --no-lease ALWAYS ON.
      throw new CliError("mode_refused", `mehen yolo refused variable ${v.name}: YOLO sessions allow placeholders and base URLs only (zero raw leased secrets).`, {
        say: "Use a host-bound placeholder credential or run without YOLO mode if raw lease delivery is required.",
      })
    }
    if (v.delivery === "missing") continue
    if (v.delivery === "base-url" && v.item) {
      const local = options.relayBaseUrls?.get(v.item)
      if (local !== undefined) childEnv[v.name] = local
      continue
    }
    childEnv[v.name] = v.value
  }
  for (const item of options.items) childEnv[item.variable] = item.standIn
  if (options.relayEnv) Object.assign(childEnv, options.relayEnv)

  // Invariant 3: Force MEHEN_GUARD=block and correlate session.
  childEnv.MEHEN_GUARD = "block"
  childEnv.MEHEN_SESSION = `yolo:${options.sessionId}`
  childEnv.MEHEN_YOLO_SESSION = options.sessionId
  childEnv.MEHEN_YOLO_PRESET = options.preset
  childEnv.MEHEN_YOLO_ON_HOLD = options.onHold
  return childEnv
}

async function runYoloStop(id: string | null, json: boolean, env: Env, deps: YoloRunDeps): Promise<number> {
  const { root } = resolveHome(env)
  const sessions = readYoloSessions(root)
  const session = await (deps.openSession ?? openSession)(env)
  const now = (deps.now ?? Date.now)()

  // Target by session id (ylo_...), mandate id (mdt_...), or all active sessions.
  let targets: YoloSessionRecord[] = []
  if (id !== null) {
    const matched = sessions.find((s) => s.id === id || s.mandateId === id)
    if (matched) targets = [matched]
    else if (/^mdt_[A-Za-z0-9_-]{1,60}$/.test(id)) {
      const res = await revokeYoloMandate(session.api, id)
      if (json) printJson({ stopped: [{ session: null, mandate: id, revoked: res.revoked, method: res.method }] })
      else printLine(`Revoked YOLO mandate ${id} (${res.method}).`)
      return EXIT.ok
    } else {
      throw new CliError("not_found", `No YOLO session or mandate found matching ${JSON.stringify(id)}.`, {
        command: "mehen yolo audit",
        say: "Run `mehen yolo stop` with no id to revoke all active YOLO sessions on this machine.",
      })
    }
  } else {
    targets = activeYoloSessions(root, now)
  }

  if (targets.length === 0) {
    if (json) printJson({ stopped: [], message: "No active YOLO sessions on this machine." })
    else printLine("No active YOLO sessions on this machine.")
    return EXIT.ok
  }

  const results: { session: string; mandate: string | null; revoked: boolean; method: string; error?: string }[] = []
  for (const target of targets) {
    let revoked = false
    let method = "none"
    let errorMsg: string | undefined
    if (target.mandateId) {
      try {
        const res = await revokeYoloMandate(session.api, target.mandateId, AbortSignal.timeout(5000))
        revoked = res.revoked
        method = res.method
      } catch (error) {
        errorMsg = error instanceof Error ? error.message : String(error)
      }
    } else {
      revoked = true
      method = "no-mandate"
    }
    if (revoked) {
      upsertYoloSession(root, {
        ...target,
        status: "stopped",
        endedAt: new Date(now).toISOString(),
      })
    }
    results.push({ session: target.id, mandate: target.mandateId, revoked, method, ...(errorMsg ? { error: errorMsg } : {}) })
  }

  const anyFailed = results.some((r) => !r.revoked)
  if (json) printJson({ stopped: results })
  else {
    for (const r of results) {
      if (r.revoked) printLine(`Stopped YOLO session ${r.session} (mandate ${r.mandate ?? "none"}: ${r.method}).`)
      else note(`mehen: could not revoke YOLO session ${r.session} (mandate ${r.mandate ?? "none"}): ${r.error ?? "unknown error"}`)
    }
  }
  return anyFailed ? EXIT.error : EXIT.ok
}

async function runYoloAudit(id: string | null, json: boolean, env: Env, deps: YoloRunDeps): Promise<number> {
  const { root } = resolveHome(env)
  const sessions = readYoloSessions(root)
  if (sessions.length === 0) {
    if (json) printJson({ session: null, sessions: [], audit: [], guardEvents: [] })
    else printLine("No YOLO sessions recorded on this machine yet.")
    return EXIT.ok
  }

  const target =
    id === null
      ? sessions[sessions.length - 1]!
      : sessions.find((s) => s.id === id || s.mandateId === id) ?? null
  if (!target) {
    throw new CliError("not_found", `No YOLO session recorded matching ${JSON.stringify(id)}.`, {
      command: "mehen yolo audit",
      say: "Run `mehen yolo audit` without an id to inspect the latest YOLO session.",
    })
  }

  const startMs = Date.parse(target.startedAt)
  const endMs = target.endedAt ? Date.parse(target.endedAt) : Date.now()
  const guardEvents = readGuardLog(guardLogPath(root)).filter((e) => {
    const t = Date.parse(e.at)
    return t >= startMs && t <= endMs
  })

  let vaultEvents: unknown[] = []
  let mandateReceipts: unknown[] = []
  let vaultWarning: string | null = null
  try {
    const session = await (deps.openSession ?? openSession)(env)
    try {
      const page = await fetchAudit(session.api, { since: target.startedAt, ...(target.endedAt ? { until: target.endedAt } : {}), limit: 100 })
      if (!page.notModified) vaultEvents = page.data.entries
    } catch (error) {
      if (!(error instanceof VaultApiError && error.status === 404)) {
        vaultWarning = toCliError(error).message
      }
    }
    if (target.mandateId) {
      try {
        const uses = await mandateUses(session, target.mandateId, { since: startMs, before: null, limit: 100 }, HELP)
        mandateReceipts = uses.receipts
      } catch {
        // Optional enrichment if mandate route unavailable.
      }
    }
  } catch (error) {
    vaultWarning = toCliError(error).message
  }

  if (json) {
    printJson({
      session: target,
      audit: vaultEvents,
      mandateReceipts,
      guardEvents,
      ...(vaultWarning ? { warning: vaultWarning } : {}),
    })
    return EXIT.ok
  }

  const s = styler(colourEnabled(process.stdout, env))
  printLine(segments(s.bold(`YOLO Session ${target.id}`), ` (${target.status})`))
  printLine(`  preset:   ${target.preset} (${target.duration}, max ${target.maxPerMinute}/min, on-hold: ${target.onHold})`)
  printLine(`  harness:  ${visibleText(target.harness)}`)
  printLine(`  mandate:  ${target.mandateId ?? "none"}`)
  printLine(`  window:   ${target.startedAt} -> ${target.endedAt ?? "active"}`)
  printLine(`  summary:  ${target.stats.allowed} allowed, ${target.stats.held} held, ${target.stats.denied} denied, ${guardEvents.length} guard blocks`)
  if (vaultWarning) note(`mehen: warning: could not read vault audit (${vaultWarning}); showing local session and guard data.`)

  if (mandateReceipts.length > 0) {
    printLine("")
    printLine("Mandate uses:")
    const rows: string[][] = [["AT", "CREDENTIAL", "METHOD", "HOST"]]
    for (const r of mandateReceipts as { at?: string; credential?: { slug?: string; host?: string } | null; method?: string }[]) {
      rows.push([r.at ?? "", r.credential?.slug ?? "-", r.method ?? "", r.credential?.host ?? ""])
    }
    for (const line of table(rows)) printLine(line)
  }

  if (guardEvents.length > 0) {
    printLine("")
    printLine("Guard events during session:")
    const rows: string[][] = [["AT", "HARNESS", "TOOL", "RULE", "ACTION"]]
    for (const g of guardEvents) {
      rows.push([g.at, g.harness, g.tool, g.rule, g.action])
    }
    for (const line of table(rows)) printLine(line)
  }

  return EXIT.ok
}

export async function executeYolo(argv: string[], env: Env, deps: YoloRunDeps = {}): Promise<number> {
  const isTty = deps.isTty ?? tty.isatty(0)
  const parsed = parseYoloArgs(argv, isTty)
  if (parsed.kind === "stop") return runYoloStop(parsed.id, parsed.json, env, deps)
  if (parsed.kind === "audit") return runYoloAudit(parsed.id, parsed.json, env, deps)

  const cwd = deps.cwd ?? process.cwd()
  const nowFn = deps.now ?? Date.now
  const sleepFn = deps.sleep ?? ((ms: number) => Bun.sleep(ms))
  const spawnFn = deps.spawn ?? Bun.spawn

  // Check for unretired .env files unless explicitly allowed.
  const dotenvs = dotenvFiles([cwd])
  if (dotenvs.length > 0 && !parsed.allowDotenv) {
    throw new CliError(
      "conflict",
      `Refusing to start mehen yolo with unretired .env file${dotenvs.length === 1 ? "" : "s"} in ${cwd}: ${dotenvs.map((f) => basename(f)).join(", ")}.`,
      {
        command: `mehen adopt file ${basename(dotenvs[0]!)}`,
        say: "Move plaintext .env secrets into the vault first, or pass --allow-dotenv if you explicitly accept the risk.",
      },
    )
  }

  const { root } = resolveHome(env)
  ensureSafeRoot(root)
  const session = await (deps.openSession ?? openSession)(env)
  const vaultScope = { vaultUrl: session.vaultUrl, workspaceSlug: session.config.workspaceSlug ?? null }

  // Resolve ad-hoc items and optional project manifest before requesting approval.
  const adHocItems = parsed.items.length > 0 ? await resolveAdHocItems(session.api, parsed.items) : []
  const located = parsed.items.length > 0 ? optionalManifest(cwd) : findManifest(cwd, gitFacts(cwd).root) ? await locateProjectManifest(session.api, cwd) : null
  const manifest = located?.manifest ?? null
  if (manifest !== null) {
    checkAdHocConflicts(adHocItems, manifest.vars.map((v) => v.name), [])
  }

  const sessionId = newYoloSessionId()
  const durationMs = YOLO_DURATION_SECONDS[parsed.duration] * 1000
  const itemSlugs = adHocItems.map((i) => i.item)
  const noteText = `YOLO ${parsed.preset} session (${parsed.duration}, max ${parsed.maxPerMinute}/min) for ${parsed.harness}`

  // Step 1: Propose bounded session mandate to vault (ALWAYS requires human approval).
  const draft = await proposeYoloMandate(session.api, vaultScope, {
    sessionId,
    preset: parsed.preset,
    duration: parsed.duration,
    items: itemSlugs.length > 0 ? itemSlugs : "all",
    maxPerMinute: parsed.maxPerMinute,
    note: noteText,
    reason: noteText,
  })
  if (draft.warning) note(`mehen: warning: ${draft.warning}`)

  // Validate approval link strictly through askUrl() before displaying or opening.
  const verifiedLink = askUrl(draft.url, vaultScope)
  if (!verifiedLink) {
    throw new CliError("internal", "The vault returned an unverified YOLO approval link.", {
      say: "Check your vault configuration with `mehen status`.",
    })
  }
  const approvalUrl: AskUrl = verifiedLink.url

  const by = requestedBy(env, session.config.name ?? null)
  const ask = withContext(
    mandateAsk({
      id: draft.proposalId,
      url: approvalUrl,
      what: `Approve bounded YOLO ${parsed.preset} session (${parsed.duration}, max ${parsed.maxPerMinute}/min, no delete, --no-lease, guard:block) for ${parsed.harness}`,
      expiresAt: draft.expiresAt,
      requestedBy: by,
    }),
    { origin: session.vaultUrl, workspace: configWorkspace(session.config), device: session.config.device },
  )

  if (parsed.json) {
    printJson({ event: "approval_required", session: sessionId, proposal: draft.proposalId, ask })
  } else {
    const opener = deps.openBrowser ?? ((url: string, e: Env) => openUrl(url, e))
    const opened = !parsed.noOpen && isTty ? opener(approvalUrl, env) : false
    const tunnel = sshTunnel(session.vaultUrl, env, by.device)
    printAsk(ask, { stream: "stderr", env, noQr: parsed.noQr, then: `Waiting up to ${parsed.timeoutSec}s for passkey approval...` })
    if (opened) note(`mehen: opened approval page in your browser.`)
    else if (tunnel) note(tunnelLine(tunnel))
  }

  // Record pending session locally.
  const proposedAt = nowFn()
  let sessionRecord: YoloSessionRecord = {
    id: sessionId,
    mandateId: null,
    proposalId: draft.proposalId,
    workspace: session.config.tenant,
    workspaceSlug: session.config.workspaceSlug ?? null,
    vaultUrl: session.vaultUrl,
    preset: parsed.preset,
    duration: parsed.duration,
    onHold: parsed.onHold,
    maxPerMinute: parsed.maxPerMinute,
    harness: parsed.harness,
    project: parsed.project ?? manifest?.project ?? null,
    env: parsed.env,
    items: itemSlugs,
    startedAt: new Date(proposedAt).toISOString(),
    expiresAt: new Date(proposedAt + durationMs).toISOString(),
    endedAt: null,
    status: "pending",
    pid: null,
    stats: { calls: 0, allowed: 0, held: 0, denied: 0, guardBlocks: 0 },
  }
  upsertYoloSession(root, sessionRecord)

  // Step 2: Poll until the human approves with their passkey.
  const deadline = nowFn() + parsed.timeoutSec * 1000
  const intervalMs = Math.max(20, pollIntervalMs(env))
  let mandateId: string | null = null
  let mandateExpiresAt: string | null = null
  for (;;) {
    const state = await pollYoloProposal(session.api, draft.proposalId)
    if (state.status === "approved") {
      mandateId = state.mandateId
      mandateExpiresAt = state.expiresAt
      break
    }
    if (state.status === "expired" || state.status === "denied" || state.status === "rejected") {
      upsertYoloSession(root, { ...sessionRecord, status: "expired", endedAt: new Date(nowFn()).toISOString() })
      throw new CliError("expired", state.reason, {
        say: "Start a new bounded session with `mehen yolo` when ready.",
      })
    }
    if (nowFn() >= deadline) {
      upsertYoloSession(root, { ...sessionRecord, status: "expired", endedAt: new Date(nowFn()).toISOString() })
      throw new CliError("timeout", `Timed out waiting for passkey approval of YOLO session ${sessionId}.`, {
        url: approvalUrl,
        say: "Approve the link in your browser or run `mehen yolo` again.",
      })
    }
    await sleepFn(Math.min(intervalMs, Math.max(10, deadline - nowFn())))
  }

  // Step 3: Start optional project run (strictly --no-lease) and local relay.
  const startMs = nowFn()
  let createdRun: RunCreated | null = null
  let relay: RunRelay | null = null
  let child: ReturnType<typeof Bun.spawn> | null = null
  let childExited = false
  let detached = !isTty
  let revoked = false
  let revokePromise: Promise<boolean> | null = null
  let interruptedSignal: NodeJS.Signals | null = null
  let exitCode: number = EXIT.ok
  const signalHandlers: [NodeJS.Signals, () => void][] = []

  // Deduplicate revocation on a shared promise so finally ALWAYS awaits any
  // in-flight HTTP revoke and only sets `revoked = true` once confirmed.
  const revokeNow = (retryIfFailed = false): Promise<boolean> => {
    if (!mandateId) return Promise.resolve(false)
    if (revoked) return Promise.resolve(true)
    if (revokePromise !== null && !retryIfFailed) return revokePromise
    if (revokePromise !== null && retryIfFailed) {
      return revokePromise.then((ok) => {
        if (ok) return true
        revokePromise = null
        return revokeNow(false)
      })
    }
    const idToRevoke = mandateId
    revokePromise = revokeYoloMandate(session.api, idToRevoke, AbortSignal.timeout(5000))
      .then((res) => {
        revoked = res.revoked === true
        return revoked
      })
      .catch((error: unknown) => {
        revoked = false
        note(`mehen: warning: could not revoke YOLO mandate ${idToRevoke}: ${error instanceof Error ? error.message : String(error)}`)
        return false
      })
    return revokePromise
  }

  // Register SIGINT / SIGTERM handlers IMMEDIATELY once mandateId is obtained
  // (before POST /v1/runs or startRunRelay) so early signals always revoke.
  for (const sig of ["SIGINT", "SIGTERM"] as const) {
    const handler = () => {
      interruptedSignal ??= sig
      if (!childExited && child) {
        if (detached) signalProcessGroup(child.pid, sig)
        else {
          try {
            process.kill(child.pid, sig)
          } catch {
            // Already exited.
          }
        }
      }
      void revokeNow()
    }
    signalHandlers.push([sig, handler])
    process.on(sig, handler)
  }

  try {
    if (interruptedSignal !== null) {
      exitCode = exitCodeOf(null, interruptedSignal)
      return exitCode
    }
    const requestedVars = manifest?.vars.filter((v) => v.source === "vault").map((v) => v.name) ?? []
    let resolvedEnvName: string | null = parsed.env
    if (located !== null && manifest !== null) {
      const resolved = resolveEnv(parsed.env ?? undefined, env, manifest)
      resolvedEnvName = resolved.env
      createdRun = await session.api.request<RunCreated>("POST", "/v1/runs", {
        project: parsed.project ?? manifest.project,
        env: resolved.env,
        envSource: resolved.source,
        remote: located.git.remote,
        worktree: located.worktree,
        head: located.git.head,
        vars: requestedVars,
        command: parsed.command.slice(0, 2).join(" ").slice(0, 200),
        argv: parsed.command,
        noLease: true,
      })
      // Enforce --no-lease strictly before touching child env or spawning!
      const leasedVar = createdRun.vars.find((v) => v.delivery === "lease")
      if (leasedVar) {
        throw new CliError(
          "mode_refused",
          `mehen yolo refused variable ${leasedVar.name}: YOLO sessions enforce --no-lease (placeholders only, zero raw leased secrets).`,
          {
            say: "Switch the credential to placeholder/relay delivery or use `mehen run` outside YOLO mode.",
          },
        )
      }
    }

    if (interruptedSignal !== null) {
      exitCode = exitCodeOf(null, interruptedSignal)
      return exitCode
    }

    const wanted = new Set(requestedVars)
    const delivered = createdRun?.vars.filter((v) => wanted.has(v.name)) ?? []
    const placeholders = delivered.some((v) => v.delivery === "placeholder")
    if (createdRun !== null) checkAdHocConflicts(adHocItems, [], placeholders ? createdRun.interceptHosts : [])
    const baseUrls = delivered.flatMap((v) => (v.delivery === "base-url" ? [{ item: v.item, upstream: v.value }] : []))
    const standIns = placeholders || adHocItems.length > 0

    let holdNoticeCount = 0
    if (standIns || baseUrls.length > 0) {
      const { startRunRelay } = await import("../relay/index.ts")
      relay = await startRunRelay({
        api: session.api,
        run: createdRun?.run ?? null,
        env: createdRun?.env ?? "",
        interceptHosts: createdRun?.interceptHosts ?? [],
        fencedHosts: createdRun?.fencedHosts ?? [],
        baseUrls,
        ...(adHocItems.length > 0 ? { itemRoutes: adHocItems } : {}),
        proxy: standIns,
        parentEnv: env,
        onVaultRefusal: (err) => {
          if (err.body.error === "approval_required") {
            holdNoticeCount++
            if (parsed.onHold === "deny") {
              note(`mehen yolo: request held by vault policy (--on-hold deny returned 409 to agent).`)
            } else {
              const link = err.body.next?.url ? askUrl(err.body.next.url, vaultScope) : null
              note(`mehen yolo: request held for human approval${link ? `: open ${link.url}` : ""}`)
            }
          }
        },
      })
    }

    if (interruptedSignal !== null) {
      exitCode = exitCodeOf(null, interruptedSignal)
      return exitCode
    }

    const childEnv = buildYoloChildEnv(env, {
      declaredNames: manifest?.vars.map((v) => v.name) ?? [],
      items: adHocItems,
      plainVars: (manifest?.vars ?? []).filter((v) => v.source === "plain").map((v) => ({ name: v.name, value: v.value })),
      deliveredVars: delivered.map((v) => ({
        name: v.name,
        delivery: v.delivery,
        value: "value" in v ? v.value : "",
        ...("item" in v ? { item: v.item } : {}),
      })),
      relayBaseUrls: relay?.baseUrls,
      relayEnv: relay?.env,
      sessionId,
      preset: parsed.preset,
      onHold: parsed.onHold,
      stderr: process.stderr,
    })

    const expiresAtIso = mandateExpiresAt ?? new Date(startMs + durationMs).toISOString()
    sessionRecord = {
      ...sessionRecord,
      mandateId,
      env: resolvedEnvName,
      startedAt: new Date(startMs).toISOString(),
      expiresAt: expiresAtIso,
      status: "active",
    }
    upsertYoloSession(root, sessionRecord)

    if (!parsed.json) {
      note(`mehen yolo: active session ${sessionId} (preset=${parsed.preset}, duration=${parsed.duration}, mandate=${mandateId}, guard=block, no-lease=on)`)
    }

    detached = !isTty
    try {
      child = spawnFn(parsed.command, {
        cwd,
        env: childEnv,
        detached,
        stdin: "inherit",
        stdout: parsed.json ? "ignore" : "inherit",
        stderr: parsed.json ? "ignore" : "inherit",
      })
    } catch (error) {
      throw new CliError("failed", `Could not start ${parsed.command[0]}: ${error instanceof Error ? error.message : String(error)}`, {
        say: "Check that the harness or command is installed and on PATH.",
      })
    }

    sessionRecord = { ...sessionRecord, pid: child.pid }
    upsertYoloSession(root, sessionRecord)
    void child.exited.then(() => {
      childExited = true
    })

    // Hard wall-clock deadline guard matching the bounded duration.
    const hardTimer = setTimeout(() => {
      if (!childExited && child) {
        note(`mehen yolo: bounded duration (${parsed.duration}) reached; stopping agent and revoking mandate.`)
        if (detached) signalProcessGroup(child.pid, "SIGTERM")
        else {
          try {
            process.kill(child.pid, "SIGTERM")
          } catch {}
        }
      }
      void revokeNow()
    }, durationMs)
    hardTimer.unref?.()

    try {
      await child.exited
    } finally {
      clearTimeout(hardTimer)
    }
    exitCode = exitCodeOf(child.exitCode, child.signalCode)
    void holdNoticeCount
  } finally {
    for (const [sig, handler] of signalHandlers) process.off(sig, handler)
    const relayStats = relay ? relay.stats() : { calls: 0, held: 0, refused: 0 }
    if (relay !== null) {
      await relay.close().catch(() => {})
    }
    if (createdRun !== null) {
      await session.api.request("DELETE", `/v1/runs/${createdRun.run}`, undefined, { signal: AbortSignal.timeout(5000) }).catch(() => {})
    }
    // Always await any in-flight revoke (and retry once if it failed earlier) before exiting.
    await revokeNow(true)

    const endMs = nowFn()
    const guardBlocks = countGuardBlocksInWindow(root, startMs, endMs)
    const allowed = Math.max(0, relayStats.calls - relayStats.held - relayStats.refused)
    sessionRecord = {
      ...sessionRecord,
      endedAt: new Date(endMs).toISOString(),
      status: "stopped",
      stats: {
        calls: relayStats.calls,
        allowed,
        held: relayStats.held,
        denied: relayStats.refused,
        guardBlocks,
      },
    }
    upsertYoloSession(root, sessionRecord)

    const receipt: SessionReceipt = {
      session: sessionId,
      mandate: mandateId,
      mandateRevoked: revoked,
      preset: parsed.preset,
      durationMs: Math.max(0, endMs - startMs),
      allowed,
      held: relayStats.held,
      denied: relayStats.refused,
      guardBlocks,
      exitCode,
      auditCommand: `mehen yolo audit ${sessionId}`,
    }

    if (parsed.json) {
      printJson({ event: "receipt", receipt })
    } else {
      for (const line of formatSessionReceiptLines(receipt)) note(line)
    }
  }

  return exitCode
}

export const yoloCommand: Command = {
  summary: "run an autonomous agent inside a time-bounded, passkey-approved, auditable session (mehen yolo [--for 30m..8h] [--preset read-only|dev|ship] claude|codex|pi|opencode | -- <cmd> | stop | audit)",
  spec: {
    usage: YOLO_USAGE,
    flags: {
      for: { type: "string" },
      preset: { type: "string" },
      "on-hold": { type: "string" },
      item: { type: "list" },
      project: { type: "string" },
      env: { type: "string" },
      "max-per-minute": { type: "string" },
      "allow-dotenv": { type: "boolean" },
      "no-open": { type: "boolean" },
      timeout: { type: "string" },
    },
    positionals: { min: 1, max: 100 },
  },
  examples: [
    ["yolo", "claude"],
    ["yolo", "--for", "1h", "--preset", "read-only", "codex"],
    ["yolo", "--for", "2h", "--preset", "dev", "--on-hold", "deny", "--", "pi"],
    ["yolo", "stop"],
    ["yolo", "audit"],
  ],
  notes: [
    "Always scrubs ambient shell secrets, enforces --no-lease (placeholders only, zero raw leased keys) and forces MEHEN_GUARD=block in the child environment.",
    "Duration is strictly bounded to 30m, 1h, 2h (default), 4h or 8h. read-only and dev presets never allow delete.",
    "Requires human approval in the vault (never self-approves). Ctrl-C, SIGTERM or process exit immediately revokes the session mandate and prints a Session Receipt.",
    "Built-in harness shortcuts: claude (--dangerously-skip-permissions), codex (--full-auto), pi and opencode. Use `--` to pass through arbitrary commands or flags.",
    "`mehen yolo stop [<id>]` immediately revokes the named YOLO session mandate, or all active local YOLO sessions when omitted. `mehen yolo audit [<id>]` inspects correlated vault and guard activity.",
  ],
  async run({ args, env }) {
    // Reconstruct raw arguments if invoked via Command.run directly.
    const reconstructed: string[] = []
    for (const flag of ["for", "preset", "on-hold", "project", "env", "max-per-minute", "timeout"] as const) {
      const val = args.string(flag)
      if (val !== null) reconstructed.push(`--${flag}`, val)
    }
    for (const item of args.list("item")) reconstructed.push("--item", item)
    if (args.bool("allow-dotenv")) reconstructed.push("--allow-dotenv")
    if (args.bool("no-open")) reconstructed.push("--no-open")
    if (args.bool("json")) reconstructed.push("--json")
    if (args.bool("no-qr")) reconstructed.push("--no-qr")
    reconstructed.push(...args.positionals)
    return executeYolo(reconstructed, env)
  },
}
