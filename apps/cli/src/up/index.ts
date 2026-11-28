// mehen up: one command from nothing to an agent using keys it never holds.
// It starts the local vault as a service that comes back with the machine,
// opens the sign-up page for the person's passkey, enrols this machine,
// and wires the agents it finds. Run again, it picks up where it stopped.
// With --json it writes one JSON object per line and returns on the first
// human ask (exit 4) unless --wait is passed, so tool-calling agents never
// deadlock waiting for a link they have not yet shown to the human.

import { EXIT } from "@mehen/protocol/api"
import { fingerprintOf } from "@mehen/protocol/fingerprint"
import { type DeviceJwk, jwkThumbprint } from "@mehen/protocol/proof"
import { randomBytes } from "node:crypto"
import { existsSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs"
import { hostname } from "node:os"
import { join } from "node:path"
import { DEFAULT_PORT, LocalConfigError, resolveConfig } from "../../../local/src/config.ts"
import type { Command } from "../command.ts"
import { fingerprintLines } from "../commands/enrol.ts"
import { homeDir } from "../config.ts"
import { readEnrolmentRecord } from "../enrolment-record.ts"
import { CliError, usageError } from "../errors.ts"
import { ensureSafeDirectory, ensureSafeRoot, resolveHome } from "../home.ts"
import { GUARD_LEVELS, type GuardLevel } from "../hook/index.ts"
import { GUARD_AGENTS } from "../hook/install.ts"
import { selfExecutable, selfLaunchPath } from "../install-state.ts"
import { LOCAL_VAULT_RECORD, keyringAdvice, keyringHost } from "../local-vault.ts"
import { printJson, printLine } from "../output.ts"
import { type Segment, type Text, colourEnabled, styler } from "../tty.ts"
import { openUrl, sshTunnel, tunnelLine } from "./browser.ts"
import { localControlHeaders, localStartUrl } from "./local-auth.ts"
import { type ServiceKind, ServiceError, clearLinuxKeyring, installService, removeService, restartService, serviceEnvironment, serviceKind, serviceLogs, serviceStatus } from "./service.ts"

const USAGE = "mehen up [--port <port>] [--data <dir>] [--guard <warn|block|off>] [--no-agents] [--timeout <seconds>] [--wait | --no-wait] | mehen up --status | mehen up --restart | mehen up --logs [--lines <n>] | mehen up --remove"
const RECORD_FILE = LOCAL_VAULT_RECORD
const POLL_MS = 1000
const DEFAULT_TIMEOUT_SECONDS = 900

export type LocalVaultRecord = { origin: string; data: string; port: number; service: ServiceKind }
type Custody = "secure-enclave" | "keychain" | "keyring" | "kek-file" | "file"
// A vault from before 0.4.1 lists its workspaces without their ids.
type State = { origin: string; instance: string; accounts: boolean; bootstrap: boolean; custody?: Custody; version?: string | null; workspaces: { id?: string; slug: string; name: string }[] }
type Env = Record<string, string | undefined>

const CUSTODY_WORDS: Record<Custody, string> = {
  "secure-enclave": "The vault's key is held by this Mac's Secure Enclave.",
  keychain: "The vault's key is in this Mac's login Keychain.",
  keyring: "The vault's key is in your login keyring.",
  "kek-file": "The vault's key is wrapped by your external key file.",
  file: "The vault's key is in a file only you can read; see `mehen doctor`.",
}

// A vault from before custody was reported says nothing about it.
function custodyOf(state: State): Custody | null {
  return state.custody !== undefined && Object.hasOwn(CUSTODY_WORDS, state.custody) ? state.custody : null
}

// On a Linux desktop that could keep the key in the login keyring, a file
// custody says what moves it there.
export function custodyLine(custody: Custody | null, advice: string | null = null): string {
  if (custody === null) return ""
  return custody === "file" && advice !== null ? ` ${CUSTODY_WORDS.file} ${advice}` : ` ${CUSTODY_WORDS[custody]}`
}

function isServiceKind(value: unknown): value is ServiceKind {
  return value === "launchd" || value === "systemd" || value === "process"
}

// Reads local-vault.json defensively: corrupt JSON or missing required fields
// return { corrupt } instead of crashing `mehen up` or `mehen up --remove`.
export function readLocalRecord(root: string): { record: LocalVaultRecord | null; corrupt?: string } {
  const path = join(root, RECORD_FILE)
  if (!existsSync(path)) return { record: null }
  try {
    const parsed = JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>
    if (typeof parsed !== "object" || parsed === null) return { record: null, corrupt: "not an object" }
    if (typeof parsed.origin !== "string" || typeof parsed.data !== "string" || typeof parsed.port !== "number" || !isServiceKind(parsed.service)) {
      return { record: null, corrupt: "missing or invalid origin, data, port or service" }
    }
    return { record: { origin: parsed.origin, data: parsed.data, port: parsed.port, service: parsed.service } }
  } catch (error) {
    return { record: null, corrupt: error instanceof Error ? error.message : String(error) }
  }
}

function writePrivateAtomicSync(path: string, text: string): void {
  const temp = `${path}.tmp-${process.pid}-${randomBytes(6).toString("hex")}`
  try {
    writeFileSync(temp, text, { mode: 0o600, flag: "wx" })
    renameSync(temp, path)
  } catch (error) {
    rmSync(temp, { force: true })
    throw error
  }
}

export function writeLocalRecord(root: string, record: LocalVaultRecord): void {
  writePrivateAtomicSync(join(root, RECORD_FILE), `${JSON.stringify(record)}\n`)
}

// How this process runs itself again: the installed binary (Homebrew's
// link for a keg, which the vault's service keeps after an upgrade), or bun
// and the entry script for a run from source.
export function selfCommand(env: Env): string[] {
  const installed = selfLaunchPath(env)
  if (installed) return [installed]
  return [process.execPath, Bun.main]
}

// Plain text is the CLI's own words, one line per line break, or lines as
// given: a name the vault sent goes in a list, so a line feed in it is
// spelled out rather than starting a line.
export function textLines(text: string | readonly Text[]): readonly Text[] {
  return typeof text === "string" ? text.split("\n") : text
}

function emitter(json: boolean) {
  return {
    event(event: string, fields: Record<string, unknown>, text: string | readonly Text[] | null) {
      if (json) printJson({ event, ...fields })
      else if (text !== null) for (const line of textLines(text)) printLine(line)
    },
  }
}

async function answering(origin: string, dataDir: string): Promise<State | null> {
  try {
    const response = await fetch(`${origin}/local/v1/state`, {
      headers: localControlHeaders(dataDir),
      signal: AbortSignal.timeout(2000),
    })
    if (!response.ok) return null
    const body = (await response.json()) as Record<string, unknown>
    if (typeof body.instance !== "string" || typeof body.accounts !== "boolean" || !Array.isArray(body.workspaces)) return null
    return body as unknown as State
  } catch {
    return null
  }
}

async function until<T>(deadline: number, probe: () => Promise<T | null>): Promise<T | null> {
  for (;;) {
    const found = await probe()
    if (found !== null) return found
    if (Date.now() >= deadline) return null
    await Bun.sleep(POLL_MS)
  }
}

async function self(command: string[], args: string[], env: Env): Promise<{ code: number; out: string; err: string }> {
  const proc = Bun.spawn([...command, ...args], { env: env as Record<string, string>, stdout: "pipe", stderr: "pipe", stdin: "ignore" })
  const [out, err, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited])
  return { code, out, err }
}

function lastJson(text: string): Record<string, unknown> | null {
  const lines = text.trim().split("\n").filter(Boolean)
  for (let i = lines.length - 1; i >= 0; i--) {
    try {
      return JSON.parse(lines[i] as string) as Record<string, unknown>
    } catch {
      continue
    }
  }
  return null
}

function failed(step: string, result: { code: number; out: string; err: string }): CliError {
  const body = lastJson(result.out)
  const message = typeof body?.message === "string" ? body.message : result.err.trim().split("\n").at(-1) ?? `exit ${result.code}`
  return new CliError("failed", `mehen up could not ${step}: ${message}`, { say: "Fix what it says, then run `mehen up` again; it picks up where it stopped." })
}

type SetupAgent = { name?: unknown; mcp?: unknown; reason?: unknown }
type GuardAgent = { agent?: unknown; status?: unknown; reason?: unknown }

const GUARDED: ReadonlySet<string> = new Set(GUARD_AGENTS)

// The guard's part of an agent's line: on, on once Codex trusts it, in
// place but at warn or off, or not on and why; nothing for an agent the
// guard does not cover.
function guardNote(name: string, g: GuardAgent | undefined, ran: boolean, level: unknown): string {
  if (!GUARDED.has(name)) return ""
  if (!ran) return ", guard not on (run `mehen guard install` to see why)"
  if (g && (g.status === "added" || g.status === "updated" || g.status === "unchanged")) {
    if (level === "off") return ", guard installed, guard off"
    if (level === "warn") return `, guard installed, warn only${name === "codex" ? " once you trust it in Codex's /hooks" : ""}`
    return name === "codex" ? ", guard on once you trust it in Codex's /hooks" : ", guard on"
  }
  if (g && typeof g.reason === "string") return `, guard not on (${g.reason})`
  return ""
}

// What setup and the guard actually did, one line per agent, so a skipped
// or failed one is never reported as wired.
export function agentLines(setup: Record<string, unknown> | null, guard: Record<string, unknown> | null, guardError?: string | null): string {
  if (setup === null) return "Agents: `mehen setup` did not finish; run `mehen setup` to see why."
  const wired = (Array.isArray(setup.agents) ? (setup.agents as SetupAgent[]) : []).map((a) => ({ name: String(a.name), ok: a.mcp === "added" || a.mcp === "updated" || a.mcp === "unchanged", reason: typeof a.reason === "string" ? a.reason : null }))
  const guards = new Map((Array.isArray(guard?.agents) ? (guard.agents as GuardAgent[]) : []).map((g) => [String(g.agent), g]))
  if (wired.length === 0) return "Agents: none found on this machine. Install one, then run `mehen setup`."
  const lines = wired.map((a) => {
    return a.ok ? `  ${a.name}: wired${guardNote(a.name, guards.get(a.name), guard !== null, guard?.level)}` : `  ${a.name}: not wired (${a.reason ?? "see mehen setup"})`
  })
  const hasInstalledGuard = wired.some((a) => {
    if (!a.ok || !GUARDED.has(a.name)) return false
    const g = guards.get(a.name)
    return g !== undefined && (g.status === "added" || g.status === "updated" || g.status === "unchanged")
  })
  if (hasInstalledGuard && guard?.level === "warn") {
    lines.push("The guard starts in warn mode so existing .env files keep working; run `mehen guard block` once your keys are in the vault.")
  }
  const extra = guardError ? `\nGuard warning: ${guardError} (run \`mehen guard install\` to see details)` : ""
  return `Agents (restart them to pick Mehen up):\n${lines.join("\n")}${extra}`
}

export function parseUpGuard(raw: string | null): GuardLevel | null {
  if (raw === null) return null
  if (!(GUARD_LEVELS as readonly string[]).includes(raw)) throw usageError(`--guard takes ${GUARD_LEVELS.join(", ")}, not ${JSON.stringify(raw)}.`, USAGE)
  return raw as GuardLevel
}

// A fresh `mehen up` starts the guard at warn so existing .env repos keep
// working until the person moves their keys in. An explicit --guard sets the
// level; otherwise an existing guard.json (such as `mehen guard block`) is
// left alone on re-runs.
export function ensureUpGuardLevel(root: string, requested: GuardLevel | null): GuardLevel | null {
  const path = join(root, "guard.json")
  const level = requested ?? (existsSync(path) ? null : "warn")
  if (level === null) return null
  writePrivateAtomicSync(path, `${JSON.stringify({ level })}\n`)
  return level
}

// What a person at the terminal needs for the enrolment page: the link, and
// the fingerprint, since the page hides one of its groups and accepts only
// once that group is typed from here. `words` are mehen enrol's lines for
// the fingerprint's coloured words and the hidden group.
export function enrolLines(url: string, opened: boolean, fingerprint: string | null, words: readonly Segment[][] = [], tunnel: string | null = null): Text[] {
  const check = fingerprint ? `This machine's fingerprint is ${fingerprint}. The page shows all but one of its groups: type the one it hides, then accept with your passkey.` : "Accept this machine with your passkey."
  return [`${opened ? "Opened" : "Open"} ${url}`, ...(tunnel ? [tunnelLine(tunnel)] : []), check, ...(fingerprint ? words : []), "This carries on by itself."]
}

// The words and hidden group for the pending enrolment, from the key in its
// own slot, and only when that key is the one whose fingerprint enrol
// reported: nothing here is taken from the vault.
async function fingerprintWordLines(slot: unknown, enrolment: string, code: unknown, fingerprint: string | null, colour: boolean): Promise<Segment[][]> {
  if (typeof slot !== "string" || typeof code !== "string" || fingerprint === null) return []
  try {
    const read = await readEnrolmentRecord(slot)
    if (read === null || !("record" in read) || read.record.id !== enrolment) return []
    const thumbprint = await jwkThumbprint(read.record.jwk as DeviceJwk)
    if (fingerprintOf(thumbprint) !== fingerprint) return []
    return await fingerprintLines({ thumbprint, code }, styler(colour))
  } catch {
    return []
  }
}

// The enrolment's context names the workspace it joins. `mehen enrol` alone
// leaves it null until the slot is verified, since it knows only the slug it
// asked for; here the workspace comes from the vault up checked by its
// instance token, read from that vault's own database.
export function enrolContext(origin: string, workspace: State["workspaces"][number]): { origin: string; workspace: { id: string; slug: string; name: string } | null; device: null } {
  return { origin, workspace: typeof workspace.id === "string" ? { id: workspace.id, slug: workspace.slug, name: workspace.name } : null, device: null }
}

// The link stays in the message: it is the local vault's own page, which a
// next.url would have checked against the vault this machine is enrolled
// with, and refused before enrolment ends.
export function timedOut(what: string, url: string | null, ask?: Record<string, unknown>): CliError {
  return new CliError(
    "timeout",
    url ? `Still waiting for ${what} on ${url}.` : `Still waiting for ${what}.`,
    { say: "Run `mehen up` again when it is done; it picks up where it stopped." },
    ask ? { ask: ask as never } : {},
  )
}

async function remove(env: Env, json: boolean, root: string): Promise<number> {
  const path = join(root, RECORD_FILE)
  const loaded = readLocalRecord(root)
  if (loaded.record === null) {
    if (loaded.corrupt) {
      rmSync(path, { force: true })
      if (json) printJson({ event: "done", removed: true, corrupt: loaded.corrupt })
      else printLine(`Removed corrupt ${path} (${loaded.corrupt}). Run \`mehen up\` to set up the local vault again.`)
      return EXIT.ok
    }
    if (json) printJson({ event: "done", removed: false })
    else printLine("No local vault was set up by mehen up on this machine; nothing to remove.")
    return EXIT.ok
  }
  const record = loaded.record
  const problems = removeService(record.service, record.data, homeDir(env), env)
  if (problems.length > 0) {
    throw new CliError("failed", `The local vault's ${record.service} service is not fully removed: ${problems.join("; ")}.`, { say: "Do what it says, then run `mehen up --remove` again; the record of the service is kept until it is gone." })
  }
  // Never clear the Linux keyring while the vault data directory (or its
  // keys.keyring marker) still exists on disk: deleting the keyring item while
  // keeping encrypted SQLite files permanently destroys the root key. Only
  // clear an orphaned keyring entry if the data directory is already gone.
  const dataPresent = existsSync(record.data)
  const keyring = dataPresent ? { cleared: false, attempted: false } : clearLinuxKeyring(record.data, env)
  rmSync(path, { force: true })
  if (json) printJson({ event: "done", removed: true, service: record.service, data: record.data, ...(keyring.cleared ? { keyringCleared: true } : {}) })
  else {
    const suffix = dataPresent
      ? `Its data and login keyring entry stay intact in ${record.data} so \`mehen up\` can start it again.`
      : keyring.cleared
        ? "Cleared the orphaned login keyring entry (data directory was already removed)."
        : `Data directory ${record.data} is already absent.`
    printLine(`Stopped the local vault and removed its ${record.service} service. ${suffix}`)
  }
  return EXIT.ok
}

async function showStatus(env: Env, json: boolean, root: string): Promise<number> {
  const loaded = readLocalRecord(root)
  if (loaded.record === null) {
    if (loaded.corrupt) {
      if (json) printJson({ configured: false, corrupt: loaded.corrupt, next: { command: "mehen up", say: "Run `mehen up` to rebuild local-vault.json; its data stays." } })
      else printLine(`Local vault record is unreadable (${loaded.corrupt}). Run \`mehen up\` to recreate it.`)
      return EXIT.error
    }
    if (json) printJson({ configured: false, running: false })
    else printLine("No local vault is configured on this machine. Run `mehen up` to start one.")
    return EXIT.ok
  }
  const record = loaded.record
  const svc = serviceStatus(record.service, record.data, homeDir(env), env)
  const state = await answering(record.origin, record.data)
  const custody = state ? custodyOf(state) : null
  const answeringOk = state !== null
  const payload = {
    configured: true,
    origin: record.origin,
    data: record.data,
    port: record.port,
    service: svc,
    answering: answeringOk,
    custody,
    version: state?.version ?? null,
    workspaces: state?.workspaces ?? [],
  }
  if (json) printJson(payload)
  else {
    printLine(`Local vault: ${record.origin} (${answeringOk ? "running" : "not answering"})`)
    printLine(`Service:     ${svc.kind}${svc.pid ? ` (pid ${svc.pid})` : ""}${svc.unitFile ? ` (${svc.unitFile})` : ""}`)
    printLine(`Data:        ${record.data}`)
    if (custody) printLine(`Custody:     ${custody} (${CUSTODY_WORDS[custody]})`)
    if (state?.version) printLine(`Version:     ${state.version}`)
  }
  return answeringOk ? EXIT.ok : EXIT.transient
}

async function doRestart(env: Env, json: boolean, root: string, source: string): Promise<number> {
  const loaded = readLocalRecord(root)
  if (loaded.record === null) {
    throw new CliError("failed", loaded.corrupt ? `Cannot restart local vault: local-vault.json is unreadable (${loaded.corrupt}).` : "No local vault is configured on this machine.", { command: "mehen up", say: "Run `mehen up` to start the local vault." })
  }
  const record = loaded.record
  const command = selfCommand(env)
  const plan = {
    kind: record.service,
    command: [...command, "serve", "--port", String(record.port), "--data", record.data],
    dataDir: record.data,
    home: homeDir(env),
    logFile: join(record.data, "serve.log"),
    environment: serviceEnvironment({ ...env, MEHEN_HOME: source === "default" ? undefined : root }),
  }
  const res = restartService(record.service, record.data, homeDir(env), env, plan)
  if (!res.ok) throw new CliError("failed", `Could not restart the local vault: ${res.detail}`, { command: "mehen up", say: "Check `mehen up --logs` or run `mehen up`." })
  const state = await until(Date.now() + 20_000, () => answering(record.origin, record.data))
  if (state === null) throw new CliError("failed", `Restarted the vault, but it did not answer at ${record.origin} within 20 seconds.`, { command: "mehen up --logs", say: "Run `mehen up --logs` to see why it did not start." })
  const custody = custodyOf(state)
  if (json) printJson({ event: "restarted", origin: record.origin, service: record.service, custody, version: state.version ?? null })
  else printLine(`Restarted local vault at ${record.origin} (${record.service}).${custodyLine(custody)}`)
  return EXIT.ok
}

async function showLogs(env: Env, json: boolean, root: string, lines: number): Promise<number> {
  const loaded = readLocalRecord(root)
  if (loaded.record === null) {
    throw new CliError("failed", "No local vault is configured on this machine.", { command: "mehen up", say: "Run `mehen up` first." })
  }
  const logs = serviceLogs(loaded.record.service, loaded.record.data, lines, env)
  if (json) printJson({ source: logs.source, lines, text: logs.text })
  else {
    printLine(`# ${logs.source}`)
    if (logs.text) printLine(logs.text)
    else printLine("(no log output yet)")
  }
  return EXIT.ok
}

export const upCommand: Command = {
  summary: "set up Mehen on this machine in one go: the local vault, your passkey, this machine and your agents (run it again to resume)",
  spec: {
    usage: USAGE,
    flags: {
      port: { type: "string" },
      data: { type: "string" },
      guard: { type: "string" },
      "no-agents": { type: "boolean" },
      timeout: { type: "string" },
      wait: { type: "boolean" },
      "no-wait": { type: "boolean" },
      status: { type: "boolean" },
      restart: { type: "boolean" },
      logs: { type: "boolean" },
      lines: { type: "string" },
      remove: { type: "boolean" },
    },
    positionals: { min: 0, max: 0 },
  },
  examples: [["up"], ["up", "--guard", "block"], ["up", "--json"], ["up", "--status"], ["up", "--restart"], ["up", "--logs"], ["up", "--no-agents"], ["up", "--remove"]],
  notes: [
    `The vault answers at http://localhost:${DEFAULT_PORT} on this machine only, and starts again when the machine does.`,
    "A person makes a passkey on the page it opens; everything after that happens here.",
    "On a fresh machine with no saved guard level, the guard hooks start in warn mode so existing .env repos keep working; pass --guard block to block immediately, or run `mehen guard block` once your keys are in the vault.",
    "With --json (or --no-wait), returns exit 4 on the first human ask so agents can relay the link and resume with `mehen up --json`; pass --wait to block in place.",
    "--status, --restart, --logs and --remove manage the local vault service without touching vault data.",
  ],
  async run({ args, json, env }) {
    const { root, source } = resolveHome(env)
    ensureSafeRoot(root)

    const actionFlags = [args.bool("remove"), args.bool("status"), args.bool("restart"), args.bool("logs")].filter(Boolean).length
    if (actionFlags > 1) throw usageError("Choose one of --status, --restart, --logs or --remove.", USAGE)
    if (args.bool("wait") && args.bool("no-wait")) throw usageError("--wait and --no-wait cannot be combined.", USAGE)
    if (args.bool("remove")) return remove(env, json, root)
    if (args.bool("status")) return showStatus(env, json, root)
    if (args.bool("restart")) return doRestart(env, json, root, source)
    if (args.bool("logs")) {
      const rawLines = args.string("lines")
      const lines = rawLines === null ? 50 : Number(rawLines)
      if (!Number.isInteger(lines) || lines < 1) throw usageError("--lines takes a positive whole number.", USAGE)
      return showLogs(env, json, root, lines)
    }

    const requestedGuard = parseUpGuard(args.string("guard"))

    let config
    const loaded = readLocalRecord(root)
    const saved: Partial<LocalVaultRecord> = loaded.record ?? {}
    const savedService: string | null = typeof saved.service === "string" ? saved.service : null
    try {
      // Run again with no flags, it carries on with the vault it set up.
      const port = args.string("port") ?? (typeof saved.port === "number" ? String(saved.port) : undefined)
      const dataDir = args.string("data") ?? (typeof saved.data === "string" ? saved.data : undefined)
      config = resolveConfig({ dataDir, port }, { ...env, MEHEN_SERVE_ORIGIN: undefined, MEHEN_SERVE_HOST: undefined })
    } catch (error) {
      if (error instanceof LocalConfigError) throw usageError(error.message, USAGE)
      throw error
    }
    if (config.port === 0) throw usageError("mehen up needs a fixed port, so agents and the service find the vault at the same address every time; leave --port out for 7787 or give another.", USAGE)
    const rawTimeout = args.string("timeout")
    const timeoutSeconds = rawTimeout === null ? DEFAULT_TIMEOUT_SECONDS : Number(rawTimeout)
    if (!Number.isInteger(timeoutSeconds) || timeoutSeconds < 1) throw usageError("--timeout takes a whole number of seconds.", USAGE)
    const nonBlocking = args.bool("no-wait") || (json && !args.bool("wait"))
    const deadline = Date.now() + timeoutSeconds * 1000
    const out = emitter(json)
    const origin = `http://localhost:${config.port}`
    const command = selfCommand(env)

    // 1. The vault, as a service. Whatever answers on the port must be the
    // vault this data directory belongs to: it wrote its instance token
    // there, which nothing outside this user's files can know.
    const instanceFile = join(config.dataDir, "instance")
    const ours = async (): Promise<State | null> => {
      const state = await answering(origin, config.dataDir)
      if (state === null) return null
      const token = existsSync(instanceFile) ? readFileSync(instanceFile, "utf8").trim() : null
      if (token === null || state.instance !== token) throw new CliError("conflict", `Something is answering at ${origin} that is not the vault in ${config.dataDir}, so mehen up will not use it.`, { say: `Stop what is listening on port ${config.port}, or run \`mehen up --port <another port>\`.` })
      return state
    }
    let state = await ours()
    const kind = serviceKind(env, process.platform, selfExecutable(env) !== null)
    const advice = (service: string | null) => keyringAdvice(keyringHost(env), service)

    // Upgrade a running process-mode vault to a persistent launchd/systemd
    // service when re-running `mehen up` with an installed compiled binary.
    if (state !== null && loaded.record?.service === "process" && kind !== "process") {
      const problems = removeService("process", config.dataDir, homeDir(env), env)
      if (problems.length === 0) state = null
    }

    if (state === null) {
      ensureSafeDirectory(config.dataDir, (path, why) => new CliError("key_insecure", `Refusing to keep the vault in ${path}: it ${why}.`, { say: `Tighten permissions with \`chmod go-w ${path}\`, or give it another data directory (--data), then run \`mehen up\` again.` }))
      // Written atomically before the service exists, so an interrupted install
      // can still be found and removed with mehen up --remove.
      writeLocalRecord(root, { origin, data: config.dataDir, port: config.port, service: kind })
      let service
      try {
        service = installService({ kind, command: [...command, "serve", "--port", String(config.port), "--data", config.dataDir], dataDir: config.dataDir, home: homeDir(env), logFile: join(config.dataDir, "serve.log"), environment: serviceEnvironment({ ...env, MEHEN_HOME: source === "default" ? undefined : root }) }, env)
      } catch (error) {
        if (error instanceof ServiceError) throw new CliError("failed", error.message, { say: `Start the vault yourself with \`mehen serve --port ${config.port}\`, then run \`mehen up\` again.` })
        throw error
      }
      state = await until(Date.now() + 20_000, () => ours().catch(() => null))
      if (state === null) throw new CliError("failed", `The vault did not answer at ${origin} within 20 seconds.`, { say: `${service.kind === "systemd" ? "Read `journalctl --user -u mehen-vault.service`" : `Read ${join(config.dataDir, "serve.log")}`}, or start it yourself with \`mehen serve --port ${config.port}\` to see why.` })
      writeLocalRecord(root, { origin, data: config.dataDir, port: config.port, service: service.kind })
      const custody = custodyOf(state)
      out.event("vault", { origin, data: config.dataDir, service: service.kind, startsAtLogin: service.startsAtLogin, custody }, `Vault running at ${origin} (${service.startsAtLogin ? `${service.kind} service, starts when you log in` : "until this machine restarts; run mehen up again after a restart"}).${custodyLine(custody, advice(service.kind))}`)
    } else {
      if (loaded.corrupt) writeLocalRecord(root, { origin, data: config.dataDir, port: config.port, service: kind })
      const custody = custodyOf(state)
      out.event("vault", { origin, data: config.dataDir, service: null, startsAtLogin: null, custody }, `Vault running at ${origin}.${custodyLine(custody, advice(savedService))}`)
    }

    // 2. The person's account and workspace, made in the browser.
    if (!state.accounts || state.workspaces.length === 0) {
      // Contract 1: mint a short-lived single-use HMAC handoff token from the
      // 0600 bootstrap file so /local/v1/start never leaks the code to
      // unauthenticated loopback callers. Fail with an actionable error if the
      // bootstrap file is missing or has loose permissions instead of opening
      // a bare /local/v1/start URL that returns 403 JSON in the browser.
      let url: string
      if (state.accounts) {
        url = `${origin}/signin`
      } else {
        const signedUrl = localStartUrl(origin, config.dataDir)
        if (signedUrl === null) {
          const bootPath = join(config.dataDir, "bootstrap")
          throw new CliError("failed", `Cannot read a private bootstrap code from ${bootPath} to start local vault sign-up.`, {
            command: "mehen up --restart",
            say: `Ensure ${bootPath} exists, is owned by you, and has mode 0600 (or restart the local vault with \`mehen up --restart\`), then run \`mehen up\` again.`,
          })
        }
        url = signedUrl
      }
      const opened = nonBlocking ? false : openUrl(url, env)
      const tunnel = opened ? null : sshTunnel(origin, env, hostname())
      const deviceName = (hostname().split(".")[0] ?? "machine").slice(0, 64) || "machine"
      const signupAsk = {
        kind: "signup" as const,
        id: `local_signup_${state.instance.slice(0, 12)}`,
        url,
        title: state.accounts ? "Create your workspace" : "Make your passkey",
        what: "Make a passkey, save the recovery codes and create a workspace",
        check: null,
        expiresAt: state.accounts ? null : new Date(Date.now() + 300_000).toISOString(),
        account: null,
        requestedBy: { device: deviceName, session: env.MEHEN_SESSION ?? null },
        wait: "mehen up --json",
        context: { origin, workspace: null, device: null },
        opened,
        ...(tunnel ? { tunnel } : {}),
      }
      out.event(
        "ask",
        { ask: signupAsk, resume: "mehen up --json", next: { url, command: "mehen up --json", say: "Have the human open the link to finish setup, then run `mehen up --json` again." } },
        `${opened ? "Opened" : "Open"} ${url}\n${tunnel ? `${tunnelLine(tunnel)}\n` : ""}Make your passkey, save the recovery codes and create a workspace there.${nonBlocking ? " Run `mehen up` again when done." : " This carries on by itself."}`,
      )
      if (nonBlocking) return EXIT.human
      state = await until(deadline, async () => {
        const now = await ours()
        return now && now.accounts && now.workspaces.length > 0 ? now : null
      })
      if (state === null) throw timedOut("a passkey and a workspace", url, json ? signupAsk : undefined)
    }
    const wanted = env.MEHEN_WORKSPACE
    const workspace = wanted ? state.workspaces.find((w) => w.slug === wanted) : state.workspaces[0]
    if (!workspace) throw usageError(`This vault has no workspace ${wanted}; it has ${state.workspaces.map((w) => w.slug).join(", ")}.`, USAGE)
    out.event("workspace", { slug: workspace.slug, name: workspace.name }, [`Workspace: ${workspace.name} (${workspace.slug})`])

    // 3. This machine, accepted on the page with the passkey.
    const childEnv: Env = { ...env, MEHEN_VAULT_URL: origin, MEHEN_WORKSPACE: undefined }
    const name = (hostname().split(".")[0] ?? "machine").slice(0, 64) || "machine"
    const enrol = await self(command, ["enrol", "--workspace", workspace.slug, "--name", name, "--json"], childEnv)
    if (enrol.code !== 0) throw failed("enrol this machine", enrol)
    let machine = lastJson(enrol.out)
    if (machine?.status === "pending") {
      const ask = machine.ask as { url: string; check?: { value: string }; wait?: string } | undefined
      const id = String(machine.enrolment)
      const opened = nonBlocking ? false : ask ? openUrl(ask.url, env) : false
      const tunnel = opened ? null : sshTunnel(origin, env, hostname())
      const fingerprint = ask?.check?.value ?? null
      const words = json ? [] : await fingerprintWordLines(machine.slot, id, machine.code, fingerprint, colourEnabled(process.stdout, env))
      const enrolAsk = { ...(ask ?? {}), opened, ...(tunnel ? { tunnel } : {}), context: enrolContext(origin, workspace) }
      out.event(
        "ask",
        {
          ask: enrolAsk,
          enrolment: id,
          resume: "mehen up --json",
          next: {
            ...(ask?.url ? { url: ask.url } : {}),
            command: ask?.wait ?? `mehen wait ${id} --timeout 60 --json`,
            say: "Share the enrolment link and full fingerprint with the human, wait for approval, then run `mehen up --json` again to wire your agents.",
          },
        },
        enrolLines(ask?.url ?? "", opened, fingerprint, words, tunnel),
      )
      if (nonBlocking) return EXIT.human
      const remaining = Math.max(1, Math.ceil((deadline - Date.now()) / 1000))
      const waited = await self(command, ["wait", id, "--timeout", String(remaining), "--json"], childEnv)
      if (waited.code !== 0) {
        const body = lastJson(waited.out)
        if (body?.error === "timeout") throw timedOut("this machine to be accepted", ask?.url ?? null, json ? enrolAsk : undefined)
        throw failed("finish enrolling this machine", waited)
      }
      machine = lastJson(waited.out)
    }
    out.event("machine", { device: machine?.device ?? null, name }, [`This machine: ${name}`])

    // 4. The agents, where an installed mehen can register itself.
    if (requestedGuard !== null) ensureUpGuardLevel(root, requestedGuard)
    if (args.bool("no-agents")) out.event("agents", { skipped: "no-agents" }, null)
    else if (selfExecutable(env) === null) out.event("agents", { skipped: "source" }, "Agents: run `mehen setup` with an installed mehen to wire them.")
    else {
      const setup = await self(command, ["setup", "--json"], childEnv)
      const body = lastJson(setup.out)
      // Start fresh installs in warn mode so existing .env repos keep working
      // until the person moves their keys into the vault.
      ensureUpGuardLevel(root, requestedGuard)
      // The guard hooks, where an agent runs them: Claude Code, pi, Cursor and Codex.
      const guard = await self(command, ["guard", "install", "--json"], childEnv)
      const guarded = guard.code === 0 ? lastJson(guard.out) : null
      const guardError = guard.code !== 0 ? (typeof lastJson(guard.out)?.message === "string" ? String(lastJson(guard.out)?.message) : guard.err.trim().split("\n").at(-1) ?? `exit ${guard.code}`) : null
      const setupParsed = setup.code === 0 || setup.code === 2 ? body : null
      out.event(
        "agents",
        { ok: setup.code === 0 && guard.code === 0, setup: body, guard: guarded, ...(guardError ? { guardError } : {}) },
        agentLines(setupParsed, guarded, guardError),
      )
    }

    out.event("done", { origin, workspace: workspace.slug, next: { say: "Move the keys already on this machine into the vault with `mehen adopt scan`." } }, "Done. Next: `mehen adopt scan` finds the keys already on this machine.")
    return EXIT.ok
  },
}
