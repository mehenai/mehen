// mehen audit: inspect tamper-evident vault audit events, correlate local runs
// and guard events, and verify the cryptographic SHA-256 hash chain both
// online and offline.

import { readFile } from "node:fs/promises"
import { EXIT } from "@mehen/protocol/api"
import type { Command } from "../command.ts"
import { CliError, usageError } from "../errors.ts"
import { resolveHome } from "../home.ts"
import { guardLogPath, readGuardLog } from "../hook/guard-log.ts"
import { parseSince } from "../mandate-operations.ts"
import { note, printJson, printLine, table } from "../output.ts"
import { readRunLog, runLogPath } from "../run/run-log.ts"
import { openSession } from "../session.ts"
import { type Text, colourEnabled, segments, styler, visibleText } from "../tty.ts"
import { VaultApiError } from "../vault-api.ts"
import {
  AUDIT_GENESIS,
  type AuditEntry,
  AuditEntrySchema,
  type AuditVerifyResponse,
  auditEntryIsoTime,
  auditEntryMs,
  classifyAuditOutcome,
  fetchAudit,
  verifyAuditRemote,
  verifyAuditRowsLocally,
} from "../vault-extended.ts"

const USAGE =
  "mehen audit [--limit <n>] [--item <slug>] [--action <action>] [--actor <id>] [--outcome allowed|denied|held|error] [--since <7d|iso>] [--until <iso>] [--scope self|workspace] [--local] [--json] [--ndjson] | mehen audit verify [--file <path|->] [--anchor <seq:hash>] [--scope self|workspace] [--json]"
const HELP = "mehen audit --help"

const CANONICAL_OUTCOME_ALIAS: Readonly<Record<string, "allowed" | "denied" | "held" | "error">> = {
  allowed: "allowed",
  denied: "denied",
  held: "held",
  error: "error",
  // Backwards-friendly aliases normalized before sending to /v1/audit.
  pending: "held",
  refused: "denied",
}
const VALID_SCOPES = new Set(["self", "workspace"])

function parseLimit(raw: string | null): number {
  if (raw === null) return 50
  const n = /^\d+$/.test(raw.trim()) ? Number(raw.trim()) : Number.NaN
  if (!Number.isInteger(n) || n < 1 || n > 200) {
    throw usageError("--limit takes a whole number from 1 to 200.", HELP)
  }
  return n
}

function parseAnchor(raw: string): { seq: number; hash: string } {
  const at = raw.indexOf(":")
  if (at <= 0 || at === raw.length - 1) {
    throw usageError("--anchor takes <seq>:<hash> (for example 500:AbCdEf...).", HELP)
  }
  const seqStr = raw.slice(0, at)
  const hash = raw.slice(at + 1).trim()
  const seq = /^\d+$/.test(seqStr) ? Number(seqStr) : Number.NaN
  if (!Number.isInteger(seq) || seq < 1 || !hash) {
    throw usageError("--anchor takes <seq>:<hash> with a positive integer seq and non-empty hash.", HELP)
  }
  return { seq, hash }
}

// Parses an offline audit export file in JSON array, envelope ({ entries|events, genesis }),
// or NDJSON format.
export function parseOfflineAuditText(text: string): { entries: AuditEntry[]; genesis: string } {
  const trimmed = text.trim()
  if (!trimmed) return { entries: [], genesis: AUDIT_GENESIS }

  // Try whole-file JSON first (array or compliance envelope).
  if (trimmed.startsWith("[") || trimmed.startsWith("{")) {
    try {
      const parsed: unknown = JSON.parse(trimmed)
      if (Array.isArray(parsed)) {
        return { entries: parsed.map((row) => AuditEntrySchema.parse(row)), genesis: AUDIT_GENESIS }
      }
      if (typeof parsed === "object" && parsed !== null) {
        const obj = parsed as Record<string, unknown>
        if (Array.isArray(obj.entries) || Array.isArray(obj.events)) {
          const list = (Array.isArray(obj.entries) ? obj.entries : obj.events) as unknown[]
          const genesis = typeof obj.genesis === "string" && obj.genesis.length > 0 ? obj.genesis : AUDIT_GENESIS
          return { entries: list.map((row) => AuditEntrySchema.parse(row)), genesis }
        }
      }
    } catch {
      // Fall through to NDJSON parsing when multiple JSON objects are newline-delimited.
    }
  }

  let genesis = AUDIT_GENESIS
  const entries: AuditEntry[] = []
  for (const [idx, rawLine] of trimmed.split("\n").entries()) {
    const line = rawLine.trim()
    if (!line) continue
    let parsed: unknown
    try {
      parsed = JSON.parse(line)
    } catch {
      throw new CliError("bad_request", `Line ${idx + 1} of the audit input is not valid JSON.`)
    }
    if (typeof parsed === "object" && parsed !== null && (parsed as Record<string, unknown>).type === "header") {
      const g = (parsed as Record<string, unknown>).genesis
      if (typeof g === "string" && g.length > 0) genesis = g
      continue
    }
    const row = AuditEntrySchema.safeParse(parsed)
    if (!row.success) {
      throw new CliError("bad_request", `Line ${idx + 1} is not a valid audit entry: ${row.error.issues.map((i) => i.message).join("; ")}`)
    }
    entries.push(row.data)
  }
  return { entries, genesis }
}

type CombinedEvent = {
  source: "vault" | "guard" | "run"
  at: string
  atMs: number
  seq: number | null
  actor: string
  action: string
  target: string
  outcome: string
  raw: unknown
}

function outcomeStyle(s: ReturnType<typeof styler>, outcome: string): Text {
  if (outcome === "alert" || outcome === "refused" || outcome === "denied" || outcome === "deny" || outcome === "error") return s.danger(outcome)
  if (outcome === "pending" || outcome === "held" || outcome === "warn") return s.warn(outcome)
  if (outcome === "auto") return s.accent(outcome)
  return s.ok(outcome)
}

function printVerifyResult(result: AuditVerifyResponse, json: boolean, env: Record<string, string | undefined>): number {
  if (json) {
    printJson(result)
    return result.verified ? EXIT.ok : EXIT.error
  }
  const s = styler(colourEnabled(process.stdout, env))
  if (result.verified) {
    const scopeText = result.partial ? "verified (partial/scoped)" : "full chain verified"
    printLine(segments(s.ok("OK"), ` Audit chain ${scopeText}: ${result.checked} event${result.checked === 1 ? "" : "s"} checked.`))
    if (result.headSeq !== null && result.headSeq > 0 && result.headHash) {
      printLine(`  head:    #${result.headSeq} ${result.headHash.slice(0, 16)}...`)
    }
    if (result.genesis) {
      printLine(`  genesis: ${result.genesis}`)
    }
    return EXIT.ok
  }
  const fail = result.firstFailure
  printLine(segments(s.danger("FAIL"), ` Audit chain verification failed${fail ? ` at seq #${fail.seq}: ${fail.reason}` : "."}`))
  printLine(`  checked: ${result.checked} event${result.checked === 1 ? "" : "s"} before failure`)
  return EXIT.error
}

export const auditCommand: Command = {
  summary: "read vault audit events, correlate local guard/run logs, or verify the audit hash chain (mehen audit | mehen audit verify)",
  spec: {
    usage: USAGE,
    flags: {
      limit: { type: "string" },
      item: { type: "string" },
      action: { type: "string" },
      actor: { type: "string" },
      outcome: { type: "string" },
      since: { type: "string" },
      until: { type: "string" },
      scope: { type: "string" },
      file: { type: "string" },
      anchor: { type: "string" },
      local: { type: "boolean" },
      ndjson: { type: "boolean" },
    },
    positionals: { min: 0, max: 1 },
  },
  examples: [
    ["audit"],
    ["audit", "--limit", "25", "--item", "openai-personal", "--since", "7d"],
    ["audit", "--ndjson", "--local"],
    ["audit", "verify", "--json"],
  ],
  notes: [
    "By default, `mehen audit` queries this device's own audit trail on /v1/audit. Pass `--scope workspace` on a machine granted workspace auditRead scope.",
    "`--since` accepts a relative span (30m, 12h, 7d) or an ISO-8601 timestamp. `--ndjson` prints one JSON event per line for streaming pipelines.",
    "`--local` merges local guard-events.jsonl and runs.jsonl records alongside vault audit events.",
    "`mehen audit verify` runs server-side chain verification and checks returned hashes locally; pass `--file <path|->` to independently verify an exported NDJSON/JSON audit log offline.",
  ],
  async run({ args, json, env }) {
    const sub = args.positionals[0]
    if (sub !== undefined && sub !== "verify") {
      throw usageError(`Unknown audit subcommand ${JSON.stringify(sub)}. Use \`mehen audit\` or \`mehen audit verify\`.`, HELP)
    }

    const scopeRaw = args.string("scope")
    if (scopeRaw !== null && !VALID_SCOPES.has(scopeRaw)) {
      throw usageError("--scope must be self or workspace.", HELP)
    }
    const scope = (scopeRaw as "self" | "workspace" | null) ?? undefined

    // ---- mehen audit verify -------------------------------------------------
    if (sub === "verify") {
      const file = args.string("file")
      const anchorRaw = args.string("anchor")
      const anchor = anchorRaw !== null ? parseAnchor(anchorRaw) : undefined

      if (file !== null) {
        const text = file === "-" ? await Bun.stdin.text() : await readFile(file, "utf8")
        const { entries, genesis } = parseOfflineAuditText(text)
        const result = verifyAuditRowsLocally(entries, { genesis, ...(anchor ? { anchor } : {}) })
        return printVerifyResult(result, json, env)
      }

      const session = await openSession(env)
      const remote = await verifyAuditRemote(session.api, { ...(scope ? { scope } : {}) })
      return printVerifyResult(remote, json, env)
    }

    // ---- mehen audit --------------------------------------------------------
    if (args.string("file") !== null || args.string("anchor") !== null) {
      throw usageError("--file and --anchor only apply to `mehen audit verify`.", HELP)
    }
    const limit = parseLimit(args.string("limit"))
    const item = args.string("item") ?? undefined
    const action = args.string("action") ?? undefined
    const actor = args.string("actor") ?? undefined
    const outcomeRaw = args.string("outcome")
    let outcome: "allowed" | "denied" | "held" | "error" | undefined
    if (outcomeRaw !== null) {
      const normalized = CANONICAL_OUTCOME_ALIAS[outcomeRaw.trim().toLowerCase()]
      if (!normalized) {
        throw usageError("--outcome must be allowed, denied, held or error.", HELP)
      }
      outcome = normalized
    }
    const sinceRaw = args.string("since")
    const sinceMs = sinceRaw !== null ? parseSince(sinceRaw, "--since", HELP) : null
    const sinceIso = sinceMs !== null ? new Date(sinceMs).toISOString() : undefined
    const untilRaw = args.string("until")
    const untilMs = untilRaw !== null ? parseSince(untilRaw, "--until", HELP) : null
    const untilIso = untilMs !== null ? new Date(untilMs).toISOString() : undefined
    const includeLocal = args.bool("local")
    const ndjson = args.bool("ndjson")

    const session = await openSession(env)
    let pageEntries: AuditEntry[] = []
    let head: { seq: number; hash: string } | null = null
    let nextCursor: string | null = null
    let verified: boolean | null = null

    try {
      const res = await fetchAudit(session.api, {
        limit,
        ...(item ? { item } : {}),
        ...(action ? { action } : {}),
        ...(actor ? { actor } : {}),
        ...(outcome ? { outcome } : {}),
        ...(sinceIso ? { since: sinceIso } : {}),
        ...(untilIso ? { until: untilIso } : {}),
        ...(scope ? { scope } : {}),
      })
      if (!res.notModified) {
        pageEntries = res.data.entries
        head = res.data.head
        nextCursor = res.data.nextCursor
        verified = res.data.verified
      }
    } catch (error) {
      if (error instanceof VaultApiError && error.status === 404) {
        throw new CliError("not_found", "This vault does not expose /v1/audit yet.", {
          say: "Upgrade the vault or check audit logs in the web UI.",
        })
      }
      throw error
    }

    const combined: CombinedEvent[] = pageEntries.map((entry) => {
      const iso = auditEntryIsoTime(entry.at)
      const ms = auditEntryMs(entry.at)
      const computedOutcome = entry.outcome ?? classifyAuditOutcome(entry.action, entry.detail)
      return {
        source: "vault",
        at: iso,
        atMs: Number.isFinite(ms) ? ms : 0,
        seq: entry.seq,
        actor: entry.actor,
        action: entry.action,
        target: entry.target ?? "-",
        outcome: computedOutcome,
        raw: entry,
      }
    })

    if (includeLocal) {
      const { root } = resolveHome(env)
      const guards = readGuardLog(guardLogPath(root))
      for (const g of guards) {
        const ms = Date.parse(g.at)
        if (sinceMs !== null && ms < sinceMs) continue
        if (untilMs !== null && ms > untilMs) continue
        const mappedOutcome = g.action === "deny" ? "denied" : "held"
        if (outcome && outcome !== mappedOutcome) continue
        if (action && !`guard.${g.rule}`.startsWith(action)) continue
        combined.push({
          source: "guard",
          at: g.at,
          atMs: ms,
          seq: null,
          actor: `guard:${g.harness}`,
          action: `guard.${g.action}`,
          target: `${g.tool}:${g.rule}`,
          outcome: mappedOutcome,
          raw: g,
        })
      }
      const runs = await readRunLog(runLogPath(root)).catch(() => [])
      for (const r of runs) {
        const ms = Date.parse(r.at)
        if (sinceMs !== null && ms < sinceMs) continue
        if (untilMs !== null && ms > untilMs) continue
        if (action && !"run.exec".startsWith(action)) continue
        const runOutcome = r.exit === 0 ? "allowed" : "error"
        if (outcome && outcome !== runOutcome) continue
        combined.push({
          source: "run",
          at: r.at,
          atMs: ms,
          seq: null,
          actor: r.device ?? "local",
          action: "run.exec",
          target: `${r.project}/${r.env}`,
          outcome: runOutcome,
          raw: r,
        })
      }
      combined.sort((a, b) => b.atMs - a.atMs)
    }

    const limited = combined.slice(0, limit)

    if (ndjson) {
      for (const itemEvent of limited) {
        process.stdout.write(`${JSON.stringify(includeLocal ? { source: itemEvent.source, at: itemEvent.at, seq: itemEvent.seq, actor: itemEvent.actor, action: itemEvent.action, target: itemEvent.target, outcome: itemEvent.outcome, entry: itemEvent.raw } : itemEvent.raw)}\n`)
      }
      return EXIT.ok
    }

    if (json) {
      printJson({
        entries: includeLocal ? limited.map((e) => ({ source: e.source, at: e.at, seq: e.seq, actor: e.actor, action: e.action, target: e.target, outcome: e.outcome, entry: e.raw })) : pageEntries,
        head,
        nextCursor,
        verified,
      })
      return EXIT.ok
    }

    if (limited.length === 0) {
      printLine("No audit events matched.")
      return EXIT.ok
    }

    const s = styler(colourEnabled(process.stdout, env))
    const rows: Text[][] = [["SEQ", "TIME", "OUTCOME", "ACTION", "TARGET", "ACTOR"]]
    for (const ev of limited) {
      rows.push([
        ev.seq !== null ? `#${ev.seq}` : ev.source,
        ev.at.replace("T", " ").slice(0, 19),
        outcomeStyle(s, ev.outcome),
        visibleText(ev.action),
        visibleText(ev.target),
        visibleText(ev.actor),
      ])
    }
    for (const line of table(rows)) printLine(line)
    if (head) {
      note(`head: #${head.seq} (${head.hash.slice(0, 16)}...)`)
    }
    return EXIT.ok
  },
}
