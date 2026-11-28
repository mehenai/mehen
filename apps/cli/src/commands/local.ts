// mehen local: offline maintenance for a local Mehen vault.
//
// Usage:
//   mehen local rotate-keys [--data-dir <dir>] [--kek-file <path>] [--prune-retired] [--verify-only] [--json]
//   mehen local backup create [--out <path>] [--data-dir <dir>] [--key-file <path>] [--recipient <age1...>] [--json]
//   mehen local backup verify <file> [--data-dir <dir>] [--key-file <path>] [--identity <file>] [--json]
//   mehen local backup restore <file> [--data-dir <dir>] [--source-data-dir <dir>] [--key-file <path>] [--identity <file>] [--verify-only] [--force] [--json]

import { EXIT } from "@mehen/protocol/api"
import { accessSync, constants } from "node:fs"
import { join } from "node:path"
import { defaultDataDir } from "../../../local/src/config.ts"
import type { Command } from "../command.ts"
import type { Env } from "../config.ts"
import { usageError } from "../errors.ts"
import { resolveHome } from "../home.ts"
import { createLocalBackup, restoreLocalBackup, verifyLocalBackup } from "../local/backup.ts"
import { runLocalRotateRootKey, verifyLocalRootKeys } from "../local/rotate-bridge.ts"
import { ensureHelper, helperOverride } from "../mehen-se.ts"
import { printJson, printLine } from "../output.ts"
import { readLocalRecord } from "../up/index.ts"
import { isCompiledBinary } from "../version.ts"

const USAGE =
  "mehen local rotate-keys [--data-dir <dir>] [--kek-file <path>] [--prune-retired] [--verify-only] [--json] | mehen local backup create [--out <path>] [--data-dir <dir>] [--key-file <path>] [--recipient <age1...>] | mehen local backup verify <file> [--data-dir <dir>] [--key-file <path>] [--identity <file>] | mehen local backup restore <file> [--data-dir <dir>] [--verify-only] [--force]"
const HELP = "mehen local --help"
const SOURCE_HELPER = join(import.meta.dir, "../../native/mehen-se/build/mehen-se")

function resolveLocalDataDir(flag: string | null, env: Env): string {
  if (flag !== null) {
    if (!flag.trim()) throw usageError("--data-dir takes a path to the local vault data directory.", HELP)
    return flag.trim()
  }
  try {
    const rec = readLocalRecord(resolveHome(env).root).record
    if (rec?.data) return rec.data
  } catch {
    // Fall back to defaultDataDir.
  }
  return defaultDataDir(env)
}

async function resolveEnclaveHelper(env: Env): Promise<string | null> {
  if (process.platform !== "darwin") return null
  try {
    const override = helperOverride(env)
    const found = await ensureHelper(env, override ? "" : resolveHome(env).root)
    if (found || override || isCompiledBinary()) return found
  } catch {
    return null
  }
  try {
    accessSync(SOURCE_HELPER, constants.X_OK)
    return SOURCE_HELPER
  } catch {
    return null
  }
}

function defaultBackupFilename(now: Date = new Date()): string {
  const stamp = now.toISOString().replace(/[:.]/g, "-").slice(0, 19)
  return `mehen-local-backup-${stamp}.mbak`
}

export const localCommand: Command = {
  summary: "rotate a local vault's root keys or create, verify and restore encrypted local SQLite backups (mehen local rotate-keys|backup)",
  spec: {
    usage: USAGE,
    flags: {
      "data-dir": { type: "string" },
      "source-data-dir": { type: "string" },
      "kek-file": { type: "string" },
      "key-file": { type: "string" },
      out: { type: "string" },
      recipient: { type: "string" },
      identity: { type: "string" },
      "prune-retired": { type: "boolean" },
      "verify-only": { type: "boolean" },
      force: { type: "boolean" },
    },
    positionals: { min: 1, max: 3 },
  },
  examples: [
    ["local", "rotate-keys", "--verify-only"],
    ["local", "rotate-keys", "--prune-retired", "--json"],
    ["local", "backup", "create", "--out", "vault-backup.mbak"],
    ["local", "backup", "verify", "vault-backup.mbak"],
    ["local", "backup", "restore", "vault-backup.mbak", "--verify-only"],
  ],
  notes: [
    "`mehen local rotate-keys` acquires the local vault lock (stop `mehen serve` first), appends a fresh root key version, re-wraps all workspace ciphertexts, and verifies round-trip decryption. Pass `--prune-retired` to drop older key versions after verification, or `--verify-only` to check keys and SQLite integrity without rotating.",
    "`mehen local backup create` uses SQLite VACUUM INTO for consistent snapshots and writes an authenticated-encrypted 0600 archive (using your vault's custody key, `--key-file`, or `--recipient <age1...>`).",
    "`mehen local backup verify` decrypts, validates checksums, and runs SQLite PRAGMA integrity_check on every database in a private staging directory.",
    "`mehen local backup restore` verifies the archive first and restores databases atomically (refusing to overwrite an existing data directory unless `--force` is given).",
  ],
  async run({ args, json, env }) {
    const [sub, action, fileArg] = args.positionals
    const kekFile = args.string("kek-file")?.trim() || env.MEHEN_SERVE_KEK_FILE?.trim() || undefined
    const custodyHost = {
      platform: process.platform,
      env,
      helper: await resolveEnclaveHelper(env),
      ...(kekFile ? { kekFile } : {}),
    }

    // ---- mehen local rotate-keys -------------------------------------------
    if (sub === "rotate-keys") {
      if (action !== undefined) throw usageError("mehen local rotate-keys takes no positional arguments.", HELP)
      const dataDir = resolveLocalDataDir(args.string("data-dir"), env)
      const verifyOnly = args.bool("verify-only")
      const pruneRetired = args.bool("prune-retired")

      if (verifyOnly) {
        const result = await verifyLocalRootKeys(dataDir, { custody: custodyHost, kekFile })
        if (json) printJson(result)
        else {
          printLine(`Local vault keys verified (${dataDir}):`)
          printLine(`  custody:    ${result.custody}`)
          printLine(`  versions:   ${result.activeVersions.join(", ")} (current v${result.currentVersion})`)
          printLine(`  workspaces: ${result.workspacesChecked} checked (${result.recordsVerified} ciphertexts verified, SQLite integrity ok)`)
        }
        return EXIT.ok
      }

      const result = await runLocalRotateRootKey(dataDir, {
        custody: custodyHost,
        kekFile,
        pruneRetired,
      })
      if (json) printJson(result)
      else {
        const total =
          result.totalRewrapped.itemSecrets +
          result.totalRewrapped.itemSecretHistory +
          result.totalRewrapped.adoptionSecrets +
          result.totalRewrapped.oauthVerifiers
        printLine(`Rotated local vault root key: v${result.previousVersion} -> v${result.rootVersion} (${result.custody})`)
        printLine(`  workspaces: ${result.workspacesRotated}, re-wrapped records: ${total}`)
        if (result.prunedVersions.length > 0) {
          printLine(`  pruned:     v${result.prunedVersions.join(", v")}`)
        } else {
          printLine("  retired:    kept (pass --prune-retired to remove older root key versions)")
        }
      }
      return EXIT.ok
    }

    // ---- mehen local backup create|verify|restore --------------------------
    if (sub === "backup") {
      const keyFile = args.string("key-file")?.trim() || undefined
      const recipient = args.string("recipient")?.trim() || undefined
      const identityFile = args.string("identity")?.trim() || undefined

      if (action === "create") {
        if (fileArg !== undefined) throw usageError("mehen local backup create takes --out <path>, not a positional file.", HELP)
        const dataDir = resolveLocalDataDir(args.string("data-dir"), env)
        const outPath = args.string("out")?.trim() || defaultBackupFilename()
        const result = await createLocalBackup({
          dataDir,
          outPath,
          keyFile,
          recipient,
          custody: custodyHost,
          env,
        })
        if (json) printJson(result)
        else {
          printLine(`Created encrypted local vault backup: ${result.file}`)
          printLine(`  cipher:    ${result.cipher} (${result.keySource})`)
          printLine(`  databases: ${result.databases.length} (${result.databases.join(", ")})`)
          printLine(`  size:      ${result.bytes} bytes (mode 0600)`)
        }
        return EXIT.ok
      }

      if (action === "verify") {
        if (!fileArg) throw usageError("mehen local backup verify requires <file>.", HELP)
        const dataDir = args.string("data-dir") !== null ? resolveLocalDataDir(args.string("data-dir"), env) : resolveLocalDataDir(null, env)
        const result = await verifyLocalBackup({
          file: fileArg,
          dataDir,
          keyFile,
          identityFile,
          custody: custodyHost,
          env,
        })
        if (json) printJson(result)
        else {
          printLine(`Verified local vault backup: ${result.file}`)
          printLine(`  cipher:    ${result.cipher}`)
          printLine(`  created:   ${result.createdAt}`)
          printLine(`  databases: ${result.databases.length} checked (PRAGMA integrity_check ok)`)
          printLine(`  files:     ${result.files}`)
        }
        return EXIT.ok
      }

      if (action === "restore") {
        if (!fileArg) throw usageError("mehen local backup restore requires <file>.", HELP)
        const dataDir = resolveLocalDataDir(args.string("data-dir"), env)
        const sourceDataDir = args.string("source-data-dir")?.trim() || undefined
        const result = await restoreLocalBackup({
          file: fileArg,
          dataDir,
          sourceDataDir,
          keyFile,
          identityFile,
          verifyOnly: args.bool("verify-only"),
          force: args.bool("force"),
          custody: custodyHost,
          env,
        })
        if (json) printJson(result)
        else if (result.verifyOnly) {
          printLine(`Verified local vault backup (verify-only, no files written): ${result.file}`)
          printLine(`  databases: ${result.restoredDatabases.length} (${result.restoredDatabases.join(", ")})`)
          printLine(`  files:     ${result.restoredFiles}`)
        } else {
          printLine(`Restored local vault backup into ${result.dataDir}`)
          printLine(`  databases: ${result.restoredDatabases.length} (${result.restoredDatabases.join(", ")})`)
          printLine(`  files:     ${result.restoredFiles}`)
        }
        return EXIT.ok
      }

      throw usageError(`Unknown local backup action ${JSON.stringify(action)}. Use create, verify or restore.`, HELP)
    }

    throw usageError(`Unknown local action ${JSON.stringify(sub)}. Use rotate-keys or backup.`, HELP)
  },
}
