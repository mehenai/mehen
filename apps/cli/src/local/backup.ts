// Unified local vault backup adapter for `mehen local backup create|verify|restore`.
// Delegates directly to apps/local/src/backup.ts (single mehen-local-backup/v1
// format) while preserving CLI options (--passphrase, --key-file, --key, vault
// custody, and optional age X25519 --recipient / --identity mode).

import { closeSync, constants, fstatSync, openSync, readFileSync } from "node:fs"
import { userInfo } from "node:os"
import { resolve } from "node:path"
import {
  createLocalBackup as createCoreBackup,
  restoreLocalBackup as restoreCoreBackup,
  verifyLocalBackup as verifyCoreBackup,
  type BackupKeyOptions,
} from "../../../local/src/backup.ts"
import type { CustodyHost } from "../../../local/src/custody.ts"
import { ageDecrypt, ageEncrypt } from "../backup/age.ts"
import type { Env } from "../config.ts"
import { CliError } from "../errors.ts"

export type LocalBackupCreateOptions = {
  dataDir: string
  outPath: string
  passphrase?: string
  key?: Uint8Array
  keyFile?: string
  recipient?: string
  overwrite?: boolean
  custody?: CustodyHost
  strictCustody?: boolean
  kekFile?: string
  env?: Env
}

export type LocalBackupCreateResult = {
  file: string
  format: string
  cipher: "aes-256-gcm" | "age-x25519"
  keySource: "passphrase" | "key-file" | "vault-custody" | "age"
  rootVersion?: number
  createdAt: string
  databases: string[]
  files: number
  bytes: number
}

export type LocalBackupVerifyOptions = {
  file: string
  dataDir?: string
  passphrase?: string
  key?: Uint8Array
  keyFile?: string
  identityFile?: string
  custody?: CustodyHost
  strictCustody?: boolean
  kekFile?: string
  env?: Env
}

export type LocalBackupVerifyResult = {
  ok: true
  file: string
  format: string
  cipher: "aes-256-gcm" | "age-x25519"
  rootVersion?: number
  createdAt: string
  databases: { path: string; sha256: string; size: number; integrity: "ok" }[]
  files: number
}

export type LocalBackupRestoreOptions = {
  file: string
  dataDir: string
  sourceDataDir?: string
  passphrase?: string
  key?: Uint8Array
  keyFile?: string
  identityFile?: string
  verifyOnly?: boolean
  force?: boolean
  custody?: CustodyHost
  strictCustody?: boolean
  kekFile?: string
  env?: Env
}

export type LocalBackupRestoreResult = {
  ok: true
  file: string
  dataDir: string
  verifyOnly: boolean
  restoredDatabases: string[]
  restoredFiles: number
  createdAt: string
}

const OPEN_READ_FLAGS = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0)

function readPrivateIdentityFile(identityPath: string): string[] {
  const full = resolve(identityPath)
  let fd: number
  try {
    fd = openSync(full, OPEN_READ_FLAGS)
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code
    if (code === "ENOENT") throw new CliError("not_found", `Age identity file not found: ${full}.`)
    if (code === "ELOOP" || code === "ENXIO") {
      throw new CliError("key_insecure", `Refusing identity file ${full}: it is not a regular file.`)
    }
    throw error
  }
  try {
    const info = fstatSync(fd)
    if (!info.isFile() || info.uid !== userInfo().uid || (info.mode & 0o077) !== 0) {
      throw new CliError("key_insecure", `Refusing identity file ${full}: it must be a private file of this user (mode 0400 or 0600).`, {
        say: `Run chmod 600 ${full} before retrying.`,
      })
    }
    if (info.size > 16_384) {
      throw new CliError("failed", `Age identity file ${full} exceeds maximum allowed size.`)
    }
    const raw = readFileSync(fd, "utf8")
    const identities = raw
      .split("\n")
      .map((line) => line.trim())
      .filter((line) => line.startsWith("AGE-SECRET-KEY-1"))
    if (identities.length === 0) {
      throw new CliError("failed", `No age identity found in ${full}.`)
    }
    return identities
  } finally {
    closeSync(fd)
  }
}

function buildKeyOptions(options: {
  passphrase?: string
  key?: Uint8Array
  keyFile?: string
  recipient?: string
  identityFile?: string
  custody?: CustodyHost
  strictCustody?: boolean
  kekFile?: string
  env?: Env
}): BackupKeyOptions {
  const custody: CustodyHost | undefined =
    options.custody ?? (options.env ? { platform: process.platform, env: options.env, helper: null } : undefined)
  return {
    ...(options.passphrase !== undefined ? { passphrase: options.passphrase } : {}),
    ...(options.key !== undefined ? { key: options.key } : {}),
    ...(options.keyFile !== undefined ? { keyFile: resolve(options.keyFile) } : {}),
    ...(custody !== undefined ? { custody } : {}),
    ...(options.strictCustody !== undefined ? { strictCustody: options.strictCustody } : {}),
    ...(options.kekFile !== undefined ? { kekFile: options.kekFile } : {}),
    ...(options.recipient !== undefined
      ? { ageEncrypt: (compressed: Uint8Array) => ageEncrypt(compressed, [options.recipient!]) }
      : {}),
    ...(options.identityFile !== undefined
      ? {
          ageDecrypt: async (archive: Uint8Array) => {
            const identities = readPrivateIdentityFile(options.identityFile!)
            return ageDecrypt(archive, identities)
          },
        }
      : {}),
  }
}

export async function createLocalBackup(options: LocalBackupCreateOptions): Promise<LocalBackupCreateResult> {
  const res = await createCoreBackup({
    ...buildKeyOptions(options),
    dataDir: options.dataDir,
    outPath: options.outPath,
    ...(options.overwrite !== undefined ? { overwrite: options.overwrite } : {}),
  })
  const keySource: LocalBackupCreateResult["keySource"] =
    res.kdf === "age"
      ? "age"
      : res.kdf === "scrypt"
        ? "passphrase"
        : res.kdf === "hkdf-key"
          ? "key-file"
          : "vault-custody"
  return {
    file: res.outPath,
    format: res.format,
    cipher: res.kdf === "age" ? "age-x25519" : "aes-256-gcm",
    keySource,
    ...(res.rootVersion !== undefined ? { rootVersion: res.rootVersion } : {}),
    createdAt: res.createdAt,
    databases: res.databases,
    files: res.fileCount,
    bytes: res.bytes,
  }
}

export async function verifyLocalBackup(options: LocalBackupVerifyOptions): Promise<LocalBackupVerifyResult> {
  const filePath = resolve(options.file)
  const res = await verifyCoreBackup(filePath, {
    ...buildKeyOptions(options),
    ...(options.dataDir !== undefined ? { dataDir: options.dataDir } : {}),
  })
  return {
    ok: true,
    file: filePath,
    format: res.format,
    cipher: res.kdf === "age" ? "age-x25519" : "aes-256-gcm",
    ...(res.rootVersion !== undefined ? { rootVersion: res.rootVersion } : {}),
    createdAt: res.createdAt,
    databases: res.entries
      .filter((e) => e.kind === "sqlite")
      .map((e) => ({ path: e.path, sha256: e.sha256, size: e.bytes, integrity: "ok" as const })),
    files: res.fileCount,
  }
}

export async function restoreLocalBackup(options: LocalBackupRestoreOptions): Promise<LocalBackupRestoreResult> {
  const filePath = resolve(options.file)
  const res = await restoreCoreBackup(filePath, {
    ...buildKeyOptions(options),
    targetDir: options.dataDir,
    ...(options.sourceDataDir !== undefined ? { sourceDataDir: options.sourceDataDir } : {}),
    ...(options.verifyOnly !== undefined ? { verifyOnly: options.verifyOnly } : {}),
    ...(options.force !== undefined ? { force: options.force } : {}),
  })
  return {
    ok: true,
    file: filePath,
    dataDir: res.targetDir,
    verifyOnly: res.verifyOnly,
    restoredDatabases: res.entries.filter((e) => e.kind === "sqlite").map((e) => e.path),
    restoredFiles: res.fileCount,
    createdAt: res.createdAt,
  }
}
