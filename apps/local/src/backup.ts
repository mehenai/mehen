// Consistent, authenticated, encrypted backups for the local SQLite vault:
// - Captures directory.sqlite and every objects/<Namespace>/*.sqlite using
//   SQLite VACUUM INTO snapshots (consistent even under WAL mode) plus
//   companion *.name files.
// - Encrypts the gzipped bundle with AES-256-GCM binding the JSON header line
//   as AAD (scrypt for passphrases, HKDF-SHA256 for raw keys / key files /
//   vault ROOT_KEYS).
// - Enforces atomic 0600 temp files, O_NOFOLLOW | O_NONBLOCK reads, and full
//   decryption + SQLite PRAGMA integrity_check in verify and --verify-only mode.

import { Database } from "bun:sqlite"
import { createHash, hkdfSync, scryptSync } from "node:crypto"
import {
  chmodSync,
  closeSync,
  constants,
  existsSync,
  fchmodSync,
  fstatSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeSync,
} from "node:fs"
import { tmpdir, userInfo } from "node:os"
import { dirname, join, resolve } from "node:path"
import { gunzipSync, gzipSync } from "node:zlib"
import { CliError } from "../../cli/src/errors.ts"
import { ensureSafeDirectory } from "../../cli/src/home.ts"
import { type CustodyHost, loadSecrets, storedData } from "./custody.ts"
import { enforcePrivateSqliteFiles } from "./d1.ts"
import { DISK, writeBytesDurablyOnce } from "./durable.ts"
import { acquireDataLock } from "./lock.ts"

export const LOCAL_BACKUP_FORMAT = "mehen-local-backup/v1"
const LOCAL_BACKUP_PAYLOAD_FORMAT = "mehen-local-backup-payload/v1"
export const MAX_LOCAL_BACKUP_BYTES = 256 * 1024 * 1024
const MAX_DECOMPRESSED_BYTES = 512 * 1024 * 1024
const SCRYPT_PARAMS = { N: 32_768, r: 8, p: 1 } as const
const HKDF_INFO = new TextEncoder().encode("mehen/local-backup/v1")

type BackupHeader = {
  format: typeof LOCAL_BACKUP_FORMAT
  createdAt: string
  kdf: "scrypt" | "hkdf-key" | "hkdf-root" | "age"
  salt: string
  iv: string
  rootVersion?: number
  scrypt?: { N: number; r: number; p: number }
}

type BackupPayloadEntry = {
  path: string
  kind: "sqlite" | "file"
  sha256: string
  data: string
}

type BackupPayload = {
  format: typeof LOCAL_BACKUP_PAYLOAD_FORMAT
  createdAt: string
  entries: BackupPayloadEntry[]
}

export type BackupKeyOptions = {
  passphrase?: string
  key?: Uint8Array
  keyFile?: string
  custody?: CustodyHost
  strictCustody?: boolean
  kekFile?: string
  ageEncrypt?: (compressed: Uint8Array) => Promise<Uint8Array>
  ageDecrypt?: (archive: Uint8Array) => Promise<Uint8Array>
}

export type CreateLocalBackupOptions = BackupKeyOptions & {
  dataDir: string
  outPath: string
  overwrite?: boolean
}

export type LocalBackupEntryInfo = {
  path: string
  kind: "sqlite" | "file"
  bytes: number
  sha256: string
  integrityOk: boolean
}

export type CreateLocalBackupResult = {
  format: typeof LOCAL_BACKUP_FORMAT
  outPath: string
  createdAt: string
  kdf: BackupHeader["kdf"]
  rootVersion?: number
  databases: string[]
  sqliteCount: number
  fileCount: number
  bytes: number
  sha256: string
}

export type VerifyLocalBackupOptions = BackupKeyOptions & {
  dataDir?: string
}

export type VerifyLocalBackupResult = {
  ok: true
  format: typeof LOCAL_BACKUP_FORMAT
  createdAt: string
  kdf: BackupHeader["kdf"]
  rootVersion?: number
  sqliteCount: number
  fileCount: number
  totalBytes: number
  entries: LocalBackupEntryInfo[]
}

export type RestoreLocalBackupOptions = BackupKeyOptions & {
  targetDir: string
  verifyOnly?: boolean
  force?: boolean
  sourceDataDir?: string
}

export type RestoreLocalBackupResult = {
  restored: boolean
  verifyOnly: boolean
  targetDir: string
  createdAt: string
  sqliteCount: number
  fileCount: number
  entries: LocalBackupEntryInfo[]
}

function b64url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url")
}

function fromB64url(text: string): Uint8Array<ArrayBuffer> {
  const normalized = text.replaceAll("-", "+").replaceAll("_", "/")
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4)
  const buf = Buffer.from(padded, "base64")
  const out = new Uint8Array(buf.byteLength)
  out.set(buf)
  buf.fill(0)
  return out
}

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex")
}

function refuseDir(path: string, why: string): CliError {
  return new CliError("key_insecure", `Refusing to use ${path}: it ${why}.`, {
    say: "Use a private directory owned by this user with mode 0700.",
  })
}

// Opens a regular file with O_RDONLY | O_NOFOLLOW | O_NONBLOCK so symlinks
// (ELOOP) and FIFOs (ENXIO) fail closed immediately without blocking.
function readRegularBytes(path: string, options: { requirePrivate?: boolean; maxBytes: number }): Uint8Array<ArrayBuffer> {
  const flags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0)
  let fd: number
  try {
    fd = openSync(path, flags)
  } catch (error) {
    const code = (error as { code?: string }).code
    if (code === "ENOENT") {
      throw new CliError("not_found", `File ${path} does not exist.`)
    }
    if (code === "ELOOP" || code === "ENXIO") {
      throw new CliError("key_insecure", `Refusing to read ${path}: it is not a regular file.`)
    }
    throw error
  }
  try {
    const info = fstatSync(fd)
    if (!info.isFile()) {
      throw new CliError("key_insecure", `Refusing to read ${path}: it is not a regular file.`)
    }
    if (options.requirePrivate && (info.uid !== userInfo().uid || (info.mode & 0o077) !== 0)) {
      throw new CliError("key_insecure", `Refusing to read ${path}: it is not a private file of this user (mode 0600 or 0400).`)
    }
    if (info.size > options.maxBytes) {
      throw new CliError("failed", `File ${path} exceeds maximum allowed size (${options.maxBytes} bytes).`)
    }
    const raw = readFileSync(fd)
    if (raw.byteLength > options.maxBytes) {
      raw.fill(0)
      throw new CliError("failed", `File ${path} exceeds maximum allowed size (${options.maxBytes} bytes).`)
    }
    const out = new Uint8Array(raw.byteLength)
    out.set(raw)
    raw.fill(0)
    return out
  } finally {
    closeSync(fd)
  }
}

function decodeKeyBytes(raw: Uint8Array, where: string): Uint8Array<ArrayBuffer> {
  if (raw.byteLength === 32) {
    const out = new Uint8Array(32)
    out.set(raw)
    return out
  }
  const text = Buffer.from(raw).toString("utf8").trim()
  if (/^[0-9a-fA-F]{64}$/.test(text)) {
    const buf = Buffer.from(text, "hex")
    try {
      const out = new Uint8Array(32)
      out.set(buf)
      return out
    } finally {
      buf.fill(0)
    }
  }
  if (/^[A-Za-z0-9+/_-]{43,44}={0,2}$/.test(text)) {
    const out = fromB64url(text)
    if (out.byteLength === 32) return out
    out.fill(0)
  }
  throw new CliError("failed", `Backup key in ${where} must be 32 bytes (raw, 64 hex chars, or base64/base64url).`)
}

function writeAtomicPrivate(path: string, bytes: Uint8Array, overwrite: boolean): void {
  if (!overwrite) {
    writeBytesDurablyOnce(path, bytes)
    return
  }
  const temp = `${path}.${crypto.randomUUID()}.tmp`
  try {
    const fd = openSync(temp, "wx", 0o600)
    try {
      fchmodSync(fd, 0o600)
      let at = 0
      while (at < bytes.byteLength) at += writeSync(fd, bytes, at)
      fsyncSync(fd)
    } finally {
      closeSync(fd)
    }
    renameSync(temp, path)
    DISK.syncDir(dirname(path))
  } finally {
    rmSync(temp, { force: true })
  }
}

function makePrivateTempDir(parent: string, prefix: string): string {
  const dir = mkdtempSync(join(parent, prefix))
  chmodSync(dir, 0o700)
  return dir
}

const SAFE_OBJECT_ENTRY_PATH = /^(directory\.sqlite|objects\/(WorkspaceVault|PlatformVault)\/[A-Za-z0-9_.-]{1,128}\.(sqlite|name|alarm))$/
const SAFE_R2_SEGMENT = /^[A-Za-z0-9_.-]{1,255}$/

function assertSafeEntryPath(entryPath: string): void {
  if (entryPath.includes("\0") || entryPath.includes("\\")) {
    throw new CliError("failed", `Backup archive contains an invalid or unsafe path: ${entryPath}.`)
  }
  if (SAFE_OBJECT_ENTRY_PATH.test(entryPath)) {
    const fileName = entryPath.split("/").at(-1)!
    const stem = fileName.slice(0, fileName.lastIndexOf("."))
    if (stem !== "." && stem !== ".." && !stem.includes("..")) return
  }
  if (entryPath.startsWith("r2/")) {
    const segments = entryPath.slice(3).split("/")
    if (segments.length >= 1 && segments.every((seg) => seg !== "." && seg !== ".." && SAFE_R2_SEGMENT.test(seg))) {
      return
    }
  }
  throw new CliError("failed", `Backup archive contains an invalid or unsafe path: ${entryPath}.`)
}

function sqlStringLiteral(path: string): string {
  if (path.includes("\0") || path.includes("\n") || path.includes("\r")) {
    throw new CliError("failed", "Snapshot path contains invalid control characters.")
  }
  return `'${path.replaceAll("'", "''")}'`
}

function checkSqliteIntegrity(sqlitePath: string): boolean {
  const db = new Database(sqlitePath, { readonly: true, strict: false })
  try {
    const rows = db.query("PRAGMA integrity_check").all() as { integrity_check: string }[]
    return rows.length === 1 && rows[0]?.integrity_check === "ok"
  } finally {
    db.close()
  }
}

function vacuumSqliteSnapshot(srcPath: string, tempDir: string, index: number): Uint8Array<ArrayBuffer> {
  const info = lstatSync(srcPath, { throwIfNoEntry: false })
  if (!info || !info.isFile()) {
    throw new CliError("key_insecure", `Refusing to back up ${srcPath}: it is not a regular file.`)
  }
  const destPath = join(tempDir, `snap-${index}-${crypto.randomUUID()}.sqlite`)
  const db = new Database(srcPath, { readonly: false, strict: false })
  try {
    db.run("PRAGMA busy_timeout = 5000")
    db.run(`VACUUM INTO ${sqlStringLiteral(destPath)}`)
  } finally {
    db.close()
  }
  try {
    chmodSync(destPath, 0o600)
    if (!checkSqliteIntegrity(destPath)) {
      throw new CliError("failed", `SQLite integrity check failed for snapshot of ${srcPath}.`)
    }
    return readRegularBytes(destPath, { requirePrivate: true, maxBytes: MAX_LOCAL_BACKUP_BYTES })
  } finally {
    rmSync(destPath, { force: true })
  }
}

function discoverVaultEntries(dataDir: string): { relPath: string; absPath: string; kind: "sqlite" | "file" }[] {
  const found: { relPath: string; absPath: string; kind: "sqlite" | "file" }[] = []
  const dirDb = join(dataDir, "directory.sqlite")
  if (existsSync(dirDb)) {
    found.push({ relPath: "directory.sqlite", absPath: dirDb, kind: "sqlite" })
  }
  const objectsDir = join(dataDir, "objects")
  const objectsStat = lstatSync(objectsDir, { throwIfNoEntry: false })
  if (objectsStat && !objectsStat.isSymbolicLink() && objectsStat.isDirectory()) {
    for (const namespace of ["WorkspaceVault", "PlatformVault"] as const) {
      const nsDir = join(objectsDir, namespace)
      const nsStat = lstatSync(nsDir, { throwIfNoEntry: false })
      if (!nsStat || nsStat.isSymbolicLink() || !nsStat.isDirectory()) continue
      for (const name of readdirSync(nsDir).sort()) {
        if (!name.endsWith(".sqlite") && !name.endsWith(".name") && !name.endsWith(".alarm")) continue
        const relPath = `objects/${namespace}/${name}`
        assertSafeEntryPath(relPath)
        found.push({
          relPath,
          absPath: join(nsDir, name),
          kind: name.endsWith(".sqlite") ? "sqlite" : "file",
        })
      }
    }
  }
  const r2Dir = join(dataDir, "r2")
  const r2Stat = lstatSync(r2Dir, { throwIfNoEntry: false })
  if (r2Stat && !r2Stat.isSymbolicLink() && r2Stat.isDirectory()) {
    const visitR2 = (dir: string, prefix: string): void => {
      for (const name of readdirSync(dir).sort()) {
        const full = join(dir, name)
        const st = lstatSync(full, { throwIfNoEntry: false })
        if (!st || st.isSymbolicLink()) continue
        const relPath = `${prefix}/${name}`
        if (st.isDirectory()) {
          visitR2(full, relPath)
        } else if (st.isFile()) {
          assertSafeEntryPath(relPath)
          found.push({ relPath, absPath: full, kind: "file" })
        }
      }
    }
    visitR2(r2Dir, "r2")
  }
  return found
}

async function resolveRootKeyBytes(dataDir: string, options: BackupKeyOptions, targetVersion?: number): Promise<{ raw: Uint8Array<ArrayBuffer>; version: number }> {
  const custodyHost: CustodyHost = {
    ...(options.custody ?? { platform: process.platform, env: process.env, helper: null }),
    ...(options.kekFile !== undefined && options.custody?.kekFile === undefined ? { kekFile: options.kekFile } : {}),
    ...(options.strictCustody !== undefined ? { strict: options.strictCustody } : {}),
  }
  const hasDir = existsSync(join(dataDir, "directory.sqlite"))
  const loaded = await loadSecrets(dataDir, custodyHost, storedData(dataDir, hasDir))
  const map = JSON.parse(loaded.secrets.ROOT_KEYS) as Record<string, string>
  const versions = Object.keys(map).map(Number).filter((v) => Number.isInteger(v) && v >= 1).sort((a, b) => a - b)
  const version = targetVersion ?? versions.at(-1)
  if (version === undefined || typeof map[String(version)] !== "string") {
    throw new CliError("failed", `Vault root key version ${targetVersion ?? "latest"} is not available in ${dataDir}.`)
  }
  const decoded = fromB64url(map[String(version)]!)
  if (decoded.byteLength !== 32) {
    decoded.fill(0)
    throw new CliError("failed", `Vault root key version ${version} is malformed.`)
  }
  return { raw: decoded, version }
}

async function deriveEncryptKey(
  dataDir: string,
  options: BackupKeyOptions,
  salt: Uint8Array<ArrayBuffer>,
): Promise<{ cryptoKey: CryptoKey; kdf: BackupHeader["kdf"]; rootVersion?: number; scrypt?: { N: number; r: number; p: number } }> {
  let derived: Uint8Array<ArrayBuffer> | null = null
  let keySource: Uint8Array<ArrayBuffer> | null = null
  try {
    if (options.passphrase !== undefined) {
      if (options.passphrase.length === 0) throw new CliError("failed", "Backup passphrase cannot be empty.")
      const buf = scryptSync(options.passphrase, salt, 32, { ...SCRYPT_PARAMS, maxmem: 64 * 1024 * 1024 })
      derived = new Uint8Array(32)
      derived.set(buf)
      buf.fill(0)
      const cryptoKey = await crypto.subtle.importKey("raw", derived, { name: "AES-GCM" }, false, ["encrypt"])
      return { cryptoKey, kdf: "scrypt", scrypt: { ...SCRYPT_PARAMS } }
    }
    if (options.key !== undefined || options.keyFile !== undefined) {
      const raw = options.key !== undefined
        ? decodeKeyBytes(options.key, "options.key")
        : (() => {
            const fileBytes = readRegularBytes(options.keyFile!, { requirePrivate: true, maxBytes: 4096 })
            try {
              return decodeKeyBytes(fileBytes, options.keyFile!)
            } finally {
              fileBytes.fill(0)
            }
          })()
      keySource = raw
      const hkdf = hkdfSync("sha256", keySource, salt, HKDF_INFO, 32)
      derived = new Uint8Array(hkdf)
      const cryptoKey = await crypto.subtle.importKey("raw", derived, { name: "AES-GCM" }, false, ["encrypt"])
      return { cryptoKey, kdf: "hkdf-key" }
    }
    const { raw, version } = await resolveRootKeyBytes(dataDir, options)
    keySource = raw
    const hkdf = hkdfSync("sha256", keySource, salt, HKDF_INFO, 32)
    derived = new Uint8Array(hkdf)
    const cryptoKey = await crypto.subtle.importKey("raw", derived, { name: "AES-GCM" }, false, ["encrypt"])
    return { cryptoKey, kdf: "hkdf-root", rootVersion: version }
  } finally {
    derived?.fill(0)
    keySource?.fill(0)
  }
}

async function deriveDecryptKey(
  header: BackupHeader,
  options: VerifyLocalBackupOptions,
): Promise<CryptoKey> {
  const salt = fromB64url(header.salt)
  let derived: Uint8Array<ArrayBuffer> | null = null
  let keySource: Uint8Array<ArrayBuffer> | null = null
  try {
    if (header.kdf === "scrypt") {
      if (options.passphrase === undefined || options.passphrase.length === 0) {
        throw new CliError("failed", "This backup is encrypted with a passphrase; pass passphrase to open it.")
      }
      const params = header.scrypt ?? SCRYPT_PARAMS
      if (!Number.isInteger(params.N) || params.N < 16_384 || params.N > 1_048_576 || params.r < 1 || params.r > 32 || params.p < 1 || params.p > 16) {
        throw new CliError("failed", "Backup scrypt parameters are outside safe bounds.")
      }
      const buf = scryptSync(options.passphrase, salt, 32, { N: params.N, r: params.r, p: params.p, maxmem: 128 * 1024 * 1024 })
      derived = new Uint8Array(32)
      derived.set(buf)
      buf.fill(0)
      return await crypto.subtle.importKey("raw", derived, { name: "AES-GCM" }, false, ["decrypt"])
    }
    if (header.kdf === "hkdf-key") {
      if (options.key === undefined && options.keyFile === undefined) {
        throw new CliError("failed", "This backup is encrypted with a backup key; provide key or keyFile.")
      }
      keySource = options.key !== undefined
        ? decodeKeyBytes(options.key, "options.key")
        : (() => {
            const fileBytes = readRegularBytes(options.keyFile!, { requirePrivate: true, maxBytes: 4096 })
            try {
              return decodeKeyBytes(fileBytes, options.keyFile!)
            } finally {
              fileBytes.fill(0)
            }
          })()
      const hkdf = hkdfSync("sha256", keySource, salt, HKDF_INFO, 32)
      derived = new Uint8Array(hkdf)
      return await crypto.subtle.importKey("raw", derived, { name: "AES-GCM" }, false, ["decrypt"])
    }
    if (!options.dataDir) {
      throw new CliError("failed", "This backup is encrypted with the vault root key; pass dataDir to load custody keys.")
    }
    const { raw } = await resolveRootKeyBytes(resolve(options.dataDir), options, header.rootVersion)
    keySource = raw
    const hkdf = hkdfSync("sha256", keySource, salt, HKDF_INFO, 32)
    derived = new Uint8Array(hkdf)
    return await crypto.subtle.importKey("raw", derived, { name: "AES-GCM" }, false, ["decrypt"])
  } finally {
    salt.fill(0)
    derived?.fill(0)
    keySource?.fill(0)
  }
}

function parseHeader(bytes: Uint8Array<ArrayBuffer>): { header: BackupHeader; aad: Uint8Array<ArrayBuffer>; ciphertext: Uint8Array<ArrayBuffer> } {
  const newline = bytes.subarray(0, 1024).indexOf(0x0a)
  if (newline <= 0) {
    throw new CliError("failed", "That file is not a valid Mehen local vault backup.")
  }
  const aad = bytes.slice(0, newline)
  let parsed: unknown
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(aad))
  } catch {
    throw new CliError("failed", "Backup header is not valid JSON.")
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new CliError("failed", "Backup header has an unexpected shape.")
  }
  const h = parsed as Record<string, unknown>
  if (
    h.format !== LOCAL_BACKUP_FORMAT ||
    typeof h.createdAt !== "string" ||
    (h.kdf !== "scrypt" && h.kdf !== "hkdf-key" && h.kdf !== "hkdf-root") ||
    typeof h.salt !== "string" ||
    typeof h.iv !== "string"
  ) {
    throw new CliError("failed", "Backup header is missing required fields.")
  }
  return {
    header: h as BackupHeader,
    aad,
    ciphertext: bytes.slice(newline + 1),
  }
}

function parsePayload(raw: Uint8Array): BackupPayload {
  let parsed: unknown
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(raw))
  } catch {
    throw new CliError("failed", "Decrypted backup payload is not valid JSON.")
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new CliError("failed", "Decrypted backup payload has an unexpected shape.")
  }
  const p = parsed as Record<string, unknown>
  if (p.format !== LOCAL_BACKUP_PAYLOAD_FORMAT || typeof p.createdAt !== "string" || !Array.isArray(p.entries)) {
    throw new CliError("failed", "Decrypted backup payload is missing required fields.")
  }
  const seen = new Set<string>()
  const entries: BackupPayloadEntry[] = []
  for (const item of p.entries) {
    if (typeof item !== "object" || item === null || Array.isArray(item)) {
      throw new CliError("failed", "Backup entry is malformed.")
    }
    const e = item as Record<string, unknown>
    if (
      typeof e.path !== "string" ||
      (e.kind !== "sqlite" && e.kind !== "file") ||
      typeof e.sha256 !== "string" ||
      typeof e.data !== "string"
    ) {
      throw new CliError("failed", "Backup entry is missing required fields.")
    }
    assertSafeEntryPath(e.path)
    if (seen.has(e.path)) throw new CliError("failed", `Backup contains duplicate entry ${e.path}.`)
    seen.add(e.path)
    entries.push({ path: e.path, kind: e.kind, sha256: e.sha256, data: e.data })
  }
  return { format: LOCAL_BACKUP_PAYLOAD_FORMAT, createdAt: p.createdAt, entries }
}

const AGE_HEADER_PREFIX = new TextEncoder().encode("age-encryption.org/v1")

function isAgeArchive(bytes: Uint8Array): boolean {
  if (bytes.byteLength < AGE_HEADER_PREFIX.byteLength) return false
  for (let i = 0; i < AGE_HEADER_PREFIX.byteLength; i++) {
    if (bytes[i] !== AGE_HEADER_PREFIX[i]) return false
  }
  return true
}

async function openAndVerifyBackup(
  backupPath: string,
  options: VerifyLocalBackupOptions,
): Promise<{ header: BackupHeader; entries: { path: string; kind: "sqlite" | "file"; sha256: string; bytes: Uint8Array<ArrayBuffer>; integrityOk: boolean }[] }> {
  const rawArchive = readRegularBytes(resolve(backupPath), { maxBytes: MAX_LOCAL_BACKUP_BYTES })
  let header: BackupHeader
  let compressed: Uint8Array | null = null
  let decompressed: Buffer | null = null
  let iv: Uint8Array<ArrayBuffer> | null = null
  let salt: Uint8Array<ArrayBuffer> | null = null
  try {
    if (isAgeArchive(rawArchive)) {
      if (!options.ageDecrypt) {
        throw new CliError("usage", `Backup ${backupPath} is age-encrypted; pass --identity <path> to decrypt it.`)
      }
      try {
        compressed = await options.ageDecrypt(rawArchive)
      } catch (error) {
        if (error instanceof CliError) throw error
        throw new CliError("failed", "Backup authentication failed: wrong age identity or corrupted archive.")
      }
      header = { format: LOCAL_BACKUP_FORMAT, createdAt: "", kdf: "age", salt: "", iv: "" }
    } else {
      const parsedHeader = parseHeader(rawArchive)
      header = parsedHeader.header
      salt = fromB64url(header.salt)
      if (salt.byteLength !== 16) throw new CliError("failed", "Backup salt length must be exactly 16 bytes.")
      iv = fromB64url(header.iv)
      if (iv.byteLength !== 12) throw new CliError("failed", "Backup IV length must be exactly 12 bytes.")
      if (parsedHeader.ciphertext.byteLength < 16) {
        throw new CliError("failed", "Backup AES-GCM authentication tag must be exactly 16 bytes.")
      }
      const key = await deriveDecryptKey(header, options)
      let plainBuffer: ArrayBuffer
      try {
        plainBuffer = await crypto.subtle.decrypt(
          { name: "AES-GCM", iv, additionalData: parsedHeader.aad, tagLength: 128 },
          key,
          parsedHeader.ciphertext,
        )
      } catch {
        throw new CliError("failed", "Backup authentication failed: wrong key/passphrase or corrupted archive.")
      }
      compressed = new Uint8Array(plainBuffer)
    }
    try {
      decompressed = gunzipSync(compressed, { maxOutputLength: MAX_DECOMPRESSED_BYTES })
    } catch {
      throw new CliError("failed", "Backup decompression failed or exceeded maximum size.")
    }
    const payload = parsePayload(decompressed)
    if (header.kdf === "age") {
      header = { ...header, createdAt: payload.createdAt }
    }
    // Always verify inside a private 0700 directory under os.tmpdir(), never
    // inside dirname(backupPath) (which may be read-only media or cloud-synced).
    const tempDir = makePrivateTempDir(tmpdir(), ".mehen-backup-verify-")
    try {
      const verifiedEntries: { path: string; kind: "sqlite" | "file"; sha256: string; bytes: Uint8Array<ArrayBuffer>; integrityOk: boolean }[] = []
      for (let i = 0; i < payload.entries.length; i++) {
        const entry = payload.entries[i]!
        const buf = Buffer.from(entry.data, "base64")
        const bytes = new Uint8Array(buf.byteLength)
        bytes.set(buf)
        buf.fill(0)
        const digest = sha256Hex(bytes)
        if (digest !== entry.sha256) {
          throw new CliError("failed", `Backup entry ${entry.path} failed SHA-256 verification.`)
        }
        let integrityOk = true
        if (entry.kind === "sqlite") {
          const checkPath = join(tempDir, `check-${i}.sqlite`)
          writeAtomicPrivate(checkPath, bytes, true)
          integrityOk = checkSqliteIntegrity(checkPath)
          rmSync(checkPath, { force: true })
          if (!integrityOk) {
            throw new CliError("failed", `SQLite PRAGMA integrity_check failed for ${entry.path}.`)
          }
        }
        verifiedEntries.push({ path: entry.path, kind: entry.kind, sha256: entry.sha256, bytes, integrityOk })
      }
      return { header, entries: verifiedEntries }
    } finally {
      rmSync(tempDir, { recursive: true, force: true })
    }
  } finally {
    salt?.fill(0)
    iv?.fill(0)
    compressed?.fill(0)
    decompressed?.fill(0)
  }
}

function ensureSafeRestoreSubdirs(targetDir: string, relEntryPath: string): void {
  const parts = relEntryPath.split("/")
  // Check every intermediate directory component under targetDir for symlinks
  // (using lstatSync so dangling symlinks fail closed with key_insecure).
  let current = targetDir
  for (let i = 0; i < parts.length - 1; i++) {
    current = join(current, parts[i]!)
    const info = lstatSync(current, { throwIfNoEntry: false })
    if (info) {
      if (info.isSymbolicLink() || !info.isDirectory()) {
        throw new CliError("key_insecure", `Refusing to restore through ${current}: it is a symlink or not a directory.`)
      }
      chmodSync(current, 0o700)
    } else {
      mkdirSync(current, { mode: 0o700 })
      chmodSync(current, 0o700)
    }
  }
  const destPath = join(targetDir, relEntryPath)
  const destInfo = lstatSync(destPath, { throwIfNoEntry: false })
  if (destInfo && (destInfo.isSymbolicLink() || !destInfo.isFile())) {
    throw new CliError("key_insecure", `Refusing to overwrite ${destPath}: it is not a regular file.`)
  }
}

export async function createLocalBackup(options: CreateLocalBackupOptions): Promise<CreateLocalBackupResult> {
  const prevUmask = process.umask(0o077)
  try {
    const dataDir = resolve(options.dataDir)
    const outPath = resolve(options.outPath)
    ensureSafeDirectory(dataDir, refuseDir)
    mkdirSync(dirname(outPath), { recursive: true, mode: 0o700 })

    const discovered = discoverVaultEntries(dataDir)
    if (discovered.length === 0) {
      throw new CliError("not_found", `No SQLite vault databases were found in ${dataDir}.`)
    }

    const tempDir = makePrivateTempDir(dataDir, ".mehen-backup-snap-")
    let compressed: Buffer | null = null
    try {
      const entries: BackupPayloadEntry[] = []
      let sqliteCount = 0
      let fileCount = 0
      for (let i = 0; i < discovered.length; i++) {
        const item = discovered[i]!
        const bytes = item.kind === "sqlite"
          ? vacuumSqliteSnapshot(item.absPath, tempDir, i)
          : readRegularBytes(item.absPath, { requirePrivate: true, maxBytes: 1024 * 1024 })
        entries.push({
          path: item.relPath,
          kind: item.kind,
          sha256: sha256Hex(bytes),
          data: Buffer.from(bytes).toString("base64"),
        })
        if (item.kind === "sqlite") sqliteCount++
        else fileCount++
      }

      const createdAt = new Date().toISOString()
      const payload: BackupPayload = { format: LOCAL_BACKUP_PAYLOAD_FORMAT, createdAt, entries }
      const jsonBytes = new TextEncoder().encode(JSON.stringify(payload))
      compressed = gzipSync(jsonBytes, { level: 6 })
      const compressedBytes = new Uint8Array(compressed.byteLength)
      compressedBytes.set(compressed)
      const databases = entries.filter((e) => e.kind === "sqlite").map((e) => e.path)

      if (options.ageEncrypt) {
        let archive: Uint8Array
        try {
          archive = await options.ageEncrypt(compressedBytes)
        } finally {
          compressedBytes.fill(0)
        }
        writeAtomicPrivate(outPath, archive, options.overwrite === true)
        return {
          format: LOCAL_BACKUP_FORMAT,
          outPath,
          createdAt,
          kdf: "age",
          databases,
          sqliteCount,
          fileCount,
          bytes: archive.byteLength,
          sha256: sha256Hex(archive),
        }
      }

      const salt = crypto.getRandomValues(new Uint8Array(16))
      const iv = crypto.getRandomValues(new Uint8Array(12))
      const { cryptoKey, kdf, rootVersion, scrypt } = await deriveEncryptKey(dataDir, options, salt)
      const header: BackupHeader = {
        format: LOCAL_BACKUP_FORMAT,
        createdAt,
        kdf,
        salt: b64url(salt),
        iv: b64url(iv),
        ...(rootVersion !== undefined ? { rootVersion } : {}),
        ...(scrypt !== undefined ? { scrypt } : {}),
      }
      const headerBytes = new TextEncoder().encode(JSON.stringify(header))
      let ciphertext: Uint8Array
      try {
        ciphertext = new Uint8Array(
          await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: headerBytes, tagLength: 128 }, cryptoKey, compressedBytes),
        )
      } finally {
        compressedBytes.fill(0)
      }

      const archive = new Uint8Array(headerBytes.byteLength + 1 + ciphertext.byteLength)
      archive.set(headerBytes, 0)
      archive[headerBytes.byteLength] = 0x0a
      archive.set(ciphertext, headerBytes.byteLength + 1)

      writeAtomicPrivate(outPath, archive, options.overwrite === true)
      return {
        format: LOCAL_BACKUP_FORMAT,
        outPath,
        createdAt,
        kdf,
        ...(rootVersion !== undefined ? { rootVersion } : {}),
        databases,
        sqliteCount,
        fileCount,
        bytes: archive.byteLength,
        sha256: sha256Hex(archive),
      }
    } finally {
      compressed?.fill(0)
      rmSync(tempDir, { recursive: true, force: true })
    }
  } finally {
    process.umask(prevUmask)
  }
}

export async function verifyLocalBackup(backupPath: string, options: VerifyLocalBackupOptions = {}): Promise<VerifyLocalBackupResult> {
  const prevUmask = process.umask(0o077)
  try {
    const { header, entries } = await openAndVerifyBackup(backupPath, options)
    const summary: LocalBackupEntryInfo[] = entries.map((e) => ({
      path: e.path,
      kind: e.kind,
      bytes: e.bytes.byteLength,
      sha256: e.sha256,
      integrityOk: e.integrityOk,
    }))
    return {
      ok: true,
      format: header.format,
      createdAt: header.createdAt,
      kdf: header.kdf,
      ...(header.rootVersion !== undefined ? { rootVersion: header.rootVersion } : {}),
      sqliteCount: summary.filter((e) => e.kind === "sqlite").length,
      fileCount: summary.filter((e) => e.kind === "file").length,
      totalBytes: summary.reduce((sum, e) => sum + e.bytes, 0),
      entries: summary,
    }
  } finally {
    process.umask(prevUmask)
  }
}

export async function restoreLocalBackup(backupPath: string, options: RestoreLocalBackupOptions): Promise<RestoreLocalBackupResult> {
  const prevUmask = process.umask(0o077)
  try {
    const targetDir = resolve(options.targetDir)
    const verifyOptions: VerifyLocalBackupOptions = {
      ...(options.passphrase !== undefined ? { passphrase: options.passphrase } : {}),
      ...(options.key !== undefined ? { key: options.key } : {}),
      ...(options.keyFile !== undefined ? { keyFile: options.keyFile } : {}),
      ...(options.custody !== undefined ? { custody: options.custody } : {}),
      ...(options.strictCustody !== undefined ? { strictCustody: options.strictCustody } : {}),
      ...(options.kekFile !== undefined ? { kekFile: options.kekFile } : {}),
      ...(options.ageDecrypt !== undefined ? { ageDecrypt: options.ageDecrypt } : {}),
      dataDir: options.sourceDataDir ?? targetDir,
    }
    const { header, entries } = await openAndVerifyBackup(backupPath, verifyOptions)
    const summary: LocalBackupEntryInfo[] = entries.map((e) => ({
      path: e.path,
      kind: e.kind,
      bytes: e.bytes.byteLength,
      sha256: e.sha256,
      integrityOk: e.integrityOk,
    }))
    const sqliteCount = summary.filter((e) => e.kind === "sqlite").length
    const fileCount = summary.filter((e) => e.kind === "file").length

    if (options.verifyOnly === true) {
      return {
        restored: false,
        verifyOnly: true,
        targetDir,
        createdAt: header.createdAt,
        sqliteCount,
        fileCount,
        entries: summary,
      }
    }

    ensureSafeDirectory(targetDir, refuseDir)
    const release = acquireDataLock(targetDir)
    try {
      const existing = discoverVaultEntries(targetDir)
      if (existing.length > 0 && options.force !== true) {
        throw new CliError("conflict", `Refusing to overwrite existing vault data in ${targetDir} without force.`, {
          say: "Pass --force (or restore to a fresh directory) once you have verified the backup.",
        })
      }

      // 1. Validate every destination subdir/file (rejecting symlinks) before staging.
      for (const entry of entries) {
        ensureSafeRestoreSubdirs(targetDir, entry.path)
      }

      // 2. Stage all files into a private directory on the same filesystem and
      //    verify every SQLite database BEFORE modifying any live file.
      const stageDir = makePrivateTempDir(targetDir, ".mehen-restore-stage-")
      const prevDir = makePrivateTempDir(targetDir, ".mehen-restore-prev-")
      const staged: { entry: (typeof entries)[number]; stagePath: string; destPath: string }[] = []
      type SwapRecord = { destPath: string; prevPath: string | null; sidecars: { orig: string; prev: string }[]; replaced: boolean }
      const swapped: SwapRecord[] = []
      const syncedDirs = new Set<string>()
      try {
        for (let i = 0; i < entries.length; i++) {
          const entry = entries[i]!
          const stagePath = join(stageDir, `entry-${i}${entry.kind === "sqlite" ? ".sqlite" : ".dat"}`)
          writeAtomicPrivate(stagePath, entry.bytes, true)
          if (entry.kind === "sqlite" && !checkSqliteIntegrity(stagePath)) {
            throw new CliError("failed", `Staged database ${entry.path} failed integrity check before swap.`)
          }
          staged.push({ entry, stagePath, destPath: join(targetDir, entry.path) })
        }

        // 3. Atomic swap with full rollback on any error (pushing each SwapRecord
        //    before the first renameSync so mid-iteration failures never strand live files).
        try {
          for (let i = 0; i < staged.length; i++) {
            const { entry, stagePath, destPath } = staged[i]!
            const record: SwapRecord = { destPath, prevPath: null, sidecars: [], replaced: false }
            swapped.push(record)
            const destInfo = lstatSync(destPath, { throwIfNoEntry: false })
            if (destInfo) {
              if (destInfo.isSymbolicLink() || !destInfo.isFile()) {
                throw new CliError("key_insecure", `Refusing to overwrite ${destPath}: it is a symlink or not a regular file.`)
              }
              record.prevPath = join(prevDir, `prev-${i}`)
              renameSync(destPath, record.prevPath)
            }
            if (entry.kind === "sqlite") {
              for (const suffix of ["-wal", "-shm"] as const) {
                const origSidecar = `${destPath}${suffix}`
                const scInfo = lstatSync(origSidecar, { throwIfNoEntry: false })
                if (scInfo) {
                  if (scInfo.isSymbolicLink() || !scInfo.isFile()) {
                    throw new CliError("key_insecure", `Refusing SQLite sidecar ${origSidecar}: it is a symlink or not a regular file.`)
                  }
                  const prevSidecar = join(prevDir, `prev-${i}${suffix}`)
                  renameSync(origSidecar, prevSidecar)
                  record.sidecars.push({ orig: origSidecar, prev: prevSidecar })
                }
              }
            }
            renameSync(stagePath, destPath)
            record.replaced = true
            syncedDirs.add(dirname(destPath))
          }
        } catch (swapError) {
          for (let i = swapped.length - 1; i >= 0; i--) {
            const item = swapped[i]!
            try {
              if (item.replaced) rmSync(item.destPath, { force: true })
              if (item.prevPath !== null && existsSync(item.prevPath)) {
                renameSync(item.prevPath, item.destPath)
              }
              for (const sc of item.sidecars) {
                if (existsSync(sc.prev)) renameSync(sc.prev, sc.orig)
              }
            } catch {
              // Best-effort rollback of remaining files.
            }
          }
          throw swapError
        }

        for (const { entry, destPath } of staged) {
          if (entry.kind === "sqlite") {
            enforcePrivateSqliteFiles(destPath)
          }
        }
        for (const dir of syncedDirs) {
          DISK.syncDir(dir)
        }
      } finally {
        rmSync(stageDir, { recursive: true, force: true })
        rmSync(prevDir, { recursive: true, force: true })
      }

      return {
        restored: true,
        verifyOnly: false,
        targetDir,
        createdAt: header.createdAt,
        sqliteCount,
        fileCount,
        entries: summary,
      }
    } finally {
      release()
    }
  } finally {
    process.umask(prevUmask)
  }
}
