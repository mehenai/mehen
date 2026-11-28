// Where the local vault keeps its root key map and seal key, which decrypt
// everything it holds. Best first:
//
//   kek-file        explicit MEHEN_SERVE_KEK_FILE / --kek-file: AES-256-GCM
//                   envelope in keys.sealed.json wrapped with a 0400/0600
//                   32-byte external KEK file (for Docker Secrets / headless)
//   secure-enclave  a Mac with the mehen-se helper: the keys sealed to a
//                   Secure Enclave key-agreement key (keys.sealed.json, and
//                   the enclave's wrapped key blob in se-root.key)
//   keychain        a Mac without a reachable Secure Enclave (Intel/VM/CI):
//                   the keys stored in the login Keychain via mehen-se
//                   (keychain-store/load/delete, marker in keys.keychain)
//   keyring         Linux with secret-tool and a session bus: one item in the
//                   Secret Service, found by the vault's own id (service
//                   mehen-local, vault-id <id>), which keys.keyring in the
//                   data directory records, so the directory can move
//   file            keys.json, 0600
//
// The keys are opened once at start and held in memory. A keys.json from an
// earlier start is moved into the better custody, checked by reading it
// back, then removed. New keys are made only for a vault that is new: one
// with no enclave key, no keychain/keyring item and no data. Anything else
// without its keys refuses to start, since new keys could never open what is there.

import { accessSync, closeSync, constants, existsSync, fstatSync, lstatSync, openSync, readdirSync, readFileSync, statSync } from "node:fs"
import { userInfo } from "node:os"
import { join } from "node:path"
import { CliError } from "../../cli/src/errors.ts"
import { DISK, type Disk, removeDurably, replaceDurably } from "./durable.ts"

export type Custody = "secure-enclave" | "keychain" | "keyring" | "kek-file" | "file"
export type VaultSecrets = { ROOT_KEYS: string; SEAL_PRIVATE_JWK: string }

// What the choice depends on, given rather than read so a test can stand
// in for a platform: the helper is the path `mehen serve` resolved, or null.
// disk is how key files are written durably (a test records the order).
// secretTool overrides system lookup for tests; strict refuses plaintext fallback.
export type CustodyHost = {
  platform: NodeJS.Platform
  env: Record<string, string | undefined>
  helper: string | null
  disk?: Disk
  secretTool?: string | null
  strict?: boolean
  kekFile?: string | null
  preferKeychain?: boolean
}

export const KEYS_FILE = "keys.json"
export const SEALED_FILE = "keys.sealed.json"
export const ENCLAVE_KEY_FILE = "se-root.key"
export const KEYCHAIN_MARKER = "keys.keychain"
export const KEYCHAIN_SERVICE = "mehen-local"
export const KEYRING_MARKER = "keys.keyring"
export const KEYRING_SERVICE = "mehen-local"

const TOOL_TIMEOUT_MS = 15_000

// read answers null when the custody holds no keys for this vault.
type Custodian = {
  custody: Exclude<Custody, "file">
  read(): Promise<string | null>
  write(text: string): Promise<void>
  discard(): Promise<void>
  // An item made for a vault at this path with no file here saying so
  // (the keyring's), or null.
  found(): Promise<string | null>
}

// What keys.keyring holds: the id the vault's keyring item is found by.
type KeyringMarker = { service: typeof KEYRING_SERVICE; vaultId: string }

const VAULT_ID = /^[A-Za-z0-9_-]{16,64}$/

export function writePrivate(path: string, text: string): void {
  replaceDurably(DISK, path, text)
}

function b64url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url")
}

async function freshSecrets(): Promise<VaultSecrets> {
  const root = crypto.getRandomValues(new Uint8Array(32))
  try {
    const pair = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"])) as CryptoKeyPair
    const jwk = await crypto.subtle.exportKey("jwk", pair.privateKey)
    return { ROOT_KEYS: JSON.stringify({ "1": b64url(root) }), SEAL_PRIVATE_JWK: JSON.stringify({ kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, d: jwk.d }) }
  } finally {
    root.fill(0)
  }
}

function parseSecrets(text: string, where: string): VaultSecrets {
  let value: unknown
  try {
    value = JSON.parse(text)
  } catch {
    value = null
  }
  if (typeof value === "object" && value !== null) {
    const { ROOT_KEYS, SEAL_PRIVATE_JWK } = value as Record<string, unknown>
    if (typeof ROOT_KEYS === "string" && typeof SEAL_PRIVATE_JWK === "string") return { ROOT_KEYS, SEAL_PRIVATE_JWK }
  }
  throw new CliError("failed", `The vault's keys in ${where} are not in the expected shape, so the vault will not start.`, {
    say: "Restore the data directory from a backup; do not delete the keys, since nothing else can open the vault.",
  })
}

function same(a: VaultSecrets, b: VaultSecrets): boolean {
  return a.ROOT_KEYS === b.ROOT_KEYS && a.SEAL_PRIVATE_JWK === b.SEAL_PRIVATE_JWK
}

class ToolError extends Error {
  constructor(
    message: string,
    readonly exitCode: number | null,
    readonly stderr: string,
  ) {
    super(message)
  }
}

// Runs a helper or secret-tool with the secret on stdin, never in its
// arguments, and returns its stdout. A failure carries the first line of
// its stderr, which never holds the secret.
async function runTool(command: string, args: string[], stdin: string | null, env: Record<string, string | undefined>): Promise<string> {
  const input = stdin === null ? null : new TextEncoder().encode(stdin)
  try {
    const proc = Bun.spawn([command, ...args], {
      stdin: input === null ? "ignore" : input,
      stdout: "pipe",
      stderr: "pipe",
      env: Object.fromEntries(Object.entries(env).filter((entry): entry is [string, string] => entry[1] !== undefined)),
      timeout: TOOL_TIMEOUT_MS,
    })
    const [stdout, stderr] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text()])
    await proc.exited
    if (proc.signalCode || proc.exitCode !== 0) {
      const detail = stderr.trim().split("\n")[0] || (proc.signalCode ? `killed by ${proc.signalCode}` : `exit ${proc.exitCode}`)
      throw new ToolError(`${command.split("/").at(-1)} ${args[0]}: ${detail}`, proc.signalCode ? null : proc.exitCode, stderr)
    }
    return stdout
  } finally {
    input?.fill(0)
  }
}

export function assertPrivateFile(path: string): void {
  const info = lstatSync(path, { throwIfNoEntry: false })
  if (!info) return
  if (!info.isFile() || info.uid !== userInfo().uid || (info.mode & 0o077) !== 0) {
    throw new CliError("key_insecure", `Refusing to use ${path}: it is not a private file of this user.`, { say: `Check who changed ${path}; it should be a plain file with mode 0600.` })
  }
}

// Atomically opens a private file with O_NOFOLLOW | O_NONBLOCK (so symlinks
// fail immediately and FIFOs never block the event loop), verifies owner and
// 0600/0400 permissions on the opened descriptor via fstatSync, and reads from
// that exact descriptor (eliminating check-then-read TOCTOU). Returns null on ENOENT.
export function readPrivateFile(path: string): string | null {
  const flags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0)
  let fd: number
  try {
    fd = openSync(path, flags)
  } catch (error) {
    const code = (error as { code?: string }).code
    if (code === "ENOENT") return null
    if (code === "ELOOP" || code === "ENXIO") {
      throw new CliError("key_insecure", `Refusing to use ${path}: it is not a private file of this user.`, { say: `Check who changed ${path}; it should be a plain file with mode 0600.` })
    }
    throw error
  }
  try {
    const info = fstatSync(fd)
    if (!info.isFile() || info.uid !== userInfo().uid || (info.mode & 0o077) !== 0) {
      throw new CliError("key_insecure", `Refusing to use ${path}: it is not a private file of this user.`, { say: `Check who changed ${path}; it should be a plain file with mode 0600.` })
    }
    return readFileSync(fd, "utf8")
  } finally {
    closeSync(fd)
  }
}

const KEK_ENVELOPE_AAD = new TextEncoder().encode("mehen/local-custody/kek-file/v1")

type KekEnvelope = { v: 1; custody: "kek-file"; alg: "A256GCM"; iv: string; ct: string }

function decodeKekBytes(raw: Buffer, kekFilePath: string): Uint8Array<ArrayBuffer> {
  if (raw.byteLength === 32) {
    const out = new Uint8Array(32)
    out.set(raw)
    return out
  }
  const text = raw.toString("utf8").trim()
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
    const normalized = text.replaceAll("-", "+").replaceAll("_", "/")
    const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4)
    const buf = Buffer.from(padded, "base64")
    try {
      if (buf.byteLength === 32) {
        const out = new Uint8Array(32)
        out.set(buf)
        return out
      }
    } finally {
      buf.fill(0)
    }
  }
  throw new CliError("failed", `KEK file ${kekFilePath} must hold exactly 32 random bytes (raw, 64 hex characters, or base64/base64url).`, {
    say: `Generate a 32-byte KEK file with \`openssl rand 32 > ${kekFilePath} && chmod 0400 ${kekFilePath}\`.`,
  })
}

async function importKekFile(kekFilePath: string): Promise<CryptoKey> {
  const flags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0)
  let fd: number
  try {
    fd = openSync(kekFilePath, flags)
  } catch (error) {
    const code = (error as { code?: string }).code
    if (code === "ENOENT") {
      throw new CliError("not_available", `KEK file ${kekFilePath} does not exist.`, {
        say: `Mount or create the 0400/0600 32-byte KEK file at ${kekFilePath}, then start the vault again.`,
      })
    }
    if (code === "ELOOP" || code === "ENXIO") {
      throw new CliError("key_insecure", `Refusing to use ${kekFilePath}: it is not a private file of this user.`, {
        say: `Check who changed ${kekFilePath}; it must be a plain file with mode 0600 or 0400.`,
      })
    }
    throw error
  }
  let raw: Buffer | null = null
  let kek: Uint8Array<ArrayBuffer> | null = null
  try {
    const info = fstatSync(fd)
    if (!info.isFile() || info.uid !== userInfo().uid || (info.mode & 0o077) !== 0) {
      throw new CliError("key_insecure", `Refusing to use ${kekFilePath}: it is not a private file of this user.`, {
        say: `Check who changed ${kekFilePath}; it must be a plain file with mode 0600 or 0400.`,
      })
    }
    if (info.size > 4096) {
      throw new CliError("failed", `KEK file ${kekFilePath} is unexpectedly large (${info.size} bytes).`, {
        say: `Provide a 32-byte KEK file at ${kekFilePath}.`,
      })
    }
    raw = readFileSync(fd)
    kek = decodeKekBytes(raw, kekFilePath)
    return await crypto.subtle.importKey("raw", kek, { name: "AES-GCM" }, false, ["encrypt", "decrypt"])
  } finally {
    closeSync(fd)
    raw?.fill(0)
    kek?.fill(0)
  }
}

function parseKekEnvelope(raw: string): KekEnvelope | null {
  let value: unknown
  try {
    value = JSON.parse(raw)
  } catch {
    return null
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null
  const env = value as Record<string, unknown>
  if (env.v !== 1 || env.custody !== "kek-file" || env.alg !== "A256GCM" || typeof env.iv !== "string" || typeof env.ct !== "string") return null
  return env as KekEnvelope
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

function kekFileCustodian(dataDir: string, kekFilePath: string, disk: Disk): Custodian {
  const sealed = join(dataDir, SEALED_FILE)
  return {
    custody: "kek-file",
    async read() {
      const content = readPrivateFile(sealed)
      if (content === null) throw new Error(`missing ${sealed}`)
      const envelope = parseKekEnvelope(content)
      if (!envelope) throw new Error(`${sealed} is not a valid kek-file envelope`)
      const iv = fromB64url(envelope.iv)
      if (iv.byteLength !== 12) throw new Error(`${sealed} has an invalid IV length`)
      const ct = fromB64url(envelope.ct)
      const key = await importKekFile(kekFilePath)
      let plain: Uint8Array | null = null
      try {
        const decrypted = await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: KEK_ENVELOPE_AAD }, key, ct)
        plain = new Uint8Array(decrypted)
        return new TextDecoder("utf-8", { fatal: true }).decode(plain)
      } catch (error) {
        if (error instanceof CliError) throw error
        throw new Error("keys.sealed.json does not open with this KEK file")
      } finally {
        plain?.fill(0)
      }
    },
    async write(text) {
      const key = await importKekFile(kekFilePath)
      const iv = crypto.getRandomValues(new Uint8Array(12))
      const plain = new TextEncoder().encode(text)
      try {
        const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: KEK_ENVELOPE_AAD }, key, plain)
        const envelope: KekEnvelope = {
          v: 1,
          custody: "kek-file",
          alg: "A256GCM",
          iv: b64url(iv),
          ct: b64url(new Uint8Array(encrypted)),
        }
        replaceDurably(disk, sealed, `${JSON.stringify(envelope)}\n`)
      } finally {
        plain.fill(0)
      }
    },
    async discard() {
      removeDurably(disk, sealed)
    },
    async found() {
      return null
    },
  }
}

function enclaveCustodian(dataDir: string, helper: string, env: Record<string, string | undefined>, disk: Disk): Custodian {
  const sealed = join(dataDir, SEALED_FILE)
  const blob = join(dataDir, ENCLAVE_KEY_FILE)
  return {
    custody: "secure-enclave",
    async read() {
      assertPrivateFile(blob)
      const content = readPrivateFile(sealed)
      if (content === null) throw new Error(`missing ${sealed}`)
      return runTool(helper, ["unwrap", "--key", blob], content, env)
    },
    // mehen-se syncs a new blob and its directory before it prints the
    // envelope; the envelope then lands by temporary file and rename.
    async write(text) {
      assertPrivateFile(blob)
      const envelope = await runTool(helper, ["wrap", "--key", blob, "--create-if-missing"], text, env)
      assertPrivateFile(blob)
      replaceDurably(disk, sealed, envelope)
    },
    async discard() {
      removeDurably(disk, sealed)
    },
    async found() {
      return null
    },
  }
}

function keychainCustodian(dataDir: string, helper: string, env: Record<string, string | undefined>, disk: Disk, vaultId: string): Custodian {
  const marker = join(dataDir, KEYCHAIN_MARKER)
  const itemArgs = ["--service", KEYCHAIN_SERVICE, "--account", vaultId]
  return {
    custody: "keychain",
    async read() {
      try {
        const text = await runTool(helper, ["keychain-load", ...itemArgs], null, env)
        return text.trim() === "" ? null : text
      } catch (error) {
        if (error instanceof ToolError && error.exitCode === 1 && (error.stderr.trim() === "" || /not found|errsecitemnotfound/i.test(error.stderr))) {
          return null
        }
        throw error
      }
    },
    async write(text) {
      replaceDurably(disk, marker, `${JSON.stringify({ service: KEYCHAIN_SERVICE, vaultId } satisfies KeyringMarker)}\n`)
      await runTool(helper, ["keychain-store", ...itemArgs], text, env)
    },
    async discard() {
      removeDurably(disk, marker)
      await runTool(helper, ["keychain-delete", ...itemArgs], null, env).catch(() => undefined)
    },
    async found() {
      return null
    },
  }
}

function readKeychainMarker(dataDir: string): KeyringMarker {
  const path = join(dataDir, KEYCHAIN_MARKER)
  const raw = readPrivateFile(path)
  let value: unknown
  try {
    value = raw === null ? null : JSON.parse(raw)
  } catch {
    value = null
  }
  const { service, vaultId } = (typeof value === "object" && value !== null ? value : {}) as Record<string, unknown>
  if (service === KEYCHAIN_SERVICE && typeof vaultId === "string" && VAULT_ID.test(vaultId)) return { service, vaultId }
  throw new CliError("failed", `${path} does not name this vault's Keychain item, so the vault will not start.`, {
    say: `Restore ${KEYCHAIN_MARKER} from a backup of the data directory so the vault can locate its macOS Keychain item.`,
  })
}

// The item is stored with the vault's id and the path it was made at; it is
// read by the id alone, so a moved data directory still finds it, and the
// path is how a start with keys.keyring missing learns there is one. The
// marker is written before the item, so an item's id is always on disk.
function keyringCustodian(dataDir: string, tool: string, env: Record<string, string | undefined>, disk: Disk, vaultId: string): Custodian {
  const byId = ["service", KEYRING_SERVICE, "vault-id", vaultId]
  const byPath = ["service", KEYRING_SERVICE, "vault", dataDir]
  const marker = join(dataDir, KEYRING_MARKER)
  const lookup = async (attributes: string[]): Promise<string | null> => {
    try {
      const text = await runTool(tool, ["lookup", ...attributes], null, env)
      return text.trim() === "" ? null : text
    } catch (error) {
      // secret-tool lookup exits 1 with nothing on stderr when there is no item.
      if (error instanceof ToolError && error.exitCode === 1 && error.stderr.trim() === "") return null
      throw error
    }
  }
  return {
    custody: "keyring",
    read: () => lookup(byId),
    async write(text) {
      replaceDurably(disk, marker, `${JSON.stringify({ service: KEYRING_SERVICE, vaultId } satisfies KeyringMarker)}\n`)
      await runTool(tool, ["store", `--label=Mehen local vault (${dataDir})`, ...byId, "vault", dataDir], text, env)
    },
    async discard() {
      removeDurably(disk, marker)
      await runTool(tool, ["clear", ...byId], null, env).catch(() => undefined)
    },
    found: () => lookup(byPath),
  }
}

function readMarker(dataDir: string): KeyringMarker {
  const path = join(dataDir, KEYRING_MARKER)
  const raw = readPrivateFile(path)
  let value: unknown
  try {
    value = raw === null ? null : JSON.parse(raw)
  } catch {
    value = null
  }
  const { service, vaultId } = (typeof value === "object" && value !== null ? value : {}) as Record<string, unknown>
  if (service === KEYRING_SERVICE && typeof vaultId === "string" && VAULT_ID.test(vaultId)) return { service, vaultId }
  throw new CliError("failed", `${path} does not name this vault's keyring item, so the vault will not start.`, {
    say: `Restore ${KEYRING_MARKER} from a backup of the data directory; \`secret-tool search service ${KEYRING_SERVICE}\` lists the vault ids the keyring holds.`,
  })
}

async function helperWorks(helper: string, env: Record<string, string | undefined>): Promise<boolean> {
  try {
    await runTool(helper, ["available"], null, env)
    return true
  } catch {
    return false
  }
}

const TRUSTED_SECRET_TOOL_DIRS = ["/usr/bin", "/bin", "/usr/local/bin"] as const

// Resolves secret-tool strictly from trusted root-owned system directories so
// an untrusted PATH entry can never intercept plaintext vault keys on stdin.
function findTrustedSecretTool(): string | null {
  for (const dir of TRUSTED_SECRET_TOOL_DIRS) {
    let dirInfo
    try {
      dirInfo = statSync(dir)
    } catch {
      continue
    }
    if (!dirInfo.isDirectory() || dirInfo.uid !== 0 || (dirInfo.mode & 0o022) !== 0) continue
    const candidate = join(dir, "secret-tool")
    let info
    try {
      info = statSync(candidate)
    } catch {
      continue
    }
    if (!info.isFile() || info.uid !== 0 || (info.mode & 0o022) !== 0) continue
    try {
      accessSync(candidate, constants.X_OK)
      return candidate
    } catch {
      continue
    }
  }
  return null
}

function configuredKekFile(host: CustodyHost): string | null {
  const raw = host.kekFile !== undefined ? host.kekFile : host.env.MEHEN_SERVE_KEK_FILE
  if (typeof raw !== "string") return null
  const trimmed = raw.trim()
  return trimmed ? trimmed : null
}

// The best custody this host offers, or null for keys.json.
async function chooseCustodian(
  dataDir: string,
  host: CustodyHost,
  disk: Disk,
  vaultId: string | null,
  held: Exclude<Custody, "file"> | null = null,
): Promise<Custodian | null> {
  const kekFile = configuredKekFile(host)
  if (kekFile !== null) return kekFileCustodian(dataDir, kekFile, disk)
  if (host.platform === "darwin" && host.helper !== null) {
    if (held === "keychain") {
      return keychainCustodian(dataDir, host.helper, host.env, disk, vaultId ?? b64url(crypto.getRandomValues(new Uint8Array(18))))
    }
    const wantsKeychain = host.preferKeychain === true || host.env.MEHEN_CUSTODY === "keychain" || host.env.MEHEN_SERVE_CUSTODY === "keychain"
    if (held !== "secure-enclave" && wantsKeychain) {
      return keychainCustodian(dataDir, host.helper, host.env, disk, vaultId ?? b64url(crypto.getRandomValues(new Uint8Array(18))))
    }
    if (await helperWorks(host.helper, host.env)) {
      return enclaveCustodian(dataDir, host.helper, host.env, disk)
    }
    if (held !== "secure-enclave") {
      return keychainCustodian(dataDir, host.helper, host.env, disk, vaultId ?? b64url(crypto.getRandomValues(new Uint8Array(18))))
    }
  }
  if (host.platform === "linux" && host.env.DBUS_SESSION_BUS_ADDRESS) {
    const tool = host.secretTool !== undefined ? host.secretTool : findTrustedSecretTool()
    if (tool) return keyringCustodian(dataDir, tool, host.env, disk, vaultId ?? b64url(crypto.getRandomValues(new Uint8Array(18))))
  }
  return null
}

// Which custody already holds this vault's keys, by the files that say so.
function heldBy(dataDir: string): Exclude<Custody, "file"> | null {
  const sealedPath = join(dataDir, SEALED_FILE)
  const keychainPath = join(dataDir, KEYCHAIN_MARKER)
  const markerPath = join(dataDir, KEYRING_MARKER)
  const keysPath = join(dataDir, KEYS_FILE)
  assertPrivateFile(sealedPath)
  assertPrivateFile(keychainPath)
  assertPrivateFile(markerPath)
  assertPrivateFile(keysPath)
  const sealed = existsSync(sealedPath)
  const keychain = existsSync(keychainPath)
  const keyring = existsSync(markerPath)
  const count = (sealed ? 1 : 0) + (keychain ? 1 : 0) + (keyring ? 1 : 0)
  if (count > 1) {
    throw new CliError("failed", `The vault in ${dataDir} has multiple custody markers (${SEALED_FILE}, ${KEYCHAIN_MARKER}, ${KEYRING_MARKER}), so it will not guess which.`, {
      say: `Remove whichever custody marker file is stale, then start the vault again.`,
    })
  }
  if (sealed) {
    const raw = readPrivateFile(sealedPath)
    if (raw !== null && parseKekEnvelope(raw) !== null) return "kek-file"
    return "secure-enclave"
  }
  if (keychain) return "keychain"
  return keyring ? "keyring" : null
}

// What in the data directory shows the vault has held something, whatever
// its keys: an account in the directory database, or a stored object. The
// host makes directory.sqlite and the object folders before the keys are
// read, so only their contents count.
export function storedData(dataDir: string, hasAccount: boolean): string[] {
  const found: string[] = []
  if (hasAccount) found.push("an account in directory.sqlite")
  const objects = join(dataDir, "objects")
  if (existsSync(objects)) {
    for (const kind of readdirSync(objects).sort()) {
      const dir = join(objects, kind)
      if (lstatSync(dir).isDirectory() && readdirSync(dir).some((name) => name.endsWith(".sqlite"))) found.push(`stored objects in objects/${kind}`)
    }
  }
  return found
}

const CUSTODY_WORDS: Record<Exclude<Custody, "file">, string> = {
  "secure-enclave": "sealed by this Mac's Secure Enclave",
  keychain: "in this Mac's login Keychain",
  keyring: "in the login keyring",
  "kek-file": "wrapped by a KEK file",
}

function unreachable(held: Exclude<Custody, "file">, dataDir: string, detail: string): CliError {
  const say =
    held === "secure-enclave"
      ? "Start it with a mehen that carries the mehen-se helper (a released build, or MEHEN_SE_PATH in a development build), on the Mac that sealed the keys, outside any sandbox that blocks the Secure Enclave."
      : held === "keychain"
        ? "Start it with the mehen-se helper on the Mac whose login Keychain holds the vault item, with the login Keychain unlocked."
        : held === "kek-file"
          ? "Provide the 0400/0600 32-byte KEK file that wrapped keys.sealed.json via --kek-file or MEHEN_SERVE_KEK_FILE."
          : "Start it in a session with the login keyring unlocked and DBUS_SESSION_BUS_ADDRESS set, with secret-tool (libsecret) installed."
  return new CliError("not_available", `The vault's keys are ${CUSTODY_WORDS[held]} (${dataDir}), and ${detail}, so the vault will not start. It never makes new keys in their place.`, { say })
}

function markerLine(): string {
  return JSON.stringify({ service: KEYRING_SERVICE, vaultId: "<vault-id>" })
}

const FIND_ID = `\`secret-tool search service ${KEYRING_SERVICE}\` shows each item's attribute.vault-id`

function orphanedKeyring(dataDir: string): CliError {
  return new CliError("failed", `The login keyring holds keys made for a vault in ${dataDir}, but ${KEYRING_MARKER} is missing, so the vault will not make new keys beside them.`, {
    say: `Restore ${KEYRING_MARKER} from a backup, or recreate it: a file of mode 0600 in ${dataDir} holding ${markerLine()} with the item's id (${FIND_ID}). If that item belongs to a vault that has moved away, and this one is new, remove it from here with \`secret-tool clear service ${KEYRING_SERVICE} vault ${dataDir}\` only once you are sure.`,
  })
}

function notNew(dataDir: string, reasons: string[]): CliError {
  return new CliError("failed", `The vault in ${dataDir} has no keys to open it with, but it is not new (${reasons.join("; ")}), so it will not make new keys: they could never open what is already there.`, {
    say: `Restore the missing key file from a backup of ${dataDir}: ${SEALED_FILE} (with ${ENCLAVE_KEY_FILE}, on the Mac that made it), ${KEYRING_MARKER} (${markerLine()}, when the keys are in the login keyring; ${FIND_ID}) or ${KEYS_FILE}. Remove ${ENCLAVE_KEY_FILE} only if this vault never held anything.`,
  })
}

async function keep(custodian: Custodian, secrets: VaultSecrets): Promise<boolean> {
  let reason: string
  try {
    await custodian.write(JSON.stringify(secrets))
    const back = await custodian.read()
    if (back !== null && same(parseSecrets(back, CUSTODY_WORDS[custodian.custody]), secrets)) return true
    reason = "the keys read back were not the keys written"
  } catch (error) {
    if (error instanceof CliError && error.code === "key_insecure") throw error
    reason = error instanceof Error ? error.message : String(error)
  }
  await custodian.discard().catch(() => undefined)
  console.error(JSON.stringify({ at: "local.custody", custody: custodian.custody, fallback: "file", reason }))
  return false
}

function strictRefusal(dataDir: string, detail: string): CliError {
  return new CliError("not_available", `Strict custody is enabled for ${dataDir}, and ${detail}; refusing to fall back to plaintext ${KEYS_FILE}.`, {
    say: "Run with a reachable Secure Enclave or Keychain (macOS), an unlocked login keyring with system secret-tool (Linux), or a 0400/0600 32-byte KEK file (MEHEN_SERVE_KEK_FILE), or start without --custody=strict.",
  })
}

function readKeysFile(keysPath: string): VaultSecrets {
  const raw = readPrivateFile(keysPath)
  if (raw === null) throw new Error(`missing ${keysPath}`)
  return parseSecrets(raw, keysPath)
}

// data is what storedData found: the vault's own evidence that it is not new.
export async function loadSecrets(dataDir: string, host: CustodyHost, data: string[] = []): Promise<{ secrets: VaultSecrets; custody: Custody }> {
  const disk = host.disk ?? DISK
  const strict = host.strict === true
  const keysPath = join(dataDir, KEYS_FILE)
  const held = heldBy(dataDir)
  const markerVaultId = held === "keyring" ? readMarker(dataDir).vaultId : held === "keychain" ? readKeychainMarker(dataDir).vaultId : null
  let custodian = await chooseCustodian(dataDir, host, disk, markerVaultId, held)

  if (held !== null) {
    if (custodian?.custody !== held) {
      const detail =
        held === "secure-enclave"
          ? "the helper is missing or cannot reach the enclave here"
          : held === "keychain"
            ? "the mehen-se helper is missing or Keychain cannot be reached here"
            : held === "kek-file"
              ? "MEHEN_SERVE_KEK_FILE is not set"
              : "the keyring cannot be reached here"
      throw unreachable(held, dataDir, detail)
    }
    let text: string | null
    try {
      text = await custodian.read()
    } catch (error) {
      if (error instanceof CliError && error.code === "key_insecure") throw error
      throw unreachable(held, dataDir, `they could not be opened (${error instanceof Error ? error.message : String(error)})`)
    }
    if (text === null) {
      // Marker is written before the item: a move that stopped between the two
      // still has keys.json, and carries on from it.
      if (!existsSync(keysPath)) {
        const missingDetail = held === "keychain" ? `the Keychain has no item with the id ${KEYCHAIN_MARKER} names` : "the keyring has no item with the id keys.keyring names"
        throw unreachable(held, dataDir, missingDetail)
      }
      const existing = readKeysFile(keysPath)
      if (!(await keep(custodian, existing))) {
        if (strict) throw strictRefusal(dataDir, "the keys could not be stored in hardware/keyring custody")
        return { secrets: existing, custody: "file" }
      }
      removeDurably(disk, keysPath)
      return { secrets: existing, custody: held }
    }
    const secrets = parseSecrets(text, CUSTODY_WORDS[held])
    // A start that stopped between moving the keys and removing keys.json.
    if (existsSync(keysPath)) {
      if (!same(readKeysFile(keysPath), secrets)) {
        throw new CliError("failed", `The vault in ${dataDir} has keys ${CUSTODY_WORDS[held]} and different keys in ${KEYS_FILE}, so it will not guess which are its own.`, {
          say: `Move ${keysPath} aside if the vault starts and opens with it gone; keep it until then.`,
        })
      }
      removeDurably(disk, keysPath)
    }
    return { secrets, custody: held }
  }

  const existing = existsSync(keysPath) ? readKeysFile(keysPath) : null

  // An item made at this path with no marker: keys.keyring was removed, or
  // belongs to a vault moved away from here. Nothing is stored beside it; a
  // keyring that cannot say whether it holds one is not used at all.
  let found: string | null = null
  if (custodian) {
    try {
      found = await custodian.found()
    } catch (error) {
      const reason = error instanceof Error ? error.message : String(error)
      if (strict) throw strictRefusal(dataDir, `the ${custodian.custody} check failed (${reason})`)
      console.error(JSON.stringify({ at: "local.custody", custody: custodian.custody, fallback: "file", reason }))
      custodian = null
    }
  }
  if (found !== null) throw orphanedKeyring(dataDir)

  if (existing === null) {
    const reasons = [...(existsSync(join(dataDir, ENCLAVE_KEY_FILE)) ? [`an enclave key (${ENCLAVE_KEY_FILE}) with no ${SEALED_FILE} beside it`] : []), ...data]
    if (reasons.length > 0) throw notNew(dataDir, reasons)
  }

  if (strict && !custodian) throw strictRefusal(dataDir, "neither Secure Enclave, a trusted login keyring, nor a KEK file is available")

  const secrets = existing ?? (await freshSecrets())
  if (custodian && (await keep(custodian, secrets))) {
    if (existing) removeDurably(disk, keysPath)
    return { secrets, custody: custodian.custody }
  }
  if (strict) throw strictRefusal(dataDir, "storing the keys in protected custody failed")
  if (!existing) replaceDurably(disk, keysPath, JSON.stringify(secrets))
  return { secrets, custody: "file" }
}

// Durably writes updated VaultSecrets back into the vault's active custody
// and verifies round-trip readback before returning (used by key rotation).
export async function saveSecrets(dataDir: string, host: CustodyHost, custody: Custody, secrets: VaultSecrets): Promise<void> {
  const disk = host.disk ?? DISK
  if (custody === "file") {
    const keysPath = join(dataDir, KEYS_FILE)
    replaceDurably(disk, keysPath, JSON.stringify(secrets))
    const back = readKeysFile(keysPath)
    if (!same(back, secrets)) throw new CliError("failed", `Could not verify rotated keys written to ${keysPath}.`, { say: "Restore the data directory from a backup and try again." })
    return
  }
  const vaultId = custody === "keyring" ? readMarker(dataDir).vaultId : custody === "keychain" ? readKeychainMarker(dataDir).vaultId : null
  const custodian = await chooseCustodian(dataDir, host, disk, vaultId, custody)
  if (!custodian || custodian.custody !== custody) {
    throw unreachable(custody, dataDir, "the active custody could not be reached to store rotated keys")
  }
  await custodian.write(JSON.stringify(secrets))
  const back = await custodian.read()
  if (back === null || !same(parseSecrets(back, CUSTODY_WORDS[custody]), secrets)) {
    throw new CliError("failed", `The rotated keys read back from ${CUSTODY_WORDS[custody]} did not match what was written.`, {
      say: "Check your custody backend and verify key storage before restarting the vault.",
    })
  }
}
