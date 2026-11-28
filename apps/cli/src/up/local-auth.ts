// Contract 1: CLI-side local vault control authentication.
// Reads the 0600 local-control.token for /local/v1/state requests and mints
// short-lived HMAC-SHA256 handoff tokens from the 0600 bootstrap file for
// /local/v1/start so unauthenticated loopback callers cannot read vault state
// or extract the bootstrap code.

import { createHmac, randomBytes } from "node:crypto"
import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync } from "node:fs"
import { join } from "node:path"

export const LOCAL_AUTH_HEADER = "X-Mehen-Local-Token"
export const LOCAL_TOKEN_FILE = "local-control.token"
export const BOOTSTRAP_FILE = "bootstrap"
const HANDOFF_TTL_SECONDS = 300
const MAX_TOKEN_BYTES = 4096

function readPrivateText(path: string): string | null {
  const uid = process.getuid?.()
  let fd: number | null = null
  try {
    const pre = lstatSync(path)
    if (pre.isSymbolicLink() || !pre.isFile()) return null
    if (uid !== undefined && pre.uid !== uid) return null
    if ((pre.mode & 0o077) !== 0) return null
    fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW)
    const opened = fstatSync(fd)
    if (!opened.isFile() || opened.dev !== pre.dev || opened.ino !== pre.ino) return null
    if (uid !== undefined && opened.uid !== uid) return null
    if ((opened.mode & 0o077) !== 0) return null
    if (opened.size === 0 || opened.size > MAX_TOKEN_BYTES) return null
    const text = readFileSync(fd, "utf8").trim()
    return text.length > 0 ? text : null
  } catch {
    return null
  } finally {
    if (fd !== null) {
      try {
        closeSync(fd)
      } catch {}
    }
  }
}

export function readLocalControlToken(dataDir: string): string | null {
  return readPrivateText(join(dataDir, LOCAL_TOKEN_FILE))
}

export function localControlHeaders(dataDir: string): Record<string, string> {
  const token = readLocalControlToken(dataDir)
  return token ? { [LOCAL_AUTH_HEADER]: token } : {}
}

export function mintBootstrapHandoff(dataDir: string, now: number = Date.now()): string | null {
  const bootstrapCode = readPrivateText(join(dataDir, BOOTSTRAP_FILE))
  if (!bootstrapCode) return null
  const exp = Math.floor(now / 1000) + HANDOFF_TTL_SECONDS
  const nonce = randomBytes(16).toString("base64url")
  const mac = createHmac("sha256", bootstrapCode).update(`mehen-local-start:${exp}:${nonce}`).digest("base64url")
  return `${exp}.${nonce}.${mac}`
}

export function localStartUrl(origin: string, dataDir: string, now: number = Date.now()): string | null {
  const handoff = mintBootstrapHandoff(dataDir, now)
  return handoff ? `${origin}/local/v1/start?t=${handoff}` : null
}
