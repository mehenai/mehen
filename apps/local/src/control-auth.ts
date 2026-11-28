// Authenticated control endpoints for the local vault (/local/v1/state and
// /local/v1/start). Proof of access to the 0600 data directory is required so
// untrusted same-machine processes or sandboxed agents with loopback network
// access cannot steal the bootstrap code or inspect local vault metadata.

import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto"
import { join } from "node:path"
import { readPrivateFile } from "./custody.ts"
import { DISK, replaceDurably } from "./durable.ts"

export const LOCAL_AUTH_HEADER = "X-Mehen-Local-Token"
export const LOCAL_TOKEN_FILE = "local-control.token"
export const BOOTSTRAP_FILE = "bootstrap"
export const HANDOFF_TTL_SECONDS = 300

const TOKEN_SHAPE = /^[A-Za-z0-9_-]{32,128}$/
const BOOTSTRAP_SHAPE = /^[A-Za-z0-9_-]{32}$/
const NONCE_SHAPE = /^[A-Za-z0-9_-]{16,64}$/
const MAC_SHAPE = /^[A-Za-z0-9_-]{43}$/
const EXP_SHAPE = /^\d{1,12}$/
const HANDOFF_DOMAIN = "mehen-local-start"
const MAX_CLOCK_FUTURE_SLACK_SECONDS = 60
const MAX_USED_NONCES = 4096

export function constantTimeEqual(a: string, b: string): boolean {
  const ha = createHash("sha256").update(a).digest()
  const hb = createHash("sha256").update(b).digest()
  return timingSafeEqual(ha, hb) && a.length === b.length
}

export function readLocalControlToken(dataDir: string): string | null {
  const raw = readPrivateFile(join(dataDir, LOCAL_TOKEN_FILE))
  if (raw === null) return null
  const token = raw.trim()
  return TOKEN_SHAPE.test(token) ? token : null
}

export function ensureLocalControlToken(dataDir: string): string {
  const existing = readLocalControlToken(dataDir)
  if (existing !== null) return existing
  const token = randomBytes(32).toString("base64url")
  replaceDurably(DISK, join(dataDir, LOCAL_TOKEN_FILE), `${token}\n`)
  return token
}

function handoffMac(bootstrapCode: string, exp: number, nonce: string): string {
  return createHmac("sha256", bootstrapCode).update(`${HANDOFF_DOMAIN}:${exp}:${nonce}`).digest("base64url")
}

// Mints a short-lived, single-use handoff token for GET /local/v1/start?t=...
// bound via HMAC-SHA256 to the 0600 <dataDir>/bootstrap file.
export function mintBootstrapHandoff(dataDir: string, now = Date.now()): string | null {
  const raw = readPrivateFile(join(dataDir, BOOTSTRAP_FILE))
  if (raw === null) return null
  const bootstrapCode = raw.trim()
  if (!BOOTSTRAP_SHAPE.test(bootstrapCode)) return null
  const exp = Math.floor(now / 1000) + HANDOFF_TTL_SECONDS
  const nonce = randomBytes(16).toString("base64url")
  const mac = handoffMac(bootstrapCode, exp, nonce)
  return `${exp}.${nonce}.${mac}`
}

// Verifies a single-use bootstrap handoff token against bootstrapCode in
// constant time and consumes its nonce in usedNonces. Rejects exp <= nowSec
// and retains consumed nonces through (exp + 1) * 1000 so there is zero
// sub-second replay window at the expiry boundary.
export function verifyBootstrapHandoff(
  token: string,
  bootstrapCode: string,
  usedNonces: Map<string, number>,
  now = Date.now(),
): boolean {
  if (!token || !BOOTSTRAP_SHAPE.test(bootstrapCode)) return false
  const parts = token.split(".")
  if (parts.length !== 3) return false
  const [expRaw, nonce, mac] = parts as [string, string, string]
  if (!EXP_SHAPE.test(expRaw) || !NONCE_SHAPE.test(nonce) || !MAC_SHAPE.test(mac)) return false
  const exp = Number(expRaw)
  const nowSec = Math.floor(now / 1000)
  if (!Number.isSafeInteger(exp) || exp <= nowSec || exp > nowSec + HANDOFF_TTL_SECONDS + MAX_CLOCK_FUTURE_SLACK_SECONDS) return false
  const expected = handoffMac(bootstrapCode, exp, nonce)
  if (!constantTimeEqual(mac, expected)) return false
  for (const [seen, expiresMs] of usedNonces) {
    if (expiresMs <= now) usedNonces.delete(seen)
  }
  if (usedNonces.has(nonce)) return false
  if (usedNonces.size >= MAX_USED_NONCES) {
    const oldest = usedNonces.keys().next().value
    if (oldest !== undefined) usedNonces.delete(oldest)
  }
  usedNonces.set(nonce, (exp + 1) * 1000)
  return true
}
