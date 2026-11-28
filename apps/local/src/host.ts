// The vault Worker on one machine: Bun serves it, its Durable Objects and D1
// are SQLite files under the data directory, and its bindings are local
// stand-ins. The engine itself is the hosted vault's, unchanged.

import { dlopen, FFIType } from "bun:ffi"
import { createHash } from "node:crypto"
import { closeSync, constants, fchmodSync, fstatSync, fsyncSync, ftruncateSync, lstatSync, openSync, readSync, rmSync, writeSync } from "node:fs"
import { join, resolve } from "node:path"
import { MIGRATIONS } from "mehen-local:migrations"
import { ASSETS } from "mehen-local:assets"
import worker, { PlatformVault, WorkspaceVault, setUpstreamFetch } from "mehen-local:vault"
import { ensureSafeDirectory } from "../../cli/src/home.ts"
import { CliError } from "../../cli/src/errors.ts"
import { type Address, type LocalConfig, LocalConfigError, addressFor, resolveClientIp } from "./config.ts"
import {
  BOOTSTRAP_FILE,
  LOCAL_AUTH_HEADER,
  LOCAL_TOKEN_FILE,
  constantTimeEqual,
  ensureLocalControlToken,
  verifyBootstrapHandoff,
} from "./control-auth.ts"
import { loadSecrets, readPrivateFile, storedData, writePrivate } from "./custody.ts"
import { LocalD1 } from "./d1.ts"
import { LocalNamespace } from "./durable-objects.ts"
import { hardenProcess } from "./harden.ts"
import { LocalBucket } from "./r2.ts"
import { localRateLimits } from "./rate-limit.ts"
import { createSsrfSafeFetch } from "./ssrf.ts"
import type { LocalOptions, LocalState, LocalVault, StartLocalVaultOptions } from "./types.ts"

// Above the longest answer the vault holds open (a 25 s long poll).
export const IDLE_TIMEOUT_SECONDS = 60
// Slightly above MAX_RELAY_REQUEST_BYTES (14 MiB) so Bun rejects oversized
// bodies before buffering up to its 128 MiB default.
export const MAX_REQUEST_BODY_BYTES = 16 * 1024 * 1024

export type { LocalOptions, LocalState, LocalVault, StartLocalVaultOptions }
export { BOOTSTRAP_FILE, LOCAL_AUTH_HEADER, LOCAL_TOKEN_FILE }

export const INSTANCE_FILE = "instance"
export const LOCK_FILE = "serve.lock"
const BOOTSTRAP_SHAPE = /^[A-Za-z0-9_-]{32}$/
const SWEEP_MS = 15 * 60_000

const LOCK_EX = 2
const LOCK_NB = 4
const FLOCK_LIBS = process.platform === "darwin"
  ? ["/usr/lib/libSystem.B.dylib"]
  : ["libc.so.6", "libc.musl-x86_64.so.1", "libc.musl-aarch64.so.1"]

let cachedFlock: ((fd: number, operation: number) => number) | null | undefined

function flockFn(): ((fd: number, operation: number) => number) | null {
  if (cachedFlock !== undefined) return cachedFlock
  cachedFlock = null
  for (const name of FLOCK_LIBS) {
    try {
      const lib = dlopen(name, { flock: { args: [FFIType.i32, FFIType.i32], returns: FFIType.i32 } })
      cachedFlock = (fd, operation) => lib.symbols.flock(fd, operation)
      return cachedFlock
    } catch {
      continue
    }
  }
  return null
}

function b64url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url")
}

const LOCAL_SECURITY_HEADERS: Record<string, string> = {
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "cross-origin-resource-policy": "same-origin",
  "referrer-policy": "no-referrer",
  "cache-control": "no-store",
}

function withLocalSecurityHeaders(response: Response): Response {
  const out = new Response(response.body, response)
  for (const [k, v] of Object.entries(LOCAL_SECURITY_HEADERS)) {
    if (!out.headers.has(k)) out.headers.set(k, v)
  }
  return out
}

const CONTENT_TYPES: Record<string, string> = { js: "text/javascript; charset=utf-8", css: "text/css; charset=utf-8", svg: "image/svg+xml", png: "image/png", woff2: "font/woff2", txt: "text/plain; charset=utf-8" }

function etagMatches(header: string | null, etag: string): boolean {
  if (!header) return false
  const trimmed = header.trim()
  if (trimmed === "*") return true
  const bare = etag.replace(/^W\//, "")
  for (const part of trimmed.split(",")) {
    const candidate = part.trim().replace(/^W\//, "")
    if (candidate === bare) return true
  }
  return false
}

function assets() {
  const decoded = new Map<string, { bytes: Uint8Array<ArrayBuffer>; etag: string; type: string }>()
  for (const [pathname, body] of Object.entries(ASSETS)) {
    const buf = Buffer.from(body, "base64")
    const bytes = new Uint8Array(buf.byteLength)
    bytes.set(buf)
    const etag = `"${createHash("sha256").update(bytes).digest("hex").slice(0, 16)}"`
    const type = CONTENT_TYPES[pathname.split(".").pop() ?? ""] ?? "application/octet-stream"
    decoded.set(pathname, { bytes, etag, type })
  }
  return {
    async fetch(input: Request | string): Promise<Response> {
      const request = typeof input === "string" ? new Request(input) : input
      const url = new URL(request.url)
      const asset = decoded.get(url.pathname)
      if (asset === undefined) return new Response("Not found", { status: 404 })
      const headers = { "content-type": asset.type, etag: asset.etag, "cache-control": "no-cache" }
      if (etagMatches(request.headers.get("if-none-match"), asset.etag)) {
        return new Response(null, { status: 304, headers: { etag: asset.etag, "cache-control": "no-cache" } })
      }
      return new Response(request.method === "HEAD" ? null : asset.bytes, { headers })
    },
  }
}

function refuseDataDir(path: string, why: string): CliError {
  return new CliError("key_insecure", `Refusing to keep the vault in ${path}: it ${why}, so someone else could read or replace it.`, {
    say: "Give the vault a data directory only this user can write (--data), not one below a world-writable folder such as /tmp, then start it again.",
  })
}

function readLockedPid(fd: number): number | null {
  const buf = Buffer.alloc(64)
  const n = readSync(fd, buf, 0, buf.length, 0)
  const pid = Number(buf.subarray(0, n).toString("utf8").trim())
  return Number.isInteger(pid) && pid > 0 ? pid : null
}

// One server per data directory: two would each hold a root key in memory and
// write the same files. Uses kernel flock(2) on an O_NOFOLLOW 0600 file with
// inode verification so concurrent startups can never race to unlink a live
// lockfile, and crashed processes release their lock automatically.
const HELD = new Set<string>()

export type FlockFn = (fd: number, operation: number) => number

export function acquireDataLock(dataDir: string, flockOverride?: FlockFn | null): () => void {
  const canonicalDir = resolve(dataDir)
  const path = join(canonicalDir, LOCK_FILE)
  if (HELD.has(canonicalDir)) {
    throw new CliError("conflict", `This process is already serving the vault in ${dataDir}.`, {
      say: "Use the vault that is running, or stop it first.",
    })
  }
  const flock = flockOverride !== undefined ? flockOverride : flockFn()
  if (flock === null) {
    throw new CliError("failed", `Refusing to lock ${dataDir}: OS advisory file locking (flock) could not be loaded.`, {
      say: "Run on a supported Linux or macOS environment with libc/libSystem flock available.",
    })
  }
  const openFlags = constants.O_RDWR | constants.O_CREAT | (constants.O_NOFOLLOW ?? 0)
  for (let attempt = 0; attempt < 5; attempt++) {
    let fd: number
    try {
      fd = openSync(path, openFlags, 0o600)
    } catch (error) {
      if ((error as { code?: string }).code === "ELOOP") {
        throw new CliError("key_insecure", `Refusing to use ${path}: it is a symbolic link.`, {
          say: `Remove ${path} and start the vault again.`,
        })
      }
      throw error
    }
    try {
      const fdStat = fstatSync(fd)
      if (!fdStat.isFile()) {
        closeSync(fd)
        throw new CliError("key_insecure", `Refusing to use ${path}: it is not a regular file.`, {
          say: `Remove ${path} and start the vault again.`,
        })
      }
      if (flock(fd, LOCK_EX | LOCK_NB) !== 0) {
        const pid = readLockedPid(fd)
        closeSync(fd)
        const who = pid !== null ? ` (pid ${pid})` : ""
        throw new CliError("conflict", `Another mehen serve${who} is already using the vault in ${dataDir}.`, {
          say: pid !== null
            ? `Use that vault, or stop it first (\`mehen up --remove\`, or end pid ${pid}).`
            : "Use that vault, or stop it first (`mehen up --remove`).",
        })
      }
      // Verify the path still resolves to the exact inode we locked (guards
      // against a prior clean shutdown unlinking the file right before flock).
      const pathStat = lstatSync(path, { throwIfNoEntry: false })
      if (!pathStat || pathStat.ino !== fdStat.ino || pathStat.dev !== fdStat.dev) {
        closeSync(fd)
        continue
      }
      fchmodSync(fd, 0o600)
      ftruncateSync(fd, 0)
      writeSync(fd, `${process.pid}\n`, 0)
      fsyncSync(fd)
      HELD.add(canonicalDir)
      let released = false
      return () => {
        if (released) return
        released = true
        HELD.delete(canonicalDir)
        try {
          // Unlink only while still holding the exclusive flock on this inode.
          const current = lstatSync(path, { throwIfNoEntry: false })
          if (current && current.ino === fdStat.ino && current.dev === fdStat.dev) rmSync(path, { force: true })
        } finally {
          try {
            closeSync(fd)
          } catch {
            // Already closed.
          }
        }
      }
    } catch (error) {
      try {
        closeSync(fd)
      } catch {
        // Already closed.
      }
      throw error
    }
  }
  throw new CliError("conflict", `Could not take the lock on the vault in ${dataDir}.`, {
    say: `Ensure no other mehen serve is running on ${dataDir}, then start again.`,
  })
}

let activeSsrfVaults = 0

function acquireSsrfUpstream(): () => void {
  if (activeSsrfVaults === 0) setUpstreamFetch(createSsrfSafeFetch())
  activeSsrfVaults++
  let released = false
  return () => {
    if (released) return
    released = true
    activeSsrfVaults = Math.max(0, activeSsrfVaults - 1)
    if (activeSsrfVaults === 0) setUpstreamFetch(null)
  }
}

export async function startLocalVault(config: LocalConfig, options: LocalOptions = {}): Promise<LocalVault> {
  // Enforce private file creation permissions even for programmatic callers
  // that bypass `mehen serve`, covering lockfiles and SQLite -wal/-shm files.
  process.umask(0o077)
  // Refused before anything binds a port or reads a key.
  if (config.origin === null) addressFor(config, config.port || 1)
  ensureSafeDirectory(config.dataDir, refuseDataDir)
  const release = acquireDataLock(config.dataDir)
  try {
    return await startLocked(config, release, options)
  } catch (error) {
    release()
    throw error
  }
}

async function startLocked(config: LocalConfig, release: () => void, options: LocalOptions): Promise<LocalVault> {
  const hardening = hardenProcess(process.platform, { allowAttach: options.allowDumpable === true })
  if (hardening.dumpable === "failed" && options.allowDumpable !== true) {
    throw new CliError("failed", `Refusing to start: could not harden vault process (${hardening.detail ?? "unknown error"}).`, {
      say: "Run in an environment that allows process hardening (PR_SET_DUMPABLE/PT_DENY_ATTACH and RLIMIT_CORE=0), or opt in explicitly with allowDumpable.",
    })
  }
  const { dataDir } = config
  const trustedProxies = config.trustedProxies ?? []
  const version = options.version !== undefined ? options.version : (process.env.MEHEN_VERSION ?? null)

  const db = new LocalD1(join(dataDir, "directory.sqlite"))
  const applied = db.migrate(MIGRATIONS)
  const tenants = new LocalNamespace<object, object>(dataDir, "WorkspaceVault", WorkspaceVault)
  const platforms = new LocalNamespace<object, object>(dataDir, "PlatformVault", PlatformVault)
  const backups = new LocalBucket(join(dataDir, "backups"))
  const accounts = () => db.db.query("SELECT 1 FROM accounts LIMIT 1").get() !== null
  const kekFile = options.kekFile ?? config.kekFile
  const custodyHost = {
    ...(options.custody ?? { platform: process.platform, env: process.env, helper: null }),
    ...(kekFile !== undefined && options.custody?.kekFile === undefined ? { kekFile } : {}),
    ...(options.strictCustody !== undefined ? { strict: options.strictCustody } : {}),
  }
  let loaded
  try {
    loaded = await loadSecrets(dataDir, custodyHost, storedData(dataDir, accounts()))
  } catch (error) {
    tenants.close()
    platforms.close()
    db.db.close()
    throw error
  }
  const { secrets, custody } = loaded
  let controlToken: string
  try {
    controlToken = ensureLocalControlToken(dataDir)
  } catch (error) {
    tenants.close()
    platforms.close()
    db.db.close()
    throw error
  }

  const instance = b64url(crypto.getRandomValues(new Uint8Array(18)))
  const bootstrapPath = join(dataDir, BOOTSTRAP_FILE)
  const usedHandoffs = new Map<string, number>()

  const env: Record<string, unknown> = {
    TENANT_VAULT: tenants,
    PLATFORM_VAULT: platforms,
    DB: db,
    VAULT_BACKUPS: backups,
    ASSETS: assets(),
    ...localRateLimits(),
    VAULT_ORIGIN: "",
    RP_ID: "",
    CLI_MINIMUM_VERSION: "0.3.0",
    CLI_RECOMMENDED_VERSION: "0.5.0",
    WORKSPACE_CREATION: "accounts",
    SIGNUP_MODE_MAX: "invite",
    POLICY_RULES: "on",
    APPROVAL_BATCHES: "on",
    POLICY_POSTURES: "on",
    APPROVAL_DIAL: "on",
    STEPUP_GRACE: "on",
    MANDATES: "on",
    BROWSER_FILL: "on",
    PUSH: "on",
    BOOTSTRAP_CODE: undefined,
    LOCAL_CUSTODY: custody,
    ...secrets,
  }

  // While the vault has no account, a one-time code lets the first person
  // sign up. It lives in a 0600 file for `mehen up` to mint a single-use
  // handoff token against, and goes the moment an account exists.
  const settleBootstrap = () => {
    if (accounts()) {
      env.BOOTSTRAP_CODE = undefined
      usedHandoffs.clear()
      rmSync(bootstrapPath, { force: true })
      return
    }
    if (typeof env.BOOTSTRAP_CODE === "string") return
    // A restart keeps the code a browser may already have open.
    const kept = (readPrivateFile(bootstrapPath) ?? "").trim()
    const code = BOOTSTRAP_SHAPE.test(kept) ? kept : b64url(crypto.getRandomValues(new Uint8Array(24)))
    if (code !== kept) writePrivate(bootstrapPath, code)
    env.BOOTSTRAP_CODE = code
  }
  try {
    settleBootstrap()
  } catch (error) {
    tenants.close()
    platforms.close()
    db.db.close()
    throw error
  }
  tenants.bind(env)
  platforms.bind(env)

  const releaseUpstream = options.allowPrivateUpstream === true ? () => undefined : acquireSsrfUpstream()

  const pending = new Set<Promise<unknown>>()
  const ctx = {
    waitUntil(p: Promise<unknown>) {
      pending.add(p)
      void p.catch(() => undefined).finally(() => pending.delete(p))
    },
    passThroughOnException() {},
    props: {},
  }

  let address: Address | null = null
  const state = (): LocalState => ({
    origin: address?.origin ?? "",
    instance,
    accounts: accounts(),
    custody,
    bootstrap: typeof env.BOOTSTRAP_CODE === "string",
    version,
    workspaces: db.db.query("SELECT id, slug, name FROM workspaces WHERE status = 'active' ORDER BY created_at").all() as { id: string; slug: string; name: string }[],
  })

  const closeStoresSync = () => {
    tenants.close()
    platforms.close()
    db.db.close()
  }
  const closeStoresAsync = async () => {
    await Promise.allSettled([tenants.drainAndClose(), platforms.drainAndClose()])
    db.db.close()
  }
  // Cloudflare sets cf-connecting-ip itself; here a client could send its
  // own and slip the rate limits, so it is resolved from the peer (and only
  // X-Forwarded-For when the peer matches an explicit trustedProxies entry).
  const IDENTITY_HEADERS = ["cf-connecting-ip", "cf-ipcountry", "cf-ray", "cf-visitor", "true-client-ip", "x-real-ip", "x-forwarded-for"]

  async function handle(request: Request, peer: { requestIP(r: Request): { address: string } | null }): Promise<Response> {
    const live = address
    const rawHost = (request.headers.get("host") ?? "").toLowerCase()
    // A page on another site can point a name of its own at this address
    // (DNS rebinding); only requests addressed to this vault are served.
    if (!live || !live.hosts.has(rawHost)) {
      return withLocalSecurityHeaders(new Response("Misdirected request", { status: 421 }))
    }
    const url = new URL(request.url)
    // Passkeys are made for localhost, and 127.0.0.1 / [::1] are other sites
    // to a browser, so a page asked for by address is sent to its name.
    if (
      live.loopback &&
      (rawHost.startsWith("127.0.0.1") || rawHost.startsWith("[::1]")) &&
      (request.method === "GET" || request.method === "HEAD") &&
      (request.headers.get("accept") ?? "").includes("text/html")
    ) {
      return withLocalSecurityHeaders(new Response(null, { status: 308, headers: { location: `${live.origin}${url.pathname}${url.search}` } }))
    }
    // Authenticated local control state: full metadata requires the 0600
    // local-control.token header; unauthenticated loopback callers see only a
    // minimal health marker.
    if (url.pathname === "/local/v1/state") {
      if (!live.loopback || request.method !== "GET") return withLocalSecurityHeaders(new Response("Not found", { status: 404 }))
      const presented = request.headers.get(LOCAL_AUTH_HEADER)
      if (presented !== null && constantTimeEqual(presented, controlToken)) {
        return withLocalSecurityHeaders(Response.json(state()))
      }
      return withLocalSecurityHeaders(Response.json({ ok: true, local: true }))
    }
    // Authenticated single-use bootstrap handoff: requires a valid ?t=<handoff>
    // HMAC-verified against the 0600 bootstrap code and consumes its nonce on
    // first use so unauthenticated loopback callers can never steal signup.
    if (url.pathname === "/local/v1/start") {
      if (!live.loopback || request.method !== "GET") return withLocalSecurityHeaders(new Response("Not found", { status: 404 }))
      settleBootstrap()
      const code = env.BOOTSTRAP_CODE
      const handoff = url.searchParams.get("t")
      if (typeof code !== "string" || handoff === null || !verifyBootstrapHandoff(handoff, code, usedHandoffs)) {
        return withLocalSecurityHeaders(
          Response.json({ error: "forbidden", message: "A valid single-use start token is required." }, { status: 403 }),
        )
      }
      return withLocalSecurityHeaders(
        new Response(null, { status: 302, headers: { location: `/signup#${code}` } }),
      )
    }
    // Preserve 127.0.0.1 / [::1] on loopback /v1/* device-proof calls so the
    // request URL matches the `htu` claim signed by the client.
    const preserveLoopbackHost = live.loopback && url.pathname.startsWith("/v1/") && (rawHost.startsWith("127.0.0.1") || rawHost.startsWith("[::1]"))
    const targetOrigin = preserveLoopbackHost ? `http://${rawHost}` : live.origin
    const peerIp = peer.requestIP(request)?.address ?? "local"
    const clientIp = resolveClientIp(peerIp, request.headers.get("x-forwarded-for"), trustedProxies)
    const rewritten = new Request(`${targetOrigin}${url.pathname}${url.search}`, request)
    for (const name of IDENTITY_HEADERS) rewritten.headers.delete(name)
    rewritten.headers.set("cf-connecting-ip", clientIp)
    const response = await worker.fetch(rewritten, env, ctx)
    if (url.pathname === "/api/auth/signup/verify" && response.ok) settleBootstrap()
    return response
  }

  // Bun closes a connection idle for 10 s by default, and the vault holds a
  // ?wait=1 poll for up to 25 s; the client then sees its wait cut short.
  let server: ReturnType<typeof Bun.serve>
  try {
    server = Bun.serve({ hostname: config.hostname, port: config.port, idleTimeout: IDLE_TIMEOUT_SECONDS, maxRequestBodySize: MAX_REQUEST_BODY_BYTES, fetch: handle })
  } catch (error) {
    releaseUpstream()
    closeStoresSync()
    throw error
  }

  try {
    address = addressFor(config, server.port ?? config.port)
  } catch (error) {
    await server.stop(true)
    releaseUpstream()
    closeStoresSync()
    throw error
  }
  env.VAULT_ORIGIN = address.origin
  env.RP_ID = address.rpId
  // Only now that this server owns the port: mehen up compares this token
  // with the one the vault on the port reports.
  writePrivate(join(dataDir, INSTANCE_FILE), instance)
  tenants.resumeAlarms()
  platforms.resumeAlarms()

  const sweep = setInterval(() => {
    settleBootstrap()
    backups.prune()
    void worker.scheduled({ cron: "*/15 * * * *", scheduledTime: Date.now() }, env, ctx).catch((error: unknown) => console.error(JSON.stringify({ at: "local.scheduled", error: error instanceof Error ? error.message : String(error) })))
  }, SWEEP_MS)

  return {
    origin: address.origin,
    port: server.port ?? config.port,
    address,
    hardening,
    applied,
    state,
    async stop() {
      clearInterval(sweep)
      await server.stop(true)
      await Promise.allSettled(pending)
      releaseUpstream()
      await closeStoresAsync()
      release()
    },
  }
}

export { LocalConfigError }
