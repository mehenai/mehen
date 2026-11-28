// Security regression tests for Phase 2 local-core hardening:
// - Authenticated /local/v1/start & /local/v1/state + security headers + asset ETags
// - SSRF blocking (private IPv4/IPv6, IMDS, DNS rebinding IP pinning, timeouts)
// - flock(2) stale-lock concurrency & symlink refusal
// - trustedProxies rightmost-untrusted X-Forwarded-For client IP extraction
// - Loopback Host normalization, [::1] binding, and 127.0.0.1 Mehen-Proof htu parity
// - LocalRateLimit LRU cap and LocalBucket symlink-safe pruning

import { afterEach, describe, expect, test } from "bun:test"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, utimesSync, writeFileSync } from "node:fs"
import * as http from "node:http"
import { homedir, tmpdir } from "node:os"
import { join } from "node:path"
import { brotliCompressSync, deflateSync, gzipSync } from "node:zlib"
import { setUpstreamFetch } from "mehen-local:vault"
import { createClient, deviceSigner, enrolmentStatus, generateKey, startEnrolment } from "../../../packages/client/src/index.ts"
import { addressFor, parseTrustedProxies, resolveClientIp, resolveConfig } from "../src/config.ts"
import {
  BOOTSTRAP_FILE,
  LOCAL_AUTH_HEADER,
  mintBootstrapHandoff,
  readLocalControlToken,
  verifyBootstrapHandoff,
} from "../src/control-auth.ts"
import { KEYS_FILE, readPrivateFile } from "../src/custody.ts"
import { hardenProcess } from "../src/harden.ts"
import { LOCK_FILE, acquireDataLock, startLocalVault, type LocalVault } from "../src/host.ts"
import { LocalBucket } from "../src/r2.ts"
import { LocalRateLimit } from "../src/rate-limit.ts"
import { rotateLocalRootKey } from "../src/rotate.ts"
import { DEFAULT_UPSTREAM_TIMEOUT_MS, SsrfBlockedError, createSsrfSafeFetch, isPrivateIp, pinnedHttpTransport } from "../src/ssrf.ts"
import { Person } from "./person.ts"

const FILE_ONLY = { custody: { platform: process.platform, env: {}, helper: null } }
const base = process.env.TMPDIR && process.env.TMPDIR !== "/tmp" ? tmpdir() : join(homedir(), ".cache")
const made: string[] = []
const started: LocalVault[] = []

function scratch(): string {
  const dir = mkdtempSync(join(base, "mehen-local-sec-"))
  made.push(dir)
  return dir
}

afterEach(async () => {
  for (const vault of started.splice(0)) await vault.stop()
  for (const dir of made.splice(0)) rmSync(dir, { recursive: true, force: true })
})

describe("local control auth (/local/v1/start and /local/v1/state)", () => {
  test("rejects missing, tampered, expired, and replayed bootstrap handoff tokens", async () => {
    const dataDir = join(scratch(), "vault")
    const vault = await startLocalVault({ dataDir, port: 0, hostname: "127.0.0.1", origin: null }, FILE_ONLY)
    started.push(vault)
    const bootstrapCode = (await Bun.file(join(dataDir, BOOTSTRAP_FILE)).text()).trim()

    // Missing token
    const missing = await fetch(`${vault.origin}/local/v1/start`, { redirect: "manual" })
    expect(missing.status).toBe(403)
    expect(missing.headers.get("x-content-type-options")).toBe("nosniff")
    expect(missing.headers.get("x-frame-options")).toBe("DENY")
    expect(missing.headers.get("cross-origin-resource-policy")).toBe("same-origin")
    expect(await missing.text()).not.toContain(bootstrapCode)

    // Tampered token
    const valid = mintBootstrapHandoff(dataDir)!
    const [exp, nonce, mac] = valid.split(".") as [string, string, string]
    const badMac = `${mac[0] === "A" ? "B" : "A"}${mac.slice(1)}`
    const tampered = await fetch(`${vault.origin}/local/v1/start?t=${encodeURIComponent(`${exp}.${nonce}.${badMac}`)}`, { redirect: "manual" })
    expect(tampered.status).toBe(403)

    // Expired token
    const expired = mintBootstrapHandoff(dataDir, Date.now() - 400_000)!
    const expiredRes = await fetch(`${vault.origin}/local/v1/start?t=${encodeURIComponent(expired)}`, { redirect: "manual" })
    expect(expiredRes.status).toBe(403)

    // Valid token works once and cannot be replayed
    const ok = await fetch(`${vault.origin}/local/v1/start?t=${encodeURIComponent(valid)}`, { redirect: "manual" })
    expect(ok.status).toBe(302)
    expect(ok.headers.get("location")).toBe(`/signup#${bootstrapCode}`)

    const replay = await fetch(`${vault.origin}/local/v1/start?t=${encodeURIComponent(valid)}`, { redirect: "manual" })
    expect(replay.status).toBe(403)

    // Once signup completes, even a freshly minted token (from saved code) fails
    const person = new Person(vault.origin)
    await person.signUp(bootstrapCode)
    const used = new Map<string, number>()
    expect(verifyBootstrapHandoff(valid, bootstrapCode, used)).toBe(true)
    expect(verifyBootstrapHandoff(valid, bootstrapCode, used)).toBe(false)
    const afterSignup = await fetch(`${vault.origin}/local/v1/start?t=${encodeURIComponent(valid)}`, { redirect: "manual" })
    expect(afterSignup.status).toBe(403)
  })

  test("refuses world-readable bootstrap or local-control.token files", async () => {
    const dataDir = join(scratch(), "vault")
    const vault = await startLocalVault({ dataDir, port: 0, hostname: "127.0.0.1", origin: null }, FILE_ONLY)
    await vault.stop()

    chmodSync(join(dataDir, BOOTSTRAP_FILE), 0o644)
    expect(() => mintBootstrapHandoff(dataDir)).toThrow(/not a private file/)
    await expect(startLocalVault({ dataDir, port: 0, hostname: "127.0.0.1", origin: null }, FILE_ONLY)).rejects.toThrow(/not a private file/)
    chmodSync(join(dataDir, BOOTSTRAP_FILE), 0o600)

    chmodSync(join(dataDir, "local-control.token"), 0o644)
    expect(() => readLocalControlToken(dataDir)).toThrow(/not a private file/)
    await expect(startLocalVault({ dataDir, port: 0, hostname: "127.0.0.1", origin: null }, FILE_ONLY)).rejects.toThrow(/not a private file/)
  })

  test("returns security headers on 421/308 and ETag + 304 on /assets/*", async () => {
    const dataDir = join(scratch(), "vault")
    const vault = await startLocalVault({ dataDir, port: 0, hostname: "127.0.0.1", origin: null }, FILE_ONLY)
    started.push(vault)

    const misdirected = await fetch(`${vault.origin}/healthz`, { headers: { host: "evil.example" } })
    expect(misdirected.status).toBe(421)
    expect(misdirected.headers.get("x-content-type-options")).toBe("nosniff")
    expect(misdirected.headers.get("x-frame-options")).toBe("DENY")
    expect(misdirected.headers.get("cross-origin-resource-policy")).toBe("same-origin")

    const redirected = await fetch(`http://127.0.0.1:${vault.port}/signin`, { headers: { accept: "text/html" }, redirect: "manual" })
    expect(redirected.status).toBe(308)
    expect(redirected.headers.get("x-content-type-options")).toBe("nosniff")
    expect(redirected.headers.get("cache-control")).toBe("no-store")

    const asset = await fetch(`${vault.origin}/assets/app.js`)
    expect(asset.status).toBe(200)
    const etag = asset.headers.get("etag")
    expect(etag).toMatch(/^"[0-9a-f]{16}"$/)

    const notModified = await fetch(`${vault.origin}/assets/app.js`, { headers: { "if-none-match": etag! } })
    expect(notModified.status).toBe(304)
    expect(notModified.headers.get("etag")).toBe(etag)
    expect(await notModified.text()).toBe("")
  })
})

describe("SSRF-hardened upstream fetch", () => {
  test("classifies private, loopback, IMDS, CGNAT, ULA, multicast, and IPv4-mapped IPv6 addresses", () => {
    for (const blocked of [
      "0.0.0.0",
      "0.1.2.3",
      "10.0.0.1",
      "100.64.0.1",
      "100.127.255.254",
      "127.0.0.1",
      "127.255.255.254",
      "169.254.169.254",
      "172.16.0.1",
      "172.31.255.254",
      "192.168.1.1",
      "224.0.0.1",
      "255.255.255.255",
      "::",
      "::1",
      "[::1]",
      "fc00::1",
      "fd12:3456::1",
      "fe80::1",
      "fe80::1%eth0",
      "ff02::1",
      "::ffff:127.0.0.1",
      "::ffff:169.254.169.254",
      "::ffff:7f00:1",
      "64:ff9b::169.254.169.254",
      "not-an-ip",
    ]) {
      expect(isPrivateIp(blocked), blocked).toBe(true)
    }
    for (const allowed of ["1.1.1.1", "8.8.8.8", "93.184.216.34", "172.32.0.1", "100.128.0.1", "2606:4700:4700::1111", "2001:4860:4860::8888"]) {
      expect(isPrivateIp(allowed), allowed).toBe(false)
    }
  })

  test("blocks private literals, private DNS resolutions, mixed records, and pins IP against DNS rebinding", async () => {
    let calls = 0
    const seenTargets: string[] = []
    const safeFetch = createSsrfSafeFetch({
      lookup: async (hostname) => {
        calls++
        if (hostname === "rebind.example") {
          // Simulates DNS rebinding: first query returns public IP, any second query returns IMDS.
          return calls === 1 ? [{ address: "93.184.216.34", family: 4 }] : [{ address: "169.254.169.254", family: 4 }]
        }
        if (hostname === "imds.example") return [{ address: "169.254.169.254", family: 4 }]
        if (hostname === "mixed.example") return [{ address: "93.184.216.34", family: 4 }, { address: "10.0.0.5", family: 4 }]
        if (hostname === "mapped.example") return [{ address: "::ffff:127.0.0.1", family: 6 }]
        return []
      },
      transport: async (_req, _url, target) => {
        seenTargets.push(target.address)
        return new Response("ok")
      },
    })

    for (const blockedUrl of [
      "http://127.0.0.1:7787/local/v1/state",
      "http://169.254.169.254/latest/meta-data/",
      "http://[::1]:7787/",
      "http://[::ffff:127.0.0.1]/",
      "https://localhost/secret",
      "https://foo.localhost/secret",
      "https://imds.example/latest/meta-data/",
      "https://mixed.example/api",
      "https://mapped.example/api",
      "file:///etc/passwd",
    ]) {
      await expect(safeFetch(new Request(blockedUrl))).rejects.toThrow(SsrfBlockedError)
    }
    expect(seenTargets).toEqual([])

    // Single lookup + pinned IP: transport receives validated 93.184.216.34 and never re-resolves.
    calls = 0
    const res = await safeFetch(new Request("https://rebind.example/v1/data"))
    expect(res.status).toBe(200)
    expect(calls).toBe(1)
    expect(seenTargets).toEqual(["93.184.216.34"])

    // Second request when DNS now points to IMDS is immediately blocked.
    await expect(safeFetch(new Request("https://rebind.example/v1/data"))).rejects.toThrow(SsrfBlockedError)
  })

  test("enforces timeout on hung upstreams", async () => {
    const safeFetch = createSsrfSafeFetch({
      lookup: async () => [{ address: "93.184.216.34", family: 4 }],
      timeoutMs: 40,
      transport: (_req, _url, _target, timeoutMs) =>
        new Promise((_resolve, reject) => {
          setTimeout(() => reject(new Error(`timed out after ${timeoutMs}ms`)), timeoutMs)
        }),
    })
    await expect(safeFetch(new Request("https://slow.example/v1/data"))).rejects.toThrow(/timed out/)
  })
})

describe("lockfile concurrency and symlink safety", () => {
  test("refuses symlinked serve.lock and allows strictly one winner racing on a stale lockfile", async () => {
    const dir = scratch()
    mkdirSync(join(dir, "sym"), { mode: 0o700 })
    const victim = join(dir, "victim")
    writeFileSync(victim, "keep", { mode: 0o600 })
    symlinkSync(victim, join(dir, "sym", LOCK_FILE))
    expect(() => acquireDataLock(join(dir, "sym"))).toThrow(/symbolic link/)

    const raceDir = join(dir, "race")
    mkdirSync(raceDir, { mode: 0o700 })
    // Seed a stale lockfile with a dead PID.
    writeFileSync(join(raceDir, LOCK_FILE), "999999\n", { mode: 0o600 })
    const workerCode = `
      import { acquireDataLock } from ${JSON.stringify(join(import.meta.dir, "../src/host.ts"))};
      try {
        const release = acquireDataLock(${JSON.stringify(raceDir)});
        console.log("WON:" + process.pid);
        await Bun.sleep(400);
        release();
      } catch (err) {
        console.log("LOST:" + (err instanceof Error ? err.message : String(err)));
        process.exit(1);
      }
    `
    const a = Bun.spawn([process.execPath, "-e", workerCode], { stdout: "pipe", stderr: "pipe" })
    const b = Bun.spawn([process.execPath, "-e", workerCode], { stdout: "pipe", stderr: "pipe" })
    const [outA, codeA, outB, codeB] = await Promise.all([
      new Response(a.stdout).text(),
      a.exited,
      new Response(b.stdout).text(),
      b.exited,
    ])
    const winners = [codeA, codeB].filter((c) => c === 0)
    const losers = [codeA, codeB].filter((c) => c !== 0)
    expect(winners).toHaveLength(1)
    expect(losers).toHaveLength(1)
    expect(`${outA}\n${outB}`).toContain("WON:")
    expect(`${outA}\n${outB}`).toContain("LOST:Another mehen serve")
    expect(existsSync(join(raceDir, LOCK_FILE))).toBe(false)
  })
})

describe("trustedProxies, loopback Host/htu, rate-limit LRU, and backup symlinks", () => {
  test("extracts rightmost untrusted X-Forwarded-For IP only from trusted proxies", () => {
    expect(parseTrustedProxies("loopback, 10.0.0.0/8")).toEqual(["loopback", "10.0.0.0/8"])
    expect(() => parseTrustedProxies("not-a-cidr")).toThrow(/Invalid trusted proxy/)

    // Untrusted peer cannot spoof X-Forwarded-For.
    expect(resolveClientIp("203.0.113.5", "198.51.100.1", ["loopback"])).toBe("203.0.113.5")
    // Trusted loopback proxy uses rightmost untrusted hop (ignoring attacker-prepended left hops).
    expect(resolveClientIp("127.0.0.1", "1.2.3.4, 198.51.100.7, 10.0.0.2", ["loopback", "10.0.0.0/8"])).toBe("198.51.100.7")
    expect(resolveClientIp("::ffff:127.0.0.1", "198.51.100.9", ["loopback"])).toBe("198.51.100.9")
  })

  test("trustedProxies isolates rate limits behind a reverse proxy", async () => {
    const config = resolveConfig({
      dataDir: join(scratch(), "vault"),
      port: 0,
      hostname: "127.0.0.1",
      origin: "https://vault.example.test",
      trustedProxies: "loopback",
    }, {})
    const vault = await startLocalVault(config, FILE_ONLY)
    started.push(vault)
    const headers = (ip: string) => ({
      host: "vault.example.test",
      origin: "https://vault.example.test",
      "sec-fetch-site": "same-origin",
      "content-type": "application/json",
      "x-forwarded-for": ip,
    })
    // Exhaust attacker's 20/min auth bucket from 198.51.100.10.
    let attackerLast = 0
    for (let i = 0; i < 21; i++) {
      attackerLast = (await fetch(`http://127.0.0.1:${vault.port}/api/auth/signin/options`, { method: "POST", headers: headers("198.51.100.10"), body: "{}" })).status
    }
    expect(attackerLast).toBe(429)
    // Legitimate colleague from 198.51.100.20 is NOT locked out!
    const colleague = await fetch(`http://127.0.0.1:${vault.port}/api/auth/signin/options`, { method: "POST", headers: headers("198.51.100.20"), body: "{}" })
    expect(colleague.status).not.toBe(429)
  })

  test("supports case-insensitive Host, [::1] binding, and preserves 127.0.0.1 htu on /v1/*", async () => {
    expect(addressFor({ dataDir: "/x", port: 7787, hostname: "::1", origin: null }, 7787).hosts.has("[::1]:7787")).toBe(true)

    const dataDir = join(scratch(), "vault")
    const vault = await startLocalVault({ dataDir, port: 0, hostname: "127.0.0.1", origin: null }, FILE_ONLY)
    started.push(vault)

    // Case-insensitive Host header works.
    const upper = await fetch(`http://127.0.0.1:${vault.port}/healthz`, { headers: { host: `LOCALHOST:${vault.port}` } })
    expect(upper.status).toBe(200)

    // Enrol a device via Person + @mehen/client, then call /v1/me over http://127.0.0.1:<port>
    // so the Mehen-Proof htu claim uses 127.0.0.1 instead of localhost.
    const person = new Person(vault.origin)
    await person.signUp((await Bun.file(join(dataDir, BOOTSTRAP_FILE)).text()).trim())
    const workspace = await person.createWorkspace("home", "Home")

    const key = await generateKey()
    const addr127 = `http://127.0.0.1:${vault.port}`
    const startedEnrol = await startEnrolment({
      vaultUrl: vault.origin,
      key,
      workspace: "home",
      owner: { kind: "self" },
      name: "loopback-127",
    })
    await person.acceptMachine(dataDir, workspace, startedEnrol.code, startedEnrol.enrolment, { jwk: key.jwk })
    const active = await enrolmentStatus({ vaultUrl: vault.origin, key, enrolment: startedEnrol.enrolment })
    expect(active.status).toBe("active")
    if (active.status !== "active") throw new Error("expected active enrolment")

    const client = createClient({ vaultUrl: addr127, tenant: active.tenant, signer: deviceSigner(active.device, key.privateKey) })
    const me = await client.me()
    expect(me.device).toBe(active.device)
    const localhostClient = createClient({ vaultUrl: vault.origin, tenant: active.tenant, signer: deviceSigner(active.device, key.privateKey) })

    // End-to-end SSRF check: default startLocalVault installs setUpstreamFetch(createSsrfSafeFetch()),
    // blocking outbound relay requests to a loopback listener even when bound to that host.
    let secretServerHit = false
    const internalServer = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch() {
        secretServerHit = true
        return new Response("internal-secret")
      },
    })
    try {
      const intake = await localhostClient.intake({
        kind: "api-key",
        slug: "internal-test",
        reason: "SSRF regression check",
        home: "workspace",
        binding: { hosts: ["127.0.0.1"], schemes: ["http"], ports: [internalServer.port!] },
      })
      const sealKey = await person.call<{ jwk: JsonWebKey }>("/v1/seal-key")
      const { canonicalJson, importSealPublicKey, seal, sha256B64 } = await import("@mehen/protocol")
      const submit = {
        slug: "internal-test",
        home: { kind: "workspace" as const },
        binding: { hosts: ["127.0.0.1"], schemes: ["http" as const], ports: [internalServer.port!] },
        publicFields: {},
        tags: [],
        allowReads: true,
        sealed: { key: await seal(await importSealPublicKey(sealKey.jwk), "sk_internal_1234567890", `intake/${intake.intake}/key`) },
      }
      await person.signed(
        `/api/w/home/intakes/${intake.intake}/submit`,
        submit,
        { type: "intake.submit", intake: intake.intake, digest: await sha256B64(canonicalJson(submit)) },
        "home",
      )
      await expect(
        client.relay({ item: "internal-test", method: "GET", url: `http://127.0.0.1:${internalServer.port}/secret` }),
      ).rejects.toThrow(/Could not reach/)
      expect(secretServerHit).toBe(false)
    } finally {
      await internalServer.stop(true)
    }
  })

  test("LocalRateLimit enforces hard maxEntries LRU cap and LocalBucket.prune skips symlinks", async () => {
    const limiter = new LocalRateLimit(5, 60, () => 1000, 3)
    for (const k of ["a", "b", "c", "d", "e"]) await limiter.limit({ key: k })
    expect(limiter.size).toBe(3)

    const root = scratch()
    const outside = join(root, "outside.txt")
    writeFileSync(outside, "precious", { mode: 0o600 })
    const oldTime = (Date.now() - 400 * 86_400_000) / 1000
    utimesSync(outside, oldTime, oldTime)
    const backupDir = join(root, "backups")
    const bucket = new LocalBucket(backupDir)
    symlinkSync(outside, join(backupDir, "link.bin"))
    expect(bucket.prune()).toBe(0)
    expect(existsSync(outside)).toBe(true)
  })

  test("startLocalVault with strictCustody fails closed when only file custody is available", async () => {
    const dataDir = join(scratch(), "strict")
    await expect(
      startLocalVault({ dataDir, port: 0, hostname: "127.0.0.1", origin: null }, { ...FILE_ONLY, strictCustody: true }),
    ).rejects.toThrow(/Strict custody/)
  })
})

describe("Phase 3 security hardening regressions", () => {
  test("verifyBootstrapHandoff closes the sub-second replay window at expiry", () => {
    const dataDir = scratch()
    const secret = "bootstrap_secret_code_32_chars_0"
    writeFileSync(join(dataDir, BOOTSTRAP_FILE), `${secret}\n`, { mode: 0o600 })
    const t0 = 1_700_000_000_000
    const token = mintBootstrapHandoff(dataDir, t0)!
    const exp = Number(token.split(".")[0])
    expect(exp).toBe(1_700_000_300)

    const used = new Map<string, number>()
    // Valid 1ms before expiry, then immediately rejected on replay.
    expect(verifyBootstrapHandoff(token, secret, used, exp * 1000 - 1)).toBe(true)
    expect(verifyBootstrapHandoff(token, secret, used, exp * 1000 - 1)).toBe(false)
    // Strictly rejected at the exact expiry second and during the sub-second tail.
    expect(verifyBootstrapHandoff(token, secret, used, exp * 1000)).toBe(false)
    expect(verifyBootstrapHandoff(token, secret, used, exp * 1000 + 500)).toBe(false)
    // Even an unused token is rejected at exp * 1000 and exp * 1000 + 500.
    const freshUsed = new Map<string, number>()
    expect(verifyBootstrapHandoff(token, secret, freshUsed, exp * 1000)).toBe(false)
    expect(verifyBootstrapHandoff(token, secret, freshUsed, exp * 1000 + 500)).toBe(false)
  })

  test("isPrivateIp blocks Teredo, ORCHID, benchmarking IPv6, 6to4 relay IPv4, and localhost trailing dots", async () => {
    for (const blocked of [
      "192.88.99.1",
      "2001::1",
      "2001:0:4136:e378:8000:63bf:3fff:fdd2",
      "2001:2::1",
      "2001:10::1",
      "2001:20::1",
    ]) {
      expect(isPrivateIp(blocked), blocked).toBe(true)
    }
    let lookupCalls = 0
    const safeFetch = createSsrfSafeFetch({
      lookup: async () => {
        lookupCalls++
        return [{ address: "93.184.216.34", family: 4 }]
      },
      transport: async () => new Response("ok"),
    })
    for (const url of ["http://localhost./secret", "https://sub.localhost./secret", "https://LOCALHOST../secret"]) {
      await expect(safeFetch(new Request(url))).rejects.toThrow(SsrfBlockedError)
    }
    expect(lookupCalls).toBe(0)
  })

  test("pinnedHttpTransport does not set SNI for IP-literal HTTPS URLs (RFC 6066)", async () => {
    // Plain TCP listener receives the raw TLS ClientHello bytes from an IP-literal HTTPS request.
    let sawTlsHandshake = false
    const server = Bun.listen({
      hostname: "127.0.0.1",
      port: 0,
      socket: {
        data(socket, data) {
          // 0x16 = TLS Handshake record (ClientHello).
          if (data.byteLength > 0 && data[0] === 0x16) sawTlsHandshake = true
          socket.end()
        },
      },
    })
    try {
      const url = new URL(`https://127.0.0.1:${server.port}/`)
      let caught: unknown = null
      try {
        await pinnedHttpTransport(new Request(url.toString()), url, { address: "127.0.0.1", family: 4 }, 2_000)
      } catch (err) {
        caught = err
      }
      // TLS handshake fails only because the TCP listener closed (not ERR_INVALID_ARG_VALUE on IP SNI).
      expect(caught).not.toBeNull()
      const msg = caught instanceof Error ? caught.message : String(caught)
      expect(msg).not.toMatch(/ServerName|IP address is not permitted|ERR_INVALID_ARG_VALUE/i)
      expect(sawTlsHandshake).toBe(true)
    } finally {
      server.stop(true)
    }
  })

  test("pinnedHttpTransport handles gzip/br, skips decompression on content-length: 0, and tears down on cancel/abort", async () => {
    let streamAborted = false
    const server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch(req) {
        const path = new URL(req.url).pathname
        if (path === "/empty-gzip") {
          return new Response(null, { status: 200, headers: { "content-encoding": "gzip", "content-length": "0" } })
        }
        if (path === "/gzip") {
          return new Response(gzipSync("hello-gzip-body"), { status: 200, headers: { "content-encoding": "gzip" } })
        }
        if (path === "/br") {
          return new Response(brotliCompressSync("hello-br-body"), { status: 200, headers: { "content-encoding": "br" } })
        }
        if (path === "/stream-gzip") {
          let timer: ReturnType<typeof setInterval> | null = null
          const body = new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(gzipSync("chunk-0\n"))
              timer = setInterval(() => {
                try {
                  controller.enqueue(new Uint8Array(64))
                } catch {
                  if (timer) clearInterval(timer)
                }
              }, 20)
            },
            cancel() {
              streamAborted = true
              if (timer) clearInterval(timer)
            },
          })
          return new Response(body, { status: 200, headers: { "content-encoding": "gzip" } })
        }
        if (path === "/slow-stream") {
          let timer: ReturnType<typeof setInterval> | null = null
          const body = new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(new TextEncoder().encode("first-chunk\n"))
              timer = setInterval(() => {
                try {
                  controller.enqueue(new TextEncoder().encode("tick\n"))
                } catch {
                  if (timer) clearInterval(timer)
                }
              }, 30)
            },
            cancel() {
              if (timer) clearInterval(timer)
            },
          })
          return new Response(body, { status: 200 })
        }
        return new Response("not-found", { status: 404 })
      },
    })
    try {
      const target = { address: "127.0.0.1", family: 4 as const }
      const send = (path: string, init?: RequestInit) => {
        const url = new URL(`http://127.0.0.1:${server.port}${path}`)
        return pinnedHttpTransport(new Request(url.toString(), init), url, target, 5_000)
      }

      // 1. content-encoding: gzip with content-length: 0 must NOT fail with Z_BUF_ERROR.
      const emptyGzip = await send("/empty-gzip")
      expect(emptyGzip.status).toBe(200)
      expect(await emptyGzip.text()).toBe("")

      // 2. Valid gzip and br bodies decompress to plaintext.
      expect(await (await send("/gzip")).text()).toBe("hello-gzip-body")
      expect(await (await send("/br")).text()).toBe("hello-br-body")

      // 3. Cancelling a gzip stream tears down the upstream response cleanly.
      streamAborted = false
      const gzStreamRes = await send("/stream-gzip")
      const gzReader = gzStreamRes.body!.getReader()
      const firstGz = await gzReader.read()
      expect(firstGz.done).toBe(false)
      await gzReader.cancel("done-reading")
      await Bun.sleep(60)
      expect(streamAborted).toBe(true)

      // 4. Aborting request.signal AFTER headers arrive errors the body stream cleanly.
      const ac = new AbortController()
      const slowRes = await send("/slow-stream", { signal: ac.signal })
      const slowReader = slowRes.body!.getReader()
      const firstSlow = await slowReader.read()
      expect(new TextDecoder().decode(firstSlow.value)).toBe("first-chunk\n")
      const nextRead = slowReader.read()
      ac.abort(new Error("caller-cancelled-mid-body"))
      await expect(nextRead).rejects.toThrow(/caller-cancelled-mid-body/)
    } finally {
      await server.stop(true)
    }
  })

  test("acquireDataLock fails closed when flock is unavailable", () => {
    const dir = scratch()
    expect(() => acquireDataLock(dir, null)).toThrow(/flock/)
  })

  test("hardenProcess on darwin requires explicit allowAttach opt-out (never ambient env)", () => {
    const prevEnv = process.env.MEHEN_ALLOW_ATTACH
    const prevNodeEnv = process.env.NODE_ENV
    try {
      process.env.MEHEN_ALLOW_ATTACH = "1"
      process.env.NODE_ENV = "test"
      let denyAttachCalls = 0
      const mockDarwin = {
        setCoreZero: () => 0,
        denyAttach: () => {
          denyAttachCalls++
          return 0
        },
      }
      // Without allowAttach, darwin MUST call PT_DENY_ATTACH regardless of ambient env.
      expect(hardenProcess("darwin", { darwinSyscalls: mockDarwin })).toEqual({ dumpable: "off", detail: null })
      expect(denyAttachCalls).toBe(1)

      // Explicit allowAttach skips PT_DENY_ATTACH while still enforcing RLIMIT_CORE = 0.
      expect(hardenProcess("darwin", { allowAttach: true, darwinSyscalls: mockDarwin })).toEqual({ dumpable: "off", detail: null })
      expect(denyAttachCalls).toBe(1)

      // Failed PT_DENY_ATTACH reports failed (so host.ts fails closed unless allowDumpable is set).
      expect(hardenProcess("darwin", { darwinSyscalls: { setCoreZero: () => 0, denyAttach: () => -1 } })).toEqual({
        dumpable: "failed",
        detail: "ptrace(PT_DENY_ATTACH) refused",
      })
    } finally {
      if (prevEnv === undefined) delete process.env.MEHEN_ALLOW_ATTACH
      else process.env.MEHEN_ALLOW_ATTACH = prevEnv
      if (prevNodeEnv === undefined) delete process.env.NODE_ENV
      else process.env.NODE_ENV = prevNodeEnv
    }
  })

  test("readPrivateFile uses O_NOFOLLOW to refuse symlinks and returns null when missing", () => {
    const dir = scratch()
    expect(readPrivateFile(join(dir, "missing"))).toBeNull()
    const target = join(dir, "real-secret")
    writeFileSync(target, "top-secret", { mode: 0o600 })
    const link = join(dir, "link-secret")
    symlinkSync(target, link)
    expect(() => readPrivateFile(link)).toThrow(/not a private file/)
    expect(readPrivateFile(target)).toBe("top-secret")
  })

  test("trustedProxies supports IPv4-mapped IPv6 CIDRs and resolveClientIp strictly normalizes output", () => {
    expect(parseTrustedProxies("::ffff:127.0.0.0/104")).toEqual(["::ffff:127.0.0.0/104"])
    expect(resolveClientIp("127.0.0.1", "198.51.100.7", ["::ffff:127.0.0.0/104"])).toBe("198.51.100.7")
    expect(resolveClientIp("::ffff:127.0.0.1", "198.51.100.8", ["::ffff:127.0.0.0/104"])).toBe("198.51.100.8")

    // Reject bracketed or zoned IPv4 literals in X-Forwarded-For (falls back to trusted peer).
    expect(resolveClientIp("127.0.0.1", "[198.51.100.1]", ["loopback"])).toBe("127.0.0.1")
    expect(resolveClientIp("127.0.0.1", "198.51.100.1%eth0", ["loopback"])).toBe("127.0.0.1")

    // Always return canonical normalized IPv6/IPv4 (no zones, brackets, or uncollapsed hex).
    expect(resolveClientIp("127.0.0.1", "2001:0db8:0000:0000::0001%eth0", ["loopback"])).toBe("2001:db8::1")
    expect(resolveClientIp("127.0.0.1", "[2001:0DB8::1]", ["loopback"])).toBe("2001:db8::1")
    expect(resolveClientIp("127.0.0.1", "::ffff:198.51.100.7", ["loopback"])).toBe("198.51.100.7")
    expect(resolveClientIp("::ffff:203.0.113.5", "198.51.100.1", ["loopback"])).toBe("203.0.113.5")
  })
})

describe("Wave 2A local vault hardening and root key rotation", () => {
  test("pinnedHttpTransport defaults to 120s, decodes x-gzip and deflate, handles empty chunked gzip without Z_BUF_ERROR, and enforces idle body timeout", async () => {
    expect(DEFAULT_UPSTREAM_TIMEOUT_MS).toBe(120_000)
    const server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch(req) {
        const path = new URL(req.url).pathname
        if (path === "/x-gzip") {
          return new Response(gzipSync("hello-xgzip"), { status: 200, headers: { "content-encoding": "x-gzip" } })
        }
        if (path === "/deflate") {
          return new Response(deflateSync("hello-deflate"), { status: 200, headers: { "content-encoding": "deflate" } })
        }
        if (path === "/empty-chunked-gzip") {
          const emptyStream = new ReadableStream<Uint8Array>({
            start(controller) {
              controller.close()
            },
          })
          return new Response(emptyStream, { status: 200, headers: { "content-encoding": "gzip" } })
        }
        if (path === "/stalled-body") {
          const stalled = new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(new TextEncoder().encode("first-chunk\n"))
              // Never enqueues again and never closes.
            },
          })
          return new Response(stalled, { status: 200 })
        }
        return new Response("not-found", { status: 404 })
      },
    })
    try {
      const target = { address: "127.0.0.1", family: 4 as const }
      const send = (path: string, idleTimeoutMs?: number) => {
        const url = new URL(`http://127.0.0.1:${server.port}${path}`)
        return pinnedHttpTransport(new Request(url.toString()), url, target, 5_000, idleTimeoutMs)
      }

      const xgzipRes = await send("/x-gzip")
      expect(xgzipRes.headers.get("content-encoding")).toBeNull()
      expect(await xgzipRes.text()).toBe("hello-xgzip")
      const deflateRes = await send("/deflate")
      expect(deflateRes.headers.get("content-encoding")).toBeNull()
      expect(await deflateRes.text()).toBe("hello-deflate")
      const emptyChunked = await send("/empty-chunked-gzip")
      expect(emptyChunked.status).toBe(200)
      expect(emptyChunked.headers.get("content-encoding")).toBeNull()
      expect(await emptyChunked.text()).toBe("")

      const stalled = await send("/stalled-body", 80)
      const reader = stalled.body!.getReader()
      const first = await reader.read()
      expect(new TextDecoder().decode(first.value)).toBe("first-chunk\n")
      await expect(reader.read()).rejects.toThrow(/idle timeout/i)
    } finally {
      await server.stop(true)
    }
  })

  test("O_NONBLOCK prevents FIFOs at private key or KEK paths from hanging the process", async () => {
    const dir = scratch()
    const fifo = join(dir, "pipe.kek")
    const mkfifo = Bun.spawnSync(["mkfifo", "-m", "0600", fifo])
    if (mkfifo.exitCode !== 0) return
    expect(() => readPrivateFile(fifo)).toThrow(/not a private file/)
    const { loadSecrets } = await import("../src/custody.ts")
    const vaultDir = join(dir, "vault")
    mkdirSync(vaultDir, { mode: 0o700 })
    await expect(loadSecrets(vaultDir, { platform: "linux", env: {}, helper: null, kekFile: fifo, strict: true })).rejects.toThrow(/not a private file/)
  })

  test("LocalBucket.get refuses symlinks via O_NOFOLLOW and startLocalVault enforces maxRequestBodySize", async () => {
    const root = scratch()
    const outside = join(root, "outside-secret.txt")
    writeFileSync(outside, "sensitive", { mode: 0o600 })
    const bucket = new LocalBucket(join(root, "backups"))
    symlinkSync(outside, join(root, "backups", "escape.bin"))
    await expect(bucket.get("escape.bin")).rejects.toThrow(/symlinked backup object/)

    const dataDir = join(root, "vault")
    const vault = await startLocalVault({ dataDir, port: 0, hostname: "127.0.0.1", origin: null }, FILE_ONLY)
    started.push(vault)
    const oversized = new Uint8Array(17 * 1024 * 1024)
    const res = await fetch(`${vault.origin}/v1/relay`, { method: "POST", body: oversized })
    expect(res.status).toBe(413)
  })

  test("rotateLocalRootKey keeps retired versions by default, supports opt-in pruneRetired without duplicate audit rows, and local relay carries GET JSON bodies", async () => {
    const dataDir = join(scratch(), "vault")
    const vault1 = await startLocalVault({ dataDir, port: 0, hostname: "127.0.0.1", origin: null }, FILE_ONLY)
    const bootstrap = (await Bun.file(join(dataDir, BOOTSTRAP_FILE)).text()).trim()
    const person = new Person(vault1.origin)
    await person.signUp(bootstrap)
    const workspace = await person.createWorkspace("home", "Home")
    const key = await generateKey()
    const enrol = await startEnrolment({ vaultUrl: vault1.origin, key, workspace: "home", owner: { kind: "self" }, name: "rot-mac" })
    await person.acceptMachine(dataDir, workspace, enrol.code, enrol.enrolment, { jwk: key.jwk })
    const active = await enrolmentStatus({ vaultUrl: vault1.origin, key, enrolment: enrol.enrolment })
    if (active.status !== "active") throw new Error("expected active enrolment")
    const client1 = createClient({ vaultUrl: vault1.origin, tenant: active.tenant, signer: deviceSigner(active.device, key.privateKey) })
    let seenAuth = ""
    let seenGetBody = ""
    const upstream = http.createServer((req, res) => {
      seenAuth = String(req.headers.authorization ?? "")
      const chunks: Buffer[] = []
      req.on("data", (chunk: Buffer) => chunks.push(chunk))
      req.on("end", () => {
        if (req.method === "GET") seenGetBody = Buffer.concat(chunks).toString("utf8")
        res.writeHead(200, { "content-type": "application/json" })
        res.end(JSON.stringify({ ok: true }))
      })
    })
    await new Promise<void>((resolve) => upstream.listen(0, "127.0.0.1", resolve))
    const upstreamPort = (upstream.address() as { port: number }).port
    try {
      const intake = await client1.intake({
        kind: "api-key",
        slug: "rot-test-key",
        reason: "root key rotation test",
        home: "workspace",
        binding: { hosts: ["127.0.0.1"], schemes: ["http"], ports: [upstreamPort] },
      })
      const sealKey = await person.call<{ jwk: JsonWebKey }>("/v1/seal-key")
      const { canonicalJson, importSealPublicKey, seal, sha256B64 } = await import("@mehen/protocol")
      const submit = {
        slug: "rot-test-key",
        home: { kind: "workspace" as const },
        binding: { hosts: ["127.0.0.1"], schemes: ["http" as const], ports: [upstreamPort] },
        publicFields: {},
        tags: [],
        allowReads: true,
        sealed: { key: await seal(await importSealPublicKey(sealKey.jwk), "sk_rotated_secret_987654321", `intake/${intake.intake}/key`) },
      }
      await person.signed(
        `/api/w/home/intakes/${intake.intake}/submit`,
        submit,
        { type: "intake.submit", intake: intake.intake, digest: await sha256B64(canonicalJson(submit)) },
        "home",
      )
      await vault1.stop()

      // Default rotation keeps v1 alongside v2 so existing local dumps remain readable.
      const rotatedKeep = await rotateLocalRootKey(dataDir, FILE_ONLY)
      expect(rotatedKeep.previousVersion).toBe(1)
      expect(rotatedKeep.rootVersion).toBe(2)
      expect(rotatedKeep.workspacesRotated).toBe(1)
      expect(rotatedKeep.totalRewrapped.itemSecrets).toBeGreaterThanOrEqual(1)
      expect(rotatedKeep.prunedVersions).toEqual([])
      const keptRing = JSON.parse((JSON.parse(readPrivateFile(join(dataDir, KEYS_FILE))!) as { ROOT_KEYS: string }).ROOT_KEYS) as Record<string, string>
      expect(Object.keys(keptRing).sort()).toEqual(["1", "2"])

      // Opt-in pruneRetired verifies decryption under v3-only (no duplicate audit row) and prunes [1, 2].
      const rotatedPrune = await rotateLocalRootKey(dataDir, { ...FILE_ONLY, pruneRetired: true })
      expect(rotatedPrune.previousVersion).toBe(2)
      expect(rotatedPrune.rootVersion).toBe(3)
      expect(rotatedPrune.prunedVersions).toEqual([1, 2])
      const prunedRing = JSON.parse((JSON.parse(readPrivateFile(join(dataDir, KEYS_FILE))!) as { ROOT_KEYS: string }).ROOT_KEYS) as Record<string, string>
      expect(Object.keys(prunedRing)).toEqual(["3"])

      // Reopen the vault under v3-only keys on the same port so the existing session
      // stays valid, and verify the rotated secret still opens via relay including
      // Elasticsearch-style GET with JSON body via pinnedHttpTransport on Bun.
      setUpstreamFetch(createSsrfSafeFetch({ allowPrivate: true }))
      const vault2 = await startLocalVault({ dataDir, port: vault1.port, hostname: "127.0.0.1", origin: null }, { ...FILE_ONLY, allowPrivateUpstream: true })
      started.push(vault2)
      const client2 = createClient({ vaultUrl: vault2.origin, tenant: active.tenant, signer: deviceSigner(active.device, key.privateKey) })
      const relayed = await client2.relay({
        item: "rot-test-key",
        method: "GET",
        url: `http://127.0.0.1:${upstreamPort}/_search`,
        headers: [["Content-Type", "application/json"]],
        body: new TextEncoder().encode('{"query":{"match_all":{}}}'),
      })
      expect(relayed.status).toBe(200)
      expect(seenAuth).toBe("Bearer sk_rotated_secret_987654321")
      expect(seenGetBody).toBe('{"query":{"match_all":{}}}')

      // Verify exactly 2 vault.root_key_rotated audit rows (one per actual rotation; zero from verifyOnly Pass-2).
      const auditPage = await person.call<{ events: { action: string }[] }>("/api/w/home/audit?limit=100")
      expect(auditPage.events.filter((e) => e.action === "vault.root_key_rotated")).toHaveLength(2)
    } finally {
      setUpstreamFetch(null)
      await new Promise<void>((resolve) => upstream.close(() => resolve()))
    }
  }, 30_000)
})
