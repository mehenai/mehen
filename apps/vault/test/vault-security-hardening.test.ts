// Regression tests for vault backend, relay, OAuth, backup, platform API, HSTS
// and ops script security hardening.

import { afterEach, describe, expect, it, vi } from "vitest"
import { createExecutionContext, runInDurableObject } from "cloudflare:test"
import { env } from "cloudflare:workers"
import { base64UrlEncode, createProof, getOAuthProvider, webCryptoSigner } from "@mehen/protocol"
import { UPSTREAM_HEADER } from "@mehen/protocol/api"
import { WORKSPACE_GENERATION } from "../src/directory/workspace-cutover.ts"
import { setOidcFetchForTest, verifyGoogleToken } from "../src/directory/oidc.ts"
import { accountSessionView } from "../src/directory/workspace-account-admin.ts"
import type { Env } from "../src/env.ts"
import { strictTransportSecurity, withSecurityHeaders } from "../src/http.ts"
import worker from "../src/index.ts"
import { type RelayMaterial, forwardRelay } from "../src/relay/forward.ts"
import { setUpstreamFetch } from "../src/relay/upstream.ts"
import { MAX_OAUTH_RESPONSE_BYTES, probeIdentity, tokenRequest } from "../src/vault/areas/oauth.ts"
import { MAX_STORED_DUMP_BYTES, stageDumpRestore } from "../src/vault/areas/vault-backup.ts"
import { tenantKnown } from "../src/vault/client.ts"
import { parseRootKeys } from "../src/vault/keys.ts"
import { MAX_ALARM_ATTEMPTS } from "../src/vault/tenant-vault.ts"
import type { ItemRecord } from "../src/vault/services.ts"
import { originFromConfig, parseArgs as parseBreakGlassArgs, runBreakGlass, type BreakGlassIo } from "../scripts/break-glass.ts"
import { parseJsonc, parseOperatorSettingArgs, settingCeilingFromConfig } from "../scripts/operator.ts"
import { newDeviceKey, publicJwk } from "./devices.ts"
import { ORIGIN, fetchWorkspaceWorker, freshTenant } from "./helpers.ts"
import { answerOf, fetchPlatformRequest, platformEnv, platformFetch, registerPlatform } from "./platform-fixtures.ts"
import { accessFixture, accountAuth, inAccess, workspaceInvoke } from "./access-test-support.ts"
import { createWorkspaceFixture } from "./workspace-fixtures.ts"
import { fakeGoogle } from "./oidc-google.ts"

afterEach(() => {
  setUpstreamFetch(null)
})

function countingRateLimiters(): { limiters: Partial<Env>; counted: { name: string; key: string }[] } {
  const counted: { name: string; key: string }[] = []
  const make = (name: string) =>
    ({
      limit: async ({ key }: { key: string }) => {
        counted.push({ name, key })
        return { success: true }
      },
    }) as unknown as RateLimit
  return {
    counted,
    limiters: {
      RATE_LIMITER: make("RATE_LIMITER"),
      AUTH_RATE_LIMITER: make("AUTH_RATE_LIMITER"),
      PLATFORM_IP_RATE_LIMITER: make("PLATFORM_IP_RATE_LIMITER"),
      DEVICE_IP_RATE_LIMITER: make("DEVICE_IP_RATE_LIMITER"),
      DEVICE_RATE_LIMITER: make("DEVICE_RATE_LIMITER"),
    },
  }
}

describe("unauthenticated arbitrary tenant DO creation gate", () => {
  it("refuses unknown tn_* proofs with uniform 401 and charges RATE_LIMITER without ever opening a DO", async () => {
    const { env: base } = await platformEnv()
    const { limiters, counted } = countingRateLimiters()
    let opened = 0
    const guardedNamespace = {
      getByName(name: string) {
        if (name === "workspace-cutover") return { cutoverGeneration: async () => WORKSPACE_GENERATION }
        opened++
        throw new Error(`must not open a Durable Object for an unknown tenant (${name})`)
      },
    } as unknown as Env["TENANT_VAULT"]
    const testEnv: Env = { ...base, ...limiters, TENANT_VAULT: guardedNamespace }
    const keys = await newDeviceKey()
    const fakeTenant = freshTenant()
    const proof = await createProof(
      webCryptoSigner("dev_probe001", keys.privateKey),
      { method: "GET", url: `${ORIGIN}/v1/me` },
      { tenant: fakeTenant },
    )
    const response = await fetchPlatformRequest(
      testEnv,
      new Request(`${ORIGIN}/v1/me`, { headers: { "cf-connecting-ip": "203.0.113.42", "Mehen-Proof": proof } }),
    )
    expect(response.status).toBe(401)
    expect(response.headers.get("mehen-error")).toBe("1")
    expect(await response.json()).toEqual({
      error: "unauthenticated",
      message: "This machine is not enrolled in this vault.",
      next: {
        command: "mehen enrol --workspace <slug>",
        say: "This machine is not enrolled with the vault; run `mehen enrol --workspace <slug>` and approve it in the browser.",
      },
    })
    expect(opened).toBe(0)
    expect(counted).toContainEqual({ name: "RATE_LIMITER", key: "203.0.113.42" })
  })
})

describe("revoked-device proof oracle and rate-limit charging", () => {
  it("rejects forged proofs for a revoked device with 401 proof_invalid and charges RATE_LIMITER, while a valid proof still returns 403 device_revoked", async () => {
    const f = await accessFixture()
    await env.DB.prepare("INSERT INTO workspaces(id,slug,name,status,created_at) VALUES (?,?,?,'active',?)")
      .bind(f.tenant, `w${f.tenant.slice(3).toLowerCase()}`, "Work", Date.now())
      .run()
    const genuineKeys = await newDeviceKey()
    const strangerKeys = await newDeviceKey()
    await inAccess(f.tenant, async (ctx) => {
      ctx.sql.exec("UPDATE devices SET jwk = ? WHERE id = 'dev_member'", JSON.stringify(await publicJwk(genuineKeys)))
    })
    expect(
      await workspaceInvoke(
        f.tenant,
        "devices.revoke",
        { device: "dev_member" },
        accountAuth("owner", { type: "device.revoke", device: "dev_member" }),
      ),
    ).toEqual({ ok: true, value: {} })

    const { limiters, counted } = countingRateLimiters()
    const testEnv: Env = { ...env, ...limiters }

    const forgedProof = await createProof(
      webCryptoSigner("dev_member", strangerKeys.privateKey),
      { method: "GET", url: `${ORIGIN}/v1/me` },
      { tenant: f.tenant },
    )
    const forged = await fetchWorkspaceWorker(testEnv, "/v1/me", {
      headers: { "cf-connecting-ip": "203.0.113.55", "Mehen-Proof": forgedProof },
    })
    expect(forged.status).toBe(401)
    expect(await forged.json()).toMatchObject({ error: "proof_invalid" })
    expect(counted.filter((c) => c.name === "RATE_LIMITER" && c.key === "203.0.113.55")).toHaveLength(1)

    const genuineProof = await createProof(
      webCryptoSigner("dev_member", genuineKeys.privateKey),
      { method: "GET", url: `${ORIGIN}/v1/me` },
      { tenant: f.tenant },
    )
    const genuine = await fetchWorkspaceWorker(testEnv, "/v1/me", {
      headers: { "cf-connecting-ip": "203.0.113.55", "Mehen-Proof": genuineProof },
    })
    expect(genuine.status).toBe(403)
    expect(await genuine.json()).toMatchObject({ error: "device_revoked" })
    expect(counted.filter((c) => c.name === "RATE_LIMITER" && c.key === "203.0.113.55")).toHaveLength(1)
  })

  it("returns identical 401 payloads for unknown-dev + bogus-wkl and known-dev + bogus-wkl", async () => {
    const f = await accessFixture()
    await env.DB.prepare("INSERT INTO workspaces(id,slug,name,status,created_at) VALUES (?,?,?,'active',?)")
      .bind(f.tenant, `w${f.tenant.slice(3).toLowerCase()}`, "Work", Date.now())
      .run()
    const knownKeys = await newDeviceKey()
    const strangerKeys = await newDeviceKey()
    await inAccess(f.tenant, async (ctx) => {
      ctx.sql.exec("UPDATE devices SET jwk = ? WHERE id = 'dev_member'", JSON.stringify(await publicJwk(knownKeys)))
    })
    const { limiters } = countingRateLimiters()
    const testEnv: Env = { ...env, ...limiters }

    const unknownDevBogusWkl = await createProof(
      webCryptoSigner("dev_not_enrolled", strangerKeys.privateKey, "wl_bogus0001"),
      { method: "GET", url: `${ORIGIN}/v1/me` },
      { tenant: f.tenant },
    )
    const knownDevBogusWkl = await createProof(
      webCryptoSigner("dev_member", strangerKeys.privateKey, "wl_bogus0001"),
      { method: "GET", url: `${ORIGIN}/v1/me` },
      { tenant: f.tenant },
    )
    const resUnknown = await fetchWorkspaceWorker(testEnv, "/v1/me", {
      headers: { "cf-connecting-ip": "203.0.113.56", "Mehen-Proof": unknownDevBogusWkl },
    })
    const resKnown = await fetchWorkspaceWorker(testEnv, "/v1/me", {
      headers: { "cf-connecting-ip": "203.0.113.56", "Mehen-Proof": knownDevBogusWkl },
    })
    expect(resUnknown.status).toBe(401)
    expect(resKnown.status).toBe(401)
    expect(await resKnown.json()).toEqual(await resUnknown.json())
  })
})

describe("bounded OAuth upstream response reads", () => {
  const provider = getOAuthProvider("google-gmail")!
  const client: ItemRecord = {
    id: "itm_oauth_client",
    slug: "google-client",
    kind: "oauth-client",
    provider: "google-oauth-client",
    account: null,
    accountVerified: false,
    tags: [],
    ceiling: "relay",
    binding: { hosts: ["oauth2.googleapis.com"] },
    policy: { default: "allow", rules: [] },
    injection: null,
    publicFields: { client_id: "cid" },
    browser: null,
    status: "active",
    review: null,
    version: 1,
    configRev: 1,
    description: null,
    createdAt: 0,
    updatedAt: 0,
    lastUsedAt: null,
  }

  it("caps oversized token exchange responses (both declared and streamed) without crashing", async () => {
    const oversized = JSON.stringify({ access_token: "a".repeat(MAX_OAUTH_RESPONSE_BYTES + 1024) })
    setUpstreamFetch(async () => new Response(oversized, { status: 200, headers: { "content-type": "application/json", "content-length": String(oversized.length) } }))
    const declared = await tokenRequest(provider, client, "secret", { grant_type: "refresh_token", refresh_token: "rt" })
    expect(declared.kind).toBe("transient")

    const chunk = new Uint8Array(64 * 1024).fill(0x61)
    setUpstreamFetch(async () => {
      let sent = 0
      const body = new ReadableStream<Uint8Array>({
        pull(controller) {
          if (sent > MAX_OAUTH_RESPONSE_BYTES + 64 * 1024) return controller.close()
          sent += chunk.byteLength
          controller.enqueue(chunk)
        },
      })
      return new Response(body, { status: 200, headers: { "content-type": "application/json" } })
    })
    const streamed = await tokenRequest(provider, client, "secret", { grant_type: "refresh_token", refresh_token: "rt" })
    expect(streamed.kind).toBe("transient")
  })

  it("caps oversized identity probe responses and returns failed", async () => {
    const oversized = JSON.stringify({ sub: "1", email: `${"x".repeat(MAX_OAUTH_RESPONSE_BYTES + 1024)}@example.com` })
    setUpstreamFetch(async () => new Response(oversized, { status: 200, headers: { "content-type": "application/json" } }))
    expect(await probeIdentity(provider, "tok", {})).toBe("failed")
  })
})

describe("relay security headers and outbound timeout", () => {
  const material: RelayMaterial = {
    method: "GET",
    url: "https://api.example.com/data",
    headers: [["authorization", "Bearer tok-secret-12345"]],
    scrub: [{ label: "api", value: "tok-secret-12345" }],
    label: "api",
    items: ["api"],
  }

  it("strips untrusted upstream security/CORS/cache headers and enforces vault security headers", async () => {
    setUpstreamFetch(async () =>
      new Response("ok", {
        status: 200,
        headers: {
          "content-type": "text/plain",
          "x-request-id": "req_123",
          "cache-control": "public, max-age=31536000",
          "strict-transport-security": "max-age=0",
          "x-frame-options": "ALLOWALL",
          "x-content-type-options": "sniff",
          "cross-origin-resource-policy": "cross-origin",
          "cross-origin-opener-policy": "unsafe-none",
          "access-control-allow-origin": "*",
          "access-control-allow-credentials": "true",
          "clear-site-data": '"*"',
          "content-security-policy": "default-src *",
        },
      }),
    )
    const relayed = await forwardRelay(material, null)
    expect(relayed.headers.get(UPSTREAM_HEADER)).toBe("1")
    expect(relayed.headers.get("x-request-id")).toBe("req_123")
    expect(relayed.headers.get("access-control-allow-origin")).toBeNull()
    expect(relayed.headers.get("access-control-allow-credentials")).toBeNull()
    expect(relayed.headers.get("clear-site-data")).toBeNull()
    expect(relayed.headers.get("content-security-policy")).toBeNull()
    expect(relayed.headers.get("cache-control")).toBe("no-store")
    expect(relayed.headers.get("strict-transport-security")).toBeNull()

    const secured = withSecurityHeaders(relayed, "https://vault.example.com", new URL("https://vault.example.com/v1/relay"))
    expect(secured.headers.get("cache-control")).toBe("no-store")
    expect(secured.headers.get("x-frame-options")).toBe("DENY")
    expect(secured.headers.get("x-content-type-options")).toBe("nosniff")
    expect(secured.headers.get("cross-origin-resource-policy")).toBe("same-origin")
    expect(secured.headers.get("strict-transport-security")).toBe("max-age=63072000; includeSubDomains")
  })

  it("aborts a hung upstream request when timeoutMs elapses and preserves read vs write error guidance", async () => {
    setUpstreamFetch(
      async (req) =>
        new Promise<Response>((_resolve, reject) => {
          req.signal.addEventListener("abort", () => reject(new Error("aborted")), { once: true })
        }),
    )
    await expect(forwardRelay(material, null, { timeoutMs: 25 })).rejects.toMatchObject({
      code: "upstream_failed",
      message: expect.stringContaining("Nothing was changed"),
    })
    await expect(forwardRelay({ ...material, method: "POST" }, null, { timeoutMs: 25 })).rejects.toMatchObject({
      code: "upstream_failed",
      message: expect.stringContaining("may have reached it"),
    })
  })

  it("does not flag credentials when an upstream returns literal [redacted:<slug>], while real secret echoes still flag them", async () => {
    const marker = "[redacted:api]"
    const encoder = new TextEncoder()
    const streamChunks = (parts: string[]) =>
      new ReadableStream<Uint8Array>({
        start(controller) {
          for (const part of parts) controller.enqueue(encoder.encode(part))
          controller.close()
        },
      })

    setUpstreamFetch(
      async () =>
        new Response(streamChunks(["upstream note: ", "[redacted:", "api] ok"]), {
          status: 200,
          headers: { "content-type": "text/plain", "x-note": `literal ${marker}` },
        }),
    )
    const falseEchoes: string[][] = []
    const literalRes = await forwardRelay(material, null, { onEcho: (items) => falseEchoes.push(items) })
    expect(await literalRes.text()).toBe("upstream note: [redacted:api] ok")
    expect(literalRes.headers.get("x-note")).toBe("literal [redacted:api]")
    expect(falseEchoes).toEqual([])

    setUpstreamFetch(
      async () =>
        new Response(streamChunks(["leaked: tok-sec", "ret-12345 end"]), {
          status: 200,
          headers: { "content-type": "text/plain" },
        }),
    )
    const bodyEchoes: string[][] = []
    const realBodyRes = await forwardRelay(material, null, { onEcho: (items) => bodyEchoes.push(items) })
    expect(await realBodyRes.text()).toBe("leaked: [redacted:api] end")
    expect(bodyEchoes).toEqual([["api"]])

    setUpstreamFetch(
      async () =>
        new Response(null, {
          status: 204,
          headers: { "x-leaked": "Bearer tok-secret-12345" },
        }),
    )
    const headerEchoes: string[][] = []
    const realHeaderRes = await forwardRelay(material, null, { onEcho: (items) => headerEchoes.push(items) })
    expect(realHeaderRes.headers.get("x-leaked")).toBe("Bearer [redacted:api]")
    expect(headerEchoes).toEqual([["api"]])
  })
})

describe("HSTS origin policy", () => {
  it("omits HSTS on http:// and loopback origins, and only includes preload on https://app.mehen.dev", async () => {
    expect(strictTransportSecurity("http://localhost:7787", new URL("http://localhost:7787/healthz"))).toBeNull()
    expect(strictTransportSecurity("http://127.0.0.1:7787", new URL("http://127.0.0.1:7787/healthz"))).toBeNull()
    expect(strictTransportSecurity("http://[::1]:7787", new URL("http://[::1]:7787/healthz"))).toBeNull()
    expect(strictTransportSecurity("https://localhost:7787", new URL("https://localhost:7787/healthz"))).toBeNull()
    expect(strictTransportSecurity("http://vault.example.com", new URL("http://vault.example.com/healthz"))).toBeNull()
    expect(strictTransportSecurity("https://vault.example.com", new URL("https://vault.example.com/healthz"))).toBe(
      "max-age=63072000; includeSubDomains",
    )
    expect(strictTransportSecurity("https://app.mehen.dev", new URL("https://app.mehen.dev/healthz"))).toBe(
      "max-age=63072000; includeSubDomains; preload",
    )

    const localRes = await worker.fetch(
      new Request("http://localhost:7787/healthz"),
      { ...env, VAULT_ORIGIN: "http://localhost:7787", RP_ID: "localhost" },
      createExecutionContext(),
    )
    expect(localRes.headers.get("strict-transport-security")).toBeNull()

    const cloudRes = await worker.fetch(
      new Request("https://app.mehen.dev/healthz"),
      { ...env, VAULT_ORIGIN: "https://app.mehen.dev", RP_ID: "app.mehen.dev" },
      createExecutionContext(),
    )
    expect(cloudRes.headers.get("strict-transport-security")).toBe("max-age=63072000; includeSubDomains; preload")
  })
})

describe("vault backup restore size cap", () => {
  it("refuses oversized backup objects before calling arrayBuffer()", async () => {
    const tenant = freshTenant()
    let buffered = false
    let cancelled = false
    const fakeBucket = {
      async get() {
        return {
          size: MAX_STORED_DUMP_BYTES + 1,
          body: {
            async cancel() {
              cancelled = true
            },
          },
          async arrayBuffer() {
            buffered = true
            throw new Error("must not buffer oversized dump")
          },
        }
      },
    } as unknown as R2Bucket

    await runInDurableObject(env.TENANT_VAULT.getByName(tenant), async (instance) => {
      const ctx = { ...instance.context, env: { ...instance.context.env, VAULT_BACKUPS: fakeBucket } }
      await expect(stageDumpRestore(ctx, `vri_${"a".repeat(32)}`, "2026-11-27")).rejects.toMatchObject({ code: "too_large" })
    })
    expect(buffered).toBe(false)
    expect(cancelled).toBe(true)
  })
})

describe("platform API JSON nesting depth guard", () => {
  it("refuses bodies nested deeper than MAX_JSON_DEPTH with 400 bad_request", async () => {
    const { env: testEnv } = await platformEnv()
    const platform = await registerPlatform(testEnv)
    const deep = `${'{"a":'.repeat(70)}{}${"}".repeat(70)}`
    const response = await answerOf(
      await platformFetch(testEnv, platform, {
        method: "PUT",
        path: "/v1/platform/defaults",
        body: {},
        sendBody: deep,
        proof: undefined,
      }),
    )
    // Sign over the exact deeply nested bytes so the proof verifies and reaches parseBody.
    const { createPlatformProof, PLATFORM_PROOF_HEADER } = await import("@mehen/protocol")
    const url = `${ORIGIN}/v1/platform/defaults`
    const proof = await createPlatformProof(platform.signer, { method: "PUT", url, body: deep })
    const res = await answerOf(
      await fetchPlatformRequest(
        testEnv,
        new Request(url, { method: "PUT", headers: { "content-type": "application/json", [PLATFORM_PROOF_HEADER]: proof }, body: deep }),
      ),
    )
    expect(response.status).toBe(401)
    expect(res.status).toBe(400)
    expect(res.body).toMatchObject({ error: "bad_request", message: expect.stringContaining("nested at most") })
  })
})

describe("ops scripts JSONC parsing, break-glass origin and security.txt overrides", () => {
  it("parses JSONC with inline comments, block comments, URLs inside strings, and trailing commas", () => {
    const jsonc = `{
      /* block comment */
      "vars": {
        "VAULT_ORIGIN": "https://vault.acme.example", // inline comment with // and /* */
        "SIGNUP_MODE_MAX": "invite",
      },
      "env": {
        "local": {
          "vars": {
            "VAULT_ORIGIN": "http://localhost:9999", /* inline block */
            "SIGNUP_MODE_MAX": "open",
          },
        },
      },
    }`
    expect(parseJsonc(jsonc)).toMatchObject({ vars: { VAULT_ORIGIN: "https://vault.acme.example" } })
    const remote = parseOperatorSettingArgs(["--remote", "setting", "signup_mode", "invite", "--actor", "operator:test"]).target
    const local = parseOperatorSettingArgs(["--local", "setting", "signup_mode", "open", "--actor", "operator:test"]).target
    expect(settingCeilingFromConfig(jsonc, remote, "signup_mode")).toBe("invite")
    expect(settingCeilingFromConfig(jsonc, local, "signup_mode")).toBe("open")
    expect(originFromConfig(jsonc, "remote")).toBe("https://vault.acme.example")
    expect(originFromConfig(jsonc, "local")).toBe("http://localhost:9999")
  })

  it("reads break-glass remote origin from config or MEHEN_VAULT_ORIGIN instead of hardcoding app.mehen.dev", async () => {
    const config = `{ "vars": { "VAULT_ORIGIN": "https://vault.acme.example" } }`
    const fromConfig = parseBreakGlassArgs(["--remote", "--config", "wrangler.prod.jsonc", "--account", "acc_test01", "--actor", "operator:test"], { config })
    expect(fromConfig.target.origin).toBe("https://vault.acme.example")
    expect(fromConfig.target.flags).toEqual(["--remote", "--env", "", "--config", "wrangler.prod.jsonc"])

    const fromEnv = parseBreakGlassArgs(["--remote", "--account", "acc_test01", "--actor", "operator:test"], {
      config,
      env: { MEHEN_VAULT_ORIGIN: "https://override.acme.example/" },
    })
    expect(fromEnv.target.origin).toBe("https://override.acme.example")

    const missingOrigin = parseBreakGlassArgs(["--remote", "--account", "acc_test01", "--actor", "operator:test"])
    expect(missingOrigin.target.origin).toBe("")
    const output: string[] = []
    const io: BreakGlassIo = {
      async query() { throw new Error("must not query without origin") },
      async execute() { throw new Error("must not write without origin") },
      async bookmark() { throw new Error("must not bookmark without origin") },
      print: (line) => output.push(line),
      async ask() { return null },
      now: () => Date.now(),
      async wait() {},
    }
    expect(await runBreakGlass(missingOrigin, io)).toBe(1)
    expect(output[0]).toContain("VAULT_ORIGIN")
  })

  it("supports optional SECURITY_CONTACT and SECURITY_POLICY_URL overrides on /.well-known/security.txt", async () => {
    const res = await worker.fetch(
      new Request("https://vault.acme.example/.well-known/security.txt"),
      {
        ...env,
        VAULT_ORIGIN: "https://vault.acme.example",
        SECURITY_CONTACT: "mailto:sec@acme.example",
        SECURITY_POLICY_URL: "https://acme.example/security",
      },
      createExecutionContext(),
    )
    const text = await res.text()
    expect(text).toContain("Contact: mailto:sec@acme.example\n")
    expect(text).toContain("Policy: https://acme.example/security\n")
    expect(text).toContain("Canonical: https://vault.acme.example/.well-known/security.txt\n")
  })
})

describe("Wave 2A Cloud cost, scale and reliability hardening", () => {
  it("tenantKnown caches positive hits for 60s per DB handle and leaves misses uncached", async () => {
    const f = await createWorkspaceFixture()
    let d1Reads = 0
    const db = new Proxy(f.env.DB, {
      get(target, prop) {
        if (prop === "prepare") {
          return (query: string) => {
            d1Reads++
            return target.prepare(query)
          }
        }
        const value = Reflect.get(target, prop, target) as unknown
        return typeof value === "function" ? (value as (...a: unknown[]) => unknown).bind(target) : value
      },
    })
    const testEnv: Env = { ...f.env, DB: db }
    const unknown = freshTenant()
    expect(await tenantKnown(testEnv, unknown)).toBe(false)
    expect(d1Reads).toBe(1)
    // Miss is NOT cached: creating the workspace makes the very next check succeed.
    await f.env.DB.prepare("INSERT INTO workspaces(id,slug,name,status,created_by,created_at) VALUES (?,?,?,'active',?,?)")
      .bind(unknown, `ws-${unknown.slice(3).toLowerCase()}`, "Created", f.account, Date.now())
      .run()
    expect(await tenantKnown(testEnv, unknown)).toBe(true)
    expect(d1Reads).toBe(2)
    // Positive hit IS cached within 60s: no additional D1 read.
    expect(await tenantKnown(testEnv, unknown)).toBe(true)
    expect(d1Reads).toBe(2)
  })

  it("memoizes parseRootKeys by raw key string", async () => {
    const raw1 = JSON.stringify({ "1": base64UrlEncode(crypto.getRandomValues(new Uint8Array(32))) })
    const raw2 = JSON.stringify({ "1": base64UrlEncode(crypto.getRandomValues(new Uint8Array(32))) })
    const first = await parseRootKeys(raw1)
    const second = await parseRootKeys(raw1)
    const third = await parseRootKeys(raw2)
    expect(second).toBe(first)
    expect(third).not.toBe(first)
  })

  it("routes default OIDC JWKS fetch through upstreamFetch", async () => {
    const google = await fakeGoogle()
    const seenUrls: string[] = []
    setOidcFetchForTest(null)
    setUpstreamFetch(async (req) => {
      seenUrls.push(req.url)
      return google.fetcher(req.url, { redirect: req.redirect })
    })
    const token = await google.sign(google.claims())
    const verified = await verifyGoogleToken(token, { clientId: "test-google-client", nonce: "test-nonce", now: Date.now() })
    expect(verified.subject).toBe("google-alex")
    expect(seenUrls).toHaveLength(1)
    expect(seenUrls[0]).toContain("googleapis.com")
  })

  it("caps TenantVault alarm retries at MAX_ALARM_ATTEMPTS and dead-letters the job", async () => {
    expect(MAX_ALARM_ATTEMPTS).toBe(24)
    const tenant = freshTenant()
    const errors = vi.spyOn(console, "error").mockImplementation(() => {})
    try {
      await runInDurableObject(env.TENANT_VAULT.getByName(tenant), async (instance) => {
        const ctx = instance.context
        const areas = (instance as unknown as { areas: Map<string, { name: string; migrations: string[]; alarm?: () => Promise<void> }> }).areas
        areas.set("test-alarm-fail", {
          name: "test-alarm-fail",
          migrations: [],
          async alarm() {
            throw new Error("boom")
          },
        })
        try {
          ctx.sql.exec("INSERT INTO schedule (area, key, due_at, attempts) VALUES ('test-alarm-fail', 'retry-job', ?, 0)", Date.now() - 1000)
          ctx.sql.exec("INSERT INTO schedule (area, key, due_at, attempts) VALUES ('test-alarm-fail', 'stuck-job', ?, ?)", Date.now() - 1000, MAX_ALARM_ATTEMPTS - 1)
          await instance.alarm()
          // Below cap: re-enqueued with attempts = 1.
          expect(ctx.sql.exec<{ attempts: number }>("SELECT attempts FROM schedule WHERE area = 'test-alarm-fail' AND key = 'retry-job'").toArray()).toEqual([{ attempts: 1 }])
          // At cap: dead-lettered and removed from schedule.
          expect(ctx.sql.exec("SELECT * FROM schedule WHERE area = 'test-alarm-fail' AND key = 'stuck-job'").toArray()).toEqual([])
        } finally {
          areas.delete("test-alarm-fail")
        }
      })
      expect(errors).toHaveBeenCalledWith(expect.stringContaining('"at":"alarm.dead_letter"'))
    } finally {
      errors.mockRestore()
    }
  })

  it("parallelizes accountSessionView membership checks with bounded concurrency while preserving order", async () => {
    const f = await createWorkspaceFixture()
    const extra: string[] = []
    for (let i = 0; i < 10; i++) {
      const id = `tn_conc${String(i).padStart(4, "0")}`
      extra.push(id)
      await f.env.DB.batch([
        f.env.DB.prepare("INSERT INTO workspaces(id,slug,name,status,created_by,created_at) VALUES (?,?,?,'active',?,?)").bind(id, `conc-${i}`, `Conc ${String(i).padStart(2, "0")}`, f.account, Date.now()),
        f.env.DB.prepare("INSERT INTO memberships(id,account,workspace,state,role_hint,updated_at) VALUES (?,?,?,'member','owner',?)").bind(`mem_conc${i}`, f.account, id, Date.now()),
      ])
    }
    let active = 0
    let maxConcurrent = 0
    const view = await accountSessionView(
      f.env,
      { account: f.account, name: "owner", session: f.session, securityEpoch: 0, transition: null, restrictedUntil: null },
      {
        async metadata() { throw new Error("unused") },
        async membership(workspace) {
          active++
          if (active > maxConcurrent) maxConcurrent = active
          await new Promise((resolve) => setTimeout(resolve, 10))
          active--
          return { member: `mem_${workspace}`, role: "owner", pendingRole: null, status: "active", teams: [] }
        },
      },
    )
    expect(maxConcurrent).toBeGreaterThan(1)
    expect(maxConcurrent).toBeLessThanOrEqual(6)
    expect(view.memberships).toHaveLength(12)
    // Output order must match the deterministic ORDER BY w.name, w.id query order.
    const names = view.memberships.map((m) => m.workspace.name)
    expect(names).toEqual([...names].sort())
  })
})
