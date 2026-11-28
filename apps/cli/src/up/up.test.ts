import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { createHmac } from "node:crypto"
import { chmodSync, existsSync, mkdirSync, writeFileSync } from "node:fs"
import { join } from "node:path"
import { EXIT } from "@mehen/protocol/api"
import { runJv, tempDir } from "../testing/run-mehen.ts"
import { LOCAL_AUTH_HEADER, localControlHeaders, localStartUrl, mintBootstrapHandoff, readLocalControlToken } from "./local-auth.ts"
import { agentLines, readLocalRecord, writeLocalRecord } from "./index.ts"

let dir: { path: string; remove(): Promise<void> }

beforeEach(async () => {
  dir = await tempDir()
})
afterEach(() => dir.remove())

describe("Contract 1 local control authentication", () => {
  test("reads 0600 local-control.token and refuses loose permissions", () => {
    const dataDir = join(dir.path, "vault")
    mkdirSync(dataDir, { mode: 0o700 })
    expect(readLocalControlToken(dataDir)).toBeNull()
    expect(localControlHeaders(dataDir)).toEqual({})

    writeFileSync(join(dataDir, "local-control.token"), "tok_abc123\n", { mode: 0o600 })
    expect(readLocalControlToken(dataDir)).toBe("tok_abc123")
    expect(localControlHeaders(dataDir)).toEqual({ [LOCAL_AUTH_HEADER]: "tok_abc123" })

    // Group/world readable token is ignored (fail closed).
    chmodSync(join(dataDir, "local-control.token"), 0o644)
    expect(readLocalControlToken(dataDir)).toBeNull()
  })

  test("mintBootstrapHandoff computes valid HMAC-SHA256 handoff token with 5m expiry", () => {
    const dataDir = join(dir.path, "vault")
    mkdirSync(dataDir, { mode: 0o700 })
    expect(mintBootstrapHandoff(dataDir)).toBeNull()
    expect(localStartUrl("http://localhost:7787", dataDir)).toBeNull()

    const secret = "bootstrap-secret-192bit-value"
    writeFileSync(join(dataDir, "bootstrap"), `${secret}\n`, { mode: 0o600 })
    const now = 1_700_000_000_000
    const token = mintBootstrapHandoff(dataDir, now)
    expect(token).not.toBeNull()
    const [exp, nonce, mac] = token!.split(".")
    expect(Number(exp)).toBe(Math.floor(now / 1000) + 300)
    expect(nonce!.length).toBeGreaterThan(10)
    const expectedMac = createHmac("sha256", secret).update(`mehen-local-start:${exp}:${nonce}`).digest("base64url")
    expect(mac).toBe(expectedMac)
    expect(localStartUrl("http://localhost:7787", dataDir, now)).toMatch(/^http:\/\/localhost:7787\/local\/v1\/start\?t=/)
  })
})

describe("mehen up --json non-blocking bootstrap and lifecycle", () => {
  test("mehen up --json returns exit 4 immediately on signup ask with authenticated handoff URL and X-Mehen-Local-Token", async () => {
    const dataDir = join(dir.path, "vault-data")
    const configDir = join(dir.path, "config")
    mkdirSync(dataDir, { mode: 0o700 })
    mkdirSync(configDir, { mode: 0o700 })
    writeFileSync(join(dataDir, "instance"), "inst_deadbeef1234\n", { mode: 0o600 })
    writeFileSync(join(dataDir, "local-control.token"), "ctrl_tok_999\n", { mode: 0o600 })
    writeFileSync(join(dataDir, "bootstrap"), "boot_code_xyz\n", { mode: 0o600 })

    let receivedHeader = ""
    const server: ReturnType<typeof Bun.serve> = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req): Response {
        if (new URL(req.url).pathname === "/local/v1/state") {
          receivedHeader = req.headers.get(LOCAL_AUTH_HEADER) ?? ""
          return Response.json({
            origin: `http://localhost:${server.port}`,
            instance: "inst_deadbeef1234",
            accounts: false,
            bootstrap: true,
            custody: "keyring",
            version: "0.4.0",
            workspaces: [],
          })
        }
        return new Response("Not found", { status: 404 })
      },
    })

    try {
      const res = await runJv(["up", "--json", "--port", String(server.port), "--data", dataDir], {
        HOME: dir.path,
        MEHEN_HOME: configDir,
        MEHEN_BROWSER: "none",
      })
      expect(res.code).toBe(EXIT.human)
      expect(receivedHeader).toBe("ctrl_tok_999")
      const events = res.stdout.trim().split("\n").map((l) => JSON.parse(l) as Record<string, unknown>)
      const askEvent = events.find((e) => e.event === "ask") as { ask: Record<string, unknown>; resume: string }
      expect(askEvent).toBeDefined()
      expect(askEvent.resume).toBe("mehen up --json")
      expect(askEvent.ask.kind).toBe("signup")
      expect(askEvent.ask.id).toBe("local_signup_inst_deadbee")
      expect(String(askEvent.ask.url)).toMatch(new RegExp(`^http://localhost:${server.port}/local/v1/start\\?t=\\d+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$`))
      expect(askEvent.ask.wait).toBe("mehen up --json")
    } finally {
      server.stop(true)
    }
  })

  test("handles corrupt local-vault.json cleanly in readLocalRecord, --status and --remove", async () => {
    const configDir = join(dir.path, "config")
    mkdirSync(configDir, { mode: 0o700 })
    writeFileSync(join(configDir, "local-vault.json"), "{corrupt json", { mode: 0o600 })

    expect(readLocalRecord(configDir).record).toBeNull()
    expect(readLocalRecord(configDir).corrupt).toBeDefined()

    const status = await runJv(["up", "--status", "--json"], { HOME: dir.path, MEHEN_HOME: configDir })
    expect(status.code).toBe(EXIT.error)
    expect(JSON.parse(status.stdout)).toMatchObject({ configured: false, corrupt: expect.any(String) })

    const removed = await runJv(["up", "--remove", "--json"], { HOME: dir.path, MEHEN_HOME: configDir })
    expect(removed.code).toBe(EXIT.ok)
    expect(JSON.parse(removed.stdout)).toMatchObject({ event: "done", removed: true })
    expect(existsSync(join(configDir, "local-vault.json"))).toBe(false)
  })

  test("--status and --logs read valid local-vault.json and serve.log", async () => {
    const configDir = join(dir.path, "config")
    const dataDir = join(dir.path, "vault-data")
    mkdirSync(configDir, { mode: 0o700 })
    mkdirSync(dataDir, { mode: 0o700 })
    writeFileSync(join(dataDir, "serve.log"), "line 1\nline 2\nline 3\n", { mode: 0o600 })
    writeLocalRecord(configDir, { origin: "http://localhost:1", data: dataDir, port: 1, service: "process" })

    const logs = await runJv(["up", "--logs", "--lines", "2", "--json"], { HOME: dir.path, MEHEN_HOME: configDir })
    expect(logs.code).toBe(EXIT.ok)
    expect(JSON.parse(logs.stdout)).toMatchObject({ lines: 2, text: "line 2\nline 3" })
  })

  test("agentLines surfaces per-agent setup skip reasons and guard warnings", () => {
    const lines = agentLines(
      { agents: [{ name: "claude-code", mcp: "added" }, { name: "codex", mcp: "skipped", reason: "foreign entry" }] },
      null,
      "guard failed to write",
    )
    expect(lines).toContain("claude-code: wired")
    expect(lines).toContain("codex: not wired (foreign entry)")
    expect(lines).toContain("Guard warning: guard failed to write")
  })

  test("mehen up --json fails with actionable error when bootstrap file is missing or loose while vault needs signup", async () => {
    const dataDir = join(dir.path, "vault-missing-boot")
    const configDir = join(dir.path, "config-missing-boot")
    mkdirSync(dataDir, { mode: 0o700 })
    mkdirSync(configDir, { mode: 0o700 })
    writeFileSync(join(dataDir, "instance"), "inst_noboot12345\n", { mode: 0o600 })
    writeFileSync(join(dataDir, "local-control.token"), "ctrl_tok_noboot\n", { mode: 0o600 })

    const server: ReturnType<typeof Bun.serve> = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req): Response {
        if (new URL(req.url).pathname === "/local/v1/state") {
          return Response.json({
            origin: `http://localhost:${server.port}`,
            instance: "inst_noboot12345",
            accounts: false,
            bootstrap: true,
            custody: "file",
            version: "0.4.0",
            workspaces: [],
          })
        }
        return new Response("Not found", { status: 404 })
      },
    })
    try {
      const res = await runJv(["up", "--json", "--port", String(server.port), "--data", dataDir], {
        HOME: dir.path,
        MEHEN_HOME: configDir,
        MEHEN_BROWSER: "none",
      })
      expect(res.code).toBe(EXIT.error)
      const lines = res.stdout.trim().split("\n").map((l) => JSON.parse(l) as Record<string, unknown>)
      const err = lines.at(-1)!
      expect(err.error).toBe("failed")
      expect(String(err.message)).toContain("Cannot read a private bootstrap code")
    } finally {
      server.stop(true)
    }
  })

  test("mehen up --remove preserves Linux keyring while data dir exists (prevents root-key loss)", async () => {
    const configDir = join(dir.path, "config-keep-keyring")
    const dataDir = join(dir.path, "vault-keep-keyring")
    const fakeBin = join(dir.path, "fake-bin")
    const sentinel = join(dir.path, "secret-tool-called")
    mkdirSync(configDir, { mode: 0o700 })
    mkdirSync(dataDir, { mode: 0o700 })
    mkdirSync(fakeBin, { mode: 0o700 })
    writeFileSync(join(dataDir, "keys.keyring"), "id=1\n", { mode: 0o600 })
    writeFileSync(join(fakeBin, "secret-tool"), `#!/bin/sh\necho called > '${sentinel}'\n`, { mode: 0o755 })
    writeLocalRecord(configDir, { origin: "http://localhost:1", data: dataDir, port: 1, service: "process" })

    const res = await runJv(["up", "--remove", "--json"], {
      HOME: dir.path,
      MEHEN_HOME: configDir,
      PATH: `${fakeBin}:${process.env.PATH ?? "/usr/bin:/bin"}`,
    })
    expect(res.code).toBe(EXIT.ok)
    expect(JSON.parse(res.stdout)).toEqual({ event: "done", removed: true, service: "process", data: dataDir })
    expect(existsSync(sentinel)).toBe(false)
    expect(existsSync(join(dataDir, "keys.keyring"))).toBe(true)
  })
})
