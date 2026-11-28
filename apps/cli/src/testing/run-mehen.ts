// Runs `bun src/main.ts` as a real child process, so tests see the exit
// code, stdout bytes and stderr exactly as an agent would. MAIN is the
// test entry that wraps it (main-under-test.ts: the passwd home is the
// child's HOME unless MEHEN_TEST_PASSWD_HOME names another).

import { chmodSync, lstatSync, mkdirSync, realpathSync } from "node:fs"
import { mkdtemp, rm } from "node:fs/promises"
import { homedir, tmpdir } from "node:os"
import { join } from "node:path"
import { assertSafeRoot } from "../home.ts"

export const MAIN = join(import.meta.dir, "main-under-test.ts")

let cachedTempBase: string | null = null

// On Linux, /tmp is mode 1777 (world-writable), which home.ts refuses as an
// ancestor of HOME / MEHEN_HOME. When os.tmpdir() is world-writable, place
// test directories under a private 0700 directory so `bun test apps/cli` works
// out of the box without a custom TMPDIR.
export function safeTempBase(): string {
  if (cachedTempBase !== null) return cachedTempBase
  const sys = tmpdir()
  try {
    const info = lstatSync(realpathSync(sys))
    if ((info.mode & 0o002) === 0) return (cachedTempBase = sys)
  } catch {
    return (cachedTempBase = sys)
  }
  const candidates = [
    process.env.XDG_RUNTIME_DIR ? join(process.env.XDG_RUNTIME_DIR, "mehen-test-tmp") : null,
    process.env.XDG_CACHE_HOME ? join(process.env.XDG_CACHE_HOME, "mehen-test-tmp") : null,
    join(homedir(), ".cache", "mehen-test-tmp"),
  ].filter((p): p is string => p !== null)
  for (const candidate of candidates) {
    try {
      mkdirSync(candidate, { recursive: true, mode: 0o700 })
      chmodSync(candidate, 0o700)
      assertSafeRoot(candidate)
      return (cachedTempBase = candidate)
    } catch {}
  }
  return (cachedTempBase = sys)
}

export type JvResult = { code: number; stdout: string; stderr: string; stdoutBytes: Uint8Array }

// HOME is a fresh empty directory unless the test names one: context
// discovery under ~/.config/mehen must never read this user's own
// enrolments from a test.
export async function runJv(args: string[], env: Record<string, string>, stdin?: string | Uint8Array, cwd?: string): Promise<JvResult> {
  const home = env.HOME === undefined ? await tempDir() : null
  const proc = Bun.spawn([process.execPath, MAIN, ...args], {
    ...(cwd ? { cwd } : {}),
    env: { PATH: process.env.PATH ?? "", HOME: home?.path ?? "", MEHEN_POLL_INTERVAL_MS: "20", ...env },
    stdin: stdin === undefined ? "ignore" : typeof stdin === "string" ? new TextEncoder().encode(stdin) : stdin,
    stdout: "pipe",
    stderr: "pipe",
    timeout: 20_000,
  })
  const [stdoutBytes, stderr] = await Promise.all([new Response(proc.stdout).bytes(), new Response(proc.stderr).text()])
  const code = await proc.exited
  if (home) await home.remove()
  return { code, stdout: new TextDecoder().decode(stdoutBytes), stderr, stdoutBytes }
}

export async function tempDir(): Promise<{ path: string; remove(): Promise<void> }> {
  const path = await mkdtemp(join(safeTempBase(), "mehen-test-"))
  return { path, remove: () => rm(path, { recursive: true, force: true }) }
}

export function jsonLines(text: string): unknown[] {
  return text
    .split("\n")
    .filter((line) => line.trim())
    .map((line) => JSON.parse(line) as unknown)
}
