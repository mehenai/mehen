import { afterEach, beforeAll, beforeEach, describe, expect, test } from "bun:test"
import { createHash } from "node:crypto"
import { realpathSync } from "node:fs"
import { chmod, mkdir, mkdtemp, readFile, readdir, rm, stat, symlink, utimes, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { canonicalJson } from "../../packages/protocol/src/canonical-json.ts"
import { RELEASE_KEYS } from "../../packages/protocol/src/release-keys.ts"
import { installerKeyLine } from "./keys.ts"

// The test release key, which the installer trusts only for a loopback
// download base (MEHEN_INSTALL_TEST_RELEASE_KEY), and every manifest the
// server gives signed with it the way tools/release/sign.ts signs one: ES256
// over the canonical JSON without `signatures`.
let testKey: CryptoKeyPair
let testSpki = ""
const b64url = (bytes: ArrayBuffer) => Buffer.from(bytes).toString("base64url")
beforeAll(async () => {
  testKey = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair
  testSpki = Buffer.from(await crypto.subtle.exportKey("spki", testKey.publicKey)).toString("base64")
})
async function sign(unsigned: Record<string, unknown>, key: CryptoKey = testKey.privateKey): Promise<string> {
  return b64url(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, new TextEncoder().encode(canonicalJson(unsigned))))
}
// Signed, then laid out as JSON.stringify would, keys in the order given:
// never the canonical bytes, so the installer must rebuild them itself.
let tamper: (manifest: Record<string, unknown>) => Record<string, unknown> = (m) => m
let shape: (manifest: Record<string, unknown>) => Record<string, unknown> = (m) => m
async function signedManifest(given: Record<string, unknown>): Promise<string> {
  const unsigned = shape(given)
  const signatures = mode === "unsigned" ? [] : mode === "other-key" ? [{ keyId: "rk-other", alg: "ES256", signature: await sign(unsigned) }] : [{ keyId: "rk-test", alg: "ES256", signature: await sign(unsigned) }]
  const bad = mode === "bad-signature" ? signatures.map((x) => ({ ...x, signature: `${x.signature.slice(0, 40)}${x.signature[40] === "A" ? "B" : "A"}${x.signature.slice(41)}` })) : signatures
  return JSON.stringify(tamper({ ...unsigned, signatures: bad }), null, 2)
}

// Every run gets a private temporary HOME and install directory and a
// minimal environment: the real HOME, ZDOTDIR and shell files are never
// visible to the script under test.
let root: string
let server: ReturnType<typeof Bun.serve>
let mode = "ok"
let delay = 0
let requests: string[] = []
let raw = new TextEncoder().encode("#!/bin/sh\necho mehen fixture\n")
let gz = Bun.gzipSync(raw)
const hash = (b: Uint8Array) => createHash("sha256").update(b).digest("hex")
const shells = ["sh", ...(Bun.which("dash") ? ["dash"] : [])]
beforeEach(async () => {
  root = realpathSync(await mkdtemp(join(tmpdir(), "mehen-install-")))
  await chmod(root, 0o700)
  mode = "ok"
  delay = 0
  requests = []
  tamper = (m) => m
  shape = (m) => m
  raw = new TextEncoder().encode("#!/bin/sh\necho mehen fixture\n")
  gz = Bun.gzipSync(raw)
  server = Bun.serve({ hostname: "127.0.0.1", port: 0, async fetch(req) {
    const path = new URL(req.url).pathname
    requests.push(path)
    if (mode === "manifest-http") return new Response("No", { status: 404 })
    if (path.endsWith(".json") && mode === "null") return new Response("null")
    if (path.endsWith(".json") && mode === "escaped") return new Response('{"version":"1.2.\\u0033"}')
    if (!path.endsWith(".json") && mode === "binary-http") return new Response("No", { status: 404 })
    if (path.endsWith(".json")) return new Response(await signedManifest({ version: "1.2.3", commit: "a53a3de", builtAt: "2026-10-27", files: ["mehen-linux-x64", "mehen-linux-arm64", "mehen-linux-x64-musl", "mehen-linux-arm64-musl", "mehen-darwin-arm64", "mehen-darwin-x64", "mehen-se"].map(name => ({ name, os: name.includes("linux") ? "linux" : "darwin", arch: "arm64", url: `https://mehen.dev/dl/v1.2.3/${name}.gz`, sha256: mode === "invalid-checksum" ? "bad" : mode === "raw" ? "0".repeat(64) : hash(raw), size: mode === "empty-size" ? "" : mode === "bad-size" ? "2x" : raw.length, gzSha256: mode === "checksum" ? "0".repeat(64) : hash(gz), gzSize: mode === "empty-gzsize" ? "" : gz.length })) }), { headers: { "content-type": "application/json" } })
    if (delay) await Bun.sleep(delay)
    return new Response(mode === "truncated" ? gz.slice(0, 8) : gz)
  } })
})
afterEach(async () => { server.stop(true); await rm(root, { recursive: true, force: true }) })
async function run(shell = "sh", env: Record<string, string> = {}, args: string[] = []) {
  const proc = Bun.spawn([Bun.which(shell)!, resolve(import.meta.dir, "install.sh"), ...args], { env: { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: root, SHELL: "/bin/sh", MEHEN_INSTALL_DIR: join(root, "bin"), MEHEN_DL_BASE: `http://127.0.0.1:${server.port}`, MEHEN_INSTALL_TEST_RELEASE_KEY: `rk-test ${testSpki}`, ...env }, stdout: "pipe", stderr: "pipe" })
  const stdout = await new Response(proc.stdout).text()
  const stderr = await new Response(proc.stderr).text()
  return { code: await proc.exited, stdout, stderr }
}
type Receipt = { v: 1; result: string; version: string | null; path: string; onPath: boolean; env: string | null; rc: { written: string[]; unchanged: string[]; skipped: { path: string; reason: string }[]; advice: string | null } }
function receipt(stdout: string): Receipt {
  const line = stdout.trim().split("\n").at(-1) ?? ""
  expect(line.startsWith("mehen-install: ")).toBe(true)
  return JSON.parse(line.slice("mehen-install: ".length)) as Receipt
}
const bin = () => join(root, "bin")
const left = async () => (await readdir(bin()).catch(() => [] as string[])).filter((n) => n.startsWith(".mehen-update.") || n === ".mehen.update.lock")

for (const shell of shells) {
  test(`${shell}: installs; a second run over the verified install is already-installed and downloads nothing; quiet prints only the receipt`, async () => {
    const first = await run(shell, { MEHEN_VERSION: "1.2.3" })
    expect(first.code).toBe(0)
    expect(first.stdout).toContain(`Next: ${join(bin(), "mehen")} up`)
    expect(first.stdout).toContain("PATH:")
    expect(await readFile(join(bin(), "mehen"))).toEqual(Buffer.from(raw))
    expect(await readFile(join(bin(), ".mehen.sha256"), "utf8")).toBe(`${hash(raw)}\n`)
    expect(receipt(first.stdout)).toMatchObject({ v: 1, result: "installed", version: "1.2.3", path: join(bin(), "mehen"), onPath: false })
    requests = []
    const second = await run(shell, { MEHEN_QUIET: "1" })
    expect(second.code).toBe(0)
    expect(second.stdout.trim().split("\n")).toHaveLength(1)
    expect(receipt(second.stdout)).toMatchObject({ result: "already-installed", version: null, path: join(bin(), "mehen") })
    expect(requests).toEqual([])
    const loud = await run(shell)
    expect(loud.stdout).toContain(`Already installed: mehen at ${join(bin(), "mehen")}. It keeps itself current; ${join(bin(), "mehen")} update --json brings it to the current release now.`)
    expect(await left()).toEqual([])
  })
  for (const failure of ["checksum", "raw", "truncated"]) test(`${shell}: ${failure} leaves the old binary untouched, even forced, and a fresh directory empty`, async () => {
    mode = failure
    expect((await run(shell)).code).toBe(2)
    expect(await readdir(bin())).toEqual([])
    mode = "ok"
    expect((await run(shell)).code).toBe(0)
    mode = failure
    expect((await run(shell, { MEHEN_FORCE: "1" })).code).toBe(2)
    expect(await readFile(join(bin(), "mehen"))).toEqual(Buffer.from(raw))
    expect(await left()).toEqual([])
  })
  test(`${shell}: refuses a foreign target unless forced`, async () => {
    await run(shell)
    await writeFile(join(bin(), "mehen"), "foreign")
    const refused = await run(shell)
    expect(refused.code).toBe(2)
    expect(refused.stderr).toContain("not a verified Mehen install")
    expect(await readFile(join(bin(), "mehen"), "utf8")).toBe("foreign")
    const forced = await run(shell, { MEHEN_FORCE: "1" })
    expect(forced.code).toBe(0)
    expect(receipt(forced.stdout).result).toBe("forced")
    expect(await readFile(join(bin(), ".mehen.previous"), "utf8")).toBe("foreign")
  })
  test(`${shell}: --force replaces a verified install and says forced; the old binary becomes .mehen.previous`, async () => {
    await run(shell)
    const before = new Uint8Array(raw)
    raw = new TextEncoder().encode("#!/bin/sh\necho newer fixture\n")
    gz = Bun.gzipSync(raw)
    const forced = await run(shell, {}, ["--force"])
    expect(forced.code).toBe(0)
    expect(receipt(forced.stdout)).toMatchObject({ result: "forced", version: "1.2.3" })
    expect(await readFile(join(bin(), "mehen"))).toEqual(Buffer.from(raw))
    expect(await readFile(join(bin(), ".mehen.previous"))).toEqual(Buffer.from(before))
    // The installer never writes .mehen.previous.json.
    expect(await readdir(bin())).not.toContain(".mehen.previous.json")
  })
  test(`${shell}: refuses unsupported platform and architecture and missing hash tool`, async () => {
    const tools = join(root, "tools")
    await Bun.$`mkdir -p ${tools}`.quiet()
    const uname = join(tools, "uname")
    await writeFile(uname, "#!/bin/sh\necho Windows_NT\n"); await chmod(uname, 0o755)
    expect((await run(shell, { PATH: tools })).stderr).toContain("Unsupported platform")
    await writeFile(uname, '#!/bin/sh\nif [ "$1" = -s ]; then echo Linux; else echo riscv; fi\n')
    expect((await run(shell, { PATH: tools })).stderr).toContain("Unsupported architecture")
    await writeFile(uname, '#!/bin/sh\nif [ "$1" = -s ]; then echo Linux; else echo x86_64; fi\n')
    expect((await run(shell, { PATH: tools })).stderr).toContain("checksum tool is required")
  })
  test(`${shell}: Rosetta installs the arm64 binary, one file, no helper`, async () => {
    const tools = join(root, "tools")
    await Bun.$`mkdir -p ${tools}`.quiet()
    await writeFile(join(tools, "uname"), '#!/bin/sh\nif [ "$1" = -s ]; then echo Darwin; else echo x86_64; fi\n')
    await writeFile(join(tools, "sysctl"), '#!/bin/sh\necho 1\n')
    await chmod(join(tools, "uname"), 0o755); await chmod(join(tools, "sysctl"), 0o755)
    expect((await run(shell, { PATH: `${tools}:${process.env.PATH}` })).code).toBe(0)
    expect(requests.filter((p) => p.endsWith(".gz"))).toEqual(["/v1.2.3/mehen-darwin-arm64.gz"])
    expect(await readdir(bin())).not.toContain("mehen-se")
  })
}

test("installer JSON escapes an install directory containing shell and JSON metacharacters", async () => {
  const path = join(root, "a'b\\c\"d bin")
  const result = await run("sh", { MEHEN_INSTALL_DIR: path, MEHEN_QUIET: "1" })
  expect(result.stderr).toBe("")
  expect(result.code).toBe(0)
  expect(receipt(result.stdout)).toMatchObject({ result: "installed", version: "1.2.3", path: join(path, "mehen"), env: join(path, ".mehen.env") })
  // The env file quotes the directory so a sourcing shell gets it verbatim.
  const sourced = Bun.spawnSync(["/bin/sh", "-c", `. '${join(path, ".mehen.env").replaceAll("'", "'\\''")}'; printf '%s' "$PATH"`], { env: { PATH: "/usr/bin:/bin" } })
  expect(sourced.stdout.toString()).toBe(`${path}:/usr/bin:/bin`)
})
test("a directory target is refused even with force", async () => {
  await mkdir(join(root, "bin/mehen"), { recursive: true })
  expect((await run("sh", { MEHEN_FORCE: "1" })).stderr).toContain("is a directory")
})

for (const shell of shells) {
  test(`${shell}: refuses no curl, unsafe base, bad version and relative destination`, async () => {
    const tools = join(root, "tools")
    await mkdir(tools)
    await writeFile(join(tools, "uname"), '#!/bin/sh\nif [ "$1" = -s ]; then echo Darwin; else echo arm64; fi\n')
    await chmod(join(tools, "uname"), 0o755)
    await symlink(Bun.which("shasum")!, join(tools, "shasum"))
    expect((await run(shell, { PATH: tools })).stderr).toContain("curl is required")
    expect((await run(shell, { MEHEN_DL_BASE: "http://example.com" })).stderr).toContain("must use https")
    expect((await run(shell, { MEHEN_VERSION: "1.0;rm" })).stderr).toContain("Invalid MEHEN_VERSION")
    expect((await run(shell, { MEHEN_VERSION: "1.2.4" })).stderr).toContain("does not match")
    expect((await run(shell, { MEHEN_INSTALL_DIR: "relative" })).stderr).toContain("must be absolute")
    expect((await run(shell, {}, ["--bogus"])).stderr).toContain("Unknown option --bogus")
  })
  for (const [failure, message] of [
    ["null", "Invalid release manifest"], ["escaped", "Invalid release manifest"],
    ["empty-size", "Invalid release size"], ["bad-size", "Invalid release size"], ["empty-gzsize", "Invalid release size"],
    ["invalid-checksum", "Invalid release checksum"], ["manifest-http", "Manifest download failed"], ["binary-http", "Binary download failed"],
  ]) test(`${shell}: ${failure} is a refusal before changing the destination`, async () => {
    expect((await run(shell)).code).toBe(0)
    mode = failure!
    const result = await run(shell, { MEHEN_FORCE: "1" })
    expect(result.code).toBe(2)
    expect(result.stderr).toContain(message!)
    expect(await readFile(join(bin(), "mehen"))).toEqual(Buffer.from(raw))
    expect(await left()).toEqual([])
  })
  for (const [machine, arch] of [["x86_64", "x64"], ["aarch64", "arm64"]] as const) test(`${shell}: musl on ${machine} installs mehen-linux-${arch}-musl`, async () => {
    const tools = join(root, "tools")
    const lib = join(root, "lib")
    await mkdir(tools)
    await mkdir(lib)
    await writeFile(join(lib, "libstdc++.so.6"), "")
    await writeFile(join(tools, "uname"), `#!/bin/sh\nif [ "$1" = -s ]; then echo Linux; else echo ${machine}; fi\n`)
    await writeFile(join(tools, "ldd"), '#!/bin/sh\necho "musl libc (x86_64)" >&2\n')
    await writeFile(join(tools, "getconf"), '#!/bin/sh\nexit 1\n')
    for (const name of ["uname", "ldd", "getconf"]) await chmod(join(tools, name), 0o755)
    const result = await run(shell, { PATH: `${tools}:${process.env.PATH}`, MEHEN_INSTALL_TEST_LIBDIRS: `${join(root, "none")} ${lib}` })
    expect(result.stderr).toBe("")
    expect(result.code).toBe(0)
    expect(requests.filter((p) => p.endsWith(".gz"))).toEqual([`/v1.2.3/mehen-linux-${arch}-musl.gz`])
    expect(await readFile(join(bin(), "mehen"))).toEqual(Buffer.from(raw))
  })
  test(`${shell}: musl without libstdc++ is refused before downloading, and says how to install it`, async () => {
    const tools = join(root, "tools")
    await mkdir(tools)
    await writeFile(join(tools, "uname"), '#!/bin/sh\nif [ "$1" = -s ]; then echo Linux; else echo x86_64; fi\n')
    await writeFile(join(tools, "ldd"), '#!/bin/sh\necho "musl libc" >&2\n')
    await writeFile(join(tools, "getconf"), '#!/bin/sh\nexit 1\n')
    for (const name of ["uname", "ldd", "getconf"]) await chmod(join(tools, name), 0o755)
    const result = await run(shell, { PATH: `${tools}:${process.env.PATH}`, MEHEN_INSTALL_TEST_LIBDIRS: join(root, "none") })
    expect(result.code).toBe(2)
    expect(result.stderr).toContain("apk add libstdc++")
    expect(requests).toEqual([])
    expect(await Bun.file(join(root, "bin/mehen")).exists()).toBe(false)
  })
  test(`${shell}: a release without a musl build is refused on musl, before any binary is fetched`, async () => {
    const tools = join(root, "tools")
    const lib = join(root, "lib")
    await mkdir(tools)
    await mkdir(lib)
    await writeFile(join(lib, "libstdc++.so.6"), "")
    await writeFile(join(tools, "uname"), '#!/bin/sh\nif [ "$1" = -s ]; then echo Linux; else echo x86_64; fi\n')
    await writeFile(join(tools, "ldd"), '#!/bin/sh\necho "musl libc" >&2\n')
    await writeFile(join(tools, "getconf"), '#!/bin/sh\nexit 1\n')
    for (const name of ["uname", "ldd", "getconf"]) await chmod(join(tools, name), 0o755)
    shape = (m) => ({ ...m, files: (m.files as { name: string }[]).filter((f) => !f.name.endsWith("-musl")) })
    const result = await run(shell, { PATH: `${tools}:${process.env.PATH}`, MEHEN_INSTALL_TEST_LIBDIRS: lib })
    expect(result.code).toBe(2)
    expect(result.stderr).toContain("Mehen 1.2.3 has no build for musl-based Linux, so nothing was installed.")
    expect(requests.filter((p) => p.endsWith(".gz"))).toEqual([])
    expect(await Bun.file(join(root, "bin/mehen")).exists()).toBe(false)
  })
  test(`${shell}: glibc with the musl package installed is not refused`, async () => {
    const tools = join(root, "tools")
    await mkdir(tools)
    await writeFile(join(tools, "uname"), '#!/bin/sh\nif [ "$1" = -s ]; then echo Linux; else echo x86_64; fi\n')
    await writeFile(join(tools, "ldd"), '#!/bin/sh\necho "musl libc" >&2\n')
    await writeFile(join(tools, "getconf"), '#!/bin/sh\n[ "$1" = GNU_LIBC_VERSION ] && echo "glibc 2.39"\n')
    for (const name of ["uname", "ldd", "getconf"]) await chmod(join(tools, name), 0o755)
    const result = await run(shell, { PATH: `${tools}:${process.env.PATH}` })
    expect(result.code).toBe(0)
    expect(requests.filter((p) => p.endsWith(".gz"))).toEqual(["/v1.2.3/mehen-linux-x64.gz"])
    expect(await Bun.file(join(root, "bin/mehen")).exists()).toBe(true)
  })
}

// The lock first, the decision under it, two rollback
// branches, the previous pair restored byte for byte.
describe("the lock and rollback", () => {
  for (const shell of shells) {
    test(`${shell}: two installers on an absent directory serialise and leave one binary and one receipt`, async () => {
      delay = 300
      const [a, b] = await Promise.all([run(shell), run(shell)])
      const codes = [a.code, b.code].sort()
      expect(codes[0]).toBe(0)
      expect([0, 2]).toContain(codes[1]!)
      if (codes[1] === 2) expect([a, b].find((r) => r.code === 2)!.stderr).toContain("Another mehen update is running")
      expect(await readFile(join(bin(), "mehen"))).toEqual(Buffer.from(raw))
      expect(await readFile(join(bin(), ".mehen.sha256"), "utf8")).toBe(`${hash(raw)}\n`)
      expect(await left()).toEqual([])
    })

    test(`${shell}: an updater holding the lock before the decision makes the installer refuse; nothing is downloaded`, async () => {
      const holder = Bun.spawn(["sleep", "30"])
      try {
        await mkdir(join(bin(), ".mehen.update.lock"), { recursive: true })
        await writeFile(join(bin(), ".mehen.update.lock/owner.json"), JSON.stringify({ pid: holder.pid, boot: "", at: "2020-01-01T00:00:00Z", by: "auto" }))
        const result = await run(shell)
        expect(result.code).toBe(2)
        expect(result.stderr).toContain(`Another mehen update is running (pid ${holder.pid})`)
        expect(requests).toEqual([])
        expect(await readdir(bin())).toEqual([".mehen.update.lock"])
      } finally {
        holder.kill()
      }
    })

    // Kill -0 fails with EPERM for a live process of another
    // user; that pid is alive and its lock is never taken.
    test(`${shell}: a lock held by a live pid of another user (kill -0 says EPERM) is refused, not reaped`, async () => {
      expect(Bun.spawnSync(["/bin/sh", "-c", "kill -0 1"]).exitCode).not.toBe(0)
      await mkdir(join(bin(), ".mehen.update.lock"), { recursive: true })
      const owner = JSON.stringify({ pid: 1, boot: "", at: "2026-10-28T00:00:00Z", by: "auto" })
      await writeFile(join(bin(), ".mehen.update.lock/owner.json"), owner)
      const result = await run(shell)
      expect(result.code).toBe(2)
      expect(result.stderr).toContain("Another mehen update is running (pid 1)")
      expect(await readFile(join(bin(), ".mehen.update.lock/owner.json"), "utf8")).toBe(owner)
      expect(requests).toEqual([])
    })

    test(`${shell}: the installer's lock is a 0700 directory with a 0600 owner file, whatever the umask`, async () => {
      delay = 800
      const installer = Bun.spawn([Bun.which(shell)!, "-c", `umask 000; exec '${Bun.which(shell)}' '${resolve(import.meta.dir, "install.sh")}'`], { env: { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: root, SHELL: "/bin/sh", MEHEN_INSTALL_DIR: bin(), MEHEN_DL_BASE: `http://127.0.0.1:${server.port}`, MEHEN_INSTALL_TEST_RELEASE_KEY: `rk-test ${testSpki}` }, stdout: "pipe", stderr: "pipe" })
      const lock = join(bin(), ".mehen.update.lock")
      for (let i = 0; i < 300 && !(await Bun.file(join(lock, "owner.json")).exists()); i++) await Bun.sleep(10)
      const { stat } = await import("node:fs/promises")
      expect((await stat(lock)).mode & 0o777).toBe(0o700)
      expect((await stat(join(lock, "owner.json"))).mode & 0o777).toBe(0o600)
      expect(await installer.exited).toBe(0)
    })

    test(`${shell}: a lock whose holder is gone is reaped and the install proceeds`, async () => {
      const gone = Bun.spawn(["true"])
      await gone.exited
      await mkdir(join(bin(), ".mehen.update.lock"), { recursive: true })
      await writeFile(join(bin(), ".mehen.update.lock/owner.json"), JSON.stringify({ pid: gone.pid, boot: "", at: new Date().toISOString(), by: "auto" }))
      expect((await run(shell)).code).toBe(0)
      expect(await left()).toEqual([])
    })

    // A lock with no readable owner was left by a process killed between its
    // mkdir and its owner write: taken over once it has stayed so for ten
    // minutes, by the younger of the directory's and owner.json's mtimes.
    test(`${shell}: a lock with no owner older than ten minutes is taken over and the install proceeds`, async () => {
      const lock = join(bin(), ".mehen.update.lock")
      await mkdir(lock, { recursive: true, mode: 0o700 })
      await aged(lock)
      const result = await run(shell)
      expect(result.code).toBe(0)
      expect(receipt(result.stdout).result).toBe("installed")
      expect(await readFile(join(bin(), "mehen"))).toEqual(Buffer.from(raw))
      expect(await left()).toEqual([])
    })

    test(`${shell}: an owner file that does not parse is taken over once it and the lock are older than ten minutes`, async () => {
      const lock = join(bin(), ".mehen.update.lock")
      await mkdir(lock, { recursive: true, mode: 0o700 })
      await writeFile(join(lock, "owner.json"), '{"pid":12')
      await aged(lock)
      const young = await run(shell)
      expect(young.code).toBe(2)
      expect(young.stderr).toContain("Another mehen update is running (pid 12)")
      expect(await readFile(join(lock, "owner.json"), "utf8")).toBe('{"pid":12')
      await aged(join(lock, "owner.json"))
      await aged(lock)
      expect((await run(shell)).code).toBe(0)
      expect(await left()).toEqual([])
    })

    test(`${shell}: a fresh lock with no owner still fails as held, and is left as it is`, async () => {
      const lock = join(bin(), ".mehen.update.lock")
      await mkdir(lock, { recursive: true, mode: 0o700 })
      const result = await run(shell)
      expect(result.code).toBe(2)
      expect(result.stderr).toContain("Another mehen update is running (pid unknown)")
      expect(await readdir(lock)).toEqual([])
      expect(requests).toEqual([])
    })

    test(`${shell}: an old lock with no owner and a reclamation guard still fails as held`, async () => {
      const lock = join(bin(), ".mehen.update.lock")
      await mkdir(join(lock, "reap"), { recursive: true, mode: 0o700 })
      await aged(join(lock, "reap"))
      await aged(lock)
      const result = await run(shell)
      expect(result.code).toBe(2)
      expect(result.stderr).toContain("Another mehen update is running (pid unknown)")
      expect(await readdir(lock)).toEqual(["reap"])
      expect(requests).toEqual([])
    })

    test(`${shell}: an old lock with no owner removed and made again after the installer observed it is held, and left to its new holder`, async () => {
      const lock = join(bin(), ".mehen.update.lock")
      await mkdir(lock, { recursive: true, mode: 0o700 })
      await aged(lock)
      // The new holder's mkdir is made beside the old lock first, so it cannot reuse its inode.
      const hook = `mkdir '${lock}.fresh' && rm -rf '${lock}' && mv '${lock}.fresh' '${lock}'`
      const result = await run(shell, { MEHEN_INSTALL_TEST_AFTER_OBSERVE: hook })
      expect(result.code).toBe(2)
      expect(result.stderr).toContain("Another mehen update is running (pid unknown)")
      expect(await readdir(lock)).toEqual([])
      expect(requests).toEqual([])
    })

    // The reclamation guard is one protocol for the CLI and the
    // installer; an old observation of a dead owner never displaces whoever
    // reclaimed the lock, in either direction.
    test(`${shell}: a CLI that reclaims after the installer observed a stale owner keeps the lock; the installer refuses and a third contender finds it held`, async () => {
      const helper = await lockHelper()
      await staleLock()
      const marker = join(root, "holder-pid")
      const hook = `'${process.execPath}' '${helper}' hold '${bin()}' '${marker}' >/dev/null 2>&1 & while [ ! -s '${marker}' ]; do sleep 0.05; done`
      const result = await run(shell, { MEHEN_INSTALL_TEST_AFTER_OBSERVE: hook })
      const holder = await readFile(marker, "utf8")
      expect(result.code).toBe(2)
      expect(result.stderr).toContain(`Another mehen update is running (pid ${holder})`)
      expect(JSON.parse(await readFile(join(bin(), ".mehen.update.lock/owner.json"), "utf8")).pid).toBe(Number(holder))
      expect(await helperRun(helper, "try")).toBe("held")
      expect(requests).toEqual([])
    })

    test(`${shell}: an installer that reclaimed a stale lock keeps it against a CLI acting on its old observation`, async () => {
      const helper = await lockHelper()
      const observed = await staleLock()
      delay = 1500
      const installer = run(shell)
      const ownerPath = join(bin(), ".mehen.update.lock/owner.json")
      const stale = JSON.parse(await readFile(observed, "utf8")).pid
      for (let i = 0; i < 200; i++) {
        const pid = await readFile(ownerPath, "utf8").then((t) => JSON.parse(t).pid as number, () => null)
        if (pid !== null && pid !== stale) break
        await Bun.sleep(10)
      }
      const before = await readFile(ownerPath, "utf8")
      expect(JSON.parse(before).by).toBe("install")
      expect(await helperRun(helper, "reclaim", observed)).toBe("refused")
      expect(await readFile(ownerPath, "utf8")).toBe(before)
      expect(await helperRun(helper, "try")).toBe("held")
      expect((await installer).code).toBe(0)
      expect(await left()).toEqual([])
    })

    test(`${shell}: a receipt-write failure on a fresh install removes this install's binary and receipt`, async () => {
      const result = await run(shell, { MEHEN_INSTALL_TEST_FAULT: "receipt" })
      expect(result.code).toBe(2)
      expect(result.stderr).toContain("binary and receipt are removed")
      expect(await readdir(bin())).toEqual([])
    })

    test(`${shell}: the same failure over a previous install restores it, its receipt and the pre-transaction previous pair byte for byte`, async () => {
      expect((await run(shell)).code).toBe(0)
      const installedBytes = new Uint8Array(raw)
      await writeFile(join(bin(), ".mehen.previous"), "pre-transaction previous binary")
      await writeFile(join(bin(), ".mehen.previous.json"), '{"version":"0.9.0","keyId":"rk-test"}')
      raw = new TextEncoder().encode("#!/bin/sh\necho newer fixture\n")
      gz = Bun.gzipSync(raw)
      const result = await run(shell, { MEHEN_FORCE: "1", MEHEN_INSTALL_TEST_FAULT: "receipt" })
      expect(result.code).toBe(2)
      expect(result.stderr).toContain("previous mehen and its receipt are restored")
      expect(await readFile(join(bin(), "mehen"))).toEqual(Buffer.from(installedBytes))
      expect(await readFile(join(bin(), ".mehen.sha256"), "utf8")).toBe(`${hash(installedBytes)}\n`)
      expect(await readFile(join(bin(), ".mehen.previous"), "utf8")).toBe("pre-transaction previous binary")
      expect(await readFile(join(bin(), ".mehen.previous.json"), "utf8")).toBe('{"version":"0.9.0","keyId":"rk-test"}')
      expect(await left()).toEqual([])
      // The test fault is honoured only for a loopback base: a refusal for an https base never reaches it.
      const https = await run(shell, { MEHEN_DL_BASE: "https://127.0.0.1:1", MEHEN_FORCE: "1", MEHEN_INSTALL_TEST_FAULT: "receipt" })
      expect(https.stderr).toContain("Manifest download failed")
    })

    test(`${shell}: a directory containing ':' and a HOME with a newline are refused before any write`, async () => {
      const colon = await run(shell, { MEHEN_INSTALL_DIR: join(root, "a:b") })
      expect(colon.code).toBe(2)
      expect(colon.stderr).toContain("must not contain ':'")
      const newline = await run(shell, { MEHEN_INSTALL_DIR: join(root, "x\ny") })
      expect(newline.stderr).toContain("newline")
      expect(await readdir(root)).toEqual([])
      expect(requests).toEqual([])
    })
  }
})

// The CLI side of the lock, run as its own process against the test's
// install directory: `hold <marker>` takes it and holds 2 s, `reclaim
// <observed owner file>` acts on an old observation, `try` takes it once.
async function lockHelper(): Promise<string> {
  const path = join(root, "lock-helper.ts")
  const state = resolve(import.meta.dir, "../../apps/cli/src/install-state.ts")
  await writeFile(path, `import { installation, observeLock, reclaimStale, withInstallLock } from ${JSON.stringify(state)}
const [mode, dir, arg] = process.argv.slice(2)
const install = installation(dir + "/mehen")
if (mode === "hold") process.exit((await withInstallLock(install, "auto", async () => { await Bun.write(arg!, String(process.pid)); await Bun.sleep(2000) }, { wait: false })).ok ? 0 : 3)
if (mode === "reclaim") console.log((await reclaimStale(install, { ...(await observeLock(install))!, text: await Bun.file(arg!).text() }, "auto", "old-observation")) ? "took" : "refused")
if (mode === "try") console.log((await withInstallLock(install, "auto", async () => 1, { wait: false })).ok ? "entered" : "held")
`)
  return path
}
async function helperRun(helper: string, mode: string, arg = ""): Promise<string> {
  const proc = Bun.spawn([process.execPath, helper, mode, bin(), arg], { stdout: "pipe", stderr: "pipe" })
  const out = await new Response(proc.stdout).text()
  await proc.exited
  return out.trim()
}
// Sets a path's mtime eleven minutes back, past the ownerless grace period.
async function aged(path: string): Promise<void> {
  const when = new Date(Date.now() - 11 * 60_000)
  await utimes(path, when, when)
}

// A lock left by a process that is gone; returns a file holding the owner
// record exactly as a contender observed it.
async function staleLock(): Promise<string> {
  const gone = Bun.spawn(["true"])
  await gone.exited
  await mkdir(join(bin(), ".mehen.update.lock"), { recursive: true, mode: 0o700 })
  const text = `${JSON.stringify({ pid: gone.pid, boot: "", at: "2026-10-28T00:00:00Z", by: "auto" })}\n`
  await writeFile(join(bin(), ".mehen.update.lock/owner.json"), text)
  await writeFile(join(root, "observed-owner"), text)
  return join(root, "observed-owner")
}

// Zsh and bash only; every other shell gets advice and no rc file.
describe("PATH persistence", () => {
  const line = () => `[ -f '${join(bin(), ".mehen.env")}' ] && . '${join(bin(), ".mehen.env")}' # mehen`
  for (const shell of shells) {
    test(`${shell}: zsh writes ~/.zshenv, or ZDOTDIR's, once; the env file puts the directory on PATH`, async () => {
      const first = receipt((await run(shell, { SHELL: "/bin/zsh" })).stdout)
      expect(first.rc).toEqual({ written: [join(root, ".zshenv")], unchanged: [], skipped: [], advice: null })
      expect(first.env).toBe(join(bin(), ".mehen.env"))
      expect(await readFile(join(root, ".zshenv"), "utf8")).toBe(`${line()}\n`)
      expect((await readFile(join(bin(), ".mehen.env"), "utf8")).split("\n")[0]).toBe("# mehen env: adds the Mehen install directory to PATH. Written by the Mehen installer; safe to delete.")
      const again = receipt((await run(shell, { SHELL: "/bin/zsh" })).stdout)
      expect(again).toMatchObject({ result: "already-installed", rc: { written: [], unchanged: [join(root, ".zshenv")] } })
      expect(await readFile(join(root, ".zshenv"), "utf8")).toBe(`${line()}\n`)
      const sourced = Bun.spawnSync(["/bin/sh", "-c", `. '${join(root, ".zshenv")}'; printf '%s' "$PATH"`], { env: { PATH: "/usr/bin" } })
      expect(sourced.stdout.toString()).toBe(`${bin()}:/usr/bin`)
      const zdot = join(root, ".config/zsh")
      await mkdir(zdot, { recursive: true, mode: 0o700 })
      expect(receipt((await run(shell, { SHELL: "/bin/zsh", ZDOTDIR: zdot })).stdout).rc.written).toEqual([join(zdot, ".zshenv")])
    })

    test(`${shell}: bash writes ~/.bashrc, the first existing login file, and existing ~/.profile (creating ~/.profile when absent)`, async () => {
      const cases: [string[], string[]][] = [
        [[".bash_profile", ".profile"], [".bashrc", ".bash_profile", ".profile"]],
        [[".bash_login", ".profile"], [".bashrc", ".bash_login", ".profile"]],
        [[".profile"], [".bashrc", ".profile"]],
        [[], [".bashrc", ".profile"]],
      ]
      for (const [present, expected] of cases) {
        for (const name of [".bashrc", ".bash_profile", ".bash_login", ".profile"]) await rm(join(root, name), { force: true })
        await rm(bin(), { recursive: true, force: true })
        for (const name of present) await writeFile(join(root, name), "# mine")
        const r = receipt((await run(shell, { SHELL: "/bin/bash" })).stdout)
        expect(r.rc.written).toEqual(expected.map((name) => join(root, name)))
        // An existing file keeps its content; the line goes on its own line.
        for (const name of present) expect(await readFile(join(root, name), "utf8")).toBe(`# mine\n${line()}\n`)
        for (const other of [".bash_profile", ".bash_login"]) if (!present.includes(other)) expect(await Bun.file(join(root, other)).exists()).toBe(false)
      }
    })

    test(`${shell}: fish auto-configures ~/.config/fish/conf.d/mehen.fish; plain sh gets one advice line and no rc file`, async () => {
      const fishFile = join(root, ".config/fish/conf.d/mehen.fish")
      const fish = receipt((await run(shell, { SHELL: "/usr/bin/fish" })).stdout)
      expect(fish.rc).toEqual({ written: [fishFile], unchanged: [], skipped: [], advice: null })
      expect(await readFile(fishFile, "utf8")).toContain(`fish_add_path -g '${bin()}'`)
      const fishAgain = receipt((await run(shell, { SHELL: "/usr/bin/fish" })).stdout)
      expect(fishAgain.rc).toEqual({ written: [], unchanged: [fishFile], skipped: [], advice: null })
      await rm(join(root, ".config"), { recursive: true, force: true })
      await rm(bin(), { recursive: true, force: true })
      const sh = receipt((await run(shell, { SHELL: "/bin/sh" })).stdout)
      expect(sh.rc).toMatchObject({ written: [], skipped: [], advice: `add . '${join(bin(), ".mehen.env")}' to your shell's start-up file` })
      const files = await readdir(root)
      for (const name of [".zshenv", ".bashrc", ".profile", ".bash_profile", ".config"]) expect(files).not.toContain(name)
    })

    test(`${shell}: --no-rc writes no env or rc file`, async () => {
      const r = receipt((await run(shell, { SHELL: "/bin/zsh" }, ["--no-rc", "--quiet"])).stdout)
      expect(r).toMatchObject({ env: null, rc: { written: [], unchanged: [], skipped: [], advice: null } })
      expect(await readdir(root)).toEqual(["bin"])
      expect((await readdir(bin())).sort()).toEqual([".mehen.sha256", "mehen"])
    })

    test(`${shell}: a symlinked HOME and a symlinked directory inside HOME are unsafe ancestors; the binary still installs`, async () => {
      const real = join(root, "real-home")
      await mkdir(real, { mode: 0o700 })
      const link = join(root, "home-link")
      await symlink(real, link)
      const viaLink = receipt((await run(shell, { HOME: link, SHELL: "/bin/zsh", MEHEN_INSTALL_DIR: join(root, "bin") })).stdout)
      expect(viaLink.rc.skipped).toEqual([{ path: join(link, ".zshenv"), reason: "unsafe ancestor" }])
      expect(await Bun.file(join(real, ".zshenv")).exists()).toBe(false)
      expect(viaLink.result).toBe("installed")
      await mkdir(join(root, "zdot-real"), { mode: 0o700 })
      await symlink(join(root, "zdot-real"), join(root, "zdot-link"))
      const inner = receipt((await run(shell, { SHELL: "/bin/zsh", ZDOTDIR: join(root, "zdot-link") })).stdout)
      expect(inner.rc.skipped).toEqual([{ path: join(root, "zdot-link/.zshenv"), reason: "unsafe ancestor" }])
      expect(await Bun.file(join(root, "zdot-real/.zshenv")).exists()).toBe(false)
    })

    // On macOS a temporary HOME sits under /var, a link to
    // /private/var. HOME's ancestors are walked and written at their real path.
    test(`${shell}: a HOME under a symlinked ancestor gets its shell file at the real path`, async () => {
      const parent = join(root, "parent")
      await mkdir(join(parent, "home"), { recursive: true, mode: 0o700 })
      await symlink(parent, join(root, "parent-link"))
      const home = join(root, "parent-link/home")
      const ok = receipt((await run(shell, { HOME: home, SHELL: "/bin/zsh" })).stdout)
      expect(ok.rc).toEqual({ written: [join(home, ".zshenv")], unchanged: [], skipped: [], advice: null })
      expect(await readFile(join(parent, "home/.zshenv"), "utf8")).toBe(`${line()}\n`)
    })
    test(`${shell}: a HOME under a symlinked ancestor that resolves into a world-writable directory is still refused`, async () => {
      const shared = join(root, "shared")
      await mkdir(join(shared, "home"), { recursive: true, mode: 0o700 })
      await chmod(shared, 0o777)
      await symlink(shared, join(root, "shared-link"))
      const refused = receipt((await run(shell, { HOME: join(root, "shared-link/home"), SHELL: "/bin/zsh" })).stdout)
      expect(refused.result).toBe("installed")
      expect(refused.rc.skipped).toEqual([{ path: join(root, "shared-link/home/.zshenv"), reason: "unsafe ancestor" }])
      expect(await Bun.file(join(shared, "home/.zshenv")).exists()).toBe(false)
    })

    // An external ZDOTDIR's own directory must be this user's and
    // writable by nobody else; the root-owned allowance covers ancestors only.
    test(`${shell}: an external ZDOTDIR: a private user-owned parent is written; root's sticky /tmp, a foreign parent and an unwritable one are skipped and the binary installs`, async () => {
      const outside = realpathSync(await mkdtemp(join(tmpdir(), "mehen-zdot-")))
      try {
        await chmod(outside, 0o700)
        const ok = receipt((await run(shell, { SHELL: "/bin/zsh", ZDOTDIR: outside })).stdout)
        expect(ok.rc.written).toEqual([join(outside, ".zshenv")])
        const shared = realpathSync("/tmp")
        const existed = await Bun.file(join(shared, ".zshenv")).exists()
        const locked = join(outside, "locked")
        await mkdir(locked, { mode: 0o500 })
        for (const [dir, reason] of [[shared, "parent not owned"], ["/usr", "parent not owned"], [locked, "not writable"]] as const) {
          await rm(bin(), { recursive: true, force: true })
          const r = receipt((await run(shell, { SHELL: "/bin/zsh", ZDOTDIR: dir })).stdout)
          expect(r.result).toBe("installed")
          expect(r.rc).toMatchObject({ written: [], skipped: [{ path: join(dir, ".zshenv"), reason }] })
          expect(await readFile(join(bin(), "mehen"))).toEqual(Buffer.from(raw))
        }
        expect(await Bun.file(join(shared, ".zshenv")).exists()).toBe(existed)
        expect(await Bun.file(join(locked, ".zshenv")).exists()).toBe(false)
        await chmod(locked, 0o700)
      } finally {
        await rm(outside, { recursive: true, force: true })
      }
    })

    test(`${shell}: never overwrites a foreign rc or env file: a symlinked rc, a world-writable HOME and a foreign env file are skipped`, async () => {
      await writeFile(join(root, "target"), "# not yours")
      await symlink(join(root, "target"), join(root, ".zshenv"))
      expect(receipt((await run(shell, { SHELL: "/bin/zsh" })).stdout).rc.skipped).toEqual([{ path: join(root, ".zshenv"), reason: "symlink" }])
      expect(await readFile(join(root, "target"), "utf8")).toBe("# not yours")
      await rm(join(root, ".zshenv"))
      await chmod(root, 0o777)
      try {
        expect(receipt((await run(shell, { SHELL: "/bin/zsh" })).stdout).rc.skipped).toEqual([{ path: join(root, ".zshenv"), reason: "unsafe ancestor" }])
      } finally {
        await chmod(root, 0o700)
      }
      await writeFile(join(bin(), ".mehen.env"), "echo someone else's file\n")
      const foreign = receipt((await run(shell, { SHELL: "/bin/zsh" })).stdout)
      expect(foreign).toMatchObject({ env: null, rc: { written: [], skipped: [{ path: join(bin(), ".mehen.env"), reason: "not written by the Mehen installer" }] } })
      expect(await readFile(join(bin(), ".mehen.env"), "utf8")).toBe("echo someone else's file\n")
      expect(await Bun.file(join(root, ".zshenv")).exists()).toBe(false)
    })
  }
})

describe("the manifest's signature, checked before any hash in it", () => {
  const nothingInstalled = async () => {
    expect(await readdir(bin()).catch(() => [] as string[])).toEqual([])
    expect(requests.filter((p) => p.endsWith(".gz"))).toEqual([])
  }

  for (const shell of shells) {
    test(`${shell}: a good signature over a manifest laid out any way installs`, async () => {
      // Keys out of order, extra fields the release tool may add, one that
      // sorts differently with and without its quotes, and a value that is
      // not ASCII: all covered by the signature, all rebuilt byte for byte.
      shape = ({ files, ...rest }) => ({ files, zeta: "z", "a!": "punct", a: "plain", note: "caf\u00e9 \u2713", nested: { b: [1, 2, { y: "y", x: "x" }], a: 0 }, ...rest })
      const good = await run(shell)
      expect(good.stderr).toBe("")
      expect(good.code).toBe(0)
      expect(receipt(good.stdout)).toMatchObject({ result: "installed", version: "1.2.3" })
    })

    test(`${shell}: a manifest changed after signing is refused before any binary is fetched`, async () => {
      tamper = (m) => ({ ...m, files: (m.files as Record<string, unknown>[]).map((f) => ({ ...f, sha256: "f".repeat(64) })) })
      const refused = await run(shell)
      expect(refused.code).toBe(2)
      expect(refused.stderr).toContain("signature does not verify against Mehen's release key (rk-test), so nothing was installed")
      await nothingInstalled()
    })

    for (const [name, words] of [["bad-signature", "signature does not verify"], ["other-key", "signature does not verify"], ["unsigned", "is not signed"]] as const) {
      test(`${shell}: ${name} is refused before any binary is fetched`, async () => {
        mode = name
        const refused = await run(shell)
        expect(refused.code).toBe(2)
        expect(refused.stderr).toContain(words)
        await nothingInstalled()
      })
    }

    test(`${shell}: what the installer cannot rebuild exactly is refused, not guessed at`, async () => {
      for (const odd of [(m: Record<string, unknown>) => ({ ...m, extra: 1.5 }), (m: Record<string, unknown>) => ({ ...m, extra: true }), (m: Record<string, unknown>) => ({ ...m, extra: "line\\nbreak" })]) {
        tamper = odd
        const refused = await run(shell)
        expect(refused.code).toBe(2)
        expect(refused.stderr).toContain("Invalid release manifest")
        await nothingInstalled()
      }
    })
  }

  test("a duplicate key, which JSON.parse would resolve one way and a shell another, is refused", async () => {
    server.stop(true)
    const unsigned = { version: "1.2.3", commit: "a", builtAt: "b", files: [] }
    const body = `{"version":"1.2.3","commit":"a","builtAt":"b","files":[],"version":"9.9.9","signatures":[{"keyId":"rk-test","alg":"ES256","signature":"${await sign(unsigned)}"}]}`
    server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: (req) => { requests.push(new URL(req.url).pathname); return new Response(body) } })
    const refused = await run("sh")
    expect(refused.code).toBe(2)
    expect(refused.stderr).toContain("Invalid release manifest")
  })

  test("the pinned key is the compiled release key, and the real 0.4.0 manifest verifies with it; tampered, it does not", async () => {
    const script = await readFile(resolve(import.meta.dir, "install.sh"), "utf8")
    const pinned = await Promise.all(RELEASE_KEYS.map(installerKeyLine))
    expect(/^release_keys='([^']*)'$/m.exec(script)?.[1]).toBe(pinned.join("\n"))
    const key = RELEASE_KEYS[0]!
    const real = await readFile(resolve(import.meta.dir, "fixtures/manifest-0.4.0.json"), "utf8")
    const serve = (body: string) => {
      server.stop(true)
      requests = []
      server = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: (req) => { const p = new URL(req.url).pathname; requests.push(p); return p.endsWith(".json") ? new Response(body) : new Response("No", { status: 404 }) } })
    }
    // No test key: the pinned one. The signature passes, so the binary is asked for (and refused by this server).
    serve(real)
    const verified = await run("sh", { MEHEN_INSTALL_TEST_RELEASE_KEY: "" })
    expect(verified.stderr).toContain("Binary download failed")
    expect(requests.some((p) => p.endsWith(".gz"))).toBe(true)
    serve(real.replace(/"sha256": "[0-9a-f]/, '"sha256": "0'))
    const tampered = await run("sh", { MEHEN_INSTALL_TEST_RELEASE_KEY: "" })
    expect(tampered.stderr).toContain(`signature does not verify against Mehen's release key (${key.id})`)
    expect(requests.some((p) => p.endsWith(".gz"))).toBe(false)
  })

  test("a signature by any one of several trusted keys is enough, as for the updater", async () => {
    const second = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair
    const secondSpki = Buffer.from(await crypto.subtle.exportKey("spki", second.publicKey)).toString("base64")
    const good = await run("sh", { MEHEN_INSTALL_TEST_RELEASE_KEY: `rk-new ${secondSpki}\nrk-test ${testSpki}` })
    expect(good.code).toBe(0)
    await rm(bin(), { recursive: true, force: true })
    const refused = await run("sh", { MEHEN_INSTALL_TEST_RELEASE_KEY: `rk-new ${secondSpki}` })
    expect(refused.stderr).toContain("release key (rk-new)")
  })

  test("a base that only looks like loopback, with 127.0.0.1:80 as its user name, is not loopback: no test key, no plain http", async () => {
    // A server on another address that answers as the release channel, with
    // a manifest the test key signed. macOS gives lo0 127.0.0.1 alone, so
    // there nothing can listen on 127.0.0.2: an installer that wrongly took
    // the base for loopback then fails to connect rather than installing,
    // which the exit code and the message below still catch.
    const elsewhere = (() => {
      try {
        return Bun.serve({ hostname: "127.0.0.2", port: 0, async fetch(req) {
          requests.push(`elsewhere:${new URL(req.url).pathname}`)
          return fetch(`http://127.0.0.1:${server.port}${new URL(req.url).pathname}`)
        } })
      } catch {
        return null
      }
    })()
    const port = elsewhere?.port ?? server.port
    try {
      for (const base of [`http://127.0.0.1:80@127.0.0.2:${port}`, `http://localhost:1@127.0.0.2:${port}`, `http://127.0.0.1:${port}#@127.0.0.2:${port}`, `http://127.0.0.1:${port}?@x`, `http://127.0.0.1:x${port}`, "http://127.0.0.1", "http://127.0.0.1.example:80", "http://[::1]", "http://localhost.:80"]) {
        requests = []
        const refused = await run("sh", { MEHEN_DL_BASE: base })
        expect({ base, code: refused.code }).toEqual({ base, code: 2 })
        expect(refused.stderr).toContain("must use https")
        expect(requests).toEqual([])
      }
      expect(await readdir(bin()).catch(() => [] as string[])).toEqual([])
    } finally {
      elsewhere?.stop(true)
    }
  })

  test("exactly 127.0.0.1, localhost or [::1] with a numeric port is loopback", async () => {
    for (const base of [`http://127.0.0.1:${server.port}`, `http://localhost:${server.port}/`]) {
      await rm(bin(), { recursive: true, force: true })
      const ok = await run("sh", { MEHEN_DL_BASE: base })
      expect({ base, code: ok.code, stderr: ok.stderr }).toEqual({ base, code: 0, stderr: "" })
    }
    const six = (() => { try { return Bun.serve({ hostname: "::1", port: 0, fetch: (req) => fetch(`http://127.0.0.1:${server.port}${new URL(req.url).pathname}`) }) } catch { return null } })()
    if (six) {
      try {
        await rm(bin(), { recursive: true, force: true })
        const ok = await run("sh", { MEHEN_DL_BASE: `http://[::1]:${six.port}` })
        expect(ok.code).toBe(0)
      } finally {
        six.stop(true)
      }
    }
  })

  test("the test key is never trusted for a download base off loopback", async () => {
    const script = await readFile(resolve(import.meta.dir, "install.sh"), "utf8")
    expect(script).toMatch(/if \[ "\$loopback" = 1 \] && \[ -n "\$\{MEHEN_INSTALL_TEST_RELEASE_KEY:-\}" \]; then release_keys=/)
    expect(script.match(/MEHEN_INSTALL_TEST_RELEASE_KEY/g)).toHaveLength(2)
    expect(script).toMatch(/if \[ "\$loopback" = 1 \] && \[ -n "\$\{MEHEN_INSTALL_TEST_LIBDIRS:-\}" \]; then libdirs=/)
  })

  test("without openssl it stops and says how to get it", async () => {
    const tools = join(root, "tools")
    await mkdir(tools, { recursive: true })
    for (const name of ["uname", "sha256sum", "shasum", "curl", "awk", "sed", "mkdir", "cat", "id", "date", "ls", "tr", "cut", "getconf", "ldd", "grep", "rm", "dirname"]) {
      const at = Bun.which(name)
      if (at) await symlink(at, join(tools, name)).catch(() => undefined)
    }
    const result = await run("sh", { PATH: tools })
    expect(result.code).toBe(2)
    expect(result.stderr).toContain("openssl is required to check the release signature")
  })
})

describe("hardening, --insecure-skip-sig, --up and --uninstall", () => {
  for (const shell of shells) {
    test(`${shell}: creates ~/.local and ~/.local/bin with mode 0755 even under umask 0002`, async () => {
      const targetDir = join(root, ".local/bin")
      const proc = Bun.spawn([Bun.which(shell)!, "-c", `umask 0002; exec '${Bun.which(shell)}' '${resolve(import.meta.dir, "install.sh")}'`], {
        env: { PATH: process.env.PATH ?? "/usr/bin:/bin", HOME: root, SHELL: "/bin/sh", MEHEN_DL_BASE: `http://127.0.0.1:${server.port}`, MEHEN_INSTALL_TEST_RELEASE_KEY: `rk-test ${testSpki}` },
        stdout: "pipe",
        stderr: "pipe",
      })
      expect(await proc.exited).toBe(0)
      expect((await stat(join(root, ".local"))).mode & 0o777).toBe(0o755)
      expect((await stat(targetDir)).mode & 0o777).toBe(0o755)
      expect((await stat(join(targetDir, ".mehen.sha256"))).mode & 0o777).toBe(0o644)
    })

    test(`${shell}: rejects https userinfo and multiline base, ignores ambient MEHEN_INSECURE_SKIP_SIG, and supports explicit --insecure-skip-sig`, async () => {
      for (const bogus of ["http://localhost:80@evil.com/dl", "http://127.0.0.1:80@evil.com/dl", "https://user@example.com/dl", "https://mehen.dev/dl\nhttp://evil.example"]) {
        const res = await run(shell, { MEHEN_DL_BASE: bogus })
        expect(res.code).toBe(2)
        expect(res.stderr).toContain("Download base must use https")
      }
      // Ambient MEHEN_INSECURE_SKIP_SIG=1 must NOT disable signature verification.
      mode = "other-key"
      const envSkip = await run(shell, { MEHEN_INSECURE_SKIP_SIG: "1" })
      expect(envSkip.code).toBe(2)
      expect(envSkip.stderr).toContain("signature does not verify")

      // Explicit --insecure-skip-sig permits unknown-key and unsigned manifests with a warning.
      const flagSkip = await run(shell, {}, ["--insecure-skip-sig"])
      expect(flagSkip.code).toBe(0)
      expect(flagSkip.stderr).toContain("skipping release manifest signature verification (--insecure-skip-sig)")
      await rm(bin(), { recursive: true, force: true })
      mode = "unsigned"
      const unsignedSkip = await run(shell, {}, ["--insecure-skip-sig"])
      expect(unsignedSkip.code).toBe(0)
      expect(unsignedSkip.stderr).toContain("skipping release manifest signature verification (--insecure-skip-sig)")
    })

    test(`${shell}: --uninstall removes rc line with single-quote install dir and skips unsafe ZDOTDIR; fish accepts Linux UPG 0775 ~/.config`, async () => {
      // Single-quote in install_dir puts backslashes ('\'') in rc_line: ENVIRON avoids awk -v unescaping.
      const quotedDir = join(root, "o'brien bin")
      await writeFile(join(root, ".bashrc"), "# keep\n")
      expect((await run(shell, { SHELL: "/bin/bash", MEHEN_INSTALL_DIR: quotedDir })).code).toBe(0)
      expect(await readFile(join(root, ".bashrc"), "utf8")).toContain("# mehen")
      const un = await run(shell, { SHELL: "/bin/bash", MEHEN_INSTALL_DIR: quotedDir }, ["--uninstall"])
      expect(un.code).toBe(0)
      expect(await readFile(join(root, ".bashrc"), "utf8")).toBe("# keep\n")
      expect(un.stdout).toContain("ONLY after backing up credentials and deleting ~/.local/share/mehen/vault")

      // Unsafe world-writable ZDOTDIR is skipped by --uninstall (never creates temp files there).
      const badZdot = join(root, "shared-zdot")
      await mkdir(badZdot, { mode: 0o700 })
      const zfile = join(badZdot, ".zshenv")
      const zline = `[ -f '${join(bin(), ".mehen.env")}' ] && . '${join(bin(), ".mehen.env")}' # mehen`
      await writeFile(zfile, `# keep\n${zline}\n`)
      await chmod(badZdot, 0o777)
      try {
        expect((await run(shell, { SHELL: "/bin/zsh", ZDOTDIR: badZdot }, ["--uninstall"])).code).toBe(0)
        expect(await readFile(zfile, "utf8")).toBe(`# keep\n${zline}\n`)
      } finally {
        await chmod(badZdot, 0o700)
      }

      // Linux UPG 0775 ~/.config works for fish auto-configuration.
      if (process.platform === "linux") {
        const cfg = join(root, ".config")
        await mkdir(cfg, { recursive: true, mode: 0o700 })
        await chmod(cfg, 0o775)
        const fishRes = await run(shell, { SHELL: "/usr/bin/fish" })
        expect(fishRes.code).toBe(0)
        expect(receipt(fishRes.stdout).rc.written).toEqual([join(cfg, "fish/conf.d/mehen.fish")])
      }
    })

    test(`${shell}: refuses sudo into user HOME unless --dir is explicit`, async () => {
      const tools = join(root, "tools")
      await mkdir(tools)
      await writeFile(join(tools, "id"), "#!/bin/sh\necho 0\n")
      await chmod(join(tools, "id"), 0o755)
      const proc = Bun.spawn([Bun.which(shell)!, resolve(import.meta.dir, "install.sh")], {
        env: { PATH: `${tools}:${process.env.PATH}`, HOME: root, SUDO_USER: "sam", SHELL: "/bin/sh", MEHEN_DL_BASE: `http://127.0.0.1:${server.port}`, MEHEN_INSTALL_TEST_RELEASE_KEY: `rk-test ${testSpki}` },
        stdout: "pipe",
        stderr: "pipe",
      })
      const stderr = await new Response(proc.stderr).text()
      expect(await proc.exited).toBe(2)
      expect(stderr).toContain("Refusing to run as root under sudo")
      // Explicit --dir succeeds.
      const explicit = Bun.spawn([Bun.which(shell)!, resolve(import.meta.dir, "install.sh"), "--dir", bin()], {
        env: { PATH: `${tools}:${process.env.PATH}`, HOME: root, SUDO_USER: "sam", SHELL: "/bin/sh", MEHEN_DL_BASE: `http://127.0.0.1:${server.port}`, MEHEN_INSTALL_TEST_RELEASE_KEY: `rk-test ${testSpki}` },
        stdout: "pipe",
        stderr: "pipe",
      })
      expect(await explicit.exited).toBe(0)
    })

    test(`${shell}: post-unpack smoke test rejects broken binary before replacing existing install`, async () => {
      expect((await run(shell)).code).toBe(0)
      const good = new Uint8Array(raw)
      raw = new TextEncoder().encode("#!/bin/sh\nexit 132\n")
      gz = Bun.gzipSync(raw)
      const broken = await run(shell, { MEHEN_FORCE: "1" })
      expect(broken.code).toBe(2)
      expect(broken.stderr).toContain("failed smoke test")
      expect(await readFile(join(bin(), "mehen"))).toEqual(Buffer.from(good))
      expect(await left()).toEqual([])
    })

    test(`${shell}: --version checks installed binary version instead of silently returning already-installed`, async () => {
      raw = new TextEncoder().encode('#!/bin/sh\nif [ "$1" = version ]; then echo \'{"version":"1.2.3"}\'; fi\n')
      gz = Bun.gzipSync(raw)
      expect((await run(shell)).code).toBe(0)
      const same = await run(shell, {}, ["--version", "1.2.3"])
      expect(same.code).toBe(0)
      expect(receipt(same.stdout).result).toBe("already-installed")
      const mismatch = await run(shell, {}, ["--version", "1.2.4"])
      expect(mismatch.code).toBe(2)
      expect(mismatch.stderr).toContain("mehen 1.2.3 is already installed")
      expect(mismatch.stderr).toContain("not 1.2.4")
    })

    test(`${shell}: --up runs mehen up after install and propagates exit code without rollback`, async () => {
      const marker = join(root, "up-ran")
      raw = new TextEncoder().encode(`#!/bin/sh\nif [ "$1" = up ]; then echo ran > '${marker}'; exit 4; fi\necho '{"version":"1.2.3"}'\n`)
      gz = Bun.gzipSync(raw)
      const res = await run(shell, {}, ["--up"])
      expect(res.code).toBe(4)
      expect(await readFile(marker, "utf8")).toBe("ran\n")
      expect(await Bun.file(join(bin(), "mehen")).exists()).toBe(true)
      expect(await left()).toEqual([])
    })

    test(`${shell}: --uninstall removes binary, env file, shell rc lines and fish conf cleanly`, async () => {
      await writeFile(join(root, ".bashrc"), "# keep me\n")
      expect((await run(shell, { SHELL: "/bin/bash" })).code).toBe(0)
      expect((await run(shell, { SHELL: "/usr/bin/fish" })).code).toBe(0)
      const fishFile = join(root, ".config/fish/conf.d/mehen.fish")
      expect(await Bun.file(fishFile).exists()).toBe(true)
      const res = await run(shell, { SHELL: "/bin/bash" }, ["--uninstall"])
      expect(res.code).toBe(0)
      expect(receipt(res.stdout).result).toBe("uninstalled")
      expect(await Bun.file(join(bin(), "mehen")).exists()).toBe(false)
      expect(await Bun.file(join(bin(), ".mehen.sha256")).exists()).toBe(false)
      expect(await Bun.file(join(bin(), ".mehen.env")).exists()).toBe(false)
      expect(await Bun.file(fishFile).exists()).toBe(false)
      expect(await readFile(join(root, ".bashrc"), "utf8")).toBe("# keep me\n")
      expect(await left()).toEqual([])
    })
  }
})
