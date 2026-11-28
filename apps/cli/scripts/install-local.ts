// Compiles standalone `mehen` for this host and installs it cleanly to
// ~/.local/bin/mehen (or --dir <abs path>) with its .mehen.sha256 receipt,
// enabling airgapped / from-source developers to run `mehen up`, `mehen setup`
// and `mehen guard install` without downloading a release binary.
//
//   bun run --cwd apps/cli install:local [--dir <abs path>] [--no-mehen-se]

import { createHash } from "node:crypto"
import { chmod, copyFile, mkdir, readFile, rename, rm } from "node:fs/promises"
import { homedir } from "node:os"
import { isAbsolute, join, resolve } from "node:path"
import { writePrivateAtomic } from "../src/install-state.ts"
import { CLI_DIR, type Target, TARGETS } from "./build.ts"

function hostTarget(): Target {
  const os = process.platform === "darwin" ? "darwin" : process.platform === "linux" ? "linux" : null
  const arch = process.arch === "arm64" ? "arm64" : process.arch === "x64" ? "x64" : null
  const candidate = os && arch ? (`${os}-${arch}` as Target) : null
  if (!candidate || !(TARGETS as readonly string[]).includes(candidate)) {
    throw new Error(`Unsupported host platform/arch: ${process.platform}/${process.arch}`)
  }
  return candidate
}

function parseArgs(argv: string[]): { dir: string; noMehenSe: boolean } {
  let dir = process.env.MEHEN_INSTALL_DIR || join(homedir(), ".local", "bin")
  let noMehenSe = false
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === "--dir") {
      const val = argv[++i]
      if (!val || !isAbsolute(val)) throw new Error("--dir requires an absolute path")
      dir = resolve(val)
    } else if (arg === "--no-mehen-se") {
      noMehenSe = true
    } else {
      throw new Error(`Unknown option: ${arg}. Usage: bun scripts/install-local.ts [--dir <abs path>] [--no-mehen-se]`)
    }
  }
  if (!isAbsolute(dir)) throw new Error("Install directory must be absolute")
  return { dir, noMehenSe }
}

async function runChecked(cmd: string[], cwd: string): Promise<string> {
  const proc = Bun.spawn(cmd, { cwd, stdout: "pipe", stderr: "inherit" })
  const out = await new Response(proc.stdout).text()
  const code = await proc.exited
  if (code !== 0) throw new Error(`${cmd.join(" ")} exited ${code}`)
  return out
}

async function main() {
  const { dir, noMehenSe } = parseArgs(process.argv.slice(2))
  const target = hostTarget()
  const buildArgs = [process.execPath, join(CLI_DIR, "scripts", "build.ts"), "--target", target, ...(noMehenSe ? ["--no-mehen-se"] : [])]
  console.log(`Building standalone mehen (${target})...`)
  await runChecked(buildArgs, CLI_DIR)

  const built = join(CLI_DIR, "dist", `mehen-${target}`)
  console.log(`Smoke-testing ${built}...`)
  const smoke = await runChecked([built, "version", "--json"], CLI_DIR)
  const info = JSON.parse(smoke) as { version?: string; commit?: string }
  if (typeof info.version !== "string") throw new Error("Smoke test did not print version JSON")

  const bytes = await readFile(built)
  const digest = createHash("sha256").update(bytes).digest("hex")

  const previousUmask = process.umask(0o022)
  try {
    await mkdir(dir, { recursive: true, mode: 0o755 })
  } finally {
    process.umask(previousUmask)
  }

  const dest = join(dir, "mehen")
  const temp = join(dir, `.mehen.local-install.${process.pid}`)
  try {
    await copyFile(built, temp)
    await chmod(temp, 0o755)
    await rename(temp, dest)
  } catch (error) {
    await rm(temp, { force: true }).catch(() => {})
    throw error
  }
  await writePrivateAtomic(join(dir, ".mehen.sha256"), `${digest}\n`, 0o644)

  const onPath = (process.env.PATH ?? "").split(":").includes(dir)
  console.log(`Installed mehen ${info.version}${info.commit ? ` (${info.commit})` : ""} to ${dest}`)
  if (!onPath) console.log(`Add ${dir} to PATH, or run: ${dest} up`)
  else console.log("Next: mehen up")
}

if (import.meta.main) {
  await main().catch((error: unknown) => {
    console.error(`install-local: ${error instanceof Error ? error.message : String(error)}`)
    process.exit(1)
  })
}
