// Exclusive non-blocking OS flock(2) lock on `<dataDir>/serve.lock`, shared by
// the local vault server (`host.ts`), encrypted backups (`backup.ts`) and root
// key rotation (`rotate.ts`) without pulling in Bun virtual host modules.

import { dlopen, FFIType } from "bun:ffi"
import { closeSync, constants, fchmodSync, fstatSync, fsyncSync, ftruncateSync, lstatSync, openSync, readSync, rmSync, writeSync } from "node:fs"
import { join, resolve } from "node:path"
import { CliError } from "../../cli/src/errors.ts"

export const LOCK_FILE = "serve.lock"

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

function readLockedPid(fd: number): number | null {
  const buf = Buffer.alloc(64)
  const n = readSync(fd, buf, 0, buf.length, 0)
  const pid = Number(buf.subarray(0, n).toString("utf8").trim())
  return Number.isInteger(pid) && pid > 0 ? pid : null
}

// One server or mutating maintenance process per data directory: uses kernel
// flock(2) on an O_NOFOLLOW 0600 file with inode verification so concurrent
// startups can never race to unlink a live lockfile, and crashed processes
// release their lock automatically.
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
