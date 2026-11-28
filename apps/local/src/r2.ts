// The vault's daily dumps on one machine: an R2 bucket's get and put on a
// folder in the data directory. Like the hosted bucket's lock, an object is
// written once and never overwritten. Old dailies are pruned as the hosted
// lifecycle rule does (35 days), monthlies kept for a year.

import { closeSync, constants, existsSync, fstatSync, lstatSync, mkdirSync, openSync, readdirSync, readFileSync, rmSync } from "node:fs"
import { dirname, join, relative, sep } from "node:path"
import { writeBytesDurablyOnce } from "./durable.ts"

const DAILY_DAYS = 35
const MONTHLY_DAYS = 366
const DAY_MS = 86_400_000
const MAX_LOCAL_OBJECT_BYTES = 128 * 1024 * 1024

type StoredObject = { key: string; size: number; body: ReadableStream<Uint8Array>; arrayBuffer(): Promise<ArrayBuffer> }

export class LocalBucket {
  private readonly dir: string

  constructor(dir: string) {
    this.dir = dir
    mkdirSync(dir, { recursive: true, mode: 0o700 })
  }

  private path(key: string): string {
    const path = join(this.dir, key)
    const rel = relative(this.dir, path)
    if (rel === "" || rel.startsWith("..") || rel.includes(`${sep}..${sep}`)) throw new Error(`backup key ${key} is outside the backup folder`)
    return path
  }

  async get(key: string): Promise<StoredObject | null> {
    const path = this.path(key)
    let fd: number
    try {
      fd = openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0))
    } catch (error) {
      const code = (error as { code?: string }).code
      if (code === "ENOENT") return null
      if (code === "ELOOP") throw new Error(`Refusing to read symlinked backup object ${key}`)
      if (code === "ENXIO") throw new Error(`Refusing to read non-regular backup object ${key}`)
      throw error
    }
    try {
      const info = fstatSync(fd)
      if (!info.isFile()) throw new Error(`Refusing to read non-regular backup object ${key}`)
      if (info.size > MAX_LOCAL_OBJECT_BYTES) {
        const size = info.size
        return {
          key,
          size,
          body: new ReadableStream<Uint8Array>({
            start(controller) {
              controller.error(new Error(`Backup object ${key} exceeds maximum readable size`))
            },
          }),
          arrayBuffer: () => Promise.reject(new Error(`Backup object ${key} exceeds maximum readable size`)),
        }
      }
      const raw = readFileSync(fd)
      const bytes = new Uint8Array(raw.byteLength)
      bytes.set(raw)
      return {
        key,
        size: bytes.byteLength,
        body: new ReadableStream<Uint8Array>({
          start(controller) {
            if (bytes.byteLength > 0) controller.enqueue(bytes)
            controller.close()
          },
        }),
        arrayBuffer: async () => bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength),
      }
    } finally {
      closeSync(fd)
    }
  }

  async put(key: string, value: Uint8Array | ArrayBuffer, _options?: unknown): Promise<{ key: string; size: number }> {
    const path = this.path(key)
    if (existsSync(path)) throw new Error(`backup ${key} already exists and is never overwritten`)
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
    const bytes = value instanceof ArrayBuffer ? new Uint8Array(value) : value
    try {
      writeBytesDurablyOnce(path, bytes)
    } catch (error) {
      if ((error as { code?: string }).code === "EEXIST") throw new Error(`backup ${key} already exists and is never overwritten`)
      throw error
    }
    return { key, size: bytes.length }
  }

  // Removes dailies older than 35 days and monthlies older than a year,
  // judged by when the file was written. Never follows symlinks.
  prune(now = Date.now()): number {
    let removed = 0
    const walk = (dir: string) => {
      for (const name of readdirSync(dir)) {
        const path = join(dir, name)
        const info = lstatSync(path)
        if (info.isSymbolicLink()) continue
        if (info.isDirectory()) walk(path)
        else if (info.isFile() && now - info.mtimeMs > (relative(this.dir, path).split(sep).includes("monthly") ? MONTHLY_DAYS : DAILY_DAYS) * DAY_MS) {
          rmSync(path)
          removed++
        }
      }
    }
    walk(this.dir)
    return removed
  }
}
