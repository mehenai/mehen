// Append-only local guard event log, <MEHEN_HOME root>/guard-events.jsonl:
// records one non-secret JSON line per guard deny or warn decision so audits
// and local status surfaces can inspect guard activity without ever storing
// secrets, commands, file contents or paths.
//
// The file is 0600 in the private root and opened with O_NOFOLLOW so a symlink
// planted at its path is refused. Over 1 MiB, it keeps its newest half.

import { closeSync, constants, fstatSync, fchmodSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, writeSync } from "node:fs"
import { dirname, join } from "node:path"
import { randomId } from "@mehen/protocol/bytes"
import { z } from "zod"

export const GUARD_LOG_FILE = "guard-events.jsonl"
export const GUARD_LOG_MAX_BYTES = 1024 * 1024

export const GuardEventSchema = z.strictObject({
  at: z.iso.datetime(),
  harness: z.string().min(1).max(32),
  tool: z.enum(["read", "write", "shell", "other"]),
  rule: z.enum(["secret-file", "secret-in-command", "secret-in-write"]),
  action: z.enum(["deny", "warn"]),
})
export type GuardEvent = z.infer<typeof GuardEventSchema>

export function guardLogPath(root: string): string {
  return join(root, GUARD_LOG_FILE)
}

function notRegular(path: string): Error {
  return new Error(`${path} is not a regular file`)
}

function keepNewestHalfSync(path: string): void {
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW)
  let bytes: Buffer
  try {
    if (!fstatSync(fd).isFile()) throw notRegular(path)
    bytes = readFileSync(fd)
  } finally {
    closeSync(fd)
  }
  const tail = bytes.subarray(Math.max(0, bytes.length - GUARD_LOG_MAX_BYTES / 2))
  const kept = tail.subarray(tail.indexOf(0x0a) + 1)
  const temp = `${path}.${randomId("tmp", 6)}`
  const out = openSync(temp, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600)
  try {
    writeSync(out, kept)
  } finally {
    closeSync(out)
  }
  try {
    renameSync(temp, path)
  } catch (error) {
    rmSync(temp, { force: true })
    throw error
  }
}

export function appendGuardLog(path: string, event: GuardEvent): void {
  const line = `${JSON.stringify(GuardEventSchema.parse(event))}\n`
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
  const fd = openSync(path, constants.O_WRONLY | constants.O_APPEND | constants.O_CREAT | constants.O_NOFOLLOW, 0o600)
  let size: number
  try {
    const info = fstatSync(fd)
    if (!info.isFile()) throw notRegular(path)
    if ((info.mode & 0o077) !== 0) fchmodSync(fd, 0o600)
    writeSync(fd, line)
    size = fstatSync(fd).size
  } finally {
    closeSync(fd)
  }
  if (size > GUARD_LOG_MAX_BYTES) keepNewestHalfSync(path)
}

export function readGuardLog(path: string): GuardEvent[] {
  let bytes: Buffer
  try {
    const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW)
    try {
      if (!fstatSync(fd).isFile()) throw notRegular(path)
      bytes = readFileSync(fd)
    } finally {
      closeSync(fd)
    }
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return []
    throw error
  }
  const events: GuardEvent[] = []
  for (const line of bytes.toString("utf8").split("\n")) {
    if (line === "") continue
    try {
      const parsed = GuardEventSchema.safeParse(JSON.parse(line))
      if (parsed.success) events.push(parsed.data)
    } catch {
      continue
    }
  }
  return events
}
