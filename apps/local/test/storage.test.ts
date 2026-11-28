// The stand-ins hold to what the vault relies on from Cloudflare: deleteAll
// is all or nothing, an alarm survives a restart and is retried, a failed
// first open leaves nothing behind, and cursors read as SqlStorage's do.

import { afterEach, describe, expect, test } from "bun:test"
import { Database } from "bun:sqlite"
import { createHash } from "node:crypto"
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, statSync, symlinkSync } from "node:fs"
import { homedir, tmpdir } from "node:os"
import { join } from "node:path"
import { LocalD1 } from "../src/d1.ts"
import { LocalNamespace, type LocalObjectState } from "../src/durable-objects.ts"
import { LocalSqlStorage, statementCount } from "../src/sql-storage.ts"

const base = process.env.TMPDIR && process.env.TMPDIR !== "/tmp" ? tmpdir() : join(homedir(), ".cache")
const made: string[] = []
const namespaces: LocalNamespace<object, object>[] = []
function scratch(): string {
  const dir = mkdtempSync(join(base, "mehen-storage-"))
  made.push(dir)
  return dir
}
afterEach(() => {
  for (const ns of namespaces.splice(0)) ns.close()
  for (const dir of made.splice(0)) rmSync(dir, { recursive: true, force: true })
})

class Counter {
  static fires: string[] = []
  static failFirst = 0
  readonly state: LocalObjectState
  constructor(state: LocalObjectState) {
    this.state = state
    state.storage.sql.exec("CREATE TABLE IF NOT EXISTS n (v INTEGER)")
  }
  async arm(at: number): Promise<void> {
    await this.state.storage.setAlarm(at)
  }
  async next(): Promise<number | null> {
    return this.state.storage.getAlarm()
  }
  async alarm(): Promise<void> {
    if (Counter.failFirst > 0) {
      Counter.failFirst--
      throw new Error("not yet")
    }
    Counter.fires.push(this.state.id.name)
  }
}

function namespace(dir: string, cls: new (state: LocalObjectState) => object = Counter): LocalNamespace<object, object> {
  const ns = new LocalNamespace<object, object>(dir, "Test", cls as never)
  ns.bind({})
  namespaces.push(ns)
  return ns
}

describe("alarms", () => {
  test("an alarm set before a restart fires after it", async () => {
    Counter.fires = []
    const dir = scratch()
    const first = namespace(dir)
    await (first.getByName("a") as unknown as Counter).arm(Date.now() + 150)
    first.close()
    const second = namespace(dir)
    expect(second.resumeAlarms()).toBe(1)
    await Bun.sleep(400)
    expect(Counter.fires).toEqual(["a"])
    expect(await (second.getByName("a") as unknown as Counter).next()).toBeNull()
  })

  test("a failing handler is retried, and the alarm is spent once it succeeds", async () => {
    Counter.fires = []
    Counter.failFirst = 1
    const ns = namespace(scratch())
    await (ns.getByName("b") as unknown as Counter).arm(Date.now())
    await Bun.sleep(150)
    expect(Counter.fires).toEqual([])
    expect(await (ns.getByName("b") as unknown as Counter).next()).not.toBeNull()
    await Bun.sleep(2300)
    expect(Counter.fires).toEqual(["b"])
    expect(await (ns.getByName("b") as unknown as Counter).next()).toBeNull()
  }, 10_000)
})

describe("deleteAll", () => {
  test("drops every table at once, references or not, and clears the alarm", async () => {
    class Linked {
      readonly state: LocalObjectState
      constructor(state: LocalObjectState) {
        this.state = state
        state.storage.sql.exec("CREATE TABLE IF NOT EXISTS early (v TEXT); CREATE TABLE IF NOT EXISTS parent (id TEXT PRIMARY KEY); CREATE TABLE IF NOT EXISTS child (p TEXT REFERENCES parent(id)); CREATE INDEX IF NOT EXISTS child_p ON child (p)")
      }
      async fill(): Promise<void> {
        this.state.storage.sql.exec("INSERT INTO early VALUES ('x')")
        this.state.storage.sql.exec("INSERT INTO parent VALUES ('p1')")
        this.state.storage.sql.exec("INSERT INTO child VALUES ('p1')")
        await this.state.storage.setAlarm(Date.now() + 60_000)
      }
      async wipe(): Promise<void> {
        await this.state.storage.deleteAll()
      }
      async tables(): Promise<string[]> {
        return this.state.storage.sql.exec<{ name: string }>("SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY name").toArray().map((r) => r.name)
      }
      async alarmAt(): Promise<number | null> {
        return this.state.storage.getAlarm()
      }
    }
    const ns = namespace(scratch(), Linked as never)
    const object = ns.getByName("linked") as unknown as Linked
    await object.fill()
    await object.wipe()
    expect(await object.tables()).toEqual([])
    expect(await object.alarmAt()).toBeNull()
  })
})

describe("the first open", () => {
  test("a constructor that throws leaves no half-made object, and the next open starts clean", async () => {
    let fail = true
    class Fragile {
      constructor(state: LocalObjectState) {
        state.storage.sql.exec("CREATE TABLE marker (v INTEGER)")
        if (fail) throw new Error("migration failed")
        state.storage.sql.exec("INSERT INTO marker VALUES (1)")
      }
      async count(): Promise<number> {
        return 0
      }
    }
    const dir = scratch()
    const ns = namespace(dir, Fragile as never)
    await expect((ns.getByName("f") as unknown as Fragile).count()).rejects.toThrow("migration failed")
    fail = false
    expect(await (ns.getByName("f") as unknown as Fragile).count()).toBe(0)
  })
})

describe("cursors", () => {
  const sql = () => {
    const db = new Database(":memory:")
    db.run("CREATE TABLE t (a INTEGER, b TEXT); INSERT INTO t VALUES (1, 'x'), (2, 'y'), (3, 'z')")
    return new LocalSqlStorage(db)
  }

  test("raw and toArray share one position", () => {
    const cursor = sql().exec<{ a: number; b: string }>("SELECT a, b FROM t ORDER BY a")
    expect(cursor.raw().next().value).toEqual([1, "x"])
    expect(cursor.toArray()).toEqual([{ a: 2, b: "y" }, { a: 3, b: "z" }])
  })

  test("raw keeps duplicate column names apart", () => {
    expect([...sql().exec("SELECT 1 AS x, 2 AS x").raw()]).toEqual([[1, 2]])
  })

  test("several statements with bindings are refused rather than run differently", () => {
    expect(() => sql().exec("INSERT INTO t VALUES (?, 'q'); SELECT * FROM t", 4)).toThrow(/one statement at a time/)
    expect(statementCount("CREATE TRIGGER tr AFTER INSERT ON t BEGIN UPDATE t SET b = 'a;b'; DELETE FROM t WHERE a = 0; END; SELECT 1")).toBe(2)
    expect(statementCount("SELECT ';' -- a; comment\n")).toBe(1)
  })
})

test("an object's database files stay where the namespace keeps them", () => {
  const dir = scratch()
  const ns = namespace(dir)
  void ns.getByName("files")
  expect(existsSync(join(dir, "objects", "Test"))).toBe(true)
})

describe("hardened storage & durability", () => {
  test("a 30-day alarm (> 2^31 - 1 ms) clamps setTimeout and never busy-spins", async () => {
    Counter.fires = []
    Counter.failFirst = 0
    const ns = namespace(scratch())
    const thirtyDaysOut = Date.now() + 30 * 86_400_000
    await (ns.getByName("rule30d") as unknown as Counter).arm(thirtyDaysOut)
    await Bun.sleep(60)
    expect(Counter.fires).toEqual([])
    expect(await (ns.getByName("rule30d") as unknown as Counter).next()).toBe(thirtyDaysOut)
  })

  test("blockConcurrencyWhile strictly serializes concurrent async closures in FIFO order", async () => {
    const trace: string[] = []
    class Serial {
      constructor(private readonly state: LocalObjectState) {}
      async work(label: string, ms: number): Promise<string> {
        return this.state.blockConcurrencyWhile(async () => {
          trace.push(`enter:${label}`)
          await Bun.sleep(ms)
          trace.push(`exit:${label}`)
          return label
        })
      }
    }
    const ns = namespace(scratch(), Serial as never)
    const obj = ns.getByName("serial") as unknown as Serial
    const results = await Promise.all([obj.work("a", 40), obj.work("b", 10), obj.work("c", 5)])
    expect(results).toEqual(["a", "b", "c"])
    expect(trace).toEqual(["enter:a", "exit:a", "enter:b", "exit:b", "enter:c", "exit:c"])
  })

  test("LRU eviction bounds open SQLite handles while still waking evicted objects for due alarms", async () => {
    Counter.fires = []
    Counter.failFirst = 0
    const dir = scratch()
    const ns = new LocalNamespace<object, object>(dir, "LruTest", Counter as never, 2)
    ns.bind({})
    namespaces.push(ns)
    await (ns.getByName("first") as unknown as Counter).arm(Date.now() + 120)
    expect(ns.openCount).toBe(1)
    await (ns.getByName("second") as unknown as Counter).next()
    expect(ns.openCount).toBe(2)
    // Opening a third object evicts "first" (LRU) while preserving its alarm timer.
    await (ns.getByName("third") as unknown as Counter).next()
    expect(ns.openCount).toBe(2)
    await Bun.sleep(250)
    expect(Counter.fires).toEqual(["first"])
  })

  test("D1 and DO SQLite enforce FULL synchronous, 5000ms busy_timeout, foreign_keys ON, and 0600 permissions", async () => {
    const dir = scratch()
    const d1Path = join(dir, "directory.sqlite")
    const d1 = new LocalD1(d1Path)
    expect((d1.db.query("PRAGMA journal_mode").get() as { journal_mode: string }).journal_mode.toLowerCase()).toBe("wal")
    expect((d1.db.query("PRAGMA synchronous").get() as { synchronous: number }).synchronous).toBe(2)
    expect((d1.db.query("PRAGMA busy_timeout").get() as { timeout: number }).timeout).toBe(5000)
    expect((d1.db.query("PRAGMA foreign_keys").get() as { foreign_keys: number }).foreign_keys).toBe(1)
    expect(statSync(d1Path).mode & 0o777).toBe(0o600)
    d1.db.close()

    class Probe {
      constructor(private readonly state: LocalObjectState) {}
      async pragmas(): Promise<{ sync: number; busy: number; fk: number }> {
        const sync = this.state.storage.sql.exec<{ synchronous: number }>("PRAGMA synchronous").one().synchronous
        const busy = this.state.storage.sql.exec<{ timeout: number }>("PRAGMA busy_timeout").one().timeout
        const fk = this.state.storage.sql.exec<{ foreign_keys: number }>("PRAGMA foreign_keys").one().foreign_keys
        return { sync, busy, fk }
      }
    }
    const ns = namespace(dir, Probe as never)
    expect(await (ns.getByName("p") as unknown as Probe).pragmas()).toEqual({ sync: 2, busy: 5000, fk: 1 })
    const sqliteFiles = readdirSync(join(dir, "objects", "Test")).filter((f) => f.includes(".sqlite") && !f.endsWith(".alarm"))
    expect(sqliteFiles.length).toBeGreaterThan(0)
    for (const file of sqliteFiles) {
      expect(statSync(join(dir, "objects", "Test", file)).mode & 0o777).toBe(0o600)
    }
  })

  test("drainAndClose waits for pending waitUntil work before closing SQLite", async () => {
    let finished = false
    class AsyncJob {
      constructor(private readonly state: LocalObjectState) {
        state.storage.sql.exec("CREATE TABLE IF NOT EXISTS log (v TEXT)")
      }
      async kick(): Promise<void> {
        this.state.waitUntil(
          (async () => {
            await Bun.sleep(40)
            this.state.storage.sql.exec("INSERT INTO log VALUES ('done')")
            finished = true
          })(),
        )
      }
    }
    const ns = namespace(scratch(), AsyncJob as never)
    await (ns.getByName("job") as unknown as AsyncJob).kick()
    await ns.drainAndClose()
    expect(finished).toBe(true)
  })

  test("refuses dangling symlinks at D1 sqlite/wal/shm and DO sqlite/name targets without creating symlink targets", async () => {
    const dir = scratch()
    const outsideTarget = join(dir, "never-create-me")

    // D1 main, -wal, and -shm dangling symlinks.
    for (const suffix of ["", "-wal", "-shm"]) {
      const sub = join(dir, `d1${suffix || "-main"}`)
      mkdirSync(sub, { mode: 0o700 })
      const d1Path = join(sub, "directory.sqlite")
      symlinkSync(outsideTarget, `${d1Path}${suffix}`)
      expect(() => new LocalD1(d1Path)).toThrow(/not a plain file/)
      expect(existsSync(outsideTarget)).toBe(false)
    }

    // DO .sqlite and .name dangling symlinks.
    for (const ext of [".sqlite", ".name"]) {
      const sub = join(dir, `do-${ext.slice(1)}`)
      const objDir = join(sub, "objects", "Test")
      mkdirSync(objDir, { recursive: true, mode: 0o700 })
      const key = createHash("sha256").update("victim-obj").digest("hex")
      symlinkSync(outsideTarget, join(objDir, `${key}${ext}`))
      const ns = namespace(sub)
      await expect((ns.getByName("victim-obj") as unknown as Counter).next()).rejects.toThrow(/not a plain file/)
      expect(existsSync(outsideTarget)).toBe(false)
    }
  })

  test("opening an object before a resumed or evicted alarm is due preserves the alarm and fires it once", async () => {
    // Case 1: restart -> resumeAlarms() -> RPC opens object before alarm fires.
    Counter.fires = []
    Counter.failFirst = 0
    const dir1 = scratch()
    const first = namespace(dir1)
    await (first.getByName("restart-obj") as unknown as Counter).arm(Date.now() + 200)
    first.close()
    const second = namespace(dir1)
    expect(second.resumeAlarms()).toBe(1)
    // Open the object via RPC before the alarm is due; previously clearEvictedAlarm dropped it!
    expect(await (second.getByName("restart-obj") as unknown as Counter).next()).not.toBeNull()
    await Bun.sleep(380)
    expect(Counter.fires).toEqual(["restart-obj"])
    expect(await (second.getByName("restart-obj") as unknown as Counter).next()).toBeNull()

    // Case 2: LRU eviction -> RPC re-opens evicted object before alarm fires.
    Counter.fires = []
    const dir2 = scratch()
    const lru = new LocalNamespace<object, object>(dir2, "LruReopen", Counter as never, 2)
    lru.bind({})
    namespaces.push(lru)
    await (lru.getByName("evicted-obj") as unknown as Counter).arm(Date.now() + 220)
    await (lru.getByName("other-1") as unknown as Counter).next()
    await (lru.getByName("other-2") as unknown as Counter).next() // evicts "evicted-obj"
    expect(lru.openCount).toBe(2)
    // Re-open "evicted-obj" via RPC before the alarm is due.
    expect(await (lru.getByName("evicted-obj") as unknown as Counter).next()).not.toBeNull()
    await Bun.sleep(380)
    expect(Counter.fires).toEqual(["evicted-obj"])
    expect(await (lru.getByName("evicted-obj") as unknown as Counter).next()).toBeNull()
  })
})
