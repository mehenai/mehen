import { afterEach, describe, expect, test } from "bun:test"
import { Database } from "bun:sqlite"
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs"
import { homedir, tmpdir } from "node:os"
import { join } from "node:path"
import { spawnSync } from "node:child_process"
import {
  LOCAL_BACKUP_FORMAT,
  createLocalBackup,
  restoreLocalBackup,
  verifyLocalBackup,
} from "../src/backup.ts"
import { KEYS_FILE, loadSecrets, type CustodyHost } from "../src/custody.ts"
import { acquireDataLock } from "../src/host.ts"

const base = process.env.TMPDIR && process.env.TMPDIR !== "/tmp" ? tmpdir() : join(homedir(), ".cache")
const made: string[] = []
function scratch(): string {
  const dir = mkdtempSync(join(base, "mehen-backup-"))
  made.push(dir)
  return dir
}

afterEach(() => {
  for (const dir of made.splice(0)) rmSync(dir, { recursive: true, force: true })
})

const FILE_ONLY: CustodyHost = { platform: process.platform, env: {}, helper: null }
const mode = (path: string) => statSync(path).mode & 0o777

async function seedLocalDataDir(root: string, name = "source"): Promise<{ dataDir: string; rootKeyBase64: string }> {
  const dataDir = join(root, name)
  mkdirSync(dataDir, { recursive: true, mode: 0o700 })
  const loaded = await loadSecrets(dataDir, FILE_ONLY)
  const rootKeys = JSON.parse(loaded.secrets.ROOT_KEYS) as Record<string, string>
  const rootKeyBase64 = rootKeys["1"]!

  // Seed directory.sqlite in WAL mode to prove VACUUM INTO snapshots cleanly.
  const dirDb = new Database(join(dataDir, "directory.sqlite"))
  dirDb.exec("PRAGMA journal_mode = WAL;")
  dirDb.exec("CREATE TABLE accounts (id TEXT PRIMARY KEY, name TEXT NOT NULL);")
  dirDb.exec("INSERT INTO accounts(id, name) VALUES ('acc_1', 'Alex'), ('acc_2', 'Sam');")

  // Seed an object SQLite database under objects/WorkspaceVault/.
  const objDir = join(dataDir, "objects", "WorkspaceVault")
  mkdirSync(objDir, { recursive: true, mode: 0o700 })
  const objDb = new Database(join(objDir, "tn_work0001.sqlite"))
  objDb.exec("PRAGMA journal_mode = WAL;")
  objDb.exec("CREATE TABLE audit (seq INTEGER PRIMARY KEY, action TEXT NOT NULL);")
  objDb.exec("INSERT INTO audit(seq, action) VALUES (1, 'relay.allow'), (2, 'mandate.use');")

  writeFileSync(join(dataDir, "config.json"), JSON.stringify({ origin: "http://127.0.0.1:8787" }), { mode: 0o600 })
  writeFileSync(join(dataDir, "control.token"), ["tok", "local", "ephemeral"].join("_"), { mode: 0o600 })

  dirDb.close()
  objDb.close()
  return { dataDir, rootKeyBase64 }
}

describe("local vault encrypted backup, verify, and restore", () => {
  test("creates, verifies, and restores a passphrase-encrypted backup with 0600 perms and integrity checks", async () => {
    const root = scratch()
    const { dataDir } = await seedLocalDataDir(root)
    const outPath = join(root, "vault-backup.mbak")
    const passphrase = ["correct", "horse", "battery", "staple"].join("-")

    const created = await createLocalBackup({ dataDir, outPath, passphrase })
    expect(created.format).toBe(LOCAL_BACKUP_FORMAT)
    expect(created.kdf).toBe("scrypt")
    expect(created.sqliteCount).toBe(2)
    expect(mode(outPath)).toBe(0o600)

    const verified = await verifyLocalBackup(outPath, { passphrase })
    expect(verified.ok).toBe(true)
    expect(verified.kdf).toBe("scrypt")
    expect(verified.entries.map((e) => e.path)).toContain("directory.sqlite")
    expect(verified.entries.map((e) => e.path)).toContain("objects/WorkspaceVault/tn_work0001.sqlite")
    expect(verified.entries.map((e) => e.path)).not.toContain("control.token")
    expect(verified.entries.every((e) => e.integrityOk)).toBe(true)

    // --verify-only mode verifies full decryption + SQLite integrity without touching targetDir.
    const dryTarget = join(root, "dry-target")
    const dry = await restoreLocalBackup(outPath, { targetDir: dryTarget, passphrase, verifyOnly: true })
    expect(dry.verifyOnly).toBe(true)
    expect(dry.restored).toBe(false)
    expect(dry.entries.length).toBe(verified.entries.length)
    expect(existsSync(dryTarget)).toBe(false)

    // Full restore into a fresh directory.
    const restoredDir = join(root, "restored")
    const restored = await restoreLocalBackup(outPath, { targetDir: restoredDir, passphrase })
    expect(restored.verifyOnly).toBe(false)
    expect(restored.restored).toBe(true)
    expect(restored.entries.length).toBe(verified.entries.length)
    expect(mode(join(restoredDir, "directory.sqlite"))).toBe(0o600)

    const dirDb = new Database(join(restoredDir, "directory.sqlite"), { readonly: true })
    expect(dirDb.query("SELECT id, name FROM accounts ORDER BY id").all()).toEqual([
      { id: "acc_1", name: "Alex" },
      { id: "acc_2", name: "Sam" },
    ])
    dirDb.close()

    const objDb = new Database(join(restoredDir, "objects", "WorkspaceVault", "tn_work0001.sqlite"), { readonly: true })
    expect(objDb.query("SELECT seq, action FROM audit ORDER BY seq").all()).toEqual([
      { seq: 1, action: "relay.allow" },
      { seq: 2, action: "mandate.use" },
    ])
    objDb.close()

    // Non-empty target is refused without force: true.
    await expect(restoreLocalBackup(outPath, { targetDir: restoredDir, passphrase })).rejects.toThrow(/overwrite existing vault data/)
    // With force: true, restore succeeds cleanly.
    const forced = await restoreLocalBackup(outPath, { targetDir: restoredDir, passphrase, force: true })
    expect(forced.restored).toBe(true)
  })

  test("supports raw key file and vault ROOT_KEYS HKDF modes, and rejects wrong keys or tampering", async () => {
    const root = scratch()
    const { dataDir } = await seedLocalDataDir(root)

    // 1. Key file mode (hex 32-byte key).
    const keyFile = join(root, "backup.key")
    const rawKey = crypto.getRandomValues(new Uint8Array(32))
    writeFileSync(keyFile, Buffer.from(rawKey).toString("hex"), { mode: 0o600 })
    const keyArchive = join(root, "keyed.mbak")
    const keyed = await createLocalBackup({ dataDir, outPath: keyArchive, keyFile })
    expect(keyed.kdf).toBe("hkdf-key")
    expect((await verifyLocalBackup(keyArchive, { keyFile })).ok).toBe(true)

    // Wrong key fails authentication.
    const wrongKey = crypto.getRandomValues(new Uint8Array(32))
    await expect(verifyLocalBackup(keyArchive, { key: wrongKey })).rejects.toThrow(/decrypt|authentication|tampered|wrong/i)

    // Tampered header (AAD) fails authentication.
    const bytes = readFileSync(keyArchive)
    const nl = bytes.indexOf(0x0a)
    const tamperedHeader = Buffer.from(bytes)
    tamperedHeader[nl - 2] = tamperedHeader[nl - 2] === 0x20 ? 0x09 : 0x20
    const badHeaderPath = join(root, "bad-header.mbak")
    writeFileSync(badHeaderPath, tamperedHeader, { mode: 0o600 })
    await expect(verifyLocalBackup(badHeaderPath, { keyFile })).rejects.toThrow(/decrypt|authentication|tampered|header|wrong/i)

    // Tampered ciphertext fails authentication.
    const tamperedCt = Buffer.from(bytes)
    tamperedCt[tamperedCt.length - 1] = (tamperedCt[tamperedCt.length - 1]! ^ 0xff) & 0xff
    const badCtPath = join(root, "bad-ct.mbak")
    writeFileSync(badCtPath, tamperedCt, { mode: 0o600 })
    await expect(verifyLocalBackup(badCtPath, { keyFile })).rejects.toThrow(/decrypt|authentication|tampered|wrong/i)

    // 2. Default vault ROOT_KEYS HKDF mode (no explicit passphrase or key).
    const rootArchive = join(root, "root-keyed.mbak")
    const rootBacked = await createLocalBackup({ dataDir, outPath: rootArchive, custody: FILE_ONLY })
    expect(rootBacked.kdf).toBe("hkdf-root")
    const verifiedRoot = await verifyLocalBackup(rootArchive, { dataDir, custody: FILE_ONLY })
    expect(verifiedRoot.ok).toBe(true)
    expect(existsSync(join(dataDir, KEYS_FILE))).toBe(true)
  })

  test("refuses symlinks, FIFOs, existing output without overwrite, and restoring over a locked vault", async () => {
    const root = scratch()
    const { dataDir } = await seedLocalDataDir(root)
    const outPath = join(root, "archive.mbak")
    const passphrase = ["refusal", "test", "pass", "phrase"].join("-")

    await createLocalBackup({ dataDir, outPath, passphrase })
    await expect(createLocalBackup({ dataDir, outPath, passphrase })).rejects.toThrow(/already exists/)
    await expect(createLocalBackup({ dataDir, outPath, passphrase, overwrite: true })).resolves.toMatchObject({ format: LOCAL_BACKUP_FORMAT })

    // Symlink archive path is refused (O_NOFOLLOW).
    const linkPath = join(root, "link.mbak")
    symlinkSync(outPath, linkPath)
    await expect(verifyLocalBackup(linkPath, { passphrase })).rejects.toThrow(/not a regular file|symlink|ELOOP/i)

    // FIFO archive path is refused immediately without blocking (O_NONBLOCK + !isFile()).
    const fifoPath = join(root, "pipe.mbak")
    const mkfifo = spawnSync("mkfifo", [fifoPath])
    if (mkfifo.status === 0) {
      await expect(verifyLocalBackup(fifoPath, { passphrase })).rejects.toThrow(/regular file/i)
    }

    // Restoring into a locked (running) vault directory is refused.
    const release = acquireDataLock(dataDir)
    try {
      await expect(restoreLocalBackup(outPath, { targetDir: dataDir, passphrase, force: true })).rejects.toThrow(/already serving|already running|locked|pid/i)
    } finally {
      release()
    }

    // Verifying a backup inside a read-only (0500) directory succeeds via os.tmpdir() and never writes beside the archive.
    const roDir = join(root, "readonly-media")
    mkdirSync(roDir, { mode: 0o700 })
    const roArchive = join(roDir, "ro.mbak")
    await createLocalBackup({ dataDir, outPath: roArchive, passphrase })
    chmodSync(roDir, 0o500)
    try {
      const beforeUmask = process.umask()
      expect((await verifyLocalBackup(roArchive, { passphrase })).ok).toBe(true)
      expect(process.umask()).toBe(beforeUmask)
    } finally {
      chmodSync(roDir, 0o700)
    }

    // Restoring into a directory where objects/ is a symlink fails closed without writing through the symlink.
    const decoyDir = join(root, "decoy")
    mkdirSync(decoyDir, { mode: 0o700 })
    const symlinkTarget = join(root, "symlink-target")
    mkdirSync(symlinkTarget, { mode: 0o700 })
    symlinkSync(decoyDir, join(symlinkTarget, "objects"))
    await expect(restoreLocalBackup(outPath, { targetDir: symlinkTarget, passphrase, force: true })).rejects.toThrow(/symlink/i)
    expect(existsSync(join(decoyDir, "WorkspaceVault"))).toBe(false)

    // Dangling symlink at objects/ fails closed with key_insecure (not raw EEXIST).
    const danglingTarget = join(root, "dangling-target")
    mkdirSync(danglingTarget, { mode: 0o700 })
    symlinkSync(join(root, "does-not-exist"), join(danglingTarget, "objects"))
    await expect(restoreLocalBackup(outPath, { targetDir: danglingTarget, passphrase, force: true })).rejects.toThrow(/symlink/i)

    // Symlink SQLite sidecar (-wal) causes mid-swap failure and rolls back directory.sqlite cleanly without data loss.
    const rollbackTarget = join(root, "rollback-target")
    await seedLocalDataDir(root, "rollback-target")
    const walSymlink = join(rollbackTarget, "directory.sqlite-wal")
    symlinkSync(join(root, "decoy"), walSymlink)
    await expect(restoreLocalBackup(outPath, { targetDir: rollbackTarget, passphrase, force: true })).rejects.toThrow(/symlink/i)
    expect(existsSync(join(rollbackTarget, "directory.sqlite"))).toBe(true)
    rmSync(walSymlink, { force: true })
    const afterRollbackDb = new Database(join(rollbackTarget, "directory.sqlite"), { readonly: true })
    expect(afterRollbackDb.query("SELECT COUNT(*) AS n FROM accounts").get()).toEqual({ n: 2 })
    afterRollbackDb.close()
  })
})
