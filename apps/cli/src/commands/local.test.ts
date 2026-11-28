import { Database } from "bun:sqlite"
import { afterEach, beforeEach, describe, expect, test } from "bun:test"
import { createCipheriv, createHash, hkdfSync, randomBytes } from "node:crypto"
import { chmodSync, lstatSync, mkdirSync, symlinkSync, writeFileSync } from "node:fs"
import { readFile, writeFile } from "node:fs/promises"
import { join } from "node:path"
import { gzipSync } from "node:zlib"
import { deriveTenantKek, importRootKey, sealRecord } from "@mehen/protocol"
import { EXIT } from "@mehen/protocol/api"
import { newAgeIdentity } from "../backup/age.ts"
import { createLocalBackup, restoreLocalBackup, verifyLocalBackup } from "../local/backup.ts"
import { verifyLocalRootKeys } from "../local/rotate-bridge.ts"
import { runJv, tempDir } from "../testing/run-mehen.ts"

async function createSampleLocalVaultDir(rootDir: string): Promise<{ rootKeyRaw: Uint8Array; rootKeyB64: string; tenant: string; wsKey: string }> {
  mkdirSync(rootDir, { recursive: true, mode: 0o700 })
  chmodSync(rootDir, 0o700)
  // Valid custody keys.json (synthetic test key material generated at runtime).
  const rootKeyRaw = new Uint8Array(randomBytes(32))
  const rootKeyB64 = Buffer.from(rootKeyRaw).toString("base64url")
  const sealJwk = JSON.stringify({ kty: "EC", crv: "P-256", x: "testx", y: "testy", d: "testd" })
  writeFileSync(
    join(rootDir, "keys.json"),
    JSON.stringify({ ROOT_KEYS: JSON.stringify({ "1": rootKeyB64 }), SEAL_PRIVATE_JWK: sealJwk }),
    { mode: 0o600 },
  )

  // WAL-mode directory.sqlite with active data to verify VACUUM INTO consistency.
  const dirDb = new Database(join(rootDir, "directory.sqlite"))
  dirDb.exec("PRAGMA journal_mode = WAL; CREATE TABLE accounts (id TEXT PRIMARY KEY, email TEXT); INSERT INTO accounts VALUES ('acc_1', 'alice@example.com');")
  dirDb.close()

  // WorkspaceVault SQLite object with a real envelope-encrypted item_secrets row.
  const tenant = "tn_acme00000001"
  const wsKey = createHash("sha256").update(tenant).digest("hex")
  const wsDir = join(rootDir, "objects", "WorkspaceVault")
  mkdirSync(wsDir, { recursive: true, mode: 0o700 })
  const wsDb = new Database(join(wsDir, `${wsKey}.sqlite`))
  wsDb.exec(
    "PRAGMA journal_mode = WAL; CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT); INSERT INTO meta VALUES ('slug', 'acme'); CREATE TABLE item_secrets (item TEXT NOT NULL, name TEXT NOT NULL, root_version INTEGER NOT NULL, wrapped_dek BLOB NOT NULL, ciphertext BLOB NOT NULL, PRIMARY KEY (item, name));",
  )
  const importedRoot = await importRootKey(rootKeyRaw, 1)
  const kek = await deriveTenantKek(importedRoot, tenant)
  const sealed = await sealRecord(kek, { tenant, type: "item-secret", id: "itm_1/token" }, new TextEncoder().encode("synthetic-secret-value"))
  wsDb
    .query("INSERT INTO item_secrets (item, name, root_version, wrapped_dek, ciphertext) VALUES (?, ?, ?, ?, ?)")
    .run("itm_1", "token", 1, sealed.wrappedDek, sealed.ciphertext)
  wsDb.close()
  writeFileSync(join(wsDir, `${wsKey}.name`), tenant, { mode: 0o600 })

  return { rootKeyRaw, rootKeyB64, tenant, wsKey }
}

describe("mehen local backup create|verify|restore and rotate-keys", () => {
  let work: Awaited<ReturnType<typeof tempDir>>

  beforeEach(async () => {
    work = await tempDir()
  })
  afterEach(() => work.remove())

  test("creates consistent VACUUM INTO encrypted backup (0600), survives key rotation, verifies integrity, detects tampering, and restores safely", async () => {
    const dataDir = join(work.path, "vault-data")
    const { rootKeyB64, wsKey } = await createSampleLocalVaultDir(dataDir)
    const outFile = join(work.path, "backup.mbak")

    const created = await createLocalBackup({ dataDir, outPath: outFile })
    expect(created.cipher).toBe("aes-256-gcm")
    expect(created.rootVersion).toBe(1)
    expect(created.databases).toEqual(["directory.sqlite", `objects/WorkspaceVault/${wsKey}.sqlite`])
    expect(lstatSync(outFile).mode & 0o777).toBe(0o600)

    // Ciphertext must not contain plaintext SQLite magic header or row values.
    const rawArchive = await readFile(outFile, "utf8")
    expect(rawArchive).not.toContain("SQLite format 3")
    expect(rawArchive).not.toContain("alice@example.com")

    // Verify succeeds and checks PRAGMA integrity_check on both DBs.
    const verified = await verifyLocalBackup({ file: outFile, dataDir })
    expect(verified.ok).toBe(true)
    expect(verified.rootVersion).toBe(1)
    expect(verified.databases).toHaveLength(2)
    expect(verified.databases.every((d) => d.integrity === "ok")).toBe(true)

    // Adding a rotated root key v2 while keeping retired v1 must NOT brick v1 backups.
    const v2Key = randomBytes(32).toString("base64url")
    const keysPath = join(dataDir, "keys.json")
    const existingKeys = JSON.parse(await readFile(keysPath, "utf8")) as { ROOT_KEYS: string; SEAL_PRIVATE_JWK: string }
    await writeFile(
      keysPath,
      JSON.stringify({ ...existingKeys, ROOT_KEYS: JSON.stringify({ "1": rootKeyB64, "2": v2Key }) }),
      { mode: 0o600 },
    )
    expect((await verifyLocalBackup({ file: outFile, dataDir })).ok).toBe(true)

    // Tampered ciphertext fails authentication immediately.
    const rawBytes = await readFile(outFile)
    const nl = rawBytes.indexOf(0x0a)
    expect(nl).toBeGreaterThan(0)
    const headerObj = JSON.parse(rawBytes.subarray(0, nl).toString("utf8")) as Record<string, unknown>
    expect(headerObj.format).toBe("mehen-local-backup/v1")

    const tamperedFile = join(work.path, "tampered.mbak")
    const tamperedBytes = Buffer.from(rawBytes)
    tamperedBytes[tamperedBytes.length - 1] = (tamperedBytes[tamperedBytes.length - 1]! ^ 0xff) & 0xff
    await writeFile(tamperedFile, tamperedBytes, { mode: 0o600 })
    await expect(verifyLocalBackup({ file: tamperedFile, dataDir })).rejects.toThrow(/authentication failed/i)

    // Truncated ciphertext (<16-byte GCM tag) and wrong IV length are strictly refused.
    const shortTagFile = join(work.path, "short-tag.mbak")
    await writeFile(shortTagFile, Buffer.concat([rawBytes.subarray(0, nl + 1), randomBytes(12)]), { mode: 0o600 })
    await expect(verifyLocalBackup({ file: shortTagFile, dataDir })).rejects.toThrow(/tag must be exactly 16 bytes/i)

    const badIvFile = join(work.path, "bad-iv.mbak")
    const badIvHeader = Buffer.from(JSON.stringify({ ...headerObj, iv: randomBytes(16).toString("base64url") }), "utf8")
    await writeFile(badIvFile, Buffer.concat([badIvHeader, Buffer.from([0x0a]), rawBytes.subarray(nl + 1)]), { mode: 0o600 })
    await expect(verifyLocalBackup({ file: badIvFile, dataDir })).rejects.toThrow(/IV length must be exactly 12 bytes/i)

    // Symlink at backup path is refused (O_NOFOLLOW).
    const linkPath = join(work.path, "link.mbak")
    symlinkSync(outFile, linkPath)
    await expect(verifyLocalBackup({ file: linkPath, dataDir })).rejects.toThrow(/not a regular file|symbolic link/i)

    // Restore --verify-only leaves fresh destination untouched.
    const restoredDir = join(work.path, "restored-vault")
    mkdirSync(restoredDir, { mode: 0o700 })
    const dry = await restoreLocalBackup({ file: outFile, dataDir: restoredDir, sourceDataDir: dataDir, verifyOnly: true })
    expect(dry.verifyOnly).toBe(true)
    expect(await Bun.file(join(restoredDir, "directory.sqlite")).exists()).toBe(false)

    // Full restore into fresh directory succeeds and preserves all rows.
    const done = await restoreLocalBackup({ file: outFile, dataDir: restoredDir, sourceDataDir: dataDir })
    expect(done.verifyOnly).toBe(false)
    expect(done.restoredDatabases).toEqual(["directory.sqlite", `objects/WorkspaceVault/${wsKey}.sqlite`])
    const checkDb = new Database(join(restoredDir, "directory.sqlite"), { readonly: true })
    try {
      const row = checkDb.query<{ email: string }, []>("SELECT email FROM accounts WHERE id = 'acc_1'").get()
      expect(row?.email).toBe("alice@example.com")
    } finally {
      checkDb.close()
    }

    // Restoring over existing data refuses without --force, succeeds with --force.
    await expect(restoreLocalBackup({ file: outFile, dataDir: restoredDir, sourceDataDir: dataDir })).rejects.toThrow(/force/)
    const forced = await restoreLocalBackup({ file: outFile, dataDir: restoredDir, sourceDataDir: dataDir, force: true })
    expect(forced.ok).toBe(true)

    // Restore refuses when a parent directory (objects) is a symlink.
    const symlinkTarget = join(work.path, "elsewhere")
    mkdirSync(symlinkTarget, { mode: 0o700 })
    const symlinkRestoreDir = join(work.path, "symlink-restore")
    mkdirSync(symlinkRestoreDir, { mode: 0o700 })
    symlinkSync(symlinkTarget, join(symlinkRestoreDir, "objects"))
    await expect(
      restoreLocalBackup({ file: outFile, dataDir: symlinkRestoreDir, sourceDataDir: dataDir, force: true }),
    ).rejects.toThrow(/symlink/i)
  })

  test("refuses tampered archive containing paths outside the strict restore allowlist (e.g. keys.json)", async () => {
    const keyFile = join(work.path, "malicious.key")
    const rawKey = randomBytes(32)
    writeFileSync(keyFile, rawKey, { mode: 0o600 })

    const evilBytes = Buffer.from('{"ROOT_KEYS":"{}"}', "utf8")
    const payload = {
      format: "mehen-local-backup-payload/v1",
      createdAt: new Date().toISOString(),
      entries: [
        {
          path: "keys.json",
          kind: "file",
          sha256: createHash("sha256").update(evilBytes).digest("hex"),
          data: evilBytes.toString("base64"),
        },
      ],
    }
    const gz = gzipSync(Buffer.from(JSON.stringify(payload), "utf8"))
    const salt = randomBytes(16)
    const iv = randomBytes(12)
    const key = Buffer.from(hkdfSync("sha256", rawKey, salt, Buffer.from("mehen/local-backup/v1"), 32))
    const header = {
      format: "mehen-local-backup/v1",
      createdAt: payload.createdAt,
      kdf: "hkdf-key",
      salt: salt.toString("base64url"),
      iv: iv.toString("base64url"),
    }
    const headerBytes = Buffer.from(JSON.stringify(header), "utf8")
    const cipher = createCipheriv("aes-256-gcm", key, iv, { authTagLength: 16 })
    cipher.setAAD(headerBytes)
    const ct = Buffer.concat([cipher.update(gz), cipher.final(), cipher.getAuthTag()])
    const archivePath = join(work.path, "evil-allowlist.mbak")
    await writeFile(archivePath, Buffer.concat([headerBytes, Buffer.from([0x0a]), ct]), { mode: 0o600 })

    await expect(verifyLocalBackup({ file: archivePath, keyFile })).rejects.toThrow(/invalid or unsafe path/i)
  })

  test("refuses backup restore when another process holds the exclusive serve.lock", async () => {
    const dataDir = join(work.path, "locked-vault")
    await createSampleLocalVaultDir(dataDir)
    const outFile = join(work.path, "valid-for-lock-test.mbak")
    await createLocalBackup({ dataDir, outPath: outFile })
    const lockScript = `
      const { dlopen, FFIType } = require("bun:ffi");
      const { openSync, constants, writeSync } = require("node:fs");
      const libs = process.platform === "darwin" ? ["/usr/lib/libSystem.B.dylib"] : ["libc.so.6", "libc.musl-x86_64.so.1", "libc.musl-aarch64.so.1"];
      let flock = null;
      for (const l of libs) { try { flock = dlopen(l, { flock: { args: [FFIType.i32, FFIType.i32], returns: FFIType.i32 } }).symbols.flock; break; } catch {} }
      const fd = openSync(process.argv[1], constants.O_RDWR | constants.O_CREAT, 0o600);
      writeSync(fd, String(process.pid) + "\\n", 0);
      flock(fd, 2 | 4);
      console.log("LOCKED");
      setTimeout(() => {}, 15000);
    `
    const holder = Bun.spawn([process.execPath, "-e", lockScript, join(dataDir, "serve.lock")], {
      stdout: "pipe",
      stderr: "ignore",
    })
    try {
      // Wait for holder to print LOCKED.
      const reader = holder.stdout.getReader()
      await reader.read()
      reader.releaseLock()

      await expect(restoreLocalBackup({ file: outFile, dataDir, force: true })).rejects.toThrow(/already serving|already running|locked|pid/i)
    } finally {
      holder.kill("SIGKILL")
      await holder.exited
    }
  })

  test("supports --key-file, passphrase, and --recipient/--identity (age) encryption for portable backups", async () => {
    const dataDir = join(work.path, "vault-data")
    await createSampleLocalVaultDir(dataDir)

    // External 32-byte key file (0600).
    const keyFile = join(work.path, "backup.key")
    writeFileSync(keyFile, randomBytes(32), { mode: 0o600 })
    const keyOut = join(work.path, "keyfile.mbak")
    const resKey = await createLocalBackup({ dataDir, outPath: keyOut, keyFile })
    expect(resKey.keySource).toBe("key-file")
    expect((await verifyLocalBackup({ file: keyOut, keyFile })).ok).toBe(true)

    // Loose permissions on key file are refused.
    chmodSync(keyFile, 0o644)
    await expect(verifyLocalBackup({ file: keyOut, keyFile })).rejects.toThrow(/0600 or 0400/i)

    // Passphrase scrypt mode round-trip.
    const passOut = join(work.path, "pass.mbak")
    const passphrase = ["vault", "backup", "test", "pass"].join("-")
    const resPass = await createLocalBackup({ dataDir, outPath: passOut, passphrase })
    expect(resPass.keySource).toBe("passphrase")
    expect((await verifyLocalBackup({ file: passOut, passphrase })).ok).toBe(true)

    // Age X25519 recipient/identity round-trip.
    const { identity, recipient } = await newAgeIdentity()
    const idFile = join(work.path, "age-id.txt")
    writeFileSync(idFile, `${identity}\n`, { mode: 0o600 })
    const ageOut = join(work.path, "age.mbak")
    const resAge = await createLocalBackup({ dataDir, outPath: ageOut, recipient })
    expect(resAge.cipher).toBe("age-x25519")
    expect((await verifyLocalBackup({ file: ageOut, identityFile: idFile })).ok).toBe(true)
  })

  test("mehen local rotate-keys --verify-only decrypts real ciphertexts, catches tampering/symlinks, and CLI dispatch works", async () => {
    const dataDir = join(work.path, "vault-data")
    const { wsKey } = await createSampleLocalVaultDir(dataDir)

    const verified = await verifyLocalRootKeys(dataDir)
    expect(verified).toMatchObject({ verifyOnly: true, ok: true, currentVersion: 1, workspacesChecked: 1, recordsVerified: 1, integrityOk: true })

    const cliVerify = await runJv(["local", "rotate-keys", "--data-dir", dataDir, "--verify-only", "--json"], { MEHEN_HOME: join(work.path, "home") })
    expect(cliVerify.code).toBe(EXIT.ok)
    expect(JSON.parse(cliVerify.stdout)).toMatchObject({ verifyOnly: true, ok: true, currentVersion: 1, recordsVerified: 1 })

    // Tampered ciphertext in item_secrets MUST fail verifyLocalRootKeys!
    const tamperedDir = join(work.path, "tampered-vault")
    const { wsKey: tamperWsKey } = await createSampleLocalVaultDir(tamperedDir)
    const tamperDbPath = join(tamperedDir, "objects", "WorkspaceVault", `${tamperWsKey}.sqlite`)
    const tamperDb = new Database(tamperDbPath)
    const row = tamperDb.query<{ ciphertext: Uint8Array }, []>("SELECT ciphertext FROM item_secrets WHERE item = 'itm_1'").get()!
    const flipped = new Uint8Array(row.ciphertext)
    flipped[flipped.length - 1] = (flipped[flipped.length - 1]! ^ 0xff) & 0xff
    tamperDb.query("UPDATE item_secrets SET ciphertext = ? WHERE item = 'itm_1'").run(flipped)
    tamperDb.close()
    await expect(verifyLocalRootKeys(tamperedDir)).rejects.toThrow(/Ciphertext verification failed/i)

    // Symlinked SQLite DB inside WorkspaceVault MUST be refused by verifyLocalRootKeys!
    const linkVault = join(work.path, "symlink-vault")
    await createSampleLocalVaultDir(linkVault)
    symlinkSync(
      join(dataDir, "objects", "WorkspaceVault", `${wsKey}.sqlite`),
      join(linkVault, "objects", "WorkspaceVault", "zzz_symlink.sqlite"),
    )
    await expect(verifyLocalRootKeys(linkVault)).rejects.toThrow(/symbolic link/i)

    // Full rotation on a directory without WorkspaceVault DOs rotates ROOT_KEYS v1 -> v2 cleanly!
    const rotDir = join(work.path, "rotate-only-vault")
    mkdirSync(rotDir, { recursive: true, mode: 0o700 })
    chmodSync(rotDir, 0o700)
    const rootKey = randomBytes(32).toString("base64url")
    const sealJwk = JSON.stringify({ kty: "EC", crv: "P-256", x: "testx", y: "testy", d: "testd" })
    writeFileSync(
      join(rotDir, "keys.json"),
      JSON.stringify({ ROOT_KEYS: JSON.stringify({ "1": rootKey }), SEAL_PRIVATE_JWK: sealJwk }),
      { mode: 0o600 },
    )
    const cliRotate = await runJv(["local", "rotate-keys", "--data-dir", rotDir, "--prune-retired", "--json"], { MEHEN_HOME: join(work.path, "home") })
    expect(cliRotate.code).toBe(EXIT.ok)
    expect(JSON.parse(cliRotate.stdout)).toMatchObject({ previousVersion: 1, rootVersion: 2, prunedVersions: [1] })
    const afterRotate = await verifyLocalRootKeys(rotDir)
    expect(afterRotate).toMatchObject({ currentVersion: 2, activeVersions: [2] })

    const outFile = join(work.path, "cli-backup.mbak")
    const cliCreate = await runJv(["local", "backup", "create", "--data-dir", dataDir, "--out", outFile, "--json"], { MEHEN_HOME: join(work.path, "home") })
    expect(cliCreate.code).toBe(EXIT.ok)
    expect(JSON.parse(cliCreate.stdout)).toMatchObject({ file: outFile, cipher: "aes-256-gcm", rootVersion: 1 })

    const cliCheck = await runJv(["local", "backup", "verify", outFile, "--data-dir", dataDir, "--json"], { MEHEN_HOME: join(work.path, "home") })
    expect(cliCheck.code).toBe(EXIT.ok)
    expect(JSON.parse(cliCheck.stdout)).toMatchObject({ ok: true })
  })

  test("mehen serve --custody keychain is accepted in CLI usage and fails closed on non-macOS without helper", async () => {
    const help = await runJv(["serve", "--help"], { MEHEN_HOME: join(work.path, "home") })
    expect(help.code).toBe(EXIT.ok)
    expect(help.stdout).toContain("--custody auto|strict|keychain")

    if (process.platform !== "darwin") {
      const res = await runJv(["serve", "--custody", "keychain", "--json"], { MEHEN_HOME: join(work.path, "home") })
      expect(res.code).toBe(EXIT.error)
      expect(JSON.parse(res.stdout)).toMatchObject({ error: "failed" })
    }
  })
})
