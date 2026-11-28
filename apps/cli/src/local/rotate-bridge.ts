// Bridge for calling `rotateLocalRootKey` from apps/local/src/rotate.ts
// without requiring virtual modules at CLI typecheck time, plus offline
// `--verify-only` verification of local custody keys, SQLite integrity,
// and real read-only ciphertext decryption across every WorkspaceVault.

import { Database } from "bun:sqlite"
import { chmodSync, existsSync, lstatSync, readdirSync, readFileSync } from "node:fs"
import { mkdtemp, rm, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import { join, resolve } from "node:path"
import { type RootKey, base64UrlDecode, deriveTenantKek, importRootKey, openRecord } from "@mehen/protocol"
import { type Custody, type CustodyHost, loadSecrets, storedData } from "../../../local/src/custody.ts"
import { CliError } from "../errors.ts"
import { ensureSafeDirectory } from "../home.ts"
import { isCompiledBinary } from "../version.ts"

export type LocalRotateOptions = {
  custody?: CustodyHost
  strictCustody?: boolean
  kekFile?: string
  pruneRetired?: boolean
}

export type LocalRotateResult = {
  previousVersion: number
  rootVersion: number
  custody: Custody
  workspacesRotated: number
  totalRewrapped: {
    itemSecrets: number
    itemSecretHistory: number
    adoptionSecrets: number
    oauthVerifiers: number
  }
  prunedVersions: number[]
}

export type LocalRotateVerifyResult = {
  verifyOnly: true
  ok: true
  custody: Custody
  activeVersions: number[]
  currentVersion: number
  workspacesChecked: number
  recordsVerified: number
  integrityOk: boolean
}

type RotateFn = (dataDir: string, options?: LocalRotateOptions) => Promise<LocalRotateResult>

let cachedRotateFn: Promise<RotateFn> | undefined

async function loadRotateFn(): Promise<RotateFn> {
  // In a compiled binary, check the embedded generated local-host module first.
  if (isCompiledBinary()) {
    const embedded = (await import("../generated/local-host.js").catch(() => null)) as { rotateLocalRootKey?: RotateFn } | null
    if (typeof embedded?.rotateLocalRootKey === "function") return embedded.rotateLocalRootKey
  }

  // Source run: bundle apps/local/src/rotate.ts with embedBuildPlugin into a
  // private 0700 temp file and import it cleanly without invoking localHost().
  const { embedBuildPlugin } = await import("../../../local/src/embed-plugin.ts")
  const entry = join(import.meta.dir, "../../../local/src/rotate.ts")
  const built = await Bun.build({
    entrypoints: [entry],
    target: "bun",
    format: "esm",
    minify: false,
    plugins: [embedBuildPlugin],
  })
  if (!built.success || !built.outputs[0]) {
    throw new CliError("internal", `Could not bundle local key rotation engine: ${built.logs.map(String).join("; ")}`)
  }
  const dir = await mkdtemp(join(tmpdir(), "mehen-rotate-"))
  chmodSync(dir, 0o700)
  const file = join(dir, "rotate.js")
  try {
    await writeFile(file, await built.outputs[0].text(), { mode: 0o600 })
    const mod = (await import(file)) as { rotateLocalRootKey?: RotateFn }
    if (typeof mod.rotateLocalRootKey !== "function") {
      throw new CliError("internal", "Local rotation module did not export rotateLocalRootKey.")
    }
    return mod.rotateLocalRootKey
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
}

export async function runLocalRotateRootKey(dataDir: string, options: LocalRotateOptions = {}): Promise<LocalRotateResult> {
  cachedRotateFn ??= loadRotateFn()
  const fn = await cachedRotateFn
  const prevUmask = process.umask(0o077)
  try {
    return await fn(dataDir, options)
  } finally {
    process.umask(prevUmask)
  }
}

function refuseUnsafeDir(path: string, why: string): CliError {
  return new CliError("key_insecure", `Refusing to verify keys in ${path}: it ${why}.`, {
    say: "Use a private data directory owned by this user with mode 0700.",
  })
}

function assertRegularNonSymlink(path: string): void {
  const st = lstatSync(path)
  if (st.isSymbolicLink()) {
    throw new CliError("key_insecure", `Refusing ${path}: symbolic links are not allowed in local vault storage.`)
  }
  if (!st.isFile()) {
    throw new CliError("key_insecure", `Refusing ${path}: expected a regular file.`)
  }
}

function assertDirNonSymlink(path: string): void {
  const st = lstatSync(path)
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new CliError("key_insecure", `Refusing ${path}: expected a real directory (not a symbolic link).`)
  }
}

function toBytes(value: ArrayBuffer | Uint8Array): Uint8Array<ArrayBuffer> {
  if (value instanceof Uint8Array) {
    const copy = new Uint8Array(value.byteLength)
    copy.set(value)
    return copy
  }
  return new Uint8Array(value.slice(0))
}

function isStoredVerifier(value: unknown): value is { root: number; dek: string; ct: string } {
  if (typeof value !== "object" || value === null) return false
  const v = value as Record<string, unknown>
  return typeof v.root === "number" && Number.isInteger(v.root) && v.root >= 1 && typeof v.dek === "string" && typeof v.ct === "string"
}

async function verifyWorkspaceCiphertexts(
  db: Database,
  dbPath: string,
  tenant: string | null,
  rootKeys: Map<number, RootKey>,
): Promise<number> {
  const tables = new Set(
    db.query<{ name: string }, []>("SELECT name FROM sqlite_master WHERE type = 'table'").all().map((r) => r.name),
  )

  const kekCache = new Map<number, CryptoKey>()
  const getKek = async (version: number): Promise<{ kek: CryptoKey; tenantId: string }> => {
    if (!tenant) {
      throw new CliError("failed", `Missing workspace .name sidecar for ${dbPath}; cannot verify ciphertext AAD.`)
    }
    let kek = kekCache.get(version)
    if (!kek) {
      const root = rootKeys.get(version)
      if (!root) {
        throw new CliError("failed", `Workspace ${dbPath} contains ciphertext wrapped under missing root key version v${version}.`)
      }
      kek = await deriveTenantKek(root, tenant)
      kekCache.set(version, kek)
    }
    return { kek, tenantId: tenant }
  }

  const openAndZero = async (
    version: number,
    ref: { type: string; id: string },
    wrappedDek: Uint8Array<ArrayBuffer>,
    ciphertext: Uint8Array<ArrayBuffer>,
    label: string,
  ): Promise<void> => {
    const { kek, tenantId } = await getKek(version)
    try {
      const plain = await openRecord(kek, { tenant: tenantId, ...ref }, { wrappedDek, ciphertext })
      plain.fill(0)
    } catch (error) {
      throw new CliError(
        "failed",
        `Ciphertext verification failed for ${label} in ${dbPath}: ${error instanceof Error ? error.message : String(error)}`,
      )
    }
  }

  let verified = 0

  if (tables.has("item_secrets")) {
    const rows = db
      .query<{ item: string; name: string; root_version: number; wrapped_dek: ArrayBuffer | Uint8Array; ciphertext: ArrayBuffer | Uint8Array }, []>(
        "SELECT item, name, root_version, wrapped_dek, ciphertext FROM item_secrets",
      )
      .all()
    for (const row of rows) {
      await openAndZero(
        row.root_version,
        { type: "item-secret", id: `${row.item}/${row.name}` },
        toBytes(row.wrapped_dek),
        toBytes(row.ciphertext),
        `item_secrets(${row.item}/${row.name})`,
      )
      verified++
    }
  }

  if (tables.has("item_secret_history")) {
    const rows = db
      .query<{ item: string; name: string; root_version: number; wrapped_dek: ArrayBuffer | Uint8Array; ciphertext: ArrayBuffer | Uint8Array }, []>(
        "SELECT item, name, root_version, wrapped_dek, ciphertext FROM item_secret_history",
      )
      .all()
    for (const row of rows) {
      await openAndZero(
        row.root_version,
        { type: "item-secret", id: `${row.item}/${row.name}` },
        toBytes(row.wrapped_dek),
        toBytes(row.ciphertext),
        `item_secret_history(${row.item}/${row.name})`,
      )
      verified++
    }
  }

  if (tables.has("adoption_secrets")) {
    const rows = db
      .query<{ adoption: string; ref: string; field: string; root_version: number; wrapped_dek: ArrayBuffer | Uint8Array; ciphertext: ArrayBuffer | Uint8Array }, []>(
        "SELECT adoption, ref, field, root_version, wrapped_dek, ciphertext FROM adoption_secrets",
      )
      .all()
    for (const row of rows) {
      await openAndZero(
        row.root_version,
        { type: "adoption-secret", id: `${row.adoption}/${row.ref}/${row.field}` },
        toBytes(row.wrapped_dek),
        toBytes(row.ciphertext),
        `adoption_secrets(${row.adoption}/${row.ref}/${row.field})`,
      )
      verified++
    }
  }

  if (tables.has("workspace_credential_requests")) {
    const rows = db
      .query<{ id: string; payload: string }, []>(
        "SELECT id, payload FROM workspace_credential_requests WHERE status = 'open' AND payload LIKE '%\"verifier\"%'",
      )
      .all()
    for (const row of rows) {
      let parsed: Record<string, unknown>
      try {
        const value: unknown = JSON.parse(row.payload)
        if (typeof value !== "object" || value === null || Array.isArray(value)) continue
        parsed = value as Record<string, unknown>
      } catch {
        continue
      }
      for (const branch of ["started", "platformStarted"] as const) {
        const holder = parsed[branch]
        if (typeof holder !== "object" || holder === null || Array.isArray(holder)) continue
        const verifier = (holder as Record<string, unknown>).verifier
        if (!isStoredVerifier(verifier)) continue
        await openAndZero(
          verifier.root,
          { type: "workspace-oauth-verifier", id: row.id },
          base64UrlDecode(verifier.dek),
          base64UrlDecode(verifier.ct),
          `oauth_verifier(${row.id}/${branch})`,
        )
        verified++
      }
    }
  }

  return verified
}

// Read-only verification for `mehen local rotate-keys --verify-only`:
// opens custody keys, imports every ROOT_KEYS version, refuses symlinks,
// checks SQLite integrity on directory.sqlite and every WorkspaceVault file,
// and decrypts every stored ciphertext row read-only under the active keyring.
export async function verifyLocalRootKeys(rawDataDir: string, options: LocalRotateOptions = {}): Promise<LocalRotateVerifyResult> {
  const dataDir = resolve(rawDataDir)
  ensureSafeDirectory(dataDir, refuseUnsafeDir)
  const dirDb = join(dataDir, "directory.sqlite")
  const stored = storedData(dataDir, existsSync(dirDb))
  if (stored.length === 0 && !existsSync(join(dataDir, "keys.json")) && !existsSync(join(dataDir, "keys.sealed.json")) && !existsSync(join(dataDir, "keys.keyring"))) {
    throw new CliError("not_found", `No local vault keys found in ${dataDir}.`, {
      say: "Check --data-dir points to an initialized local vault directory.",
    })
  }
  const custodyHost: CustodyHost = {
    ...(options.custody ?? { platform: process.platform, env: process.env, helper: null }),
    ...(options.kekFile !== undefined ? { kekFile: options.kekFile } : {}),
    ...(options.strictCustody !== undefined ? { strict: options.strictCustody } : {}),
  }
  const { secrets, custody } = await loadSecrets(dataDir, custodyHost, stored.length > 0 ? stored : ["directory.sqlite"])
  let parsed: unknown
  try {
    parsed = JSON.parse(secrets.ROOT_KEYS)
  } catch {
    throw new CliError("failed", "Stored ROOT_KEYS is not valid JSON.")
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new CliError("failed", "Stored ROOT_KEYS is not a version map.")
  }

  const rootKeys = new Map<number, RootKey>()
  for (const [k, v] of Object.entries(parsed)) {
    const version = Number(k)
    if (!Number.isInteger(version) || version < 1 || typeof v !== "string" || v.length === 0) {
      throw new CliError("failed", "Stored ROOT_KEYS contains an invalid version entry.")
    }
    const raw = base64UrlDecode(v)
    try {
      const imported = await importRootKey(raw, version)
      rootKeys.set(version, imported)
    } catch {
      throw new CliError("failed", `Stored ROOT_KEYS version v${version} is not a valid 32-byte root key.`)
    } finally {
      raw.fill(0)
    }
  }
  const versions = [...rootKeys.keys()].sort((a, b) => a - b)
  if (versions.length === 0) throw new CliError("failed", "Stored ROOT_KEYS has no valid key versions.")

  if (lstatSync(dirDb, { throwIfNoEntry: false })) {
    assertRegularNonSymlink(dirDb)
    const db = new Database(dirDb, { readonly: true })
    try {
      const check = db.query<{ integrity_check: string }, []>("PRAGMA integrity_check").all()
      if (check.length !== 1 || check[0]?.integrity_check !== "ok") {
        throw new CliError("failed", `SQLite integrity check failed on ${dirDb}.`)
      }
    } finally {
      db.close()
    }
  }

  let workspacesChecked = 0
  let recordsVerified = 0
  const objectsDir = join(dataDir, "objects")
  const wsDir = join(objectsDir, "WorkspaceVault")
  if (lstatSync(objectsDir, { throwIfNoEntry: false })) {
    assertDirNonSymlink(objectsDir)
  }
  if (lstatSync(wsDir, { throwIfNoEntry: false })) {
    assertDirNonSymlink(wsDir)
    for (const file of readdirSync(wsDir).sort()) {
      if (!file.endsWith(".sqlite")) continue
      const dbPath = join(wsDir, file)
      assertRegularNonSymlink(dbPath)
      const namePath = join(wsDir, `${file.slice(0, -".sqlite".length)}.name`)
      let tenant: string | null = null
      if (lstatSync(namePath, { throwIfNoEntry: false })) {
        assertRegularNonSymlink(namePath)
        tenant = readFileSync(namePath, "utf8").trim() || null
      }
      const db = new Database(dbPath, { readonly: true })
      try {
        const check = db.query<{ integrity_check: string }, []>("PRAGMA integrity_check").all()
        if (check.length !== 1 || check[0]?.integrity_check !== "ok") {
          throw new CliError("failed", `SQLite integrity check failed on ${dbPath}.`)
        }
        recordsVerified += await verifyWorkspaceCiphertexts(db, dbPath, tenant, rootKeys)
        workspacesChecked++
      } finally {
        db.close()
      }
    }
  }

  return {
    verifyOnly: true,
    ok: true,
    custody,
    activeVersions: versions,
    currentVersion: versions[versions.length - 1]!,
    workspacesChecked,
    recordsVerified,
    integrityOk: true,
  }
}
