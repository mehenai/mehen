// Offline root-key rotation for a local vault:
// 1. Acquires the exclusive data-directory lock (refuses while `mehen serve` runs).
// 2. Loads active secrets from custody and appends root key version vN+1.
// 3. Durably writes the transitional keyring (v1..vN + vN+1) to custody first
//    so a crash mid-rotation leaves every workspace readable.
// 4. Invokes `vault.rotateRootKey` on every WorkspaceVault SQLite object on disk,
//    re-wrapping all ciphertexts under vN+1 and verifying round-trip decryption.
// 5. Optionally prunes retired root key versions (default false) and durably
//    writes + verifies the final keyring in custody.

import { existsSync, readdirSync } from "node:fs"
import { join, resolve } from "node:path"
import { MIGRATIONS } from "mehen-local:migrations"
import { WorkspaceVault } from "mehen-local:vault"
import { CliError } from "../../cli/src/errors.ts"
import { ensureSafeDirectory } from "../../cli/src/home.ts"
import { type Custody, type CustodyHost, loadSecrets, readPrivateFile, saveSecrets, storedData } from "./custody.ts"
import { LocalD1 } from "./d1.ts"
import { LocalNamespace, LocalObjectId } from "./durable-objects.ts"
import { acquireDataLock } from "./host.ts"

export type RotateLocalRootKeyOptions = {
  custody?: CustodyHost
  strictCustody?: boolean
  kekFile?: string
  pruneRetired?: boolean
}

export type RewrappedCounts = {
  itemSecrets: number
  itemSecretHistory: number
  adoptionSecrets: number
  oauthVerifiers: number
}

export type RotateLocalRootKeyResult = {
  previousVersion: number
  rootVersion: number
  custody: Custody
  workspacesRotated: number
  totalRewrapped: RewrappedCounts
  prunedVersions: number[]
}

function b64url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url")
}

function refuseDataDir(path: string, why: string): CliError {
  return new CliError("key_insecure", `Refusing to rotate keys in ${path}: it ${why}, so someone else could read or replace it.`, {
    say: "Use a private data directory owned by this user with mode 0700.",
  })
}

function parseRootKeyMap(raw: string): Record<string, string> {
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    throw new CliError("failed", "Stored ROOT_KEYS is not valid JSON.", {
      say: "Restore the data directory from a backup before retrying key rotation.",
    })
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new CliError("failed", "Stored ROOT_KEYS is not a version map.", {
      say: "Restore the data directory from a backup before retrying key rotation.",
    })
  }
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(parsed)) {
    const version = Number(k)
    if (!Number.isInteger(version) || version < 1 || typeof v !== "string" || v.length === 0) {
      throw new CliError("failed", "Stored ROOT_KEYS contains an invalid version entry.", {
        say: "Restore the data directory from a backup before retrying key rotation.",
      })
    }
    out[String(version)] = v
  }
  if (Object.keys(out).length === 0) {
    throw new CliError("failed", "Stored ROOT_KEYS is empty.", {
      say: "Restore the data directory from a backup before retrying key rotation.",
    })
  }
  return out
}

function discoverWorkspaceObjects(dataDir: string): string[] {
  const dir = join(dataDir, "objects", "WorkspaceVault")
  if (!existsSync(dir)) return []
  const names: string[] = []
  for (const file of readdirSync(dir).sort()) {
    if (!file.endsWith(".name")) continue
    const key = file.slice(0, -".name".length)
    if (!existsSync(join(dir, `${key}.sqlite`))) continue
    const name = readPrivateFile(join(dir, file))
    if (name === null) continue
    if (new LocalObjectId(name).toString() !== key) continue
    if (name === "workspace-cutover") continue
    names.push(name)
  }
  return names
}

type RotateInvokeResult =
  | { ok: true; value: { rootVersion: number; rewrapped: RewrappedCounts; verified: true } }
  | { ok: false; error: { vaultError: { error: string; message: string } } }

export async function rotateLocalRootKey(rawDataDir: string, options: RotateLocalRootKeyOptions = {}): Promise<RotateLocalRootKeyResult> {
  process.umask(0o077)
  const dataDir = resolve(rawDataDir)
  ensureSafeDirectory(dataDir, refuseDataDir)
  const release = acquireDataLock(dataDir)
  try {
    const dbPath = join(dataDir, "directory.sqlite")
    const hasDirectory = existsSync(dbPath)
    let hasAccount = false
    if (hasDirectory) {
      const checkDb = new LocalD1(dbPath)
      try {
        checkDb.migrate(MIGRATIONS)
        hasAccount = checkDb.db.query("SELECT 1 FROM accounts LIMIT 1").get() !== null
      } finally {
        checkDb.db.close()
      }
    }

    const custodyHost: CustodyHost = {
      ...(options.custody ?? { platform: process.platform, env: process.env, helper: null }),
      ...(options.kekFile !== undefined && options.custody?.kekFile === undefined ? { kekFile: options.kekFile } : {}),
      ...(options.strictCustody !== undefined ? { strict: options.strictCustody } : {}),
    }

    const loaded = await loadSecrets(dataDir, custodyHost, storedData(dataDir, hasAccount))
    const { secrets, custody } = loaded
    const existingRing = parseRootKeyMap(secrets.ROOT_KEYS)
    const existingVersions = Object.keys(existingRing).map(Number).sort((a, b) => a - b)
    const previousVersion = existingVersions.at(-1)!
    const nextVersion = previousVersion + 1

    const nextKeyRaw = crypto.getRandomValues(new Uint8Array(32))
    let nextKeyB64: string
    try {
      nextKeyB64 = b64url(nextKeyRaw)
    } finally {
      nextKeyRaw.fill(0)
    }

    const transitionalSecrets = {
      ...secrets,
      ROOT_KEYS: JSON.stringify({ ...existingRing, [String(nextVersion)]: nextKeyB64 }),
    }
    // Persist both old and new root keys durably before modifying any SQLite object.
    await saveSecrets(dataDir, custodyHost, custody, transitionalSecrets)

    const workspaces = discoverWorkspaceObjects(dataDir)
    const totalRewrapped: RewrappedCounts = {
      itemSecrets: 0,
      itemSecretHistory: 0,
      adoptionSecrets: 0,
      oauthVerifiers: 0,
    }

    if (workspaces.length > 0) {
      const tenants = new LocalNamespace<object, { invoke(inv: unknown): Promise<RotateInvokeResult> }>(dataDir, "WorkspaceVault", WorkspaceVault as never)
      tenants.bind({
        VAULT_ORIGIN: "http://localhost:7787",
        RP_ID: "localhost",
        ...transitionalSecrets,
      })
      try {
        for (const tenant of workspaces) {
          const result = await tenants.getByName(tenant).invoke({
            op: "vault.rotateRootKey",
            input: {},
            auth: { kind: "system", reason: "local root key rotation" },
          })
          if (!result.ok) {
            throw new CliError("failed", `Root key rotation failed for workspace ${tenant}: ${result.error.vaultError.message}`, {
              say: "The transitional keyring containing both old and new root keys was kept so no data was lost. Fix the error and re-run rotation.",
            })
          }
          if (result.value.rootVersion !== nextVersion || !result.value.verified) {
            throw new CliError("failed", `Workspace ${tenant} did not verify rotation to root key version ${nextVersion}.`, {
              say: "The transitional keyring was kept; inspect workspace storage before retiring old versions.",
            })
          }
          totalRewrapped.itemSecrets += result.value.rewrapped.itemSecrets
          totalRewrapped.itemSecretHistory += result.value.rewrapped.itemSecretHistory
          totalRewrapped.adoptionSecrets += result.value.rewrapped.adoptionSecrets
          totalRewrapped.oauthVerifiers += result.value.rewrapped.oauthVerifiers
        }
      } finally {
        await tenants.drainAndClose()
      }
    }

    // Opt-in prune (default false) so existing local dumps sealed under older
    // root key versions remain restorable until the operator explicitly prunes.
    const pruneRetired = options.pruneRetired === true
    let prunedVersions: number[] = []
    if (pruneRetired) {
      const finalSecrets = {
        ...secrets,
        ROOT_KEYS: JSON.stringify({ [String(nextVersion)]: nextKeyB64 }),
      }
      // Read-only verification: actually decrypt every stored ciphertext in
      // every workspace under ONLY the new root key before pruning retired
      // versions from custody (zero writes, zero duplicate audit entries).
      if (workspaces.length > 0) {
        const verifyTenants = new LocalNamespace<object, { invoke(inv: unknown): Promise<RotateInvokeResult> }>(dataDir, "WorkspaceVault", WorkspaceVault as never)
        verifyTenants.bind({
          VAULT_ORIGIN: "http://localhost:7787",
          RP_ID: "localhost",
          ...finalSecrets,
        })
        try {
          for (const tenant of workspaces) {
            const check = await verifyTenants.getByName(tenant).invoke({
              op: "vault.rotateRootKey",
              input: { verifyOnly: true },
              auth: { kind: "system", reason: "verify root key rotation" },
            })
            if (!check.ok || !check.value.verified) {
              throw new CliError("failed", `Post-rotation verification failed for workspace ${tenant}; keeping retired root keys.`, {
                say: "Re-run root key rotation to finish re-wrapping remaining records.",
              })
            }
          }
        } finally {
          await verifyTenants.drainAndClose()
        }
      }
      await saveSecrets(dataDir, custodyHost, custody, finalSecrets)
      prunedVersions = existingVersions
    }

    return {
      previousVersion,
      rootVersion: nextVersion,
      custody,
      workspacesRotated: workspaces.length,
      totalRewrapped,
      prunedVersions,
    }
  } finally {
    release()
  }
}
