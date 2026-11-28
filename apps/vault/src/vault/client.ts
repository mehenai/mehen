// The Worker's way into a tenant's Durable Object.

import type { Env } from "../env.ts"
import { VaultError } from "../http.ts"
import type { Invocation, InvocationResult } from "./core.ts"
import { d1ManagedDirectory, managedDirectory } from "./managed-platform.ts"
import { timed } from "../server-timing.ts"

export const TENANT_ID = /^tn_[A-Za-z0-9]{8,40}$/
const TENANT_KNOWN_TTL_MS = 60_000
const TENANT_KNOWN_MAX_ENTRIES = 4096
const knownTenants = new WeakMap<Env["DB"], Map<string, number>>()

export function unauthenticatedDeviceError(): VaultError {
  const command = "mehen enrol --workspace <slug>"
  return new VaultError("unauthenticated", "This machine is not enrolled in this vault.", {
    next: { command, say: `This machine is not enrolled with the vault; run \`${command}\` and approve it in the browser.` },
  })
}

function rememberKnownTenant(db: Env["DB"], tenant: string, now: number): void {
  let cache = knownTenants.get(db)
  if (!cache) {
    cache = new Map<string, number>()
    knownTenants.set(db, cache)
  }
  if (cache.has(tenant)) cache.delete(tenant)
  if (cache.size >= TENANT_KNOWN_MAX_ENTRIES) {
    for (const [key, until] of cache) {
      if (until <= now) cache.delete(key)
      if (cache.size < TENANT_KNOWN_MAX_ENTRIES) break
    }
    while (cache.size >= TENANT_KNOWN_MAX_ENTRIES) {
      const oldest = cache.keys().next().value
      if (oldest === undefined) break
      cache.delete(oldest)
    }
  }
  cache.set(tenant, now + TENANT_KNOWN_TTL_MS)
}

// Untrusted /v1/* proofs name their tenant before signature verification.
// Checking the directory first stops arbitrary tn_* ids from opening or
// creating empty Durable Objects (and permanent SQLite stores locally).
// Positive D1 hits are cached per isolate DB handle for 60s (max 4096 entries);
// misses are never cached and always fail closed.
export async function tenantKnown(env: Env, tenant: string): Promise<boolean> {
  if (!TENANT_ID.test(tenant)) return false
  const now = Date.now()
  const cache = knownTenants.get(env.DB)
  const until = cache?.get(tenant)
  if (until !== undefined) {
    if (now < until) {
      // Refresh recency for LRU eviction.
      cache!.delete(tenant)
      cache!.set(tenant, until)
      return true
    }
    cache!.delete(tenant)
  }
  const row = await env.DB.prepare(
    "SELECT 1 AS ok FROM workspaces WHERE id = ? AND status = 'active' UNION ALL SELECT 1 AS ok FROM managed_workspaces WHERE tenant = ? AND status IN ('creating', 'active', 'deleting', 'deleted') LIMIT 1",
  )
    .bind(tenant, tenant)
    .first<{ ok: number }>()
  if (row !== null) {
    rememberKnownTenant(env.DB, tenant, now)
    return true
  }
  const dir = managedDirectory()
  if (dir !== d1ManagedDirectory) {
    if (dir.has) return dir.has(tenant)
    return (await dir.read(env.DB, tenant)) !== null
  }
  return false
}

export async function invokeVault(env: Env, tenant: string, invocation: Invocation): Promise<unknown> {
  if (!TENANT_ID.test(tenant)) throw unauthenticatedDeviceError()
  const result = (await timed("workspace", () => env.TENANT_VAULT.getByName(tenant).invoke(invocation))) as InvocationResult
  if (result.ok) return result.value
  const { error, message, ...extra } = result.error.vaultError
  throw new VaultError(error, message, extra)
}
