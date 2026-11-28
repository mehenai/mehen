// The Worker's way into a tenant's Durable Object.

import type { Env } from "../env.ts"
import { VaultError } from "../http.ts"
import type { Invocation, InvocationResult } from "./core.ts"
import { d1ManagedDirectory, managedDirectory } from "./managed-platform.ts"
import { timed } from "../server-timing.ts"

export const TENANT_ID = /^tn_[A-Za-z0-9]{8,40}$/

export function unauthenticatedDeviceError(): VaultError {
  const command = "mehen enrol --workspace <slug>"
  return new VaultError("unauthenticated", "This machine is not enrolled in this vault.", {
    next: { command, say: `This machine is not enrolled with the vault; run \`${command}\` and approve it in the browser.` },
  })
}

// Untrusted /v1/* proofs name their tenant before signature verification.
// Checking the directory first stops arbitrary tn_* ids from opening or
// creating empty Durable Objects (and permanent SQLite stores locally).
export async function tenantKnown(env: Env, tenant: string): Promise<boolean> {
  if (!TENANT_ID.test(tenant)) return false
  const row = await env.DB.prepare(
    "SELECT 1 AS ok FROM workspaces WHERE id = ? AND status = 'active' UNION ALL SELECT 1 AS ok FROM managed_workspaces WHERE tenant = ? AND status IN ('creating', 'active', 'deleting', 'deleted') LIMIT 1",
  )
    .bind(tenant, tenant)
    .first<{ ok: number }>()
  if (row !== null) return true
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
