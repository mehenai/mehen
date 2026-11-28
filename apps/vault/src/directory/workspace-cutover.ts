import type { Env } from "../env.ts"
import { VaultError } from "../http.ts"

export const WORKSPACE_GENERATION = "workspaces-fresh-v1"
const checked = new WeakMap<Env["DB"], WeakSet<Env["TENANT_VAULT"]>>()

export function clearWorkspaceCutoverCacheForTest(db: Env["DB"]): void {
  checked.delete(db)
}

// Cache a verified schema and bound class for this isolate's lifetime.
// The cutover is one-way; binding identity keeps a different database or
// namespace from sharing a verified entry, and failures are never cached.
export async function assertWorkspaceCutover(env: Env): Promise<void> {
  if (checked.get(env.DB)?.has(env.TENANT_VAULT)) return
  try {
    const marker = await env.DB.prepare(`SELECT generation, EXISTS (SELECT 1 FROM sqlite_master WHERE type='table' AND name IN ('members','tenants','invites','security_notices')) AS legacy FROM workspace_cutover WHERE id=1`).first<{ generation: string; legacy: number }>()
    if (marker?.generation !== WORKSPACE_GENERATION || marker.legacy || await env.TENANT_VAULT.getByName("workspace-cutover").cutoverGeneration() !== WORKSPACE_GENERATION) throw new Error("Incomplete workspace cutover")
    let namespaces = checked.get(env.DB)
    if (!namespaces) { namespaces = new WeakSet(); checked.set(env.DB, namespaces) }
    namespaces.add(env.TENANT_VAULT)
  } catch {
    checked.get(env.DB)?.delete(env.TENANT_VAULT)
    throw new VaultError("upstream_failed", "Workspaces are unavailable until the fresh-start cutover completes.", { retryAfter: 60 })
  }
}
