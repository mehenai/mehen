// Health, the public seal key, device observability, and the device panic buttons.

import { z } from "zod"
import { AuditScopeSchema, PUBLIC_SEAL_KEY_PATH, type WorkspaceAuditPage } from "@mehen/protocol"
import { VaultError, json, parseJson } from "../http.ts"
import type { WorkspaceHandler } from "./workspace-prefix.ts"
import type { Route } from "../router.ts"
import { sealPublicJwk } from "../seal-key.ts"
import { buildAuditExportResponse, conditionalJson, parseAuditQueryParams, parseUsageQueryParams } from "./audit-helpers.ts"
import { type Handler, deviceRequest, workspaceCall } from "./context.ts"

const DeviceVerifyBody = z.strictObject({ scope: AuditScopeSchema.optional() })

export const systemRoutes: Route<Handler>[] = [
  { method: "POST",path: "/v1/devices/self/revoke",handler: async rc => json(await (await deviceRequest(rc)).call("devices.revokeSelf")) },
  { method: "GET", path: "/healthz", handler: async () => json({ ok: true }) },
  {
    method: "GET",
    path: PUBLIC_SEAL_KEY_PATH,
    handler: async ({ env }) => json(await sealPublicJwk(env), 200, { "cache-control": "public, max-age=300" }),
  },
  {
    method: "GET",
    path: "/v1/me",
    handler: async (rc) => {
      const device = await deviceRequest(rc)
      return json(await device.call("devices.me"))
    },
  },
  {
    method: "POST",
    path: "/v1/freeze",
    handler: async (rc) => {
      const device = await deviceRequest(rc)
      return json(await device.call("tenant.freeze"))
    },
  },
  {
    method: "GET",
    path: "/v1/audit",
    handler: async (rc) => {
      const device = await deviceRequest(rc)
      const query = parseAuditQueryParams(rc.url.searchParams, true)
      const page = await device.call("tenant.device_audit", query)
      return conditionalJson(rc.request, page)
    },
  },
  {
    method: "POST",
    path: "/v1/audit/verify",
    handler: async (rc) => {
      const device = await deviceRequest(rc)
      const parsedBody = parseJson(DeviceVerifyBody, device.body)
      const queryScope = rc.url.searchParams.get("scope")
      let scope = parsedBody.scope
      if (scope === undefined && queryScope !== null && queryScope !== "") {
        const parsedScope = AuditScopeSchema.safeParse(queryScope)
        if (!parsedScope.success) throw new VaultError("bad_request", "Invalid scope: use self or workspace.")
        scope = parsedScope.data
      }
      return json(await device.call("tenant.device_audit_verify", scope ? { scope } : {}))
    },
  },
  {
    method: "GET",
    path: "/v1/usage",
    handler: async (rc) => {
      const device = await deviceRequest(rc)
      const query = parseUsageQueryParams(rc.url.searchParams, true)
      return json(await device.call("tenant.device_usage", query))
    },
  },
]

export const workspaceSystemRoutes: Route<WorkspaceHandler>[] = [
  { method: "POST", path: "/freeze", handler: async (rc, workspace) => json(await workspaceCall(rc, workspace, "access.freeze", {})) },
  { method: "GET", path: "/audit", handler: async (rc, workspace) => {
    const query = parseAuditQueryParams(rc.url.searchParams, false)
    return json(await workspaceCall(rc, workspace, "tenant.audit", query))
  } },
  { method: "POST", path: "/audit/verify", handler: async (rc, workspace) => json(await workspaceCall(rc, workspace, "tenant.audit_verify", {})) },
  { method: "GET", path: "/audit/export", handler: async (rc, workspace) => buildAuditExportResponse(
    workspace.workspace.slug,
    rc.url.searchParams,
    (query) => workspaceCall(rc, workspace, "tenant.audit", query) as Promise<WorkspaceAuditPage>,
  ) },
  { method: "GET", path: "/usage", handler: async (rc, workspace) => {
    const query = parseUsageQueryParams(rc.url.searchParams, false)
    return json(await workspaceCall(rc, workspace, "tenant.usage", query))
  } },
]
