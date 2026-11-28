// POST /v1/relay: the DO authorises and hands back the injection material;
// this Worker makes the upstream call so the DO never waits on upstream
// latency.

import { z } from "zod"
import { RelayRequest } from "@mehen/protocol/api"
import { base64UrlDecode } from "@mehen/protocol"
import { FORWARDED_HEADER } from "@mehen/protocol/api"
import { VaultError, parseJson, responseFor } from "../http.ts"
import { MAX_RELAY_UPSTREAM_TIMEOUT_MS, type RelayMaterial, forwardRelay, supportsGetRequestBody } from "../relay/forward.ts"
import type { Route } from "../router.ts"
import { invokeVault } from "../vault/client.ts"
import { type Handler, deviceRequest } from "./context.ts"

export function assertRelayBodySupported(method: string, body: Uint8Array<ArrayBuffer> | null): void {
  if (body !== null && body.byteLength > 0 && (method === "HEAD" || (method === "GET" && !supportsGetRequestBody()))) {
    throw new VaultError("bad_request", `${method} requests with a body are not supported by this vault runtime; send the request as POST instead.`)
  }
}

// RelayRequest allows a 14,000,000 character base64url body; this leaves
// room for the JSON around it.
export const MAX_RELAY_REQUEST_BYTES = 14 * 1024 * 1024

export function latencyBucketOf(elapsedMs: number): "<100ms" | "100ms-500ms" | "500ms-2s" | "2s-10s" | "10s-30s" | ">30s" {
  if (elapsedMs < 100) return "<100ms"
  if (elapsedMs < 500) return "100ms-500ms"
  if (elapsedMs < 2_000) return "500ms-2s"
  if (elapsedMs < 10_000) return "2s-10s"
  if (elapsedMs < 30_000) return "10s-30s"
  return ">30s"
}

export const relayRoutes: Route<Handler>[] = [
  {
    method: "POST",
    path: "/v1/relay",
    handler: async (rc) => {
      const device = await deviceRequest(rc, MAX_RELAY_REQUEST_BYTES)
      const raw = parseJson(z.unknown(), device.body)
      if (typeof raw === "object" && raw !== null && ["policyMode", "env", "environment"].some((field) => field in raw)) throw new VaultError("bad_request", "A relay request cannot select a policy mode or claim an environment.", { next: { say: "Remove policyMode, env and environment from the relay request body." } })
      const input = parseJson(RelayRequest, device.body)
      const material = (await device.call("relay.authorise", input)) as RelayMaterial
      let body: Uint8Array<ArrayBuffer> | null = null
      if (input.body !== undefined && input.body !== "") {
        try {
          body = base64UrlDecode(input.body)
        } catch {
          throw new VaultError("bad_request", "The relay body must be base64url.")
        }
      }
      assertRelayBodySupported(material.method, body)
      const host = new URL(material.url).host
      const rawTimeout = rc.request.headers.get("mehen-timeout-ms")
      const parsedTimeout = rawTimeout !== null && /^\d{1,7}$/.test(rawTimeout.trim()) ? Number(rawTimeout.trim()) : undefined
      const timeoutMs = parsedTimeout !== undefined && parsedTimeout > 0 ? Math.min(parsedTimeout, MAX_RELAY_UPSTREAM_TIMEOUT_MS) : undefined
      const startedAt = Date.now()
      try {
        return await forwardRelay(material, body, {
          signal: rc.request.signal,
          ...(timeoutMs !== undefined ? { timeoutMs } : {}),
          onEcho: (items) => {
            rc.ctx.waitUntil(
              invokeVault(rc.env, device.tenant, { op: "relay.echo", input: { items, host, ...(material.workspaceAudit?{workspaceAudit:material.workspaceAudit}:{}) }, auth: { kind: "system", reason: "relay echo" } }).catch(() => undefined),
            )
          },
          onUpstreamError: ({ status, errorCode }) => {
            const bucket = latencyBucketOf(Math.max(0, Date.now() - startedAt))
            rc.ctx.waitUntil(
              invokeVault(rc.env, device.tenant, {
                op: "relay.upstream_error",
                input: {
                  items: material.items,
                  status,
                  errorCode,
                  latencyBucket: bucket,
                  ...(material.workspaceAudit ? { workspaceAudit: material.workspaceAudit } : {}),
                },
                auth: { kind: "system", reason: "relay upstream error" },
              }).catch(() => undefined),
            )
          },
        })
      } catch (error) {
        // From here the request may have gone upstream: never marked as
        // refused before forwarding (markRelayRefusal).
        if (!(error instanceof VaultError)) console.error(JSON.stringify({ at: "relay.forward", error: error instanceof Error ? error.name : "unknown" }))
        const refused = responseFor(error)
        refused.headers.set(FORWARDED_HEADER, "yes")
        return refused
      }
    },
  },
]
