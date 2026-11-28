import type { Route } from "../router.ts"
import { conditionalJson } from "./audit-helpers.ts"
import { type Handler, deviceRequest } from "./context.ts"

export const pendingRoutes: Route<Handler>[] = [
  {
    method: "GET",
    path: "/v1/pending",
    handler: async (rc) => {
      const payload = await (await deviceRequest(rc)).call("pending.list")
      return conditionalJson(rc.request, payload)
    },
  },
]
