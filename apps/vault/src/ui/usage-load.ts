// Server-side loader for /w/:ws/usage via GET /api/w/:ws/usage?days=7|30|90.

import { type UsageRange, type UsageSummary, usageRangeDays } from "@mehen/protocol/usage"
import type { RequestContext, WorkspaceRequest } from "../routes/context.ts"
import { type Loaded, workspaceApiGet } from "./load.ts"

export async function loadWorkspaceUsage(
  rc: RequestContext,
  workspace: WorkspaceRequest,
  range: UsageRange,
): Promise<Loaded<UsageSummary>> {
  return workspaceApiGet<UsageSummary>(rc, workspace, `/usage?days=${usageRangeDays(range)}`)
}
