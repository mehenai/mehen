// Client wiring for /w/:ws/usage: 1-click Pause on active YOLO / mandate
// capacity rows using workspaceApi, keeping stale-tab guards intact.

import { type Boot, all, withBusy } from "../dom.ts"
import { changeMandate } from "../mandate-sign.ts"
import type { ShellState } from "../shell-logic.ts"
import { needShell } from "./workspace.ts"

export function initWorkspaceUsage(_boot: Boot, maybe: ShellState | null): void {
  const buttons = all<HTMLButtonElement>('[data-action="usage-mandate-pause"]')
  if (buttons.length === 0) return
  const shell = needShell(maybe)
  for (const button of buttons) {
    const id = button.dataset.mandate ?? ""
    const rev = Number(button.dataset.rev ?? "1")
    if (id === "") continue
    button.addEventListener("click", () => {
      void withBusy(button, "Pausing...", async () => {
        await changeMandate(shell, id, rev, "pause")
        location.reload()
      })
    })
  }
}
