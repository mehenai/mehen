// Client wiring for the chromeless /widget live browser HUD:
// - 5-second ETag-aware polling against GET /api/needs-you
// - Auto-pauses when hidden unless opt-in Desktop alerts (Web Notifications) are on
// - Instant 1-click Deny, Cancel, Mandate Pause and Mandate Stop emergency brake
// - BroadcastChannel sign-out / account-switch purge

import { api } from "../api.ts"
import { type Boot, find, must, withBusy } from "../dom.ts"
import { SHELL_CHANNEL, WORKSPACE_HEADER, parseShellMessage } from "../shell-logic.ts"
import { wireRings, wireTimes } from "../wires.ts"
import { CHECKING_AFTER_MS, InboxPoll, NEEDS_YOU_API, type PollAnswer, type PollOutcome, needsYouTitle, updatedWords } from "./needs-you-logic.ts"
import { WIDGET_NOTIFY_STORAGE_KEY, extractAlertableAsks, nextWidgetPollMs, seedSeenKeys } from "./widget-logic.ts"

const REDRAW_TIMEOUT_MS = 10_000

async function fetchInbox(headers: Record<string, string>): Promise<PollAnswer | null> {
  try {
    const response = await fetch(NEEDS_YOU_API, {
      credentials: "same-origin",
      cache: "no-store",
      headers: { accept: "application/json", ...headers },
    })
    let body: unknown = null
    if (response.status === 200) {
      try {
        body = await response.json()
      } catch {
        body = null
      }
    }
    return { status: response.status, etag: response.headers.get("etag"), body }
  } catch {
    return null
  }
}

async function fetchFreshWidgetBody(account: string): Promise<{ body: HTMLElement; etag: string | null } | null> {
  const abort = new AbortController()
  const timer = setTimeout(() => abort.abort(), REDRAW_TIMEOUT_MS)
  try {
    const response = await fetch(location.pathname, {
      credentials: "same-origin",
      cache: "no-store",
      headers: { accept: "text/html" },
      signal: abort.signal,
    })
    if (!response.ok || !(response.headers.get("content-type") ?? "").startsWith("text/html")) return null
    const doc = new DOMParser().parseFromString(await response.text(), "text/html")
    const rawBoot = doc.getElementById("app")?.dataset.boot ?? ""
    const parsed = JSON.parse(rawBoot) as { page?: unknown; account?: unknown; etag?: unknown } | null
    if (!parsed || parsed.page !== "widget" || parsed.account !== account) return null
    const body = doc.querySelector<HTMLElement>('[data-region="widget-body"]')
    if (!body) return null
    return { body: document.importNode(body, true) as HTMLElement, etag: typeof parsed.etag === "string" ? parsed.etag : null }
  } catch {
    return null
  } finally {
    clearTimeout(timer)
  }
}

function readNotifyPref(): boolean {
  try {
    return localStorage.getItem(WIDGET_NOTIFY_STORAGE_KEY) === "on" && typeof Notification !== "undefined" && Notification.permission === "granted"
  } catch {
    return false
  }
}

function writeNotifyPref(on: boolean): void {
  try {
    if (on) localStorage.setItem(WIDGET_NOTIFY_STORAGE_KEY, "on")
    else localStorage.removeItem(WIDGET_NOTIFY_STORAGE_KEY)
  } catch {
    // Private browsing or blocked storage.
  }
}

function notifyBrowser(title: string, body: string, href: string, tag: string): void {
  if (typeof Notification === "undefined" || Notification.permission !== "granted") return
  try {
    const n = new Notification(title, { body, tag })
    n.addEventListener("click", () => {
      window.open(href, "_blank", "noopener")
      n.close()
    })
  } catch {
    // Notification blocked by browser policy.
  }
}

export function initWidget(boot: Boot): void {
  const account = typeof boot.account === "string" ? boot.account : null
  if (account === null) return

  const poll = new InboxPoll()
  poll.prime(typeof boot.etag === "string" ? boot.etag : null)
  const updated = must('[data-region="widget-updated"]')
  const checking = must('[data-region="widget-checking"]')
  const retrying = must('[data-region="widget-retrying"]')
  const ended = must('[data-region="widget-ended"]')
  const notifyBtn = find<HTMLButtonElement>('[data-action="widget-notify"]')
  const notifyLabel = find('[data-region="widget-notify-label"]')
  const refreshBtn = find<HTMLButtonElement>('[data-action="widget-refresh"]')
  const bodyRegion = () => must('[data-region="widget-body"]')

  let shownAt = Date.now()
  let timer: ReturnType<typeof setTimeout> | undefined
  let busy = false
  let stopped = false
  let generation = 0
  let notifyEnabled = readNotifyPref()
  const seenKeys = new Set<string>()
  for (const el of document.querySelectorAll<HTMLElement>('[data-region="widget-ask"]')) {
    if (el.dataset.workspace && el.dataset.key) seenKeys.add(`${el.dataset.workspace}:${el.dataset.key}`)
  }

  const syncNotifyUi = () => {
    if (!notifyBtn) return
    notifyBtn.setAttribute("aria-pressed", notifyEnabled ? "true" : "false")
    if (notifyLabel) notifyLabel.textContent = notifyEnabled ? "Desktop alerts on" : "Desktop alerts"
  }
  syncNotifyUi()

  const end = () => {
    stopped = true
    clearTimeout(timer)
    poll.end()
    generation++
    bodyRegion().replaceChildren()
    ended.hidden = false
    retrying.hidden = true
    document.title = "Mehen HUD"
  }

  const schedule = () => {
    clearTimeout(timer)
    const wait = stopped ? null : nextWidgetPollMs(poll.ended, document.visibilityState === "visible", notifyEnabled)
    if (wait !== null) timer = setTimeout(() => void tick(), wait)
  }

  const redraw = async (commitEtag: string | null) => {
    const mine = ++generation
    const fresh = await fetchFreshWidgetBody(account)
    if (mine !== generation || poll.ended) return
    if (fresh === null) {
      retrying.hidden = false
      return
    }
    bodyRegion().replaceWith(fresh.body)
    wireRings(Date.now, fresh.body)
    wireTimes(fresh.body)
    poll.commit(fresh.etag ?? commitEtag)
    retrying.hidden = true
    shownAt = Date.now()
    updated.textContent = updatedWords(shownAt, shownAt)
  }

  const apply = async (outcome: PollOutcome, forceRedraw = false) => {
    if (outcome.kind === "ended") return end()
    if (outcome.kind === "failed") {
      retrying.hidden = false
      return
    }
    if (outcome.kind === "unchanged") {
      retrying.hidden = true
      shownAt = poll.lastOkAt ?? Date.now()
      updated.textContent = updatedWords(shownAt, Date.now())
      if (forceRedraw && document.visibilityState === "visible") await redraw(poll.shown)
      return
    }
    document.title = outcome.inbox.count > 0 ? `${needsYouTitle(outcome.inbox.count, outcome.inbox.complete)} HUD` : "Mehen HUD"
    if (notifyEnabled) {
      for (const alert of extractAlertableAsks(outcome.inbox, seenKeys)) {
        notifyBrowser(alert.title, alert.body, alert.href, alert.key)
      }
    } else {
      for (const k of seedSeenKeys(outcome.inbox)) seenKeys.add(k)
    }
    if (document.visibilityState === "visible") {
      await redraw(outcome.etag)
    } else {
      poll.commit(outcome.etag)
    }
  }

  const tick = async (force = false) => {
    clearTimeout(timer)
    if (stopped || busy || poll.ended) return
    if (!force && document.visibilityState !== "visible" && !notifyEnabled) return
    busy = true
    const { seq, headers } = poll.begin()
    const checkTimer = setTimeout(() => { checking.hidden = false }, CHECKING_AFTER_MS)
    const answer = await fetchInbox(force ? {} : headers)
    const outcome = poll.settle(seq, answer, Date.now())
    if (outcome !== null) await apply(outcome, force)
    clearTimeout(checkTimer)
    checking.hidden = true
    busy = false
    schedule()
  }

  notifyBtn?.addEventListener("click", () => {
    if (notifyEnabled) {
      notifyEnabled = false
      writeNotifyPref(false)
      syncNotifyUi()
      schedule()
      return
    }
    if (typeof Notification === "undefined") {
      if (notifyLabel) notifyLabel.textContent = "Alerts unsupported"
      return
    }
    void Notification.requestPermission().then((perm) => {
      notifyEnabled = perm === "granted"
      writeNotifyPref(notifyEnabled)
      syncNotifyUi()
      schedule()
    })
  })

  refreshBtn?.addEventListener("click", () => {
    void tick(true)
  })

  must("main").addEventListener("click", (event) => {
    const target = event.target as Element | null
    const denyBtn = target?.closest<HTMLButtonElement>('button[data-action="widget-deny"]')
    if (denyBtn && !denyBtn.disabled) {
      const ws = denyBtn.dataset.ws ?? ""
      const workspace = denyBtn.dataset.workspace ?? ""
      const id = denyBtn.dataset.id ?? ""
      void withBusy(denyBtn, "Denying...", async () => {
        await api(`/api/w/${encodeURIComponent(ws)}/approvals/${encodeURIComponent(id)}/deny`, {}, { [WORKSPACE_HEADER]: workspace })
        await redraw(null)
      })
      return
    }

    const cancelBtn = target?.closest<HTMLButtonElement>('button[data-action="widget-cancel"]')
    if (cancelBtn && !cancelBtn.disabled) {
      const ws = cancelBtn.dataset.ws ?? ""
      const workspace = cancelBtn.dataset.workspace ?? ""
      const kind = cancelBtn.dataset.kind === "connect" ? "connect" : "intakes"
      const id = cancelBtn.dataset.id ?? ""
      void withBusy(cancelBtn, "Stopping...", async () => {
        await api(`/api/w/${encodeURIComponent(ws)}/${kind}/${encodeURIComponent(id)}/cancel`, {}, { [WORKSPACE_HEADER]: workspace })
        await redraw(null)
      })
      return
    }

    const pauseBtn = target?.closest<HTMLButtonElement>('button[data-action="widget-mandate-pause"]')
    if (pauseBtn && !pauseBtn.disabled) {
      const ws = pauseBtn.dataset.ws ?? ""
      const workspace = pauseBtn.dataset.workspace ?? ""
      const id = pauseBtn.dataset.mandate ?? ""
      const rev = Number(pauseBtn.dataset.rev ?? "1")
      void withBusy(pauseBtn, "Pausing...", async () => {
        await api(`/api/w/${encodeURIComponent(ws)}/mandates/${encodeURIComponent(id)}/pause`, { rev }, { [WORKSPACE_HEADER]: workspace })
        await redraw(null)
      })
      return
    }

    const stopBtn = target?.closest<HTMLButtonElement>('button[data-action="widget-mandate-stop"]')
    if (stopBtn && !stopBtn.disabled) {
      const ws = stopBtn.dataset.ws ?? ""
      const workspace = stopBtn.dataset.workspace ?? ""
      const id = stopBtn.dataset.mandate ?? ""
      const rev = Number(stopBtn.dataset.rev ?? "1")
      void withBusy(stopBtn, "Stopping...", async () => {
        await api(`/api/w/${encodeURIComponent(ws)}/mandates/${encodeURIComponent(id)}/stop`, { rev }, { [WORKSPACE_HEADER]: workspace })
        await redraw(null)
      })
    }
  })

  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") void tick()
    else schedule()
  })
  window.addEventListener("focus", () => void tick())

  setInterval(() => {
    if (!poll.ended) updated.textContent = updatedWords(shownAt, Date.now())
  }, 5_000)

  if (typeof BroadcastChannel === "function") {
    const channel = new BroadcastChannel(SHELL_CHANNEL)
    channel.addEventListener("message", (event) => {
      const msg = parseShellMessage(event.data)
      if (msg === null || msg.origin !== location.origin) return
      if (msg.kind === "signed-out" || msg.account !== account) end()
    })
  }

  schedule()
}
