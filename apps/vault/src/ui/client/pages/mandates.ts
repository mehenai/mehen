// The mandate pages' wiring (pages/mandates.ts): Pause, Stop and Resume on
// a mandate's page and the machine page's card, and the sign page, whose
// summary follows the form and whose Sign with passkey is enabled only for
// terms the page can build. The flows are mandate-sign.ts.

import type { MandateClass } from "@mehen/protocol"
import { MANDATE_CLASSES } from "@mehen/protocol/mandate-terms"
import { MANDATE_PAUSE_ALL_RELOAD, MANDATE_RESUME_NO_PASSKEY_WORDS, MANDATE_SIGNING_WORDS, MANDATE_WAITING_WORDS, mandatePauseAllRefusedWords, mandateSummaryWords } from "../../wording.ts"
import { type Boot, all, el, find, inlineConfirm, must, spelledNodes, withBusy } from "../dom.ts"
import { type MandateFormChoice, YOLO_DURATION_MS, type YoloDuration, type YoloPreset, changeMandate, isYoloDuration, isYoloPreset, mandateTermsOf, pauseMandates, resumeMandate, resumeNeedsPasskey, signMandate, yoloPresetClassesValid } from "../mandate-sign.ts"
import type { ShellState } from "../shell-logic.ts"
import { needShell } from "./workspace.ts"

const DAY_MS = 86_400_000

// Pause, Stop and Resume in each region that carries the mandate and the
// revision it shows: the mandate's terms and its Stop fold, or the
// machine page's card.
export function initMandateControls(shell: ShellState): void {
  for (const region of all('[data-mandate][data-rev]')) {
    const id = region.dataset.mandate ?? ""
    const rev = Number(region.dataset.rev)
    const press = (action: string, waiting: string, run: () => Promise<unknown>) => {
      for (const button of all<HTMLButtonElement>(`[data-action="${action}"]`, region)) {
        if (button.closest("[data-mandate]") !== region) continue
        button.addEventListener("click", () => void withBusy(button, waiting, async () => {
          await run()
          location.reload()
        }))
      }
    }
    press("mandate-pause", MANDATE_WAITING_WORDS, () => changeMandate(shell, id, rev, "pause"))
    press("mandate-stop", MANDATE_WAITING_WORDS, () => changeMandate(shell, id, rev, "stop"))
    press("mandate-resume", MANDATE_WAITING_WORDS, () => resumeMandate(shell, id, rev))
    const hint = find('[data-region="mandate-resume-hint"]', region)
    if (hint !== null && hint.closest("[data-mandate]") === region) void showResumeHint(shell, region, hint, id, rev)
  }
}

// No passkey needed under Resume, and no passkey mark on it, when the vault
// plans none for this press.
async function showResumeHint(shell: ShellState, region: HTMLElement, hint: HTMLElement, id: string, rev: number): Promise<void> {
  if (await resumeNeedsPasskey(shell, id, rev)) return
  hint.textContent = MANDATE_RESUME_NO_PASSKEY_WORDS
  for (const button of all('[data-action="mandate-resume"]', region)) if (button.closest("[data-mandate]") === region) button.querySelector("svg")?.remove()
}

// Pause all on the list: after one confirmation, each mandate at the
// revision shown, one request each; one changed since stays as it is. When
// any could not be paused, the page says how many, and the list is shown
// again from the link it gives.
export function initMandates(_boot: Boot, shell: ShellState | null): void {
  const button = find<HTMLButtonElement>('[data-action="mandate-pause-all"]')
  if (button === null) return
  const ws = needShell(shell)
  const notice = must('[data-region="mandates-pause-all-refused"]')
  button.addEventListener("click", () => {
    inlineConfirm(button, button.dataset.confirm ?? "Pause all mandates?", "Pause all", () => {
      void withBusy(button, MANDATE_WAITING_WORDS, async () => {
        const { total, refused } = await pauseMandates(ws, button.dataset.pause ?? "")
        if (refused === 0) {
          location.reload()
          return
        }
        const reload = el("a", null, MANDATE_PAUSE_ALL_RELOAD) as HTMLAnchorElement
        reload.href = location.href
        notice.replaceChildren(`${mandatePauseAllRefusedWords(refused, total)} `, reload)
        notice.hidden = false
      })
    })
  })
}

export function initMandate(_boot: Boot, shell: ShellState | null): void {
  initMandateControls(needShell(shell))
}

const PRESET_SPECS: Readonly<Record<YoloPreset, { classes: MandateClass[]; caps: Record<MandateClass, number>; duration: YoloDuration; burst: number; label: string }>> = {
  "read-only": { classes: ["read"], caps: { read: 1000, change: 0, send: 0, delete: 0 }, duration: "4h", burst: 60, label: "Read-only" },
  dev: { classes: ["read", "change"], caps: { read: 500, change: 100, send: 0, delete: 0 }, duration: "2h", burst: 30, label: "Dev" },
  ship: { classes: ["read", "change", "send"], caps: { read: 500, change: 200, send: 10, delete: 0 }, duration: "4h", burst: 15, label: "Ship" },
}

function yoloBoundLine(terms: { duration?: YoloDuration; preset?: YoloPreset; maxPerMinute?: number }): string | null {
  if (!terms.duration && !terms.preset && terms.maxPerMinute === undefined) return null
  const parts: string[] = []
  if (terms.duration) parts.push(`${terms.duration} bounded session`)
  if (terms.preset) parts.push(`${PRESET_SPECS[terms.preset].label} preset`)
  if (terms.maxPerMinute !== undefined) parts.push(`max ${terms.maxPerMinute} req/min`)
  return `YOLO session bounds: ${parts.join(" · ")}.`
}

// What the sign form holds now, read from its inputs.
function formChoice(form: HTMLElement): MandateFormChoice {
  const classes = all<HTMLInputElement>('[data-input="mandate-class"]', form).filter((c) => c.checked).map((c) => c.value as MandateClass)
  const caps = Object.fromEntries(MANDATE_CLASSES.map((c) => [c, Number(find<HTMLInputElement>(`[data-input="mandate-cap"][data-class="${c}"]`, form)?.value ?? "0")])) as Record<MandateClass, number>
  const listed = find<HTMLInputElement>('[data-input="mandate-items"]:checked', form)?.value !== "all"
  const items = listed ? all<HTMLInputElement>('[data-input="mandate-item"]', form).filter((i) => i.checked).map((i) => i.value) : "all" as const
  const ttlDays = Number(find<HTMLInputElement>('[data-input="mandate-ttl"]:checked', form)?.value ?? "0")
  const scheduled = find<HTMLInputElement>('[data-input="mandate-schedule"]', form)?.checked === true
  const windows = all('[data-region="mandate-window"]', form).map((w) => ({
    days: all<HTMLInputElement>('[data-input="mandate-day"]', w).filter((d) => d.checked).map((d) => Number(d.value)),
    from: must<HTMLInputElement>('[data-input="mandate-from"]', w).value,
    to: must<HTMLInputElement>('[data-input="mandate-to"]', w).value,
  }))
  const schedule = scheduled ? { tz: must<HTMLInputElement>('[data-input="mandate-tz"]', form).value, windows } : null
  const rawDuration = find<HTMLInputElement>('[data-input="mandate-duration"]', form)?.value.trim() ?? ""
  const rawPreset = find<HTMLInputElement>('[data-input="mandate-preset"]', form)?.value.trim() ?? ""
  const rawSession = find<HTMLInputElement>('[data-input="mandate-session-id"]', form)?.value.trim() ?? ""
  const rawBurst = find<HTMLInputElement>('[data-input="mandate-max-per-minute"]', form)?.value.trim() ?? ""
  const parsedBurst = rawBurst !== "" ? Number(rawBurst) : null
  return {
    classes,
    caps,
    items,
    ttlDays,
    schedule,
    note: must<HTMLInputElement>('[data-input="mandate-note"]', form).value,
    duration: isYoloDuration(rawDuration) ? rawDuration : null,
    preset: isYoloPreset(rawPreset) ? rawPreset : null,
    sessionId: rawSession !== "" ? rawSession : null,
    maxPerMinute: parsedBurst !== null && Number.isFinite(parsedBurst) ? parsedBurst : null,
  }
}

export function initMandateSign(boot: Boot, shell: ShellState | null): void {
  if (boot.refused === true) return
  const ws = needShell(shell)
  const form = must('[data-form="mandate-sign"]')
  const summary = must('[data-region="mandate-summary"]')
  const refusal = must('[data-region="mandate-refusal"]')
  const sign = must<HTMLButtonElement>('[data-action="mandate-sign"]')
  const device = String(boot.device ?? "")
  const machine = String(boot.machine ?? "")
  const shown = { signer: String(boot.signer ?? ""), proposal: typeof boot.proposal === "string" ? boot.proposal : null }
  const tz = must<HTMLInputElement>('[data-input="mandate-tz"]', form)
  const timeZone = Intl.DateTimeFormat().resolvedOptions().timeZone
  if (tz.value === "") tz.value = timeZone
  const slugs = new Map(all<HTMLInputElement>('[data-input="mandate-item"]', form).map((i) => [i.value, i.dataset.slug ?? ""]))
  const presetRegion = find('[data-region="yolo-presets"]')
  const burstBadge = find('[data-region="yolo-burst"]')
  const hiddenInput = (name: string) => find<HTMLInputElement>(`[data-input="${name}"]`, form)
  const setDurationState = (dur: YoloDuration | null) => {
    const durInput = hiddenInput("mandate-duration")
    if (durInput) durInput.value = dur ?? ""
    if (presetRegion) {
      for (const btn of all<HTMLButtonElement>('[data-action="yolo-duration"]', presetRegion)) {
        btn.setAttribute("aria-pressed", dur !== null && btn.dataset.duration === dur ? "true" : "false")
      }
    }
    if (dur !== null) {
      const oneDay = find<HTMLInputElement>('[data-input="mandate-ttl"][value="1"]', form)
      if (oneDay) oneDay.checked = true
    }
  }
  const setPresetState = (preset: YoloPreset | null) => {
    const presetInput = hiddenInput("mandate-preset")
    if (presetInput) presetInput.value = preset ?? ""
    if (presetRegion) {
      for (const btn of all<HTMLButtonElement>('[data-action="yolo-preset"]', presetRegion)) {
        btn.setAttribute("aria-pressed", preset !== null && btn.dataset.preset === preset ? "true" : "false")
      }
    }
  }
  const setBurstState = (burst: number | null) => {
    const burstInput = hiddenInput("mandate-max-per-minute")
    if (burstInput) burstInput.value = burst !== null ? String(burst) : ""
    if (burstBadge) burstBadge.textContent = `Burst limit: ${burst ?? 120} req/min`
  }
  const redraw = () => {
    const choice = formChoice(form)
    for (const field of all('[data-region="mandate-cap"]', form)) field.hidden = !(field.dataset.class === "read" || choice.classes.includes(field.dataset.class as MandateClass))
    for (const tick of all<HTMLInputElement>('[data-input="mandate-item"]', form)) tick.disabled = choice.items === "all" || tick.dataset.never !== undefined
    must('[data-region="mandate-schedule"]', form).hidden = choice.schedule === null
    const built = mandateTermsOf(device, choice)
    if ("refusal" in built) {
      summary.replaceChildren()
      refusal.textContent = built.refusal
      refusal.hidden = false
      sign.disabled = true
      return
    }
    const t = built.terms
    const items = t.items === "all" ? "all" as const : t.items.map((id) => slugs.get(id) ?? id)
    const endsAt = t.duration ? Date.now() + YOLO_DURATION_MS[t.duration] : Date.now() + t.ttlDays * DAY_MS
    const lines = mandateSummaryWords({ machine, classes: t.classes, caps: t.caps, items, endsAt, schedule: t.schedule, timeZone })
    const bound = yoloBoundLine(t)
    const allLines = bound !== null ? [...lines, bound] : lines
    summary.replaceChildren(...allLines.map((line) => {
      const p = el("p", null)
      p.append(...spelledNodes(line))
      return p
    }))
    refusal.hidden = true
    sign.disabled = false
  }
  form.addEventListener("change", (event) => {
    const target = event.target as HTMLInputElement | null
    if (target?.dataset.input === "mandate-ttl") {
      setDurationState(null)
    } else if (target?.dataset.input === "mandate-class") {
      const choice = formChoice(form)
      if (choice.preset && !yoloPresetClassesValid(choice.preset, choice.classes)) {
        setPresetState(null)
      }
    }
    redraw()
  })
  form.addEventListener("input", redraw)
  // A renewed or copied mandate's terms fill the form only when pressed.
  const source = document.querySelector<HTMLTemplateElement>('template[data-region="mandate-source-form"]')
  const use = document.querySelector<HTMLButtonElement>('[data-action="mandate-use-source"]')
  if (source && use) use.addEventListener("click", () => {
    form.replaceChildren(source.content.cloneNode(true))
    const zone = form.querySelector<HTMLInputElement>('[data-input="mandate-tz"]')
    if (zone && zone.value === "") zone.value = timeZone
    const next = formChoice(form)
    setPresetState(next.preset ?? null)
    setDurationState(next.duration ?? null)
    setBurstState(next.maxPerMinute ?? null)
    use.disabled = true
    redraw()
  })
  // YOLO session preset & bounded duration buttons: pre-fill classes, caps,
  // bounded duration and burst limit in the form without weakening passkey review.
  if (presetRegion) {
    for (const btn of all<HTMLButtonElement>('[data-action="yolo-preset"]', presetRegion)) {
      btn.addEventListener("click", () => {
        const key = btn.dataset.preset ?? ""
        if (!isYoloPreset(key)) return
        const spec = PRESET_SPECS[key]
        setPresetState(key)
        for (const box of all<HTMLInputElement>('[data-input="mandate-class"]', form)) {
          if (box.value !== "read") box.checked = spec.classes.includes(box.value as MandateClass)
        }
        for (const cls of MANDATE_CLASSES) {
          const capInput = find<HTMLInputElement>(`[data-input="mandate-cap"][data-class="${cls}"]`, form)
          if (capInput && spec.caps[cls] > 0) capInput.value = String(spec.caps[cls])
        }
        setDurationState(spec.duration)
        setBurstState(spec.burst)
        const noteInput = find<HTMLInputElement>('[data-input="mandate-note"]', form)
        if (noteInput) noteInput.value = `YOLO ${spec.label} session on ${machine}`.slice(0, 200)
        redraw()
      })
    }
    for (const btn of all<HTMLButtonElement>('[data-action="yolo-duration"]', presetRegion)) {
      btn.addEventListener("click", () => {
        const raw = btn.dataset.duration ?? ""
        if (!isYoloDuration(raw)) return
        setDurationState(raw)
        redraw()
      })
    }
  }
  redraw()
  // withBusy enables the button again after a refusal; redraw puts back
  // whether the terms can be signed.
  sign.addEventListener("click", () => void withBusy(sign, MANDATE_SIGNING_WORDS, async () => {
    const built = mandateTermsOf(device, formChoice(form))
    if ("refusal" in built) return
    const { mandate } = await signMandate(ws, shown, built.terms)
    location.assign(`/w/${encodeURIComponent(ws.identity.workspace.slug)}/mandates/${encodeURIComponent(mandate.id)}`)
  }).then(redraw))
}
