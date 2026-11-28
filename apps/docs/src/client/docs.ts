// The docs pages' one script, and every page works without it: the copy
// button on code (the app's wireCopy), the colour scheme toggle, and search
// as you type over /search-index.json with the same scoring the Worker's
// /search uses. Enter still submits the form to /search.

import { type SearchEntry, search } from "../search.ts"

const THEME_KEY = "mehen-docs-theme"
const COPIED_FOR_MS = 1200
const COPIED_ERROR_FOR_MS = 4000
const SUGGESTIONS = 8

type Theme = "light" | "dark" | null

const copyTimers = new WeakMap<HTMLButtonElement, ReturnType<typeof setTimeout>>()
let copyStatusTimer: ReturnType<typeof setTimeout> | undefined

function copyStatusNode(): HTMLElement {
  let node = document.getElementById("docs-copy-status")
  if (node !== null) return node
  node = document.createElement("span")
  node.id = "docs-copy-status"
  node.className = "sr-only"
  node.setAttribute("role", "status")
  node.setAttribute("aria-live", "polite")
  document.body.append(node)
  return node
}

// A <button data-copy> copies the text of the <code> beside it, announces the
// result via aria-live, and restores its original label cleanly on rapid clicks.
function wireCopy(): void {
  document.addEventListener("click", (event) => {
    const button = (event.target as Element | null)?.closest<HTMLButtonElement>("button[data-copy]")
    if (!button) return
    const code = button.parentElement?.querySelector("code")
    const text = code?.textContent ?? ""
    if (text === "") return
    const label = button.querySelector("span") ?? button
    if (button.dataset.label === undefined) button.dataset.label = label.textContent ?? "Copy"
    const original = button.dataset.label
    const finish = (buttonText: string, liveText: string, durationMs: number) => {
      const prior = copyTimers.get(button)
      if (prior !== undefined) clearTimeout(prior)
      if (copyStatusTimer !== undefined) clearTimeout(copyStatusTimer)
      label.textContent = buttonText
      const status = copyStatusNode()
      status.textContent = ""
      copyStatusTimer = setTimeout(() => {
        status.textContent = liveText
        copyStatusTimer = undefined
      }, 20)
      copyTimers.set(
        button,
        setTimeout(() => {
          label.textContent = original
          copyTimers.delete(button)
        }, durationMs),
      )
    }
    if (!navigator.clipboard?.writeText) {
      finish("Could not copy", "Could not copy automatically. Select and copy the text instead.", COPIED_ERROR_FOR_MS)
      return
    }
    void navigator.clipboard
      .writeText(text)
      .then(() => finish("Copied", "Copied to clipboard.", COPIED_FOR_MS))
      .catch(() => finish("Could not copy", "Could not copy automatically. Select and copy the text instead.", COPIED_ERROR_FOR_MS))
  })
}

function storedTheme(): Theme {
  try {
    const value = localStorage.getItem(THEME_KEY)
    return value === "light" || value === "dark" ? value : null
  } catch {
    return null
  }
}

function applyTheme(theme: Theme): void {
  const root = document.documentElement
  if (theme === null) delete root.dataset.theme
  else root.dataset.theme = theme
  const metas = document.querySelectorAll<HTMLMetaElement>('meta[name="theme-color"]')
  metas.forEach((meta, n) => meta.setAttribute("content", theme === "dark" ? "#0f1626" : theme === "light" ? "#f3ead8" : n === 0 ? "#f3ead8" : "#0f1626"))
  try {
    if (theme === null) localStorage.removeItem(THEME_KEY)
    else localStorage.setItem(THEME_KEY, theme)
  } catch {
    // Not kept; it still applies to this page.
  }
}

const THEME_WORDS: Record<"light" | "dark" | "system", string> = { light: "Light", dark: "Dark", system: "System" }

// Light, dark, then the system's scheme again.
function wireTheme(): void {
  const buttons = document.querySelectorAll<HTMLButtonElement>("[data-theme-toggle]")
  const label = (theme: Theme) => {
    for (const button of buttons) {
      const span = button.querySelector("span") ?? button
      span.textContent = THEME_WORDS[theme ?? "system"]
      button.setAttribute("aria-label", `Colour scheme: ${THEME_WORDS[theme ?? "system"]}. Switch it`)
    }
  }
  label(storedTheme())
  for (const button of buttons) {
    button.hidden = false
    button.addEventListener("click", () => {
      const current = storedTheme()
      const next: Theme = current === null ? "light" : current === "light" ? "dark" : null
      applyTheme(next)
      label(next)
    })
  }
}

function isEditable(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false
  return target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.tagName === "SELECT" || target.isContentEditable
}

function wireSearch(): void {
  const form = document.querySelector<HTMLFormElement>("form.search")
  const input = form?.querySelector<HTMLInputElement>("input[name=q]")
  const list = form?.querySelector<HTMLUListElement>(".search-results")
  if (!form || !input || !list) return
  let entries: SearchEntry[] | null = null
  let loading: Promise<boolean> | null = null
  let active = -1
  let failed = false

  const load = (): Promise<boolean> => {
    if (entries !== null) return Promise.resolve(true)
    loading ??= fetch("/search-index.json")
      .then((r) => {
        if (!r.ok) throw new Error(String(r.status))
        return r.json() as Promise<SearchEntry[]>
      })
      .then((loaded) => {
        entries = loaded
        failed = false
        return true
      })
      .catch(() => {
        loading = null
        failed = true
        return false
      })
    return loading
  }

  const statusEl = (() => {
    const existing = form.querySelector<HTMLParagraphElement>("p.search-empty")
    if (existing !== null) return existing
    const p = document.createElement("p")
    p.className = "search-empty"
    p.setAttribute("role", "status")
    p.hidden = true
    list.insertAdjacentElement("afterend", p)
    return p
  })()

  const options = () => Array.from(list.querySelectorAll<HTMLLIElement>('li[role="option"]'))

  const setActive = (index: number) => {
    const items = options()
    if (items.length === 0) {
      active = -1
      input.removeAttribute("aria-activedescendant")
      return
    }
    active = index < 0 ? -1 : index % items.length
    items.forEach((item, i) => {
      const selected = i === active
      item.setAttribute("aria-selected", String(selected))
      if (selected) {
        input.setAttribute("aria-activedescendant", item.id)
        item.scrollIntoView?.({ block: "nearest" })
      }
    })
    if (active === -1) input.removeAttribute("aria-activedescendant")
  }

  const clear = () => {
    list.replaceChildren()
    list.hidden = true
    statusEl.textContent = ""
    statusEl.hidden = true
    active = -1
    input.setAttribute("aria-expanded", "false")
    input.removeAttribute("aria-activedescendant")
  }

  const showMessage = (text: string) => {
    list.replaceChildren()
    list.hidden = true
    statusEl.textContent = text
    statusEl.hidden = false
    active = -1
    input.setAttribute("aria-expanded", "false")
    input.removeAttribute("aria-activedescendant")
  }

  const show = () => {
    const query = input.value.trim()
    if (query === "") return clear()
    if (failed || entries === null) return showMessage("Search unavailable. Press Enter to search.")
    const hits = search(entries, query, SUGGESTIONS)
    if (hits.length === 0) return showMessage(`No results for "${query}".`)
    statusEl.textContent = ""
    statusEl.hidden = true
    list.replaceChildren(
      ...hits.map((hit, i) => {
        const item = document.createElement("li")
        item.id = `search-opt-${i}`
        item.setAttribute("role", "option")
        item.setAttribute("aria-selected", "false")
        const link = document.createElement("a")
        link.href = hit.u
        const page = document.createElement("strong")
        page.textContent = hit.t
        const heading = document.createElement("span")
        heading.textContent = hit.h
        link.append(page, heading)
        item.append(link)
        return item
      }),
    )
    list.hidden = false
    active = -1
    input.setAttribute("aria-expanded", "true")
    input.removeAttribute("aria-activedescendant")
  }

  input.addEventListener("focus", () => void load())
  input.addEventListener("input", () => void load().then(show))
  input.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      if (input.value !== "" || !list.hidden || !statusEl.hidden) {
        event.preventDefault()
        input.value = ""
        clear()
      }
      return
    }
    const items = options()
    if (event.key === "ArrowDown" && !list.hidden && items.length > 0) {
      event.preventDefault()
      setActive(active < 0 ? 0 : active + 1)
      return
    }
    if (event.key === "ArrowUp" && !list.hidden && items.length > 0) {
      event.preventDefault()
      setActive(active <= 0 ? items.length - 1 : active - 1)
      return
    }
    if (event.key === "Enter" && active >= 0) {
      const link = items[active]?.querySelector<HTMLAnchorElement>("a")
      if (link) {
        event.preventDefault()
        location.assign(link.href)
      }
    }
  })
  document.addEventListener("keydown", (event) => {
    if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
      event.preventDefault()
      input.focus()
      input.select()
      return
    }
    if (event.key === "/" && !event.metaKey && !event.ctrlKey && !event.altKey && !isEditable(event.target)) {
      event.preventDefault()
      input.focus()
      input.select()
    }
  })
  document.addEventListener("click", (event) => {
    if (!form.contains(event.target as Node)) clear()
  })
}

wireCopy()
wireTheme()
wireSearch()
