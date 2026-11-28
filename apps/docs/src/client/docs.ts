// The docs pages' one script, and every page works without it: copy buttons
// on code blocks and "Copy as Markdown", the smart colour scheme toggle,
// desktop TOC scrollspy, and search as you type over /search-index.json with
// the same scoring the Worker's /search uses. Enter still submits to /search.

import { type SearchEntry, search } from "../search.ts"

const THEME_KEY = "mehen-docs-theme"
const COPIED_FOR_MS = 1200
const COPIED_ERROR_FOR_MS = 4000
const SUGGESTIONS = 8

type Theme = "light" | "dark" | null

const copyTimers = new WeakMap<HTMLButtonElement, ReturnType<typeof setTimeout>>()
const mdCache = new Map<string, string>()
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

function finishCopy(button: HTMLButtonElement, buttonText: string, liveText: string, durationMs: number): void {
  const label = button.querySelector("span") ?? button
  if (button.dataset.label === undefined) button.dataset.label = label.textContent ?? "Copy"
  const original = button.dataset.label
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

function copyText(button: HTMLButtonElement, text: string, successLive: string): void {
  if (!navigator.clipboard?.writeText) {
    finishCopy(button, "Could not copy", "Could not copy automatically. Select and copy the text instead.", COPIED_ERROR_FOR_MS)
    return
  }
  void navigator.clipboard
    .writeText(text)
    .then(() => finishCopy(button, "Copied", successLive, COPIED_FOR_MS))
    .catch(() => finishCopy(button, "Could not copy", "Could not copy automatically. Select and copy the text instead.", COPIED_ERROR_FOR_MS))
}

// A <button data-copy> copies the text of the <code> inside its .doc-code block,
// and a <button data-copy-md> fetches and caches the page's .md twin.
function wireCopy(): void {
  document.addEventListener("click", (event) => {
    const target = event.target as Element | null
    const codeButton = target?.closest<HTMLButtonElement>("button[data-copy]")
    if (codeButton) {
      const code = codeButton.closest(".doc-code")?.querySelector("code")
      const text = code?.textContent ?? ""
      if (text !== "") copyText(codeButton, text, "Copied to clipboard.")
      return
    }
    const mdButton = target?.closest<HTMLButtonElement>("button[data-copy-md]")
    if (!mdButton) return
    const mdUrl = mdButton.dataset.mdUrl ?? ""
    if (!mdUrl.startsWith("/") || !mdUrl.endsWith(".md")) return
    const cached = mdCache.get(mdUrl)
    if (cached !== undefined) {
      copyText(mdButton, cached, "Copied page as Markdown.")
      return
    }
    if (!navigator.clipboard?.writeText) {
      finishCopy(mdButton, "Could not copy", "Could not copy automatically. Open View .md to copy the text instead.", COPIED_ERROR_FOR_MS)
      return
    }
    void fetch(mdUrl)
      .then((response) => {
        if (!response.ok) throw new Error(String(response.status))
        return response.text()
      })
      .then((text) => {
        mdCache.set(mdUrl, text)
        copyText(mdButton, text, "Copied page as Markdown.")
      })
      .catch(() => finishCopy(mdButton, "Could not copy", "Could not fetch Markdown for this page.", COPIED_ERROR_FOR_MS))
  })
}

function osPrefersDark(): boolean {
  return window.matchMedia?.("(prefers-color-scheme: dark)").matches ?? false
}

function storedTheme(): Theme {
  try {
    const value = localStorage.getItem(THEME_KEY)
    return value === "light" || value === "dark" ? value : null
  } catch {
    return null
  }
}

function updateThemeColor(theme: Theme): void {
  const effectiveDark = theme === "dark" || (theme === null && osPrefersDark())
  const colour = effectiveDark ? "#0f1626" : "#f3ead8"
  for (const meta of document.querySelectorAll<HTMLMetaElement>('meta[name="theme-color"]')) {
    meta.setAttribute("content", colour)
  }
}

function applyTheme(theme: Theme): void {
  const root = document.documentElement
  if (theme === null) delete root.dataset.theme
  else root.dataset.theme = theme
  updateThemeColor(theme)
  try {
    if (theme === null) localStorage.removeItem(THEME_KEY)
    else localStorage.setItem(THEME_KEY, theme)
  } catch {
    // Not kept; it still applies to this page.
  }
}

const THEME_WORDS: Record<"light" | "dark" | "system", string> = { light: "Light", dark: "Dark", system: "System" }

// When following the system, the first click flips straight to the opposite
// scheme for immediate visual feedback, then cycles to the other explicit
// scheme, then back to System.
function nextTheme(current: Theme, prefersDark: boolean): Theme {
  const opposite: "light" | "dark" = prefersDark ? "light" : "dark"
  const same: "light" | "dark" = prefersDark ? "dark" : "light"
  if (current === null) return opposite
  if (current === opposite) return same
  return null
}

function wireTheme(): void {
  const buttons = document.querySelectorAll<HTMLButtonElement>("[data-theme-toggle]")
  const syncButtons = (theme: Theme) => {
    const mode = theme ?? "system"
    for (const button of buttons) {
      button.dataset.themeMode = mode
      const span = button.querySelector("span") ?? button
      span.textContent = THEME_WORDS[mode]
      button.setAttribute("aria-label", `Colour scheme: ${THEME_WORDS[mode]}. Switch it`)
    }
  }
  const initial = storedTheme()
  updateThemeColor(initial)
  syncButtons(initial)
  for (const button of buttons) {
    button.hidden = false
    button.addEventListener("click", () => {
      const next = nextTheme(storedTheme(), osPrefersDark())
      applyTheme(next)
      syncButtons(next)
    })
  }
  const media = window.matchMedia?.("(prefers-color-scheme: dark)")
  media?.addEventListener?.("change", () => {
    if (storedTheme() === null) updateThemeColor(null)
  })
}

// Highlight the current section in the desktop On this page sidebar.
function wireTocScrollspy(): void {
  const toc = document.querySelector<HTMLElement>("nav.toc")
  if (!toc || typeof IntersectionObserver === "undefined") return
  const links = Array.from(toc.querySelectorAll<HTMLAnchorElement>('a[href^="#"]'))
  if (links.length === 0) return
  const byId = new Map<string, HTMLAnchorElement>()
  const targets: HTMLElement[] = []
  for (const link of links) {
    const id = link.getAttribute("href")?.slice(1) ?? ""
    if (id === "") continue
    const heading = document.getElementById(id)
    if (!heading) continue
    byId.set(id, link)
    targets.push(heading)
  }
  if (targets.length === 0) return

  const visible = new Set<string>()
  let currentId: string | null = null

  const setActive = (id: string | null) => {
    if (id === currentId) return
    currentId = id
    for (const [key, link] of byId) {
      if (key === id) link.setAttribute("aria-current", "location")
      else link.removeAttribute("aria-current")
    }
  }

  const pickActive = () => {
    for (const target of targets) {
      if (visible.has(target.id)) {
        setActive(target.id)
        return
      }
    }
    let lastPassed: string | null = null
    for (const target of targets) {
      if (target.getBoundingClientRect().top <= 112) lastPassed = target.id
      else break
    }
    setActive(lastPassed ?? targets[0]?.id ?? null)
  }

  const observer = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (entry.isIntersecting) visible.add(entry.target.id)
        else visible.delete(entry.target.id)
      }
      pickActive()
    },
    { rootMargin: "-72px 0px -70% 0px", threshold: 0 },
  )

  for (const target of targets) observer.observe(target)
  pickActive()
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
        const head = document.createElement("span")
        head.className = "search-hit-head"
        const page = document.createElement("strong")
        page.textContent = hit.t
        head.append(page)
        if (hit.h !== "") {
          const sep = document.createElement("span")
          sep.className = "search-hit-sep"
          sep.setAttribute("aria-hidden", "true")
          sep.textContent = " › "
          const heading = document.createElement("span")
          heading.className = "search-hit-section"
          heading.textContent = hit.h
          head.append(sep, heading)
        }
        link.append(head)
        if (hit.snippet !== "") {
          const snippet = document.createElement("span")
          snippet.className = "search-hit-snippet"
          snippet.textContent = hit.snippet
          link.append(snippet)
        }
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
wireTocScrollspy()
wireSearch()
