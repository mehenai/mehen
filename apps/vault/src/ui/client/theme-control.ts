// Browser-side appearance control shared by the shell theme toggle buttons,
// the command palette action and /account#appearance chips so every control
// stays in sync with localStorage["mehen-theme"] and the <meta> tags.

import { type Appearance, appearanceLabel, appearanceToggleLabel, applyAppearance, colorSchemeMeta, nextAppearance, readAppearance, themeColour } from "./appearance.ts"
import { all, find } from "./dom.ts"

function systemPrefersDark(): boolean {
  return typeof matchMedia === "function" && matchMedia("(prefers-color-scheme: dark)").matches
}

export function syncAppearanceControls(choice: Appearance = readAppearance(localStorage)): void {
  const dark = systemPrefersDark()
  find<HTMLMetaElement>('meta[name="color-scheme"]')?.setAttribute("content", colorSchemeMeta(choice))
  find<HTMLMetaElement>('meta[name="theme-color"]')?.setAttribute("content", themeColour(choice, dark))
  const shortLabel = `Appearance: ${appearanceLabel(choice)}`
  const fullLabel = appearanceToggleLabel(choice)
  for (const button of all<HTMLButtonElement>('[data-action="theme-toggle"]')) {
    button.setAttribute("aria-label", fullLabel)
    button.title = shortLabel
    const text = find('[data-region="theme-label"]', button)
    if (text !== null) text.textContent = shortLabel
  }
  for (const chip of all<HTMLButtonElement>('[data-region="appearance"] [data-theme-choice]')) {
    chip.setAttribute("aria-pressed", chip.dataset.themeChoice === choice ? "true" : "false")
  }
}

export function setBrowserAppearance(choice: Appearance): void {
  applyAppearance(document.documentElement, localStorage, choice)
  syncAppearanceControls(choice)
}

export function cycleBrowserAppearance(): Appearance {
  const next = nextAppearance(readAppearance(localStorage))
  setBrowserAppearance(next)
  return next
}

export function initThemeToggle(): void {
  syncAppearanceControls()
  for (const button of all<HTMLButtonElement>('[data-action="theme-toggle"]')) {
    button.addEventListener("click", () => {
      cycleBrowserAppearance()
    })
  }
  if (typeof matchMedia === "function") {
    matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => {
      syncAppearanceControls()
    })
  }
}
