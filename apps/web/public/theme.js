// Loaded blocking in <head> before style.css paints so the chosen Papyrus
// (light), Lapis (dark) or system appearance applies on the first frame with
// zero flash. Mirrors apps/vault/src/ui/client/theme.ts using the shared
// "mehen-theme" storage key.
(() => {
  "use strict";
  const THEME_KEY = "mehen-theme";
  try {
    const stored = localStorage.getItem(THEME_KEY);
    if (stored === "light" || stored === "dark" || stored === "system") {
      document.documentElement.dataset.theme = stored;
      const scheme = stored === "system" ? "light dark" : stored;
      const cs = document.querySelector('meta[name="color-scheme"]');
      if (cs) cs.setAttribute("content", scheme);
      const dark = stored === "dark" || (stored === "system" && matchMedia("(prefers-color-scheme: dark)").matches);
      const tc = document.querySelector('meta[name="theme-color"]');
      if (tc) tc.setAttribute("content", dark ? "#0f1626" : "#fbf7ee");
    }
  } catch (_) {
    // Storage may be blocked in restricted browsing modes; Papyrus light applies.
  }
})();
