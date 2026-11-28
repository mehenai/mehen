# @mehen/brand

The Mehen brand files shared across the lander (`apps/web`), the docs (`apps/docs`) and the app (`apps/vault`). Plain files, no build step: consumers copy what they need into their own static directory.

| Path | What it is |
| --- | --- |
| `fonts/Fraunces-normal-100-900.woff2` | Fraunces, variable (wght 100 to 900, opsz, SOFT, WONK), upright. Display and headings. |
| `fonts/Fraunces-italic-100-900.woff2` | Fraunces italic, variable. The lander's closing line. |
| `fonts/Inter-normal-100-900.woff2` | Inter, variable. Body and UI. |
| `fonts/JetBrainsMono-normal-100-800.woff2` | JetBrains Mono, variable. Code, eyebrows and labels. |
| `fonts/OFL-*.txt` | The SIL Open Font License 1.1 notice for each family. Ship it next to the fonts. |
| `marks/coil.svg` | The primary mark: one line spirals in to a serpent head looking at the sun (`pathLength="100"` for stroke-draw animations). Line in `currentColor`, sun `var(--sun)`, eye `var(--bg)`. 28 px and up. Preserves explicit `M`/`L` polyline geometry for `apps/vault`'s pure-TypeScript icon checks. |
| `marks/coil-s.svg` | The reduced coil for 16 to 24 px (`pathLength="100"`). Preserves explicit `M`/`L` polyline geometry for `apps/vault`'s zero-dependency Apple touch-icon PNG rasteriser. |
| `marks/crossing.svg` | The companion mark, a crescent holding the sun. Status dots, bullets, the approval badge, the 404. Never the main logo. |
| `marks/sprite.svg` | The three marks as compact cubic Bezier `<symbol>`s (`m-coil`, `m-coil-s`, `m-crossing`) with `pathLength="100"` for inlining at the top of a page and using with `<use href="#m-coil">`. |
| `marks/favicon.svg` | The reduced cubic Bezier coil in gold with an apricot sun on a midnight rounded square: reads on light and dark tabs. |
| `tokens/semantic.css` | The canonical dual-theme token sheet (`light-dark()` pairs unifying Papyrus light and Lapis / Midnight dark across `apps/web`, `apps/docs` and `apps/vault`), with WCAG AA-verified `--ink-faint` / `--mute` (`#665d4f` light, `#9aa3b8` dark) and `@font-face` rules. |
| `tokens/papyrus.css` | The light palette ("Papyrus") as custom properties on `:root`, with `@font-face` rules. Used standalone by static renders such as `og-card.html`. |
| `tokens/lapis.css` | The dark palette ("Lapis and gold") as custom properties on `:root`, with `@font-face` rules. Paired with `papyrus.css` in `tokens/semantic.css`. |

The `@font-face` rules in the token files point at `../fonts/`, so a consumer that copies `tokens/` and `fonts/` side by side needs no edits.
