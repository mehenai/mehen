// Static checks on the lander:
// 1. Every link in index.html and 404.html resolves (anchors exist, local files
//    exist in public/, external links are https on the allowed list, mail links
//    are to mehen.dev).
// 2. Strict CSP HTML hygiene: zero inline <script> bodies, zero style="..."
//    attributes, zero inline on* event handlers.
// 3. No file in apps/web or packages/brand carries an em or en dash.
// 4. WCAG 2.x AA contrast (>= 4.5:1) for every foreground/background token pair
//    parsed directly from public/style.css and packages/brand/tokens/semantic.css
//    in both Papyrus (light) and Lapis (dark) themes.
//
//   bun scripts/check.ts

import { readdir, readFile, stat } from "node:fs/promises"
import path from "node:path"

const root = path.resolve(import.meta.dir, "..")
const publicDir = path.join(root, "public")
const brand = path.resolve(root, "../../packages/brand")
const ALLOWED_HOSTS = new Set(["mehen.dev", "app.mehen.dev", "docs.mehen.dev", "github.com"])
const MAIL = /^mailto:[a-z0-9.+-]+@mehen\.dev$/
const PAGES = ["index.html", "404.html"]
const DASHES = /[\u2013\u2014\u2015\u2E3A]/
const TEXT_FILES = /\.(html|css|js|ts|json|jsonc|md|txt|svg|xml)$/

type Rgb = [number, number, number]
type ParsedColour = { rgb: Rgb; alpha: number }
type Pair = { fg: string; bg: string; over?: string; where: string; min?: number }

export const WEB_PAIRS: Pair[] = [
  { fg: "ink", bg: "page", where: "body on page" },
  { fg: "ink", bg: "canvas", where: "body on band" },
  { fg: "ink", bg: "surface", where: "body on card" },
  { fg: "ink", bg: "inset", where: "code/fragment text" },
  { fg: "ink", bg: "raised", where: "active tab / hovered card" },
  { fg: "ink-muted", bg: "page", where: "lede on page" },
  { fg: "ink-muted", bg: "canvas", where: "lede on band" },
  { fg: "ink-muted", bg: "surface", where: "card copy" },
  { fg: "ink-muted", bg: "inset", where: "fragment secondary copy" },
  { fg: "ink-faint", bg: "page", where: "muted caption on page" },
  { fg: "ink-faint", bg: "canvas", where: "muted caption on band" },
  { fg: "ink-faint", bg: "surface", where: "muted metadata on card" },
  { fg: "ink-faint", bg: "inset", where: "muted code caption" },
  { fg: "accent-strong", bg: "page", where: "eyebrow / link on page" },
  { fg: "accent-strong", bg: "canvas", where: "eyebrow / link on band" },
  { fg: "accent-strong", bg: "surface", where: "link on card" },
  { fg: "accent-strong", bg: "inset", where: "copy button / code link" },
  { fg: "accent-strong", bg: "accent-soft", over: "surface", where: "teal chip on card" },
  { fg: "accent-strong", bg: "accent-soft", over: "canvas", where: "comparison after tag" },
  { fg: "primary-ink", bg: "primary", where: "primary button" },
  { fg: "primary-ink", bg: "primary-strong", where: "primary button hover" },
  { fg: "ink-btn-fg", bg: "ink-btn-bg", where: "ink button" },
  { fg: "ok", bg: "surface", where: "allowed decision on card" },
  { fg: "ok", bg: "inset", where: "ok status in ui tile" },
  { fg: "ok", bg: "ok-soft", over: "surface", where: "ok chip on card" },
  { fg: "warn", bg: "surface", where: "held decision on card" },
  { fg: "warn", bg: "inset", where: "held status in ui tile" },
  { fg: "warn", bg: "warn-soft", over: "surface", where: "warn/gold chip on card" },
  { fg: "danger", bg: "surface", where: "refused decision on card" },
  { fg: "danger", bg: "inset", where: "refused status in ui tile" },
  { fg: "danger", bg: "danger-soft", over: "surface", where: "ember/danger chip on card" },
  { fg: "danger", bg: "danger-soft", over: "canvas", where: "comparison before tag" },
  { fg: "term-text", bg: "term-bg", where: "terminal text" },
  { fg: "term-dim", bg: "term-bg", where: "terminal caption/comments" },
]

export const SEMANTIC_PAIRS: Pair[] = [
  { fg: "ink", bg: "canvas", where: "semantic ink on canvas" },
  { fg: "ink", bg: "surface", where: "semantic ink on surface" },
  { fg: "ink-muted", bg: "canvas", where: "semantic muted on canvas" },
  { fg: "ink-muted", bg: "surface", where: "semantic muted on surface" },
  { fg: "ink-faint", bg: "canvas", where: "semantic faint/mute on canvas" },
  { fg: "ink-faint", bg: "surface", where: "semantic faint/mute on surface" },
  { fg: "accent", bg: "canvas", where: "semantic accent on canvas" },
  { fg: "accent", bg: "surface", where: "semantic accent on surface" },
  { fg: "primary-ink", bg: "primary", where: "semantic primary button" },
  { fg: "ok", bg: "surface", where: "semantic ok on surface" },
  { fg: "warn", bg: "surface", where: "semantic warn on surface" },
  { fg: "danger", bg: "surface", where: "semantic danger on surface" },
]

function parseRootVars(css: string): Map<string, string> {
  const start = css.indexOf(":root {")
  const end = css.indexOf("\n}", start)
  if (start < 0 || end < 0) throw new Error("no :root block found")
  const block = css.slice(start, end)
  const vars = new Map<string, string>()
  for (const m of block.matchAll(/^\s*--([\w-]+):\s*([^;]+);/gm)) {
    vars.set(m[1] as string, (m[2] as string).trim())
  }
  return vars
}

function splitLightDark(expr: string): [string, string] | null {
  if (!expr.startsWith("light-dark(") || !expr.endsWith(")")) return null
  const inner = expr.slice("light-dark(".length, -1)
  let depth = 0
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i]
    if (ch === "(") depth++
    else if (ch === ")") depth--
    else if (ch === "," && depth === 0) {
      return [inner.slice(0, i).trim(), inner.slice(i + 1).trim()]
    }
  }
  return null
}

function resolveRawToken(vars: Map<string, string>, name: string, scheme: "light" | "dark", seen = new Set<string>()): string {
  if (seen.has(name)) throw new Error(`cyclic CSS token --${name}`)
  seen.add(name)
  const raw = vars.get(name)
  if (raw === undefined) throw new Error(`missing CSS token --${name}`)
  const ld = splitLightDark(raw)
  const branch = ld ? (scheme === "light" ? ld[0] : ld[1]) : raw
  const ref = /^var\(--([\w-]+)\)$/.exec(branch)
  if (ref) return resolveRawToken(vars, ref[1] as string, scheme, seen)
  return branch
}

function parseColour(token: string): ParsedColour {
  if (token.startsWith("#")) {
    const hex = token.slice(1)
    const full = hex.length === 3 ? hex.split("").map((c) => c + c).join("") : hex
    return {
      rgb: [
        parseInt(full.slice(0, 2), 16) / 255,
        parseInt(full.slice(2, 4), 16) / 255,
        parseInt(full.slice(4, 6), 16) / 255,
      ],
      alpha: 1,
    }
  }
  const rgb = /^rgba?\(\s*(\d+)[\s,]+(\d+)[\s,]+(\d+)(?:\s*[/,]\s*([\d.]+))?\s*\)$/.exec(token)
  if (rgb) {
    return {
      rgb: [Number(rgb[1]) / 255, Number(rgb[2]) / 255, Number(rgb[3]) / 255],
      alpha: rgb[4] === undefined ? 1 : Number(rgb[4]),
    }
  }
  throw new Error(`cannot parse colour token: ${token}`)
}

function composite(top: ParsedColour, backdrop: Rgb): Rgb {
  return [
    top.rgb[0] * top.alpha + backdrop[0] * (1 - top.alpha),
    top.rgb[1] * top.alpha + backdrop[1] * (1 - top.alpha),
    top.rgb[2] * top.alpha + backdrop[2] * (1 - top.alpha),
  ]
}

function luminance([r, g, b]: Rgb): number {
  const lin = (c: number) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4)
  return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)
}

function contrastRatio(a: Rgb, b: Rgb): number {
  const [l1, l2] = [luminance(a), luminance(b)].sort((x, y) => y - x) as [number, number]
  return (l1 + 0.05) / (l2 + 0.05)
}

function resolveRgb(vars: Map<string, string>, name: string, scheme: "light" | "dark", over?: string): Rgb {
  const parsed = parseColour(resolveRawToken(vars, name, scheme))
  if (parsed.alpha === 1) return parsed.rgb
  if (!over) throw new Error(`translucent token --${name} needs a backdrop`)
  return composite(parsed, resolveRgb(vars, over, scheme))
}

export function verifyContrast(css: string, pairs: Pair[], label: string): { failures: string[]; checked: number } {
  const vars = parseRootVars(css)
  const failures: string[] = []
  let checked = 0
  for (const scheme of ["light", "dark"] as const) {
    for (const pair of pairs) {
      checked++
      const bg = resolveRgb(vars, pair.bg, scheme, pair.over)
      const fg = resolveRgb(vars, pair.fg, scheme, pair.over ?? pair.bg)
      const ratio = contrastRatio(fg, bg)
      const min = pair.min ?? 4.5
      if (ratio < min) {
        failures.push(`${label} [${scheme}] --${pair.fg} on --${pair.bg}${pair.over ? ` over --${pair.over}` : ""} (${pair.where}): ${ratio.toFixed(2)}:1 < ${min}:1`)
      }
    }
  }
  return { failures, checked }
}

async function walk(dir: string): Promise<string[]> {
  const entries = await readdir(dir, { withFileTypes: true })
  const files: string[] = []
  for (const entry of entries) {
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) {
      if (entry.name === "node_modules" || entry.name === ".wrangler") continue
      files.push(...(await walk(full)))
    } else files.push(full)
  }
  return files
}

async function exists(file: string): Promise<boolean> {
  return stat(file).then(() => true, () => false)
}

async function main(): Promise<void> {
  const problems: string[] = []

  for (const page of PAGES) {
    const file = path.join(publicDir, page)
    const html = await readFile(file, "utf8")
    const ids = new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]))
    for (const match of html.matchAll(/\s(?:href|src)="([^"]+)"/g)) {
      const target = match[1] as string
      if (target.startsWith("#")) {
        if (target === "#") problems.push(`${page}: placeholder link "#"`)
        else if (!ids.has(target.slice(1))) problems.push(`${page}: anchor ${target} has no element`)
        continue
      }
      if (target.startsWith("mailto:")) {
        if (!MAIL.test(target)) problems.push(`${page}: ${target} is not an address at mehen.dev`)
        continue
      }
      if (/^[a-z]+:/i.test(target)) {
        const url = new URL(target)
        if (url.protocol !== "https:") problems.push(`${page}: ${target} is not https`)
        else if (!ALLOWED_HOSTS.has(url.hostname)) problems.push(`${page}: ${url.hostname} is not an allowed host`)
        continue
      }
      const local = target === "/" ? "index.html" : target.replace(/^\//, "")
      if (!(await exists(path.join(publicDir, local)))) problems.push(`${page}: ${target} is not in public/`)
    }

    // Strict CSP HTML hygiene: no inline scripts, no style="" attributes, no on*= handlers
    for (const m of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
      const attrs = m[1] ?? ""
      const body = (m[2] ?? "").trim()
      if (!/\bsrc="\/[^"]+"/.test(attrs) || body.length > 0) {
        problems.push(`${page}: inline <script> violates strict script-src 'self'`)
      }
    }
    if (/\sstyle\s*=/i.test(html)) problems.push(`${page}: inline style="" attribute violates strict style-src 'self'`)
    if (/\son[a-z]+\s*=/i.test(html)) problems.push(`${page}: inline on* event handler violates strict CSP`)
  }

  for (const dir of [root, brand]) {
    for (const file of await walk(dir)) {
      if (!TEXT_FILES.test(file)) continue
      const text = await readFile(file, "utf8")
      const line = text.split("\n").findIndex((l) => DASHES.test(l))
      if (line >= 0) problems.push(`${path.relative(root, file)}:${line + 1}: dash from the em or en family`)
    }
  }

  const webCss = await readFile(path.join(publicDir, "style.css"), "utf8")
  const webContrast = verifyContrast(webCss, WEB_PAIRS, "apps/web/public/style.css")
  problems.push(...webContrast.failures)

  const semanticCss = await readFile(path.join(brand, "tokens/semantic.css"), "utf8")
  const semanticContrast = verifyContrast(semanticCss, SEMANTIC_PAIRS, "packages/brand/tokens/semantic.css")
  problems.push(...semanticContrast.failures)

  if (problems.length) {
    for (const problem of problems) console.error(problem)
    process.exit(1)
  }
  console.log(`links, csp, dashes and contrast: ok (${PAGES.join(", ")}; ${webContrast.checked + semanticContrast.checked} AA contrast checks passed)`)
}

if (import.meta.main) {
  await main()
}
