// Renders the social card, scripts/og-card.html, to public/og.jpg (1200 by
// 630) with installed headless Chrome/Chromium, then encodes to JPEG using
// macOS sips or a Linux image tool (magick, convert, ffmpeg or Python Pillow).
// Not part of build or CI; the rendered JPEG is committed.
//
//   bun scripts/og-card.ts            (from apps/web)
//   CHROME=/path/to/chrome bun scripts/og-card.ts

import { access, mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises"
import { tmpdir } from "node:os"
import path from "node:path"
import { pathToFileURL } from "node:url"

const root = path.resolve(import.meta.dir, "..")
const brand = path.resolve(root, "../../packages/brand")
const output = path.join(root, "public/og.jpg")
const WIDTH = 1200
const HEIGHT = 630

async function fileExists(p: string): Promise<boolean> {
  return access(p).then(() => true, () => false)
}

async function findChrome(): Promise<string> {
  if (process.env.CHROME) return process.env.CHROME
  const candidates = [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    Bun.which("google-chrome"),
    Bun.which("chromium"),
    Bun.which("chromium-browser"),
  ].filter((c): c is string => Boolean(c))
  for (const candidate of candidates) {
    if (await fileExists(candidate)) return candidate
  }
  throw new Error("Could not find Chrome or Chromium. Set CHROME=/path/to/chrome and retry.")
}

function run(command: string[]): void {
  const result = Bun.spawnSync(command, { stdout: "pipe", stderr: "pipe" })
  if (result.exitCode !== 0) {
    throw new Error(`${path.basename(command[0] as string)} failed (${result.exitCode}): ${result.stderr.toString().trim()}`)
  }
}

function convertPngToJpeg(png: string, dest: string): void {
  if (process.platform === "darwin" && Bun.which("sips")) {
    run(["sips", "-s", "format", "jpeg", "-s", "formatOptions", "95", png, "--out", dest])
    return
  }
  if (Bun.which("magick")) {
    run(["magick", png, "-quality", "95", dest])
    return
  }
  if (Bun.which("convert")) {
    run(["convert", png, "-quality", "95", dest])
    return
  }
  if (Bun.which("ffmpeg")) {
    run(["ffmpeg", "-y", "-loglevel", "error", "-i", png, "-q:v", "2", dest])
    return
  }
  if (Bun.which("python3")) {
    run([
      "python3",
      "-c",
      `from PIL import Image; Image.open(${JSON.stringify(png)}).convert("RGB").save(${JSON.stringify(dest)}, "JPEG", quality=95)`,
    ])
    return
  }
  throw new Error("No JPEG encoder found. Install ImageMagick (magick/convert), ffmpeg, or Python Pillow (or use sips on macOS).")
}

function jpegDimensions(bytes: Uint8Array): [number, number] {
  if (bytes[0] !== 0xff || bytes[1] !== 0xd8) throw new Error("Output is not a valid JPEG")
  let at = 2
  while (at < bytes.length && !(bytes[at] === 0xff && (bytes[at + 1] === 0xc0 || bytes[at + 1] === 0xc2))) {
    at += 2 + (((bytes[at + 2] as number) << 8) | (bytes[at + 3] as number))
  }
  if (at + 8 >= bytes.length) throw new Error("JPEG SOF marker not found")
  const height = ((bytes[at + 5] as number) << 8) | (bytes[at + 6] as number)
  const width = ((bytes[at + 7] as number) << 8) | (bytes[at + 8] as number)
  return [width, height]
}

const chrome = await findChrome()
const template = await readFile(path.join(import.meta.dir, "og-card.html"), "utf8")
const mark = await readFile(path.join(brand, "marks/coil.svg"), "utf8")
const page = template
  .replace("{{TOKENS}}", pathToFileURL(path.join(brand, "tokens/papyrus.css")).href)
  .replace("{{MARK}}", mark.trim())
if (page.includes("{{")) throw new Error("og-card.html has a placeholder this script does not fill")

const scratch = await mkdtemp(path.join(tmpdir(), "mehen-og-"))
try {
  const html = path.join(scratch, "og-card.html")
  const png = path.join(scratch, "og.png")
  await writeFile(html, page)
  run([
    chrome,
    "--headless=new",
    "--no-sandbox",
    `--user-data-dir=${path.join(scratch, "profile")}`,
    "--disable-gpu",
    "--hide-scrollbars",
    "--force-device-scale-factor=1",
    "--allow-file-access-from-files",
    "--virtual-time-budget=5000",
    `--window-size=${WIDTH},${HEIGHT}`,
    `--screenshot=${png}`,
    pathToFileURL(html).href,
  ])
  convertPngToJpeg(png, output)
  const [width, height] = jpegDimensions(new Uint8Array(await readFile(output)))
  if (width !== WIDTH || height !== HEIGHT) throw new Error(`og.jpg is ${width} by ${height}, expected ${WIDTH} by ${HEIGHT}`)
  console.log(`wrote ${path.relative(root, output)} (${width} by ${height}, ${(await stat(output)).size} bytes)`)
} finally {
  await rm(scratch, { recursive: true, force: true })
}
