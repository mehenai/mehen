// Installers and config snippets for desktop and terminal widgets:
// - `mehen widget install claude-code [--dry-run] [--force]`
// - `mehen widget install swiftbar [--dry-run] [--force] [--dir <dir>]`
// - `mehen widget snippet waybar|polybar|tmux|starship|sketchybar`

import { existsSync } from "node:fs"
import { chmod, mkdir, readFile, rename, rm, writeFile } from "node:fs/promises"
import { randomBytes } from "node:crypto"
import { homedir } from "node:os"
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path"
import type { Env } from "../config.ts"
import { usageError } from "../errors.ts"
import { checkUnique, insertItem, replaceItem } from "../hook/jsonc.ts"
import { atomicText, info, safePath, textFile } from "../setup/files.ts"
import { object, parseJson } from "../setup/formats.ts"
import { shellWord } from "../shell-word.ts"

export const WIDGET_SNIPPET_TARGETS = ["waybar", "polybar", "tmux", "starship", "sketchybar"] as const
export type WidgetSnippetTarget = (typeof WIDGET_SNIPPET_TARGETS)[number]

export const SWIFTBAR_PLUGIN_FILE = "mehen.10s.sh"
export const SWIFTBAR_MARKER = "# Written by mehen widget install swiftbar."

export function claudeStatusLineCommand(binary: string): string {
  return `${shellWord(binary)} widget status --format claude`
}

export type WidgetInstallResult = {
  target: "claude-code" | "swiftbar"
  status: "added" | "updated" | "unchanged" | "skipped"
  file: string
  backup?: string
  dryRun: boolean
  diff?: string
  reason?: string
}

function buildSimpleDiff(before: string, after: string, label: string): string {
  const beforeLines = before === "" ? [] : before.split("\n")
  const afterLines = after === "" ? [] : after.split("\n")
  const out = [`--- a/${label}`, `+++ b/${label}`]
  for (const line of beforeLines) {
    if (!afterLines.includes(line)) out.push(`- ${line}`)
  }
  for (const line of afterLines) {
    if (!beforeLines.includes(line)) out.push(`+ ${line}`)
  }
  return out.join("\n")
}

function resolveClaudeDir(home: string, claudeConfigDir: string | undefined): { dir: string; base: string } {
  const dir = claudeConfigDir ? resolve(claudeConfigDir) : join(home, ".claude")
  const rel = relative(home, dir)
  const inHome = rel !== "" && rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel)
  return { dir, base: inHome ? home : dir }
}

function isOurStatusLine(value: unknown): boolean {
  if (!object(value)) return false
  return value.type === "command" && typeof value.command === "string" && value.command.endsWith(" widget status --format claude")
}

async function writeBackupOnce(backupPath: string, originalText: string): Promise<boolean> {
  if (existsSync(backupPath)) return false
  await mkdir(dirname(backupPath), { recursive: true, mode: 0o700 })
  const temp = `${backupPath}.tmp-${randomBytes(6).toString("hex")}`
  try {
    await writeFile(temp, originalText, { mode: 0o600, flag: "wx" })
    await rename(temp, backupPath)
    return true
  } catch (error) {
    await rm(temp, { force: true })
    throw error
  }
}

export async function installClaudeStatusLine(options: {
  home?: string
  claudeConfigDir?: string
  binary: string
  dryRun: boolean
  force?: boolean
}): Promise<WidgetInstallResult> {
  const home = options.home ?? homedir()
  const { dir, base } = resolveClaudeDir(home, options.claudeConfigDir)
  const file = join(dir, "settings.json")
  const wanted = { type: "command", command: claudeStatusLineCommand(options.binary) }

  const existingText = await textFile(base, file)
  const beforeText = existingText ?? "{}\n"
  const parsed = existingText === null ? {} : parseJson(existingText)
  if (existingText !== null) checkUnique(existingText, ["statusLine"])

  const current = parsed.statusLine
  if (JSON.stringify(current) === JSON.stringify(wanted)) {
    return { target: "claude-code", status: "unchanged", file, dryRun: options.dryRun }
  }
  if (current !== undefined && !isOurStatusLine(current) && !options.force) {
    return {
      target: "claude-code",
      status: "skipped",
      file,
      dryRun: options.dryRun,
      reason: `statusLine is already customised in ${file}. Pass --force to replace it, or call \`${wanted.command}\` from your existing statusLine script.`,
    }
  }

  let nextText: string
  if (existingText === null) {
    nextText = `${JSON.stringify({ statusLine: wanted }, null, 2)}\n`
  } else if (current === undefined) {
    nextText = insertItem(existingText, [], "statusLine", wanted)
  } else {
    nextText = replaceItem(existingText, [], "statusLine", wanted)
  }
  if (!nextText.endsWith("\n")) nextText += "\n"

  const status = current === undefined ? "added" : "updated"
  const diff = buildSimpleDiff(beforeText.trimEnd(), nextText.trimEnd(), "settings.json")
  if (options.dryRun) {
    return { target: "claude-code", status, file, dryRun: true, diff }
  }

  const backupPath = `${file}.mehen-backup`
  let backedUp = false
  if (existingText !== null) {
    await safePath(base, backupPath)
    backedUp = await writeBackupOnce(backupPath, existingText)
  }
  await atomicText(base, file, nextText, existingText)
  return {
    target: "claude-code",
    status,
    file,
    ...(backedUp ? { backup: backupPath } : {}),
    dryRun: false,
    diff,
  }
}

export function swiftBarPluginScript(binary: string): string {
  return `#!/bin/sh
${SWIFTBAR_MARKER}
# <xbar.title>Mehen Vault Status</xbar.title>
# <xbar.version>1.0</xbar.version>
# <xbar.desc>Vault custody, pending approvals, active YOLO sessions and guard blocks</xbar.desc>
exec ${shellWord(binary)} widget status --format swiftbar
`
}

export function defaultSwiftBarDir(home: string, env: Env, platform: NodeJS.Platform = process.platform): string {
  if (env.MEHEN_SWIFTBAR_DIR) return resolve(env.MEHEN_SWIFTBAR_DIR)
  if (platform === "darwin") return join(home, "Library", "Application Support", "SwiftBar", "Plugins")
  return join(home, ".config", "swiftbar", "plugins")
}

export async function installSwiftBarPlugin(options: {
  home?: string
  dir?: string
  env?: Env
  platform?: NodeJS.Platform
  binary: string
  dryRun: boolean
  force?: boolean
}): Promise<WidgetInstallResult> {
  const home = options.home ?? homedir()
  const pluginDir = options.dir ? resolve(options.dir) : defaultSwiftBarDir(home, options.env ?? {}, options.platform)
  const file = join(pluginDir, SWIFTBAR_PLUGIN_FILE)
  const script = swiftBarPluginScript(options.binary)

  const existingStat = await info(file)
  let existingText: string | null = null
  if (existingStat !== null) {
    if (existingStat.isSymbolicLink()) {
      throw usageError(`Refusing to write SwiftBar plugin at ${file}: it is a symbolic link.`)
    }
    existingText = await readFile(file, "utf8")
    if (existingText === script) {
      return { target: "swiftbar", status: "unchanged", file, dryRun: options.dryRun }
    }
    if (!existingText.includes(SWIFTBAR_MARKER) && !options.force) {
      return {
        target: "swiftbar",
        status: "skipped",
        file,
        dryRun: options.dryRun,
        reason: `${file} already exists and was not written by mehen. Pass --force to replace it.`,
      }
    }
  }

  const status = existingText === null ? "added" : "updated"
  const diff = buildSimpleDiff((existingText ?? "").trimEnd(), script.trimEnd(), SWIFTBAR_PLUGIN_FILE)
  if (options.dryRun) {
    return { target: "swiftbar", status, file, dryRun: true, diff }
  }

  await mkdir(pluginDir, { recursive: true, mode: 0o700 })
  const temp = `${file}.tmp-${randomBytes(6).toString("hex")}`
  try {
    await writeFile(temp, script, { mode: 0o700, flag: "wx" })
    await chmod(temp, 0o700)
    await rename(temp, file)
  } catch (error) {
    await rm(temp, { force: true })
    throw error
  }
  return { target: "swiftbar", status, file, dryRun: false, diff }
}

export function renderWidgetSnippet(target: WidgetSnippetTarget, binary: string, hudUrl = "http://localhost:7787/widget"): string {
  const bin = shellWord(binary)
  const quotedUrl = shellWord(hudUrl)
  switch (target) {
    case "waybar":
      return JSON.stringify(
        {
          "custom/mehen": {
            exec: `${bin} widget status --format waybar`,
            "return-type": "json",
            interval: 10,
            "on-click": `xdg-open ${quotedUrl}`,
            tooltip: true,
          },
        },
        null,
        2,
      )

    case "polybar":
      return [
        "[module/mehen]",
        "type = custom/script",
        `exec = ${bin} widget status --format polybar`,
        "interval = 10",
        `click-left = xdg-open ${quotedUrl}`,
      ].join("\n")

    case "tmux":
      return [
        "# Add to ~/.tmux.conf",
        "set -g status-interval 10",
        `set -g status-right "#(${bin} widget status --format tmux) | %H:%M"`,
      ].join("\n")

    case "starship":
      return [
        "# Add to ~/.config/starship.toml",
        "[custom.mehen]",
        `command = ${JSON.stringify(`${bin} widget status --format starship`)}`,
        "when = true",
        'format = "[$output]($style) "',
        'style = "bold yellow"',
      ].join("\n")

    case "sketchybar":
      return [
        "# Add to ~/.config/sketchybar/sketchybarrc",
        "sketchybar --add item mehen right \\",
        `  --set mehen update_freq=10 script=${shellWord(`sketchybar --set mehen label="$(${bin} widget status --format plain)"`)} \\`,
        `  click_script=${shellWord(`open ${quotedUrl}`)}`,
      ].join("\n")
  }
}
