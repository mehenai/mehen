// mehen widget: sub-15ms desktop and terminal statuslines, installers and
// config snippets.
//
// Usage:
//   mehen widget status [--format claude|waybar|polybar|swiftbar|tmux|starship|plain|json] [--max-age <sec>] [--fresh] [--offline] [--only-alert]
//   mehen widget refresh [--json]
//   mehen widget install claude-code|swiftbar [--dry-run] [--force] [--dir <dir>]
//   mehen widget snippet waybar|polybar|tmux|starship|sketchybar

import { EXIT } from "@mehen/protocol/api"
import type { Command } from "../command.ts"
import { usageError } from "../errors.ts"
import { selfLaunchPath } from "../install-state.ts"
import { printBlock, printJson, printLine } from "../output.ts"
import { colourEnabled } from "../tty.ts"
import { WIDGET_FORMATS, type WidgetFormat, formatWidget } from "../widget/format.ts"
import {
  WIDGET_SNIPPET_TARGETS,
  type WidgetSnippetTarget,
  installClaudeStatusLine,
  installSwiftBarPlugin,
  renderWidgetSnippet,
} from "../widget/install.ts"
import {
  DEFAULT_WIDGET_MAX_AGE_SEC,
  readWidgetSnapshot,
  refreshWidgetCache,
  triggerBackgroundWidgetRefresh,
} from "../widget/snapshot.ts"

const USAGE =
  "mehen widget status [--format claude|waybar|polybar|swiftbar|tmux|starship|plain|json] [--max-age <sec>] [--fresh] [--offline] [--only-alert] | mehen widget refresh | mehen widget install claude-code|swiftbar [--dry-run] [--force] [--dir <dir>] | mehen widget snippet waybar|polybar|tmux|starship|sketchybar"
const HELP = "mehen widget --help"

function parseMaxAge(raw: string | null): number {
  if (raw === null) return DEFAULT_WIDGET_MAX_AGE_SEC
  const n = /^\d+$/.test(raw.trim()) ? Number(raw.trim()) : Number.NaN
  if (!Number.isInteger(n) || n < 0 || n > 3600) {
    throw usageError("--max-age takes whole seconds from 0 to 3600.", HELP)
  }
  return n
}

export const widgetCommand: Command = {
  summary: "sub-15ms desktop and terminal statuslines, SwiftBar/Claude Code installers, and config snippets (mehen widget status|install|snippet)",
  spec: {
    usage: USAGE,
    flags: {
      format: { type: "string" },
      "max-age": { type: "string" },
      fresh: { type: "boolean" },
      offline: { type: "boolean" },
      "only-alert": { type: "boolean" },
      "dry-run": { type: "boolean" },
      force: { type: "boolean" },
      dir: { type: "string" },
    },
    positionals: { min: 1, max: 2 },
  },
  examples: [
    ["widget", "status", "--format", "claude"],
    ["widget", "status", "--format", "waybar"],
    ["widget", "status", "--format", "json", "--offline"],
    ["widget", "install", "claude-code", "--dry-run"],
    ["widget", "install", "swiftbar", "--dry-run"],
    ["widget", "snippet", "waybar"],
    ["widget", "snippet", "tmux"],
  ],
  notes: [
    "`mehen widget status` reads atomic local widget-cache.json and guard-stats.json for sub-15ms latency and refreshes the cache asynchronously in the background when stale, so prompts and statuslines never hang when the vault is offline.",
    "`mehen widget install claude-code` merges statusLine into ~/.claude/settings.json without removing comments (backing up the original file atomically); `--dry-run` prints the exact diff.",
    "`mehen widget install swiftbar` writes an executable mehen.10s.sh SwiftBar plugin showing vault status, clickable pending approvals, active YOLO session with Stop action, and guard blocks.",
    "`mehen widget snippet <target>` prints ready-to-paste config for waybar, polybar, tmux, starship or sketchybar.",
  ],
  async run({ args, json, env }) {
    const [sub, target] = args.positionals
    if (sub === "refresh") {
      if (target !== undefined) throw usageError("mehen widget refresh takes no extra arguments.", HELP)
      const entry = await refreshWidgetCache(env)
      if (json) printJson(entry)
      else printLine(`Refreshed widget cache (${entry.online ? "online" : "offline"}, ${entry.pendingCount} pending).`)
      return EXIT.ok
    }

    if (sub === "status") {
      if (target !== undefined) throw usageError("mehen widget status takes no extra arguments.", HELP)
      const formatRaw = args.string("format") ?? (json ? "json" : "plain")
      if (!(WIDGET_FORMATS as readonly string[]).includes(formatRaw)) {
        throw usageError(`--format must be one of ${WIDGET_FORMATS.join(", ")}, not ${JSON.stringify(formatRaw)}.`, HELP)
      }
      const format = formatRaw as WidgetFormat
      const maxAgeSec = parseMaxAge(args.string("max-age"))
      const fresh = args.bool("fresh")
      const offline = args.bool("offline")
      const onlyAlert = args.bool("only-alert")

      if (fresh && !offline) {
        await refreshWidgetCache(env)
      }

      const { snapshot, needsRefresh, root } = readWidgetSnapshot(env, { maxAgeSec })
      if (!fresh && !offline && needsRefresh && root !== null) {
        triggerBackgroundWidgetRefresh(root, env)
      }

      const binary = selfLaunchPath(env) ?? "mehen"
      const output = formatWidget(snapshot, format, {
        color: colourEnabled(process.stdout, env),
        onlyAlert,
        binary,
      })
      if (output !== "") process.stdout.write(`${output}\n`)
      return EXIT.ok
    }

    if (sub === "install") {
      if (target !== "claude-code" && target !== "swiftbar") {
        throw usageError("mehen widget install takes claude-code or swiftbar.", HELP)
      }
      const binary = selfLaunchPath(env) ?? "mehen"
      const dryRun = args.bool("dry-run")
      const force = args.bool("force")
      const result =
        target === "claude-code"
          ? await installClaudeStatusLine({
              home: env.HOME,
              claudeConfigDir: env.CLAUDE_CONFIG_DIR || undefined,
              binary,
              dryRun,
              force,
            })
          : await installSwiftBarPlugin({
              home: env.HOME,
              dir: args.string("dir") ?? undefined,
              env,
              binary,
              dryRun,
              force,
            })
      if (json) printJson(result)
      else {
        const prefix = dryRun ? "[dry-run] " : ""
        printLine(`${prefix}${result.target}: ${result.status} (${result.file})${result.reason ? `: ${result.reason}` : ""}`)
        if (result.backup) printLine(`  backup: ${result.backup}`)
        if (dryRun && result.diff) printBlock(result.diff)
      }
      return EXIT.ok
    }

    if (sub === "snippet") {
      if (!target || !(WIDGET_SNIPPET_TARGETS as readonly string[]).includes(target)) {
        throw usageError(`mehen widget snippet takes one of ${WIDGET_SNIPPET_TARGETS.join(", ")}.`, HELP)
      }
      const binary = selfLaunchPath(env) ?? "mehen"
      const { snapshot } = readWidgetSnapshot(env)
      const snippet = renderWidgetSnippet(target as WidgetSnippetTarget, binary, snapshot.hudUrl ?? "http://localhost:7787/widget")
      if (json) printJson({ target, snippet })
      else printBlock(snippet)
      return EXIT.ok
    }

    throw usageError(`Unknown widget action ${JSON.stringify(sub)}. Use status, refresh, install or snippet.`, HELP)
  },
}
