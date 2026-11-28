---
title: Widgets, statuslines and live HUD
question: How do I see vault status, pending approvals, YOLO budgets and guard blocks in my editor, menu bar, terminal or browser?
section: guides
covers: both
order: 47
---

# Widgets, statuslines and live HUD

Mehen surfaces live vault state wherever you already look: inside Claude Code's statusline, `pi`'s live status widget, OpenCode's guard toasts, your macOS menu bar (SwiftBar), your Linux desktop bar (Waybar or Polybar), tmux, Starship, native OS desktop notifications (`mehen watch --notify`), and a compact chromeless browser HUD at `/widget`.

> [!TIP]
> **60-second quick start:**
> - **Claude Code statusline:** `mehen widget install claude-code`
> - **macOS menu bar (SwiftBar):** `mehen widget install swiftbar`
> - **Linux bars / tmux / Starship:** `mehen widget snippet waybar` (or `polybar`, `tmux`, `starship`, `sketchybar`)
> - **Native desktop alerts:** `mehen watch --notify`
> - **Live browser HUD:** open `http://localhost:7787/widget` (local) or `https://app.mehen.dev/widget` (Cloud), or click **Pop out HUD** on **Needs you**.

## Sub-15 ms status engine

Statuslines and prompt segments run every few seconds, so calling the vault synchronously on every refresh would slow down your shell or hang when you are offline. `mehen widget status` avoids that completely:

- **Local atomic cache:** reads local `widget-cache.json` and `guard-stats.json` (both mode `0600` inside your Mehen home, never containing secrets) and answers in under 15 ms.
- **Background refresh:** if the cached snapshot is stale, Mehen refreshes vault state asynchronously so your statusline returns immediately and never stalls when offline.
- **No update lock contention:** `mehen widget` skips background self-update checks so rapid polling never triggers update locks.

Inspect the live output in any supported format:

```sh
mehen widget status --format claude
mehen widget status --format waybar
mehen widget status --format polybar
mehen widget status --format swiftbar
mehen widget status --format tmux
mehen widget status --format starship
mehen widget status --format plain
mehen widget status --format json
```

Every output shows the same core signals: vault custody tier, active workspace, pending approvals (with urgency highlighting), active YOLO or mandate budget, frozen/tripped alerts, and today's guard block count.

## Claude Code statusline

Install the Mehen statusline directly into `~/.claude/settings.json`:

```sh
mehen widget install claude-code --dry-run
mehen widget install claude-code
```

- `--dry-run` shows the exact change without writing anything.
- The installer merges `statusLine` safely into `~/.claude/settings.json` with an atomic backup, is idempotent on repeat runs, and leaves your other settings intact.
- Respects `NO_COLOR` and prints a single crisp line showing custody, workspace, pending asks, active YOLO/mandate counts, and guard status (`block` or `warn`, plus blocked count).

## Harness live HUDs: pi and OpenCode

Running `mehen guard install` automatically enables rich in-harness feedback where the harness supports UI extensions:

- **pi (`~/.pi/agent/extensions`):** the Mehen guard extension updates pi's footer badge live with `ctx.ui.setStatus`, raises an attention banner with `ctx.ui.setWidget` whenever approvals are waiting or a mandate trips/freezes, and registers a `/mehen` slash command to check vault status without leaving the session.
- **OpenCode (`~/.config/opencode/plugins`):** the Mehen guard plugin hooks `tool.execute.before` asynchronously and displays clean TUI toast notifications whenever a secret read or write is blocked or warned, alongside injecting vault usage context into the session.

Run `mehen guard install` again to upgrade existing pi or OpenCode guard files to the latest HUD-enabled templates (then run `/reload` in pi or restart OpenCode).

## macOS menu bar (SwiftBar)

If you use SwiftBar on macOS, install the ready-made menu bar plugin with one command:

```sh
mehen widget install swiftbar --dry-run
mehen widget install swiftbar
```

This writes an executable `mehen.10s.sh` script into your SwiftBar plugins folder. From your macOS menu bar you see:

- current vault connection and custody status (Secure Enclave, Keychain, or file),
- pending approvals count, clickable straight to `/widget` for passkey review,
- active YOLO or mandate sessions with a one-click **Stop** action,
- local guard mode and today's blocked count.

## Linux bars, tmux, Starship and SketchyBar

For Linux bars and terminal multiplexers, `mehen widget snippet` prints ready-to-paste configuration naming the exact absolute path to your installed `mehen` binary, without silently modifying your dotfiles:

```sh
mehen widget snippet waybar
mehen widget snippet polybar
mehen widget snippet tmux
mehen widget snippet starship
mehen widget snippet sketchybar
```

| Target | Format | Highlights |
| --- | --- | --- |
| **Waybar** | JSON (`{ text, alt, tooltip, class, percentage }`) | Colour-coded CSS classes (`ok`, `warn`, `alert`), hover tooltip, click opens `/widget` |
| **Polybar** | Polybar format string | Compact status pill with colour tokens for pending asks and frozen/tripped alerts |
| **tmux** | `#[fg=...]` status segment | Drop directly into `status-right` with a 10-second refresh interval |
| **Starship** | `[custom.mehen]` module | Shows vault and YOLO state directly in your shell prompt |
| **SketchyBar** | macOS bar item script | Lightweight menu bar status item backed by `mehen widget status` |

## Native desktop notifications (`mehen watch --notify`)

Keep `mehen watch --notify` running in a terminal tab or background tmux window to get native OS notifications the instant an agent needs your passkey, a mandate trips, or a workspace freezes:

```sh
# Live terminal stream plus native macOS/Linux desktop alerts
mehen watch --notify

# Also alert when local guard hooks block a .env or key read
mehen watch --notify --notify-guard --interval 3

# Machine-readable NDJSON stream for headless boxes or scripts
mehen watch --json
```

How `mehen watch` stays fast, quiet and safe:

- **ETag `304` polling:** sends `If-None-Match` on `/v1/pending` and `/v1/audit`, so idle polls transfer almost zero bytes and work smoothly with both local vaults and Mehen Cloud.
- **Native OS delivery:** on macOS uses `terminal-notifier` (clickable alerts) or argv-safe `osascript`; on Linux uses `notify-send`.
- **Safe links only:** every clickable URL is verified against your enrolled vault origin and canonical workspace slug before opening, and untrusted text is never passed through shell interpolation or AppleScript string concatenation.
- **Local guard tailing:** streams new entries from local `guard-events.jsonl` alongside vault events so you see everything in one timeline.

## Live browser HUD (`/widget`)

For an always-visible approval and emergency-brake window on desktop, open the chromeless live HUD at `/widget`:

- **Local vault:** `http://localhost:7787/widget`
- **Mehen Cloud:** `https://app.mehen.dev/widget`
- **From the web UI:** click **Pop out HUD** on **Needs you** or Workspace Home to open a compact 420 by 680 popup window.

What the `/widget` HUD provides:

- **Compact single-column layout:** designed for 360px to 420px widths in both Papyrus (light) and Lapis (dark) themes, under strict Content-Security-Policy with `frame-ancestors 'none'` so no third-party site can embed it.
- **Vault connection and custody pill:** confirms whether you are viewing your local vault or Mehen Cloud and how keys are held.
- **Live pending approvals:** shows waiting requests with instant Approve/Deny controls (passkey confirmation still applies where required).
- **Active YOLO and mandate strip:** shows live session budgets with a one-click **Stop / Pause** emergency brake.
- **Recent activity:** lists the latest five workspace events at a glance.
- **Low-overhead polling and browser alerts:** polls every 5 seconds with ETag `304` awareness (pausing automatically when hidden unless you opt in to the **Desktop alerts** Web Notifications toggle).

## Copy-paste prompt for your agent

```prompt
Verify the widget cache and preview my statusline setup with these commands:
1. `mehen widget status --format plain`
2. `mehen widget install claude-code --dry-run`
3. `mehen widget snippet tmux`
Ask before modifying any config file outside Mehen's own home.
```

## Related

- [Bounded YOLO mode](yolo.md): launch capped autonomous sessions and monitor them live from widgets and `/widget`.
- [Auditing, usage analytics and compliance](audit-usage.md): deep-dive dashboards, full chain verification and compliance exports.
- [The guard hooks](guard.md): install guard hooks across all seven supported harnesses and inspect local `guard-events.jsonl`.
