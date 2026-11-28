---
title: Bounded YOLO mode
question: How do I run an autonomous or full-auto coding agent safely with time limits, call caps, forced guards and a session receipt?
section: guides
covers: both
order: 85
---

# Bounded YOLO mode

Running a coding agent with its own confirmation prompts switched off (`claude --dangerously-skip-permissions`, `codex --full-auto`, `pi`, or OpenCode) is fast until the agent sits next to plaintext `.env` files and unrestricted API keys. `mehen yolo` wraps an autonomous run in a short-lived, passkey-signed session mandate, strips ambient shell secrets, forces guard hooks into `block` mode, keeps every credential behind host-bound placeholders, and revokes authority the moment the session ends.

> [!TIP]
> **TL;DR in three commands:**
> 1. Launch a bounded 2-hour `dev` session for Claude Code: `mehen yolo claude` (approve the short session mandate once with your passkey).
> 2. Stop it immediately from another terminal (or press `Ctrl-C`): `mehen yolo stop`.
> 3. Inspect every API call and guard block from the session: `mehen yolo audit`.

```diagram autonomy-ladder
1. Policy (Ask on writes) -> 2. Standing rule (1 shape, 1-30d) -> 3. Task grant (<=200 routine calls)
  -> 4. Posture (Routine or Trusted own machines) -> 5. Mandate (Safe YOLO: caps, hours, Pause/Freeze)
--------------------------------------------------------------------------------------------------------
THE UNBREAKABLE FLOOR (held at every level):
Unbound hosts | Policy denies | Live keys | Protected envs (prod) | Credential/webhook/access/money ops | 120/min trip
```

## 60-second quick start

Make sure your keys are already in Mehen (`mehen adopt file .env` or `mehen adopt scan`) and your guard hooks are installed (`mehen guard install`). Then start a bounded session using a harness shortcut or any command:

```sh
# Built-in harness shortcuts (default: --for 2h --preset dev)
mehen yolo claude
mehen yolo codex --for 1h
mehen yolo pi --for 4h --preset read-only
mehen yolo opencode --for 2h --preset ship

# Any command or script with explicit bounds
mehen yolo --for 2h --preset dev --on-hold wait --item github -- claude --dangerously-skip-permissions
```

When you run `mehen yolo`:

1. Mehen checks the duration (`30m` to `8h`), preset, and local environment.
2. It proposes a short-lived session mandate and opens (or prints) a vault approval link verified against your enrolled vault origin and workspace slug.
3. You review the exact preset, items, caps, burst rate and expiry in the browser and sign once with your passkey. Agents can never self-approve a YOLO session.
4. As soon as you approve, Mehen launches your agent in a scrubbed environment with host-pinned placeholders and `MEHEN_GUARD=block`.
5. When the agent exits (or you press `Ctrl-C`), Mehen revokes the session mandate immediately and prints a **Session Receipt**.

### Copy-paste prompt for your agent

If you want your agent to check your setup before you start a bounded YOLO session from your terminal, paste this:

```prompt
Check my setup before I start a bounded YOLO session:
1. `mehen doctor --json`
2. `mehen ls --json`
Confirm which credentials this repo needs, warn me if any plaintext `.env` files remain to retire with `mehen adopt`, and give me the exact `mehen yolo` command to launch our next session safely. Never ask me for a raw key or try to weaken `mehen guard`.
```

## Presets, duration and hold behaviour

Every `mehen yolo` run is strictly bounded in time and action classes:

| Option | Values | Default | What it controls |
| --- | --- | --- | --- |
| `--for` | `30m`, `1h`, `2h`, `4h`, `8h` | `2h` | Hard session duration. Durations above `8h` or unbounded values such as `forever` are refused. |
| `--preset` | `read-only`, `dev`, `ship` | `dev` | Pre-fills the session mandate classes and caps on the passkey signing page. |
| `--on-hold` | `wait`, `deny` | `wait` on a TTY, `deny` headless | What happens when a call hits a cap or the unbreakable floor. |
| `--item` | `<slug>` (repeatable) | Project or selected items | Limits the session to named credentials. |
| `--project` / `--env` | `<project>` / `<env>` | Repo `mehen.toml` | Runs with a project environment's placeholders (protected environments still require explicit approval). |
| `--max-per-minute` | `1` to `120` | Preset burst limit (`read-only`: 60, `dev`: 30, `ship`: 15) | Tighter per-minute rate limit (capped at 120/min) that trips the session mandate if an agent loops. |

### What each preset allows

| Preset | Allowed classes | Default burst limit | Delete allowed? | Typical use |
| --- | --- | --- | --- | --- |
| `read-only` | `read` only | 60/min (max 120) | Never | Audits, triage, code reviews, log investigations |
| `dev` | `read`, `change` | 30/min (max 120) | Never | Feature branches, PR creation, tests, staging updates |
| `ship` | `read`, `change`, small `send` cap | 15/min (max 120) | Never on floor-protected routes | Release prep, notifications, controlled team updates |

Neither `read-only` nor `dev` ever permits `delete`. Even under `ship`, destructive routes and money-moving or access-changing calls still stop at the unbreakable floor below.

### Wait vs deny on held calls (`--on-hold`)

- **`--on-hold wait`:** when a request exceeds a preset cap or hits the unbreakable floor, the local proxy returns HTTP 409 (`approval_required`) to the agent and prints the verified approval link, binding code and `mehen wait` command on stderr (and alerts you if `mehen watch --notify` or the `/widget` HUD is open). Once you approve with your passkey, the agent repeats the call and the session continues.
- **`--on-hold deny`:** ideal for overnight or unattended loops. Any held call receives a clean refusal straight away so the agent can record what it could not do and move on rather than waiting for human approval.

## Harness shortcuts

The built-in shortcuts pass each harness's autonomous flag only inside Mehen's bounded, scrubbed session, and pass any extra arguments through after `--`:

| Command | Launches | Guard and HUD pairing |
| --- | --- | --- |
| `mehen yolo claude` | `claude --dangerously-skip-permissions` | Guard hooks in `~/.claude/settings.json` + Claude Code `/sandbox` + `statusLine` widget |
| `mehen yolo codex` | `codex --full-auto` | Guard hooks in `~/.codex/hooks.json` (trust in `/hooks`) + MCP tools outside sandbox |
| `mehen yolo pi` | `pi` | Guard extension in `~/.pi/agent/extensions` with live status badge and `/mehen` |
| `mehen yolo opencode` | `opencode` | Guard plugin in `~/.config/opencode/plugins` with live TUI block notifications |

You can pass flags to the underlying harness after `--`, for example:

```sh
mehen yolo claude --for 1h --preset read-only -- -p "Review open GitHub issues and draft a triage summary"
```

## Non-negotiable security invariants

Every `mehen yolo` session enforces five controls automatically that cannot be silently relaxed by the agent:

1. **Ambient secret scrubbing is always on.** Before launching the child process, Mehen strips parent-shell environment variables whose names or values look like credentials (`OPENAI_*`, `ANTHROPIC_*`, `STRIPE_*`, `AWS_*`, `GITHUB_TOKEN`, `DATABASE_URL`, and other secret-like values). Only scrubbed variable names are reported to stderr, never values.
2. **Placeholders only (no-lease mode).** `mehen yolo` runs with lease delivery disabled (`--no-lease` invariant enforced automatically): API keys enter the child strictly as per-run host-bound placeholders or via vault relay calls, never as raw leased secrets in the environment.
3. **Forced `MEHEN_GUARD=block`.** Even if your everyday guard setting is `warn`, `mehen yolo` sets `MEHEN_GUARD=block` in the child environment so guard hooks block `.env` reads, key files, secret environment dumps, inline interpreter secret reads, and attempts to disable `mehen guard` or edit hook configs.
4. **Human passkey approval required.** A session mandate never activates until a human signs it with a passkey on the vault's page.
5. **The unbreakable floor stays active.** Unbound hosts, explicit policy denies, live keys, protected environments (`prod`), money movements, webhooks, credential/permission/sharing changes, and burst trips always hold or refuse regardless of preset.

> [!WARNING]
> **Pair with OS isolation for local vaults.** On a single laptop, a determined process running as your user can still inspect files owned by your user unless contained. Turn on `/sandbox` in Claude Code (and re-run `mehen guard install` so the local vault folder is added to `denyRead` and `denyWrite`), or [run the vault on another machine](../start/another-machine.md) with `mehen serve --origin`.

## Stopping a session and reading the receipt

You can end a YOLO session at any second with zero passkey prompt:

- **In the running terminal:** press `Ctrl-C` (or send `SIGTERM`). Mehen handles the signal, revokes the session mandate on the vault, closes placeholders and prints the **Session Receipt**.
- **From another terminal:**
  ```sh
  mehen yolo stop            # immediately revokes all active local YOLO session mandates
  mehen yolo stop <id>       # revokes one specific YOLO session mandate
  ```
- **From your browser, menu bar or HUD:** click **Stop session** or **Pause** in `/w/<slug>/mandates`, the [live `/widget` HUD](widgets.md#live-browser-hud-widget), or the macOS SwiftBar menu.

### Session Receipt and correlated audit

When a session finishes or is stopped, Mehen prints a concise **Session Receipt** summarising:

- session duration and preset (`read-only`, `dev`, or `ship`),
- vault call counts (allowed, held, denied),
- local guard blocks recorded during the run,
- the exact audit command to inspect every call in detail.

Review any recent or past session from the terminal:

```sh
mehen yolo audit
mehen yolo audit <id>
```

`mehen yolo audit` correlates the vault's hash-linked audit entries for that session with local `guard-events.jsonl` blocks so you see both what reached the vault and what the local guard stopped before it left the machine.

## Need a multi-day schedule instead?

`mehen yolo` is built for interactive or sprint-length autonomous runs (`30m` to `8h`). For an agent on its own server that needs a recurring daily schedule for 1 to 90 days, use a standing machine mandate: see [Agents that work on their own](unattended-agents.md) and [Mandates](../concepts/mandates.md).

## Related

- [Widgets, statuslines and live HUD](widgets.md): monitor active YOLO budgets and stop sessions in one click.
- [Auditing, usage analytics and compliance](audit-usage.md): view YOLO capacity meters, verify the audit chain and export session logs.
- [The guard hooks](guard.md): what `MEHEN_GUARD=block` stops across all seven guarded harnesses.
- [Agents that work on their own](unattended-agents.md): multi-day scheduled mandates, postures and task grants.
