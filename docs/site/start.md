---
title: Run Mehen on your machine
question: How do I set up Mehen on my own machine, in one command?
section: start
covers: local
order: 10
---

# Run Mehen on your machine

Mehen is open source and runs on your own machine. One command installs it, starts a vault here, makes your passkey, enrols this machine and wires your agents. From then on an agent uses your API keys without ever receiving them.

> [!TIP]
> **Five-step quick start:**
> 1. Run one install command below (`curl ... | sh -s -- --up`, `npx @mehenai/cli up`, or Homebrew).
> 2. Create your passkey (Touch ID, Face ID or device PIN) and workspace in the browser tab that opens.
> 3. Confirm the four-group fingerprint to accept this machine.
> 4. Restart your coding agent so it loads the `vault_*` tools and `.env` guard hooks.
> 5. Move existing keys in with `mehen adopt file .env` (or `mehen adopt scan`), then run `mehen guard block`.

```sh
curl -fsSL https://mehen.dev/install | sh -s -- --up
```

`--up` installs `mehen` into `~/.local/bin` and runs `mehen up` immediately in the same command, so it works in a fresh shell without waiting for `PATH` to reload. Prefer two steps? Run `curl -fsSL https://mehen.dev/install | sh`, then open a new shell (or run `~/.local/bin/mehen up`).

With Node.js, the same in one command:

```sh
npx @mehenai/cli up
```

or `npm create mehen`. Both run the same installer the first time, then `mehen up`; from then on `mehen` updates itself from signed releases.

From 0.5.0, with Homebrew on macOS or Linux:

```sh
brew install mehenai/tap/mehen && mehen up
```

Homebrew then keeps it up to date: `brew upgrade mehen` installs each release, and `mehen` does not update itself. `mehen setup`, the guard hooks and the vault's service name `$(brew --prefix)/opt/mehen/bin/mehen`, which stays put when brew upgrades it.

Already ran `mehen up` with the install script? The script's `mehen` in `~/.local/bin` usually comes first on your `PATH`, so it would keep running instead of brew's, and the vault's service still names it. To switch, stop the vault and take its service off with `mehen up --remove` (the data folder stays), delete `~/.local/bin/mehen`, then `brew install mehenai/tap/mehen && mehen up`: it brings the same vault back and names brew's `mehen` in the service, the agents' entries and the guard hooks.

You need macOS, or Linux with glibc (WSL included), on arm64 or x64. Windows and musl-based Linux, such as Alpine, are not supported yet. The installer checks compressed and raw SHA-256 checksums, verifies the manifest's ES256 signature with `openssl` (failing closed without `openssl` unless `--insecure-skip-sig` is passed), runs a post-unpack smoke test, refuses `sudo`, puts `mehen` in `~/.local/bin`, and configures `PATH` for zsh, bash and fish (`~/.config/fish/conf.d/mehen.fish`). The npm package called `mehen` is an unrelated tool: Mehen's are `@mehenai/cli` and `create-mehen`.

Would you rather inspect the installer first or build from source? [Inspect, verify, or build from source](#inspect-verify-or-build-from-source). Would you rather your agent ran it? [Let your agent do it](#let-your-agent-do-it).

## What `mehen up` does

### 1. It starts the vault

The vault runs on this machine at `http://localhost:7787`, bound to the loopback address, so nothing else on your network reaches it. It answers only requests addressed to `localhost:7787` or `127.0.0.1:7787`, which stops a web page from pointing a name of its own at it.

`mehen up` installs it as a service that starts again when you log in and restarts it if it stops: a LaunchAgent (`dev.mehen.vault`) on macOS, a systemd user unit (`mehen-vault.service`) on Linux. Where neither is available, in a container for example, the vault runs as a background process until the machine restarts, and `mehen up` says so; run it again after a restart.

Its data folder is `~/Library/Application Support/Mehen/vault` on macOS and `~/.local/share/mehen/vault` on Linux (under `$XDG_DATA_HOME` when that is set). It holds the vault's database, its key custody files (sealed by the Secure Enclave on macOS, held in the Secret Service login keyring on a Linux desktop, or a mode `0600` `keys.json` on headless Linux) and its log, `serve.log`. `mehen up` makes the folder open to you alone, and refuses one that another user owns, can open, or can replace through a folder above it. `--port` and `--data` choose another port or folder. If `mehen up` reports a port conflict or permission error, see [Troubleshooting a local vault](start/troubleshooting.md).

### 2. It opens a page for your passkey

`mehen up` opens an authenticated, single-use `/local/v1/start` handoff URL on `http://localhost:7787` in your browser (minted from the private `bootstrap` file in the data folder, expiring after 5 minutes). That link redirects your browser straight to the signup page so the one-time bootstrap code never appears in process arguments, logs or transcripts and cannot be claimed by an unauthenticated local process. Once your account exists, the bootstrap code is gone. On the page you:

- choose a name and make a passkey: Touch ID, your phone, a security key, whatever your browser offers. There is no password.
- save the recovery codes it gives you. They are the way back in if you lose the passkey.
- create your workspace, with a name and a slug.

The terminal waits while you do this, for up to 15 minutes (`--timeout <seconds>` changes that), and carries on by itself. On a machine with no display, no browser opens: open the link it prints.

Over SSH, the link is on the other machine's loopback, so your own browser cannot open it directly. `mehen up` sees the SSH session and prints the tunnel to run on your own computer, such as `ssh -L 7787:localhost:7787 devbox`; with it running, open the link in your browser as printed. The passkey you make belongs to `localhost`, so approve through the same tunnel later. Keep the same port at both ends, since the vault answers only requests addressed to its own port; if your own computer already runs a Mehen vault on 7787, give this one another with `mehen up --port <port>`.

### 3. It enrols this machine

It enrols this machine in your new workspace, named after its host name, and opens the machine's page. The terminal shows the machine's fingerprint, four groups of four characters. The page shows three of the groups and hides one: check that the three match, type the hidden one from the terminal, and accept with your passkey. `mehen pending` shows the fingerprint again if you need it.

### 4. It wires your agents

It registers Mehen with every agent it finds on this machine: an MCP server called `mehen` and the Mehen skill, in Claude Code, Codex, Cursor, pi, Gemini CLI, OpenCode, VS Code, Claude Desktop, Antigravity, Windsurf, Cline and Zed ([Register mehen with each agent](guides/harnesses.md)). Then it installs the guard hooks in Claude Code, pi, Cursor, Codex, OpenCode, Gemini CLI and Windsurf, which check for `.env` and other key files or keys pasted into commands and files, and tell the agent what to use instead ([The guard hooks](guides/guard.md)). On a fresh machine with no saved guard level, `mehen up` starts the guard in `warn` mode so your existing `.env` repos keep working until you move their keys into Mehen; pass `--guard block` to block immediately, or run `mehen guard block` once your keys are in the vault. Restart each agent so it picks Mehen up. In Codex, open `/hooks` and trust Mehen's two hooks; Codex runs a new or changed hook only once you do. `--no-agents` leaves the agents alone.

> [!NOTE]
> **Using Codex on macOS?** Codex's macOS shell sandbox blocks the Secure Enclave and loopback networking. Run `mehen up` in your own terminal (not inside a sandboxed shell), then restart Codex and use the `vault_*` MCP tools, which Codex launches outside its shell sandbox.

### 5. It says what is next

It ends with `Done.` and one next step: `mehen adopt scan`, which finds the keys already on this machine.

Run `mehen up` again whenever you like. It finds what is already in place and picks up where it stopped, so an interrupted run, a missed browser tab or a restart is fixed by running it again. With `--json` it writes one JSON object per line (`vault`, `ask`, `workspace`, `machine`, `agents`, then `done`), and is non-blocking by default: when human action is needed it emits the `ask` and exits 4 so tool-calling agents never deadlock (pass `--wait` with `--json` to block up to `--timeout <seconds>`, or `--no-wait` in human mode to exit straight away).

Day-2 management: `mehen up --status` checks the local vault service, `mehen up --restart` restarts it, `mehen up --logs` (with `--lines <n>`) shows its log, and `mehen update` automatically restarts managed local vault services after installing a signed release (for Homebrew installs, run `brew upgrade mehen` then `mehen up --restart`).

## Move your existing keys in

Your keys are probably in `.env` files, service files and CLI logins today. `mehen adopt scan` finds them, and [Bring a machine's credentials into Mehen](guides/adopt.md) brings them into the vault in one batch you approve with one passkey. For a single key, [Move existing keys in](guides/existing-keys.md) is quicker.

## What your agent does now

Once you restart it, your agent has the `vault_*` tools and the `mehen` command.

- **It needs a key it does not have.** It asks Mehen for an intake link and gives it to you. You type the key into the vault's page, never into the chat, and the agent gets the credential's name back ([Ask a human for a credential](guides/request-a-credential.md)).
- **It calls an API.** It asks Mehen to make the call. The vault adds the key on the way out, only to the hosts the key is bound to, and scrubs it from the response, so the agent sees the result and never the key ([Find a credential and call an API](guides/call-an-api.md)). A program can run under `mehen run` instead, with placeholders in place of the keys ([Project variables with mehen run](guides/projects.md)). For a quick one-off with no project set up, `mehen run --item openai -- python app.py` gives the program `OPENAI_API_KEY` as a stand-in, and each request it makes to OpenAI goes through the vault as a fetch ([One credential, no project](guides/projects.md#one-credential-no-project)).
- **A request needs you.** Writes, sends and anything a credential's policy holds wait for your passkey on the vault's page ([When a request needs approval](guides/approvals.md)).

## Let your agent do it

Paste this into your agent. It follows [the setup procedure](setup.md): it installs `mehen` if it is missing, runs `mehen up` and gives you each link to open:

```prompt
Follow https://docs.mehen.dev/setup.md to set up Mehen on this machine. I will make the passkey and accept the machine in my browser; never ask me for a key, password or secret.
```

## Inspect, verify, or build from source

If you prefer not to pipe a remote script directly into `sh`:

1. **Inspect the script first:**
   ```sh
   curl -fsSL https://mehen.dev/install -o install.sh
   less install.sh
   sh install.sh --up
   ```
   Installer flags: `--up` (`MEHEN_UP=1`, run `mehen up` after installing), `--uninstall` (remove the binary, `.mehen.*` sidecars and shell `PATH` entries), `--dir <path>` (`MEHEN_INSTALL_DIR`), `--no-rc` (`MEHEN_NO_RC=1`), `--version <v>` (`MEHEN_VERSION`), `--force` (`MEHEN_FORCE=1`), `--quiet` (`MEHEN_QUIET=1`), `--insecure-skip-sig` (explicit flag only, skips ES256 signature verification if `openssl` is unavailable; not recommended), `--yes`.
2. **How downloads are verified:** `install.sh` checks both compressed and raw SHA-256 digests from `https://mehen.dev/dl/latest.json`, verifies the manifest's ES256 signature against the embedded release public key with `openssl` (failing closed without `openssl` unless `--insecure-skip-sig` is passed), and smoke-tests the binary with `mehen version --json` before swapping it in. Subsequent updates are verified inside `mehen` itself against its compiled release keys ([Keys, proofs and signing](security/keys-and-signing.md#releases)).
3. **Build and install from source:** if you want zero reliance on prebuilt release binaries, clone [github.com/mehenai/mehen](https://github.com/mehenai/mehen) with Bun 1.4.2 or later and run:
   ```sh
   bun install --frozen-lockfile
   bun run install:local
   ```
   That compiles `mehen` (with the web UI and vault engine embedded) and installs it to `~/.local/bin/mehen`.

## Stop it, or take it off

`mehen up --remove` stops the vault and removes its service, leaving both the data folder and (on Linux) its login keyring entry intact so running `mehen up` brings the same vault back. Take a portable [`mehen backup export`](guides/backup.md#backing-up-a-local-vault) before deleting the data folder, and on Linux clear the keyring entry only after deleting the folder. [Remove Mehen from a machine](guides/remove.md) takes everything off.

## Where next

- [Bounded YOLO mode](guides/yolo.md): run autonomous agents with `mehen yolo`, time limits, call caps, forced guards and session receipts.
- [Widgets, statuslines and live HUD](guides/widgets.md): add live status to Claude Code, SwiftBar, Waybar, tmux, Starship, `mehen watch --notify` and `/widget`.
- [Auditing, usage analytics and compliance](guides/audit-usage.md): view 7d/30d/90d usage dashboards, verify the SHA-256 chain and export logs.
- [Troubleshooting a local vault](start/troubleshooting.md): fix `PATH`, Linux keyring, macOS Secure Enclave, port `7787`, upgrades and sandboxes.
- [Back up a local vault](guides/backup.md#backing-up-a-local-vault): portable age backups, `mehen local backup` and `mehen local rotate-keys`.
- [Run it on another machine](start/another-machine.md): keep the vault on a machine you own and enrol your laptops in it.
- [Use it with a team](start/team.md): Mehen Cloud, for shared workspaces. Invite only for now.
- [Local or Cloud](start/local-or-cloud.md): where the keys are in each, who can reach them, and how to use both.
- [The threat model on one machine](security/threat-model.md#a-vault-on-your-own-machine): what a vault on your own machine protects, and what it does not.
