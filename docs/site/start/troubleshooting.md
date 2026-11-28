---
title: Troubleshooting a local vault
question: How do I fix PATH, Linux keyring, macOS Secure Enclave, port 7787, upgrades or sandbox problems?
section: start
covers: local
order: 55
---

# Troubleshooting a local vault

Start with `mehen doctor`. It checks this machine's files, `PATH`, updates, installed skills, local vault reachability, root-key custody, vault-version drift and every enrolled workspace in one read-only pass, and prints the exact fix.

```sh
mehen doctor
mehen doctor --json
```

## `mehen: command not found` after installing

`curl -fsSL https://mehen.dev/install | sh -s -- --up` installs `mehen` and runs `mehen up` immediately in the same command, so it works on a fresh shell without waiting for `PATH` to reload (as do `npx @mehenai/cli up`, `npm create mehen` and `brew install mehenai/tap/mehen && mehen up`).

If you ran the two-step script install (`curl -fsSL https://mehen.dev/install | sh`) in a shell that did not already have `~/.local/bin` on `PATH`:

- **zsh / bash / sh:** run `. ~/.local/bin/.mehen.env` in your current shell, open a new terminal, or call `~/.local/bin/mehen` directly.
- **fish:** the installer writes `~/.config/fish/conf.d/mehen.fish`, which loads automatically in new fish sessions. In the current session, call `~/.local/bin/mehen`.
- **Non-interactive `bash -c` shells (some Linux agents on Ubuntu/Debian):** Ubuntu's default `~/.bashrc` returns early for non-interactive shells before reaching the line appended at the bottom. Agents registered with `mehen setup` already receive the absolute binary path (`~/.local/bin/mehen`, or `$(brew --prefix)/opt/mehen/bin/mehen` for Homebrew), so MCP servers and guard hooks do not depend on `PATH`. For custom shell scripts or cron jobs, invoke the full path or export `PATH="$HOME/.local/bin:$PATH"`.
- **Switching from the install script to Homebrew:** `~/.local/bin` usually comes before Homebrew's `bin` on `PATH`, so an old `~/.local/bin/mehen` shadows Homebrew's copy. Stop the vault with `mehen up --remove`, remove `~/.local/bin/mehen`, then run `brew install mehenai/tap/mehen && mehen up` ([Run Mehen on your machine](../start.md)).

## Directory permission refusals (`key_insecure`) and Linux `umask`

Mehen refuses to read or store keys under a directory that another user owns or can write (world-writable or shared-group-writable), and walks every parent directory above it. On Linux systems with User Private Groups (UPG, default `umask 0002`), `mehen` permits a `0775` ancestor directory when the group matches your primary GID and has no other members, so a standard single-user home works out of the box. If an ancestor directory is world-writable or writable by a shared group, `mehen` fails closed with `key_insecure` (exit 6).

Inspect and tighten permissions on any shared-group or world-writable directory:

```sh
ls -ld "$HOME" "$HOME/.local" "$HOME/.local/share" "$HOME/.config"
chmod go-w "$HOME/.local" "$HOME/.local/share" "$HOME/.config"
chmod 700 "$HOME/.config/mehen" "$HOME/.local/share/mehen/vault"
```

If you run commands or tests with a temporary home, point `TMPDIR` at a mode `0700` directory you own rather than world-writable `/tmp`:

```sh
mkdir -p "$HOME/.cache/tmp" && chmod 700 "$HOME/.cache/tmp"
export TMPDIR="$HOME/.cache/tmp"
```

## Linux login keyring, headless SSH and WSL

On Linux, a local vault checks for a desktop Secret Service login keyring (`DBUS_SESSION_BUS_ADDRESS` set and `secret-tool` installed):

- **`mehen doctor` warns that the vault is using plaintext `keys.json`.** Install the Secret Service CLI package (`sudo apt install libsecret-tools` on Debian/Ubuntu, `sudo dnf install libsecret` on Fedora/RHEL, `sudo pacman -S libsecret` on Arch) and make sure your desktop login keyring (such as GNOME Keyring or KeePassXC Secret Service) is unlocked before creating a vault.
- **Vault fails with `not_available` over SSH or after switching sessions.** If the vault was created on a desktop session with keyring custody (`keys.keyring` in the data folder), starting it later over headless SSH without `DBUS_SESSION_BUS_ADDRESS` or an unlocked keyring fails closed because it cannot reach its keys. Start the vault inside the unlocked desktop session, or keep it running as a user systemd service started by that session.
- **Headless servers and WSL.** Without a desktop keyring, `mehen serve` falls back to a mode `0600` `keys.json` file in the data folder and `mehen doctor` notes this. On a server where you want to refuse plaintext key files rather than fall back silently, pass `--custody=strict`:

  ```sh
  mehen serve --origin https://vault.example.com --custody=strict
  ```

- **Re-creating a vault after deleting `~/.local/share/mehen/vault` by hand.** `mehen up --remove` intentionally keeps both the data folder and its login keyring entry so `mehen up` can bring the vault back without losing credentials. If you later delete `~/.local/share/mehen/vault` to start over, its Secret Service entry remains behind and `mehen up` fails closed rather than silently reusing or overwriting it. Inspect entries with `secret-tool search service mehen-local` and, only **after** backing up your credentials and deleting the data folder, clear the orphaned entry:

  ```sh
  secret-tool clear service mehen-local vault "$HOME/.local/share/mehen/vault"
  ```

  Never run `secret-tool clear` while you still want to keep or restart `~/.local/share/mehen/vault`.

## macOS Secure Enclave, Intel Macs, Rosetta and sandboxes

- **Apple Silicon and T2 Macs.** Device keys and local vault root/seal keys (`se-root.key` and `keys.sealed.json`) use the Secure Enclave through the embedded `mehen-se` helper.
- **Intel Macs, macOS VMs and CI without a Secure Enclave.** Mehen uses the macOS login Keychain custody tier automatically (or pass `--custody keychain` explicitly) before falling back to mode `0600` software keys.
- **Headless Linux servers and Docker.** Wrap `keys.sealed.json` with an external 32-byte key file (`--custody strict --kek-file /run/secrets/mehen_kek`, or `MEHEN_SERVE_KEK_FILE` + `MEHEN_CUSTODY=strict`) so plaintext `keys.json` is never written beside SQLite ([Run it on another machine](another-machine.md)).
- **Rosetta.** If your terminal runs under Rosetta (`x64`) on Apple Silicon, the installer detects the Apple Silicon hardware and installs the native `arm64` binary.
- **Sandboxed agent shells (Codex and similar harnesses).** Codex's macOS sandbox blocks both the Secure Enclave and loopback networking for shell commands. Run `mehen up` (or `mehen enrol`) in your own terminal, or approve an outside-sandbox escalation once. After restarting Codex, use the `vault_*` MCP tools: Codex launches MCP servers outside its shell sandbox, so `mehen mcp` reaches the Secure Enclave and local vault normally. For Codex guard hooks, open `/hooks` in Codex and trust Mehen's two hooks. Never enrol with `--backend software` just to bypass a sandbox refusal unless you deliberately want a key on disk.

## Port `7787` conflicts and `local-vault.json`

If `mehen up` exits 1 with `conflict`, another process is already listening on port `7787`. Check what holds it:

```sh
# macOS
lsof -iTCP:7787 -sTCP:LISTEN

# Linux
ss -ltnp 'sport = :7787'
```

Either stop the conflicting process or start Mehen on another port:

```sh
mehen up --port 7788
```

`mehen up` records its active port, data directory and service kind in `~/.config/mehen/local-vault.json`. If you stopped a stray vault process or moved ports, check its state with `mehen up --status` or restart cleanly with `mehen up --restart`.

## Upgrading, restarting and reading logs

For an install-script or npm install, `mehen update` verifies the signed release, replaces `~/.local/bin/mehen`, refreshes managed skills, extracts an updated `mehen-se` helper on macOS, and automatically restarts a managed local vault service (`launchd` or `systemd`). For a Homebrew install, `mehen` does not update itself: run `brew upgrade mehen`, then `mehen up --restart` if `mehen doctor` reports version drift between the CLI and the running local vault.

If `mehen doctor` reports version drift between the CLI and a running local vault, or you want to inspect the vault service directly:

```sh
mehen up --status
mehen up --restart
mehen up --logs --lines 100
```

You can also inspect the underlying OS service directly:

- **macOS (`launchd`):** `launchctl print gui/$(id -u)/dev.mehen.vault`, restart with `launchctl kickstart -k gui/$(id -u)/dev.mehen.vault`, or read `~/Library/Application Support/Mehen/vault/serve.log`.
- **Linux (`systemd`):** `systemctl --user status mehen-vault.service`, restart with `systemctl --user restart mehen-vault.service`, or read `journalctl --user -u mehen-vault.service` and `~/.local/share/mehen/vault/serve.log`.

## Backing up or moving a local vault

Copying the vault data folder alone does **not** survive losing a Mac (Secure Enclave) or a Linux desktop (login keyring): a sealed data folder cannot be opened on another machine. Register an `age` backup key in **Settings -> Backups** and take portable encrypted exports with `mehen backup export` ([Backing up a local vault](../guides/backup.md#backing-up-a-local-vault)).
