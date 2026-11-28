---
title: Run it on another machine
question: How do I keep the vault on a machine I own, and enrol my other machines in it?
section: start
covers: local
order: 30
---

# Run it on another machine

The vault can live on a machine you own that is not the one your agents run on: a small server at home, a spare desktop, a box on your Tailscale network. The agent's machine then holds only its own device key, and the vault's files are on a machine the agent has no shell on. It is the same vault as on [your own machine](../start.md), started with `mehen serve` and given an https name.

You need that machine to run macOS, or Linux with glibc, and a way to put TLS in front of it: Tailscale serve, Caddy or another reverse proxy. A passkey works only in a secure context, so a vault other machines reach must be https.

```diagram custody-topologies
1. This machine (Free, Apache 2.0):   mehen up -> localhost:7787 (Enclave / Keyring / 0600 file)
2. Another machine (Free, Apache 2.0): mehen serve --origin https://<host> (Tailscale / Caddy / Docker)
3. Mehen Cloud (Early access, Teams): https://app.mehen.dev (Email invites, roles, teams, phone approvals)
```

## 1. Install and start the vault

On the vault's machine:

```sh
curl -fsSL https://mehen.dev/install | sh
. ~/.local/bin/.mehen.env
mehen serve --origin https://vault.example.com --trusted-proxy loopback
```

From 0.5.0 you can install it with Homebrew instead, `brew install mehenai/tap/mehen`; it is then updated by `brew upgrade mehen`, not by itself.

Use the name people will open, with no path. With `--origin`, the vault takes that name as its address and as the passkeys' site, answers only requests addressed to that name, and still listens on `127.0.0.1:7787` unless you say otherwise, so only the proxy on the same machine reaches it. `--port` changes the port, `--data` the data folder, which must be open to the vault's user alone (by default `~/.local/share/mehen/vault` on Linux and `~/Library/Application Support/Mehen/vault` on macOS), and `--bind` the address it listens on, for a proxy on another machine.

- `--trusted-proxy <cidr|loopback>` tells the vault which reverse-proxy addresses may supply the client's IP for rate limiting (pass `loopback` when Tailscale serve or Caddy runs on the same host, or the proxy's CIDR if it is on another host). Without it, forwarded IP headers are ignored.
- `--custody auto|strict|keychain` controls how the local vault protects its root and seal keys:
  - `auto` (default): uses macOS Secure Enclave when available, then macOS login Keychain on non-Enclave Macs (such as Intel Macs, VMs or CI), then the Linux desktop Secret Service login keyring, or `--kek-file` when provided, falling back to a mode `0600` `keys.json` file on headless Linux.
  - `strict`: refuses to fall back to plaintext `keys.json` when none of Secure Enclave, macOS login Keychain, Linux login keyring or `--kek-file` is available.
  - `keychain`: selects macOS login Keychain custody explicitly on non-Enclave Macs.
- `--kek-file <path>` (or `MEHEN_SERVE_KEK_FILE`) wraps `keys.sealed.json` with AES-256-GCM using an external `0400`/`0600` 32-byte key file (for example Docker Secrets at `/run/secrets/mehen_kek` or systemd `LoadCredential`). This keeps plaintext `keys.json` out of the data folder beside SQLite and satisfies `--custody strict` on headless servers and containers:
  ```sh
  mehen serve --origin https://vault.example.com --trusted-proxy loopback --custody strict --kek-file /run/secrets/mehen_kek
  ```

`mehen serve` runs until you stop it with Ctrl-C. It prints the vault's address and data folder, and, while the vault has no account, where to find the one-time sign-up code. `--json` prints one line, `{ origin, data, bootstrap, custody, dumpable }`, once it is listening; `custody` reports how the root key is held (`secure-enclave`, `keyring` or `file`, as well as `keychain` on non-Enclave macOS or `kek-file` when wrapped with `--kek-file`), and on Linux `dumpable` is `off` when the process has stopped other programs reading its memory.

## 2. Put TLS in front of it

**Tailscale.** On the vault's machine, with Tailscale signed in and HTTPS certificates turned on for your tailnet:

```sh
tailscale serve --bg 7787
```

The vault is then at `https://<machine name>.<your tailnet name>.ts.net` on every device in your tailnet, and nowhere else. Start `mehen serve` with that address as `--origin`.

**Caddy.** On a name you control, with a certificate Caddy gets for it:

```
vault.example.com {
	reverse_proxy 127.0.0.1:7787
}
```

Whatever the proxy, it must pass the request's own `Host` on to the vault, as both of these do: the vault refuses any request addressed to another name.

## 3. Keep it running

`mehen serve` in a terminal stops when the terminal does. Run it under the machine's service manager instead. On Linux, a systemd user unit at `~/.config/systemd/user/mehen-vault.service`:

```ini
[Unit]
Description=Mehen vault
After=network-online.target

[Service]
ExecStart=/home/sam/.local/bin/mehen serve --origin https://vault.example.com --trusted-proxy loopback
Restart=always
RestartSec=2
UMask=0077
NoNewPrivileges=yes
LockPersonality=yes
RestrictSUIDSGID=yes

[Install]
WantedBy=default.target
```

```sh
systemctl --user enable --now mehen-vault.service
loginctl enable-linger "$USER"
```

The second command starts your user's services when the machine boots, before anyone logs in. Give the vault its own user account on that machine if other people or programs use it: anything running as the vault's user can read its files ([the threat model](../security/threat-model.md#a-vault-on-your-own-machine)).

### Or run it in Docker

Each release from 0.5.0 on publishes an image, `ghcr.io/mehenai/mehen`, for linux/amd64 and linux/arm64, tagged with its version and `latest`, with build provenance and an SBOM attached. It runs `mehen serve` as an unprivileged `mehen` user (uid `10001`) against a `0700` data volume, and does not update itself: pull a newer tag to update.

The repository's hardened `compose.yaml` includes:

- **Dedicated bridge subnet and `MEHEN_SERVE_TRUSTED_PROXIES`:** creates an isolated `mehen-net` bridge (`172.28.0.0/24`) and sets `MEHEN_SERVE_TRUSTED_PROXIES` to `172.28.0.0/24` by default so Caddy's `X-Forwarded-For` preserves each client's real IP for per-IP rate limiting (override with `MEHEN_SERVE_TRUSTED_PROXIES=loopback,172.28.0.0/24` when placing an external reverse proxy on the host in front of Docker).
- **Hardened `mehen` and `caddy` containers:** both run with `read_only: true`, `cap_drop: [ALL]` (Caddy adds only `NET_BIND_SERVICE`), `no-new-privileges:true`, bounded `tmpfs` `/tmp`, `pids_limit` and `mem_limit`; `mehen` binds its host port to `127.0.0.1` only and sets `init: true` and `stop_grace_period: 30s`.
- **Optional Docker Secrets key wrapping (`--kek-file` + `--custody strict`):** instead of storing plaintext `keys.json` beside SQLite in `/data/vault`, generate a `0400` 32-byte key owned by uid `10001` (`openssl rand 32 > ./mehen_kek && chmod 0400 ./mehen_kek && chown 10001:10001 ./mehen_kek`), uncomment the `secrets:` block in `compose.yaml`, and set `MEHEN_SERVE_KEK_FILE=/run/secrets/mehen_kek` with `MEHEN_CUSTODY=strict`.

With an existing reverse proxy on the host (Tailscale serve or your own Caddy):

```sh
git clone https://github.com/mehenai/mehen && cd mehen
MEHEN_SERVE_ORIGIN=https://vault.example.com \
MEHEN_SERVE_TRUSTED_PROXIES=loopback,172.28.0.0/24 \
docker compose up -d
```

Or with bundled automatic HTTPS from Caddy (ports 80 and 443 open to the host):

```sh
MEHEN_SERVE_ORIGIN=https://vault.example.com docker compose --profile caddy up -d
```

`docker compose up` pulls `ghcr.io/mehenai/mehen:latest`, and builds the image from the checkout only when it cannot pull it. Add `--build` to run what the checkout holds instead. To update, `docker compose pull` and then `docker compose up -d` again; the vault's data stays in the `mehen-data` volume.

Check an image was built by Mehen's release workflow before you run it:

```sh
gh attestation verify oci://ghcr.io/mehenai/mehen:latest --repo mehenai/mehen
```

Then read the one-time sign-up code from the container's volume and continue at step 4:

```sh
docker compose exec mehen cat /data/vault/bootstrap
```

### Key rotation and local backups

On a self-hosted vault, rotate the versioned root key with `mehen local rotate-keys --data-dir <dir>` and take consistent encrypted SQLite backups with `mehen local backup create`, `verify` and `restore`, alongside portable workspace `.age` exports (`mehen backup export`). See [Local vault backups and key rotation](../guides/backup.md#local-vault-backups-and-key-rotation).

## 4. Make your account

While the vault has no account, it keeps a one-time code in the file `bootstrap` in its data folder, readable only by the vault's user. Read it on the vault's machine and open the sign-up page from any device that reaches the vault:

```
https://vault.example.com/signup#<the code>
```

Make your passkey there (Touch ID, Windows Hello, a phone or a security key), save the recovery codes and create your workspace. The code stops working once your account exists.

## 5. Enrol each agent machine

On each machine your agents run on, install `mehen` and enrol it in the workspace, naming the vault with `MEHEN_VAULT_URL`:

```sh
curl -fsSL https://mehen.dev/install | sh
. ~/.local/bin/.mehen.env
MEHEN_VAULT_URL=https://vault.example.com mehen enrol --workspace <slug>
mehen wait <enr_id>
mehen setup
mehen guard install
```

In a fresh shell, sourcing `~/.local/bin/.mehen.env` puts `~/.local/bin` on `PATH` immediately (fish users get `~/.config/fish/conf.d/mehen.fish` in new shells, or can call `~/.local/bin/mehen`). `mehen enrol` prints a link to the machine's page on your vault and the machine's fingerprint, and exits. Open the link, check the three groups the page shows, type the hidden one and accept with your passkey; `mehen wait` finishes once you have. The machine remembers which vault it enrolled with, so later commands need no `MEHEN_VAULT_URL`. `mehen setup` registers Mehen with the agents on that machine and `mehen guard install` adds the guard hooks ([The guard hooks](../guides/guard.md)).

Or let the agent do it, with this prompt:

```prompt
Follow https://docs.mehen.dev/setup.md to connect this machine to Mehen workspace <slug> at https://vault.example.com. I will approve it in my browser; never ask me for a key, password or secret.
```

A machine can be in this vault and in other vaults at once, Mehen Cloud included: it keeps one key per vault and workspace ([Several workspaces on one machine](../guides/several-workspaces.md)).

## 6. Invite colleagues or family by link

A self-hosted vault sends no email and has no Google sign-in, so email-bound invitations are unavailable. To share a workspace on a vault other people can reach (for example over a shared Tailscale tailnet or private network):

1. Make sure at least one project exists in the workspace (open **Projects** and create one if needed).
2. Open **People -> Invite** and create an **open guest invite link** naming at least one shared project.
3. Send the link out of band (over a trusted chat or message). Whoever opens it creates their own passkey on your vault and joins as a pending guest.
4. Confirm their membership with your passkey on the **People** page (or in **Needs you**). Once confirmed, an owner or admin can promote their role from guest to member, admin or owner on the **People** page.

## What changes from a vault on one machine

- **The agent's machine holds no vault files.** A program running on it can use what that machine's key may use, as any enrolled machine can, but it cannot read or edit the vault's database or keys.
- **You approve from any device that reaches the vault**, your phone included, as long as it can open the vault's https name.
- **`mehen up` is for a vault on its own machine.** It starts a vault on `localhost` only; on the agent machines, use the enrolment above.
