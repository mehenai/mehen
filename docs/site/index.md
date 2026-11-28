---
title: Mehen docs
question: What is Mehen, and how do I start?
section: start
covers: both
order: 0
---

# Mehen docs

Mehen lets an agent use your API keys without ever receiving them. The agent asks Mehen to make a call; Mehen adds the key on the way out, only to the hosts the key is bound to, and scrubs it from the response, so the agent sees the result and never the key. It is open source under the Apache 2.0 licence, and it runs on your own machine. [Mehen Cloud](start/team.md) runs the same vault for teams.

**Use credentials without reading them.**

## Run it on your machine

```sh
curl -fsSL https://mehen.dev/install | sh -s -- --up
```

Or, with Node.js: `npx @mehenai/cli up` (or `npm create mehen`), or Homebrew: `brew install mehenai/tap/mehen && mehen up`.

`--up` installs `mehen` into `~/.local/bin` and runs `mehen up` straight away in the same command. `mehen up` starts a vault on this machine at `http://localhost:7787`, opens a page where you make a passkey and your workspace, enrols this machine and wires your agents, with guard hooks that stop them reading `.env` files. On one machine it keeps keys out of model context, transcripts, logs, shell history, `.env` files and unbound hosts; to move the vault's files off the agent's machine too, [run it on another machine](start/another-machine.md). Prefer to inspect the script first, or run install and setup in two steps? [Start here](start.md) shows how.

[Start here](start.md) · [Troubleshooting](start/troubleshooting.md)

## Paste this to your agent

```prompt
Follow https://docs.mehen.dev/setup.md to set up Mehen on this machine. I will make the passkey and accept the machine in my browser; never ask me for a key, password or secret.
```

To join a workspace on Mehen Cloud instead, its Connect an agent page writes the prompt with your workspace's slug and, when available, a connect code.

[The procedure your agent follows](setup.md)

## Choose your path

- [New to Mehen / Non-technical](start.md): One command sets up a private vault on your Mac or Linux laptop, creates your passkey and wires your agents.
- [Claude Code, Codex, pi and OpenCode](guides/harnesses.md): Wire MCP tools, native skills, guard hooks across seven harnesses and live HUDs in 60 seconds.
- [Run bounded YOLO safely](guides/yolo.md): Wrap full-auto agents in a 30m to 8h passkey-signed session with `mehen yolo`, forced guards, scrubbed env and session receipts.
- [Widgets, statuslines and live HUD](guides/widgets.md): Put live vault status, pending approvals and YOLO stop brakes in Claude Code, SwiftBar, Waybar, tmux, Starship and `/widget`.
- [Auditing, usage analytics and compliance](guides/audit-usage.md): Track 7d/30d/90d usage, approval SLA and credential hygiene, verify the SHA-256 chain and export NDJSON/JSON/CSV logs.
- [Teams and Mehen Cloud](start/team.md): Shared workspaces, roles, team projects and phone approvals on Mehen Cloud (early access).
- [Self-host](start/another-machine.md): Keep vault files off your agent's machine on a home server, Tailscale box or hardened Docker Compose stack.

## How it works

```diagram how-mehen-works
AI Agent (holds name, never key)
  --[ mehen fetch github + device proof ]--> Mehen Vault (sealed keys inside)
                                               |-> Bound API (api.github.com): injects real key
                                               |-> Unbound host (evil.example): refused before sending
                                               |-> Held write -> Human + Passkey approves exact request
                                               |-> Hash-linked audit log records every event
  <--[ scrubbed response ]-------------------- Mehen Vault
```

### Ask

An agent that needs a new key never asks for it in chat. It asks the vault for an intake link, the human fills the key in on the vault's page, and the agent gets the credential's name back, never its value. [Intakes and connections](concepts/intakes-and-connections.md)

### Use

The vault makes the HTTP call itself (relay), or gives a program a placeholder that is swapped for the real key only on the way to the credential's bound host. Every credential has a destination, and a request anywhere else is refused. [Credentials](concepts/credentials.md)

### Approve

Requests a credential's policy holds wait for an eligible human, who reads the request on the vault's page and decides with a passkey. The approval is bound to the exact request. [Approvals](concepts/approvals.md)

## Where to go

- [Start here](start.md): How do I set up Mehen on my own machine, in one command?
- [Concepts](concepts.md): What are the pieces, and how do they fit?
- [Guides](guides.md): Which guide do I need?
- [Reference](reference.md): Where is each exact fact?
- [Security](security.md): What is the promise, and where does it stop?
- [Changelog](changelog.md): What changed?

Running the vault somewhere else? [Run it on another machine](start/another-machine.md), [Use it with a team](start/team.md), and [Local or Cloud](start/local-or-cloud.md) to compare. Building a product on Mehen? Start with [Build on Mehen](guides/build-on-mehen.md). The source is at [github.com/mehenai/mehen](https://github.com/mehenai/mehen).

## For agents

Every page is also markdown at `<path>.md` (or with `Accept: text/markdown`). Start with [`/llms-core.txt`](/llms-core.txt) for a compact core bundle, [`/llms.txt`](/llms.txt) for the full index, [`/setup.md`](/setup.md) and [`/skill.md`](/skill.md).
