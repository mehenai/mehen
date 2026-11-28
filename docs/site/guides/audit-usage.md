---
title: Auditing, usage analytics and compliance
question: How do I inspect credential usage, verify the cryptographic audit chain, stream live events and export compliance logs?
section: guides
covers: both
order: 93
---

# Auditing, usage analytics and compliance

Every credential call, approval, mandate use, refusal, tripwire and upstream failure that reaches Mehen lands in a hash-linked audit chain. Mehen pairs that chain with a pure-SVG usage analytics dashboard (`/w/<slug>/usage`), server-filtered audit exploration and compliance exports (`/w/<slug>/audit`), CLI observability commands (`mehen audit`, `mehen usage`, `mehen watch`), and private local guard logs (`guard-events.jsonl`).

> [!TIP]
> **Quick commands:**
> - **Terminal usage report:** `mehen usage --days 30`
> - **Recent audit events:** `mehen audit --since 7d --limit 50`
> - **Verify cryptographic chain integrity:** `mehen audit verify`
> - **Live event and guard stream:** `mehen watch --notify`
> - **Web dashboards:** open `/w/<slug>/usage` (analytics) or `/w/<slug>/audit` (filtered activity, verification and exports).

## Usage analytics dashboard (`/w/<slug>/usage`)

Reach the usage dashboard from the **Activity | Usage** segmented switcher at the top of `/w/<slug>/audit`, the 7-day activity strip on Workspace Home, or the command palette (`⌘K`).

### What you see

- **Time range switcher:** switch between **7 days**, **30 days**, and **90 days** (backed by `GET /api/w/<slug>/usage?days=7|30|90` using pre-aggregated daily rollups updated synchronously on every audit write).
- **KPI strip:** total calls, approval SLA (median and p95 human decision latency), active YOLO / mandate sessions, and credential hygiene count.
- **Stacked daily activity chart and outcome bar:** pure-SVG, strict-CSP charts breaking each day into `allowed`, `denied`, `held`, and `error` (no external charting scripts).
- **Top credentials:** total calls, inline 7d/30d sparklines, `Last used` relative timestamps, and one-click drill-down links to `/w/<slug>/audit?item=<slug>`.
- **Top machines and workloads:** call volume, refusal counts, active mandate status, and last-seen timestamps per enrolled device or workload.
- **Active YOLO and mandate capacity meters:** burn-down progress bars per action class (`read`, `change`, `send`, `delete`), per-minute burst limit display, and a one-click **Pause** brake.
- **Secret hygiene and idle watch:** highlights credentials idle for more than 30 days, credentials never used since creation, and credentials flagged for review (such as after a scrubbed upstream echo), linking straight to each credential's page for rotation or cleanup.

## Activity log, verification and compliance export (`/w/<slug>/audit`)

The Activity page works identically on local vaults, self-hosted vaults and Mehen Cloud:

### Server-backed filtering and pagination

Filter by credential (`item`), machine or member (`actor`), action (`action`), outcome (`allowed`, `denied`, `held`, `error`), time window (`since` / `until`), or search term (`q`). All active query filters stay preserved as you move across **Next** and **Previous** cursor pages, so you never lose your filter when inspecting older history.

### Full cryptographic chain verification

Each audit entry stores a SHA-256 hash over the previous entry's hash and its own canonical JSON record ([Keys, proofs and signing](../security/keys-and-signing.md#the-audit-hash)):

- Click **Verify full chain** on `/w/<slug>/audit` (calling `POST /api/w/<slug>/audit/verify`) to run streaming verification across the entire workspace chain, update verification checkpoints, and display a proof badge (`Verified <N> rows`, head sequence and head hash prefix, or the exact first broken sequence number if tampering occurred).
- Members and guests with filtered views can also run browser-side WebCrypto verification over their shown rows.
- To detect a storage-level rewrite or truncation, note the head sequence and hash outside the vault from time to time and compare future verifications against it.

### Compliance export (NDJSON, JSON, CSV)

Click **Export** on `/w/<slug>/audit` to download the active filtered slice from `GET /api/w/<slug>/audit/export?format=ndjson|json|csv`:

- Served with `Content-Disposition: attachment` via bounded streaming so large exports stay fast and safe.
- **NDJSON** is ideal for SIEM pipelines, `jq`, and archive storage.
- **JSON** wraps structured events for automated tooling.
- **CSV** applies formula-injection neutralisation automatically so spreadsheet tools cannot execute untrusted strings from upstream metadata or labels.

## CLI observability (`mehen audit`, `mehen usage`, `mehen watch`)

Inspect audit logs, usage trends and live events directly from your terminal or agent scripts without opening a browser.

### Query and verify audit history

```sh
# Recent events (table by default)
mehen audit --limit 50 --since 7d

# Filter by credential, canonical outcome (allowed|denied|held|error) or action
mehen audit --item stripe-live --since 30d --ndjson
mehen audit --outcome denied --since 7d
mehen audit --action relay.refuse --json

# Verify the cryptographic audit chain
mehen audit verify
mehen audit verify --json
```

### Terminal usage analytics

```sh
mehen usage
mehen usage --days 30
mehen usage --days 90 --json
```

Prints daily Unicode sparklines, top credentials, approval SLA (median and p95), active YOLO/mandate capacity, and credential hygiene counts cleanly in the terminal.

### Live event stream

```sh
mehen watch
mehen watch --notify --notify-guard --interval 3
mehen watch --json
```

Streams pending approvals, new audit events (via `ETag` / `If-None-Match` `304 Not Modified` polling), and local `guard-events.jsonl` decisions in real time. See [Widgets, statuslines and live HUD](widgets.md#native-desktop-notifications-mehen-watch---notify) for desktop alert details.

## Privacy and device scoping

Agent machines do not automatically get workspace-wide visibility into other people's machines, admin changes or private credentials:

- **Device-scoped by default:** `GET /v1/audit`, `POST /v1/audit/verify` and `GET /v1/usage` return only this enrolled machine's own activity (plus approval decisions on its own asks and its own mandate events) and only credentials this machine can already reach.
- **Opt-in workspace scope:** an owner or admin can grant a specific personal machine the passkey-signed `auditRead` scope when they want workspace-wide CLI audit and verification. Workloads (`wl_...`) are never granted `auditRead`.
- **Private credentials stay private:** events on a member's private credential (including mandate uses) are recorded in the audit chain with `privateOwner` set and minimised fields (action, time, actor, item id/slug, outcome, run id; never hosts, paths or headers) so private usage is counted without leaking destinations to other workspace members.
- **Upstream error telemetry:** when an upstream API fails with HTTP 5xx, a network error or a timeout, the vault records a lightweight `relay.upstream_error` audit event carrying only the credential slug, status or error code and latency bucket, never credential values or response bodies.

## Local machine audit logs

Some security events happen on your machine before anything touches the vault. Mehen records those locally inside your Mehen home (`~/.config/mehen` by default) in private, append-only JSONL files:

| File | Permissions | What it records | What it never records |
| --- | --- | --- | --- |
| `guard-events.jsonl` | `0600`, `O_NOFOLLOW`, rotates over 1 MiB | `{ at, harness, tool, rule, action }` for every guard `deny` or `warn` | File contents, secret values, raw shell commands or file paths |
| `runs.jsonl` | `0600`, `O_NOFOLLOW` | `mehen run` start/end times, exit code, signal, `run` ID, `workspace`, `device` and local relay call/held/refused counts | Command arguments, environment values or secrets |

`mehen yolo audit` and `mehen watch` read `guard-events.jsonl` automatically so local guard blocks appear alongside vault activity.

## Copy-paste prompt for your agent

```prompt
Inspect my workspace usage and audit trail by running these three commands:
1. `mehen usage --days 7 --json`
2. `mehen audit --since 24h --limit 25 --json`
3. `mehen audit verify --json`
Summarise top credentials used, any denied, held or upstream-error events, any credentials flagged for hygiene review, and report the audit chain verification status.
```

## Related

- [Audit, review and freeze](../concepts/audit.md): how the hash-linked audit chain, review flags and workspace freeze work.
- [Keys, proofs and signing](../security/keys-and-signing.md#the-audit-hash): the exact SHA-256 chain formula.
- [Bounded YOLO mode](yolo.md): session receipts and `mehen yolo audit`.
- [Widgets, statuslines and live HUD](widgets.md): live monitoring with `mehen watch --notify` and `/widget`.
