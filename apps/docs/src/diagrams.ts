// Zero-dependency inline SVG architecture diagrams for the docs pages.
// Styling uses CSS classes and theme tokens in docs.css (no inline style
// attributes, so the strict Content-Security-Policy holds). Every diagram
// corresponds to a fenced `diagram <id>` block whose body keeps an ASCII
// text version for markdown twins and AI agents.

import { Html } from "./html.ts"

export type DiagramId =
  | "how-mehen-works"
  | "placeholder-run"
  | "custody-topologies"
  | "autonomy-ladder"
  | "guard-layers"

export const DIAGRAM_IDS: readonly DiagramId[] = [
  "how-mehen-works",
  "placeholder-run",
  "custody-topologies",
  "autonomy-ladder",
  "guard-layers",
]

function figure(id: DiagramId, viewBox: string, title: string, desc: string, caption: string, svgBody: string): Html {
  return new Html(
    `<figure class="doc-diagram" data-diagram="${id}">` +
      `<svg class="diagram-svg" viewBox="${viewBox}" role="img" aria-labelledby="diag-${id}-title diag-${id}-desc">` +
      `<title id="diag-${id}-title">${title}</title>` +
      `<desc id="diag-${id}-desc">${desc}</desc>` +
      svgBody +
      `</svg>` +
      `<figcaption>${caption}</figcaption>` +
      `</figure>`,
  )
}

function arrowRight(x1: number, x2: number, y: number, cls = "d-arrow", headCls = "d-head"): string {
  const tip = x2
  const shaft = x2 - 6
  return `<line class="${cls}" x1="${x1}" y1="${y}" x2="${shaft}" y2="${y}"/><polygon class="${headCls}" points="${tip},${y} ${tip - 8},${y - 4} ${tip - 8},${y + 4}"/>`
}

function arrowLeft(x1: number, x2: number, y: number, cls = "d-arrow", headCls = "d-head"): string {
  const tip = x2
  const shaft = x2 + 6
  return `<line class="${cls}" x1="${x1}" y1="${y}" x2="${shaft}" y2="${y}"/><polygon class="${headCls}" points="${tip},${y} ${tip + 8},${y - 4} ${tip + 8},${y + 4}"/>`
}

function arrowDown(x: number, y1: number, y2: number, cls = "d-arrow", headCls = "d-head"): string {
  const tip = y2
  const shaft = y2 - 6
  return `<line class="${cls}" x1="${x}" y1="${y1}" x2="${x}" y2="${shaft}"/><polygon class="${headCls}" points="${x},${tip} ${x - 4},${tip - 8} ${x + 4},${tip - 8}"/>`
}

function arrowUp(x: number, y1: number, y2: number, cls = "d-arrow", headCls = "d-head"): string {
  const tip = y2
  const shaft = y2 + 6
  return `<line class="${cls}" x1="${x}" y1="${y1}" x2="${x}" y2="${shaft}"/><polygon class="${headCls}" points="${x},${tip} ${x - 4},${tip + 8} ${x + 4},${tip + 8}"/>`
}

const DIAGRAMS: Record<DiagramId, () => Html> = {
  "how-mehen-works": () =>
    figure(
      "how-mehen-works",
      "0 0 760 284",
      "How Mehen works",
      "The agent sends a credential name and device proof to the Mehen vault. The vault verifies bindings and policy, asks a human with a passkey when a write is held, injects the real key only on outbound requests to bound hosts, refuses unbound hosts, scrubs echoes from responses and writes every event to the audit chain.",
      "The agent sends a credential name; the vault checks bindings and policy, asks a human with a passkey when held, adds the key only to bound hosts, and scrubs echoes from the response.",
      [
        // Left: Agent machine
        `<rect class="d-box" x="16" y="20" width="186" height="152" rx="12"/>`,
        `<text class="d-heading" x="109" y="46" text-anchor="middle">AI Agent</text>`,
        `<text class="d-sub" x="109" y="64" text-anchor="middle">Claude Code, Codex, pi...</text>`,
        `<rect class="d-box-muted" x="28" y="78" width="162" height="32" rx="8"/>`,
        `<text class="d-mono" x="109" y="98" text-anchor="middle">mehen fetch github</text>`,
        `<text class="d-sub" x="109" y="132" text-anchor="middle">Holds name, never key</text>`,
        `<text class="d-sub" x="109" y="150" text-anchor="middle">Signed with device key</text>`,

        // Agent <-> Vault arrows
        arrowRight(202, 262, 68, "d-arrow-accent", "d-head-accent"),
        `<text class="d-sub" x="232" y="58" text-anchor="middle">name + proof</text>`,
        arrowLeft(262, 202, 122, "d-arrow", "d-head"),
        `<text class="d-sub" x="232" y="138" text-anchor="middle">scrubbed result</text>`,

        // Centre: Mehen Vault
        `<rect class="d-zone-accent" x="266" y="14" width="232" height="164" rx="14"/>`,
        `<text class="d-heading" x="382" y="38" text-anchor="middle">Mehen Vault</text>`,
        `<text class="d-label" x="382" y="60" text-anchor="middle">1. Verify device &amp; binding</text>`,
        `<text class="d-label" x="382" y="80" text-anchor="middle">2. Check policy &amp; floor</text>`,
        `<text class="d-label" x="382" y="100" text-anchor="middle">3. Inject real key outbound</text>`,
        `<text class="d-label" x="382" y="120" text-anchor="middle">4. Scrub echoes on return</text>`,
        `<rect class="d-pill-accent" x="292" y="136" width="180" height="28" rx="14"/>`,
        `<text class="d-mono-accent" x="382" y="154" text-anchor="middle">Sealed keys stay inside</text>`,

        // Vault <-> Bound API arrows
        arrowRight(498, 556, 48, "d-arrow-accent", "d-head-accent"),
        `<text class="d-sub" x="527" y="40" text-anchor="middle">real key</text>`,
        arrowLeft(556, 498, 78, "d-arrow", "d-head"),
        `<text class="d-sub" x="527" y="94" text-anchor="middle">response</text>`,

        // Right-top: Bound API
        `<rect class="d-box-ok" x="560" y="16" width="184" height="84" rx="12"/>`,
        `<text class="d-heading" x="652" y="40" text-anchor="middle">Bound API</text>`,
        `<text class="d-mono-ok" x="652" y="60" text-anchor="middle">api.github.com</text>`,
        `<text class="d-sub" x="652" y="82" text-anchor="middle">Receives real header</text>`,

        // Vault -> Unbound Host (blocked)
        arrowRight(498, 556, 146, "d-arrow-danger", "d-head-danger"),
        `<text class="d-mono-danger" x="527" y="138" text-anchor="middle">refused</text>`,

        // Right-bottom: Unbound Host
        `<rect class="d-box-danger" x="560" y="114" width="184" height="64" rx="12"/>`,
        `<text class="d-heading" x="652" y="136" text-anchor="middle">Unbound Host</text>`,
        `<text class="d-mono-danger" x="652" y="154" text-anchor="middle">evil.example</text>`,
        `<text class="d-sub" x="652" y="170" text-anchor="middle">Blocked before sending</text>`,

        // Vault <-> Human arrows
        arrowDown(342, 178, 212, "d-arrow", "d-head"),
        `<text class="d-sub" x="302" y="199" text-anchor="middle">held write</text>`,
        arrowUp(422, 212, 178, "d-arrow-accent", "d-head-accent"),
        `<text class="d-sub" x="464" y="199" text-anchor="middle">passkey OK</text>`,

        // Bottom row: Intake, Human + Passkey, Audit
        `<rect class="d-box-muted" x="16" y="214" width="186" height="56" rx="10"/>`,
        `<text class="d-heading" x="109" y="237" text-anchor="middle">Ask (Intake Link)</text>`,
        `<text class="d-sub" x="109" y="255" text-anchor="middle">Human enters keys in browser</text>`,

        `<rect class="d-box-primary" x="220" y="214" width="268" height="56" rx="10"/>`,
        `<text class="d-heading" x="354" y="237" text-anchor="middle">Human + Passkey</text>`,
        `<text class="d-sub" x="354" y="255" text-anchor="middle">Approves exact writes &amp; intakes</text>`,

        `<rect class="d-box-muted" x="506" y="214" width="238" height="56" rx="10"/>`,
        `<text class="d-heading" x="625" y="237" text-anchor="middle">Hash-linked Audit Log</text>`,
        `<text class="d-sub" x="625" y="255" text-anchor="middle">Every allow, approval &amp; refusal</text>`,
      ].join(""),
    ),

  "placeholder-run": () =>
    figure(
      "placeholder-run",
      "0 0 760 286",
      "How mehen run placeholders work",
      "mehen run gives the child process a per-run placeholder and sets HTTPS_PROXY and a per-run CA pointing at the local relay. Only bound hosts are intercepted and forwarded to the Mehen vault, which swaps the placeholder for the real key in the declared header. All other hosts pass through an opaque tunnel where the placeholder is never swapped, and fenced hosts or misplaced placeholders are refused.",
      "Under mehen run, your program receives a per-run placeholder; the local relay forwards only bound-host calls to the vault, which swaps the placeholder for the real key in the declared header.",
      [
        // Left: Child Process
        `<rect class="d-box" x="16" y="18" width="196" height="162" rx="12"/>`,
        `<text class="d-heading" x="114" y="42" text-anchor="middle">Child Process</text>`,
        `<text class="d-mono" x="114" y="61" text-anchor="middle">mehen run -- &lt;cmd&gt;</text>`,
        `<rect class="d-box-muted" x="28" y="74" width="172" height="44" rx="8"/>`,
        `<text class="d-mono" x="114" y="92" text-anchor="middle">OPENAI_API_KEY=</text>`,
        `<text class="d-mono-accent" x="114" y="108" text-anchor="middle">sk-proj-jvph...</text>`,
        `<text class="d-sub" x="114" y="140" text-anchor="middle">HTTPS_PROXY + per-run CA</text>`,
        `<text class="d-sub" x="114" y="158" text-anchor="middle">Worthless after run ends</text>`,

        // Arrow Child -> Local Relay
        arrowRight(212, 254, 98, "d-arrow-accent", "d-head-accent"),

        // Centre-left: Local Relay
        `<rect class="d-box-accent" x="258" y="18" width="176" height="162" rx="12"/>`,
        `<text class="d-heading" x="346" y="42" text-anchor="middle">Local Relay</text>`,
        `<text class="d-mono" x="346" y="60" text-anchor="middle">127.0.0.1 (per-run)</text>`,
        `<text class="d-label" x="346" y="88" text-anchor="middle">Intercepts bound hosts</text>`,
        `<text class="d-sub" x="346" y="110" text-anchor="middle">Tunnels all other hosts</text>`,
        `<text class="d-sub" x="346" y="132" text-anchor="middle">Refuses fenced hosts</text>`,
        `<text class="d-sub" x="346" y="154" text-anchor="middle">Buffers write replies</text>`,

        // Arrow Local Relay -> Vault
        arrowRight(434, 476, 68, "d-arrow-accent", "d-head-accent"),
        `<text class="d-sub" x="455" y="59" text-anchor="middle">bound</text>`,

        // Centre-right: Vault
        `<rect class="d-zone-accent" x="480" y="16" width="136" height="106" rx="12"/>`,
        `<text class="d-heading" x="548" y="40" text-anchor="middle">Mehen Vault</text>`,
        `<text class="d-label" x="548" y="62" text-anchor="middle">Swaps in header</text>`,
        `<text class="d-sub" x="548" y="82" text-anchor="middle">Checks policy</text>`,
        `<text class="d-sub" x="548" y="100" text-anchor="middle">Scrubs echoes</text>`,

        // Arrow Vault -> Bound API
        arrowRight(616, 646, 68, "d-arrow-accent", "d-head-accent"),

        // Right-top: Bound API
        `<rect class="d-box-ok" x="650" y="16" width="94" height="106" rx="12"/>`,
        `<text class="d-heading" x="697" y="44" text-anchor="middle">Bound API</text>`,
        `<text class="d-mono-ok" x="697" y="68" text-anchor="middle">api.openai</text>`,
        `<text class="d-sub" x="697" y="92" text-anchor="middle">Real key</text>`,

        // Arrow Local Relay -> Other Hosts
        arrowRight(434, 476, 158, "d-arrow-dashed", "d-head"),
        `<text class="d-sub" x="455" y="149" text-anchor="middle">tunnel</text>`,

        // Right-bottom: Other Hosts
        `<rect class="d-box-muted" x="480" y="134" width="264" height="52" rx="10"/>`,
        `<text class="d-heading" x="612" y="156" text-anchor="middle">Other Hosts (Opaque Tunnel)</text>`,
        `<text class="d-sub" x="612" y="174" text-anchor="middle">Placeholder never swapped; worthless string</text>`,

        // Bottom bar: Tripwires & Fences
        `<rect class="d-box-danger" x="16" y="206" width="728" height="64" rx="10"/>`,
        `<text class="d-mono-danger" x="380" y="229" text-anchor="middle">TRIPWIRES &amp; ENVIRONMENT FENCES</text>`,
        `<text class="d-label" x="380" y="250" text-anchor="middle">Placeholder in body, query or wrong header -&gt; surface_refused  |  Cross-env fenced host -&gt; environment_refused</text>`,
      ].join(""),
    ),

  "custody-topologies": () =>
    figure(
      "custody-topologies",
      "0 0 760 278",
      "Three ways to run Mehen",
      "Comparison of running Mehen locally on your own machine with mehen up, self-hosted on another machine you own with mehen serve, and managed on Mehen Cloud for teams.",
      "The same vault engine runs locally on your machine, self-hosted on another machine you own, or managed on Mehen Cloud. One machine can enrol in several at once.",
      [
        // Column 1: Local
        `<rect class="d-box" x="16" y="14" width="232" height="250" rx="12"/>`,
        `<rect class="d-pill-ok" x="30" y="26" width="144" height="22" rx="11"/>`,
        `<text class="d-mono-ok" x="102" y="41" text-anchor="middle">Free · Open source</text>`,
        `<text class="d-heading" x="30" y="70">This machine</text>`,
        `<text class="d-mono" x="30" y="88">mehen up (localhost:7787)</text>`,
        `<rect class="d-box-muted" x="30" y="100" width="204" height="56" rx="8"/>`,
        `<text class="d-label" x="132" y="122" text-anchor="middle">Agent + Vault on one box</text>`,
        `<text class="d-sub" x="132" y="142" text-anchor="middle">Enclave / Keyring / 0600 file</text>`,
        `<text class="d-sub" x="30" y="180">• One-command local setup</text>`,
        `<text class="d-sub" x="30" y="200">• Approvals in this browser</text>`,
        `<text class="d-sub" x="30" y="220">• Add /sandbox for shell isolation</text>`,
        `<text class="d-sub" x="30" y="240">• Portable age backup exports</text>`,

        // Column 2: Self-hosted
        `<rect class="d-box-accent" x="264" y="14" width="232" height="250" rx="12"/>`,
        `<rect class="d-pill-ok" x="278" y="26" width="144" height="22" rx="11"/>`,
        `<text class="d-mono-ok" x="350" y="41" text-anchor="middle">Free · Open source</text>`,
        `<text class="d-heading" x="278" y="70">Another machine</text>`,
        `<text class="d-mono" x="278" y="88">mehen serve --origin</text>`,
        `<rect class="d-box-muted" x="278" y="100" width="204" height="56" rx="8"/>`,
        `<text class="d-label" x="380" y="122" text-anchor="middle">Laptop -&gt; HTTPS -&gt; Your box</text>`,
        `<text class="d-sub" x="380" y="142" text-anchor="middle">Tailscale, Caddy or Docker</text>`,
        `<text class="d-sub" x="278" y="180">• Vault files off agent machine</text>`,
        `<text class="d-sub" x="278" y="200">• Approve from phone or laptop</text>`,
        `<text class="d-sub" x="278" y="220">• Strict custody or own user</text>`,
        `<text class="d-sub" x="278" y="240">• Share via guest invite links</text>`,

        // Column 3: Mehen Cloud
        `<rect class="d-box-primary" x="512" y="14" width="232" height="250" rx="12"/>`,
        `<rect class="d-pill-accent" x="526" y="26" width="154" height="22" rx="11"/>`,
        `<text class="d-mono-accent" x="603" y="41" text-anchor="middle">Early access · Teams</text>`,
        `<text class="d-heading" x="526" y="70">Mehen Cloud</text>`,
        `<text class="d-mono" x="526" y="88">https://app.mehen.dev</text>`,
        `<rect class="d-box-muted" x="526" y="100" width="204" height="56" rx="8"/>`,
        `<text class="d-label" x="628" y="122" text-anchor="middle">Agents -&gt; HTTPS -&gt; Cloud</text>`,
        `<text class="d-sub" x="628" y="142" text-anchor="middle">Managed isolated workspaces</text>`,
        `<text class="d-sub" x="526" y="180">• Email invites, roles &amp; teams</text>`,
        `<text class="d-sub" x="526" y="200">• Phone approvals &amp; 30-day PITR</text>`,
        `<text class="d-sub" x="526" y="220">• Platform managed workspaces</text>`,
        `<text class="d-sub" x="526" y="240">• Combine with local on 1 box</text>`,
      ].join(""),
    ),

  "autonomy-ladder": () =>
    figure(
      "autonomy-ladder",
      "0 0 760 286",
      "Mehen autonomy ladder and unbreakable floor",
      "Five levels of agent autonomy from default per-write policy approvals through standing rules, task grants, credential postures, up to capped scheduled mandates for safe YOLO and unattended agents, all resting on an unbreakable floor that never bypasses unbound hosts, policy denies, live keys, protected environments or sensitive operations.",
      "Autonomy climbs from per-request passkey approvals up to capped, scheduled mandates for unattended or YOLO sessions. The unbreakable floor holds beneath every level.",
      [
        // Step 1
        `<rect class="d-box" x="16" y="66" width="134" height="120" rx="10"/>`,
        `<text class="d-mono-accent" x="28" y="86">1 · Policy</text>`,
        `<text class="d-heading" x="28" y="108">Ask on writes</text>`,
        `<text class="d-sub" x="28" y="130">Reads allowed;</text>`,
        `<text class="d-sub" x="28" y="146">writes wait for</text>`,
        `<text class="d-sub" x="28" y="162">your passkey.</text>`,

        // Step 2
        `<rect class="d-box" x="164" y="54" width="134" height="132" rx="10"/>`,
        `<text class="d-mono-accent" x="176" y="74">2 · Rule</text>`,
        `<text class="d-heading" x="176" y="96">Standing rule</text>`,
        `<text class="d-sub" x="176" y="118">One request</text>`,
        `<text class="d-sub" x="176" y="134">shape, for 1,</text>`,
        `<text class="d-sub" x="176" y="150">7 or 30 days.</text>`,

        // Step 3
        `<rect class="d-box" x="312" y="42" width="134" height="144" rx="10"/>`,
        `<text class="d-mono-accent" x="324" y="62">3 · Grant</text>`,
        `<text class="d-heading" x="324" y="84">Task grant</text>`,
        `<text class="d-sub" x="324" y="106">Routine burst:</text>`,
        `<text class="d-sub" x="324" y="122">15m to 4h, max</text>`,
        `<text class="d-sub" x="324" y="138">200 calls in</text>`,
        `<text class="d-sub" x="324" y="154">reviewed areas.</text>`,

        // Step 4
        `<rect class="d-box-accent" x="460" y="30" width="134" height="156" rx="10"/>`,
        `<text class="d-mono-accent" x="472" y="50">4 · Posture</text>`,
        `<text class="d-heading" x="472" y="72">How careful</text>`,
        `<text class="d-sub" x="472" y="94">Routine building</text>`,
        `<text class="d-sub" x="472" y="110">or trusted own</text>`,
        `<text class="d-sub" x="472" y="126">machines per</text>`,
        `<text class="d-sub" x="472" y="142">credential.</text>`,

        // Step 5
        `<rect class="d-box-primary" x="608" y="18" width="134" height="168" rx="10"/>`,
        `<text class="d-mono-accent" x="620" y="38">5 · Mandate</text>`,
        `<text class="d-heading" x="620" y="60">Safe YOLO</text>`,
        `<text class="d-sub" x="620" y="82">Machine trust:</text>`,
        `<text class="d-sub" x="620" y="98">daily caps,</text>`,
        `<text class="d-sub" x="620" y="114">active hours,</text>`,
        `<text class="d-sub" x="620" y="130">instant Pause</text>`,
        `<text class="d-sub" x="620" y="146">or Freeze.</text>`,

        // Bottom: Unbreakable Floor
        `<rect class="d-box-danger" x="16" y="202" width="726" height="68" rx="10"/>`,
        `<text class="d-mono-danger" x="379" y="224" text-anchor="middle">THE UNBREAKABLE FLOOR (HELD AT EVERY LEVEL)</text>`,
        `<text class="d-label" x="379" y="244" text-anchor="middle">Unbound hosts  ·  Policy denies  ·  Live keys (sk_live_)  ·  Protected envs (prod)</text>`,
        `<text class="d-sub" x="379" y="260" text-anchor="middle">Credential, webhook, access, sharing &amp; money ops  ·  Auto-trip at 120 non-read calls/min</text>`,
      ].join(""),
    ),

  "guard-layers": () =>
    figure(
      "guard-layers",
      "0 0 760 272",
      "Guard hooks, OS sandbox and vault boundary layers",
      "Three defence layers: pre-tool guard hooks in Claude Code, Cursor, Codex, pi, OpenCode, Gemini CLI and Windsurf stop accidental secret reads and pasted keys, an OS sandbox or remote server isolates the vault's files, and the Mehen vault itself enforces host bindings, policy holds, passkey approvals, placeholder swapping, scrubbing and the audit chain.",
      "Defence in depth: guard hooks stop accidental secret reads before tool calls, an OS sandbox or remote host isolates the vault's files, and the vault's bindings and approvals form the security boundary.",
      [
        // Outer layer: Guard Hooks
        `<rect class="d-zone-warn" x="16" y="14" width="520" height="244" rx="14"/>`,
        `<text class="d-heading" x="34" y="38">Layer 1: Guard Hooks (mehen guard)</text>`,
        `<text class="d-sub" x="34" y="56">Claude Code, Cursor, Codex, pi, OpenCode, Gemini CLI &amp; Windsurf</text>`,
        `<text class="d-sub" x="34" y="74">Offline pre-tool check blocks .env / key reads, env dumps &amp; tokens</text>`,

        // Middle layer: OS Sandbox / Remote Vault
        `<rect class="d-zone" x="36" y="88" width="480" height="154" rx="12"/>`,
        `<text class="d-heading" x="54" y="112">Layer 2: OS Sandbox or Remote Vault</text>`,
        `<text class="d-sub" x="54" y="130">Claude Code /sandbox denies vault folder, or mehen serve off-box</text>`,

        // Inner layer: Mehen Vault Boundary
        `<rect class="d-zone-accent" x="56" y="144" width="440" height="84" rx="10"/>`,
        `<text class="d-heading" x="74" y="168">Layer 3: Mehen Vault (The Security Boundary)</text>`,
        `<text class="d-label" x="74" y="188">Sealed keys  ·  Host &amp; path bindings  ·  Policy &amp; floor</text>`,
        `<text class="d-sub" x="74" y="208">Passkey approvals  ·  Placeholder swap  ·  Scrubbing  ·  Audit</text>`,

        // Right summary cards
        `<rect class="d-box" x="554" y="14" width="190" height="114" rx="12"/>`,
        `<text class="d-heading" x="568" y="38">Guard = Guardrail</text>`,
        `<text class="d-sub" x="568" y="58">Stops accidental reads</text>`,
        `<text class="d-sub" x="568" y="76">and prompt injections</text>`,
        `<text class="d-sub" x="568" y="94">fast, before the tool</text>`,
        `<text class="d-sub" x="568" y="112">runs.</text>`,

        `<rect class="d-box-accent" x="554" y="144" width="190" height="114" rx="12"/>`,
        `<text class="d-heading" x="568" y="168">Vault = Boundary</text>`,
        `<text class="d-sub" x="568" y="188">Even without hooks,</text>`,
        `<text class="d-sub" x="568" y="206">keys stay in the vault</text>`,
        `<text class="d-sub" x="568" y="224">and never go to an</text>`,
        `<text class="d-sub" x="568" y="242">unbound host.</text>`,
      ].join(""),
    ),
}

export function hasDiagram(id: string): id is DiagramId {
  return Object.prototype.hasOwnProperty.call(DIAGRAMS, id)
}

export function renderDiagram(id: string): Html | null {
  return hasDiagram(id) ? DIAGRAMS[id]() : null
}
