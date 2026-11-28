import { existsSync } from "node:fs"
import { readdir } from "node:fs/promises"
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path"
import { usageError } from "../errors.ts"
import { WAIT_MAX_SECONDS } from "../mcp/constants.ts"
import { info, textFile } from "./files.ts"
import type { SkillBase } from "./skills.ts"

export type AgentName = "claude-code" | "codex" | "cursor" | "pi" | "gemini" | "opencode" | "vscode" | "claude-desktop" | "antigravity" | "windsurf" | "cline" | "zed"
// One harness setup writes the `mehen` entry into. `key` is its ownership
// key in setup-state.json (the file relative to HOME, or absolute for an
// --mcp-file outside it); `base` is the directory every read and write of
// the file is contained in (HOME, or that file's own directory); `skills`
// is the folder the harness reads skills from, null when it reads none.
export type Agent = { name: AgentName | "mcp-file"; binary: string | null; dir: string | null; file: string; key: string; base: string; section: string; restart: string; skills: SkillBase | null; toml?: boolean }
export const MCP_FILE = "mcp-file"

type AgentEnv = Record<string, string | undefined>

function placed(home: string, dir: string, file: string): { dir: string; file: string; key: string; base: string } {
  const under = insideHome(home, file)
  return { dir, file, key: under ? relative(home, file) : file, base: under ? home : dirname(file) }
}

export function agents(home: string, platform = process.platform, env: AgentEnv = {}): Agent[] {
  const mac = platform === "darwin"
  const xdg = env.XDG_CONFIG_HOME && isAbsolute(env.XDG_CONFIG_HOME) ? resolve(env.XDG_CONFIG_HOME) : join(home, ".config")
  const vscodeDir = mac ? join(home, "Library/Application Support/Code/User") : join(xdg, "Code/User")
  const desktopDir = mac ? join(home, "Library/Application Support/Claude") : join(xdg, "Claude")
  const clineDir = join(vscodeDir, "globalStorage/saoudrizwan.claude-dev/settings")
  const claudeDir = env.CLAUDE_CONFIG_DIR ? resolve(env.CLAUDE_CONFIG_DIR) : join(home, ".claude")
  const claudeFile = env.CLAUDE_CONFIG_DIR ? join(claudeDir, ".claude.json") : join(home, ".claude.json")
  const codexDir = env.CODEX_HOME ? resolve(env.CODEX_HOME) : join(home, ".codex")
  const piDir = env.PI_CODING_AGENT_DIR ? resolve(env.PI_CODING_AGENT_DIR) : join(home, ".pi")
  const piFile = env.PI_CODING_AGENT_DIR ? join(piDir, "mcp.json") : join(home, ".pi/agent/mcp.json")
  const opencodeDir = join(xdg, "opencode")
  const opencodeFile = existsSync(join(opencodeDir, "opencode.jsonc")) ? join(opencodeDir, "opencode.jsonc") : join(opencodeDir, "opencode.json")
  const zedDir = join(xdg, "zed")

  return [
    { name: "claude-code", binary: "claude", ...placed(home, claudeDir, claudeFile), section: "mcpServers", skills: ".claude", restart: "Restart Claude Code." },
    { name: "codex", binary: "codex", ...placed(home, codexDir, join(codexDir, "config.toml")), section: "mcp_servers", toml: true, skills: ".agents", restart: "Restart Codex." },
    { name: "cursor", binary: "cursor", ...placed(home, join(home, ".cursor"), join(home, ".cursor/mcp.json")), section: "mcpServers", skills: ".agents", restart: "Reload the Cursor window." },
    { name: "pi", binary: "pi", ...placed(home, piDir, piFile), section: "mcpServers", skills: ".agents", restart: "Restart pi (check with `pi mcp list`)." },
    { name: "gemini", binary: "gemini", ...placed(home, join(home, ".gemini"), join(home, ".gemini/settings.json")), section: "mcpServers", skills: ".gemini", restart: "Restart Gemini CLI and trust the folder you work in; user-level servers are off in untrusted folders." },
    { name: "opencode", binary: "opencode", ...placed(home, opencodeDir, opencodeFile), section: "mcp", skills: ".agents", restart: "Restart OpenCode." },
    { name: "vscode", binary: "code", ...placed(home, vscodeDir, join(vscodeDir, "mcp.json")), section: "servers", skills: ".agents", restart: "Run Developer: Reload Window in VS Code (default user profile)." },
    { name: "claude-desktop", binary: "claude-desktop", ...placed(home, desktopDir, join(desktopDir, "claude_desktop_config.json")), section: "mcpServers", skills: null, restart: "Quit and reopen Claude Desktop." },
    { name: "antigravity", binary: "agy", ...placed(home, join(home, ".gemini/antigravity"), join(home, ".gemini/antigravity/mcp_config.json")), section: "mcpServers", skills: ".gemini/antigravity", restart: "Restart Antigravity (or refresh MCP servers)." },
    { name: "windsurf", binary: "windsurf", ...placed(home, join(home, ".codeium/windsurf"), join(home, ".codeium/windsurf/mcp_config.json")), section: "mcpServers", skills: ".codeium/windsurf", restart: "Reload Windsurf." },
    { name: "cline", binary: null, ...placed(home, clineDir, join(clineDir, "cline_mcp_settings.json")), section: "mcpServers", skills: ".cline", restart: "Reload VS Code / Cline." },
    { name: "zed", binary: "zed", ...placed(home, zedDir, join(zedDir, "settings.json")), section: "context_servers", skills: ".agents", restart: "Restart Zed." },
  ]
}

// Whether a harness is installed: its folder, its file or its binary. A
// folder holding nothing but setup's own (or a linked) skill is not one.
export async function detectAgent(agent: Agent, env: AgentEnv, home: string): Promise<boolean> {
  if (agent.dir === null) return true
  const fileExists = Boolean(await info(agent.file))
  let directoryExists = Boolean(await info(agent.dir))
  if (directoryExists && !fileExists && (agent.name === "claude-code" || agent.name === "gemini" || agent.name === "antigravity" || agent.name === "windsurf")) {
    try {
      const contents = await readdir(agent.dir)
      if (contents.length === 1 && contents[0] === "skills") {
        const skillsDir = join(agent.dir, "skills")
        const skillNames = await readdir(skillsDir)
        const linked = (await info(skillsDir))?.isSymbolicLink() || (await info(join(skillsDir, "mehen")))?.isSymbolicLink() || (await info(join(skillsDir, "mehen/SKILL.md")))?.isSymbolicLink()
        const ownSkill = linked ? null : await textFile(home, join(skillsDir, "mehen/SKILL.md"))
        if (skillNames.length === 1 && skillNames[0] === "mehen" && (linked || ownSkill?.includes("\n  mehen-version:"))) directoryExists = false
      }
    } catch {
      // Leave directoryExists as-is if the folder cannot be listed.
    }
  }
  return directoryExists || fileExists || (agent.binary !== null && Boolean(Bun.which(agent.binary, { PATH: env.PATH ?? "" })))
}

function insideHome(home: string, path: string): boolean {
  const rel = relative(home, path)
  return rel !== "" && rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel)
}

// `--mcp-file <path>`: `mcpServers.mehen` in any JSON MCP client's
// file. Under HOME it is owned like an agent file; elsewhere its own
// directory, which must exist, contains every read and write of it.
export function mcpFileAgent(home: string, path: string): Agent {
  const file = resolve(path)
  const under = insideHome(home, file)
  return { name: MCP_FILE, binary: null, dir: null, file, key: under ? relative(home, file) : file, base: under ? home : dirname(file), section: "mcpServers", skills: null, restart: `Restart the client that reads ${file}.` }
}
// A retired per-workspace registration's state key: a known agent's file,
// `#`, and a `mehen-<slug>` server, the only shape 0.2.0 wrote (design
// 15.7). Every other key is a whole file path, so a file name that merely
// contains `#` is never read as another file's server.
export function legacyServerKey(key: string, known: Agent[]): boolean {
  return known.some((agent) => agent.name !== MCP_FILE && key.startsWith(`${agent.key}#mehen-`))
}
// The --mcp-file agent a setup-state key records, or null when the key is
// a known agent's file or a retired registration of one.
export function recordedMcpFile(home: string, key: string, known: Agent[]): Agent | null {
  if (known.some((agent) => agent.key === key) || legacyServerKey(key, known)) return null
  return mcpFileAgent(home, isAbsolute(key) ? key : join(home, key))
}
// An --mcp-file outside HOME is contained in its own directory, pinned by
// identity for the whole run: it must be a real directory, not a
// link, and every read and write first checks it is still the same one,
// so a link that replaces it can never become the containment root. A file
// under HOME is contained in HOME as before (no pin).
export type PinnedBase = { path: string; dev: number; ino: number }
export async function pinMcpFileBase(agent: Agent, home: string): Promise<PinnedBase | null> {
  if (agent.name !== MCP_FILE || agent.base === home) return null
  const base = await info(agent.base)
  if (!base || base.isSymbolicLink() || !base.isDirectory()) throw usageError(`${agent.base} is not an existing real directory; --mcp-file outside HOME writes only into an existing directory, never through a symbolic link.`)
  return { path: agent.base, dev: base.dev, ino: base.ino }
}
export async function assertPinnedBase(pin: PinnedBase | null): Promise<void> {
  if (pin === null) return
  const base = await info(pin.path)
  if (!base || base.isSymbolicLink() || !base.isDirectory() || base.dev !== pin.dev || base.ino !== pin.ino) {
    throw usageError(`${pin.path} is no longer the directory setup checked (it was replaced or turned into a link), so nothing was written there. Look at it, then run mehen setup --json again.`)
  }
}

// Where an entry keeps its environment.
export function envField(agent: Agent): "env" | "environment" {
  return agent.name === "opencode" ? "environment" : "env"
}
// A harness's own tool-call limit for the entry: vault_wait's longest wait
// and a minute's margin, so the harness never stops a wait Mehen would
// still answer. Codex counts seconds (tool_timeout_sec), OpenCode and
// Gemini CLI milliseconds (timeout); the others have no per-server key.
export const TOOL_TIMEOUT_SECONDS = WAIT_MAX_SECONDS + 60
function toolTimeout(agent: Agent): Record<string, number> {
  if (agent.name === "codex") return { tool_timeout_sec: TOOL_TIMEOUT_SECONDS }
  if (agent.name === "opencode" || agent.name === "gemini") return { timeout: TOOL_TIMEOUT_SECONDS * 1000 }
  return {}
}
// The one MCP server entry an agent file gets: always `mehen mcp`,
// with the harness's tool timeout and the env setup decided (the ceiling
// and the root), or none.
export function serverEntry(agent: Agent, binary: string, env: Record<string, unknown> | null = null): Record<string, unknown> {
  const extra = { ...toolTimeout(agent), ...(env !== null && Object.keys(env).length > 0 ? { [envField(agent)]: env } : {}) }
  if (agent.name === "opencode") return { type: "local", command: [binary, "mcp"], enabled: true, ...extra }
  if (agent.name === "vscode" || agent.name === "claude-code") return { type: "stdio", command: binary, args: ["mcp"], ...extra }
  return { command: binary, args: ["mcp"], ...extra }
}
