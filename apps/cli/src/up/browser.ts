// Opens a link in the person's browser. MEHEN_BROWSER names a program that
// takes the link as its only argument (a headless box, a test); otherwise
// the platform's own opener (preferring the Windows host browser on WSL so
// Windows Hello passkeys work). Never through a shell, so a link cannot run
// anything, and launched detached so an inherited browser FD never blocks.

import { spawn } from "node:child_process"
import { existsSync } from "node:fs"
import { isAbsolute } from "node:path"

export type WhichFn = (bin: string) => string | null

function defaultWhich(env: Record<string, string | undefined>): WhichFn {
  return (bin: string) => {
    if (isAbsolute(bin)) return existsSync(bin) ? bin : null
    return Bun.which(bin, { PATH: env.PATH ?? process.env.PATH ?? "" })
  }
}

export function isWsl(env: Record<string, string | undefined>, platform: NodeJS.Platform = process.platform): boolean {
  return platform === "linux" && Boolean(env.WSL_DISTRO_NAME || env.WSL_INTEROP)
}

export function openerFor(
  env: Record<string, string | undefined>,
  platform: NodeJS.Platform = process.platform,
  which: WhichFn = defaultWhich(env),
): string[] | null {
  if (env.MEHEN_BROWSER === "none") return null
  if (env.MEHEN_BROWSER) return [env.MEHEN_BROWSER]
  if (env.SSH_CONNECTION || env.SSH_CLIENT) return null
  if (platform === "darwin") return ["open"]
  if (platform === "win32") return ["rundll32", "url.dll,FileProtocolHandler"]
  if (isWsl(env, platform)) {
    if (which("wslview")) return ["wslview"]
    if (which("explorer.exe")) return ["explorer.exe"]
    if (which("/mnt/c/Windows/explorer.exe")) return ["/mnt/c/Windows/explorer.exe"]
    if (which("cmd.exe")) return ["cmd.exe", "/c", "start", ""]
  }
  if (env.DISPLAY || env.WAYLAND_DISPLAY) return ["xdg-open"]
  return null
}

export function openUrl(
  url: string,
  env: Record<string, string | undefined>,
  platform: NodeJS.Platform = process.platform,
  which: WhichFn = defaultWhich(env),
): boolean {
  const parsed = new URL(url)
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false
  const opener = openerFor(env, platform, which)
  if (!opener) return false
  const binary = opener[0] as string
  const resolved = which(binary)
  if (!resolved) return false
  try {
    const child = spawn(resolved, [...opener.slice(1), parsed.href], { detached: true, stdio: "ignore" })
    child.on("error", () => {})
    child.unref()
    return true
  } catch {
    return false
  }
}

// The tunnel that brings a vault on this machine's loopback to the person's
// own browser, for a session they reach this machine through over SSH:
// the passkey page must be opened at the same address, so the same port.
// Null outside SSH, or for a vault not on the loopback.
export function sshTunnel(origin: string, env: Record<string, string | undefined>, host: string): string | null {
  if (!env.SSH_CONNECTION && !env.SSH_CLIENT) return null
  const url = new URL(origin)
  if (url.hostname !== "localhost" && url.hostname !== "127.0.0.1") return null
  const port = url.port || (url.protocol === "https:" ? "443" : "80")
  return `ssh -L ${port}:localhost:${port} ${host}`
}

// The line that says how to reach the page through the tunnel.
export function tunnelLine(tunnel: string): string {
  return `This is an SSH session, so no browser opened here. On your own computer, run \`${tunnel}\` (this machine's name as you reach it), then open the link there.`
}
