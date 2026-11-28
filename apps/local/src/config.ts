// Where a local vault keeps its data and the address it answers on.
//
// Loopback (the default): bound to 127.0.0.1, its origin http://localhost:<port>.
// With an origin (a home server): its origin and WebAuthn RP ID are that
// name, which must be https because a passkey needs a secure context, and
// it answers that Host only. TLS is whatever sits in front of it (Tailscale
// serve, Caddy), so it still binds loopback unless told otherwise.

import { isIP } from "node:net"
import { homedir } from "node:os"
import { join, resolve } from "node:path"
import { parseIpv6Groups } from "./ssrf.ts"

export const DEFAULT_PORT = 7787
const LOOPBACK_BINDS = new Set(["127.0.0.1", "::1", "localhost"])

export type LocalConfig = {
  dataDir: string
  port: number
  hostname: string
  origin: string | null
  trustedProxies?: string[]
  kekFile?: string
}

export type Address = {
  origin: string
  rpId: string
  hosts: Set<string>
  loopback: boolean
}

export class LocalConfigError extends Error {
  override readonly name = "LocalConfigError"
}

export function defaultDataDir(env: Record<string, string | undefined> = process.env, platform: NodeJS.Platform = process.platform): string {
  const home = env.HOME ?? homedir()
  if (platform === "darwin") return join(home, "Library", "Application Support", "Mehen", "vault")
  if (platform === "win32") return join(env.LOCALAPPDATA ?? join(home, "AppData", "Local"), "Mehen", "vault")
  return join(env.XDG_DATA_HOME || join(home, ".local", "share"), "mehen", "vault")
}

export function parsePort(raw: string | undefined, fallback = DEFAULT_PORT): number {
  if (raw === undefined || raw === "") return fallback
  const port = Number(raw)
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new LocalConfigError(`The port ${JSON.stringify(raw)} is not a port number (0 to 65535).`)
  return port
}

export function canonicalLocalOrigin(raw: string): string {
  let url: URL
  try {
    url = new URL(raw)
  } catch {
    throw new LocalConfigError(`The origin ${JSON.stringify(raw)} is not a URL. Give the address people open, such as https://mehen.example.ts.net.`)
  }
  if (url.pathname !== "/" || url.search || url.hash || url.username || url.password) throw new LocalConfigError(`The origin ${raw} must be a bare origin, with no path, query or user name.`)
  if (url.protocol !== "https:") throw new LocalConfigError(`The origin ${raw} must use https: a passkey works only in a secure context, and plain http is safe on this machine's loopback only, which needs no origin at all.`)
  return url.origin
}

type ParsedIp = { bits: bigint; version: 4 | 6; mappedV4: boolean; canonical: string }

function formatIpv4(bits: bigint): string {
  return `${Number((bits >> 24n) & 0xffn)}.${Number((bits >> 16n) & 0xffn)}.${Number((bits >> 8n) & 0xffn)}.${Number(bits & 0xffn)}`
}

function formatIpv6(groups: readonly number[]): string {
  // RFC 5952 canonical compressed lowercase hex (longest run of >=2 zeros).
  let bestStart = -1
  let bestLen = 0
  let curStart = -1
  let curLen = 0
  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curStart === -1) curStart = i
      curLen++
      if (curLen > bestLen) {
        bestStart = curStart
        bestLen = curLen
      }
    } else {
      curStart = -1
      curLen = 0
    }
  }
  const hex = groups.map((g) => g.toString(16))
  if (bestLen < 2) return hex.join(":")
  const left = hex.slice(0, bestStart).join(":")
  const right = hex.slice(bestStart + bestLen).join(":")
  return `${left}::${right}`
}

// Parses strict IPv4 or IPv6 literals without allowing brackets or zone IDs
// on IPv4. Normalizes IPv4-mapped IPv6 (::ffff:a.b.c.d) to canonical IPv4
// while marking mappedV4=true so IPv6 /96../128 CIDRs like ::ffff:127.0.0.0/104
// convert accurately to IPv4 prefixes.
function parseIpStrict(raw: string): ParsedIp | null {
  const trimmed = raw.trim().toLowerCase()
  if (!trimmed) return null
  if (!trimmed.includes(":")) {
    // Reject brackets, zone IDs, or non-strict IPv4 literals.
    if (isIP(trimmed) !== 4) return null
    const parts = trimmed.split(".").map(Number)
    if (parts.length !== 4) return null
    const bits = (BigInt(parts[0]!) << 24n) | (BigInt(parts[1]!) << 16n) | (BigInt(parts[2]!) << 8n) | BigInt(parts[3]!)
    return { bits, version: 4, mappedV4: false, canonical: formatIpv4(bits) }
  }
  let clean = trimmed
  if (clean.startsWith("[") && clean.endsWith("]")) clean = clean.slice(1, -1)
  const zone = clean.indexOf("%")
  if (zone !== -1) clean = clean.slice(0, zone)
  if (isIP(clean) !== 6) return null
  const groups = parseIpv6Groups(clean)
  if (!groups) return null
  if (groups[0] === 0 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0 && groups[4] === 0 && groups[5] === 0xffff) {
    const bits = (BigInt(groups[6]!) << 16n) | BigInt(groups[7]!)
    return { bits, version: 4, mappedV4: true, canonical: formatIpv4(bits) }
  }
  let bits = 0n
  for (const g of groups) bits = (bits << 16n) | BigInt(g)
  return { bits, version: 6, mappedV4: false, canonical: formatIpv6(groups) }
}

type CidrMatcher = { version: 4 | 6; network: bigint; shift: bigint }

function parseCidr(spec: string): CidrMatcher | null {
  const slash = spec.indexOf("/")
  const ipPart = slash === -1 ? spec : spec.slice(0, slash)
  const parsed = parseIpStrict(ipPart)
  if (!parsed) return null
  const isV6Text = parsed.version === 6 || parsed.mappedV4
  const inputWidth = isV6Text ? 128 : 32
  let prefix = inputWidth
  if (slash !== -1) {
    const rawPrefix = spec.slice(slash + 1)
    if (!/^\d{1,3}$/.test(rawPrefix)) return null
    prefix = Number(rawPrefix)
    if (!Number.isInteger(prefix) || prefix < 0 || prefix > inputWidth) return null
  }
  if (parsed.mappedV4) {
    // e.g. ::ffff:127.0.0.0/104 -> IPv4 127.0.0.0/8.
    if (prefix < 96) {
      // Prefix spans broader than ::ffff:0:0/96: represent as 128-bit IPv6 CIDR.
      const v6Bits = (0xffffn << 32n) | parsed.bits
      const shift = BigInt(128 - prefix)
      return { version: 6, network: shift === 128n ? 0n : v6Bits >> shift, shift }
    }
    const v4Prefix = prefix - 96
    const shift = BigInt(32 - v4Prefix)
    return { version: 4, network: shift === 32n ? 0n : parsed.bits >> shift, shift }
  }
  const width = parsed.version === 4 ? 32 : 128
  const shift = BigInt(width - prefix)
  const network = shift === BigInt(width) ? 0n : parsed.bits >> shift
  return { version: parsed.version, network, shift }
}

function matchesCidr(ip: ParsedIp, matcher: CidrMatcher): boolean {
  if (ip.version !== matcher.version) return false
  const width = BigInt(ip.version === 4 ? 32 : 128)
  if (matcher.shift === width) return true
  return (ip.bits >> matcher.shift) === matcher.network
}

const LOOPBACK_MATCHERS = [parseCidr("127.0.0.0/8")!, parseCidr("::1/128")!]

export function parseTrustedProxies(raw: string | string[] | undefined): string[] {
  if (raw === undefined) return []
  const list = (Array.isArray(raw) ? raw : raw.split(",")).map((entry) => entry.trim()).filter(Boolean)
  const out: string[] = []
  for (const entry of list) {
    const lower = entry.toLowerCase()
    if (lower === "loopback") {
      out.push("loopback")
      continue
    }
    if (!parseCidr(lower)) {
      throw new LocalConfigError(`Invalid trusted proxy ${JSON.stringify(entry)}: expected "loopback", an IP address, or a CIDR (such as 127.0.0.1/32 or 10.0.0.0/8).`)
    }
    out.push(lower)
  }
  return out
}

function isTrustedProxyParsed(parsed: ParsedIp, trustedProxies: readonly string[]): boolean {
  for (const spec of trustedProxies) {
    if (spec === "loopback") {
      if (LOOPBACK_MATCHERS.some((m) => matchesCidr(parsed, m))) return true
      continue
    }
    const matcher = parseCidr(spec)
    if (matcher && matchesCidr(parsed, matcher)) return true
  }
  return false
}

// Extracts and canonicalizes the client IP from X-Forwarded-For (rightmost
// untrusted hop) ONLY when the direct TCP peer matches one of trustedProxies;
// otherwise returns the normalized peerIp.
export function resolveClientIp(peerIp: string, xffHeader: string | null, trustedProxies: readonly string[]): string {
  const parsedPeer = parseIpStrict(peerIp)
  const normalizedPeer = parsedPeer ? parsedPeer.canonical : peerIp
  if (trustedProxies.length === 0 || !xffHeader || !parsedPeer || !isTrustedProxyParsed(parsedPeer, trustedProxies)) {
    return normalizedPeer
  }
  const hops = xffHeader.split(",").map((part) => part.trim()).filter(Boolean)
  for (let i = hops.length - 1; i >= 0; i--) {
    const parsedHop = parseIpStrict(hops[i]!)
    if (!parsedHop) return normalizedPeer
    if (!isTrustedProxyParsed(parsedHop, trustedProxies)) return parsedHop.canonical
  }
  return normalizedPeer
}

// The address the vault answers on, once the port is known.
export function addressFor(config: LocalConfig, port: number): Address {
  if (config.origin === null) {
    if (!LOOPBACK_BINDS.has(config.hostname)) throw new LocalConfigError(`Binding ${config.hostname} needs --origin https://<name>: without one, the vault answers on this machine's loopback only.`)
    // URL drops a default port (80) from host, as browsers do in Host.
    const origin = new URL(`http://localhost:${port}`)
    const hosts = new Set([origin.host.toLowerCase(), new URL(`http://127.0.0.1:${port}`).host.toLowerCase()])
    if (config.hostname === "::1") hosts.add(new URL(`http://[::1]:${port}`).host.toLowerCase())
    return { origin: origin.origin, rpId: "localhost", hosts, loopback: true }
  }
  const url = new URL(config.origin)
  return { origin: url.origin, rpId: url.hostname, hosts: new Set([url.host.toLowerCase()]), loopback: false }
}

export function resolveConfig(
  input: { dataDir?: string | undefined; port?: string | number | undefined; hostname?: string | undefined; origin?: string | undefined; trustedProxies?: string | string[] | undefined; kekFile?: string | undefined },
  env: Record<string, string | undefined> = process.env,
): LocalConfig {
  const origin = input.origin ?? env.MEHEN_SERVE_ORIGIN
  const trustedProxies = parseTrustedProxies(input.trustedProxies ?? env.MEHEN_SERVE_TRUSTED_PROXIES)
  const rawKekFile = (input.kekFile ?? env.MEHEN_SERVE_KEK_FILE ?? "").trim()
  return {
    dataDir: resolve(input.dataDir ?? env.MEHEN_SERVE_DATA ?? defaultDataDir(env)),
    port: typeof input.port === "number" ? input.port : parsePort(input.port ?? env.MEHEN_SERVE_PORT),
    hostname: input.hostname ?? env.MEHEN_SERVE_HOST ?? "127.0.0.1",
    origin: origin ? canonicalLocalOrigin(origin) : null,
    ...(trustedProxies.length > 0 ? { trustedProxies } : {}),
    ...(rawKekFile ? { kekFile: resolve(rawKekFile) } : {}),
  }
}
