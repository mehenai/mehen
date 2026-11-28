// SSRF-hardened upstream fetch for the local vault.
//
// In Cloudflare Workers, outbound fetch cannot reach loopback, RFC1918, cloud
// metadata, or private networks. On a local machine or VPS running Bun, raw
// fetch can reach all of them. This module resolves A/AAAA records upfront,
// rejects every private/reserved destination, pins the validated IP on the
// outbound TCP/TLS connection (defeating DNS-rebinding TOCTOU while preserving
// TLS SNI for domain names and the Host header), refuses redirects, tears down
// upstream sockets on cancel/abort, and enforces a timeout.

import { lookup as dnsLookup } from "node:dns/promises"
import * as http from "node:http"
import * as https from "node:https"
import { isIP } from "node:net"
import { PassThrough, type Readable, type Transform } from "node:stream"
import { createBrotliDecompress, createGunzip, createInflate } from "node:zlib"

export const DEFAULT_UPSTREAM_TIMEOUT_MS = 120_000
export const DEFAULT_IDLE_BODY_TIMEOUT_MS = 120_000

export class SsrfBlockedError extends TypeError {
  override readonly name = "SsrfBlockedError"
}

export type LookupResult = { address: string; family: 4 | 6 }
export type DnsLookup = (hostname: string) => Promise<LookupResult[]>
export type PinnedTransport = (request: Request, url: URL, target: LookupResult, timeoutMs: number, idleBodyTimeoutMs?: number) => Promise<Response>

export type SsrfFetchOptions = {
  lookup?: DnsLookup
  transport?: PinnedTransport
  timeoutMs?: number
  idleBodyTimeoutMs?: number
  allowPrivate?: boolean
}

function parseIpv4Octets(raw: string): [number, number, number, number] | null {
  const parts = raw.split(".")
  if (parts.length !== 4) return null
  const out: number[] = []
  for (const part of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return null
    const n = Number(part)
    if (n < 0 || n > 255) return null
    out.push(n)
  }
  return out as [number, number, number, number]
}

function isPrivateIpv4Octets(a: number, b: number, c: number): boolean {
  if (a === 0) return true // 0.0.0.0/8 unspecified
  if (a === 10) return true // 10.0.0.0/8 RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true // 100.64.0.0/10 CGNAT / Tailscale
  if (a === 127) return true // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true // 169.254.0.0/16 link-local / IMDS
  if (a === 172 && b >= 16 && b <= 31) return true // 172.16.0.0/12 RFC1918
  if (a === 192 && b === 0 && c === 0) return true // 192.0.0.0/24 IETF protocol
  if (a === 192 && b === 0 && c === 2) return true // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return true // 192.88.99.0/24 6to4 relay anycast
  if (a === 192 && b === 168) return true // 192.168.0.0/16 RFC1918
  if (a === 198 && (b === 18 || b === 19)) return true // 198.18.0.0/15 benchmark
  if (a === 198 && b === 51 && c === 100) return true // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true // 203.0.113.0/24 TEST-NET-3
  if (a >= 224) return true // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved/broadcast
  return false
}

export function parseIpv6Groups(raw: string): number[] | null {
  let text = raw.trim().toLowerCase()
  if (text.startsWith("[") && text.endsWith("]")) text = text.slice(1, -1)
  const zone = text.indexOf("%")
  if (zone !== -1) text = text.slice(0, zone)
  if (!text) return null
  // Handle embedded dotted IPv4 tail (e.g. ::ffff:127.0.0.1).
  const lastColon = text.lastIndexOf(":")
  if (lastColon !== -1 && text.slice(lastColon + 1).includes(".")) {
    const octets = parseIpv4Octets(text.slice(lastColon + 1))
    if (!octets) return null
    const hi = ((octets[0] << 8) | octets[1]).toString(16)
    const lo = ((octets[2] << 8) | octets[3]).toString(16)
    text = `${text.slice(0, lastColon + 1)}${hi}:${lo}`
  }
  const halves = text.split("::")
  if (halves.length > 2) return null
  const left = halves[0] ? halves[0].split(":") : []
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : []
  const parsePart = (part: string): number | null => (/^[0-9a-f]{1,4}$/.test(part) ? Number.parseInt(part, 16) : null)
  const leftNums = left.map(parsePart)
  const rightNums = right.map(parsePart)
  if (leftNums.some((n) => n === null) || rightNums.some((n) => n === null)) return null
  if (halves.length === 1) {
    if (leftNums.length !== 8) return null
    return leftNums as number[]
  }
  const missing = 8 - (leftNums.length + rightNums.length)
  if (missing < 1) return null
  return [...(leftNums as number[]), ...new Array<number>(missing).fill(0), ...(rightNums as number[])]
}

// Returns true for any loopback, RFC1918, link-local, IMDS, CGNAT, ULA,
// multicast, unspecified, Teredo, ORCHID, benchmarking, NAT64, IPv4-mapped
// IPv6, or unparseable IP address.
export function isPrivateIp(raw: string): boolean {
  let clean = raw.trim()
  if (clean.startsWith("[") && clean.endsWith("]")) clean = clean.slice(1, -1)
  const zone = clean.indexOf("%")
  if (zone !== -1) clean = clean.slice(0, zone)
  const v4 = parseIpv4Octets(clean)
  if (v4) return isPrivateIpv4Octets(v4[0], v4[1], v4[2])
  const g = parseIpv6Groups(clean)
  if (!g) return true // Fail closed on unparseable IP literals.
  const [g0, g1, g2, g3, g4, g5, g6, g7] = g as [number, number, number, number, number, number, number, number]
  // ::/128 unspecified, ::1/128 loopback, ::/96 IPv4-compatible
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) return true
  // ::ffff:0:0/96 IPv4-mapped IPv6 (blocked unconditionally)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) return true
  // ::ffff:0:0:0/96 IPv4-translated
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0xffff && g5 === 0) return true
  // 64:ff9b::/96 and 64:ff9b:1::/48 NAT64
  if (g0 === 0x0064 && g1 === 0xff9b && ((g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) || g2 === 1)) return true
  // 100::/64 discard prefix
  if (g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0) return true
  // 2001:0000::/32 Teredo
  if (g0 === 0x2001 && g1 === 0x0000) return true
  // 2001:2::/48 benchmarking
  if (g0 === 0x2001 && g1 === 0x0002 && g2 === 0x0000) return true
  // 2001:10::/28 ORCHID and 2001:20::/28 ORCHIDv2
  if (g0 === 0x2001 && ((g1 & 0xfff0) === 0x0010 || (g1 & 0xfff0) === 0x0020)) return true
  // 2001:db8::/32 documentation
  if (g0 === 0x2001 && g1 === 0x0db8) return true
  // 2002::/16 6to4 (check embedded IPv4)
  if (g0 === 0x2002 && isPrivateIpv4Octets(g1 >> 8, g1 & 0xff, g2 >> 8)) return true
  // fc00::/7 ULA
  if ((g0 & 0xfe00) === 0xfc00) return true
  // fe80::/10 link-local and fec0::/10 site-local
  if ((g0 & 0xffc0) === 0xfe80 || (g0 & 0xffc0) === 0xfec0) return true
  // ff00::/8 multicast
  if ((g0 & 0xff00) === 0xff00) return true
  void g6
  void g7
  return false
}

async function defaultLookup(hostname: string): Promise<LookupResult[]> {
  const results = await dnsLookup(hostname, { all: true, verbatim: true })
  return results.map((entry) => ({ address: entry.address, family: entry.family === 6 ? 6 : 4 }))
}

function unbracket(hostname: string): string {
  return hostname.startsWith("[") && hostname.endsWith("]") ? hostname.slice(1, -1) : hostname
}

// Wraps a Node Readable into a Web ReadableStream that always tears down the
// upstream HTTP response and request socket when closed, errored, or cancelled.
function streamWithTeardown(
  stream: Readable,
  teardown: (reason?: unknown) => void,
  onDone: () => void,
): { body: ReadableStream<Uint8Array>; fail: (err: unknown) => void } {
  let finished = false
  let ctrl: ReadableStreamDefaultController<Uint8Array> | null = null
  const finish = () => {
    if (finished) return
    finished = true
    onDone()
  }
  const fail = (err: unknown) => {
    if (finished) return
    finish()
    try {
      ctrl?.error(err)
    } catch {
      // Stream already closed or errored.
    }
  }
  const body = new ReadableStream<Uint8Array>({
    start(controller) {
      ctrl = controller
      stream.on("data", (chunk: Buffer | Uint8Array | string) => {
        if (finished) return
        const bytes = typeof chunk === "string"
          ? new TextEncoder().encode(chunk)
          : new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength)
        controller.enqueue(bytes)
        if ((controller.desiredSize ?? 1) <= 0) stream.pause()
      })
      stream.once("end", () => {
        if (finished) return
        finish()
        controller.close()
      })
      stream.on("error", (err) => {
        fail(err)
        teardown(err)
      })
      stream.once("close", () => {
        if (finished) return
        finish()
        teardown()
        try {
          controller.close()
        } catch {
          // Stream already closed or errored.
        }
      })
    },
    pull() {
      if (!finished) stream.resume()
    },
    cancel(reason) {
      finish()
      teardown(reason)
    },
  })
  return { body, fail }
}

// Lazily creates the zlib/brotli decompressor on the first non-empty chunk so
// empty chunked responses carrying Content-Encoding: gzip/x-gzip/deflate/br
// finish cleanly as an empty stream instead of throwing Z_BUF_ERROR.
function lazyDecompress(source: Readable, make: () => Transform): Readable {
  const out = new PassThrough()
  let decompressor: Transform | null = null
  const onError = (err: Error) => {
    if (decompressor && !decompressor.destroyed) decompressor.destroy(err)
    if (!out.destroyed) out.destroy(err)
  }
  source.on("error", onError)
  source.on("data", (chunk: Buffer | Uint8Array | string) => {
    const bytes = typeof chunk === "string" ? Buffer.from(chunk) : chunk
    if (bytes.byteLength === 0) return
    if (decompressor === null) {
      decompressor = make()
      decompressor.on("error", (err) => {
        if (!out.destroyed) out.destroy(err)
      })
      decompressor.pipe(out)
    }
    if (!decompressor.write(bytes)) {
      source.pause()
      decompressor.once("drain", () => {
        if (!source.destroyed) source.resume()
      })
    }
  })
  source.once("end", () => {
    if (decompressor) decompressor.end()
    else out.end()
  })
  out.once("close", () => {
    if (decompressor && !decompressor.destroyed) decompressor.destroy()
    if (!source.destroyed) source.destroy()
  })
  return out
}

export async function pinnedHttpTransport(
  request: Request,
  url: URL,
  target: LookupResult,
  timeoutMs: number,
  idleBodyTimeoutMs = DEFAULT_IDLE_BODY_TIMEOUT_MS,
): Promise<Response> {
  const isHttps = url.protocol === "https:"
  const hostname = unbracket(url.hostname)
  const port = url.port ? Number(url.port) : isHttps ? 443 : 80
  const headers: Record<string, string | string[]> = {}
  request.headers.forEach((value, key) => {
    const lower = key.toLowerCase()
    const existing = headers[lower]
    if (existing === undefined) headers[lower] = value
    else if (Array.isArray(existing)) existing.push(value)
    else headers[lower] = [existing, value]
  })
  if (headers.host === undefined) headers.host = url.host
  const bodyBytes = request.body !== null ? new Uint8Array(await request.arrayBuffer()) : null
  if (bodyBytes && bodyBytes.byteLength > 0 && headers["content-length"] === undefined) {
    headers["content-length"] = String(bodyBytes.byteLength)
  }
  const headerTimeout = AbortSignal.timeout(timeoutMs)
  const callerSignal = request.signal ?? null

  return new Promise<Response>((resolve, reject) => {
    if (callerSignal?.aborted) {
      reject(callerSignal.reason ?? new Error("upstream request aborted"))
      return
    }
    if (headerTimeout.aborted) {
      reject(headerTimeout.reason ?? new Error("upstream request timed out"))
      return
    }
    const pinnedLookup: http.RequestOptions["lookup"] = (_host, options, callback) => {
      if (typeof options === "function") {
        ;(options as unknown as (err: null, address: string, family: number) => void)(null, target.address, target.family)
        return
      }
      if (options && typeof options === "object" && "all" in options && options.all) {
        ;(callback as unknown as (err: null, addresses: LookupResult[]) => void)(null, [target])
        return
      }
      ;(callback as unknown as (err: null, address: string, family: number) => void)(null, target.address, target.family)
    }

    // RFC 6066 forbids IP literals in TLS SNI; only pass servername for hostnames.
    const common: https.RequestOptions = {
      protocol: url.protocol,
      hostname,
      port,
      method: request.method,
      path: `${url.pathname}${url.search}`,
      headers,
      lookup: pinnedLookup,
      ...(isHttps && isIP(hostname) === 0 ? { servername: hostname } : {}),
    }

    let headersSettled = false
    let activeStream: Readable | null = null
    let activeRes: http.IncomingMessage | null = null
    let failStream: ((err: unknown) => void) | null = null
    let idleTimer: ReturnType<typeof setTimeout> | null = null

    const clearIdleTimer = () => {
      if (idleTimer !== null) {
        clearTimeout(idleTimer)
        idleTimer = null
      }
    }
    const destroyAll = (reason?: unknown) => {
      clearIdleTimer()
      const err = reason instanceof Error ? reason : reason !== undefined ? new Error(String(reason)) : undefined
      if (err !== undefined) failStream?.(err)
      if (activeStream && !activeStream.destroyed) activeStream.destroy(err)
      if (activeRes && !activeRes.destroyed) activeRes.destroy(err)
      if (!req.destroyed) req.destroy(err)
    }
    const armIdleTimer = () => {
      clearIdleTimer()
      if (idleBodyTimeoutMs <= 0 || !Number.isFinite(idleBodyTimeoutMs)) return
      idleTimer = setTimeout(() => destroyAll(new Error("upstream body idle timeout")), idleBodyTimeoutMs)
    }
    const onHeaderTimeout = () => destroyAll(headerTimeout.reason ?? new Error("upstream request timed out"))
    const onCallerAbort = () => destroyAll(callerSignal?.reason ?? new Error("upstream request aborted"))
    const detachCaller = () => {
      clearIdleTimer()
      callerSignal?.removeEventListener("abort", onCallerAbort)
    }
    const finishHeaders = (err?: unknown, res?: Response) => {
      if (headersSettled) return
      headersSettled = true
      headerTimeout.removeEventListener("abort", onHeaderTimeout)
      if (err !== undefined) {
        detachCaller()
        reject(err)
      } else {
        resolve(res as Response)
      }
    }

    const req = (isHttps ? https : http).request(common, (res) => {
      activeRes = res
      const status = res.statusCode ?? 502
      const responseHeaders = new Headers()
      for (const [k, v] of Object.entries(res.headers)) {
        if (v === undefined) continue
        if (Array.isArray(v)) for (const item of v) responseHeaders.append(k, item)
        else responseHeaders.set(k, v)
      }
      const declaredLength = responseHeaders.get("content-length")?.trim() ?? ""
      if (request.method === "HEAD" || status === 204 || status === 205 || status === 304) {
        res.resume()
        detachCaller()
        finishHeaders(undefined, new Response(null, { status, headers: responseHeaders }))
        return
      }
      // Decode gzip, x-gzip, deflate and br locally and strip content-encoding
      // + content-length so forwardRelay's StreamRedactor always receives
      // plaintext bytes without double-decompression. Decompressors are created
      // lazily on first non-empty chunk so empty bodies (both content-length: 0
      // and 0-byte chunked) never fail with Z_BUF_ERROR.
      const coding = responseHeaders.get("content-encoding")?.trim().toLowerCase() ?? ""
      let stream: Readable = res
      if (coding === "gzip" || coding === "x-gzip" || coding === "deflate" || coding === "br") {
        if (declaredLength !== "0") {
          if (coding === "gzip" || coding === "x-gzip") stream = lazyDecompress(res, () => createGunzip())
          else if (coding === "deflate") stream = lazyDecompress(res, () => createInflate())
          else if (coding === "br") stream = lazyDecompress(res, () => createBrotliDecompress())
        }
        responseHeaders.delete("content-encoding")
        responseHeaders.delete("content-length")
      }
      activeStream = stream
      armIdleTimer()
      res.on("data", armIdleTimer)
      res.once("end", clearIdleTimer)
      res.once("close", clearIdleTimer)
      res.once("aborted", () => destroyAll(new Error("upstream response aborted")))
      const wrapped = streamWithTeardown(stream, destroyAll, detachCaller)
      failStream = wrapped.fail
      finishHeaders(undefined, new Response(wrapped.body, { status, headers: responseHeaders }))
    })

    req.on("error", (err) => finishHeaders(err))
    headerTimeout.addEventListener("abort", onHeaderTimeout, { once: true })
    callerSignal?.addEventListener("abort", onCallerAbort, { once: true })
    if (bodyBytes && bodyBytes.byteLength > 0) req.write(bodyBytes)
    req.end()
  })
}

export function createSsrfSafeFetch(options: SsrfFetchOptions = {}): (request: Request) => Promise<Response> {
  const resolveDns = options.lookup ?? defaultLookup
  const send = options.transport ?? pinnedHttpTransport
  const timeoutMs = options.timeoutMs ?? DEFAULT_UPSTREAM_TIMEOUT_MS
  const idleBodyTimeoutMs = options.idleBodyTimeoutMs ?? DEFAULT_IDLE_BODY_TIMEOUT_MS
  const allowPrivate = options.allowPrivate === true

  return async (request: Request): Promise<Response> => {
    let url: URL
    try {
      url = new URL(request.url)
    } catch {
      throw new SsrfBlockedError("Invalid upstream URL.")
    }
    if (url.protocol !== "https:" && url.protocol !== "http:") {
      throw new SsrfBlockedError(`Blocked unsupported upstream protocol: ${url.protocol}`)
    }
    const host = unbracket(url.hostname).toLowerCase().replace(/\.+$/, "")
    if (!allowPrivate && (!host || host === "localhost" || host.endsWith(".localhost"))) {
      throw new SsrfBlockedError(`Blocked loopback upstream host: ${host || "(empty)"}`)
    }
    const ipVersion = isIP(host)
    let target: LookupResult
    if (ipVersion !== 0) {
      if (!allowPrivate && isPrivateIp(host)) throw new SsrfBlockedError(`Blocked private IP upstream host: ${host}`)
      target = { address: host, family: ipVersion === 6 ? 6 : 4 }
    } else {
      const records = await resolveDns(host)
      if (records.length === 0) throw new SsrfBlockedError(`Upstream host did not resolve: ${host}`)
      if (!allowPrivate) {
        for (const record of records) {
          if (isPrivateIp(record.address)) {
            throw new SsrfBlockedError(`Blocked upstream host ${host} resolving to private address ${record.address}`)
          }
        }
      }
      target = records[0]!
    }
    return send(request, url, target, timeoutMs, idleBodyTimeoutMs)
  }
}
