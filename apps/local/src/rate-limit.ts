// The Workers rate limiting binding on one machine: a fixed window per key,
// with the limits the hosted vault declares in wrangler.jsonc and a bounded
// LRU map so high-cardinality keys cannot exhaust memory.

export const DEFAULT_MAX_RATE_LIMIT_ENTRIES = 10_000

export class LocalRateLimit {
  private readonly windows = new Map<string, { start: number; count: number }>()
  private readonly limitPerPeriod: number
  private readonly periodMs: number
  private readonly now: () => number
  private readonly maxEntries: number

  constructor(limit: number, periodSeconds: number, now: () => number = Date.now, maxEntries = DEFAULT_MAX_RATE_LIMIT_ENTRIES) {
    this.limitPerPeriod = limit
    this.periodMs = periodSeconds * 1000
    this.now = now
    this.maxEntries = maxEntries
  }

  get size(): number {
    return this.windows.size
  }

  async limit({ key }: { key: string }): Promise<{ success: boolean }> {
    const now = this.now()
    const window = this.windows.get(key)
    if (!window || now - window.start >= this.periodMs) {
      if (window) this.windows.delete(key)
      if (this.windows.size >= this.maxEntries) this.sweep(now)
      while (this.windows.size >= this.maxEntries) {
        const oldest = this.windows.keys().next().value
        if (oldest === undefined) break
        this.windows.delete(oldest)
      }
      this.windows.set(key, { start: now, count: 1 })
      return { success: true }
    }
    // Refresh recency for LRU ordering.
    this.windows.delete(key)
    window.count++
    this.windows.set(key, window)
    return { success: window.count <= this.limitPerPeriod }
  }

  private sweep(now: number): void {
    for (const [key, window] of this.windows) if (now - window.start >= this.periodMs) this.windows.delete(key)
  }
}

// The hosted limits (apps/vault/wrangler.jsonc ratelimits).
export function localRateLimits() {
  return {
    RATE_LIMITER: new LocalRateLimit(120, 60),
    AUTH_RATE_LIMITER: new LocalRateLimit(20, 60),
    PLATFORM_IP_RATE_LIMITER: new LocalRateLimit(6000, 60),
    DEVICE_IP_RATE_LIMITER: new LocalRateLimit(6000, 60),
    DEVICE_RATE_LIMITER: new LocalRateLimit(600, 60),
  }
}
