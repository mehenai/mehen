// Canonical JSON: keys sorted, no whitespace, arrays in order, undefined
// members dropped. Used for every digest so the server, the CLI and the
// browser compute the same bytes. No dependencies, so the browser bundle
// can import it on its own.

function unwrapJson(value: unknown): unknown {
  if (value !== null && typeof value === "object" && typeof (value as { toJSON?: unknown }).toJSON === "function") {
    return (value as { toJSON(): unknown }).toJSON()
  }
  return value
}

function encodeCanonical(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value)
  if (Array.isArray(value)) {
    return `[${value
      .map((raw) => {
        const item = unwrapJson(raw)
        return item === undefined || typeof item === "function" || typeof item === "symbol" ? "null" : encodeCanonical(item)
      })
      .join(",")}]`
  }
  const entries: [string, unknown][] = []
  for (const [k, raw] of Object.entries(value as Record<string, unknown>)) {
    const v = unwrapJson(raw)
    if (v === undefined || typeof v === "function" || typeof v === "symbol") continue
    entries.push([k, v])
  }
  entries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${encodeCanonical(v)}`).join(",")}}`
}

export function canonicalJson(value: unknown): string {
  return encodeCanonical(unwrapJson(value))
}
