import { describe, expect, it } from "vitest"
import { browserRefusalWords } from "./dom.ts"
import { csvEscape } from "./pages/workspace.ts"

// The error @simplewebauthn/browser throws: an Error named after the
// browser's own refusal, with its code.
function webAuthnError(name: string, code: string): Error {
  const error = new Error("The authenticator was previously registered")
  error.name = name
  Object.assign(error, { code })
  return error
}

describe("browserRefusalWords", () => {
  it("a second passkey on a device that already holds one says so and what to do instead", () => {
    const words = browserRefusalWords(webAuthnError("InvalidStateError", "ERROR_AUTHENTICATOR_PREVIOUSLY_REGISTERED"))
    expect(words).toEqual({ title: "This device already has a passkey for your account.", say: "Add the new one on another device or a security key instead. Nothing was changed." })
    expect(browserRefusalWords(new DOMException("excluded", "InvalidStateError"))?.title).toBe("This device already has a passkey for your account.")
  })

  it("a cancelled or timed out prompt keeps its words", () => {
    for (const error of [webAuthnError("NotAllowedError", "ERROR_CEREMONY_ABORTED"), new DOMException("cancelled", "NotAllowedError"), new DOMException("aborted", "AbortError")]) {
      expect(browserRefusalWords(error)?.title).toBe("The passkey check did not finish.")
    }
  })

  it("explains SecurityError and NotSupportedError with actionable local and passkey guidance", () => {
    const sec = browserRefusalWords(new DOMException("invalid rpId", "SecurityError"))
    expect(sec?.title).toBe("This browser cannot use a passkey at this address.")
    expect(sec?.say).toContain("http://localhost")
    const unsup = browserRefusalWords(webAuthnError("NotSupportedError", "ERROR_PASSTHROUGH_SEE_CAUSE_PROPERTY"))
    expect(unsup?.title).toBe("This browser or device cannot use that kind of passkey here.")
    expect(unsup?.say).toContain("Linux or WSL")
  })

  it("anything else is not the browser's refusal", () => {
    expect(browserRefusalWords(new Error("boom"))).toBeNull()
    expect(browserRefusalWords("boom")).toBeNull()
  })
})

describe("csvEscape", () => {
  it("neutralizes spreadsheet formula prefixes before RFC-4180 quoting", () => {
    expect(csvEscape("=CMD('calc')")).toBe("'=CMD('calc')")
    expect(csvEscape("  +1+2")).toBe("'  +1+2")
    expect(csvEscape("-2+3")).toBe("'-2+3")
    expect(csvEscape("@SUM(A1:A2)")).toBe("'@SUM(A1:A2)")
    expect(csvEscape("\t=1")).toBe("'\t=1")
    expect(csvEscape("\r=1")).toBe("\"'\\r=1\"".replace("\\r", "\r"))
    expect(csvEscape('=1,"quoted"')).toBe('"\'=1,""quoted"""')
    expect(csvEscape("normal, value")).toBe('"normal, value"')
    expect(csvEscape("plain")).toBe("plain")
  })
})
