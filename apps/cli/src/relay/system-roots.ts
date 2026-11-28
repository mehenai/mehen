// The system trust roots, for the bundle handed to clients through
// SSL_CERT_FILE and friends: those variables replace a client's roots rather
// than extend them, so the bundle must hold the system roots plus the run CA.
// Read only: nothing here touches a keychain or trust store.

import { existsSync, readFileSync } from "node:fs"
import tls from "node:tls"

// Well-known OpenSSL-format bundles, first match wins.
const BUNDLE_FILES = [
  "/etc/ssl/certs/ca-certificates.crt", // Debian, Ubuntu, Arch, Alpine
  "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", // Fedora, RHEL
  "/etc/pki/tls/certs/ca-bundle.crt", // older RHEL
  "/etc/ssl/ca-bundle.pem", // openSUSE
  "/etc/ssl/cert.pem", // macOS, BSDs
]

// Inherited CA bundle variables to merge into the run bundle so corporate or
// local development CAs (e.g. mkcert) are never clobbered.
export const INHERITED_CA_ENV_VARS = [
  "NODE_EXTRA_CA_CERTS",
  "SSL_CERT_FILE",
  "REQUESTS_CA_BUNDLE",
  "CURL_CA_BUNDLE",
  "GIT_SSL_CAINFO",
  "AWS_CA_BUNDLE",
  "DENO_CERT",
  "PIP_CERT",
  "CARGO_HTTP_CAINFO",
  "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH",
  "npm_config_cafile",
] as const

const PEM_BLOCK = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g

export function readPemCertificates(path: string | undefined): string[] {
  if (path === undefined || path === "" || !existsSync(path)) return []
  try {
    return readFileSync(path, "utf8").match(PEM_BLOCK) ?? []
  } catch {
    return []
  }
}

// Always merges the distro/macOS bundle, the OS trust store as Node sees it,
// and every inherited CA bundle env var (never dropping system roots when
// SSL_CERT_FILE holds a single custom CA), falling back to Mozilla roots if
// nothing else is available.
export function loadSystemRoots(parentEnv: Record<string, string | undefined>): string[] {
  const seen = new Set<string>()
  const pems: string[] = []
  const add = (candidates: readonly string[]) => {
    for (const pem of candidates) {
      const key = pem.replace(/\s/g, "")
      if (seen.has(key)) continue
      seen.add(key)
      pems.push(pem)
    }
  }
  const systemFile = BUNDLE_FILES.find((path) => existsSync(path))
  if (systemFile !== undefined) add(readPemCertificates(systemFile))
  try {
    add(tls.getCACertificates("system"))
  } catch {
    // Not every runtime exposes the system store; the file bundle stands alone then.
  }
  if (pems.length === 0) add(tls.rootCertificates)
  for (const name of INHERITED_CA_ENV_VARS) add(readPemCertificates(parentEnv[name]))
  return pems
}
