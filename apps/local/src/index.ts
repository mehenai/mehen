export {
  BOOTSTRAP_FILE,
  HANDOFF_TTL_SECONDS,
  LOCAL_AUTH_HEADER,
  LOCAL_TOKEN_FILE,
  constantTimeEqual,
  ensureLocalControlToken,
  mintBootstrapHandoff,
  readLocalControlToken,
  verifyBootstrapHandoff,
} from "./control-auth.ts"
export {
  DEFAULT_PORT,
  LocalConfigError,
  addressFor,
  canonicalLocalOrigin,
  defaultDataDir,
  parsePort,
  parseTrustedProxies,
  resolveConfig,
  type Address,
  type LocalConfig,
} from "./config.ts"
export {
  ENCLAVE_KEY_FILE,
  KEYRING_MARKER,
  KEYRING_SERVICE,
  KEYS_FILE,
  SEALED_FILE,
  assertPrivateFile,
  loadSecrets,
  readPrivateFile,
  storedData,
  writePrivate,
  type Custody,
  type CustodyHost,
  type VaultSecrets,
} from "./custody.ts"
export { hardenProcess, type Hardening, type HardenOptions } from "./harden.ts"
export { IDLE_TIMEOUT_SECONDS, INSTANCE_FILE, LOCK_FILE, acquireDataLock, startLocalVault } from "./host.ts"
export {
  DEFAULT_UPSTREAM_TIMEOUT_MS,
  SsrfBlockedError,
  createSsrfSafeFetch,
  isPrivateIp,
  type DnsLookup,
  type LookupResult,
  type PinnedTransport,
  type SsrfFetchOptions,
} from "./ssrf.ts"
export type { LocalHost, LocalOptions, LocalState, LocalVault, StartLocalVaultOptions } from "./types.ts"
