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
  LOCAL_BACKUP_FORMAT,
  MAX_LOCAL_BACKUP_BYTES,
  createLocalBackup,
  restoreLocalBackup,
  verifyLocalBackup,
  type BackupKeyOptions,
  type CreateLocalBackupOptions,
  type CreateLocalBackupResult,
  type LocalBackupEntryInfo,
  type RestoreLocalBackupOptions,
  type RestoreLocalBackupResult,
  type VerifyLocalBackupOptions,
  type VerifyLocalBackupResult,
} from "./backup.ts"
export {
  ENCLAVE_KEY_FILE,
  KEYCHAIN_MARKER,
  KEYCHAIN_SERVICE,
  KEYRING_MARKER,
  KEYRING_SERVICE,
  KEYS_FILE,
  SEALED_FILE,
  assertPrivateFile,
  loadSecrets,
  readPrivateFile,
  saveSecrets,
  storedData,
  writePrivate,
  type Custody,
  type CustodyHost,
  type VaultSecrets,
} from "./custody.ts"
export { hardenProcess, type Hardening, type HardenOptions } from "./harden.ts"
export { IDLE_TIMEOUT_SECONDS, INSTANCE_FILE, LOCK_FILE, MAX_REQUEST_BODY_BYTES, acquireDataLock, startLocalVault } from "./host.ts"
export { rotateLocalRootKey, type RewrappedCounts, type RotateLocalRootKeyOptions, type RotateLocalRootKeyResult } from "./rotate.ts"
export {
  DEFAULT_IDLE_BODY_TIMEOUT_MS,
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
