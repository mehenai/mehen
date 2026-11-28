// Which environment a command runs in, and the child's environment variables.

import { secretLikeness } from "@mehen/protocol"
import { EXIT, EnvName } from "@mehen/protocol/api"
import { CommandError, type Writer, writeLine } from "./deps.ts"
import type { Located, Manifest } from "./manifest.ts"

export type EnvSource = "flag" | "env-var" | "default"

export type ResolvedEnv = { env: string; source: EnvSource }

// --env on this command line, then MEHEN_ENV, then the manifest's default_env.
// MEHEN_ENV may only pick an unprotected environment; the vault enforces that
// from envSource, so it is not second-guessed here.
export function resolveEnv(flag: string | undefined, parentEnv: Record<string, string | undefined>, manifest: Manifest): ResolvedEnv {
  const fromVar = parentEnv.MEHEN_ENV
  const resolved: ResolvedEnv | null =
    flag !== undefined
      ? { env: flag, source: "flag" }
      : fromVar !== undefined && fromVar !== ""
        ? { env: fromVar, source: "env-var" }
        : manifest.defaultEnv !== null
          ? { env: manifest.defaultEnv, source: "default" }
          : null
  if (resolved === null) {
    throw new CommandError(EXIT.usage, `no environment: ${manifest.path} has no default_env, and neither --env nor MEHEN_ENV is set`, {
      say: 'Pass --env <name>, or add default_env = "dev" to mehen.toml.',
    })
  }
  if (!EnvName.safeParse(resolved.env).success) {
    const origin = resolved.source === "flag" ? "--env" : resolved.source === "env-var" ? "MEHEN_ENV" : "default_env"
    throw new CommandError(EXIT.usage, `${origin} is "${resolved.env}", which is not an environment name`, {
      say: "Environment names are lower case letters, digits and dashes, starting with a letter.",
    })
  }
  return resolved
}

// The project id is whatever mehen.toml says: through the terminal boundary.
export function writeBanner(out: Writer, located: Located, env: string, service = false): void {
  writeLine(out, `mehen: ${located.manifest.project} env=${env}${service ? " service" : ""} worktree=${located.worktree} head=${located.git.head ?? "none"}`)
}

const SCRUBBED_CONTROL_VARS = new Set(["ALL_PROXY", "all_proxy", "MEHEN_DL_BASE", "MEHEN_RELEASE_KEYS", "MEHEN_INSTALL_URL"])

// Standard system, locale, terminal, toolchain and CA bundle variables that
// carry paths or identifiers rather than ambient credentials.
const SAFE_SYSTEM_VARS = new Set([
  "PATH",
  "HOME",
  "USER",
  "LOGNAME",
  "SHELL",
  "TERM",
  "COLORTERM",
  "PWD",
  "OLDPWD",
  "SHLVL",
  "TMPDIR",
  "TEMP",
  "TMP",
  "LANG",
  "LANGUAGE",
  "TZ",
  "EDITOR",
  "VISUAL",
  "PAGER",
  "DISPLAY",
  "WAYLAND_DISPLAY",
  "DBUS_SESSION_BUS_ADDRESS",
  "XAUTHORITY",
  "SSH_AUTH_SOCK",
  "SSH_TTY",
  "SSH_CONNECTION",
  "SSH_CLIENT",
  "GPG_TTY",
  "LS_COLORS",
  "LSCOLORS",
  "PS1",
  "PS2",
  "PROMPT",
  "MANPATH",
  "INFOPATH",
  "HOSTNAME",
  "HOSTTYPE",
  "OSTYPE",
  "MACHTYPE",
  "CI",
  "GITHUB_SHA",
  "GITHUB_REF",
  "GITHUB_REPOSITORY",
  "GITHUB_WORKFLOW",
  "GITHUB_RUN_ID",
  "GITHUB_ACTOR",
  "CLOUDFLARE_ACCOUNT_ID",
  "AWS_REGION",
  "AWS_DEFAULT_REGION",
  "AWS_PROFILE",
  "AWS_SDK_LOAD_CONFIG",
  "AWS_CONFIG_FILE",
  "AWS_DEFAULT_OUTPUT",
  "AWS_PAGER",
  "FORCE_COLOR",
  "NO_COLOR",
  "CLICOLOR",
  "CLICOLOR_FORCE",
  "TERM_PROGRAM",
  "TERM_PROGRAM_VERSION",
  "TERM_SESSION_ID",
  "ITERM_SESSION_ID",
  "NODE_ENV",
  "NODE_OPTIONS",
  "NODE_PATH",
  "NODE_EXTRA_CA_CERTS",
  "SSL_CERT_FILE",
  "SSL_CERT_DIR",
  "REQUESTS_CA_BUNDLE",
  "CURL_CA_BUNDLE",
  "GIT_SSL_CAINFO",
  "AWS_CA_BUNDLE",
  "DENO_CERT",
  "PIP_CERT",
  "CARGO_HTTP_CAINFO",
  "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH",
  "npm_config_cafile",
  "UV_NATIVE_TLS",
  "HTTP_PROXY",
  "HTTPS_PROXY",
  "NO_PROXY",
  "http_proxy",
  "https_proxy",
  "no_proxy",
  "GOPATH",
  "GOROOT",
  "CARGO_HOME",
  "RUSTUP_HOME",
  "VIRTUAL_ENV",
  "CONDA_PREFIX",
  "NVM_DIR",
  "PYENV_ROOT",
  "RBENV_ROOT",
  "VOLTA_HOME",
  "PNPM_HOME",
  "ZDOTDIR",
  "HISTFILE",
  "HISTSIZE",
  "SAVEHIST",
])

const SAFE_SYSTEM_PREFIXES = ["XDG_", "LC_", "VSCODE_", "HOMEBREW_", "BUN_", "__CF_", "DYLD_", "LD_"] as const

// Curated ambient credential variable names that must not leak from the user's
// shell into a child process started by `mehen run`.
const CREDENTIAL_NAME =
  /(?:^|_)(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|PASSPHRASE|CREDENTIAL|CREDENTIALS|API_?KEY|ACCESS_KEY|PRIVATE_KEY|SIGNING_KEY|ENCRYPTION_KEY|MASTER_KEY|WEBHOOK|DSN|JWT|CONNECTION_STRING|CONN_STR|AUTH_TOKEN|AUTH_HEADER|BASIC_AUTH|AUTHORIZATION|DB_PASS|PGPASSWORD|MYSQL_PWD)(?:_|$)|^(?:DATABASE_URL|DB_URL|POSTGRES(?:QL)?_URL|MYSQL_URL|REDIS_URL|MONGO(?:DB)?_(?:URI|URL)|AMQP_URL|DIRECT_URL|SHADOW_DATABASE_URL|AWS_|STRIPE_|GH_TOKEN|GITHUB_TOKEN|NPM_TOKEN|CLOUDFLARE_API_TOKEN|OPENAI_|ANTHROPIC_|GEMINI_API_KEY|SUPABASE_|SENTRY_|VERCEL_TOKEN|NETLIFY_|DOCKER_PASSWORD|HF_TOKEN|HUGGING_FACE_HUB_TOKEN|SLACK_|TWILIO_|SENDGRID_|RESEND_|POSTMARK_|LINEAR_|FIGMA_|DATADOG_|DD_API_KEY|DD_APP_KEY)/i

export function isAmbientSecret(name: string, value: string): boolean {
  if (SAFE_SYSTEM_VARS.has(name) || SAFE_SYSTEM_PREFIXES.some((prefix) => name.startsWith(prefix))) return false
  if (CREDENTIAL_NAME.test(name)) return true
  return secretLikeness(value) !== null
}

export type InheritedEnvOptions = {
  passEnv?: readonly string[]
  inheritSecrets?: boolean
}

// The parent's environment minus the vault's own MEHEN_* state, proxy/update
// hijack controls, every ambient variable the manifest declares or an --item
// sets, and any ambient shell secrets (unless explicitly opted in via
// --pass-env or --inherit-secrets). Never prints secret values.
export function inheritedEnv(
  parentEnv: Record<string, string | undefined>,
  declaredNames: readonly string[],
  items: readonly { item: string; variable: string }[],
  stderr: Writer,
  options: InheritedEnvOptions = {},
): Record<string, string> {
  const declared = new Set(declaredNames)
  const fromItem = new Map(items.map((i) => [i.variable, i.item]))
  const passEnv = new Set(options.passEnv ?? [])
  const out: Record<string, string> = {}
  const scrubbed: string[] = []
  for (const [name, value] of Object.entries(parentEnv)) {
    if (value === undefined || name.startsWith("MEHEN_") || SCRUBBED_CONTROL_VARS.has(name)) continue
    if (declared.has(name)) {
      stderr.write(`mehen: warning: ignoring ${name} from your shell; mehen.toml declares it, so this run uses the project's value\n`)
      continue
    }
    const item = fromItem.get(name)
    if (item !== undefined) {
      stderr.write(`mehen: warning: ignoring ${name} from your shell; --item ${item} sets it\n`)
      continue
    }
    if (!options.inheritSecrets && !passEnv.has(name) && isAmbientSecret(name, value)) {
      scrubbed.push(name)
      continue
    }
    out[name] = value
  }
  if (scrubbed.length > 0) {
    scrubbed.sort()
    stderr.write(`mehen: scrubbed ambient secrets from child environment: ${scrubbed.join(", ")} (pass --pass-env <VAR> or --inherit-secrets to keep)\n`)
  }
  return out
}
