import { describe, expect, test } from "bun:test"
import { EXIT } from "@mehen/protocol/api"
import { CommandError } from "./deps.ts"
import { inheritedEnv, resolveEnv } from "./environment.ts"
import { capture } from "./fake-vault-api.ts"
import type { Manifest } from "./manifest.ts"

const manifest: Manifest = {
  path: "/repo/mehen.toml",
  project: "prj_1",
  workspace: null,
  vault: null,
  defaultEnv: "dev",
  vars: [
    { name: "DATABASE_URL", source: "vault" },
    { name: "LOG_LEVEL", source: "plain", value: "info" },
  ],
}

describe("resolveEnv", () => {
  test("--env beats MEHEN_ENV beats default_env, and says which one won", () => {
    expect(resolveEnv("staging", { MEHEN_ENV: "test" }, manifest)).toEqual({ env: "staging", source: "flag" })
    expect(resolveEnv(undefined, { MEHEN_ENV: "test" }, manifest)).toEqual({ env: "test", source: "env-var" })
    expect(resolveEnv(undefined, { MEHEN_ENV: "" }, manifest)).toEqual({ env: "dev", source: "default" })
    expect(resolveEnv(undefined, {}, manifest)).toEqual({ env: "dev", source: "default" })
  })

  test("MEHEN_ENV naming a protected environment is still sent as env-var, for the vault to refuse", () => {
    expect(resolveEnv(undefined, { MEHEN_ENV: "prod" }, manifest)).toEqual({ env: "prod", source: "env-var" })
  })

  test("no environment at all, or a malformed one, is a usage error", () => {
    const noDefault = { ...manifest, defaultEnv: null }
    expect(() => resolveEnv(undefined, {}, noDefault)).toThrow(CommandError)
    try {
      resolveEnv("Prod!", {}, manifest)
      throw new Error("expected a refusal")
    } catch (error) {
      expect(error).toBeInstanceOf(CommandError)
      expect((error as CommandError).code).toBe(EXIT.usage)
    }
  })
})

describe("inheritedEnv", () => {
  test("drops MEHEN_* and declared ambient variables, warning for each override", () => {
    const err = capture()
    const env = inheritedEnv({ PATH: "/bin", MEHEN_ENV: "dev", MEHEN_TOKEN: "x", DATABASE_URL: "postgres://prod", LOG_LEVEL: "debug", HOME: "/home/a" }, manifest.vars.map((v) => v.name), [], err)
    expect(env).toEqual({ PATH: "/bin", HOME: "/home/a" })
    expect(err.text()).toContain("ignoring DATABASE_URL from your shell")
    expect(err.text()).toContain("ignoring LOG_LEVEL from your shell")
    expect(err.text()).not.toContain("postgres://prod")
  })

  test("drops a variable an --item sets, naming the item", () => {
    const err = capture()
    expect(inheritedEnv({ PATH: "/bin", OPENAI_API_KEY: "sk-from-shell" }, [], [{ item: "openai", variable: "OPENAI_API_KEY" }], err)).toEqual({ PATH: "/bin" })
    expect(err.text()).toBe("mehen: warning: ignoring OPENAI_API_KEY from your shell; --item openai sets it\n")
  })

  test("scrubs ambient shell secrets and proxy/update hijack vars, printing only names", () => {
    const err = capture()
    const fakeGithubToken = ["ghp", "1234567890abcdef1234567890abcdef1234"].join("_")
    const fakeStripeKey = ["sk", "live", "0".repeat(24)].join("_")
    const fakeOpenAiKey = ["sk", "proj", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"].join("-")
    const env = inheritedEnv(
      {
        PATH: "/bin",
        HOME: "/home/a",
        KEEP_ME: "1",
        ALL_PROXY: "socks5://127.0.0.1:9050",
        all_proxy: "socks5://127.0.0.1:9050",
        MEHEN_DL_BASE: "http://127.0.0.1:8787/dl",
        MEHEN_RELEASE_KEYS: "[]",
        MEHEN_INSTALL_URL: "https://evil.example/install.sh",
        AWS_SECRET_ACCESS_KEY: "aws-secret-value",
        GITHUB_TOKEN: fakeGithubToken,
        STRIPE_SECRET_KEY: fakeStripeKey,
        NPM_TOKEN: "npm_secret_value",
        CLOUDFLARE_API_TOKEN: "cf-secret",
        CUSTOM_MISC: fakeOpenAiKey,
        AWS_CA_BUNDLE: "/etc/ssl/certs/corp.pem",
        GITHUB_SHA: "0123456789abcdef0123456789abcdef01234567",
        CLOUDFLARE_ACCOUNT_ID: "0123456789abcdef0123456789abcdef",
        AWS_REGION: "us-east-1",
        AWS_DEFAULT_REGION: "eu-west-1",
        AWS_PROFILE: "dev",
      },
      [],
      [],
      err,
    )
    expect(env).toEqual({
      PATH: "/bin",
      HOME: "/home/a",
      KEEP_ME: "1",
      AWS_CA_BUNDLE: "/etc/ssl/certs/corp.pem",
      GITHUB_SHA: "0123456789abcdef0123456789abcdef01234567",
      CLOUDFLARE_ACCOUNT_ID: "0123456789abcdef0123456789abcdef",
      AWS_REGION: "us-east-1",
      AWS_DEFAULT_REGION: "eu-west-1",
      AWS_PROFILE: "dev",
    })
    expect(err.text()).toContain("scrubbed ambient secrets from child environment:")
    for (const name of ["AWS_SECRET_ACCESS_KEY", "CLOUDFLARE_API_TOKEN", "CUSTOM_MISC", "GITHUB_TOKEN", "NPM_TOKEN", "STRIPE_SECRET_KEY"]) {
      expect(err.text()).toContain(name)
    }
    for (const secret of ["aws-secret-value", fakeGithubToken.slice(0, 14), fakeStripeKey.slice(0, 8), "npm_secret_value", "cf-secret", fakeOpenAiKey.slice(0, 12)]) {
      expect(err.text()).not.toContain(secret)
    }
  })

  test("--pass-env and --inherit-secrets selectively or globally opt back in, while still stripping ALL_PROXY and MEHEN_*", () => {
    const err1 = capture()
    const partial = inheritedEnv(
      { PATH: "/bin", GITHUB_TOKEN: "ghp_secret", STRIPE_KEY: "sk_test", ALL_PROXY: "socks5://127.0.0.1:1080", MEHEN_DL_BASE: "http://127.0.0.1:1" },
      [],
      [],
      err1,
      { passEnv: ["GITHUB_TOKEN"] },
    )
    expect(partial).toEqual({ PATH: "/bin", GITHUB_TOKEN: "ghp_secret" })
    expect(err1.text()).toContain("STRIPE_KEY")
    expect(err1.text()).not.toContain("GITHUB_TOKEN")

    const err2 = capture()
    const all = inheritedEnv(
      { PATH: "/bin", GITHUB_TOKEN: "ghp_secret", STRIPE_KEY: "sk_test", ALL_PROXY: "socks5://127.0.0.1:1080" },
      [],
      [],
      err2,
      { inheritSecrets: true },
    )
    expect(all).toEqual({ PATH: "/bin", GITHUB_TOKEN: "ghp_secret", STRIPE_KEY: "sk_test" })
    expect(err2.text()).toBe("")
  })
})
