import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"
import { base64UrlEncode, canonicalJson, openRecord, sealRecord, utf8, type WorkspaceAuditPage } from "@mehen/protocol"
import { AUDIT_CHECKPOINT_INTERVAL, INLINE_AUDIT_VERIFY_MAX_SEQ, auditHash, auditPrivateEvent, checkpointAuditChain, verifyAuditChain, type AuditRow } from "../src/vault/audit.ts"
import { items, keepReplacedSecrets } from "../src/vault/areas/items.ts"
import { credentialAudit } from "../src/vault/areas/items-workspace.ts"
import { AUDIT_CHECKPOINT_ALARM_KEY, rotateWorkspaceRootKey, tenantArea } from "../src/vault/areas/tenant.ts"
import { parseRootKeys, TenantKeys } from "../src/vault/keys.ts"
import type { VaultContext } from "../src/vault/core.ts"
import { accessFixture, accessSnapshot, accountAuth, beginAccessSideEffectChecks, editAccessFixture, finishAccessSideEffectChecks, inAccess, workspaceInvoke } from "./access-test-support.ts"
import { credentialsFixture, devicePrincipal, seedCredential } from "./credentials-test-support.ts"
import { fixtureSql } from "./fixture-sql.ts"
import { runInDurableObject } from "cloudflare:test"
import { env } from "cloudflare:workers"

async function read(tenant: string, role = "member", query: Record<string, unknown> = {}): Promise<WorkspaceAuditPage> {
  const result = await workspaceInvoke(tenant, "tenant.audit", query, accountAuth(role))
  expect(result.ok).toBe(true)
  if (!result.ok) throw new Error(JSON.stringify(result))
  return result.value as WorkspaceAuditPage
}
beforeEach(beginAccessSideEffectChecks)
afterEach(finishAccessSideEffectChecks)

async function fixture() {
  const f = await accessFixture()
  await inAccess(f.tenant, ctx => {
    editAccessFixture(ctx, state => { for (const c of state.credentials) c.slug = c.id.replace("itm_", "key-") })
    const append = (action: string, target: string | null, actor = "member:mem_owner", detail = {}) => ctx.audit({ actor, action, target, detail })
    append("own.action", null, "member:mem_member")
    append("own.machine", null, "device:dev_member")
    append("own.guest", null, "member:mem_guest")
    append("guest.machine", null, "device:dev_guest")
    append("project.edit", "prj_a")
    append("project.hidden", "prj_b")
    append("workspace.credential", "key-workspace", "member:mem_owner", { item: "itm_workspace" })
    append("team.own", "tm_engineering")
    append("team.foreign", "tm_service")
    append("workspace.other", ctx.tenant)
    for (const owner of ["member", "guest", "owner"]) auditPrivateEvent(ctx, { action: "relay.allow", at: ctx.now(), actor: { kind: "device", device: `dev_${owner}`, owner: { kind: "member", member: `mem_${owner}` } }, session: null, item: `itm_${owner}`, slug: `key-${owner}`, outcome: "allowed", run: null }, `mem_${owner}`)
  })
  return f
}

describe("tenant.audit workspace visibility", () => {
  it.each(["owner", "admin"])("%s reads every unchanged row and the complete verified chain", async role => {
    const { tenant } = await fixture(), result = await read(tenant, role)
    const original = await inAccess(tenant, ctx => ctx.sql.exec<AuditRow>("SELECT * FROM audit ORDER BY seq DESC").toArray())
    expect(result.events).toEqual(original)
    expect(result.filtered).toBe(false)
    expect(result.verified).toBe(true)
    expect(result.head).toEqual({ seq: original[0]!.seq, hash: original[0]!.hash })
    expect(verifyAuditChain([...result.events].reverse())).toEqual({ ok: true })
    expect(result.events.filter(row => row.action === "relay.allow").every(row => !row.detail.includes("host"))).toBe(true)
  })

  it("members see own actors, edited projects, usable workspace credentials, own teams and only own private events", async () => {
    const { tenant } = await fixture(), before = await accessSnapshot(tenant), result = await read(tenant)
    expect(result.events.map(row => row.action)).toEqual(["relay.allow", "team.own", "workspace.credential", "project.edit", "own.machine", "own.action"])
    expect(result.events.find(row => row.action === "relay.allow")?.detail).toContain('"member":"mem_member"')
    expect(result.filtered).toBe(true)
    expect(result.head).toBeNull()
    for (const row of result.events) expect(verifyAuditChain([row], row.prev)).toEqual({ ok: true })
    expect(await accessSnapshot(tenant)).toBe(before)
  })

  it("guests see only their own human and machine actors, never another person's rows", async () => {
    const { tenant } = await fixture(), result = await read(tenant, "guest")
    expect(result.events.map(row => row.actor)).toEqual(["device:dev_guest", "device:dev_guest", "member:mem_guest"])
    expect(result.filtered).toBe(true)
    expect(result.head).toBeNull()
    expect(JSON.stringify(result.events)).not.toContain("mem_owner")
    expect(JSON.stringify(result.events)).not.toContain("key-member")
  })

  it("removes project/team visibility when current shares and membership end", async () => {
    const { tenant } = await fixture()
    await inAccess(tenant, ctx => { fixtureSql(ctx).exec("DELETE FROM project_shares WHERE subject_id IN ('mem_member','tm_engineering')"); fixtureSql(ctx).exec("DELETE FROM team_members WHERE member='mem_member'") })
    const result = await read(tenant)
    expect(result.events.map(row => row.action)).toEqual(["relay.allow", "workspace.credential", "own.machine", "own.action"])
  })

  it("does not treat a use-only or expired project share as edit authority", async () => {
    const { tenant } = await fixture()
    await inAccess(tenant, ctx => {
      for (const row of ctx.sql.exec<{ id: string; value: string }>("SELECT id,value FROM project_shares WHERE subject_id='mem_member'").toArray()) {
        const share = JSON.parse(row.value)
        fixtureSql(ctx).exec("UPDATE project_shares SET value=? WHERE id=?", canonicalJson({ ...share, expiresAt: new Date(ctx.now() - 1).toISOString() }), row.id)
      }
    })
    expect((await read(tenant)).events.some(row => row.action === "project.edit")).toBe(false)
  })

  it("paginates after visibility filtering with original hashes and uniform absent/hidden item results", async () => {
    const { tenant } = await fixture(), all = await read(tenant), paged: AuditRow[] = []
    let cursor: string | null = null
    do { const page = await read(tenant, "member", { limit: 2, ...(cursor ? { cursor } : {}) }); paged.push(...page.events); cursor = page.next } while (cursor)
    expect(paged).toEqual(all.events)
    expect(await read(tenant, "member", { item: "key-owner" })).toEqual(await read(tenant, "member", { item: "absent-key" }))
    expect((await read(tenant, "member", { item: "key-member" })).events).toHaveLength(1)
    const before = await accessSnapshot(tenant)
    for (const query of [{ cursor: "bad" }, { cursor: "1", before: 1 }, { limit: 201 }, { limit: 0 }]) expect(await workspaceInvoke(tenant, "tenant.audit", query)).toMatchObject({ ok: false, error: { status: 400 } })
    expect(await accessSnapshot(tenant)).toBe(before)
  })

  it("reports full-chain corruption even when the damaged row is hidden from the reader", async () => {
    const { tenant } = await fixture()
    await inAccess(tenant, ctx => ctx.sql.exec("UPDATE audit SET detail=? WHERE action='project.hidden'", '{"tampered":true}'))
    expect((await read(tenant)).verified).toBe(false)
  })

  it("uses immutable private ownership after admin purge and demotion, and fails closed without the index", async () => {
    const f = await credentialsFixture()
    await inAccess(f.tenant, async ctx => {
      const item = await seedCredential(ctx, "purged-private", { kind: "member", member: "mem_member" })
      ctx.storage.transactionSync(() => { fixtureSql(ctx).exec("DELETE FROM items WHERE id=?", item.id); credentialAudit(ctx, { ...accountAuth("admin"), kind: "member", memberId: "mem_admin" }, item, "item.delete", "allowed") })
      fixtureSql(ctx).exec("UPDATE members SET role='member' WHERE id='mem_admin'")
      auditPrivateEvent(ctx, { action: "missing-index", at: ctx.now(), actor: { kind: "member", member: "mem_member" }, session: null, item: item.id, slug: item.slug, outcome: "allowed", run: null }, "mem_member")
      ctx.sql.exec("DELETE FROM audit_private_owners WHERE seq=(SELECT MAX(seq) FROM audit)")
    })
    expect((await read(f.tenant)).events.some(row => row.action === "item.delete")).toBe(true)
    expect((await read(f.tenant, "admin")).events.some(row => row.action === "item.delete")).toBe(false)
    expect((await read(f.tenant)).events.some(row => row.action === "missing-index")).toBe(false)
    expect((await read(f.tenant, "owner")).events.some(row => row.action === "missing-index")).toBe(true)
  })
})

it("private owner reads own minimal events through tenant.audit (ACCESS turn 2)", async () => {
  const f = await credentialsFixture()
  let expected!: AuditRow
  await inAccess(f.tenant, async ctx => {
    const item = await seedCredential(ctx, "private-golden", { kind: "member", member: "mem_member" })
    credentialAudit(ctx, devicePrincipal(), item, "relay.refuse", "refused:forbidden", {
      host: "private.example", path: "/hidden", fields: ["key"], body: "secret"
    }, "run_golden")
    expected = ctx.sql.exec<AuditRow>("SELECT * FROM audit WHERE action='relay.refuse' ORDER BY seq DESC LIMIT 1").toArray()[0]!
    expect(expected.detail).toBe(canonicalJson({
      action: "relay.refuse", at: expected.at,
      actor: { kind: "device", device: "dev_member", owner: { kind: "member", member: "mem_member" } },
      session: null, item: item.id, slug: "private-golden",
      outcome: "refused:forbidden", run: "run_golden"
    }))
  })
  const result = await workspaceInvoke(f.tenant, "tenant.audit", { item: "private-golden", limit: 200 }, accountAuth("member"))
  expect(result.ok).toBe(true)
  if (!result.ok) throw new Error("Expected the authorised audit view")
  const page = result.value as { events: AuditRow[] }
  expect(page.events.find(row => row.seq === expected.seq)).toEqual(expected)
})

describe("O(limit) indexed audit and tail/checkpoint verification", () => {
  it("auto-checkpoints on append, reads O(limit) rows above INLINE_AUDIT_VERIFY_MAX_SEQ, checks cross-page links, and never reports verified across unverified gaps", async () => {
    const { tenant } = await accessFixture()
    const total = INLINE_AUDIT_VERIFY_MAX_SEQ + 50
    await inAccess(tenant, ctx => {
      ctx.storage.transactionSync(() => {
        for (let i = 0; i < total; i++) {
          ctx.audit({ actor: "member:mem_owner", action: "bulk.event", target: null, detail: { n: i } })
        }
      })
    })
    // Auto-checkpointing should have populated audit_checkpoints at multiples of AUDIT_CHECKPOINT_INTERVAL.
    let rowsRead = 0
    const auditOp = tenantArea.workspaceOps!["tenant.audit"]!
    await inAccess(tenant, async ctx => {
      const totalRow = ctx.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM audit").one()
      expect(totalRow.n).toBeGreaterThan(INLINE_AUDIT_VERIFY_MAX_SEQ)
      const checkpoints = ctx.sql.exec<{ seq: number }>("SELECT seq FROM audit_checkpoints ORDER BY seq").toArray().map(r => r.seq)
      expect(checkpoints).toContain(AUDIT_CHECKPOINT_INTERVAL)
      expect(checkpoints).toContain(INLINE_AUDIT_VERIFY_MAX_SEQ)

      const spy = vi.spyOn(ctx.sql, "exec")
      try {
        const page = (await auditOp.handler(
          ctx,
          { kind: "member", memberId: "mem_owner", accountId: "acc_owner", sessionId: "ses_owner", role: "owner", standing: { effectiveRole: "owner", restricted: false } } as never,
          { limit: 20 },
          { auth: accountAuth("owner"), workspace: { id: ctx.tenant, slug: "work", name: "Work" } },
        )) as WorkspaceAuditPage
        expect(page.events).toHaveLength(20)
        expect(page.verified).toBe(true)
        rowsRead = spy.mock.results.reduce((sum, r) => sum + (r.type === "return" ? r.value.rowsRead : 0), 0)
      } finally {
        spy.mockRestore()
      }
    })
    // Bounded read: far fewer than scanning all >2050 rows.
    expect(rowsRead).toBeLessThan(1000)

    // Without a fresh checkpoint (e.g. legacy pre-migration chain > 2000 rows),
    // reads NEVER report verified: true across the unverified gap and schedule the checkpoint alarm.
    await inAccess(tenant, ctx => {
      ctx.sql.exec("DELETE FROM audit_checkpoints")
    })
    expect((await read(tenant, "owner", { limit: 10 })).verified).toBe(false)
    await inAccess(tenant, ctx => {
      expect(ctx.sql.exec("SELECT key FROM schedule WHERE area='tenant' AND key=?", AUDIT_CHECKPOINT_ALARM_KEY).toArray()).toHaveLength(1)
    })

    // Running the DO alarm catches up audit_checkpoints incrementally in bounded batches until head is covered.
    await runInDurableObject(env.TENANT_VAULT.getByName(tenant), async (instance) => {
      for (let tick = 0; tick < 3; tick++) {
        instance.context.sql.exec("UPDATE schedule SET due_at = 0 WHERE area = 'tenant' AND key = ?", AUDIT_CHECKPOINT_ALARM_KEY)
        await instance.alarm()
      }
    })
    expect((await read(tenant, "owner", { limit: 10 })).verified).toBe(true)

    // Tail truncation (a checkpoint exists beyond head.seq) must fail closed.
    await inAccess(tenant, ctx => {
      ctx.sql.exec("INSERT INTO audit_checkpoints (seq, hash, verified_at) VALUES (?, ?, ?)", 999_999, "truncated-head", ctx.now())
    })
    expect((await read(tenant, "owner", { limit: 10 })).verified).toBe(false)
    await inAccess(tenant, ctx => {
      ctx.sql.exec("DELETE FROM audit_checkpoints WHERE seq = ?", 999_999)
    })
    expect((await read(tenant, "owner", { limit: 10 })).verified).toBe(true)

    // Tampering an older row AND recomputing its own hash (leaving seq+1.prev mismatched)
    // is caught by cross-page seq+1 linkage when paginating over that row.
    await inAccess(tenant, ctx => {
      const target = ctx.sql.exec<AuditRow>("SELECT * FROM audit WHERE seq = 100").one()
      const tamperedDetail = '{"tampered":true}'
      const recomputedHash = auditHash(target.prev, {
        seq: target.seq,
        at: target.at,
        actor: target.actor,
        action: target.action,
        target: target.target,
        detail: tamperedDetail,
      })
      ctx.sql.exec("UPDATE audit SET detail = ?, hash = ? WHERE seq = 100", tamperedDetail, recomputedHash)
    })
    expect((await read(tenant, "owner", { cursor: "101", limit: 10 })).verified).toBe(false)

    // Rebuilding checkpoints from scratch fails on the tampered row and never writes a bogus checkpoint.
    await inAccess(tenant, ctx => {
      ctx.sql.exec("DELETE FROM audit_checkpoints")
      expect(checkpointAuditChain(ctx.sql).ok).toBe(false)
      expect(ctx.sql.exec("SELECT * FROM audit_checkpoints").toArray()).toEqual([])
    })
    expect((await read(tenant, "owner", { limit: 10 })).verified).toBe(false)
  })

  it("reports filtered: false for a non-elevated member when total rows exceed 100 and zero rows are hidden", async () => {
    const { tenant } = await accessFixture()
    await inAccess(tenant, ctx => {
      ctx.storage.transactionSync(() => {
        ctx.sql.exec("DELETE FROM audit")
        ctx.sql.exec("DELETE FROM audit_private_owners")
        ctx.sql.exec("DELETE FROM audit_checkpoints")
        for (let i = 0; i < 120; i++) {
          ctx.audit({ actor: "member:mem_member", action: "own.event", target: null, detail: { n: i } })
        }
      })
    })
    const page = await read(tenant, "member", { limit: 20 })
    expect(page.events).toHaveLength(20)
    expect(page.filtered).toBe(false)
    expect(page.verified).toBe(true)
  })
})

function contextWithRootKeys(ctx: VaultContext, rawRootKeys: string): VaultContext {
  const keys = new TenantKeys(parseRootKeys(rawRootKeys), ctx.tenant)
  const out = Object.create(ctx) as VaultContext
  Object.defineProperties(out, {
    env: { value: { ...ctx.env, ROOT_KEYS: rawRootKeys }, enumerable: true },
    rootVersion: { get: () => keys.current, enumerable: true },
    sealField: {
      value: async (ref: { type: string; id: string }, plaintext: Uint8Array<ArrayBuffer>) => {
        const version = keys.current
        const sealed = await sealRecord(await keys.kek(version), { tenant: ctx.tenant, ...ref }, plaintext)
        return { rootVersion: version, wrappedDek: sealed.wrappedDek, ciphertext: sealed.ciphertext }
      },
      enumerable: true,
    },
    openField: {
      value: async (ref: { type: string; id: string }, sealed: { rootVersion: number; wrappedDek: Uint8Array<ArrayBuffer>; ciphertext: Uint8Array<ArrayBuffer> }) => {
        return openRecord(await keys.kek(sealed.rootVersion), { tenant: ctx.tenant, ...ref }, { wrappedDek: sealed.wrappedDek, ciphertext: sealed.ciphertext })
      },
      enumerable: true,
    },
    fingerprintKey: { value: (version: number) => keys.fingerprintKey(version), enumerable: true },
  })
  return out
}

describe("vault.rotateRootKey", () => {
  it("refuses non-system callers and re-wraps all root-encrypted tables under v2 with round-trip verification", async () => {
    const f = await credentialsFixture()
    const denied = await workspaceInvoke(f.tenant, "vault.rotateRootKey", {}, accountAuth("owner"))
    expect(denied).toMatchObject({ ok: false, error: { status: 403 } })

    const v2Key = base64UrlEncode(crypto.getRandomValues(new Uint8Array(32)))
    let itemId = ""
    let verifierCipherBefore = ""

    await inAccess(f.tenant, async ctx => {
      const seeded = await seedCredential(ctx, "rotatable-key", { kind: "workspace" })
      itemId = seeded.id
      // Also create a history row using keepReplacedSecrets before replacing the secret field.
      keepReplacedSecrets(ctx, seeded, "item.rotate", "member:mem_owner")
      await items.putItem(ctx, { ...seeded, secretFields: { key: "sk_live_second_secret_value_123456" } }, { kind: "system", reason: "seed history" }, { replace: true })
      // Seed an adoption secret and an open OAuth PKCE verifier.
      const adSealed = await ctx.sealField({ type: "adoption-secret", id: "adp_rot1/ref1/key" }, utf8("adp_secret_value"))
      ctx.sql.exec(
        "INSERT INTO adoption_batches(id, requester_member, requester_device, status, created_at, expires_at) VALUES ('adp_rot1','mem_member','dev_member','staged',?,?)",
        ctx.now(),
        ctx.now() + 3_600_000,
      )
      ctx.sql.exec(
        "INSERT INTO adoption_secrets(adoption, ref, field, root_version, wrapped_dek, ciphertext, length, prefix, fingerprint, fp_version, box_digest, dup_tag) VALUES ('adp_rot1','ref1','key',?,?,?,16,'adp_','fp_old',?,'bd','dt')",
        adSealed.rootVersion,
        adSealed.wrappedDek,
        adSealed.ciphertext,
        adSealed.rootVersion,
      )
      const vSealed = await ctx.sealField({ type: "workspace-oauth-verifier", id: "wcr_rot1" }, utf8("pkce_verifier_secret"))
      const payload = JSON.stringify({
        kind: "oauth",
        started: {
          account: "acc_owner",
          session: "ses_owner",
          epoch: 0,
          member: "mem_owner",
          stateHash: "sh",
          verifier: { root: vSealed.rootVersion, dek: base64UrlEncode(vSealed.wrappedDek), ct: base64UrlEncode(vSealed.ciphertext) },
        },
      })
      verifierCipherBefore = payload
      ctx.sql.exec(
        "INSERT INTO workspace_credential_requests(id, kind, slug, home, requester_member, status, payload, created_at, expires_at) VALUES ('wcr_rot1','oauth','gmail','{\"kind\":\"workspace\"}','mem_owner','open',?,?,?)",
        payload,
        ctx.now(),
        ctx.now() + 3_600_000,
      )

      const ring12 = JSON.stringify({ ...(JSON.parse(ctx.env.ROOT_KEYS) as Record<string, string>), "2": v2Key })
      const ctx12 = contextWithRootKeys(ctx, ring12)
      const rotated = await rotateWorkspaceRootKey(ctx12)
      expect(rotated.rootVersion).toBe(2)
      expect(rotated.verified).toBe(true)
      expect(rotated.rewrapped.itemSecrets).toBeGreaterThanOrEqual(1)
      expect(rotated.rewrapped.itemSecretHistory).toBeGreaterThanOrEqual(1)
      expect(rotated.rewrapped.adoptionSecrets).toBe(1)
      expect(rotated.rewrapped.oauthVerifiers).toBe(1)

      // Now verify decryption using ONLY v2 (v1 completely absent).
      const ring2Only = JSON.stringify({ "2": v2Key })
      const ctx2 = contextWithRootKeys(ctx, ring2Only)
      const record = items.getItem(ctx2, "rotatable-key")!
      expect(await items.openSecrets(ctx2, record)).toEqual({ key: "sk_live_second_secret_value_123456" })
      const histRow = ctx.sql.exec<{ root_version: number; wrapped_dek: ArrayBuffer; ciphertext: ArrayBuffer }>("SELECT root_version, wrapped_dek, ciphertext FROM item_secret_history WHERE item=? AND name='key'", itemId).one()
      expect(histRow.root_version).toBe(2)
      const histPlain = await ctx2.openField({ type: "item-secret", id: `${itemId}/key` }, { rootVersion: histRow.root_version, wrappedDek: new Uint8Array(histRow.wrapped_dek), ciphertext: new Uint8Array(histRow.ciphertext) })
      expect(new TextDecoder().decode(histPlain).length).toBeGreaterThan(0)
      const adRow = ctx.sql.exec<{ root_version: number; wrapped_dek: ArrayBuffer; ciphertext: ArrayBuffer }>("SELECT root_version, wrapped_dek, ciphertext FROM adoption_secrets WHERE adoption='adp_rot1'").one()
      expect(adRow.root_version).toBe(2)
      const adPlain = await ctx2.openField({ type: "adoption-secret", id: "adp_rot1/ref1/key" }, { rootVersion: adRow.root_version, wrappedDek: new Uint8Array(adRow.wrapped_dek), ciphertext: new Uint8Array(adRow.ciphertext) })
      expect(new TextDecoder().decode(adPlain)).toBe("adp_secret_value")
      const wcrRow = ctx.sql.exec<{ payload: string }>("SELECT payload FROM workspace_credential_requests WHERE id='wcr_rot1'").one()
      expect(wcrRow.payload).not.toBe(verifierCipherBefore)
      const parsed = JSON.parse(wcrRow.payload) as { started: { verifier: { root: number; dek: string; ct: string } } }
      expect(parsed.started.verifier.root).toBe(2)
      expect(ctx.sql.exec("SELECT action FROM audit WHERE action='vault.root_key_rotated'").toArray()).toHaveLength(1)

      // Read-only verifyOnly check decrypts every stored ciphertext under v2-only keys
      // without writing any duplicate vault.root_key_rotated audit row.
      const verifiedOnly = await rotateWorkspaceRootKey(ctx2, { verifyOnly: true })
      expect(verifiedOnly).toEqual({
        rootVersion: 2,
        rewrapped: { itemSecrets: 0, itemSecretHistory: 0, adoptionSecrets: 0, oauthVerifiers: 0 },
        verified: true,
      })
      expect(ctx.sql.exec("SELECT action FROM audit WHERE action='vault.root_key_rotated'").toArray()).toHaveLength(1)
    })
  })
})
