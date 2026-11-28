// The workspace home through worker.fetch: this workspace's Needs you rows first, then the Get
// started card in the viewer's variant (owners and admins four steps,
// members two, guests one with the admission sentence), each step done from
// what the viewer's own reads show, and the lists in counts. No overview
// read, no Recently card, no count the viewer may not read.
import { describe, expect, it } from "vitest"
import { HOME_READS } from "../src/routes/ui.ts"
import { body, workJourney, type Person } from "./e2e/workspace-journey.ts"

type Journey = Awaited<ReturnType<typeof workJourney>>
const HTML = { accept: "text/html" }

async function home(f: Journey, person: Person, slug = "northwind"): Promise<string> {
  const response = await f.request(`/w/${slug}/`, person, undefined, HTML)
  expect(response.status).toBe(200)
  return response.text()
}

// The steps in the Get started card, each with whether it is done.
function steps(page: string): [string, boolean][] {
  const card = /data-region="get-started"[\s\S]*?<\/section>/.exec(page)?.[0] ?? ""
  return [...card.matchAll(/<li class="get-started-item( done)?">[\s\S]*?<a href="[^"]*">([^<]+)<\/a>/g)].map((m) => [m[2] ?? "", m[1] !== undefined])
}

async function people(f: Journey) {
  const mia = await f.guest(f.alex, f.work, f.project.id, "Mia")
  await body(await f.memberChange(f.alex, f.work, mia.member!, "role", "member"))
  const tom = await f.guest(f.alex, f.work, f.project.id, "Tom")
  return { mia, tom }
}

describe("the workspace home", () => {
  it("reads only the inbox and the lists, with no overview and no Recently", () => {
    expect([...HOME_READS]).toEqual(["", "/inbox", "/devices", "/items", "/projects"])
  })

  it("gives an owner three steps, keeps completed steps visible with progress, and drops the card once all are done", async () => {
    const f = await workJourney()
    const fresh = await home(f, f.alex, "alex")
    expect(steps(fresh)).toEqual([["Connect an agent", false], ["Add or migrate your first credential", false], ["Invite your team or create a project", false]])
    expect(fresh).toContain("Three short steps. This card goes away when they are done.")
    expect(fresh).toContain("Follow https://docs.mehen.dev/setup.md to connect this machine to Mehen workspace alex at https://vault.test.")
    expect(fresh).toContain('data-region="get-started" data-workspace="' + f.personal.id + '"')
    expect(fresh).toContain('data-region="home-posture"')
    expect(fresh).toContain('data-region="origin-badge"')
    expect(fresh.indexOf('data-region="get-started"')).toBeLessThan(fresh.indexOf('data-region="home-needs"'))
    expect(fresh).not.toMatch(/Recently|\/overview|\/audit\?limit/)
    // In Northwind the project already exists, so step 3 is done; then enrol a machine and add a credential.
    expect(steps(await home(f, f.alex))).toEqual([["Connect an agent", false], ["Add or migrate your first credential", false], ["Invite your team or create a project", true]])
    await f.machine(f.alex, f.work)
    // Completed steps stay visible with their Done tick and progress bar until all steps finish.
    const connected = await home(f, f.alex)
    expect(steps(connected)).toEqual([["Connect an agent", true], ["Add or migrate your first credential", false], ["Invite your team or create a project", true]])
    expect(connected).toContain("2 of 3 done")
    expect(connected).toContain('data-pct="67"')
    await f.credential(f.alex, f.work, "home-key", { kind: "workspace" })
    const done = await home(f, f.alex)
    expect(done).not.toContain('data-region="get-started"')
    expect(done).toMatch(/<span>Credentials<\/span><\/span><b class="kpi-value">1<\/b>/)
    expect(done).toMatch(/<span>Machines<\/span><\/span><b class="kpi-value">1<\/b><span class="stat-note">1 yours<\/span>/)
    expect(done).toMatch(/<span>Projects<\/span><\/span><b class="kpi-value">1<\/b>/)
    expect(done).toMatch(/<span>People<\/span><\/span><b class="kpi-value">1<\/b>/)
  })

  it("gives a member two steps and a guest one with who admits its machine, and no People count to a guest", async () => {
    const f = await workJourney()
    const { mia, tom } = await people(f)
    await f.credential(f.alex, f.work, "alex-own", { kind: "member", member: await f.member(f.alex, f.work) })
    const member = await home(f, mia)
    expect(steps(member)).toEqual([["Connect an agent", false], ["Add or migrate your first credential", false]])
    expect(member).toContain("Two short steps.")
    expect(member).toMatch(/<span>People<\/span><\/span><b class="kpi-value">3<\/b>/)
    const guest = await home(f, tom)
    expect(steps(guest)).toEqual([["Connect an agent", false]])
    expect(guest).toContain("One step.")
    expect(guest).toContain("An owner, an admin or a manager of the shared project admits a guest&#39;s machine before it can use anything.")
    expect(guest).not.toMatch(/<span>People<\/span><\/span><b class="kpi-value">/)
    // Another member's machine never marks the viewer's own step done.
    await f.machine(f.alex, f.work)
    expect(steps(await home(f, mia))[0]).toEqual(["Connect an agent", false])
    await f.machine(mia, f.work)
    expect(steps(await home(f, mia))).toEqual([["Connect an agent", true], ["Add or migrate your first credential", false]])
  })

  it("shows this workspace's rows first with See all, and never another workspace's", async () => {
    const f = await workJourney()
    const empty = await home(f, f.alex)
    expect(empty).toContain("Nothing needs you here")
    const start = await f.startMachine(f.work)
    const page = await home(f, f.alex)
    expect(page).toContain(`href="/w/northwind/e/${start.started.enrolment}">Accept</a>`)
    expect(page).toContain('href="/w/northwind/pending">See all')
    expect(page).not.toContain(start.thumbprint)
    expect(page).not.toContain(start.started.code)
    expect(await home(f, f.alex, "alex")).not.toContain(start.started.enrolment)
    // The account-wide count is never drawn by the server.
    expect(page).toContain('<b class="count" data-region="pending-count" data-fill hidden></b>')
    expect(page).toContain('href="/needs-you"')
  })
})
