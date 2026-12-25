// Who pays for an MSP's client (DESIGN.md, "MSP console", "Who pays for a
// client"; the owner's answer to decision 14, December 6, 2026): a setting
// per client in the MSP's own console, "Billed to our pool" by default or
// "The client pays directly", which only the MSP's admins set.
//
// - Who may set it: the MSP's admins alone, as a matrix. Everyone else gets
//   404, never 403, which would sign the web vault out.
// - Every client starts on the pool: one the console made, and one that
//   joined with a code.
// - Who's billed: on the pool, the client's plan says the MSP covers it, the
//   MSP's admins manage it, and its own owners can't pay for it. Paying
//   directly, its own plan applies (with none, its trial starts then, once),
//   and its own owners manage it and, with a provider set, pay for it.
// - The seats report counts none of its seats while it pays directly, and
//   the MSP's own company stays in the pool.
// - Each change is in the MSP's Activity and the client's own view.
// - Where plans aren't enforced, there's no such setting.
//
// The server that enforces plans is the tests' own, with the billing
// stand-in named as its payment provider (`BILLING_PROVIDER=standin`, at a
// loopback address), so `canPay` is what it would be on the hosted service.
// Nothing here asks the provider anything: who may pay is the server's own
// answer.
import { randomBytes, randomUUID } from "node:crypto";

import { expect, test } from "@playwright/test";

import { billingChoiceOffServerPort, billingChoiceServerPort, billingChoiceStandinPort } from "../../paths.mjs";
import { DAY, type PlansServer, startPlansServer } from "../support/plans";

import { type MatrixRow, permissionMatrix } from "./matrix";
import { type Account, Api } from "./support";

// One server of each kind, whichever tests run.
test.describe.configure({ mode: "serial" });

/** The run's made-up provider secrets, kept in memory only. */
const made = (prefix: string) => `${prefix}${randomBytes(18).toString("base64url")}`;

const billing = (mspId: string, orgId: string) => `/api/keykeeper/msp/${mspId}/clients/${orgId}/billing`;

/** Who pays for each of the MSP's clients, as its console's list says. */
async function clientPays(api: Api, admin: Account, mspId: string): Promise<Record<string, boolean | null>> {
  const msp = await api.call(admin, "GET", `/api/keykeeper/msp/${mspId}`);
  expect(msp.status, JSON.stringify(msp.body)).toBe(200);
  return Object.fromEntries(
    (msp.body.clients as { name: string; clientPays: boolean | null }[]).map((c) => [c.name, c.clientPays]),
  );
}

async function setPays(api: Api, admin: Account, mspId: string, orgId: string, pays: boolean) {
  const answer = await api.call(admin, "PUT", billing(mspId, orgId), { clientPays: pays });
  expect(answer.status, JSON.stringify(answer.body)).toBe(200);
  expect(answer.body).toEqual({ organizationId: orgId, clientPays: pays });
}

/** An organization's plan as someone's sync carries it. */
async function planInSync(api: Api, account: Account, orgId: string) {
  const sync = await api.call(account, "GET", "/api/sync?excludeDomains=true");
  expect(sync.status, JSON.stringify(sync.body)).toBe(200);
  const org = sync.body.profile.organizations.find((o: { id: string }) => o.id === orgId);
  expect(org, `organization ${orgId} in the sync of ${account.email}`).toBeTruthy();
  return org.keykeeperPlan;
}

/** The MSP's Activity entries about who pays, oldest first. */
async function billingActivity(api: Api, admin: Account, mspId: string): Promise<[string, string][]> {
  const events = await api.call(admin, "GET", `/api/keykeeper/msp/${mspId}/events`);
  expect(events.status, JSON.stringify(events.body)).toBe(200);
  return (events.body.data as { event: string; organizationName: string }[])
    .filter((e) => e.event === "client_billed_to_pool" || e.event === "client_pays_directly")
    .map((e): [string, string] => [e.event, e.organizationName])
    .reverse();
}

test.describe("where plans are enforced", () => {
  let server: PlansServer | undefined;

  test.use({ baseURL: `https://127.0.0.1:${billingChoiceServerPort}` });

  test.beforeAll(async ({ playwright }) => {
    test.setTimeout(120_000);
    server = await startPlansServer(playwright, billingChoiceServerPort, true, {
      KK_BILLING_PROVIDER: "standin",
      KK_BILLING_API_BASE: `http://127.0.0.1:${billingChoiceStandinPort}`,
      KK_BILLING_API_KEY: made("sk_test_"),
      KK_BILLING_WEBHOOK_SECRET: made("whsec_"),
    });
  });

  test.afterAll(async () => {
    await server?.stop();
  });

  const ACTORS = [
    "mspAdmin",
    "technician",
    "otherMspAdmin",
    "clientOwner",
    "clientAdmin",
    "clientUser",
    "stranger",
    "anonymous",
  ] as const;
  type Actor = (typeof ACTORS)[number];
  type Context = { api: Api; mspId: string; orgId: string; admin: Account };

  const rows: MatrixRow<Actor, Context>[] = [
    {
      name: "set a client to pay directly",
      allowed: ["mspAdmin"],
      request: async (ctx) => {
        await setPays(ctx.api, ctx.admin, ctx.mspId, ctx.orgId, false);
        return {
          method: "PUT",
          path: billing(ctx.mspId, ctx.orgId),
          data: { clientPays: true },
          check: async (allowed) =>
            expect((await clientPays(ctx.api, ctx.admin, ctx.mspId)).Northwind).toBe(allowed),
        };
      },
    },
    {
      name: "set a client to be billed to the MSP's pool",
      allowed: ["mspAdmin"],
      request: async (ctx) => {
        await setPays(ctx.api, ctx.admin, ctx.mspId, ctx.orgId, true);
        return {
          method: "PUT",
          path: billing(ctx.mspId, ctx.orgId),
          data: { clientPays: false },
          check: async (allowed) =>
            expect((await clientPays(ctx.api, ctx.admin, ctx.mspId)).Northwind).toBe(!allowed),
        };
      },
    },
  ];

  test.describe("permissions", () => {
    permissionMatrix<Actor, Context>(
      ACTORS,
      async (api) => {
        const admin = await api.account("billing-choice-admin");
        const mspId = await api.msp(admin, "Northwind IT");
        const orgId = await api.client(admin, mspId, "Northwind");
        const technician = await api.account("billing-choice-tech");
        await api.addStaff(admin, mspId, technician, "technician");
        const other = await api.account("billing-choice-other");
        await api.msp(other, "Contoso IT");
        const [owner, clientAdmin, user] = [
          await api.account("billing-choice-owner"),
          await api.account("billing-choice-client-admin"),
          await api.account("billing-choice-user"),
        ];
        await api.addMember(admin, orgId, owner, "owner");
        await api.addMember(admin, orgId, clientAdmin, "admin");
        await api.addMember(admin, orgId, user, "user");
        const callers: Record<Actor, Account | null> = {
          mspAdmin: admin,
          technician,
          otherMspAdmin: other,
          clientOwner: owner,
          clientAdmin,
          clientUser: user,
          stranger: await api.account("billing-choice-stranger"),
          anonymous: null,
        };
        return { ctx: { api, mspId, orgId, admin }, callers };
      },
      rows,
      billingChoiceServerPort,
    );
  });

  test("everyone else gets 404, never 403, which would sign the web vault out", async ({ request }) => {
    const api = new Api(request);
    const admin = await api.account("billing-choice-404");
    const mspId = await api.msp(admin, "Northwind IT");
    const orgId = await api.client(admin, mspId, "Northwind");
    const technician = await api.account("billing-choice-404-tech");
    await api.addStaff(admin, mspId, technician, "technician");
    const owner = await api.account("billing-choice-404-owner");
    await api.addMember(admin, orgId, owner, "owner");
    for (const caller of [technician, owner, await api.account("billing-choice-404-stranger")]) {
      const refused = await api.call(caller, "PUT", billing(mspId, orgId), { clientPays: true });
      expect([refused.status, refused.body?.message]).toEqual([404, "MSP not found"]);
    }
    // Another MSP's admin, through their own MSP, and an organization that isn't anyone's.
    const other = await api.account("billing-choice-404-other");
    const contoso = await api.msp(other, "Contoso IT");
    for (const [caller, msp, org] of [
      [other, contoso, orgId],
      [admin, mspId, randomUUID()],
    ] as const) {
      const refused = await api.call(caller, "PUT", billing(msp, org), { clientPays: true });
      expect([refused.status, refused.body?.message]).toEqual([404, "Client not found"]);
    }
    expect((await clientPays(api, admin, mspId)).Northwind).toBe(false);
  });

  test("every client starts on the pool, and paying directly puts its own plan in force, with one trial", async ({
    request,
  }) => {
    test.setTimeout(120_000);
    const api = new Api(request);
    const admin = await api.account("billing-choice-who");
    const mspId = await api.msp(admin, "Northwind IT");
    const acme = await api.client(admin, mspId, "Acme Dental");
    const owner = await api.account("billing-choice-who-owner");
    await api.addMember(admin, acme, owner, "owner");

    // One that joined with a code starts on the pool too.
    const bakerOwner = await api.account("billing-choice-who-baker");
    const baker = await api.organization(bakerOwner, "Baker Law");
    const code = await api.call(admin, "POST", `/api/keykeeper/msp/${mspId}/link-codes`, {});
    expect(code.status, JSON.stringify(code.body)).toBe(200);
    const link = await api.call(bakerOwner, "POST", `/api/keykeeper/organizations/${baker}/msp/link`, {
      code: code.body.code,
    });
    expect(link.status, JSON.stringify(link.body)).toBe(200);
    expect(await clientPays(api, admin, mspId)).toEqual({ "Acme Dental": false, "Baker Law": false });
    for (const [who, org] of [
      [owner, acme],
      [bakerOwner, baker],
    ] as const) {
      expect(await planInSync(api, who, org)).toMatchObject({
        coveredBy: { id: mspId, name: "Northwind IT" },
        canManage: false,
        canPay: false,
      });
    }
    // The MSP's admins manage a covered client's plan; its own owners don't.
    const asked = `/api/keykeeper/plan?organization=${acme}`;
    expect((await api.call(admin, "GET", asked)).status).toBe(200);
    expect((await api.call(owner, "GET", asked)).status).toBe(404);

    // The client pays directly: its own plan, a trial from now with none of
    // its own, which its own owners manage and can pay for.
    const before = Date.now();
    await setPays(api, admin, mspId, acme, true);
    const after = Date.now();
    const own = await planInSync(api, owner, acme);
    expect(own).toMatchObject({ plan: "business", state: "trial", coveredBy: null, canManage: true, canPay: true });
    const trialEnds = new Date(own.freeUntil).getTime();
    // PLAN_TRIAL_DAYS as the server ships it: 60 days.
    expect(trialEnds).toBeGreaterThanOrEqual(before - 1000 + 60 * DAY);
    expect(trialEnds).toBeLessThanOrEqual(after + 1000 + 60 * DAY);
    expect((await api.call(owner, "GET", asked)).status).toBe(200);
    // The MSP's admins are owners of every client, so they still see it.
    expect((await api.call(admin, "GET", asked)).status).toBe(200);
    // Baker is still on the pool.
    expect(await clientPays(api, admin, mspId)).toEqual({ "Acme Dental": true, "Baker Law": false });

    // Saving what it has changes nothing and logs nothing.
    await setPays(api, admin, mspId, acme, true);

    // Back on the pool, its own plan is kept and unused.
    await setPays(api, admin, mspId, acme, false);
    expect(await planInSync(api, owner, acme)).toMatchObject({
      coveredBy: { id: mspId, name: "Northwind IT" },
      canManage: false,
      canPay: false,
    });
    // Paying directly again starts no second trial.
    await setPays(api, admin, mspId, acme, true);
    expect((await planInSync(api, owner, acme)).freeUntil).toBe(own.freeUntil);

    // The MSP's Activity, and the client's own view, say who changed it.
    expect(await billingActivity(api, admin, mspId)).toEqual([
      ["client_pays_directly", "Acme Dental"],
      ["client_billed_to_pool", "Acme Dental"],
      ["client_pays_directly", "Acme Dental"],
    ]);
    const seen = await api.call(owner, "GET", `/api/keykeeper/organizations/${acme}/msp/activity`);
    expect(seen.status, JSON.stringify(seen.body)).toBe(200);
    expect(
      (seen.body.data as { event: string; actorEmail: string }[])
        .filter((e) => e.event.startsWith("client_billed") || e.event.startsWith("client_pays"))
        .map((e) => [e.event, e.actorEmail.toLowerCase()]),
    ).toEqual([
      ["client_pays_directly", admin.email.toLowerCase()],
      ["client_billed_to_pool", admin.email.toLowerCase()],
      ["client_pays_directly", admin.email.toLowerCase()],
    ]);
    const bakerSees = await api.call(bakerOwner, "GET", `/api/keykeeper/organizations/${baker}/msp/activity`);
    expect(bakerSees.status, JSON.stringify(bakerSees.body)).toBe(200);
    expect(
      (bakerSees.body.data as { event: string }[]).filter(
        (e) => e.event.startsWith("client_billed") || e.event.startsWith("client_pays"),
      ),
    ).toEqual([]);
  });

  test("the seats report counts none of a client's seats while it pays directly, and the own company stays in the pool", async ({
    request,
  }) => {
    test.setTimeout(120_000);
    const api = new Api(request);
    const admin = await api.account("billing-choice-seats");
    const mspId = await api.msp(admin, "Northwind IT");
    const acme = await api.client(admin, mspId, "Acme Dental");
    const northwind = await api.client(admin, mspId, "Northwind");
    for (const [org, name] of [
      [acme, "ana"],
      [acme, "ben"],
      [northwind, "cy"],
    ] as const) {
      await api.addMember(admin, org, await api.account(`billing-choice-seats-${name}`), "user");
    }
    const today = async () => {
      const seats = await api.call(admin, "GET", `/api/keykeeper/msp/${mspId}/seats`);
      expect(seats.status, JSON.stringify(seats.body)).toBe(200);
      return Object.fromEntries(
        (seats.body.clients as { name: string; today: number; paysDirectly: boolean }[]).map((c) => [
          c.name,
          [c.today, c.paysDirectly],
        ]),
      );
    };
    expect(await today()).toEqual({ "Acme Dental": [2, false], Northwind: [1, false] });
    await setPays(api, admin, mspId, acme, true);
    expect(await today()).toEqual({ "Acme Dental": [0, true], Northwind: [1, false] });
    await setPays(api, admin, mspId, acme, false);
    expect(await today()).toEqual({ "Acme Dental": [2, false], Northwind: [1, false] });

    // The MSP's own company can't be set to pay directly.
    const marked = await api.call(admin, "PUT", `/api/keykeeper/msp/${mspId}/own-company`, { organizationId: northwind });
    expect(marked.status, JSON.stringify(marked.body)).toBe(200);
    const refused = await api.call(admin, "PUT", billing(mspId, northwind), { clientPays: true });
    expect([refused.status, refused.body?.message]).toEqual([
      400,
      "Northwind is marked as your own company, so it's billed to your pool. Choose another own company, or none, under Seats first.",
    ]);
    expect((await clientPays(api, admin, mspId)).Northwind).toBe(false);
  });
});

test.describe("where plans aren't enforced", () => {
  let server: PlansServer | undefined;

  test.use({ baseURL: `https://127.0.0.1:${billingChoiceOffServerPort}` });

  test.beforeAll(async ({ playwright }) => {
    test.setTimeout(120_000);
    server = await startPlansServer(playwright, billingChoiceOffServerPort, false);
  });

  test.afterAll(async () => {
    await server?.stop();
  });

  test("there's no such setting, and the console's list doesn't mention it", async ({ request }) => {
    const api = new Api(request);
    const admin = await api.account("billing-choice-off");
    const mspId = await api.msp(admin, "Northwind IT");
    const orgId = await api.client(admin, mspId, "Northwind");
    const refused = await api.call(admin, "PUT", billing(mspId, orgId), { clientPays: true });
    expect([refused.status, refused.body?.message]).toEqual([404, "MSP not found"]);
    expect(await clientPays(api, admin, mspId)).toEqual({ Northwind: null });
  });
});
