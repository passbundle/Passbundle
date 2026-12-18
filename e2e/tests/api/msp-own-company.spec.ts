// An MSP's own company (DESIGN.md, "Plans and billing", "An MSP's own
// company"): an MSP admin marks one client, whose seats are free in a month
// when the other clients bring enough.
//
// - Who may mark one and clear it: the MSP's admins alone, as a matrix.
// - What can't be marked, and that a refusal changes nothing.
// - Each change is in the MSP's Activity, and each client's own owners see
//   theirs and no other's.
// - The seats report and its CSV say where the month stands, and marking a
//   client now changes nothing about an earlier month.
// - Where plans aren't enforced, or the number of seats is 0, none of it
//   exists, and the report and its CSV are what they were.
//
// What a month is billed is in the server's unit tests, and the invoice's two
// lines are in invoices.spec.ts. The servers that enforce plans are the
// tests' own. Their clocks can't be moved, so last month's readings are
// written into their SQLite databases, as in msp-seats.spec.ts.
import { randomUUID } from "node:crypto";
import path from "node:path";

import { expect, test } from "@playwright/test";

import { ownCompanyOffServerPort, ownCompanyServerPort } from "../../paths.mjs";
import { type PlansServer, startPlansServer } from "../support/plans";

import { type MatrixRow, permissionMatrix } from "./matrix";
import { type Account, Api } from "./support";

// One server of each kind, whichever tests run.
test.describe.configure({ mode: "serial" });

const CSV = "Month,Through,Client,Seat-days,Days in month,Prorated seats,Peak,Today";

const ownCompany = (mspId: string) => `/api/keykeeper/msp/${mspId}/own-company`;

async function seats(api: Api, admin: Account, mspId: string, query = "") {
  const answer = await api.call(admin, "GET", `/api/keykeeper/msp/${mspId}/seats${query}`);
  expect(answer.status, JSON.stringify(answer.body)).toBe(200);
  return answer.body;
}

async function mark(api: Api, admin: Account, mspId: string, organizationId: string) {
  const answer = await api.call(admin, "PUT", ownCompany(mspId), { organizationId });
  expect(answer.status, JSON.stringify(answer.body)).toBe(200);
}

/** The month before this one (UTC), `YYYY-MM`, and its days. */
function lastMonth(): { month: string; days: number } {
  const now = new Date();
  const last = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 0));
  return { month: last.toISOString().slice(0, 7), days: last.getUTCDate() };
}

test.describe("where plans are enforced", () => {
  let server: PlansServer | undefined;

  test.use({ baseURL: `https://127.0.0.1:${ownCompanyServerPort}` });

  test.beforeAll(async ({ playwright }) => {
    test.setTimeout(120_000);
    // SQLite in either job: last month's readings are written into its file.
    server = await startPlansServer(playwright, ownCompanyServerPort, true, { KK_SQLITE: "1" });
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

  const marked = async ({ api, admin, mspId }: Context) => (await seats(api, admin, mspId)).ownCompany.id;

  const rows: MatrixRow<Actor, Context>[] = [
    {
      name: "mark a client as the MSP's own company",
      allowed: ["mspAdmin"],
      request: async (ctx) => {
        expect((await ctx.api.call(ctx.admin, "DELETE", ownCompany(ctx.mspId))).status).toBe(200);
        return {
          method: "PUT",
          path: ownCompany(ctx.mspId),
          data: { organizationId: ctx.orgId },
          check: async (allowed) => expect(await marked(ctx)).toBe(allowed ? ctx.orgId : null),
        };
      },
    },
    {
      name: "clear the MSP's own company",
      allowed: ["mspAdmin"],
      request: async (ctx) => {
        await mark(ctx.api, ctx.admin, ctx.mspId, ctx.orgId);
        return {
          method: "DELETE",
          path: ownCompany(ctx.mspId),
          check: async (allowed) => expect(await marked(ctx)).toBe(allowed ? null : ctx.orgId),
        };
      },
    },
    {
      name: "see where the MSP's own company stands, in the seats report",
      allowed: ["mspAdmin"],
      request: async ({ mspId }) => ({ method: "GET", path: `/api/keykeeper/msp/${mspId}/seats` }),
    },
  ];

  test.describe("permissions", () => {
    permissionMatrix<Actor, Context>(
      ACTORS,
      async (api) => {
        const admin = await api.account("own-company-admin");
        const mspId = await api.msp(admin, "Northwind IT");
        const orgId = await api.client(admin, mspId, "Northwind");
        const technician = await api.account("own-company-tech");
        await api.addStaff(admin, mspId, technician, "technician");
        const other = await api.account("own-company-other");
        await api.msp(other, "Contoso IT");
        const [owner, clientAdmin, user] = [
          await api.account("own-company-owner"),
          await api.account("own-company-client-admin"),
          await api.account("own-company-user"),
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
          stranger: await api.account("own-company-stranger"),
          anonymous: null,
        };
        return { ctx: { api, mspId, orgId, admin }, callers };
      },
      rows,
      ownCompanyServerPort,
    );
  });

  test("everyone else gets 404, never 403, which would sign the web vault out", async ({ request }) => {
    const api = new Api(request);
    const admin = await api.account("own-company-404");
    const mspId = await api.msp(admin, "Northwind IT");
    const orgId = await api.client(admin, mspId, "Northwind");
    const technician = await api.account("own-company-404-tech");
    await api.addStaff(admin, mspId, technician, "technician");
    for (const caller of [technician, await api.account("own-company-404-stranger")]) {
      for (const [method, data] of [["PUT", { organizationId: orgId }], ["DELETE", undefined]] as const) {
        const refused = await api.call(caller, method, ownCompany(mspId), data);
        expect([refused.status, refused.body?.message]).toEqual([404, "MSP not found"]);
      }
    }
  });

  test("a client of another MSP, one that pays directly, and one that revoked the admin can't be marked, and nothing changes", async ({
    request,
  }) => {
    test.setTimeout(120_000);
    const api = new Api(request);
    const admin = await api.account("own-company-refused");
    const mspId = await api.msp(admin, "Northwind IT");
    const kept = await api.client(admin, mspId, "Northwind");
    await mark(api, admin, mspId, kept);

    const other = await api.account("own-company-refused-other");
    const theirs = await api.client(other, await api.msp(other, "Contoso IT"), "Their Client");
    for (const organizationId of [theirs, randomUUID()]) {
      const refused = await api.call(admin, "PUT", ownCompany(mspId), { organizationId });
      expect([refused.status, refused.body?.message]).toEqual([404, "Client not found"]);
    }

    // One the MSP chose to have pay directly isn't in the pool (DESIGN.md,
    // "Who pays for a client").
    const direct = await api.client(admin, mspId, "Direct Dental");
    const billing = await api.call(admin, "PUT", `/api/keykeeper/msp/${mspId}/clients/${direct}/billing`, {
      clientPays: true,
    });
    expect(billing.status, JSON.stringify(billing.body)).toBe(200);
    const paysDirectly = await api.call(admin, "PUT", ownCompany(mspId), { organizationId: direct });
    expect([paysDirectly.status, paysDirectly.body?.message]).toEqual([
      400,
      "Direct Dental pays for PassBundle directly, so it can't be your own company: your pool doesn't cover it.",
    ]);
    // Nor is it offered: the report lists it, paying directly, with nothing to mark.
    const listed = (await seats(api, admin, mspId)).clients;
    expect(listed.map((c: { name: string }) => c.name)).toEqual(["Direct Dental", "Northwind"]);
    expect(listed[0]).toMatchObject({ paysDirectly: true, seatDays: 0, today: 0 });
    expect(listed[0].markCounts).toBeUndefined();
    expect(typeof listed[1].markCounts).toBe("boolean");

    // One where the admin has no place of their own any more.
    const revoking = await api.client(admin, mspId, "Revoking Co");
    const itsOwner = await api.account("own-company-refused-revoking");
    await api.addMember(admin, revoking, itsOwner, "owner");
    const members = await api.members(itsOwner, revoking);
    const place = members.find((m: { email: string }) => m.email.toLowerCase() === admin.email.toLowerCase())!;
    const revoked = await api.call(itsOwner, "PUT", `/api/organizations/${revoking}/users/${place.id}/revoke`);
    expect(revoked.status, JSON.stringify(revoked.body)).toBe(200);
    const noPlace = await api.call(admin, "PUT", ownCompany(mspId), { organizationId: revoking });
    expect(noPlace.status).toBe(400);
    expect(noPlace.body.message).toContain("You don't have access to Revoking Co yourself");

    expect((await seats(api, admin, mspId)).ownCompany.id).toBe(kept);
  });

  test("marking, changing, and clearing it are in the MSP's Activity, and each client's owners see their own", async ({ request }) => {
    test.setTimeout(120_000);
    const api = new Api(request);
    const admin = await api.account("own-company-log");
    const mspId = await api.msp(admin, "Northwind IT");
    const [first, second] = [await api.client(admin, mspId, "Northwind"), await api.client(admin, mspId, "Acme")];
    const owners = [await api.account("own-company-log-first"), await api.account("own-company-log-second")];
    await api.addMember(admin, first, owners[0], "owner");
    await api.addMember(admin, second, owners[1], "owner");

    await mark(api, admin, mspId, first);
    // The client that's marked already: nothing changes, and nothing's logged.
    await mark(api, admin, mspId, first);
    await mark(api, admin, mspId, second);
    for (let i = 0; i < 2; i++) {
      expect((await api.call(admin, "DELETE", ownCompany(mspId))).status).toBe(200);
    }

    const ours = (entries: { event: string }[]) => entries.filter((e) => e.event.startsWith("own_company_")).reverse();
    const activity = await api.call(admin, "GET", `/api/keykeeper/msp/${mspId}/events`);
    expect(activity.status, JSON.stringify(activity.body)).toBe(200);
    expect(
      ours(activity.body.data).map((e: any) => [e.event, e.organizationName, e.actorEmail]),
    ).toEqual([
      ["own_company_marked", "Northwind", admin.email],
      ["own_company_cleared", "Northwind", admin.email],
      ["own_company_marked", "Acme", admin.email],
      ["own_company_cleared", "Acme", admin.email],
    ]);
    for (const [owner, orgId] of [[owners[0], first], [owners[1], second]] as const) {
      const seen = await api.call(owner, "GET", `/api/keykeeper/organizations/${orgId}/msp/activity`);
      expect(seen.status, JSON.stringify(seen.body)).toBe(200);
      expect(ours(seen.body.data).map((e: any) => [e.event, e.actorEmail])).toEqual([
        ["own_company_marked", admin.email],
        ["own_company_cleared", admin.email],
      ]);
      expect(JSON.stringify(seen.body)).not.toContain(orgId === first ? "Acme" : second);
    }
  });

  test("the seats report and its CSV say where the month stands, and marking one now changes nothing about last month", async ({
    request,
  }) => {
    test.setTimeout(120_000);
    const api = new Api(request);
    const admin = await api.account("own-company-report");
    const mspId = await api.msp(admin, "Northwind IT");
    const [own, acme] = [await api.client(admin, mspId, "Northwind"), await api.client(admin, mspId, "Acme")];
    for (const name of ["own-company-ana", "own-company-ben"]) {
      await api.addMember(admin, acme, await api.account(name), "user");
    }
    // No trial, so every day is billed.
    await server!.operator.setPlan("msps", mspId, { plan: "msp", standing: "open", renews: true, billed: "by_the_day" });

    // The MSP and its clients were made today: whichever is marked, the month
    // can count for it.
    const before = await seats(api, admin, mspId);
    expect(before.ownCompany).toMatchObject({ id: null, name: null, counts: false, seatsNeeded: 50, ratio: 5, freeDays: 0 });
    expect(before.clients.map((c: any) => [c.name, c.markCounts])).toEqual([["Acme", true], ["Northwind", true]]);
    await mark(api, admin, mspId, own);
    const { ownCompany: now, daysInMonth, through } = await seats(api, admin, mspId);
    // Two seats, today and each day left.
    const rounded = (seatDays: number) => Math.floor((200 * seatDays + daysInMonth) / (2 * daysInMonth)) / 100;
    const daysWithToday = daysInMonth - Number(through.slice(8)) + 1;
    expect(now).toEqual({
      id: own,
      name: "Northwind",
      counts: true,
      seatsNeeded: 50,
      ratio: 5,
      freeDays: 0,
      otherSeats: rounded(2),
      otherSeatsExpected: rounded(2 * daysWithToday),
      seats: 0,
      freeSeats: 0,
    });
    const thisCsv = await api.call(admin, "GET", `/api/keykeeper/msp/${mspId}/seats?format=csv`);
    expect(thisCsv.body).toContain(`${CSV},Own company,Free seats,Other clients' seats,Seats needed\r\n`);

    // Last month as the server would have read it: 51 seats, and 12 of its
    // own, marked on every reading. 51 / 5 is 10.2: the rest are billed.
    const { month, days } = lastMonth();
    const { DatabaseSync } = await import("node:sqlite");
    const db = new DatabaseSync(path.join(server!.dataDir, "db.sqlite3"));
    try {
      db.exec("PRAGMA busy_timeout = 5000");
      const insert = db.prepare(
        "INSERT INTO msp_client_seats (msp_uuid, org_uuid, day, seats, org_name, own_company) VALUES (?, ?, ?, ?, ?, ?)",
      );
      for (let d = 1; d <= days; d++) {
        const on = `${month}-${String(d).padStart(2, "0")}`;
        insert.run(mspId, acme, on, 51, "Acme", 0);
        insert.run(mspId, own, on, 12, "Northwind", 1);
      }
    } finally {
      db.close();
    }
    const freeDays = Math.floor((51 * days) / 5);
    const freeSeats = Math.floor((200 * freeDays + days) / (2 * days)) / 100;
    const last = await seats(api, admin, mspId, `?month=${month}`);
    expect(last.ownCompany).toEqual({
      id: own,
      name: "Northwind",
      counts: true,
      seatsNeeded: 50,
      ratio: 5,
      freeDays: 0,
      otherSeats: 51,
      otherSeatsExpected: null,
      seats: 12,
      freeSeats,
    });
    expect(last.clients.every((c: object) => !("markCounts" in c))).toBe(true);
    const csv = async () => (await api.call(admin, "GET", `/api/keykeeper/msp/${mspId}/seats?month=${month}&format=csv`)).body;
    const lastCsv = await csv();
    expect(String(lastCsv).replace("﻿", "")).toBe(
      [
        `${CSV},Own company,Free seats,Other clients' seats,Seats needed`,
        `${month},${month}-${days},Acme,${51 * days},${days},51.00,51,,,,,`,
        `${month},${month}-${days},Northwind,${12 * days},${days},12.00,12,,yes,${freeSeats.toFixed(2)},,`,
        `${month},${month}-${days},Total,${63 * days},${days},63.00,63,,,${freeSeats.toFixed(2)},51.00,50`,
        "",
      ].join("\r\n"),
    );

    // Marking another, and clearing it, changes this month and not last month.
    await mark(api, admin, mspId, acme);
    expect((await seats(api, admin, mspId)).ownCompany).toMatchObject({ id: acme, seats: rounded(2), otherSeats: 0 });
    expect(await seats(api, admin, mspId, `?month=${month}`)).toEqual(last);
    expect((await api.call(admin, "DELETE", ownCompany(mspId))).status).toBe(200);
    expect(await seats(api, admin, mspId, `?month=${month}`)).toEqual(last);
    expect(await csv()).toBe(lastCsv);
  });
});

/**
 * Nothing of it on a server: the routes are 404 for the MSP's own admin, and
 * the report and CSV don't mention it. Where plans are enforced, each client
 * in the report also says whether it pays directly (DESIGN.md, "Who pays for
 * a client"), which has nothing to do with an MSP's own company.
 */
async function isOff(api: Api, plansEnforced: boolean) {
  const admin = await api.account("own-company-off");
  const mspId = await api.msp(admin, "Northwind IT");
  const orgId = await api.client(admin, mspId, "Northwind");
  for (const [method, data] of [["PUT", { organizationId: orgId }], ["DELETE", undefined]] as const) {
    const refused = await api.call(admin, method, ownCompany(mspId), data);
    expect([refused.status, refused.body?.message]).toEqual([404, "MSP not found"]);
  }
  const report = await seats(api, admin, mspId);
  expect(Object.keys(report).sort()).toEqual(["clients", "daysInMonth", "month", "months", "thisMonth", "through", "totals"]);
  expect(Object.keys(report.clients[0]).sort()).toEqual(
    plansEnforced
      ? ["current", "id", "most", "name", "paysDirectly", "prorated", "seatDays", "today"]
      : ["current", "id", "most", "name", "prorated", "seatDays", "today"],
  );
  const csv = await api.call(admin, "GET", `/api/keykeeper/msp/${mspId}/seats?format=csv`);
  expect(String(csv.body).replace("﻿", "").split("\r\n")[0]).toBe(CSV);
}

test("where plans aren't enforced, there's nothing to mark, and the seats report and its CSV are what they were", async ({ request }) => {
  await isOff(new Api(request), false);
});

test.describe("where plans are enforced and the number of seats is 0", () => {
  let server: PlansServer | undefined;

  test.use({ baseURL: `https://127.0.0.1:${ownCompanyOffServerPort}` });

  test.beforeAll(async ({ playwright }) => {
    test.setTimeout(120_000);
    server = await startPlansServer(playwright, ownCompanyOffServerPort, true, { KK_MSP_OWN_COMPANY_SEATS: "0" });
  });

  test.afterAll(async () => {
    await server?.stop();
  });

  test("there's nothing to mark there either", async ({ request }) => {
    await isOff(new Api(request), true);
  });
});
