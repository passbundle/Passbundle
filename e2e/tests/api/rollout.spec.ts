// The Rollout page (DESIGN.md, "Rollout"): who's invited, waiting, and
// joined, who signed in on the extension, the desktop app, and a phone, who's
// using it, who stopped (nothing for 14 days or more), and who never started,
// worked out by the server from what it already keeps: memberships, devices,
// and the organization's own event log. Owners, admins, and custom roles with
// Access reports see it, and a reports-only role opens no item; everyone else
// gets 404. An MSP's staff see the clients they reach, never the MSP's own
// people, and nobody else gets anything from the MSP's route. A row says
// nothing about an account until its person is let in.
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { expect, test } from "@playwright/test";

import { port } from "../../paths.mjs";

import { type Account, Api, encString } from "./support";

type Person = {
  memberId: string;
  name: string | null;
  email: string | null;
  status: string;
  joinedAt: string | null;
  lastActiveAt: string | null;
  lastAction: { type: number; at: string } | null;
  devices: { type: number; kind: string; lastSeenAt: string }[] | null;
  twoStep: boolean | null;
  wayBack: { organization: boolean; code: boolean; strict: boolean } | null;
};

const page = (api: Api, who: Account | null, orgId: string) =>
  api.call(who, "GET", `/api/keykeeper/organizations/${orgId}/rollout`);
const mspPage = (api: Api, who: Account | null, mspId: string) =>
  api.call(who, "GET", `/api/keykeeper/msp/${mspId}/rollout`);

/** A login of the organization's, in this shared folder. */
async function orgLogin(api: Api, owner: Account, orgId: string, collectionId: string) {
  const created = await api.call(owner, "POST", "/api/ciphers/create", {
    cipher: {
      type: 1,
      name: encString("rollout-login"),
      notes: null,
      login: { username: encString("username"), password: encString("password"), uris: null, totp: null },
      organizationId: orgId,
      encryptedFor: owner.userId,
      favorite: false,
      reprompt: 0,
      fields: [],
    },
    collectionIds: [collectionId],
  });
  expect(created.status, JSON.stringify(created.body)).toBe(200);
  return created.body.id as string;
}

/** Gives these members Can edit in a shared folder, as its owner. */
async function giveFolder(api: Api, owner: Account, orgId: string, collectionId: string, memberIds: string[]) {
  const given = await api.call(owner, "PUT", `/api/organizations/${orgId}/collections/${collectionId}`, {
    name: encString("folder"),
    groups: [],
    users: memberIds.map((id) => ({ id, readOnly: false, hidePasswords: false, manage: false })),
  });
  expect(given.status, JSON.stringify(given.body)).toBe(200);
}

/** What an app sends when someone uses one of the organization's items, dated as the app dates it. */
async function used(api: Api, who: Account, type: number, cipherId: string, orgId: string, date: Date) {
  const sent = await api.call(who, "POST", "/events/collect", [
    { type, cipherId, organizationId: orgId, date: date.toISOString() },
  ]);
  expect(sent.status, JSON.stringify(sent.body)).toBe(200);
}

/** A sign-in from an app of this kind (upstream's device types), on a new device. */
async function signInOn(api: Api, who: Account, deviceType: number) {
  const signedIn = await api.signIn(who.email, who.password, { deviceType: String(deviceType) });
  expect(signedIn.status, JSON.stringify(signedIn.body)).toBe(200);
}

const daysAgo = (days: number) => new Date(Date.now() - days * 86_400_000);

/**
 * Moves the events `where` picks this many days back in the test server's
 * SQLite database, as if they'd happened then: its clock can't be moved.
 * Answers how many moved, or null on PostgreSQL (KK_DATABASE_URL), where
 * tests leave this out.
 */
async function moveBack(where: string, id: string, days: number): Promise<number | null> {
  if (process.env.KK_DATABASE_URL) {
    return null;
  }
  const data = fs.readFileSync(path.join(os.tmpdir(), `keykeeper-e2e-data-${port}`), "utf8");
  const { DatabaseSync } = await import("node:sqlite");
  const db = new DatabaseSync(path.join(data, "db.sqlite3"));
  try {
    db.exec("PRAGMA busy_timeout = 5000");
    const moved = db
      .prepare(`UPDATE event SET event_date = strftime('%Y-%m-%d %H:%M:%f', event_date, ?) WHERE ${where}`)
      .run(`-${days} days`, id);
    return Number(moved.changes);
  } finally {
    db.close();
  }
}

test("an organization's page counts its people, their devices, and who's using it, stopped, or never started", async ({
  request,
}) => {
  test.setTimeout(180_000);
  const api = new Api(request);
  const [owner, ana, ben, cy, eve, fay] = await Promise.all(
    ["Owner", "Ana", "Ben", "Cy", "Eve", "Fay"].map((name) => api.account(`Rollout${name}`)),
  );
  // Devices signed in before joining: they count as set up, and aren't
  // activity in the organization. Ana has the extension, Ben a phone, Cy the
  // Mac app and two-step login.
  await signInOn(api, ana, 2);
  await signInOn(api, ben, 0);
  await signInOn(api, cy, 7);
  await api.giveAuthenticator(cy);
  // Eve's account has the extension and two-step login too, but she isn't let
  // in: her row says nothing of it.
  await signInOn(api, eve, 2);
  await api.giveAuthenticator(eve);

  const orgId = await api.organization(owner, `Acme Dental ${randomUUID().slice(0, 6)}`);
  const anaId = await api.addMember(owner, orgId, ana, "user");
  const benId = await api.addMember(owner, orgId, ben, "user");
  const cyId = await api.addMember(owner, orgId, cy, "user");
  await api.addMember(owner, orgId, fay, "user");
  // Eve accepted and waits to be let in; someone without an account is invited.
  await api.addMember(owner, orgId, eve, "user", { confirm: false });
  const invitedEmail = `rollout-invited-${randomUUID().slice(0, 8)}@api.example.test`;
  const invited = await api.call(owner, "POST", `/api/organizations/${orgId}/users/invite`, {
    emails: [invitedEmail],
    type: 2,
    collections: [],
    groups: [],
    permissions: {},
  });
  expect(invited.status, JSON.stringify(invited.body)).toBe(200);

  // Two logins in a shared folder (and a note, which isn't a login).
  const folder = await api.collection(owner, orgId);
  await giveFolder(api, owner, orgId, folder, [anaId, benId]);
  const login = await orgLogin(api, owner, orgId, folder);
  await orgLogin(api, owner, orgId, folder);
  await api.orgItem(owner, orgId, folder);

  // Ana fills a login now; Ben copied a password 20 days ago, as his app
  // dated it, and nothing since; Fay signs in; Cy never does anything.
  await used(api, ana, 1114, login, orgId, new Date());
  await used(api, ben, 1111, login, orgId, daysAgo(20));
  await api.logIn(fay.email, fay.password);
  // Only Ben's current membership counts, and he joined just now: his copy
  // counts once his joining is moved back too, as if he'd joined 30 days ago.
  const moved = await moveBack("event_type = 1501 AND org_user_uuid = ?", benId, 30);
  const aged = moved !== null;
  if (aged) {
    expect(moved).toBe(1);
  }
  // An app's fill dated 30 days ahead is kept with when the server received it.
  const sent = Date.now();
  await used(api, ana, 1114, login, orgId, new Date(sent + 30 * 86_400_000));
  const log = await api.call(
    owner,
    "GET",
    `/api/organizations/${orgId}/events?start=${daysAgo(1).toISOString()}&end=${new Date(sent + 40 * 86_400_000).toISOString()}`,
  );
  expect(log.status, JSON.stringify(log.body)).toBe(200);
  const fills = (log.body.data as { type: number; actingUserId: string; date: string }[]).filter(
    (e) => e.type === 1114 && e.actingUserId === ana.userId,
  );
  expect(fills.length).toBe(2);
  for (const fill of fills) {
    expect(Date.parse(fill.date)).toBeLessThanOrEqual(Date.now());
  }

  const seen = await page(api, owner, orgId);
  expect(seen.status, JSON.stringify(seen.body)).toBe(200);
  const body = seen.body;
  expect(body.organizationId).toBe(orgId);
  expect(body.eventLog).toBe(true);
  expect(body.history).toEqual({ eventLog: true, keptDays: null, since: null });
  expect(body.people).toEqual({ invited: 1, waiting: 1, joined: 5 });
  expect(body.setUp).toEqual({ extension: 1, desktop: 1, phone: 1 });
  expect(body.movedIn).toEqual({ sharedLogins: 2 });
  // The owner saved items just now, so they're using it too.
  expect(body.using).toEqual({
    activeWeek: 3,
    using: 3,
    stopped: aged ? 1 : 0,
    neverStarted: aged ? 1 : 2,
    noRecord: 0,
    waiting: 2,
  });
  expect(body.safer).toEqual({ twoStep: 1, wayBack: 0 });
  // An owner sees Members' own passwords' numbers, off here.
  expect(body.health).toEqual({ on: false, reported: 0, weak: 0, reused: 0 });

  const people = new Map((body.members as Person[]).map((p) => [p.email, p]));
  expect(people.get(ana.email)).toMatchObject({ memberId: anaId, status: "using", lastAction: { type: 1114 } });
  expect(people.get(ana.email)!.devices!.map((d) => d.kind).sort()).toEqual(["extension", "web"]);
  expect(people.get(ana.email)!.joinedAt).toEqual(expect.any(String));
  // Her fill dated ahead counts as when it was received, never later.
  expect(Date.parse(people.get(ana.email)!.lastActiveAt!)).toBeLessThanOrEqual(Date.parse(body.asOf));
  const bens = people.get(ben.email)!;
  if (aged) {
    expect(bens).toMatchObject({ memberId: benId, status: "stopped", lastAction: { type: 1111 } });
    const quiet = Date.now() - Date.parse(bens.lastActiveAt!);
    expect(quiet).toBeGreaterThan(19 * 86_400_000);
  } else {
    // His copy is from before he joined, as far as this server's log says.
    expect(bens).toMatchObject({ memberId: benId, status: "neverStarted", lastAction: null });
  }
  expect(bens.devices!.map((d) => d.kind).sort()).toEqual(["phone", "web"]);
  expect(people.get(cy.email)).toMatchObject({
    memberId: cyId,
    status: "neverStarted",
    lastActiveAt: null,
    lastAction: null,
    twoStep: true,
  });
  expect(people.get(cy.email)!.devices!.map((d) => d.type).sort()).toEqual([10, 7].sort());
  expect(people.get(fay.email)).toMatchObject({ status: "using", lastAction: { type: 1000 } });
  // Waiting and invited: their address and status, nothing about their accounts.
  for (const email of [eve.email, invitedEmail]) {
    expect(people.get(email)).toMatchObject({
      name: null,
      joinedAt: null,
      lastActiveAt: null,
      lastAction: null,
      devices: null,
      twoStep: null,
      wayBack: null,
    });
  }
  expect(people.get(eve.email)!.status).toBe("waiting");
  expect(people.get(invitedEmail)!.status).toBe("invited");
  expect(people.get(owner.email)!.status).toBe("using");
  // Counts and dates: nothing names an item, a folder, or a device.
  const text = JSON.stringify(body);
  for (const never of [login, folder, "rollout-login", "api-test"]) {
    expect(text).not.toContain(never);
  }
});

test("a reports-only custom role sees who's using it and opens no item; members, managers, other custom roles, and outsiders get 404", async ({
  request,
}) => {
  test.setTimeout(180_000);
  const api = new Api(request);
  const [owner, admin, ana, reports, events, manager, waiting, outsider] = await Promise.all(
    ["Owner", "Admin", "Ana", "Reports", "Events", "Manager", "Waiting", "Outsider"].map((name) =>
      api.account(`RolloutSees${name}`),
    ),
  );
  const orgId = await api.organization(owner, `Northwind Law ${randomUUID().slice(0, 6)}`);
  await api.addMember(owner, orgId, admin, "admin");
  const anaId = await api.addMember(owner, orgId, ana, "user");
  await api.addCustomMember(owner, orgId, reports, { accessReports: true });
  await api.addCustomMember(owner, orgId, events, { accessEventLogs: true });
  await api.addMember(owner, orgId, manager, "manager");
  await api.addMember(owner, orgId, waiting, "admin", { confirm: false });
  const otherOrg = await api.organization(outsider, `Fabrikam ${randomUUID().slice(0, 6)}`);
  const folder = await api.collection(owner, orgId);
  await giveFolder(api, owner, orgId, folder, [anaId]);
  const item = await orgLogin(api, owner, orgId, folder);

  for (const who of [owner, admin]) {
    const seen = await page(api, who, orgId);
    expect(seen.status, who.email).toBe(200);
    expect(seen.body.health, who.email).not.toBeNull();
  }

  // Access reports alone: the page, with everyone on it, but none of the
  // numbers about people's own passwords, and no item anywhere.
  const theirs = await page(api, reports, orgId);
  expect(theirs.status, JSON.stringify(theirs.body)).toBe(200);
  expect(theirs.body.health).toBeNull();
  expect((theirs.body.members as Person[]).map((p) => p.email)).toContain(ana.email);
  const opened = await api.call(reports, "GET", `/api/ciphers/${item}`);
  expect([400, 404]).toContain(opened.status);
  expect(JSON.stringify(opened.body)).not.toContain("rollout-login");
  const details = await api.call(reports, "GET", `/api/ciphers/organization-details?organizationId=${orgId}`);
  expect(details.status, JSON.stringify(details.body)).toBe(200);
  expect(details.body.data).toEqual([]);
  const sync = await api.call(reports, "GET", "/api/sync");
  expect(sync.status).toBe(200);
  expect((sync.body.ciphers as { id: string }[]).map((c) => c.id)).not.toContain(item);

  // A custom role without Access reports is told so, in the words of a
  // refusal that never signs anyone out.
  const refused = await page(api, events, orgId);
  expect(refused.status).toBe(404);
  expect(refused.body.message).toBe("You can't do that here.");
  for (const who of [ana, manager, waiting, outsider]) {
    const notFound = await page(api, who, orgId);
    expect(notFound.status, who.email).toBe(404);
    expect(JSON.stringify(notFound.body), who.email).not.toContain(ana.email);
  }
  expect((await page(api, owner, otherOrg)).status).toBe(404);
  expect((await page(api, owner, randomUUID())).status).toBe(404);
  expect((await page(api, null, orgId)).status).toBe(401);
});

test("an MSP's staff see the clients they reach, without the MSP's own people, and nobody else gets the MSP's page", async ({
  request,
}) => {
  test.setTimeout(180_000);
  const api = new Api(request);
  const [mspAdmin, technician, clientAdmin, ana, otherMspAdmin] = await Promise.all(
    ["MspAdmin", "Technician", "ClientAdmin", "Ana", "OtherMspAdmin"].map((name) => api.account(`RolloutMsp${name}`)),
  );
  const mspId = await api.msp(mspAdmin, `Northwind IT ${randomUUID().slice(0, 6)}`);
  const dental = await api.client(mspAdmin, mspId, "Acme Dental", "business");
  const law = await api.client(mspAdmin, mspId, "Baker Law", "business");
  await api.addStaff(mspAdmin, mspId, technician, "technician");
  await api.confirmPending(mspAdmin, mspId);
  await api.addMember(mspAdmin, dental, clientAdmin, "admin");
  await api.addMember(mspAdmin, dental, ana, "user");

  const seen = await mspPage(api, mspAdmin, mspId);
  expect(seen.status, JSON.stringify(seen.body)).toBe(200);
  const cards = new Map((seen.body.data as { organizationId: string }[]).map((c) => [c.organizationId, c]));
  expect([...cards.keys()].sort()).toEqual([dental, law].sort());
  const card = cards.get(dental) as Record<string, unknown>;
  // The client's own people: its admin and Ana, never the MSP's admin or technician.
  expect(card.people).toMatchObject({ joined: 2 });
  expect(card.name).toBe("Acme Dental");
  // The MSP's page has each client's numbers; its people come from the client's own route.
  expect(card.members).toBeUndefined();
  const own = await page(api, mspAdmin, dental);
  expect(own.status).toBe(200);
  // Who joined (where plans are enforced, the client's named owner is invited too).
  const emails = (own.body.members as Person[]).filter((p) => p.status !== "invited").map((p) => p.email);
  expect(emails.sort()).toEqual([ana.email, clientAdmin.email].sort());
  for (const staff of [mspAdmin, technician]) {
    expect(JSON.stringify(seen.body)).not.toContain(staff.email);
  }

  // A technician assigned to Law only sees Law.
  const access = await api.call(mspAdmin, "PUT", `/api/keykeeper/msp/${mspId}/staff/${technician.userId}/access`, {
    allClients: false,
    clients: [law],
    custom: null,
    installCommands: true,
  });
  expect(access.status, JSON.stringify(access.body)).toBe(200);
  const technicians = await mspPage(api, technician, mspId);
  expect(technicians.status).toBe(200);
  expect((technicians.body.data as { organizationId: string }[]).map((c) => c.organizationId)).toEqual([law]);
  expect((await page(api, technician, dental)).status).toBe(404);

  // The client's own admin sees it in the client, and gets nothing from the
  // MSP's route; nor do another MSP's staff, a member, or an MSP that doesn't exist.
  expect((await page(api, clientAdmin, dental)).status).toBe(200);
  const otherMsp = await api.msp(otherMspAdmin, `Litware IT ${randomUUID().slice(0, 6)}`);
  expect((await mspPage(api, otherMspAdmin, otherMsp)).body.data).toEqual([]);
  for (const who of [otherMspAdmin, clientAdmin, ana]) {
    const refused = await mspPage(api, who, mspId);
    expect(refused.status, who.email).toBe(404);
    expect(JSON.stringify(refused.body)).not.toContain(dental);
  }
  expect((await mspPage(api, mspAdmin, randomUUID())).status).toBe(404);
  expect((await mspPage(api, null, mspId)).status).toBe(401);
});
