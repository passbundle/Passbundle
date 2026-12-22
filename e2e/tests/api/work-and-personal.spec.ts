// Work and personal accounts (DESIGN.md, "Work and personal", D57): no
// personal items in a work account, each member's own folder in the
// organization, an organization's work sites, and moving a login an import
// sorted out of Work within 7 days. Black-box, against the test server; the
// apps' sides (the classifier, the nudges, the imports' sorting) are tested
// in passbundle-clients and passbundle-apps.

import { randomUUID } from "node:crypto";

import { expect, test } from "@playwright/test";

import { type Account, Api, encString } from "./support";

const REMOVE_INDIVIDUAL_VAULT = 5;
const MOVED_TO_PERSONAL = 1194;
const DAY = 24 * 60 * 60 * 1000;

/** A company's own business organization, with the Business preset. */
async function business(api: Api, owner: Account, name: string): Promise<string> {
  // The preset requires two-step login of its owners.
  await api.giveAuthenticator(owner);
  const created = await api.call(owner, "POST", "/api/keykeeper/organizations", {
    name,
    collectionName: encString(`everyone-${name}`),
    adminsCollectionName: encString(`admins-${name}`),
    preset: "business",
    ...(await api.orgCreation(owner, name)),
  });
  expect(created.status, JSON.stringify(created.body)).toBe(200);
  return created.body.id as string;
}

/** A stand-in login, in someone's Personal (no organization) or an organization. */
function login(who: Account, organizationId: string | null) {
  return {
    type: 1,
    name: encString(`login-${randomUUID()}`),
    notes: null,
    login: {
      username: encString("username"),
      password: encString("password"),
      uris: [{ uri: encString("uri"), match: null }],
    },
    organizationId,
    encryptedFor: who.userId,
    favorite: false,
    reprompt: 0,
    fields: [],
  };
}

const savePersonal = (api: Api, who: Account) => api.call(who, "POST", "/api/ciphers", login(who, null));

const saveInto = (api: Api, who: Account, orgId: string, collectionId: string) =>
  api.call(who, "POST", "/api/ciphers/create", {
    cipher: login(who, orgId),
    collectionIds: [collectionId],
  });

const missing = (api: Api, who: Account | null) =>
  api.call(who, "GET", "/api/keykeeper/own-folders/missing");

const makeOwnFolder = (api: Api, who: Account | null, orgId: string, memberId: string, name = encString("my-items")) =>
  api.call(who, "POST", `/api/keykeeper/organizations/${orgId}/users/${memberId}/own-folder`, { name });

/** The collections someone's sync carries. */
async function synced(api: Api, who: Account) {
  const sync = await api.call(who, "GET", "/api/sync");
  expect(sync.status, JSON.stringify(sync.body)).toBe(200);
  return sync.body as {
    collections: {
      id: string;
      name: string;
      type: number;
      defaultUserCollectionEmail: string | null;
    }[];
    ciphers: {
      id: string;
      keykeeperSortedAt: string | null;
      revisionDate: string;
      deletedDate: string | null;
    }[];
    profile: { organizations: { id: string; keykeeperWorkSites?: string[] }[] };
  };
}

/** An organization's folders, as an owner or admin's admin console reads them. */
async function folderDetails(api: Api, who: Account, orgId: string) {
  const details = await api.call(who, "GET", `/api/organizations/${orgId}/collections/details`);
  expect(details.status, JSON.stringify(details.body)).toBe(200);
  return details.body.data as { id: string; type: number; defaultUserCollectionEmail: string | null }[];
}

const range = () => {
  const now = Date.now();
  return `start=${new Date(now - 3_600_000).toISOString()}&end=${new Date(now + 3_600_000).toISOString()}`;
};

test("the Business preset keeps members' items out of Personal, and its owners, admins, and an MSP's staff stay exempt", async ({
  request,
}) => {
  test.setTimeout(120_000);
  const api = new Api(request);

  // A company's own organization.
  const owner = await api.account("wp-owner");
  const admin = await api.account("wp-admin");
  const member = await api.account("wp-member");
  const orgId = await business(api, owner, "Harbor Dental");
  const policies = await api.call(owner, "GET", `/api/organizations/${orgId}/policies`);
  expect(
    policies.body.data.find((p: { type: number }) => p.type === REMOVE_INDIVIDUAL_VAULT),
  ).toMatchObject({ enabled: true });
  await api.addMember(owner, orgId, admin, "admin");
  await api.addMember(owner, orgId, member, "user");
  expect((await savePersonal(api, owner)).status).toBe(200);
  expect((await savePersonal(api, admin)).status).toBe(200);
  const refused = await savePersonal(api, member);
  expect(refused.status, JSON.stringify(refused.body)).toBe(400);

  // An MSP's client added with the default policies.
  const mspAdmin = await api.account("wp-msp-admin");
  const tech = await api.account("wp-helpdesk");
  const clientMember = await api.account("wp-client-member");
  const mspId = await api.msp(mspAdmin, "Northwind IT");
  const clientId = await api.client(mspAdmin, mspId, "Acme Dental", "business");
  await api.addStaff(mspAdmin, mspId, tech, "technician", {
    allClients: true,
    clients: [],
    custom: { permissions: { manageUsers: true }, vaultItems: false },
    installCommands: false,
  });
  await api.confirmPending(mspAdmin, mspId);
  await api.addMember(mspAdmin, clientId, clientMember, "user");
  // The technician is a regular member there, with a custom role, and still exempt.
  expect((await savePersonal(api, tech)).status).toBe(200);
  expect((await savePersonal(api, mspAdmin)).status).toBe(200);
  expect((await savePersonal(api, clientMember)).status).toBe(400);
});

test("each member gets a folder of their own: made at confirm or by an owner or admin, seen by them and the owners, not by coworkers", async ({
  request,
}) => {
  test.setTimeout(120_000);
  const api = new Api(request);
  const owner = await api.account("own-owner");
  const admin = await api.account("own-admin");
  const ana = await api.account("own-ana");
  const ben = await api.account("own-ben");
  const custom = await api.account("own-custom");
  const stranger = await api.account("own-stranger");
  const orgId = await business(api, owner, "Lakeside Clinic");
  const strangersOrg = await api.organization(stranger, "Elsewhere");
  await api.addMember(owner, orgId, admin, "admin");
  const customId = await api.addCustomMember(owner, orgId, custom, { manageUsers: true });

  // Confirmed with the folder's name, as every app of ours confirms: made then.
  const anaId = await api.addMember(owner, orgId, ana, "user", { confirm: false });
  const confirmed = await api.call(owner, "POST", `/api/organizations/${orgId}/users/${anaId}/confirm`, {
    key: await api.orgKeyFor(owner, ana),
    defaultUserCollectionName: encString("my-items-ana"),
  });
  expect(confirmed.status, JSON.stringify(confirmed.body)).toBe(200);
  const anasOwn = (await synced(api, ana)).collections.filter((c) => c.type === 1);
  expect(anasOwn).toHaveLength(1);
  // Ana sees the name it was made with; the owner sees whose it is.
  expect(anasOwn[0].defaultUserCollectionEmail).toBeNull();
  const anaFolder = anasOwn[0].id;
  expect((await folderDetails(api, owner, orgId)).find((c) => c.id === anaFolder)).toMatchObject({
    type: 1,
    defaultUserCollectionEmail: ana.email,
  });

  // Confirmed without one (an app from before, or upstream's): an owner or
  // admin's background work makes it.
  const benId = await api.addMember(owner, orgId, ben, "user");
  expect((await synced(api, ben)).collections.filter((c) => c.type === 1)).toHaveLength(0);
  const listed = await missing(api, owner);
  expect(listed.status, JSON.stringify(listed.body)).toBe(200);
  const waiting = listed.body.data.filter((m: { organizationId: string }) => m.organizationId === orgId);
  // Ben, whom the policy binds; not the owner or the admin, who are exempt,
  // nor Ana, who has one.
  const waitingIds = waiting.map((m: { memberId: string }) => m.memberId);
  const ownerId = (await api.members(owner, orgId)).find((m) => m.email === owner.email)!.id;
  const adminId = (await api.members(owner, orgId)).find((m) => m.email === admin.email)!.id;
  expect(waitingIds).toContain(benId);
  for (const notWaiting of [ownerId, adminId, anaId]) {
    expect(waitingIds).not.toContain(notWaiting);
  }
  expect(waiting.find((m: { memberId: string }) => m.memberId === benId).email).toBe(ben.email);
  // Nobody but its owners and admins is told, or may make one.
  for (const who of [ana, ben, custom, stranger]) {
    const theirs = await missing(api, who);
    expect(theirs.status, who.email).toBe(200);
    expect(theirs.body.data.filter((m: { organizationId: string }) => m.organizationId === orgId)).toEqual([]);
    expect((await makeOwnFolder(api, who, orgId, benId)).status, who.email).toBe(404);
  }
  expect((await makeOwnFolder(api, null, orgId, benId)).status).toBe(401);
  // The admin makes it, once; a second try answers the same folder.
  const made = await makeOwnFolder(api, admin, orgId, benId);
  expect(made.status, JSON.stringify(made.body)).toBe(200);
  expect(made.body.created).toBe(true);
  const again = await makeOwnFolder(api, owner, orgId, benId);
  expect(again.body).toEqual({ id: made.body.id, created: false });
  // Someone the policy doesn't bind doesn't need one, and a name must be encrypted.
  const exempt = await makeOwnFolder(api, owner, orgId, ownerId);
  expect(exempt.status).toBe(400);
  expect(exempt.body.message ?? JSON.stringify(exempt.body)).toContain("doesn't need a folder of their own here");
  expect((await makeOwnFolder(api, owner, orgId, customId, "My items")).status).toBe(400);
  expect((await makeOwnFolder(api, owner, strangersOrg, benId)).status).toBe(404);

  // Ben has his, Ana hers: neither sees the other's.
  const bensOwn = (await synced(api, ben)).collections.filter((c) => c.type === 1);
  expect(bensOwn.map((c) => c.id)).toEqual([made.body.id]);
  expect((await synced(api, ana)).collections.map((c) => c.id)).not.toContain(made.body.id);
  expect((await synced(api, ben)).collections.map((c) => c.id)).not.toContain(anaFolder);

  // Ana saves a work login there: the owner and the admin see it, Ben doesn't.
  const saved = await saveInto(api, ana, orgId, anaFolder);
  expect(saved.status, JSON.stringify(saved.body)).toBe(200);
  for (const who of [owner, admin]) {
    expect((await api.call(who, "GET", `/api/ciphers/${saved.body.id}/admin`)).status, who.email).toBe(200);
  }
  // A coworker is refused it (upstream's answer for an item someone can't
  // open), and gets nothing of it.
  const theirs = await api.call(ben, "GET", `/api/ciphers/${saved.body.id}`);
  expect(theirs.status).toBe(400);
  expect(JSON.stringify(theirs.body)).not.toContain(saved.body.name);

  // When Ana leaves, her folder stays with the organization, under her email,
  // with what's in it. If she joins again, she gets a new one.
  const removed = await api.call(owner, "DELETE", `/api/organizations/${orgId}/users/${anaId}`);
  expect(removed.status, JSON.stringify(removed.body)).toBe(200);
  expect((await folderDetails(api, owner, orgId)).find((c) => c.id === anaFolder)).toMatchObject({
    type: 1,
    defaultUserCollectionEmail: ana.email,
  });
  expect((await api.call(owner, "GET", `/api/ciphers/${saved.body.id}/admin`)).status).toBe(200);
  const back = await api.addMember(owner, orgId, ana, "user");
  const anaAgain = (await missing(api, owner)).body.data.filter((m: { memberId: string }) => m.memberId === back);
  expect(anaAgain).toHaveLength(1);
  const remade = await makeOwnFolder(api, owner, orgId, back);
  expect(remade.body.created).toBe(true);
  expect(remade.body.id).not.toBe(anaFolder);

  // No policy, no folder: a confirm with a name in an organization without it.
  const plain = await api.organization(owner, "No Policy Org");
  const plainMember = await api.account("own-plain");
  const plainId = await api.addMember(owner, plain, plainMember, "user", { confirm: false });
  const plainConfirmed = await api.call(owner, "POST", `/api/organizations/${plain}/users/${plainId}/confirm`, {
    key: await api.orgKeyFor(owner, plainMember),
    defaultUserCollectionName: encString("my-items-plain"),
  });
  expect(plainConfirmed.status, JSON.stringify(plainConfirmed.body)).toBe(200);
  expect((await synced(api, plainMember)).collections.filter((c) => c.type === 1)).toHaveLength(0);
  expect((await makeOwnFolder(api, owner, plain, plainId)).status).toBe(400);
});

test("an organization's work sites: its owners and admins keep the list, and members' syncs carry it", async ({
  request,
}) => {
  test.setTimeout(120_000);
  const api = new Api(request);
  const owner = await api.account("sites-owner");
  const admin = await api.account("sites-admin");
  const member = await api.account("sites-member");
  const custom = await api.account("sites-custom");
  const stranger = await api.account("sites-stranger");
  const orgId = await business(api, owner, "Harbor Payroll");
  await api.organization(stranger, "Another Org");
  await api.addMember(owner, orgId, admin, "admin");
  await api.addMember(owner, orgId, member, "user");
  await api.addCustomMember(owner, orgId, custom, { managePolicies: true });
  const path = `/api/keykeeper/organizations/${orgId}/work-sites`;

  expect((await api.call(owner, "GET", path)).body).toEqual({ sites: [] });
  const saved = await api.call(owner, "PUT", path, { sites: [" Intuit.com. ", "@dentalsupply.example", "intuit.com"] });
  expect(saved.status, JSON.stringify(saved.body)).toBe(200);
  expect(saved.body.sites).toEqual(["intuit.com", "dentalsupply.example"]);
  expect((await api.call(admin, "GET", path)).body.sites).toEqual(["intuit.com", "dentalsupply.example"]);
  expect((await api.call(admin, "PUT", path, { sites: ["intuit.com"] })).status).toBe(200);

  // Nobody else reads or changes it, and nobody is signed out for asking.
  for (const who of [member, custom, stranger]) {
    expect((await api.call(who, "GET", path)).status, who.email).toBe(404);
    expect((await api.call(who, "PUT", path, { sites: [] })).status, who.email).toBe(404);
  }
  expect((await api.call(null, "GET", path)).status).toBe(401);

  // What isn't a domain, and too many.
  const bad = await api.call(owner, "PUT", path, { sites: ["https://intuit.com/login"] });
  expect(bad.status).toBe(400);
  expect(JSON.stringify(bad.body)).toContain("isn't a website's domain, like example.com.");
  const many = Array.from({ length: 51 }, (_, i) => `site${i}.example`);
  const tooMany = await api.call(owner, "PUT", path, { sites: many });
  expect(tooMany.status).toBe(400);
  expect(JSON.stringify(tooMany.body)).toContain("At most 50 work sites.");

  // Each member's sync carries it, for the classifier on their device.
  const theirs = (await synced(api, member)).profile.organizations.find((o) => o.id === orgId);
  expect(theirs?.keykeeperWorkSites).toEqual(["intuit.com"]);
  // A change is in the organization's event log, as an organization change.
  const events = await api.call(owner, "GET", `/api/organizations/${orgId}/events?${range()}`);
  expect(events.status).toBe(200);
  expect(events.body.data.some((e: { type: number }) => e.type === 1600)).toBe(true);
});

test("a login an import sorted: marked once, only what the person's own import just made, and moved out of Work by them into the organization's trash, with an event in its log", async ({
  request,
}) => {
  test.setTimeout(120_000);
  const api = new Api(request);
  const owner = await api.account("sort-owner");
  const ana = await api.account("sort-ana");
  const ben = await api.account("sort-ben");
  const personal = await api.account("sort-personal");
  const stranger = await api.account("sort-stranger");
  const orgId = await business(api, owner, "Sorted Dental");
  await api.organization(stranger, "Elsewhere");
  for (const who of [ana, ben]) {
    const id = await api.addMember(owner, orgId, who, "user");
    expect((await makeOwnFolder(api, owner, orgId, id)).status).toBe(200);
  }
  const folderOf = async (who: Account) =>
    (await synced(api, who)).collections.find((c) => c.type === 1 && c.defaultUserCollectionEmail === null)!.id;
  const anaFolder = await folderOf(ana);
  const bensFolder = await folderOf(ben);
  const made = async (who: Account, folder: string) => (await saveInto(api, who, orgId, folder)).body.id as string;
  const sorted = await made(ana, anaFolder);
  const notSorted = await made(ana, anaFolder);
  const alsoElsewhere = await made(ana, anaFolder);
  const bens = await made(ben, bensFolder);
  // An admin puts a login in Ana's folder: her Microsoft 365 sign-in, say.
  const putThere = await made(owner, anaFolder);
  const mark = (who: Account | null, ids: string[], sortedAt?: string) =>
    api.call(who, "POST", "/api/keykeeper/ciphers/sorted", { ids, sortedAt });

  // Only what her own import just made: not Ben's, and not what an admin
  // put in her folder.
  const marked = await mark(ana, [sorted, alsoElsewhere, bens, putThere]);
  expect(marked.status, JSON.stringify(marked.body)).toBe(200);
  expect(marked.body.marked).toEqual([sorted, alsoElsewhere]);
  expect((await mark(null, [sorted])).status).toBe(401);
  // Once: marking again, with or without a date, changes nothing.
  expect((await mark(ana, [sorted])).body.marked).toEqual([]);
  expect((await mark(ana, [sorted], new Date(Date.now() - 6 * DAY).toISOString())).body.marked).toEqual([]);
  const markedAt = (await synced(api, ana)).ciphers.find((c) => c.id === sorted)?.keykeeperSortedAt;
  expect(markedAt).toBeTruthy();
  expect(Math.abs(Date.parse(markedAt!) - Date.now())).toBeLessThan(15 * 60 * 1000);
  // A personal account marks its own Personal items, just made.
  const own = (await savePersonal(api, personal)).body.id as string;
  expect((await mark(personal, [own, sorted])).body.marked).toEqual([own]);
  // And moves one into Work: into its own trash, by its own server, only by
  // that route.
  const ownRevision = (await synced(api, personal)).ciphers.find((c) => c.id === own)!.revisionDate;
  const toWork = (to: string) =>
    api.call(personal, "POST", `/api/keykeeper/ciphers/${own}/${to}`, { revisionDate: ownRevision });
  expect((await toWork("move-to-personal")).status).toBe(400);
  const intoWork = await toWork("move-to-work");
  expect(intoWork.status, JSON.stringify(intoWork.body)).toBe(200);
  expect((await synced(api, personal)).ciphers.find((c) => c.id === own)?.deletedDate).toBeTruthy();
  // One moved there from the other account keeps the date it was first
  // sorted: earlier only, and never one that can't be read.
  const markedWhen = async (id: string) =>
    Date.parse((await synced(api, personal)).ciphers.find((c) => c.id === id)!.keykeeperSortedAt!);
  const first = Date.now() - 6 * DAY;
  const movedHere = (await savePersonal(api, personal)).body.id as string;
  expect((await mark(personal, [movedHere], "yesterday")).status).toBe(400);
  expect((await mark(personal, [movedHere], new Date(first).toISOString())).body.marked).toEqual([
    movedHere,
  ]);
  expect(Math.abs((await markedWhen(movedHere)) - first)).toBeLessThan(2000);
  const fromAhead = (await savePersonal(api, personal)).body.id as string;
  await mark(personal, [fromAhead], new Date(Date.now() + 6 * DAY).toISOString());
  expect(await markedWhen(fromAhead)).toBeLessThan(Date.now() + 60_000);

  // Ana's sync says when; the owner's doesn't.
  expect((await synced(api, ana)).ciphers.find((c) => c.id === notSorted)?.keykeeperSortedAt ?? null).toBeNull();
  expect((await synced(api, owner)).ciphers.find((c) => c.id === sorted)?.keykeeperSortedAt ?? null).toBeNull();

  // Moving out: only Ana, only what was sorted, only from her folder alone,
  // only at the revision her app has, after its server's word.
  const revision = async (id: string) =>
    (await synced(api, ana)).ciphers.find((c) => c.id === id)?.revisionDate ?? "2026-01-01T00:00:00Z";
  const move = async (who: Account | null, id: string, to = "move-to-personal") =>
    api.call(who, "POST", `/api/keykeeper/ciphers/${id}/${to}`, {
      revisionDate: await revision(id),
    });
  const check = (id: string) => move(ana, id, "move-check");
  const noRevision = await api.call(ana, "POST", `/api/keykeeper/ciphers/${sorted}/move-to-personal`, {});
  expect(noRevision.status).toBe(400);
  expect(JSON.stringify(noRevision.body)).toContain("Update PassBundle");
  const stale = await api.call(ana, "POST", `/api/keykeeper/ciphers/${sorted}/move-to-personal`, {
    revisionDate: "2026-01-01T00:00:00Z",
  });
  expect(stale.status).toBe(400);
  expect(JSON.stringify(stale.body)).toContain("changed since your app last synced");
  expect((await move(ana, sorted, "move-to-work")).status).toBe(400);
  expect((await check(sorted)).body).toEqual(expect.objectContaining({ moved: false }));
  expect((await move(owner, sorted)).status).toBe(400);
  expect((await move(ben, sorted)).status).toBe(404);
  expect((await move(stranger, sorted)).status).toBe(404);
  expect((await move(null, sorted)).status).toBe(401);
  const refusal = "Items in Work can be moved to Personal only in the 7 days after an import sorted them.";
  for (const id of [notSorted, putThere]) {
    const refused = await move(ana, id);
    expect(refused.status).toBe(400);
    expect(JSON.stringify(refused.body)).toContain(refusal);
  }
  const team = await api.collection(owner, orgId);
  const both = await api.call(owner, "PUT", `/api/ciphers/${alsoElsewhere}/collections-admin`, {
    collectionIds: [anaFolder, team],
  });
  expect(both.status, JSON.stringify(both.body)).toBe(200);
  expect((await move(ana, alsoElsewhere)).status).toBe(400);

  // Nor while the organization hides its password from her, or takes share
  // away: the same folder, with what she gets changed by the owner.
  const access = async (hidePasswords: boolean) => {
    const name = (await synced(api, owner)).collections.find((c) => c.id === anaFolder)!.name;
    const members = await api.call(owner, "GET", `/api/organizations/${orgId}/users`);
    const anaId = members.body.data.find((m: { userId: string }) => m.userId === ana.userId).id;
    const users = [{ id: anaId, readOnly: false, hidePasswords, manage: false }];
    const saved = await api.call(
      owner,
      "PUT",
      `/api/organizations/${orgId}/collections/${anaFolder}`,
      { name, users, groups: [] },
    );
    expect(saved.status, JSON.stringify(saved.body)).toBe(200);
  };
  await access(true);
  const hidden = await move(ana, sorted);
  expect(hidden.status).toBe(400);
  expect(JSON.stringify(hidden.body)).toContain("Your organization doesn't let you see");
  await access(false);

  const moved = await move(ana, sorted);
  expect(moved.status, JSON.stringify(moved.body)).toBe(200);
  expect(moved.body).toEqual(expect.objectContaining({ moved: true }));
  // The receipt, for an app whose answer was lost, and only one move.
  expect((await check(sorted)).body).toEqual(expect.objectContaining({ moved: true }));
  expect((await move(ana, sorted)).status).toBe(400);
  // Into the organization's trash, where the owner restores it.
  const trashed = await api.call(owner, "GET", `/api/ciphers/${sorted}/admin`);
  expect(trashed.status).toBe(200);
  expect(trashed.body.deletedDate).toBeTruthy();
  const restored = await api.call(owner, "PUT", `/api/ciphers/${sorted}/restore-admin`);
  expect(restored.status, JSON.stringify(restored.body)).toBe(200);
  expect((await api.call(owner, "GET", `/api/ciphers/${sorted}/admin`)).body.deletedDate ?? null).toBeNull();
  // The owner took it back: it's the organization's to keep now, with no
  // receipt.
  const again = await move(ana, sorted);
  expect(again.status).toBe(400);
  expect(JSON.stringify(again.body)).toContain("Someone else at your organization has changed this item");
  const asked = await check(sorted);
  expect(asked.status).toBe(400);
  expect(JSON.stringify(asked.body)).toContain("Someone else at your organization has changed this item");
  // Never silent: the organization's log names the item.
  const events = await api.call(owner, "GET", `/api/organizations/${orgId}/events?${range()}`);
  expect(events.status).toBe(200);
  expect(
    events.body.data.filter((e: { type: number; cipherId: string }) => e.type === MOVED_TO_PERSONAL),
  ).toEqual([expect.objectContaining({ cipherId: sorted, actingUserId: ana.userId })]);
});
