// Script access on the server (docs/script-access.md): tokens an
// organization's owners and admins (and its MSP's admins, and its MSP's
// technicians with script access who are admins there) make, which read
// only their own grants with nothing but the token's auth secret; refusals
// logged; networks; refreshing copies; and who may do what. The copies here
// are stand-ins: the server only stores them, and the vectors and the
// module's tests cover what's inside.
import { createHash, hkdfSync, randomBytes, randomUUID } from "node:crypto";

import { expect, test } from "@playwright/test";

import { Api, withMasterPassword, encString, type Account } from "./support";

// The master password these changes need is checked the way a sign-in is
// (600,000 rounds of PBKDF2 on the server, slow in its debug build), so tests
// that make several get more time.
test.describe.configure({ timeout: 120_000 });

const USER = 2;

/** A new token's secrets, as an admin's browser makes them. */
function newToken() {
  const id = randomUUID();
  const seed = randomBytes(32);
  const authSecret = Buffer.from(hkdfSync("sha256", seed, Buffer.alloc(0), "passbundle script auth v1", 32));
  return {
    id,
    authHash: createHash("sha256").update(authSecret).digest("base64"),
    authorization: `PassBundleScript ${id}.${authSecret.toString("base64url")}`,
  };
}

const inDays = (days: number) => new Date(Date.now() + days * 86_400_000).toISOString();

async function revisionOf(api: Api, who: Account, itemId: string): Promise<string> {
  const item = await api.call(who, "GET", `/api/ciphers/${itemId}`);
  expect(item.status, JSON.stringify(item.body)).toBe(200);
  return item.body.revisionDate;
}

/** Changes an item, as an app saving it would, so its revision moves on. */
async function editItem(api: Api, who: Account, itemId: string) {
  const seen = await api.call(who, "GET", `/api/ciphers/${itemId}`);
  const edited = await api.call(who, "PUT", `/api/ciphers/${itemId}`, {
    ...seen.body,
    encryptedFor: who.userId,
    notes: encString(`edited-${randomUUID()}`),
  });
  expect(edited.status, JSON.stringify(edited.body)).toBe(200);
}

async function grantFor(api: Api, who: Account, itemId: string) {
  return {
    itemId,
    copy: encString(`copy-${itemId}`),
    revision: await revisionOf(api, who, itemId),
    sealedSpec: encString(`spec-${itemId}`),
  };
}

async function createToken(
  api: Api,
  who: Account,
  orgId: string,
  items: string[],
  more: Record<string, unknown> = {},
) {
  const token = newToken();
  const grants = [];
  for (const item of items) {
    grants.push(await grantFor(api, who, item));
  }
  const created = await api.call(
    who,
    "POST",
    `/api/keykeeper/organizations/${orgId}/script-tokens`,
    withMasterPassword(who, {
      id: token.id,
      name: "Join domain",
      expiresAt: inDays(90),
      networks: [],
      authHash: token.authHash,
      sealedKey: encString(`sealed-key-${token.id}`),
      grants,
      ...more,
    }),
  );
  return { ...token, created };
}

test("a token reads only its grants, with nothing but its auth secret, and every read and refusal is logged", async ({
  request,
}) => {
  const api = new Api(request);
  const owner = await api.account("script-owner");
  const orgId = await api.organization(owner, "Contoso");
  const collection = await api.collection(owner, orgId);
  const granted = await api.orgItem(owner, orgId, collection);
  const other = await api.orgItem(owner, orgId, collection);

  const token = await createToken(api, owner, orgId, [granted]);
  expect(token.created.status, JSON.stringify(token.created.body)).toBe(200);
  expect(token.created.body).toMatchObject({ id: token.id, name: "Join domain", createdBy: owner.email });
  expect(token.created.body.grants).toEqual([
    expect.objectContaining({ itemId: granted, upToDate: true, itemDeleted: false }),
  ]);

  const script = (path: string, authorization = token.authorization) =>
    request.get(`/api/keykeeper/script/${path}`, { headers: { Authorization: authorization } });

  const one = await script(`items/${granted}`);
  expect(one.status()).toBe(200);
  expect(await one.json()).toEqual({ itemId: granted, copy: encString(`copy-${granted}`), upToDate: true });
  const all = await script("items");
  expect((await all.json()).data.map((d: { itemId: string }) => d.itemId)).toEqual([granted]);

  // Another item, a wrong secret, an ordinary login, or nothing: refused.
  expect((await script(`items/${other}`)).status()).toBe(404);
  expect((await script("items", newToken().authorization.replace(/^PassBundleScript [^.]+/, `PassBundleScript ${token.id}`))).status()).toBe(401);
  expect((await request.get("/api/keykeeper/script/items", { headers: { Authorization: `Bearer ${owner.token}` } })).status()).toBe(401);
  expect((await request.get("/api/keykeeper/script/items")).status()).toBe(401);
  // And a token can't use anything else.
  expect((await request.get("/api/sync", { headers: { Authorization: token.authorization } })).status()).toBe(401);

  const reads = await api.call(owner, "GET", `/api/keykeeper/organizations/${orgId}/script-tokens/${token.id}/reads`);
  const summary = reads.body.data.map((r: { itemId: string | null; allowed: boolean; reason: string }) => [
    r.itemId,
    r.allowed,
    r.reason,
  ]);
  expect(summary).toEqual(
    expect.arrayContaining([
      [granted, true, "read"],
      [other, false, "not granted"],
      [null, false, "wrong secret"],
    ]),
  );
  const listed = await api.call(owner, "GET", `/api/keykeeper/organizations/${orgId}/script-tokens`);
  expect(listed.body.data[0].lastUsedAt).toBeTruthy();

  // Revoked: it stops working at once, and its copies are gone.
  const revoked = await api.call(owner, "DELETE", `/api/keykeeper/organizations/${orgId}/script-tokens/${token.id}`);
  expect(revoked.status).toBe(200);
  expect(revoked.body.revokedAt).toBeTruthy();
  expect(revoked.body.grants).toEqual([]);
  expect((await script(`items/${granted}`)).status()).toBe(401);
});

test("a token works only from its networks", async ({ request }) => {
  const api = new Api(request);
  const owner = await api.account("script-net-owner");
  const orgId = await api.organization(owner, "Fabrikam");
  const item = await api.orgItem(owner, orgId, await api.collection(owner, orgId));

  const elsewhere = await createToken(api, owner, orgId, [item], { networks: ["203.0.113.0/24"] });
  expect(elsewhere.created.status, JSON.stringify(elsewhere.created.body)).toBe(200);
  expect(elsewhere.created.body.networks).toEqual(["203.0.113.0/24"]);
  const here = await createToken(api, owner, orgId, [item], { networks: ["127.0.0.1"] });
  expect(here.created.body.networks).toEqual(["127.0.0.1/32"]);

  const read = (authorization: string) =>
    request.get(`/api/keykeeper/script/items/${item}`, { headers: { Authorization: authorization } });
  expect((await read(elsewhere.authorization)).status()).toBe(401);
  expect((await read(here.authorization)).status()).toBe(200);
  const reads = await api.call(owner, "GET", `/api/keykeeper/organizations/${orgId}/script-tokens/${elsewhere.id}/reads`);
  expect(reads.body.data[0]).toMatchObject({ allowed: false, reason: "outside its networks" });
});

test("a token's settings and grants are checked", async ({ request }) => {
  const api = new Api(request);
  const owner = await api.account("script-check-owner");
  const orgId = await api.organization(owner, "Litware");
  const item = await api.orgItem(owner, orgId, await api.collection(owner, orgId));
  const otherOrg = await api.organization(owner, "Elsewhere");
  const foreign = await api.orgItem(owner, otherOrg, await api.collection(owner, otherOrg));
  const personal = await api.personalItem(owner);

  for (const [why, more, items] of [
    ["lasts over a year", { expiresAt: inDays(400) }, [item]],
    ["already expired", { expiresAt: inDays(-1) }, [item]],
    ["a network that isn't one", { networks: ["the office"] }, [item]],
    ["no grants", {}, []],
    ["another organization's item", {}, [foreign]],
    ["a personal item", {}, [personal]],
    ["a plain-text copy", {}, null],
  ] as const) {
    const grants = items ?? [item];
    const made = items
      ? await createToken(api, owner, orgId, [...grants], more)
      : await createToken(api, owner, orgId, [], {
          grants: [{ ...(await grantFor(api, owner, item)), copy: "the password in plain text" }],
        });
    expect(made.created.status, why).toBe(400);
  }

  // A copy made from an older revision of the item is refused.
  const stale = await grantFor(api, owner, item);
  await editItem(api, owner, item);
  const old = await createToken(api, owner, orgId, [], { grants: [stale] });
  expect(old.created.status).toBe(400);
  expect(old.created.body.message).toMatch(/changed/);
});

test("anyone who can edit a granted item refreshes its copy for the item's current revision; nobody else changes grants", async ({
  request,
}) => {
  const api = new Api(request);
  const owner = await api.account("script-refresh-owner");
  const orgId = await api.organization(owner, "Northwind");
  const collection = await api.collection(owner, orgId);
  const item = await api.orgItem(owner, orgId, collection);
  const token = await createToken(api, owner, orgId, [item]);
  expect(token.created.status).toBe(200);

  // A member who can edit the item (an owner here edits it) changes it: the
  // grant is out of date and on the list of copies to refresh.
  const member = await api.account("script-refresh-member");
  await api.addMember(owner, orgId, member, "user");
  await editItem(api, owner, item);
  const stale = await api.call(owner, "GET", "/api/keykeeper/script-grants/stale");
  expect(stale.body.data).toEqual([
    expect.objectContaining({
      organizationId: orgId,
      tokenId: token.id,
      itemId: item,
      revision: await revisionOf(api, owner, item),
      sealedKey: encString(`sealed-key-${token.id}`),
      sealedSpec: encString(`spec-${item}`),
    }),
  ]);
  // The member has no access to the item's collection: nothing for them to refresh, and they can't.
  expect((await api.call(member, "GET", "/api/keykeeper/script-grants/stale")).body.data).toEqual([]);
  const path = `/api/keykeeper/organizations/${orgId}/script-tokens/${token.id}/grants/${item}`;
  const fresh = {
    copy: encString("refreshed"),
    revision: await revisionOf(api, owner, item),
    sealedSpec: encString(`spec-${item}`),
  };
  expect((await api.call(member, "PUT", path, fresh)).status).toBe(404);

  // The owner refreshes it; an old revision is refused.
  expect((await api.call(owner, "PUT", path, { ...fresh, revision: "2020-01-01T00:00:00.000000Z" })).status).toBe(400);
  const refreshed = await api.call(owner, "PUT", path, fresh);
  expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
  expect(refreshed.body.grants[0]).toMatchObject({ itemId: item, upToDate: true });
  expect((await api.call(owner, "GET", "/api/keykeeper/script-grants/stale")).body.data).toEqual([]);
  const read = await request.get(`/api/keykeeper/script/items/${item}`, { headers: { Authorization: token.authorization } });
  expect(await read.json()).toMatchObject({ copy: encString("refreshed"), upToDate: true });

  // Regular members can't list, make, or revoke tokens.
  expect((await api.call(member, "GET", `/api/keykeeper/organizations/${orgId}/script-tokens`)).status).toBe(404);
  const asMember = newToken();
  const memberMade = await api.call(
    member,
    "POST",
    `/api/keykeeper/organizations/${orgId}/script-tokens`,
    withMasterPassword(member, {
      id: asMember.id,
      name: "Not theirs",
      expiresAt: inDays(30),
      authHash: asMember.authHash,
      sealedKey: encString("sealed"),
      grants: [await grantFor(api, owner, item)],
    }),
  );
  expect(memberMade.status).toBe(404);
  expect((await api.call(member, "DELETE", `/api/keykeeper/organizations/${orgId}/script-tokens/${token.id}`)).status).toBe(404);

  // A trashed item's copy isn't served.
  expect((await api.call(owner, "PUT", `/api/ciphers/${item}/delete`)).status).toBe(200);
  expect((await request.get(`/api/keykeeper/script/items/${item}`, { headers: { Authorization: token.authorization } })).status()).toBe(404);
});

/** Gives a member an organization's folder: to edit its items, only to see them, or to edit them without seeing passwords. */
async function shareFolder(
  api: Api,
  owner: Account,
  orgId: string,
  folder: string,
  members: [Account, boolean | "edit, except passwords"][],
) {
  const listed = await api.members(owner, orgId);
  const shared = await api.call(owner, "PUT", `/api/organizations/${orgId}/collections/${folder}`, {
    name: encString("shared"),
    groups: [],
    users: members.map(([who, edits]) => ({
      id: listed.find((m) => m.email === who.email)!.id,
      readOnly: !edits,
      hidePasswords: edits === "edit, except passwords",
      manage: false,
    })),
  });
  expect(shared.status, JSON.stringify(shared.body)).toBe(200);
}

test("a member who can edit an item refreshes its copy and nothing else: not which fields the token gets, and nothing about its other items", async ({
  request,
}) => {
  test.setTimeout(240_000);
  const api = new Api(request);
  const owner = await api.account("script-narrow-owner");
  const orgId = await api.organization(owner, "Northwind Narrow");
  const [shared, finance] = [await api.collection(owner, orgId), await api.collection(owner, orgId)];
  const item = await api.orgItem(owner, orgId, shared);
  const secret = await api.orgItem(owner, orgId, finance);
  const [editor, viewer, blind, outsider] = [
    await api.account("script-narrow-editor"),
    await api.account("script-narrow-viewer"),
    await api.account("script-narrow-blind"),
    await api.account("script-narrow-outsider"),
  ];
  await api.addMember(owner, orgId, editor, "user");
  await api.addMember(owner, orgId, viewer, "user");
  await api.addMember(owner, orgId, blind, "user");
  await shareFolder(api, owner, orgId, shared, [
    [editor, true],
    [viewer, false],
    [blind, "edit, except passwords"],
  ]);
  const token = await createToken(api, owner, orgId, [item, secret]);
  expect(token.created.status, JSON.stringify(token.created.body)).toBe(200);

  const put = async (who: Account | null, more: Record<string, unknown> = {}, tokenId = token.id, itemId = item) =>
    api.call(who, "PUT", `/api/keykeeper/organizations/${orgId}/script-tokens/${tokenId}/grants/${itemId}`, {
      copy: encString("refreshed"),
      revision: await revisionOf(api, owner, itemId),
      sealedSpec: encString(`spec-${itemId}`),
      ...more,
    });
  const grantOf = async (itemId: string) =>
    (await api.call(owner, "GET", `/api/keykeeper/organizations/${orgId}/script-tokens`)).body.data
      .find((t: { id: string }) => t.id === token.id)
      .grants.find((g: { itemId: string }) => g.itemId === itemId);
  const copyOf = async (itemId: string) =>
    (
      await (
        await request.get(`/api/keykeeper/script/items/${itemId}`, { headers: { Authorization: token.authorization } })
      ).json()
    ).copy;

  // The editor changes the item, and their app refreshes its copy. The answer
  // is about that copy alone: not the token, and not its other item.
  await editItem(api, editor, item);
  // Someone who may edit it but not see its passwords isn't asked to, and
  // can't: the apps never remake a copy for them.
  expect((await api.call(blind, "GET", "/api/keykeeper/script-grants/stale")).body.data).toEqual([]);
  expect((await api.call(editor, "GET", "/api/keykeeper/script-grants/stale")).body.data).toHaveLength(1);
  expect((await put(blind)).status).toBe(404);
  const refreshed = await put(editor);
  expect(refreshed.status, JSON.stringify(refreshed.body)).toBe(200);
  expect(refreshed.body).toEqual({ itemId: item, revision: await revisionOf(api, owner, item), upToDate: true });
  expect(await copyOf(item)).toBe(encString("refreshed"));

  // Not with other fields, with or without their own master password.
  const wider = { copy: encString("wider"), sealedSpec: encString("spec-with-more-fields") };
  for (const body of [wider, withMasterPassword(editor, wider)]) {
    const refused = await put(editor, body);
    expect(refused.status).toBe(400);
    expect(refused.body.message).toMatch(/changed/);
  }
  expect((await grantOf(item)).sealedSpec).toBe(encString(`spec-${item}`));
  expect(await copyOf(item)).toBe(encString("refreshed"));

  // An admin narrows what the token gets: a refresh for the old fields is
  // refused, the editor's and the admin's own app's alike.
  const narrower = { copy: encString("narrower"), sealedSpec: encString("spec-with-fewer-fields") };
  expect((await put(owner, withMasterPassword(owner, narrower))).status).toBe(200);
  expect((await put(editor)).status).toBe(400);
  expect((await put(owner)).status).toBe(400);
  expect(await copyOf(item)).toBe(encString("narrower"));

  // Nobody else learns whether there's such a token: someone who only sees
  // the item, the editor for an item they can't open, or another account.
  const ended = await createToken(api, owner, orgId, [item]);
  expect(ended.created.status).toBe(200);
  const revoked = await api.call(owner, "DELETE", `/api/keykeeper/organizations/${orgId}/script-tokens/${ended.id}`);
  expect(revoked.status).toBe(200);
  const none = await put(outsider, {}, randomUUID());
  expect(none.status).toBe(404);
  for (const [why, answer] of [
    ["sees the item only", await put(viewer)],
    ["an item they can't open", await put(editor, {}, token.id, secret)],
    ["another account, a token that works", await put(outsider)],
    ["another account, a token that ended", await put(outsider, {}, ended.id)],
    ["a member, a token that ended", await put(viewer, {}, ended.id)],
    ["an editor, a token that ended", await put(editor, {}, ended.id)],
  ] as const) {
    expect(answer.status, why).toBe(404);
    expect(answer.body, why).toEqual(none.body);
  }
  expect((await put(null)).status).toBe(401);
  // The owner is told.
  expect((await put(owner, {}, ended.id)).body.message).toMatch(/revoked or expired/);

  // A token whose maker no longer manages the organization: the editor still
  // has a grant on it to refresh, and hears what they would for no token;
  // the owner is told why.
  const maker = await api.account("script-narrow-maker");
  const makerId = await api.addMember(owner, orgId, maker, "admin");
  const theirs = await createToken(api, maker, orgId, [item]);
  expect(theirs.created.status, JSON.stringify(theirs.created.body)).toBe(200);
  const demoted = await api.call(owner, "PUT", `/api/organizations/${orgId}/users/${makerId}/revoke`);
  expect(demoted.status, JSON.stringify(demoted.body)).toBe(200);
  const stopped = await put(editor, {}, theirs.id);
  expect(stopped.status).toBe(404);
  expect(stopped.body).toEqual(none.body);
  expect((await put(owner, {}, theirs.id)).body.message).toMatch(/no longer manages this organization/);
});

test("an MSP's admins make tokens for its clients; its technicians only with script access", async ({
  request,
}) => {
  const api = new Api(request);
  const admin = await api.account("script-msp-admin");
  const mspId = await api.msp(admin, "Adatum IT");
  const clientId = await api.client(admin, mspId, "Acme Dental");
  const item = await api.orgItem(admin, clientId, await api.collection(admin, clientId));
  const tech = await api.account("script-tech");
  await api.addStaff(admin, mspId, tech, "technician");
  await api.confirmPending(admin, mspId);

  const made = await createToken(api, admin, clientId, [item]);
  expect(made.created.status, JSON.stringify(made.created.body)).toBe(200);
  // A technician, even as the client's admin, without script access: as if there were no tokens.
  expect((await api.call(tech, "GET", `/api/keykeeper/organizations/${clientId}/script-tokens`)).status).toBe(404);
  expect((await createToken(api, tech, clientId, [item])).created.status).toBe(404);
  expect(
    (await api.call(tech, "DELETE", `/api/keykeeper/organizations/${clientId}/script-tokens/${made.id}`)).status,
  ).toBe(404);

  // The MSP's activity log has it, and a token's first use from an address.
  await request.get(`/api/keykeeper/script/items/${item}`, { headers: { Authorization: made.authorization } });
  const events = (await api.call(admin, "GET", `/api/keykeeper/msp/${mspId}/events`)).body.data.map(
    (e: { event: string }) => e.event,
  );
  expect(events).toContain("script_token_created");
  expect(events).toContain("script_token_new_address");
});

/** A technician's access, every client as admin, with or without script access and a role elsewhere. */
function techAccess(scriptAccess: boolean, more: Record<string, unknown> = {}) {
  return { allClients: true, clients: [], custom: null, installCommands: true, scriptAccess, ...more };
}

test("a technician with script access makes, sees, and revokes a client's tokens where they're an admin, and their tokens stop when that ends", async ({
  request,
}) => {
  test.setTimeout(240_000);
  const api = new Api(request);
  const admin = await api.account("script-tech-admin");
  const mspId = await api.msp(admin, "Fabrikam IT");
  const acme = await api.client(admin, mspId, "Acme Dental");
  const baker = await api.client(admin, mspId, "Baker Law");
  const item = await api.orgItem(admin, acme, await api.collection(admin, acme));
  const bakerItem = await api.orgItem(admin, baker, await api.collection(admin, baker));
  const tech = await api.account("script-tech-with");
  await api.addStaff(admin, mspId, tech, "technician");
  await api.confirmPending(admin, mspId);
  const setAccess = async (access: unknown) => {
    const set = await api.call(admin, "PUT", `/api/keykeeper/msp/${mspId}/staff/${tech.userId}/access`, access);
    expect(set.status, JSON.stringify(set.body)).toBe(200);
    await api.confirmPending(admin, mspId);
    return set.body;
  };
  const tokens = (who: Account, orgId: string) =>
    api.call(who, "GET", `/api/keykeeper/organizations/${orgId}/script-tokens`);
  const read = async (authorization: string, itemId = item) =>
    (await request.get(`/api/keykeeper/script/items/${itemId}`, { headers: { Authorization: authorization } })).status();

  // Script access, and a custom role (helpdesk) at Baker Law.
  const helpdesk = { permissions: { manageUsers: true }, vaultItems: true };
  const given = await setAccess(techAccess(true, { clientRoles: [{ client: baker, custom: helpdesk }] }));
  expect(given.scriptAccess).toBe(true);
  const changed = (await api.call(admin, "GET", `/api/keykeeper/msp/${mspId}/events`)).body.data.find(
    (e: { event: string }) => e.event === "staff_access_changed",
  );
  expect(changed.detail).toContain("every client, as admin, install commands, script access");
  // The MSP console shows it to MSP admins, and the client's owners see it on their Members page.
  const staff = (await api.call(admin, "GET", `/api/keykeeper/msp/${mspId}`)).body.staff;
  expect(staff.find((s: { email: string }) => s.email === tech.email).access.scriptAccess).toBe(true);
  const seenBy = async (orgId: string) =>
    (await api.call(admin, "GET", `/api/keykeeper/organizations/${orgId}/msp`)).body.staff.find(
      (s: { email: string }) => s.email === tech.email,
    ).scriptAccess;
  expect(await seenBy(acme)).toBe(true);
  expect(await seenBy(baker)).toBe(false);

  // At Acme Dental, where they're an admin: they make a token, see the
  // admin's, and revoke it.
  const theirs = await createToken(api, tech, acme, [item]);
  expect(theirs.created.status, JSON.stringify(theirs.created.body)).toBe(200);
  expect(theirs.created.body.createdBy).toBe(tech.email);
  expect(await read(theirs.authorization)).toBe(200);
  const admins = await createToken(api, admin, acme, [item]);
  const listed = await tokens(tech, acme);
  expect(listed.status).toBe(200);
  expect(listed.body.data.map((t: { id: string }) => t.id).sort()).toEqual([theirs.id, admins.id].sort());
  const revoked = await api.call(tech, "DELETE", `/api/keykeeper/organizations/${acme}/script-tokens/${admins.id}`);
  expect(revoked.status).toBe(200);
  expect(revoked.body.revokedAt).toBeTruthy();
  expect(await read(admins.authorization)).toBe(401);
  expect(
    (await api.call(tech, "GET", `/api/keykeeper/organizations/${acme}/script-tokens/${theirs.id}/reads`)).status,
  ).toBe(200);

  // At Baker Law, a custom role there: none of it.
  expect((await tokens(tech, baker)).status).toBe(404);
  expect((await createToken(api, tech, baker, [bakerItem])).created.status).toBe(404);

  // Script access is for script tokens only: Acme's other settings stay its admins'.
  expect((await api.call(tech, "GET", `/api/keykeeper/organizations/${acme}/password-change`)).status).toBe(404);
  expect((await api.call(tech, "GET", `/api/keykeeper/organizations/${acme}/provisioning`)).status).toBe(404);

  // Script access taken away: their token stops at once, and the admin sees why.
  await setAccess(techAccess(false));
  expect(await read(theirs.authorization)).toBe(401);
  expect((await tokens(tech, acme)).status).toBe(404);
  const stopped = (await tokens(admin, acme)).body.data.find((t: { id: string }) => t.id === theirs.id);
  expect(stopped.creatorLostAccess).toBe(true);
  const reads = await api.call(admin, "GET", `/api/keykeeper/organizations/${acme}/script-tokens/${theirs.id}/reads`);
  expect(reads.body.data[0]).toMatchObject({ allowed: false, reason: "its maker no longer manages the organization" });
  // Apps aren't asked to refresh its copy, which would hand them the new password.
  await api.call(admin, "PUT", `/api/ciphers/${item}`, {
    ...(await api.call(admin, "GET", `/api/ciphers/${item}`)).body,
    encryptedFor: admin.userId,
    notes: encString(`edited-${randomUUID()}`),
  });
  const stale = (await api.call(admin, "GET", "/api/keykeeper/script-grants/stale")).body.data;
  expect(stale.map((g: { tokenId: string }) => g.tokenId)).not.toContain(theirs.id);

  // Back, and then a custom role at Acme Dental too: stopped again.
  await setAccess(techAccess(true));
  expect(await read(theirs.authorization)).toBe(200);
  await setAccess(techAccess(true, { custom: helpdesk }));
  expect(await read(theirs.authorization)).toBe(401);
  expect((await tokens(tech, acme)).status).toBe(404);

  // Back, and then off the MSP's staff: stopped, for good.
  await setAccess(techAccess(true));
  expect(await read(theirs.authorization)).toBe(200);
  expect((await api.call(admin, "DELETE", `/api/keykeeper/msp/${mspId}/staff/${tech.userId}`)).status).toBe(200);
  expect(await read(theirs.authorization)).toBe(401);
  expect((await tokens(tech, acme)).status).toBe(404);
});

test("a technician's script access stops at a client that revokes them", async ({ request }) => {
  test.setTimeout(180_000);
  const api = new Api(request);
  const admin = await api.account("script-revoke-admin");
  const mspId = await api.msp(admin, "Litware IT");
  const clientId = await api.client(admin, mspId, "Contoso Clinic");
  const owner = await api.account("script-revoke-owner");
  await api.addMember(admin, clientId, owner, "owner");
  const item = await api.orgItem(admin, clientId, await api.collection(admin, clientId));
  const tech = await api.account("script-revoke-tech");
  await api.addStaff(admin, mspId, tech, "technician", techAccess(true));
  await api.confirmPending(admin, mspId);
  // An invitation carries script access until they join.
  const staff = (await api.call(admin, "GET", `/api/keykeeper/msp/${mspId}`)).body.staff;
  expect(staff.find((s: { email: string }) => s.email === tech.email).access.scriptAccess).toBe(true);

  const theirs = await createToken(api, tech, clientId, [item]);
  expect(theirs.created.status, JSON.stringify(theirs.created.body)).toBe(200);
  const read = async () =>
    (await request.get(`/api/keykeeper/script/items/${item}`, { headers: { Authorization: theirs.authorization } })).status();
  expect(await read()).toBe(200);

  // The client's own owner revokes them there.
  const member = (await api.members(owner, clientId)).find((m) => m.email === tech.email)!;
  const revoked = await api.call(owner, "PUT", `/api/organizations/${clientId}/users/${member.id}/revoke`);
  expect(revoked.status, JSON.stringify(revoked.body)).toBe(200);
  expect(await read()).toBe(401);
  expect((await api.call(tech, "GET", `/api/keykeeper/organizations/${clientId}/script-tokens`)).status).toBe(404);
});

test("a token reads at most 60 times a minute", async ({ request }) => {
  const api = new Api(request);
  const owner = await api.account("script-limit-owner");
  const orgId = await api.organization(owner, "Tailspin");
  const item = await api.orgItem(owner, orgId, await api.collection(owner, orgId));
  const token = await createToken(api, owner, orgId, [item]);
  const statuses = [];
  for (let i = 0; i < 61; i++) {
    statuses.push(
      (await request.get(`/api/keykeeper/script/items/${item}`, { headers: { Authorization: token.authorization } })).status(),
    );
  }
  expect(statuses.slice(0, 60).every((s) => s === 200)).toBe(true);
  expect(statuses[60]).toBe(429);
});
