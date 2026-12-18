// Joining a client through the RMM install command's enrollment token. A join
// goes through the same checks as an emailed invite, never includes the org
// key, and waits for the MSP console to confirm it. Only people on the
// organization's list join with it (DESIGN.md, "Only people on the list join
// (D61)"): each is invited first, and an invitation waits for its person only
// on a server that sends email, so these run there (until D61 they ran on the
// API server, tests/api/enrollment.spec.ts). Here the Business preset offers
// account recovery, which a join enrolls in.
import { randomUUID } from "node:crypto";

import { expect, test } from "@playwright/test";

import { type Account, Api, encString, publicKey } from "../api/support";

import { inviteToJoin, verifyEmail } from "./mailbox";

const ACCEPTED = 1;
const CONFIRMED = 2;

async function setUp(api: Api, preset?: "business") {
  const admin = await api.account("msp-admin");
  const mspId = await api.msp(admin, "Enrollment IT");
  const orgName = `Enroll Co ${randomUUID().slice(0, 6)}`;
  const orgId = await api.client(admin, mspId, orgName, preset);
  const enrollment = await api.call(
    admin,
    "GET",
    `/api/keykeeper/msp/${mspId}/clients/${orgId}/enrollment`,
  );
  expect(enrollment.status, JSON.stringify(enrollment.body)).toBe(200);
  return { admin, mspId, orgId, orgName, token: enrollment.body.token as string };
}

/** Someone the client invited, with a verified email, as the command needs. */
async function invitedPerson(api: Api, admin: Account, orgId: string, prefix = "person") {
  const person = await api.account(prefix);
  await inviteToJoin(api, admin, orgId, person);
  await verifyEmail(api, person);
  return person;
}

test("someone with the install command's token joins a Business client, gets Everyone, and the console confirms them", async ({
  request,
}) => {
  const api = new Api(request);
  const { admin, mspId, orgId, orgName, token } = await setUp(api, "business");
  expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);

  const person = await invitedPerson(api, admin, orgId);
  const info = await api.call(
    person,
    "POST",
    "/api/keykeeper/enrollment/info",
    { token },
  );
  expect(info.status, JSON.stringify(info.body)).toBe(200);
  // This server sends email, so the Business preset's account recovery is on.
  expect(info.body).toMatchObject({
    organizationId: orgId,
    organizationName: orgName,
    accountRecovery: true,
  });
  expect(info.body.publicKey).toBeTruthy();

  const joined = await api.call(
    person,
    "POST",
    "/api/keykeeper/enrollment/join",
    { token, resetPasswordKey: encString(`recovery-key-${person.email}`) },
  );
  expect(joined.status, JSON.stringify(joined.body)).toBe(200);
  expect(joined.body).toMatchObject({
    organizationId: orgId,
    status: ACCEPTED,
  });

  // Waiting for the org key: a join never includes it.
  expect(
    (await api.members(admin, orgId)).find((m) => m.email === person.email)
      ?.status,
  ).toBe(ACCEPTED);
  expect(await api.orgsOf(person)).toEqual([]);

  // The console confirms them, and they get the Everyone collection.
  expect(await api.confirmPending(admin, mspId)).toEqual([person.email]);
  expect(await api.orgsOf(person)).toEqual([orgId]);
  const collections = await api.call(person, "GET", "/api/collections");
  expect(
    collections.body.data.map(
      (c: { organizationId: string }) => c.organizationId,
    ),
  ).toEqual([orgId]);

  // Joining again is harmless, and the console counts one join.
  const again = await api.call(
    person,
    "POST",
    "/api/keykeeper/enrollment/join",
    { token },
  );
  expect(again.body.status).toBe(CONFIRMED);
  const enrollment = await api.call(
    admin,
    "GET",
    `/api/keykeeper/msp/${mspId}/clients/${orgId}/enrollment`,
  );
  expect(enrollment.body.joins).toBe(1);
});

test("someone nobody invited is refused, before and at the join, and the console counts no join", async ({
  request,
}) => {
  const api = new Api(request);
  const { admin, mspId, orgId, token } = await setUp(api, "business");
  const walkIn = await api.account("walk-in");
  await verifyEmail(api, walkIn);
  for (const path of ["/api/keykeeper/enrollment/info", "/api/keykeeper/enrollment/join"]) {
    const refused = await api.call(walkIn, "POST", path, {
      token,
      resetPasswordKey: encString(`recovery-key-${walkIn.email}`),
    });
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body.message).toBe("Ask your IT team to invite you.");
  }
  expect((await api.members(admin, orgId)).map((m) => m.email)).not.toContain(walkIn.email);
  const enrollment = await api.call(admin, "GET", `/api/keykeeper/msp/${mspId}/clients/${orgId}/enrollment`);
  expect(enrollment.body.joins).toBe(0);
});

test("a replaced token stops working", async ({ request }) => {
  const api = new Api(request);
  const { admin, mspId, orgId, token } = await setUp(api, "business");
  const replaced = await api.call(
    admin,
    "POST",
    `/api/keykeeper/msp/${mspId}/clients/${orgId}/enrollment`,
  );
  expect(replaced.status, JSON.stringify(replaced.body)).toBe(200);
  expect(replaced.body.token).not.toBe(token);

  const person = await invitedPerson(api, admin, orgId);
  const old = await api.call(person, "POST", "/api/keykeeper/enrollment/info", {
    token,
  });
  expect(old.status).toBe(404);
  expect(old.body.message).toContain("isn't valid anymore");
  const fresh = await api.call(
    person,
    "POST",
    "/api/keykeeper/enrollment/info",
    { token: replaced.body.token },
  );
  expect(fresh.status).toBe(200);
});

test("someone already in another organization can't join a Business client", async ({
  request,
}) => {
  const api = new Api(request);
  const { admin, orgId, token } = await setUp(api, "business");
  const person = await invitedPerson(api, admin, orgId);
  await api.organization(person, "Their Family");

  const joined = await api.call(
    person,
    "POST",
    "/api/keykeeper/enrollment/join",
    {
      token,
      resetPasswordKey: encString("person-recovery-key"),
    },
  );
  expect(joined.status).toBe(400);
  expect(joined.body.message).toMatch(/policy forbids/);
});

test("a client without Business defaults needs no recovery key and adds no collection", async ({
  request,
}) => {
  const api = new Api(request);
  const { admin, mspId, orgId, token } = await setUp(api);
  const person = await invitedPerson(api, admin, orgId);

  const info = await api.call(
    person,
    "POST",
    "/api/keykeeper/enrollment/info",
    { token },
  );
  expect(info.body.accountRecovery).toBe(false);
  const joined = await api.call(
    person,
    "POST",
    "/api/keykeeper/enrollment/join",
    { token },
  );
  expect(joined.status, JSON.stringify(joined.body)).toBe(200);
  await api.confirmPending(admin, mspId);
  expect(await api.orgsOf(person)).toEqual([orgId]);
  expect((await api.call(person, "GET", "/api/collections")).body.data).toEqual(
    [],
  );
});

test("unknown tokens and anonymous callers are refused", async ({
  request,
}) => {
  const api = new Api(request);
  const person = await api.account("person");
  const bogus = "A".repeat(43);
  expect(
    (
      await api.call(person, "POST", "/api/keykeeper/enrollment/info", {
        token: bogus,
      })
    ).status,
  ).toBe(404);
  expect(
    (
      await api.call(person, "POST", "/api/keykeeper/enrollment/join", {
        token: bogus,
      })
    ).status,
  ).toBe(404);
  expect(
    (
      await api.call(null, "POST", "/api/keykeeper/enrollment/info", {
        token: bogus,
      })
    ).status,
  ).toBe(401);
  expect(
    (
      await api.call(null, "POST", "/api/keykeeper/enrollment/join", {
        token: bogus,
      })
    ).status,
  ).toBe(401);
});

/** A company's own organization with the Business preset, as New organization makes it. */
async function company(api: Api, owner: Account, name: string) {
  // The preset requires two-step login of its owners.
  await api.giveAuthenticator(owner);
  const created = await api.call(owner, "POST", "/api/keykeeper/organizations", {
    name,
    collectionName: encString(`everyone-${name}`),
    adminsCollectionName: encString(`admins-${name}`),
    preset: "business",
    key: encString(`org-key-for-${owner.email}`),
    keys: { publicKey: publicKey(`org-${name}`), encryptedPrivateKey: encString(`org-private-${name}`) },
  });
  expect(created.status, JSON.stringify(created.body)).toBe(200);
  return created.body.id as string;
}

/** Confirms everyone who accepted, as an owner's app does in the background. */
async function confirmAccepted(api: Api, owner: Account, orgId: string) {
  for (const member of await api.members(owner, orgId)) {
    if (member.status !== ACCEPTED) continue;
    const confirmed = await api.call(owner, "POST", `/api/organizations/${orgId}/users/${member.id}/confirm`, {
      key: encString(`org-key-for-${member.email}`),
    });
    expect(confirmed.status, JSON.stringify(confirmed.body)).toBe(200);
  }
}

// From tests/api/own-org.spec.ts (DESIGN.md, "A company's own IT").
test("someone joins a company's organization with its install command, gets Everyone, and waits for the org key", async ({
  request,
}) => {
  const api = new Api(request);
  const owner = await api.account("owner");
  const name = `Harbor Freight Co ${randomUUID().slice(0, 6)}`;
  const orgId = await company(api, owner, name);
  const install = () => api.call(owner, "GET", `/api/keykeeper/organizations/${orgId}/enrollment`);
  const { token } = (await install()).body;

  const person = await invitedPerson(api, owner, orgId);
  const info = await api.call(person, "POST", "/api/keykeeper/enrollment/info", { token });
  expect(info.status, JSON.stringify(info.body)).toBe(200);
  expect(info.body).toMatchObject({ organizationId: orgId, organizationName: name });

  const joined = await api.call(person, "POST", "/api/keykeeper/enrollment/join", {
    token,
    resetPasswordKey: encString(`recovery-key-${person.email}`),
  });
  expect(joined.status, JSON.stringify(joined.body)).toBe(200);
  expect(joined.body).toMatchObject({ organizationId: orgId, status: ACCEPTED });
  expect(await api.orgsOf(person)).toEqual([]);

  await confirmAccepted(api, owner, orgId);
  expect(await api.orgsOf(person)).toEqual([orgId]);
  const collections = await api.call(person, "GET", "/api/collections");
  expect(collections.body.data).toHaveLength(1);
  expect((await install()).body.joins).toBe(1);
});

// From tests/api/everyone.spec.ts (DESIGN.md, "Defaults (Business preset)").
test("joining with the install command doesn't fail after the organization deleted its Everyone, and gives nothing", async ({
  request,
}) => {
  const api = new Api(request);
  const owner = await api.account("owner");
  const name = `Harbor Supply Co ${randomUUID().slice(0, 6)}`;
  const orgId = await company(api, owner, name);
  const listed = await api.call(owner, "GET", `/api/organizations/${orgId}/collections`);
  const everyone = listed.body.data.find((c: { name: string }) => c.name === encString(`everyone-${name}`)).id;
  const deleted = await api.call(owner, "DELETE", `/api/organizations/${orgId}/collections/${everyone}`);
  expect(deleted.status, JSON.stringify(deleted.body)).toBe(200);

  const command = await api.call(owner, "GET", `/api/keykeeper/organizations/${orgId}/enrollment`);
  expect(command.status, JSON.stringify(command.body)).toBe(200);
  const joiner = await invitedPerson(api, owner, orgId, "joiner");
  const joined = await api.call(joiner, "POST", "/api/keykeeper/enrollment/join", {
    token: command.body.token,
    resetPasswordKey: encString(`recovery-key-${joiner.email}`),
  });
  expect(joined.status, JSON.stringify(joined.body)).toBe(200);
  expect(joined.body).toMatchObject({ organizationId: orgId, status: ACCEPTED });
  await confirmAccepted(api, owner, orgId);
  const joinerId = (await api.members(owner, orgId)).find((m) => m.email === joiner.email)!.id;
  const grants = await api.call(owner, "GET", `/api/organizations/${orgId}/users/${joinerId}?includeCollections=true`);
  expect(grants.body.collections).toEqual([]);
});

// From tests/api/join-seals.spec.ts (DESIGN.md, "Joins a hacked server can't forge").
test("a join with the install command brings its proof and the command's secret to the lists of who's waiting", async ({
  request,
}) => {
  const api = new Api(request);
  const admin = await api.account("seal-admin");
  const mspId = await api.msp(admin, "Seal IT");
  const orgId = await api.client(admin, mspId, `Seal Dental ${randomUUID().slice(0, 6)}`);
  const secret = encString("join-secret");
  const joiningSeal = `v3.default.${1_793_059_200 + 3}.${Buffer.alloc(16, 3).toString("base64url")}.${Buffer.alloc(32, 3).toString("base64url")}`;
  const proof = Buffer.alloc(32, 6).toString("base64");
  const sealed = await api.call(admin, "PUT", `/api/keykeeper/msp/${mspId}/seals`, {
    joining: [{ organizationId: orgId, seal: joiningSeal }],
    secrets: [{ organizationId: orgId, secret }],
  });
  expect(sealed.status, JSON.stringify(sealed.body)).toBe(200);
  const enrollment = await api.call(admin, "GET", `/api/keykeeper/msp/${mspId}/clients/${orgId}/enrollment`);
  expect(enrollment.body.secret).toBe(secret);

  const joiner = await invitedPerson(api, admin, orgId, "vouch-joiner");
  const joined = await api.call(joiner, "POST", "/api/keykeeper/enrollment/join", {
    token: enrollment.body.token,
    proof,
  });
  expect(joined.status, JSON.stringify(joined.body)).toBe(200);

  const joining = { autoConfirm: true, domains: [], seal: joiningSeal };
  const pending = await api.call(admin, "GET", `/api/keykeeper/msp/${mspId}/pending`);
  expect(pending.body.data.find((p: { email: string }) => p.email === joiner.email)).toMatchObject({
    joining,
    inviteSeal: null,
    joinProof: proof,
    enrollmentSecret: secret,
  });
  // The organizations list says the same.
  const everywhere = await api.call(admin, "GET", "/api/keykeeper/organizations/pending");
  expect(
    everywhere.body.data.find((p: { email: string }) => p.email === joiner.email),
  ).toMatchObject({ joinProof: proof, enrollmentSecret: secret, joining });
});
