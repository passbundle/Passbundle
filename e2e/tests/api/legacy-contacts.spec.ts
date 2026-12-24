// Legacy contacts on the hybrid wrap (DESIGN.md, "Legacy contacts", "On the
// hybrid wrap"; "Quantum-safe encryption", piece 5), through the server's
// API with real keys: a grantor names two contacts, confirms each with their
// user key wrapped to the contact's own hybrid key (purpose 3, bound to the
// entry, the grantor, and the contact); each asks, waits, and is approved;
// one views the grantor's items and the other takes over, each opening the
// wrap with their own hybrid key as their web vault does. And the server
// takes a contact's key only as a quantum-safe wrap to that contact's current
// key, never RSA, at confirm and at an update, keeping nothing it refused.
// A key change's wraps are in key-change.spec.ts. The server checks forms and
// hashes, and never opens anything.
import { expect, test } from "@playwright/test";

import {
  decrypt,
  encrypt,
  encryptTo,
  masterKeys,
  openLegacyContactKey,
  type RealAccount,
  realAccount,
  realPersonalLogin,
  standInHybridPublicKey,
  wrapHybrid,
  wrapLegacyContactKey,
} from "../support/vault-crypto";

import { Api } from "./support";

const pq1 = /^pq1\.[A-Za-z0-9+/]{2380}$/;
const VIEW = 0;
const TAKEOVER = 1;
const ACCEPTED = 1;
const CONFIRMED = 2;
const ASKED = 3;
const APPROVED = 4;
const NOT_VALID = "Emergency access not valid.";

// What the server says when a contact's key isn't a quantum-safe wrap to the
// contact's current key (passbundle-server, keykeeper_hybrid.rs).
const RSA_WRAP = "This server doesn't take keys shared with RSA. Update the app, then try again.";
const NOT_A_WRAP = "That isn't a quantum-safe shared key this server takes. Update the app, then try again.";
const OTHER_PURPOSE = "That shared key was made for something else. Update the app, then try again.";
const OTHER_KEY = "That shared key isn't for this person's current key. Reload, then try again.";

async function ok(result: Promise<{ status: number; body: any }>) {
  const { status, body } = await result;
  expect(status, JSON.stringify(body)).toBe(200);
  return body;
}

/** The grantor names `contact` (a server without email accepts for an existing account), and the entry's id. */
async function named(api: Api, grantor: RealAccount, contact: RealAccount, type: number): Promise<string> {
  await ok(api.call(grantor, "POST", "/api/emergency-access/invite", { email: contact.email, type, waitTimeDays: 7 }));
  const trusted = await ok(api.call(grantor, "GET", "/api/emergency-access/trusted"));
  const entry = trusted.data.find((e: { email: string }) => e.email === contact.email);
  expect(entry, JSON.stringify(trusted.data)).toBeTruthy();
  expect([entry.status, entry.granteeId]).toEqual([ACCEPTED, contact.userId]);
  return entry.id;
}

/** The entry's status, as the grantor's list has it. */
async function statusOf(api: Api, grantor: RealAccount, id: string): Promise<number> {
  const trusted = await ok(api.call(grantor, "GET", "/api/emergency-access/trusted"));
  return trusted.data.find((e: { id: string }) => e.id === id).status;
}

test("a contact confirmed with a quantum-safe wrap asks, waits, is approved, and views or takes over, opening it with their own key", async ({
  request,
}) => {
  test.setTimeout(180_000);
  const api = new Api(request);
  const grantor = await realAccount(request, "legacy-grantor");
  const viewer = await realAccount(request, "legacy-viewer");
  const heir = await realAccount(request, "legacy-heir");
  await realPersonalLogin(request, grantor, {
    name: "Bank",
    username: "grantor@bank.test",
    password: "not-a-real-password",
    uri: "https://bank.test",
  });

  const views = await named(api, grantor, viewer, VIEW);
  const takes = await named(api, grantor, heir, TAKEOVER);

  // The grantor's web vault reads each contact's hybrid key where the apps
  // read a person's keys, and wraps the user key to it.
  for (const [id, contact] of [
    [views, viewer],
    [takes, heir],
  ] as const) {
    const keys = await ok(api.call(grantor, "GET", `/api/users/${contact.userId}/public-key`));
    expect(keys.keykeeperKemPublicKey).toBe(contact.kem.publicKey.toString("base64"));
    const key = wrapLegacyContactKey(contact, id, grantor.userId, grantor.userKey);
    expect(key).toMatch(pq1);
    await ok(api.call(grantor, "POST", `/api/emergency-access/${id}/confirm`, { key }));
    expect(await statusOf(api, grantor, id)).toBe(CONFIRMED);

    // The contact's list names the grantor, which their web vault binds the
    // wrap to.
    const granted = await ok(api.call(contact, "GET", "/api/emergency-access/granted"));
    expect(granted.data.find((e: { id: string }) => e.id === id).grantorId).toBe(grantor.userId);

    // They ask, and while they wait nothing opens.
    await ok(api.call(contact, "POST", `/api/emergency-access/${id}/initiate`));
    expect(await statusOf(api, grantor, id)).toBe(ASKED);
    for (const action of ["view", "takeover"]) {
      const refused = await api.call(contact, "POST", `/api/emergency-access/${id}/${action}`);
      expect([refused.status, refused.body.message], action).toEqual([400, NOT_VALID]);
    }
    await ok(api.call(grantor, "POST", `/api/emergency-access/${id}/approve`));
    expect(await statusOf(api, grantor, id)).toBe(APPROVED);
  }

  // View: the wrap opens with the viewer's own hybrid key for this entry and
  // this grantor, and its key opens the grantor's items.
  const view = await ok(api.call(viewer, "POST", `/api/emergency-access/${views}/view`));
  expect(view.keyEncrypted).toMatch(pq1);
  const viewed = openLegacyContactKey(viewer, views, grantor.userId, view.keyEncrypted);
  expect(viewed.equals(grantor.userKey)).toBe(true);
  expect(view.ciphers.map((c: { name: string }) => decrypt(viewed, c.name).toString())).toEqual(["Bank"]);
  // A View contact can't take over, and the heir can't view.
  expect((await api.call(viewer, "POST", `/api/emergency-access/${views}/takeover`)).status).toBe(400);
  expect((await api.call(heir, "POST", `/api/emergency-access/${takes}/view`)).status).toBe(400);

  // Takeover: the heir opens the grantor's key with their own hybrid key, and
  // sets a new master password with it, as the web vault does.
  const takeover = await ok(api.call(heir, "POST", `/api/emergency-access/${takes}/takeover`));
  expect(takeover.keyEncrypted).toMatch(pq1);
  expect([takeover.kdf, takeover.kdfIterations]).toEqual([0, 600_000]);
  const taken = openLegacyContactKey(heir, takes, grantor.userId, takeover.keyEncrypted);
  expect(taken.equals(grantor.userKey)).toBe(true);
  const newPassword = `taken over ${grantor.email}`;
  const { passwordHash, stretched } = masterKeys(grantor.email, newPassword);
  const kdf = { kdfType: 0, iterations: 600_000 };
  await ok(
    api.call(heir, "POST", `/api/emergency-access/${takes}/password`, {
      authenticationData: { salt: grantor.email, kdf, masterPasswordAuthenticationHash: passwordHash },
      unlockData: { salt: grantor.email, kdf, masterKeyWrappedUserKey: encrypt(stretched, taken) },
    }),
  );
  const token = await api.logIn(grantor.email, passwordHash);
  const sync = await ok(api.call({ token }, "GET", "/api/sync?excludeDomains=true"));
  expect(decrypt(stretched, sync.profile.key).equals(grantor.userKey)).toBe(true);
  expect(decrypt(taken, sync.ciphers[0].name).toString()).toBe("Bank");
});

test("the server takes a contact's key only as a quantum-safe wrap to that contact's current key, at confirm and at an update", async ({
  request,
}) => {
  test.setTimeout(120_000);
  const api = new Api(request);
  const grantor = await realAccount(request, "legacy-refusals-grantor");
  const contact = await realAccount(request, "legacy-refusals-contact");
  const someoneElse = await realAccount(request, "legacy-refusals-other");
  const id = await named(api, grantor, contact, VIEW);
  const context = [id, grantor.userId, contact.userId];

  const refusals: [string, string, string][] = [
    ["RSA (type 4), to the contact's RSA key", encryptTo(contact.publicKey, grantor.userKey), RSA_WRAP],
    ["type 3", `3.${encryptTo(contact.publicKey, grantor.userKey).slice(2)}`, RSA_WRAP],
    ["the user key in a type 2 string", encrypt(grantor.userKey, grantor.userKey), NOT_A_WRAP],
    ["a public key, not a wrap", standInHybridPublicKey(), NOT_A_WRAP],
    ["a wrap cut short", wrapLegacyContactKey(contact, id, grantor.userId, grantor.userKey).slice(0, -8), NOT_A_WRAP],
    ["an organization key's wrap", wrapHybrid(contact.kem.publicKey, "organizationKey", context, grantor.userKey), OTHER_PURPOSE],
    ["a sign-in approval's wrap", wrapHybrid(contact.kem.publicKey, "signInApproval", context, grantor.userKey), OTHER_PURPOSE],
    [
      "a wrap to someone else's key",
      wrapLegacyContactKey(someoneElse, id, grantor.userId, grantor.userKey),
      OTHER_KEY,
    ],
  ];
  for (const [what, key, message] of refusals) {
    const refused = await api.call(grantor, "POST", `/api/emergency-access/${id}/confirm`, { key });
    expect([refused.status, refused.body.message], what).toEqual([400, message]);
    expect(await statusOf(api, grantor, id), what).toBe(ACCEPTED);
  }
  const confirmed = wrapLegacyContactKey(contact, id, grantor.userId, grantor.userKey);
  await ok(api.call(grantor, "POST", `/api/emergency-access/${id}/confirm`, { key: confirmed }));

  // An update that carries a key: the same rules, and a refused one changes
  // nothing, its type and wait included.
  for (const [what, keyEncrypted, message] of refusals) {
    const refused = await api.call(grantor, "PUT", `/api/emergency-access/${id}`, {
      type: TAKEOVER,
      waitTimeDays: 3,
      keyEncrypted,
    });
    expect([refused.status, refused.body.message], what).toEqual([400, message]);
  }
  const trusted = await ok(api.call(grantor, "GET", "/api/emergency-access/trusted"));
  expect(trusted.data.find((e: { id: string }) => e.id === id)).toEqual(
    expect.objectContaining({ status: CONFIRMED, type: VIEW, waitTimeDays: 7 }),
  );
  const updated = wrapLegacyContactKey(contact, id, grantor.userId, grantor.userKey);
  await ok(api.call(grantor, "PUT", `/api/emergency-access/${id}`, { type: VIEW, waitTimeDays: 7, keyEncrypted: updated }));
  // An update without a key keeps the one there.
  await ok(api.call(grantor, "PUT", `/api/emergency-access/${id}`, { type: VIEW, waitTimeDays: 5 }));

  await ok(api.call(contact, "POST", `/api/emergency-access/${id}/initiate`));
  await ok(api.call(grantor, "POST", `/api/emergency-access/${id}/approve`));
  const view = await ok(api.call(contact, "POST", `/api/emergency-access/${id}/view`));
  expect(view.keyEncrypted).toBe(updated);
  expect(openLegacyContactKey(contact, id, grantor.userId, view.keyEncrypted).equals(grantor.userKey)).toBe(true);
});
