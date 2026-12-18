// Organization keys shared with the hybrid wrap (DESIGN.md, "Quantum-safe
// encryption", "Order of work", piece 1), through the server's API: an owner
// makes an organization, invites, and confirms with real keys, and every
// organization key is a `pq1.` wrap that the member's own hybrid key opens;
// the keys are served where the apps read them; and the server takes an
// organization key only as a hybrid wrap to the person's current key, never
// RSA, an organization only with the id the browser made, and an account only
// with a hybrid key pair. The server checks forms and hashes, and never opens
// anything (DESIGN.md, "Formats").
import { randomBytes, randomUUID } from "node:crypto";

import { type APIRequestContext, expect, test } from "@playwright/test";

import {
  decrypt,
  encryptTo,
  openHybridPrivateForm,
  openOrganizationKey,
  realAccount,
  realCollection,
  realLogin,
  realMember,
  realOrganization,
  rsaKeyPair,
  standInHybridPublicKey,
  standInHybridWrap,
} from "../support/vault-crypto";

import { Api, encString, publicKey, standInKemKeys } from "./support";

const pq1 = /^pq1\.[A-Za-z0-9+/]{2380}$/;

test("an owner makes an organization, invites, and confirms, and every organization key is a hybrid wrap its holder's own key opens", async ({
  request,
}) => {
  test.setTimeout(120_000);
  const api = new Api(request);
  const owner = await realAccount(request, "hybrid-owner");
  const member = await realAccount(request, "hybrid-member");
  const org = await realOrganization(request, owner, "Hybrid Dental");
  const folder = await realCollection(request, owner, org, "Front desk");
  await realLogin(request, owner, org, folder, {
    name: "Front desk PC",
    username: "frontdesk@hybrid.test",
    password: "not-a-real-password",
    uri: "https://hybrid.test",
  });
  await realMember(request, owner, org, member, [
    { id: folder, readOnly: false, hidePasswords: false, manage: false },
  ]);

  for (const who of [owner, member]) {
    const sync = await api.call(who, "GET", "/api/sync?excludeDomains=true");
    expect(sync.status, JSON.stringify(sync.body)).toBe(200);
    // The account's own pair, as sync gives it: the private form opens with
    // its user key to the same pair.
    const profile = sync.body.profile;
    expect(profile.keykeeperKemPublicKey).toBe(who.kem.publicKey.toString("base64"));
    expect(openHybridPrivateForm(who.userKey, profile.keykeeperKemPrivateKey).publicKey.equals(who.kem.publicKey)).toBe(
      true,
    );
    // The organization's key, kept as the app sent it: a hybrid wrap, which
    // opens with the account's own key for this organization and this person.
    const mine = profile.organizations.find((o: { id: string }) => o.id === org.id);
    expect(mine.key).toMatch(pq1);
    expect(openOrganizationKey(who, org.id, mine.key).equals(org.key)).toBe(true);
    const item = sync.body.ciphers.find((c: { organizationId: string | null }) => c.organizationId === org.id);
    expect(decrypt(org.key, item.name).toString()).toBe("Front desk PC");
  }
});

test("the keys are where the apps read them: sign-in, a person's public keys, bulk confirm's, and the organization's own pair", async ({
  request,
}) => {
  const api = new Api(request);
  const owner = await realAccount(request, "hybrid-keys-owner");
  const member = await realAccount(request, "hybrid-keys-member");
  const org = await realOrganization(request, owner, "Hybrid Keys Co");

  // Signing in gives the account's own pair beside its RSA private key.
  const signedIn = await api.signIn(owner.email, owner.passwordHash);
  expect(signedIn.status, JSON.stringify(signedIn.body)).toBe(200);
  expect(signedIn.body.KeykeeperKemPublicKey).toBe(owner.kem.publicKey.toString("base64"));
  expect(
    openHybridPrivateForm(owner.userKey, signedIn.body.KeykeeperKemPrivateKey).publicKey.equals(owner.kem.publicKey),
  ).toBe(true);

  // Upstream's lookup of someone's public key has the hybrid one beside the RSA one.
  const looked = await api.call(owner, "GET", `/api/users/${member.userId}/public-key`);
  expect(looked.status, JSON.stringify(looked.body)).toBe(200);
  expect(looked.body.publicKey).toBe(member.publicKey.toString("base64"));
  expect(looked.body.keykeeperKemPublicKey).toBe(member.kem.publicKey.toString("base64"));

  // So do the keys bulk confirm reads for someone waiting.
  const invited = await api.call(owner, "POST", `/api/organizations/${org.id}/users/invite`, {
    emails: [member.email],
    type: 2,
    collections: [],
    groups: [],
    permissions: {},
  });
  expect(invited.status, JSON.stringify(invited.body)).toBe(200);
  const waiting = (await api.members(owner, org.id)).find((m) => m.email === member.email)!;
  const keys = await api.call(owner, "POST", `/api/organizations/${org.id}/users/public-keys`, { ids: [waiting.id] });
  expect(keys.status, JSON.stringify(keys.body)).toBe(200);
  expect(keys.body.data.map((k: { id: string; keykeeperKemPublicKey: string }) => [k.id, k.keykeeperKemPublicKey])).toEqual([
    [waiting.id, member.kem.publicKey.toString("base64")],
  ]);

  // The organization's own pair, its private form under its key.
  const orgKeys = await api.call(owner, "GET", `/api/organizations/${org.id}/keys`);
  expect(orgKeys.status, JSON.stringify(orgKeys.body)).toBe(200);
  expect(orgKeys.body.keykeeperKemPublicKey).toBe(org.kem.publicKey.toString("base64"));
  expect(openHybridPrivateForm(org.key, orgKeys.body.keykeeperKemPrivateKey).publicKey.equals(org.kem.publicKey)).toBe(
    true,
  );
});

test("an organization key is taken only as a hybrid wrap to the person's current key: never RSA, in a confirm or a bulk confirm", async ({
  request,
}) => {
  const api = new Api(request);
  const owner = await api.account("no-rsa-owner");
  const member = await api.account("no-rsa-member");
  const orgId = await api.organization(owner, "No RSA Co");
  const membershipId = await api.addMember(owner, orgId, member, "user", { confirm: false });
  const status = async () => (await api.members(owner, orgId)).find((m) => m.id === membershipId)!.status;
  const accepted = await status();
  const rsa = rsaKeyPair();
  const rsaBody = () => randomBytes(256).toString("base64");
  const refused: [string, string][] = [
    ["type 3 (RSA-OAEP with SHA-256)", `3.${rsaBody()}`],
    ["type 4 (RSA-OAEP with SHA-1), to the member's RSA key", encryptTo(rsa.publicKey, randomBytes(64))],
    ["type 5", `5.${rsaBody()}|${randomBytes(32).toString("base64")}`],
    ["type 6", `6.${rsaBody()}|${randomBytes(32).toString("base64")}`],
    ["a type 2 string", encString("org-key")],
    ["a hybrid wrap to another key", standInHybridWrap(standInHybridPublicKey())],
    ["a hybrid wrap made for account recovery", standInHybridWrap(member.kemPublicKey!, "accountRecovery")],
    ["a hybrid wrap cut short", standInHybridWrap(member.kemPublicKey!).slice(0, -4)],
  ];
  for (const [what, key] of refused) {
    const answer = await api.call(owner, "POST", `/api/organizations/${orgId}/users/${membershipId}/confirm`, { key });
    expect(answer.status, `${what}: ${JSON.stringify(answer.body)}`).toBe(400);
    expect(await status(), what).toBe(accepted);
  }
  // Bulk confirm: refused as a whole or for that person, never kept.
  const bulk = await api.call(owner, "POST", `/api/organizations/${orgId}/users/confirm`, {
    keys: [{ id: membershipId, key: encryptTo(rsa.publicKey, randomBytes(64)) }],
  });
  if (bulk.status === 200) {
    expect(bulk.body.data.find((r: { id: string }) => r.id === membershipId)?.error, JSON.stringify(bulk.body)).toBeTruthy();
  } else {
    expect(bulk.status, JSON.stringify(bulk.body)).toBe(400);
  }
  expect(await status()).toBe(accepted);

  // A wrap to the member's current hybrid key is taken, and kept as sent.
  const key = await api.orgKeyFor(owner, member);
  const confirmed = await api.call(owner, "POST", `/api/organizations/${orgId}/users/${membershipId}/confirm`, { key });
  expect(confirmed.status, JSON.stringify(confirmed.body)).toBe(200);
  const profile = await api.call(member, "GET", "/api/accounts/profile");
  expect(profile.body.organizations.find((o: { id: string }) => o.id === orgId).key).toBe(key);
});

test("an organization is made only with the id its browser made, a hybrid pair, and its key wrapped to the owner's hybrid key", async ({
  request,
}) => {
  test.setTimeout(120_000);
  const api = new Api(request);
  const owner = await api.account("org-id-owner");
  const someoneElse = await api.account("org-id-other");
  const mspId = await api.msp(owner, "Org Id IT");
  const taken = await api.organization(owner, "Taken Co");
  const ways: [string, string, Record<string, unknown>][] = [
    ["upstream's", "/api/organizations", { billingEmail: owner.email, planType: 0 }],
    ["a company's own", "/api/keykeeper/organizations", {}],
    ["an MSP's client", `/api/keykeeper/msp/${mspId}/clients`, {}],
  ];
  for (const [way, path, extra] of ways) {
    const name = `Id Co ${way}`;
    const body = async () => ({
      name,
      collectionName: encString(`collection-${way}`),
      ...extra,
      ...(await api.orgCreation(owner, name)),
    });
    const refusals: [string, (b: Record<string, unknown>) => void, RegExp | null][] = [
      ["no id", (b) => delete b.keykeeperId, null],
      ["an id that isn't a UUID", (b) => (b.keykeeperId = "not-an-id"), null],
      ["an id in capitals", (b) => (b.keykeeperId = randomUUID().toUpperCase()), null],
      ["a version 1 UUID", (b) => (b.keykeeperId = "6f1d4c2e-8a3b-11ef-9c1d-0242ac120002"), null],
      ["an id in braces", (b) => (b.keykeeperId = `{${randomUUID()}}`), null],
      ["an organization's id already", (b) => (b.keykeeperId = taken), /taken/],
      ["its key wrapped to someone else's hybrid key", (b) => (b.key = standInHybridWrap(someoneElse.kemPublicKey!)), null],
      ["its key wrapped with RSA", (b) => (b.key = encryptTo(rsaKeyPair().publicKey, randomBytes(64))), null],
      ["its key as a type 2 string", (b) => (b.key = encString("org-key")), null],
      [
        "no hybrid pair",
        (b) => {
          delete b.keykeeperKemPublicKey;
          delete b.keykeeperKemPrivateKey;
        },
        null,
      ],
      ["a hybrid public key of 1,667 bytes", (b) => (b.keykeeperKemPublicKey = wrongSizeKey()), null],
      ["an RSA key where the hybrid key goes", (b) => (b.keykeeperKemPublicKey = publicKey("org")), null],
      ["a private form of the wrong size", (b) => (b.keykeeperKemPrivateKey = encString("private")), null],
    ];
    const before = await api.orgsOf(owner);
    for (const [what, change, message] of refusals) {
      const data = await body();
      change(data);
      const answer = await api.call(owner, "POST", path, data);
      expect(answer.status, `${way}, ${what}: ${JSON.stringify(answer.body)}`).toBe(400);
      if (message) {
        expect(answer.body.message, `${way}, ${what}`).toMatch(message);
      }
    }
    expect(await api.orgsOf(owner), way).toEqual(before);

    // With none of those, it's made, with exactly the id sent.
    const data = await body();
    const made = await api.call(owner, "POST", path, data);
    expect(made.status, `${way}: ${JSON.stringify(made.body)}`).toBe(200);
    expect(made.body.id).toBe(data.keykeeperId);
    expect(await api.orgsOf(owner)).toContain(data.keykeeperId);
  }
});

/** A hybrid public key one byte short, in base64. */
function wrongSizeKey(): string {
  return Buffer.from(standInHybridPublicKey(), "base64").subarray(0, 1667).toString("base64");
}

/** Signs up with stand-in keys and this hybrid pair, changed as the test asks. */
async function signUp(request: APIRequestContext, change: (data: Record<string, unknown>) => void) {
  const email = `hybrid-signup-${randomUUID().slice(0, 8)}@api.example.test`;
  const verify = await request.post("/identity/accounts/register/send-verification-email", {
    data: { email, name: "Hybrid", receiveMarketingEmails: false },
    headers: { Accept: "application/json" },
  });
  expect(verify.status(), await verify.text()).toBe(200);
  const data: Record<string, unknown> = {
    email,
    emailVerificationToken: await verify.json(),
    masterPasswordHash: Buffer.from(`hash-${email}`).toString("base64"),
    masterPasswordHint: null,
    userSymmetricKey: encString(`user-key-${email}`),
    userAsymmetricKeys: { publicKey: publicKey(email), encryptedPrivateKey: encString(`private-key-${email}`) },
    ...standInKemKeys(),
    kdf: 0,
    kdfIterations: 600000,
  };
  change(data);
  const finish = await request.post("/identity/accounts/register/finish", { data });
  return { status: finish.status(), text: await finish.text() };
}

test("making an account needs a hybrid key pair, in the form the apps make it", async ({ request }) => {
  const hybridPublicKey = (head: number[]) =>
    Buffer.concat([Buffer.from(head), Buffer.from(standInHybridPublicKey(), "base64").subarray(3)]).toString("base64");
  const refused: [string, (data: Record<string, unknown>) => void][] = [
    [
      "no hybrid pair",
      (d) => {
        delete d.keykeeperKemPublicKey;
        delete d.keykeeperKemPrivateKey;
      },
    ],
    ["only the public key", (d) => delete d.keykeeperKemPrivateKey],
    ["only the private key", (d) => delete d.keykeeperKemPublicKey],
    ["a public key of 1,667 bytes", (d) => (d.keykeeperKemPublicKey = wrongSizeKey())],
    ["a public key of another format", (d) => (d.keykeeperKemPublicKey = hybridPublicKey([2, 0x00, 0x51]))],
    ["a public key of another KEM", (d) => (d.keykeeperKemPublicKey = hybridPublicKey([1, 0x00, 0x50]))],
    ["an RSA public key", (d) => (d.keykeeperKemPublicKey = rsaKeyPair().publicKey.toString("base64"))],
    ["a private form of the wrong size", (d) => (d.keykeeperKemPrivateKey = encString("private"))],
  ];
  for (const [what, change] of refused) {
    const answer = await signUp(request, change);
    expect(answer.status, `${what}: ${answer.text}`).toBe(400);
  }
  const made = await signUp(request, () => {});
  expect(made.status, made.text).toBe(200);
});
