// There's no master password hint (DESIGN.md, "No master password hint
// (D64)"): an account is made, and its master password set and changed,
// without one; sending one is refused in plain words and changes nothing;
// asking for one gets the same answer whether or not the address has an
// account; and nothing the server answers with has one. That no email goes
// out either is in tests/mail/password-hint.spec.ts.
import { randomUUID } from "node:crypto";

import { type APIRequestContext, expect, test } from "@playwright/test";

import { Api, encString, publicKey, standInKemKeys } from "./support";

const HINT = "the blue door";
const REFUSED = "PassBundle doesn't keep a master password hint. Remove it and try again.";
const NONE = "This server doesn't keep master password hints.";

const b64 = (text: string) => Buffer.from(text).toString("base64");

async function verificationToken(request: APIRequestContext, email: string): Promise<string> {
  const verify = await request.post("/identity/accounts/register/send-verification-email", {
    data: { email, name: "Hint", receiveMarketingEmails: false },
    headers: { Accept: "application/json" },
  });
  expect(verify.status(), await verify.text()).toBe(200);
  return verify.json();
}

/** A registration, with what it says about a hint (nothing at all, by default). */
const registration = (email: string, token: string, hint: Record<string, unknown> = {}) => ({
  email,
  emailVerificationToken: token,
  masterPasswordHash: b64(`hash-${email}`),
  ...hint,
  userSymmetricKey: encString(`user-key-${email}`),
  userAsymmetricKeys: {
    publicKey: publicKey(email),
    encryptedPrivateKey: encString(`private-key-${email}`),
  },
  ...standInKemKeys(),
  kdf: 0,
  kdfIterations: 600000,
});

test("an account is made without a hint, and one sent with it is refused and makes nothing", async ({ request }) => {
  const api = new Api(request);
  const email = `hint-${randomUUID().slice(0, 8)}@api.example.test`;
  const token = await verificationToken(request, email);

  const refused = await request.post("/identity/accounts/register/finish", {
    data: registration(email, token, { masterPasswordHint: HINT }),
  });
  expect(refused.status(), await refused.text()).toBe(400);
  expect((await refused.json()).message).toBe(REFUSED);

  // Nothing was made: the same email and token make the account with no hint.
  const finish = await request.post("/identity/accounts/register/finish", {
    data: registration(email, token),
  });
  expect(finish.status(), await finish.text()).toBe(200);
  await api.logIn(email, b64(`hash-${email}`));

  // The web vault sends an empty one, which is none.
  const blank = `hint-${randomUUID().slice(0, 8)}@api.example.test`;
  const made = await request.post("/identity/accounts/register/finish", {
    data: registration(blank, await verificationToken(request, blank), { masterPasswordHint: "" }),
  });
  expect(made.status(), await made.text()).toBe(200);
});

test("the master password is changed without a hint, and one sent with it is refused and changes nothing", async ({
  request,
}) => {
  const api = new Api(request);
  const ana = await api.account("ana");
  const next = b64(`new-hash-${ana.email}`);
  const change = (hint: Record<string, unknown>) =>
    api.call(ana, "POST", "/api/accounts/password", {
      masterPasswordHash: ana.password,
      newMasterPasswordHash: next,
      key: encString(`new-user-key-${ana.email}`),
      ...hint,
    });

  const refused = await change({ masterPasswordHint: HINT });
  expect(refused.status, JSON.stringify(refused.body)).toBe(400);
  expect(refused.body.message).toBe(REFUSED);
  // The old one still signs in.
  await api.logIn(ana.email, ana.password);

  const changed = await change({ masterPasswordHint: "" });
  expect(changed.status, JSON.stringify(changed.body)).toBe(200);
  await api.logIn(ana.email, next);
});

test("the change as the web vault sends it now is refused with a hint too, and goes through without one", async ({
  request,
}) => {
  const api = new Api(request);
  const ana = await api.account("ana");
  const next = b64(`next-hash-${ana.email}`);
  const pbkdf2 = { kdfType: 0, iterations: 600000, memory: null, parallelism: null };
  const change = (hint: Record<string, unknown>) =>
    api.call(ana, "POST", "/api/accounts/password", {
      masterPasswordHash: ana.password,
      authenticationData: { salt: ana.email, kdf: pbkdf2, masterPasswordAuthenticationHash: next },
      unlockData: { salt: ana.email, kdf: pbkdf2, masterKeyWrappedUserKey: encString(`next-user-key-${ana.email}`) },
      ...hint,
    });
  const refused = await change({ masterPasswordHint: HINT });
  expect(refused.status, JSON.stringify(refused.body)).toBe(400);
  expect(refused.body.message).toBe(REFUSED);
  await api.logIn(ana.email, ana.password);
  const changed = await change({ masterPasswordHint: null });
  expect(changed.status, JSON.stringify(changed.body)).toBe(200);
  await api.logIn(ana.email, next);
});

test("asking for a hint gets the same answer for an address with an account and one without", async ({ request }) => {
  const api = new Api(request);
  const ana = await api.account("ana");
  const ask = async (email: string) => {
    const answer = await request.post("/api/accounts/password-hint", { data: { email } });
    return { status: answer.status(), body: await answer.json() };
  };
  const withAccount = await ask(ana.email);
  expect(withAccount.status).toBe(400);
  expect(withAccount.body.message).toBe(NONE);
  expect(await ask(`nobody-${randomUUID().slice(0, 8)}@api.example.test`)).toEqual(withAccount);
});

test("nothing the server answers an account with has a hint in it", async ({ request }) => {
  const api = new Api(request);
  const ana = await api.account("ana");
  const hints = (value: unknown): unknown[] =>
    value === null || typeof value !== "object"
      ? []
      : Object.entries(value).flatMap(([key, inner]) =>
          /passwordhint/i.test(key) ? [inner] : hints(inner),
        );
  for (const path of ["/api/sync", "/api/accounts/profile", "/api/accounts/keys", "/api/devices"]) {
    const answer = await api.call(ana, "GET", path);
    expect(answer.status, `${path}: ${JSON.stringify(answer.body)}`).toBe(200);
    expect(
      hints(answer.body).filter((hint) => hint !== null),
      path,
    ).toEqual([]);
  }
});
