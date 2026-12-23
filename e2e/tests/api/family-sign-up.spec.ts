// Signing up with a family's invite link on a server that isn't taking new
// accounts (DESIGN.md, "A family's invite link", "Signing up with the link"),
// black box, on a server set up as the hosted service is while it's
// invite-only: plans enforced, sign-up closed, the admin page on.
//
// - The operator invites the family's owner, who makes a family with New
//   organization: it's on Families from its first day, six people and no
//   company features.
// - The spouse and the child sign up with the family's link, with any
//   address: each account is made in the family, waiting for its key, and
//   the owner confirms them. The child's browser brings its join's proof
//   with its next join.
// - Without the link, with a link that doesn't work, and for a full family,
//   no account is made, also when the link stops working or the family
//   fills between the form's two steps.
// - A legacy contact's invitation reaches only someone with an account.
//
// The test server sends no email, so the form's first step hands back its
// token. The tests stand in for the browser: tokens are random, and sealed
// settings and proofs are stand-ins of the right form.
import { randomBytes, randomUUID } from "node:crypto";

import { type APIRequestContext, expect, test } from "@playwright/test";

import { familySignUpServerPort } from "../../paths.mjs";
import { type PlansServer, startPlansServer } from "../support/plans";

import { type Account, Api, encString, joinProof, publicKey, type Result, standInKemKeys } from "./support";

const LINK_DOESNT_WORK = "This invite link doesn't work. Ask whoever sent it for a new one.";
const CLOSED = "This server isn't taking new accounts.";
const FULL = "A Families plan covers 6 people, and this one has 6. Remove someone first.";
const NO_ACCOUNT_HERE =
  "Your legacy contact needs an account here first, and this server isn't taking new accounts. Name someone who has one.";

let server: PlansServer | undefined;

test.describe.configure({ mode: "serial" });
test.use({ baseURL: `https://127.0.0.1:${familySignUpServerPort}` });

test.beforeAll(async ({ playwright }) => {
  test.setTimeout(120_000);
  server = await startPlansServer(playwright, familySignUpServerPort, true, { KK_SIGNUPS: "closed" });
});

test.afterAll(async () => {
  await server?.stop();
});

function expectOk(answer: Result) {
  expect(answer.status, JSON.stringify(answer.body)).toBe(200);
}

const newToken = () => randomBytes(32).toString("base64url");
const address = (prefix: string) => `${prefix}-${randomUUID().slice(0, 8)}@family.example.test`;

/** The operator invites the owner, who makes an account and a family with New organization. */
async function owner(api: Api, prefix: string): Promise<{ owner: Account; orgId: string }> {
  const email = address(prefix);
  await server!.operator.invite(email);
  const owner = await api.account(prefix, email);
  const name = `${prefix} family`;
  const created = await api.call(owner, "POST", "/api/keykeeper/organizations", {
    name,
    collectionName: encString(`collection-${name}`),
    preset: "family",
    ...(await api.orgCreation(owner, name)),
  });
  expectOk(created);
  return { owner, orgId: created.body.id as string };
}

/** Makes or replaces the family's link, as the owner's browser does; returns its token. */
async function makeLink(api: Api, owner: Account, orgId: string): Promise<string> {
  const token = newToken();
  expectOk(
    await api.call(owner, "PUT", `/api/keykeeper/organizations/${orgId}/family-link`, {
      token,
      sealed: encString(`settings-${token}`),
      automatic: false,
      days: 7,
      collectionId: null,
    }),
  );
  return token;
}

type Link = { organizationId: string; token: string } | undefined;

/** The sign-up form's first step, with the family's link or without. */
async function firstStep(request: APIRequestContext, email: string, link: Link): Promise<Result> {
  const response = await request.post("/identity/accounts/register/send-verification-email", {
    data: { email, name: email.split("@")[0], receiveMarketingEmails: false, keykeeperFamilyLink: link },
    headers: { Accept: "application/json" },
  });
  const text = await response.text();
  let body: unknown = text;
  try {
    body = JSON.parse(text);
  } catch {
    // The token comes as JSON; an error as JSON too.
  }
  return { status: response.status(), body };
}

/** The form's second step, which makes the account, with the token the first gave. */
async function secondStep(
  request: APIRequestContext,
  email: string,
  verification: string,
  link: Link,
): Promise<Result> {
  const kemKeys = standInKemKeys();
  const response = await request.post("/identity/accounts/register/finish", {
    data: {
      email,
      emailVerificationToken: verification,
      masterPasswordHash: Buffer.from(`hash-${email}`).toString("base64"),
      masterPasswordHint: null,
      userSymmetricKey: encString(`user-key-${email}`),
      userAsymmetricKeys: { publicKey: publicKey(email), encryptedPrivateKey: encString(`private-key-${email}`) },
      ...kemKeys,
      kdf: 0,
      kdfIterations: 600000,
      keykeeperFamilyLink: link,
    },
  });
  const text = await response.text();
  return { status: response.status(), body: text ? JSON.parse(text) : null };
}

/** Signs up with the family's link, both steps, and signs in. */
async function signUp(api: Api, request: APIRequestContext, prefix: string, link: Link): Promise<Account> {
  const email = address(prefix);
  const first = await firstStep(request, email, link);
  expectOk(first);
  expectOk(await secondStep(request, email, first.body as string, link));
  const password = Buffer.from(`hash-${email}`).toString("base64");
  const token = await api.logIn(email, password);
  const profile = await api.call({ token }, "GET", "/api/accounts/profile");
  expectOk(profile);
  return { email, password, token, userId: profile.body.id };
}

/** Someone in the list of who's waiting, as the owner's apps get it. */
async function waitingEntry(api: Api, as: Account, email: string) {
  const pending = await api.call(as, "GET", "/api/keykeeper/organizations/pending");
  expectOk(pending);
  return pending.body.data.find((p: { email: string }) => p.email === email);
}

function expectRefused(answer: Result, status: number, sentence: string) {
  expect(answer.status, JSON.stringify(answer.body)).toBe(status);
  expect((answer.body as { message: string }).message).toBe(sentence);
}

test("a family signs up with its link on an invite-only server: each account is made in the family", async ({
  request,
}) => {
  test.setTimeout(240_000);
  const api = new Api(request);
  const { owner: ana, orgId } = await owner(api, "rivera-owner");

  // On Families from its first day: six people, and no company features.
  const sync = await api.call(ana, "GET", "/api/sync?excludeDomains=true");
  expectOk(sync);
  const family = sync.body.profile.organizations.find((o: { id: string }) => o.id === orgId);
  expect(family).toMatchObject({ seats: 6, productTierType: 1, usePolicies: false, useGroups: false });

  const token = await makeLink(api, ana, orgId);
  const link = { organizationId: orgId, token };

  // Without the link, nobody new gets past the form's first step.
  const stranger = address("stranger");
  expectRefused(await firstStep(request, stranger, undefined), 400, CLOSED);
  expect(await server!.operator.hasAccount(stranger)).toBe(false);

  // The spouse and the child sign up with the link, with their own addresses.
  const spouse = await signUp(api, request, "rivera-spouse", link);
  const child = await signUp(api, request, "rivera-child", link);
  const members = await api.members(ana, orgId);
  expect(members.map((m) => [m.email, m.status]).sort()).toEqual(
    [
      [ana.email, 2],
      [child.email, 1],
      [spouse.email, 1],
    ].sort(),
  );
  const view = await api.call(ana, "GET", `/api/keykeeper/organizations/${orgId}/family-link`);
  expect(view.body.joins.map((j: { email: string }) => j.email).sort()).toEqual([child.email, spouse.email].sort());

  // Each waits for the family's key, with no proof yet; the child's browser
  // brings its proof with its next join, which changes nothing else.
  expect(await waitingEntry(api, ana, spouse.email)).toMatchObject({ autoConfirm: false, familyLink: { joinProof: null } });
  const again = await api.call(child, "POST", "/api/keykeeper/family-link/join", {
    organizationId: orgId,
    token,
    proof: joinProof(7),
  });
  expectOk(again);
  expect(again.body).toMatchObject({ organizationId: orgId, status: 1, automatic: false });
  expect(await waitingEntry(api, ana, child.email)).toMatchObject({ familyLink: { joinProof: joinProof(7) } });

  // The owner lets both in with one tap.
  for (const joiner of [spouse, child]) {
    const entry = await waitingEntry(api, ana, joiner.email);
    expectOk(
      await api.call(ana, "POST", `/api/organizations/${orgId}/users/${entry.memberId}/confirm`, {
        key: await api.orgKeyFor(ana, joiner),
      }),
    );
  }
  expect((await api.members(ana, orgId)).every((m) => m.status === 2)).toBe(true);
});

test("a link that doesn't work and a full family make no account, between the form's two steps too", async ({
  request,
}) => {
  test.setTimeout(300_000);
  const api = new Api(request);
  const { owner: rosa, orgId } = await owner(api, "silva-owner");
  const first = { organizationId: orgId, token: await makeLink(api, rosa, orgId) };

  // A token that isn't the link's.
  const wrong = address("wrong");
  expectRefused(await firstStep(request, wrong, { organizationId: orgId, token: newToken() }), 404, LINK_DOESNT_WORK);
  expect(await server!.operator.hasAccount(wrong)).toBe(false);

  // The link is turned off after the first step: the second makes nothing.
  const turnedOff = address("turned-off");
  const started = await firstStep(request, turnedOff, first);
  expectOk(started);
  expectOk(
    await api.call(rosa, "DELETE", `/api/keykeeper/organizations/${orgId}/family-link`, { sealed: encString("off") }),
  );
  expectRefused(await secondStep(request, turnedOff, started.body as string, first), 404, LINK_DOESNT_WORK);
  expect(await server!.operator.hasAccount(turnedOff)).toBe(false);

  // A new link: four sign up, and with the owner the family has five.
  const link = { organizationId: orgId, token: await makeLink(api, rosa, orgId) };
  for (let n = 1; n <= 4; n++) {
    await signUp(api, request, `silva-${n}`, link);
  }

  // One starts with the last place free; another takes it first.
  const late = address("late");
  const lateStarted = await firstStep(request, late, link);
  expectOk(lateStarted);
  await signUp(api, request, "silva-quicker", link);
  expectRefused(await secondStep(request, late, lateStarted.body as string, link), 400, FULL);
  expect(await server!.operator.hasAccount(late)).toBe(false);

  // A seventh is refused at the first step.
  const seventh = address("seventh");
  expectRefused(await firstStep(request, seventh, link), 400, FULL);
  expect(await server!.operator.hasAccount(seventh)).toBe(false);
  expect((await api.members(rosa, orgId)).length).toBe(6);
});

test("a legacy contact's invitation reaches only someone with an account", async ({ request }) => {
  test.setTimeout(180_000);
  const api = new Api(request);
  const { owner: ana, orgId } = await owner(api, "okafor-owner");
  const spouse = await signUp(api, request, "okafor-spouse", {
    organizationId: orgId,
    token: await makeLink(api, ana, orgId),
  });

  const invite = (email: string, type: number) =>
    api.call(ana, "POST", "/api/emergency-access/invite", { email, type, waitTimeDays: 7 });
  const outsider = address("outsider");
  expectRefused(await invite(outsider, 0), 400, NO_ACCOUNT_HERE);
  expect(await server!.operator.hasAccount(outsider)).toBe(false);
  expectOk(await invite(spouse.email, 1));
  const contacts = await api.call(ana, "GET", "/api/emergency-access/trusted");
  expectOk(contacts);
  expect(contacts.body.data.map((c: { email: string }) => c.email)).toEqual([spouse.email]);
});
