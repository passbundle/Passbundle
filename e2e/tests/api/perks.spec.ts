// Perks, referral codes and the price lock (DESIGN.md, "Plans and billing",
// "Perks, referral codes and the price lock"; the owner's answers D55, D50,
// and D50.1), against the billing stand-in (billing-standin.mjs), with
// secrets made up for the run: no real provider is involved.
//
// - A perk code the owner makes on the admin page gives its perk at sign-up,
//   at once, until it's used up or switched off; a wrong code says only
//   "That code isn't valid.", and sign-up works without any code.
// - Families free for life lands on a paid family as soon as one is made.
// - A referral code from a paying account records who referred whom, once,
//   with the share then; the owner sees it in the referrer's tree and in the
//   month's report, which counts a payment once it's 30 days old.
// - A referral code of the organization someone was invited to is refused.
//
// The server and the stand-in are the test's own, on ports of their own.
import { type ChildProcess, spawn } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { type APIRequestContext, expect, test } from "@playwright/test";

import { perksServerPort, perksStandinPagesPort, perksStandinPort } from "../../paths.mjs";

import { type Account, Api, type Result, encString, publicKey, standInKemKeys } from "./support";

const e2eDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

const DAY = 86_400_000;

/** The run's secrets, made up here and kept in memory only. */
const made = (prefix: string) => `${prefix}${randomBytes(18).toString("base64url")}`;
const API_KEY = made("sk_test_");
const SECRET = made("whsec_");

const standinBase = `http://127.0.0.1:${perksStandinPort}`;

const NOT_VALID = "That code isn't valid.";
const USED_UP = "That code has been used up.";
const TURNED_OFF = "That code has been turned off.";
const OWN_REFERRAL = "A referral code can't be your own, or your organization's or its MSP's.";

/** A code's text no other run of these tests made. */
const codeText = (prefix: string) => `${prefix}${randomBytes(3).toString("hex").toUpperCase()}`;

/** A moment this far from now, to the second. */
const fromNow = (ms: number) => new Date(Math.floor((Date.now() + ms) / 1000) * 1000).toISOString();

async function result(response: { status(): number; text(): Promise<string> }): Promise<Result> {
  const text = await response.text();
  let body: unknown = text;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    // Not JSON; keep the text.
  }
  return { status: response.status(), body };
}

/** The error message of a refusal, as the clients show it. */
const message = (refused: Result) => (refused.body as { message?: string }).message;

/** The stand-in, as a test drives it. */
class Standin {
  constructor(private readonly http: APIRequestContext) {}

  private async control(method: "GET" | "POST", what: string, data?: unknown) {
    const answer = await this.http.fetch(`${standinBase}/control/${what}`, { method, data });
    expect(answer.status(), `stand-in ${what}`).toBe(200);
    return answer.json();
  }

  async customerOf(whose: string): Promise<string> {
    const customers: { id: string; whose: string }[] = await this.control("GET", "customers");
    const found = customers.filter((c) => c.whose === whose);
    expect(found.length, `one customer for ${whose}`).toBe(1);
    return found[0].id;
  }

  async setStanding(customer: string, standing: object | null) {
    await this.control("POST", "standing", { customer, standing });
  }
}

/** A year of Premium paid on `periodStart`, at `amountCents`, as the stand-in says it. */
const paidPremium = (periodStart: string, amountCents: number) => ({
  plan: "premium",
  standing: "until",
  until: new Date(new Date(periodStart).getTime() + 365 * DAY).toISOString(),
  renews: true,
  billed: "prepaid",
  subscription: `sub_${randomUUID().slice(0, 8)}`,
  paid: { price: "price_premium2026", amountCents, currency: "usd", interval: "year", periodStart },
});

type PerksServer = { process: ChildProcess; dataDir: string; admin: APIRequestContext };

let standinProcess: ChildProcess | undefined;
let standinHttp: APIRequestContext;
let standin: Standin;
let server: PerksServer | undefined;

test.use({ baseURL: `https://127.0.0.1:${perksServerPort}` });

test.beforeAll(async ({ playwright }) => {
  standinProcess = spawn(process.execPath, ["billing-standin.mjs"], {
    cwd: e2eDir,
    env: {
      ...process.env,
      KK_BILLING_STANDIN_PORT: perksStandinPort,
      KK_BILLING_STANDIN_PAGES_PORT: perksStandinPagesPort,
      KK_BILLING_API_KEY: API_KEY,
      KK_BILLING_WEBHOOK_SECRET: SECRET,
    },
    stdio: "ignore",
  });
  standinHttp = await playwright.request.newContext();
  await expect
    .poll(async () => (await standinHttp.get(`${standinBase}/alive`).catch(() => null))?.status() ?? 0, {
      timeout: 30_000,
    })
    .toBe(200);
  standin = new Standin(standinHttp);

  const adminToken = randomBytes(32).toString("base64url");
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "keykeeper-e2e-perks-"));
  const child = spawn(process.execPath, ["server.mjs"], {
    cwd: e2eDir,
    env: {
      ...process.env,
      KK_PORT: perksServerPort,
      KK_DATA_DIR: dataDir,
      KK_ADMIN_TOKEN: adminToken,
      KK_PLANS_ENFORCED: "1",
      KK_BILLING_PROVIDER: "standin",
      KK_BILLING_API_BASE: standinBase,
      KK_BILLING_API_KEY: API_KEY,
      KK_BILLING_WEBHOOK_SECRET: SECRET,
      KK_BILLING_WEBHOOK_SECRET_OLD: "",
      KK_BILLING_LOOK_SCHEDULE: "",
    },
    stdio: "ignore",
  });
  const admin = await playwright.request.newContext({
    baseURL: `https://127.0.0.1:${perksServerPort}`,
    ignoreHTTPSErrors: true,
  });
  await expect
    .poll(async () => (await admin.get("/alive").catch(() => null))?.status() ?? 0, { timeout: 60_000 })
    .toBe(200);
  const signedIn = await admin.post("/admin", { form: { token: adminToken } });
  expect(signedIn.status(), "the operator's sign-in to the admin page").toBe(200);
  server = { process: child, dataDir, admin };
});

test.afterAll(async () => {
  if (server) {
    await server.admin.dispose();
    const exited = new Promise((resolve) => server!.process.once("exit", resolve));
    server.process.kill("SIGTERM");
    await exited;
    fs.rmSync(server.dataDir, { recursive: true, force: true });
  }
  await standinHttp?.dispose();
  if (standinProcess) {
    const exited = new Promise((resolve) => standinProcess!.once("exit", resolve));
    standinProcess.kill("SIGTERM");
    await exited;
  }
});

/** The operator, on the admin page's routes, which take JSON for every POST. */
async function asOwner(method: "GET" | "POST", url: string, data?: unknown): Promise<Result> {
  return result(await server!.admin.fetch(url, method === "POST" ? { method, data: data ?? {} } : { method }));
}

/**
 * Signs up as the web vault does, with a code when given, and signs in.
 * Answers the account and what sign-up said about the code.
 */
async function signUp(
  request: APIRequestContext,
  api: Api,
  prefix: string,
  code?: string,
  email = `${prefix.toLowerCase()}-${randomUUID().slice(0, 8)}@api.example.test`,
): Promise<{ account: Account; codeAnswer: any }> {
  const password = Buffer.from(`hash-${email}`).toString("base64");
  const kemKeys = standInKemKeys();
  const verify = await request.post("/identity/accounts/register/send-verification-email", {
    data: { email, name: prefix, receiveMarketingEmails: false },
    headers: { Accept: "application/json" },
  });
  expect(verify.status(), await verify.text()).toBe(200);
  const finish = await result(
    await request.post("/identity/accounts/register/finish", {
      data: {
        email,
        emailVerificationToken: await verify.json(),
        masterPasswordHash: password,
        masterPasswordHint: null,
        userSymmetricKey: encString(`user-key-${email}`),
        userAsymmetricKeys: { publicKey: publicKey(email), encryptedPrivateKey: encString(`private-key-${email}`) },
        ...kemKeys,
        kdf: 0,
        kdfIterations: 600000,
        ...(code === undefined ? {} : { keykeeperCode: code }),
      },
    }),
  );
  expect(finish.status, JSON.stringify(finish.body)).toBe(200);
  const token = await api.logIn(email, password);
  const profile = await api.call({ token }, "GET", "/api/accounts/profile");
  expect(profile.status).toBe(200);
  const account = { email, password, token, userId: profile.body.id, kemPublicKey: kemKeys.keykeeperKemPublicKey };
  return { account, codeAnswer: finish.body.keykeeperCode };
}

/** Checks a code as the sign-up form does, signed in as nobody. */
async function check(api: Api, code: string): Promise<Result> {
  return api.call(null, "POST", "/api/keykeeper/codes/check", { code });
}

async function planOf(api: Api, as: Account, query = ""): Promise<any> {
  const answer = await api.call(as, "GET", `/api/keykeeper/plan${query}`);
  expect(answer.status, JSON.stringify(answer.body)).toBe(200);
  return answer.body;
}

/** An organization made with New organization, as a family or a business. */
async function newOrganization(api: Api, owner: Account, name: string, preset: "family" | "none"): Promise<string> {
  const created = await api.call(owner, "POST", "/api/keykeeper/organizations", {
    name,
    collectionName: encString(`collection-${name}`),
    preset,
    ...(await api.orgCreation(owner, name)),
  });
  expect(created.status, JSON.stringify(created.body)).toBe(200);
  return created.body.id as string;
}

/** Someone pays for Premium at the stand-in, paid on `periodStart`, and the server looks. */
async function payPremium(api: Api, person: Account, periodStart: string, amountCents: number) {
  const pay = await api.call(person, "POST", "/api/keykeeper/plan/pay", { plan: "premium" });
  expect(pay.status, JSON.stringify(pay.body)).toBe(200);
  const customer = await standin.customerOf(`user:${person.userId}`);
  await standin.setStanding(customer, paidPremium(periodStart, amountCents));
  const looked = await api.call(person, "POST", "/api/keykeeper/plan/look", {});
  expect(looked.status, JSON.stringify(looked.body)).toBe(200);
  expect(looked.body).toMatchObject({ plan: "premium", state: "active" });
}

test("a FAMILY code at sign-up lands on a paid family, until it's used up or switched off", async ({ request }) => {
  const api = new Api(request);
  const family = codeText("FAMILY");
  const made = await asOwner("POST", "/admin/perks/codes", { code: family, perk: "families", useLimit: 2, note: "the owner's family" });
  expect(made.status, JSON.stringify(made.body)).toBe(200);
  expect(made.body).toMatchObject({ code: family, perk: "families", useLimit: 2, uses: 0, left: 2, on: true });

  // The form checks it, in any case, and counts nothing.
  const checked = await check(api, family.toLowerCase());
  expect(checked.status).toBe(200);
  expect(checked.body).toEqual({ kind: "perk", perk: "families", code: family });

  // Signed up with it: the perk at once, waiting for a family.
  const { account: rosa, codeAnswer } = await signUp(request, api, "perks-rosa", family.toLowerCase());
  expect(codeAnswer).toEqual({ applied: true, kind: "perk" });
  const own = await planOf(api, rosa);
  expect(own.perk).toMatchObject({ perk: "families", code: family, from: "code", endsAt: null, family: null });

  // The family they make is a paid family, free for life, with nothing to pay.
  const orgId = await newOrganization(api, rosa, "Rivera family", "family");
  const plan = await planOf(api, rosa, `?organization=${orgId}`);
  expect(plan).toMatchObject({ plan: "families", state: "active", people: 6, canManage: true, canPay: false });
  expect(plan.perk).toMatchObject({ perk: "families", code: family, from: "code" });
  const sync = await api.call(rosa, "GET", "/api/sync?excludeDomains=true");
  expect(sync.status).toBe(200);
  expect(sync.body.profile.premiumFromOrganization).toBe(true);
  const inSync = sync.body.profile.organizations.find((o: { id: string }) => o.id === orgId);
  expect(inSync).toMatchObject({ usersGetPremium: true, seats: 6, productTierType: 1, usePolicies: false });
  expect(inSync.keykeeperPlan).toMatchObject({ plan: "families", state: "active", canPay: false });
  expect((await planOf(api, rosa)).perk.family).toEqual({ id: orgId, name: "Rivera family" });

  // The second use is the last.
  const second = await signUp(request, api, "perks-second", family);
  expect(second.codeAnswer).toEqual({ applied: true, kind: "perk" });
  const usedUp = await check(api, family);
  expect(usedUp.status).toBe(400);
  expect(message(usedUp)).toBe(USED_UP);
  const third = await signUp(request, api, "perks-third", family);
  expect(third.codeAnswer).toEqual({ applied: false, message: USED_UP });
  expect((await planOf(api, third.account)).perk).toBeUndefined();

  // Switched off: refused plainly, and sign-up works without it.
  const paused = codeText("FOUNDERS");
  expect((await asOwner("POST", "/admin/perks/codes", { code: paused, perk: "premium", useLimit: 50 })).status).toBe(200);
  const off = await asOwner("POST", `/admin/perks/codes/${paused}/switch`, { on: false });
  expect(off.status, JSON.stringify(off.body)).toBe(200);
  expect(off.body).toMatchObject({ on: false });
  const turnedOff = await check(api, paused);
  expect(turnedOff.status).toBe(400);
  expect(message(turnedOff)).toBe(TURNED_OFF);
  const without = await signUp(request, api, "perks-without");
  expect(without.codeAnswer).toBeUndefined();
  expect(await planOf(api, without.account)).toMatchObject({ plan: "free", state: null });

  // A wrong code says only that, whatever it is.
  for (const wrong of ["NOPE123", "no", "x@y!", family.replace(/.$/, "Z") + "Q"]) {
    const refused = await check(api, wrong);
    expect(refused.status, wrong).toBe(400);
    expect(message(refused), wrong).toBe(NOT_VALID);
  }

  // The owner's page lists who has which perk, and from which code.
  const listed = await asOwner("GET", "/admin/perks");
  expect(listed.status).toBe(200);
  const codes = listed.body.codes.filter((c: { code: string }) => c.code === family);
  expect(codes).toEqual([expect.objectContaining({ uses: 2, left: 0, on: true })]);
  const given = listed.body.perks.filter((p: { code: string | null }) => p.code === family);
  expect(given.map((p: { who: string }) => p.who).sort()).toEqual([rosa.email, second.account.email].sort());
  expect(given.find((p: { who: string }) => p.who === rosa.email).covers).toBe("Rivera family");

  // Removed by hand: the family goes back to what it would otherwise be,
  // here the 30-day trial it started with, which is longer than the grace.
  const perkId = given.find((p: { who: string }) => p.who === rosa.email).id;
  expect((await asOwner("POST", `/admin/perks/${perkId}/remove`)).status).toBe(200);
  const after = await planOf(api, rosa, `?organization=${orgId}`);
  expect(after).toMatchObject({ plan: "business", state: "trial", freeWhy: "trial", canPay: true });
  expect(after.perk).toBeUndefined();
  expect((await asOwner("POST", `/admin/perks/${perkId}/remove`)).status).toBe(404);
});

test("a referral code: recorded once, never a perk, in the owner's tree and the month's report", async ({
  request,
}) => {
  const api = new Api(request);
  // A paying account has a code; a free one doesn't.
  const { account: referrer } = await signUp(request, api, "perks-referrer");
  expect((await api.call(referrer, "GET", "/api/keykeeper/referral-code")).body).toEqual({
    code: null,
    sharePercent: 20,
  });
  await payPremium(api, referrer, fromNow(-DAY), 1500);
  const mine = await api.call(referrer, "GET", "/api/keykeeper/referral-code");
  expect(mine.status).toBe(200);
  expect(mine.body.code).toMatch(/^[2-9A-HJ-NP-Z]{8}$/);
  expect(mine.body.sharePercent).toBe(20);
  const code = mine.body.code as string;
  expect((await api.call(referrer, "GET", "/api/keykeeper/referral-code")).body.code).toBe(code);
  // Joined in the first year (PLAN_FIRST_YEAR_ENDS, December 31, 2027): the
  // price is locked at what they paid. After it, nothing is locked by itself.
  const lock = (await planOf(api, referrer)).priceLock;
  if (Date.now() < Date.parse("2028-01-01T00:00:00Z")) {
    expect(lock).toMatchObject({ amountCents: 1500, currency: "usd", interval: "year", seatPrices: false, from: "firstYear" });
  } else {
    expect(lock).toBeUndefined();
  }

  // Signed up with it: recorded, and nothing given to anyone.
  expect(await check(api, code.toLowerCase())).toMatchObject({ status: 200, body: { kind: "referral", code } });
  const { account: referred, codeAnswer } = await signUp(request, api, "perks-referred", code);
  expect(codeAnswer).toEqual({ applied: true, kind: "referral" });
  expect(await planOf(api, referred)).toMatchObject({ plan: "free", state: null });
  expect((await planOf(api, referred)).perk).toBeUndefined();

  // The referred customer pays: $150 on March 5, 2027.
  await payPremium(api, referred, "2027-03-05T12:00:00.000Z", 15_000);

  // The owner's tree.
  const tree = await asOwner("GET", `/admin/perks/tree?email=${encodeURIComponent(referrer.email)}`);
  expect(tree.status, JSON.stringify(tree.body)).toBe(200);
  expect(tree.body.brought).toEqual([
    expect.objectContaining({ userId: referred.userId, who: referred.email, code, sharePercent: 20, brought: [] }),
  ]);

  // March: paid, and not yet 30 days old, so nothing is owed.
  const march = await asOwner("GET", "/admin/perks/report/2027-03");
  expect(march.status, JSON.stringify(march.body)).toBe(200);
  const inMarch = march.body.referrers.find((r: { referrer: string }) => r.referrer === referrer.email);
  expect(inMarch.payments).toEqual([
    expect.objectContaining({ customer: referred.email, what: "Premium", amountCents: 15_000, sharePercent: 20, shareCents: 3_000 }),
  ]);
  expect(inMarch).toMatchObject({ countedCents: 0, owedCents: 0 });
  // April: 30 days old on April 4, and $30 is more than $25, so it's owed.
  const april = await asOwner("GET", "/admin/perks/report/2027-04");
  const inApril = april.body.referrers.find((r: { referrer: string }) => r.referrer === referrer.email);
  expect(inApril).toMatchObject({ countedCents: 3_000, carriedInCents: 0, owedCents: 3_000, rollsOverCents: 0 });
  const csv = await server!.admin.get("/admin/perks/report/2027-04/csv");
  expect(csv.status()).toBe(200);
  expect(csv.headers()["content-type"]).toContain("text/csv");
  expect(csv.headers()["content-disposition"]).toContain("referrals-2027-04.csv");
  expect(await csv.text()).toContain(`${referrer.email},,Owed this month,,,,30.00,`);
  expect((await asOwner("GET", "/admin/perks/report/April")).status).toBe(400);

  // Once: a second referral code at sign-up isn't possible, and the share is
  // kept on each referral: a change applies only to later ones.
  const share = await asOwner("POST", "/admin/perks/referral-share", { sharePercent: 15 });
  expect(share.status, JSON.stringify(share.body)).toBe(200);
  expect((await api.call(referrer, "GET", "/api/keykeeper/referral-code")).body.sharePercent).toBe(15);
  const later = await signUp(request, api, "perks-later", code);
  expect(later.codeAnswer).toEqual({ applied: true, kind: "referral" });
  const both = await asOwner("GET", `/admin/perks/tree?email=${encodeURIComponent(referrer.email)}`);
  expect(both.body.brought.map((p: { userId: string; sharePercent: number }) => [p.userId, p.sharePercent])).toEqual([
    [referred.userId, 20],
    [later.account.userId, 15],
  ]);
  expect((await asOwner("POST", "/admin/perks/referral-share", { sharePercent: 20 })).status).toBe(200);
});

test("a referral code of the organization someone was invited to is refused, and the account is made", async ({
  request,
}) => {
  const api = new Api(request);
  const owner = await api.account("perks-org-owner");
  const orgId = await api.organization(owner, "Perks Clinic");
  // A trial isn't paying: no code. Paid for, it has one.
  expect((await api.call(owner, "GET", `/api/keykeeper/referral-code?organization=${orgId}`)).body.code).toBeNull();
  const paid = await asOwner("POST", `/admin/plans/organizations/${orgId}`, {
    plan: "business",
    standing: "until",
    until: fromNow(365 * DAY),
    renews: true,
  });
  expect(paid.status, JSON.stringify(paid.body)).toBe(200);
  const theirs = await api.call(owner, "GET", `/api/keykeeper/referral-code?organization=${orgId}`);
  expect(theirs.status).toBe(200);
  const code = theirs.body.code as string;
  expect(code).toMatch(/^[2-9A-HJ-NP-Z]{8}$/);

  // Invited, then signing up with the organization's own code.
  const email = `perks-invited-${randomUUID().slice(0, 8)}@api.example.test`;
  const invited = await api.call(owner, "POST", `/api/organizations/${orgId}/users/invite`, {
    emails: [email],
    type: 2,
    collections: [],
    groups: [],
    accessSecretsManager: false,
    permissions: {},
  });
  expect(invited.status, JSON.stringify(invited.body)).toBe(200);
  const { account, codeAnswer } = await signUp(request, api, "perks-invited", code, email);
  expect(codeAnswer).toEqual({ applied: false, message: OWN_REFERRAL });
  const tree = await asOwner("GET", `/admin/perks/tree?organization=${orgId}`);
  expect(tree.body.brought).toEqual([]);
  // Someone else may use it.
  const other = await signUp(request, api, "perks-other", code);
  expect(other.codeAnswer).toEqual({ applied: true, kind: "referral" });
  expect(account.userId).not.toBe(other.account.userId);
});

test("who may ask for a referral code, and the owner's page needs its sign-in", async ({ request }) => {
  const api = new Api(request);
  const owner = await api.account("perks-matrix-owner");
  const orgId = await api.organization(owner, "Perks Matrix");
  const member = await api.account("perks-matrix-member");
  await api.addMember(owner, orgId, member, "user");
  const admin = await api.account("perks-matrix-admin");
  await api.addMember(owner, orgId, admin, "admin");
  const stranger = await api.account("perks-matrix-stranger");
  const path = `/api/keykeeper/referral-code?organization=${orgId}`;

  // The organization's owner, who manages its plan; nobody else, never 403.
  expect((await api.call(owner, "GET", path)).status).toBe(200);
  for (const [who, as] of [
    ["an admin", admin],
    ["a member", member],
    ["another organization's owner", stranger],
  ] as const) {
    expect((await api.call(as, "GET", path)).status, who).toBe(404);
  }
  expect((await api.call(null, "GET", path)).status).toBe(401);
  // Each person their own.
  expect((await api.call(stranger, "GET", "/api/keykeeper/referral-code")).status).toBe(200);

  // The owner's page and its routes take the admin page's sign-in.
  for (const [method, url] of [
    ["GET", "/admin/perks"],
    ["GET", "/admin/perks/overview"],
    ["POST", "/admin/perks/codes"],
    ["POST", "/admin/perks/grant"],
    ["POST", "/admin/perks/referral-share"],
    ["GET", "/admin/perks/report/2027-03"],
    ["GET", "/admin/perks/tree?email=nobody%40example.test"],
  ] as const) {
    const answer = await request.fetch(url, {
      method,
      ...(method === "POST" ? { data: {} } : {}),
      headers: { Authorization: `Bearer ${owner.token}` },
    });
    expect(answer.status(), `${method} ${url}`).toBe(401);
  }
  const page = await server!.admin.get("/admin/perks/overview");
  expect(page.status()).toBe(200);
  expect(await page.text()).toContain("Perk codes");
});
