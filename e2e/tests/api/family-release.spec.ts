// A family's year, end to end (DESIGN.md, "Plans and billing"): three people
// in a family made with New organization, two parents (both owners) and a
// child, through its trial, paying for Families with both parents pressing Pay
// at once, a renewal whose payment fails, its grace, its end, paying again, a
// refund, and deleting the family with a page to pay still open. At each step:
// who can open the family's shared login, what the provider was asked to
// charge, and which emails went to whom.
//
// Against billing-standin.mjs (no real provider) and the mail catcher, with
// invitations accepted from their emails. The server keeps its data in the
// job's database, SQLite or PostgreSQL: nothing here reads it. Its plans'
// clock runs every second, and only its own owners can open the family's
// items one day after its plan ends (PLAN_OWNERS_ONLY_DAYS=1 here, 30 as
// shipped), so the dates the provider gives cross that cutoff. The server's
// clock can't be moved, so each step is the provider saying dates in the past.
import { type ChildProcess, spawn } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { type APIRequestContext, expect, test } from "@playwright/test";

import { familyReleaseServerPort, familyReleaseStandinPagesPort, familyReleaseStandinPort, mailHttpPort } from "../../paths.mjs";

import { joinByEmail, type Message, waitForMessage } from "../mail/mailbox";
import { type Account, Api, encString } from "./support";

const e2eDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const DAY = 86_400_000;
const GRACE_DAYS = 7;
const OWNERS_ONLY_DAYS = 1;
const made = (prefix: string) => `${prefix}${randomBytes(18).toString("base64url")}`;
const API_KEY = made("sk_test_");
const SECRET = made("whsec_");
const standinBase = `http://127.0.0.1:${familyReleaseStandinPort}`;
const serverBase = `https://127.0.0.1:${familyReleaseServerPort}`;
const ORGANIZATION_ENDED = "This organization's plan has ended, so nothing new can be added. Nothing in it is deleted.";

const fromNow = (ms: number) => new Date(Math.floor((Date.now() + ms) / 1000) * 1000).toISOString();
const moment = (date: string | null) => (date === null ? null : new Date(date).getTime());
const wait = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** Paid through a moment, renewing, as the stand-in says it. */
const paidThrough = (until: string, extra: object = {}) => ({
  plan: "families",
  standing: "until",
  until,
  renews: true,
  billed: "prepaid",
  subscription: `sub_${randomUUID().slice(0, 8)}`,
  ...extra,
});

let standin: ChildProcess | undefined;
let server: ChildProcess | undefined;
let dataDir: string | undefined;
let control: APIRequestContext;
let operator: APIRequestContext;

test.use({ baseURL: serverBase });

test.beforeAll(async ({ playwright }) => {
  test.setTimeout(150_000);
  standin = spawn(process.execPath, ["billing-standin.mjs"], {
    cwd: e2eDir,
    env: {
      ...process.env,
      KK_BILLING_STANDIN_PORT: familyReleaseStandinPort,
      KK_BILLING_STANDIN_PAGES_PORT: familyReleaseStandinPagesPort,
      KK_BILLING_API_KEY: API_KEY,
      KK_BILLING_WEBHOOK_SECRET: SECRET,
    },
    stdio: "ignore",
  });
  control = await playwright.request.newContext({ ignoreHTTPSErrors: true });
  await expect
    .poll(async () => (await control.get(`${standinBase}/alive`).catch(() => null))?.status() ?? 0, { timeout: 30_000 })
    .toBe(200);
  const adminToken = randomBytes(32).toString("base64url");
  dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "keykeeper-e2e-family-release-"));
  server = spawn(process.execPath, ["server.mjs"], {
    cwd: e2eDir,
    env: {
      ...process.env,
      KK_PORT: familyReleaseServerPort,
      KK_DATA_DIR: dataDir,
      KK_MAIL: "1",
      KK_ADMIN_TOKEN: adminToken,
      KK_PLANS_ENFORCED: "1",
      KK_PLAN_REMINDERS_SCHEDULE: "* * * * * *",
      KK_PLAN_OWNERS_ONLY_DAYS: String(OWNERS_ONLY_DAYS),
      KK_BILLING_PROVIDER: "standin",
      KK_BILLING_API_BASE: standinBase,
      KK_BILLING_API_KEY: API_KEY,
      KK_BILLING_WEBHOOK_SECRET: SECRET,
    },
    stdio: "ignore",
  });
  operator = await playwright.request.newContext({ baseURL: serverBase, ignoreHTTPSErrors: true });
  await expect
    .poll(async () => (await operator.get("/alive").catch(() => null))?.status() ?? 0, { timeout: 90_000 })
    .toBe(200);
  const signedIn = await operator.post("/admin", { form: { token: adminToken } });
  expect(signedIn.status(), "the operator's sign-in to the admin page").toBe(200);
});

test.afterAll(async () => {
  await operator?.dispose();
  await control?.dispose();
  for (const child of [server, standin]) {
    if (child) {
      const exited = new Promise((resolve) => child.once("exit", resolve));
      child.kill("SIGTERM");
      await exited;
    }
  }
  if (dataDir) {
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
});

/** The stand-in's test controls. */
async function standinControl(method: "GET" | "POST", what: string, data?: unknown): Promise<any> {
  const answer = await control.fetch(`${standinBase}/control/${what}`, { method, data });
  expect(answer.status(), `stand-in ${what}`).toBe(200);
  return answer.json();
}

/** What the stand-in says about the family's customer from now on, and a webhook that it changed. */
async function providerSays(customer: string, standing: object) {
  await standinControl("POST", "standing", { customer, standing });
  await standinControl("POST", "send", {
    url: `${serverBase}/api/keykeeper/billing/events/standin`,
    event: { customer },
  });
}

/** The pages to pay the server asked the stand-in for, and how many were paid. */
async function charged(customer: string | null): Promise<{ asked: number; paid: number }> {
  const calls: { method: string; path: string }[] = await standinControl("GET", "calls");
  const pages: { customer: string; paid: boolean }[] = await standinControl("GET", "checkouts");
  const theirs = customer === null ? pages : pages.filter((page) => page.customer === customer);
  return {
    asked: calls.filter((call) => call.method === "POST" && call.path === "/pay").length,
    paid: theirs.filter((page) => page.paid).length,
  };
}

/** Opens a page the server handed out and presses its one button, as a person would. False if it has none. */
async function press(pages: APIRequestContext, url: string): Promise<boolean> {
  const opened = await pages.get(url);
  expect(opened.status(), url).toBe(200);
  const action = (await opened.text()).match(/<form method="post" action="([^"]+)">/)?.[1];
  if (action === undefined) {
    return false;
  }
  const pressed = await pages.post(new URL(action.replaceAll("&amp;", "&"), url).toString(), { maxRedirects: 0 });
  expect(pressed.status()).toBe(303);
  return true;
}

/** The plan emails someone has had, by kind. */
async function planEmails(address: string, name: string): Promise<string[]> {
  const response = await fetch(`http://127.0.0.1:${mailHttpPort}/messages?to=${encodeURIComponent(address)}`);
  const messages: Message[] = await response.json();
  const kinds: [string, RegExp][] = [
    ["trial", new RegExp(`^The PassBundle trial for ${name} ends on `)],
    ["failed", new RegExp(`^The payment for ${name}'s PassBundle plan didn't go through$`)],
    ["three days", new RegExp(`^${name}'s PassBundle plan ends on .* unless it's paid$`)],
    ["ended", new RegExp(`^${name}'s PassBundle plan has ended$`)],
  ];
  return messages.flatMap((m) => kinds.filter(([, subject]) => subject.test(m.subject)).map(([kind]) => kind));
}

test("a family's year: its trial, both parents pressing Pay, a failed renewal, grace, the end, paying again, a refund, and deleting it", async ({
  request,
  playwright,
}) => {
  test.setTimeout(420_000);
  const api = new Api(request);
  const pages = await playwright.request.newContext({ ignoreHTTPSErrors: true });
  const ana = await api.account("family-release-ana");
  const ben = await api.account("family-release-ben");
  const cleo = await api.account("family-release-cleo");
  const everyone = [ana, ben, cleo];
  const parents = [ana, ben];
  const name = `Rivera family ${randomUUID().slice(0, 6)}`;

  // The trial: a family made with New organization starts on Families', 30
  // days, with no card asked.
  const madeAt = Date.now();
  const made = await api.call(ana, "POST", "/api/keykeeper/organizations", {
    name,
    collectionName: encString(`collection-${name}`),
    preset: "family",
    ...(await api.orgCreation(ana, name)),
  });
  expect(made.status, JSON.stringify(made.body)).toBe(200);
  const orgId = made.body.id as string;
  const plan = async (who: Account = ana) => (await api.call(who, "GET", `/api/keykeeper/plan?organization=${orgId}`)).body;
  const trial = await plan();
  expect(trial).toMatchObject({ plan: "families", state: "trial", freeWhy: "trial" });
  expect(Math.abs(moment(trial.freeUntil)! - (madeAt + 30 * DAY))).toBeLessThan(60_000);

  // The second parent and the child join from their emailed invitations.
  await joinByEmail(api, ana, orgId, name, ben, { type: 0 });
  const cleoId = await joinByEmail(api, ana, orgId, name, cleo, { type: 2 });
  const collectionId = await api.collection(ana, orgId);
  const shared = await api.call(ana, "PUT", `/api/organizations/${orgId}/collections/${collectionId}`, {
    name: encString("family-logins"),
    users: [{ id: cleoId, readOnly: false, hidePasswords: false, manage: false }],
    groups: [],
  });
  expect(shared.status, JSON.stringify(shared.body)).toBe(200);
  const itemId = await api.orgItem(ana, orgId, collectionId);

  /** Who opens the family's shared login now (their sync has it). */
  const opens = async () => {
    const who: string[] = [];
    for (const person of everyone) {
      const ciphers = (await api.call(person, "GET", "/api/sync?excludeDomains=true")).body.ciphers as { id: string }[];
      if (ciphers.some((c) => c.id === itemId)) who.push(person.email);
    }
    return who;
  };
  /** The plan emails each of the three has had. */
  const emails = async () => Promise.all(everyone.map((person) => planEmails(person.email, name)));
  expect(await opens()).toEqual(everyone.map((p) => p.email));
  expect(await emails()).toEqual([[], [], []]);
  expect(await charged(null)).toMatchObject({ paid: 0 });

  // Five days left of it: the trial's email, to both parents and not the child.
  const trialEnds = fromNow(5 * DAY);
  const shortened = await operator.post(`/admin/plans/organizations/${orgId}`, {
    data: { plan: "families", freeUntil: trialEnds, freeWhy: "trial", standing: "none", renews: false },
  });
  expect(shortened.status(), await shortened.text()).toBe(200);
  for (const parent of parents) {
    await waitForMessage(parent.email, new RegExp(`^The PassBundle trial for ${name} ends on `));
  }
  expect(await emails()).toEqual([["trial"], ["trial"], []]);

  // Paying for Families: both parents press Pay at once and get the same page.
  const before = await charged(null);
  const both = await Promise.all(
    parents.map((parent) => api.call(parent, "POST", "/api/keykeeper/plan/pay", { organization: orgId, plan: "families" })),
  );
  for (const answer of both) expect(answer.status, JSON.stringify(answer.body)).toBe(200);
  expect(both[1].body.url).toBe(both[0].body.url);
  const customers: { id: string; whose: string }[] = await standinControl("GET", "customers");
  const customer = customers.find((c) => c.whose === `organization:${orgId}`)!.id;
  expect((await charged(null)).asked - before.asked).toBe(1);
  expect(await press(pages, both[0].body.url)).toBe(true);
  await expect.poll(async () => (await plan()).state).toBe("active");
  const paidPlan = await plan();
  expect(paidPlan).toMatchObject({ plan: "families", freeUntil: null, freeWhy: null, renews: true });
  // The page takes one payment: pressed again, nothing more is paid.
  expect(await press(pages, both[0].body.url)).toBe(false);
  expect(await charged(customer)).toMatchObject({ paid: 1 });
  // Both parents asking again get the page to manage it, and nothing is asked for.
  const asked = (await charged(null)).asked;
  for (const parent of parents) {
    const again = await api.call(parent, "POST", "/api/keykeeper/plan/pay", { organization: orgId, plan: "families" });
    expect(again.body.url).toMatch(/\/portal\//);
  }
  expect((await charged(null)).asked).toBe(asked);
  expect(await opens()).toEqual(everyone.map((p) => p.email));
  expect(await emails()).toEqual([["trial"], ["trial"], []]);

  // A renewal that fails: paid through yesterday, and the provider says the
  // payment failed. Grace from the paid end; the failure's email to both
  // parents; everyone still opens the login; asking to pay is the page to
  // manage it.
  const paidUntil = fromNow(-1 * DAY);
  await providerSays(customer, paidThrough(paidUntil, { failed: true }));
  await expect.poll(async () => (await plan()).state).toBe("paymentDue");
  expect(moment((await plan()).endsAt)).toBe(moment(paidUntil)! + GRACE_DAYS * DAY);
  for (const parent of parents) {
    await waitForMessage(parent.email, new RegExp(`^The payment for ${name}'s PassBundle plan didn't go through$`));
  }
  expect(await emails()).toEqual([["trial", "failed"], ["trial", "failed"], []]);
  expect(await opens()).toEqual(everyone.map((p) => p.email));
  for (const parent of parents) {
    const manage = await api.call(parent, "POST", "/api/keykeeper/plan/pay", { organization: orgId, plan: "families" });
    expect(manage.body.url).toMatch(/\/portal\//);
  }
  expect((await charged(null)).asked).toBe(asked);

  // Grace, three days left: its email, once, to both parents.
  await providerSays(customer, paidThrough(fromNow(-5 * DAY), { failed: true }));
  for (const parent of parents) {
    await waitForMessage(parent.email, new RegExp(`^${name}'s PassBundle plan ends on .* unless it's paid$`));
  }
  expect(await emails()).toEqual([
    ["trial", "failed", "three days"],
    ["trial", "failed", "three days"],
    [],
  ]);
  expect(await opens()).toEqual(everyone.map((p) => p.email));

  // The end: grace ran out two days ago, then the provider gave up. The end's
  // email, once; a day after the end only the parents (its own owners) open
  // the login, and they can still export it; nothing new can be added.
  const lastPaid = fromNow(-(GRACE_DAYS + 2) * DAY);
  const graceEnded = moment(lastPaid)! + GRACE_DAYS * DAY;
  await providerSays(customer, paidThrough(lastPaid, { failed: true }));
  await expect.poll(async () => (await plan()).state).toBe("ended");
  for (const parent of parents) {
    await waitForMessage(parent.email, new RegExp(`^${name}'s PassBundle plan has ended$`));
  }
  await providerSays(customer, { plan: "families", standing: "none", renews: false, billed: "prepaid" });
  await wait(3000);
  const ended = await plan();
  expect(ended).toMatchObject({ plan: "families", state: "ended" });
  expect(moment(ended.endsAt)).toBe(graceEnded);
  expect(moment(ended.ownersOnlyFrom)).toBe(graceEnded + OWNERS_ONLY_DAYS * DAY);
  expect(await opens()).toEqual(parents.map((p) => p.email));
  const exported = await api.call(ana, "GET", `/api/organizations/${orgId}/export`);
  expect(exported.status, JSON.stringify(exported.body)).toBe(200);
  expect(JSON.stringify(exported.body)).toContain(itemId);
  const refused = await api.call(ana, "POST", `/api/organizations/${orgId}/users/invite`, {
    emails: [`family-release-new-${randomUUID().slice(0, 8)}@api.example.test`],
    type: 2,
    collections: [],
    groups: [],
    permissions: {},
  });
  expect(refused.status).toBe(400);
  expect(refused.body.message).toBe(ORGANIZATION_ENDED);
  expect(await emails()).toEqual([
    ["trial", "failed", "three days", "ended"],
    ["trial", "failed", "three days", "ended"],
    [],
  ]);

  // Paying again, both parents at once: one new page, and all three are back.
  const asking = (await charged(null)).asked;
  const again = await Promise.all(
    parents.map((parent) => api.call(parent, "POST", "/api/keykeeper/plan/pay", { organization: orgId, plan: "families" })),
  );
  for (const answer of again) expect(answer.status, JSON.stringify(answer.body)).toBe(200);
  expect(again[1].body.url).toBe(again[0].body.url);
  expect(again[0].body.url).toMatch(/\/checkout\//);
  expect((await charged(null)).asked - asking).toBe(1);
  expect(await press(pages, again[0].body.url)).toBe(true);
  await expect.poll(async () => (await plan()).state).toBe("active");
  expect(await charged(customer)).toMatchObject({ paid: 2 });
  expect(await opens()).toEqual(everyone.map((p) => p.email));

  // A refund: the provider refunds the year, cancels it, and says when it
  // stopped. It ends then, the trial never comes back, and the child opens
  // the login until a day after. No email: nobody's payment failed.
  const refundedAt = Date.now();
  await providerSays(customer, {
    plan: "families",
    standing: "none",
    renews: false,
    billed: "prepaid",
    ended: new Date(refundedAt).toISOString(),
  });
  await expect.poll(async () => (await plan()).state).toBe("ended");
  const refunded = await plan();
  expect(refunded).toMatchObject({ plan: "families", freeUntil: null, freeWhy: null });
  expect(Math.abs(moment(refunded.endsAt)! - refundedAt)).toBeLessThan(60_000);
  expect(moment(refunded.ownersOnlyFrom)).toBe(moment(refunded.endsAt)! + OWNERS_ONLY_DAYS * DAY);
  expect(await opens()).toEqual(everyone.map((p) => p.email));
  await wait(3000);
  expect(await emails()).toEqual([
    ["trial", "failed", "three days", "ended"],
    ["trial", "failed", "three days", "ended"],
    [],
  ]);

  // Deleting the family, with a page to pay the second parent opened: the
  // page is closed and nothing can be paid there, what the provider bills
  // is canceled, and nobody can ask to pay for it any more.
  const open = await api.call(ben, "POST", "/api/keykeeper/plan/pay", { organization: orgId, plan: "families" });
  expect(open.status, JSON.stringify(open.body)).toBe(200);
  expect(open.body.url).toMatch(/\/checkout\//);
  const callsBefore: { path: string }[] = await standinControl("GET", "calls");
  const deleted = await api.call(ana, "DELETE", `/api/organizations/${orgId}`, { masterPasswordHash: ana.password });
  expect(deleted.status, JSON.stringify(deleted.body)).toBe(200);
  const callsAfter: { method: string; path: string; customer: string | null }[] = await standinControl("GET", "calls");
  const madeCalls = callsAfter.slice(callsBefore.length).map((c) => `${c.method} ${c.path}`);
  expect(madeCalls).toContain("POST /expire");
  expect(madeCalls).toContain("POST /cancel");
  expect(await press(pages, open.body.url)).toBe(false);
  expect(await charged(customer)).toMatchObject({ paid: 2 });
  const gone = await api.call(ben, "POST", "/api/keykeeper/plan/pay", { organization: orgId, plan: "families" });
  expect(gone.status).toBe(404);
  expect(await emails()).toEqual([
    ["trial", "failed", "three days", "ended"],
    ["trial", "failed", "three days", "ended"],
    [],
  ]);
  await pages.dispose();
});
