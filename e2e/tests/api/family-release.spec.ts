// A family's year, end to end (DESIGN.md, "Plans and billing"): three people
// in a family made with New organization, two parents (both owners) and a
// child, through its trial, paying for Families with both parents pressing Pay
// at once, a renewal whose payment fails, its grace, its end, paying again
// with one parent paying while the other asks for a page, a refund, and
// deleting the family with a page to pay still open. At each step:
// who can open the family's shared login, what the provider was asked to
// charge, and which emails went to whom.
//
// Against billing-standin.mjs (no real provider) and the mail catcher, with
// invitations accepted from their emails. The server keeps its data in the
// job's database, SQLite or PostgreSQL: nothing here reads it. Its plans'
// clock runs every second, and its settings are as shipped (7 days of grace,
// 30 days until only its own owners open a family's items). The server's
// clock can't be moved, so each cutoff is crossed for real: the provider (or
// the operator) gives a date a few seconds ahead, everything is checked just
// before it, and again just after.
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
const OWNERS_ONLY_DAYS = 30;
const SECOND = 1000;
const made = (prefix: string) => `${prefix}${randomBytes(18).toString("base64url")}`;
const API_KEY = made("sk_test_");
const SECRET = made("whsec_");
const standinBase = `http://127.0.0.1:${familyReleaseStandinPort}`;
const serverBase = `https://127.0.0.1:${familyReleaseServerPort}`;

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

/** A family made with New organization, its people joined from their emailed invitations, and a shared login with a file. */
async function makeFamily(
  api: Api,
  request: APIRequestContext,
  owner: Account,
  others: { who: Account; type: number }[],
): Promise<{ orgId: string; name: string; itemId: string; fileId: string; file: Buffer }> {
  const name = `Family ${randomUUID().slice(0, 8)}`;
  const made = await api.call(owner, "POST", "/api/keykeeper/organizations", {
    name,
    collectionName: encString(`collection-${name}`),
    preset: "family",
    ...(await api.orgCreation(owner, name)),
  });
  expect(made.status, JSON.stringify(made.body)).toBe(200);
  const orgId = made.body.id as string;
  const grants: string[] = [];
  for (const { who, type } of others) {
    const id = await joinByEmail(api, owner, orgId, name, who, { type });
    if (type !== 0) grants.push(id);
  }
  const collectionId = await api.collection(owner, orgId);
  const shared = await api.call(owner, "PUT", `/api/organizations/${orgId}/collections/${collectionId}`, {
    name: encString("family-logins"),
    users: grants.map((id) => ({ id, readOnly: false, hidePasswords: false, manage: false })),
    groups: [],
  });
  expect(shared.status, JSON.stringify(shared.body)).toBe(200);
  const itemId = await api.orgItem(owner, orgId, collectionId);
  // A file on the shared login: its bytes as the apps send them, encrypted.
  const file = randomBytes(2048);
  const asked = await api.call(owner, "POST", `/api/ciphers/${itemId}/attachment/v2`, {
    key: encString("file-key"),
    fileName: encString("passport.pdf"),
    fileSize: file.length,
  });
  expect(asked.status, JSON.stringify(asked.body)).toBe(200);
  const fileId = asked.body.attachmentId as string;
  const sent = await request.fetch(`/api/ciphers/${itemId}/attachment/${fileId}`, {
    method: "POST",
    headers: { Authorization: `Bearer ${owner.token}` },
    multipart: { data: { name: "passport.pdf", mimeType: "application/octet-stream", buffer: file } },
  });
  expect(sent.status(), await sent.text()).toBe(200);
  return { orgId, name, itemId, fileId, file };
}

/**
 * Whether someone opens the shared login now. Open: it's in their sync, they
 * read it, and its file downloads whole. Closed: it isn't in their sync, and
 * reading it and asking for its file are each refused with the server's own
 * answer, never anything else (an error of another kind fails the test).
 */
async function opens(api: Api, request: APIRequestContext, who: Account, family: { itemId: string; fileId: string; file: Buffer }) {
  const ciphers = (await api.call(who, "GET", "/api/sync?excludeDomains=true")).body.ciphers as { id: string }[];
  const synced = ciphers.some((c) => c.id === family.itemId);
  const read = await api.call(who, "GET", `/api/ciphers/${family.itemId}`);
  const link = await api.call(who, "GET", `/api/ciphers/${family.itemId}/attachment/${family.fileId}`);
  if (synced) {
    expect([read.status, read.body?.id], `${who.email} reads it`).toEqual([200, family.itemId]);
    expect(link.status, `${who.email} gets its file: ${JSON.stringify(link.body)}`).toBe(200);
    const download = await request.get(link.body.url);
    expect(download.status(), `${who.email} downloads its file`).toBe(200);
    expect(Buffer.compare(await download.body(), family.file), `${who.email}'s download is whole`).toBe(0);
    return true;
  }
  expect([read.status, read.body?.message], `${who.email} reads it`).toEqual([400, "Cipher is not owned by user"]);
  expect([link.status, link.body?.message], `${who.email} gets its file`).toEqual([400, "Cipher is not accessible"]);
  return false;
}

/** Who of `people` opens the shared login now, by email. */
async function whoOpens(api: Api, request: APIRequestContext, people: Account[], family: { itemId: string; fileId: string; file: Buffer }) {
  const open: string[] = [];
  for (const person of people) {
    if (await opens(api, request, person, family)) open.push(person.email);
  }
  return open;
}

/** How close to a cutoff its checks run: the one before starts this long before it. */
const BEFORE_CUTOFF = 5 * SECOND;

/**
 * Crosses a cutoff, a whole second (the server keeps its dates to the
 * second): the check before it starts in its last five seconds and must end
 * before it; the check after it starts one second after it, and within two
 * and a half. The second itself is the server's unit tests' to check
 * (keykeeper_plans.rs): a test over the network can't land on it.
 */
async function crossing(at: number, before: () => Promise<void>, after: () => Promise<void>) {
  expect(at - Date.now(), "time left before the cutoff").toBeGreaterThan(BEFORE_CUTOFF);
  await wait(at - BEFORE_CUTOFF - Date.now());
  await before();
  expect(Date.now(), "the check before the cutoff ended in time").toBeLessThan(at);
  await wait(Math.max(0, at + SECOND - Date.now()));
  const started = Date.now();
  await after();
  expect(started - at, "the check after the cutoff started a second after it").toBeLessThan(2.5 * SECOND);
}

/** Loads a page to pay, as a person's browser does, and answers how to submit its form. */
async function loadForm(pages: APIRequestContext, url: string): Promise<() => Promise<number>> {
  const opened = await pages.get(url);
  expect(opened.status(), url).toBe(200);
  const action = (await opened.text()).match(/<form method="post" action="([^"]+)">/)?.[1];
  expect(action, `a form on ${url}`).toBeTruthy();
  const target = new URL(action!.replaceAll("&amp;", "&"), url).toString();
  return async () => (await pages.post(target, { maxRedirects: 0 })).status();
}

/** The payments the stand-in took for a customer. */
async function paymentsOf(customer: string): Promise<{ plan: string; quantity: number; until: string; refunded: boolean; subscription: string }[]> {
  return (await standinControl("GET", "payments")).filter((p: { customer: string }) => p.customer === customer);
}

/** The stand-in's customer for an organization. */
async function customerOf(orgId: string): Promise<string> {
  const customers: { id: string; whose: string }[] = await standinControl("GET", "customers");
  const found = customers.filter((c) => c.whose === `organization:${orgId}`);
  expect(found.length).toBe(1);
  return found[0].id;
}

/** The current subscription the stand-in says a customer has. */
async function subscriptionOf(customer: string): Promise<string> {
  const customers: { id: string; standing: { subscription?: string } | null }[] = await standinControl("GET", "customers");
  return customers.find((c) => c.id === customer)!.standing!.subscription!;
}

/** How many times the server asked the stand-in about a customer. */
async function standinLooks(customer: string): Promise<number> {
  const calls: { method: string; path: string }[] = await standinControl("GET", "calls");
  return calls.filter((c) => c.method === "GET" && c.path === `/customers/${customer}`).length;
}

/** A moment `ms` from now, to the second, as dates are kept. */
const secondsFromNow = (ms: number) => Math.floor((Date.now() + ms) / SECOND) * SECOND;

/** The clock runs every second: two runs, before checking that nothing more was sent. */
const twoClockRuns = () => wait(2500);

const PAY = (orgId: string) => ["POST", "/api/keykeeper/plan/pay", { organization: orgId, plan: "families" }] as const;

test("a family with two parents and a child: its trial, both parents paying at once, a renewal, its failure and grace, the end, paying again, and deleting it, at each cutoff", async ({
  request,
  playwright,
}) => {
  test.setTimeout(600_000);
  const api = new Api(request);
  const anaPages = await playwright.request.newContext({ ignoreHTTPSErrors: true });
  const benPages = await playwright.request.newContext({ ignoreHTTPSErrors: true });
  const ana = await api.account("family-release-ana");
  const ben = await api.account("family-release-ben");
  const cleo = await api.account("family-release-cleo");
  const everyone = [ana, ben, cleo];
  const all = everyone.map((p) => p.email);
  const parents = [ana, ben];
  const family = await makeFamily(api, request, ana, [
    { who: ben, type: 0 },
    { who: cleo, type: 2 },
  ]);
  const { orgId, name } = family;
  const plan = async () => (await api.call(ana, "GET", `/api/keykeeper/plan?organization=${orgId}`)).body;
  const emails = async () => Promise.all(everyone.map((person) => planEmails(person.email, name)));

  // The trial: Families', 30 days from when the family was made, everyone
  // opens the login and its file.
  const trial = await plan();
  expect(trial).toMatchObject({ plan: "families", state: "trial", freeWhy: "trial", familiesPending: false });
  const trialLength = moment(trial.freeUntil)! - Date.now();
  expect(trialLength).toBeGreaterThan(30 * DAY - 10 * 60 * SECOND);
  expect(trialLength).toBeLessThanOrEqual(30 * DAY);
  expect(await whoOpens(api, request, everyone, family)).toEqual(all);
  expect(await emails()).toEqual([[], [], []]);

  // Five days left: the trial's email to both parents, not the child.
  const fiveDays = fromNow(5 * DAY);
  const shortened = await operator.post(`/admin/plans/organizations/${orgId}`, {
    data: { plan: "families", freeUntil: fiveDays, freeWhy: "trial", standing: "none", renews: false },
  });
  expect(shortened.status(), await shortened.text()).toBe(200);
  for (const parent of parents) await waitForMessage(parent.email, new RegExp(`^The PassBundle trial for ${name} ends on `));
  expect(await emails()).toEqual([["trial"], ["trial"], []]);

  // The trial's end, crossed: a trial ends by its date, with no grace. The
  // day before, its last email; just after, nothing new can be added, and
  // everyone still opens the login (30 days more).
  const trialEnds = secondsFromNow(12 * SECOND);
  const ending = await operator.post(`/admin/plans/organizations/${orgId}`, {
    data: { plan: "families", freeUntil: new Date(trialEnds).toISOString(), freeWhy: "trial", standing: "none", renews: false },
  });
  expect(ending.status(), await ending.text()).toBe(200);
  const invite = () =>
    api.call(ana, "POST", `/api/organizations/${orgId}/users/invite`, {
      emails: [`family-release-late-${randomUUID().slice(0, 8)}@api.example.test`],
      type: 2,
      collections: [],
      groups: [],
      accessSecretsManager: false,
      permissions: {},
    });
  await crossing(
    trialEnds,
    async () => expect((await plan()).state).toBe("trial"),
    async () => {
      expect((await plan()).state).toBe("ended");
      // Nothing new at its end: an invitation is refused with the plan's sentence.
      expect(await invite()).toEqual({
        status: 400,
        body: expect.objectContaining({
          message: "This organization's plan has ended, so nothing new can be added. Nothing in it is deleted.",
        }),
      });
      expect(await whoOpens(api, request, everyone, family)).toEqual(all);
    },
  );

  // Paying for Families: both parents press Pay at once and get the same
  // page; both load it, and both submit it at once. One payment is taken.
  const pressed = await Promise.all(parents.map((parent) => api.call(parent, ...PAY(orgId))));
  for (const answer of pressed) expect(answer.status, JSON.stringify(answer.body)).toBe(200);
  expect(pressed[1].body.url).toBe(pressed[0].body.url);
  expect((await plan()).familiesPending).toBe(true);
  const forms = [await loadForm(anaPages, pressed[0].body.url), await loadForm(benPages, pressed[1].body.url)];
  const submitted = (await Promise.all(forms.map((submit) => submit()))).sort();
  expect(submitted, "one form takes the payment, the other is told it was paid").toEqual([200, 303]);
  const customer = await customerOf(orgId);
  await expect.poll(async () => (await plan()).state).toBe("active");
  const paid = await paymentsOf(customer);
  expect(paid).toHaveLength(1);
  expect(paid[0]).toMatchObject({ plan: "families", quantity: 1, refunded: false });
  expect(Math.abs(moment(paid[0].until)! - (Date.now() + 365 * DAY))).toBeLessThan(5 * 60 * SECOND);
  await expect.poll(async () => (await plan()).familiesPending).toBe(false);
  expect(await plan()).toMatchObject({ plan: "families", freeUntil: null, freeWhy: null, familiesPending: false });
  expect(await whoOpens(api, request, everyone, family)).toEqual(all);
  // Asking again, either parent: the page to manage it, and nothing new is asked of the provider.
  const askedBefore = (await charged(null)).asked;
  for (const parent of parents) {
    const again = await api.call(parent, ...PAY(orgId));
    expect(again.body.url).toMatch(/\/portal\//);
  }
  expect((await charged(null)).asked).toBe(askedBefore);
  const subscription = await subscriptionOf(customer);

  // Its renewal date, crossed with nothing said: a renewal nobody could
  // check keeps everything as it was, with no email.
  const renewal = secondsFromNow(12 * SECOND);
  await providerSays(customer, paidThrough(new Date(renewal).toISOString(), { subscription }));
  await crossing(
    renewal,
    async () => expect((await plan()).state).toBe("active"),
    async () => {
      await providerSays(customer, paidThrough(new Date(renewal).toISOString(), { subscription }));
      await twoClockRuns();
      expect((await plan()).state).toBe("active");
      expect(await whoOpens(api, request, everyone, family)).toEqual(all);
      expect(await emails()).toEqual([["trial", "trial"], ["trial", "trial"], []]);
    },
  );

  // The provider says the renewal's payment failed: grace from its date,
  // the failure's email to both parents, and both parents pressing Pay at
  // once get the page to manage it, with no new page.
  await providerSays(customer, paidThrough(new Date(renewal).toISOString(), { subscription, failed: true }));
  await expect.poll(async () => (await plan()).state).toBe("paymentDue");
  expect(moment((await plan()).endsAt)).toBe(renewal + GRACE_DAYS * DAY);
  for (const parent of parents) {
    await waitForMessage(parent.email, new RegExp(`^The payment for ${name}'s PassBundle plan didn't go through$`));
  }
  const overdue = await Promise.all(parents.map((parent) => api.call(parent, ...PAY(orgId))));
  for (const answer of overdue) expect(answer.body.url).toMatch(/\/portal\//);
  expect((await charged(null)).asked).toBe(askedBefore);

  // Its last days of grace: the email that it ends unless it's paid, once;
  // then the end of grace, crossed: the plan ends then, the end's email goes
  // once, and everyone still opens the login for 30 days. (The provider gives
  // the period as it is now; a later deadline would be a new one, with its
  // own emails.)
  const graceEnds = secondsFromNow(30 * SECOND);
  await providerSays(customer, paidThrough(new Date(graceEnds - GRACE_DAYS * DAY).toISOString(), { subscription, failed: true }));
  for (const parent of parents) {
    await waitForMessage(parent.email, new RegExp(`^${name}'s PassBundle plan ends on .* unless it's paid$`));
  }
  await crossing(
    graceEnds,
    async () => {
      expect((await plan()).state).toBe("paymentDue");
      expect(await whoOpens(api, request, everyone, family)).toEqual(all);
    },
    async () => {
      expect((await plan()).state).toBe("ended");
      for (const parent of parents) await waitForMessage(parent.email, new RegExp(`^${name}'s PassBundle plan has ended$`));
      expect(await whoOpens(api, request, everyone, family)).toEqual(all);
    },
  );
  // The provider gives up after it: the end stays, and the email doesn't go again.
  const looksBefore = await standinLooks(customer);
  await providerSays(customer, { plan: "families", standing: "none", renews: false, billed: "prepaid", subscription });
  await expect.poll(() => standinLooks(customer)).toBeGreaterThan(looksBefore);
  await twoClockRuns();
  const ended = await plan();
  expect(moment(ended.endsAt)).toBe(graceEnds);
  expect(moment(ended.ownersOnlyFrom)).toBe(moment(ended.endsAt)! + OWNERS_ONLY_DAYS * DAY);
  const endedEmails = [
    ["trial", "trial", "failed", "three days", "ended"],
    ["trial", "trial", "failed", "three days", "ended"],
    [],
  ];
  expect(await emails()).toEqual(endedEmails);

  // Paying again, one parent paying while the other asks for a page: Ben's
  // request reads the provider first, and that answer (nothing paid) is held
  // while Ana submits the page she loaded. Ben gets the page to manage what
  // Ana paid for, never a second page: one more payment, and everyone is back.
  const repaid = await api.call(ana, ...PAY(orgId));
  expect(repaid.body.url).toMatch(/\/checkout\//);
  const submitAna = await loadForm(anaPages, repaid.body.url);
  const askedAgain = (await charged(null)).asked;
  const benLooks = await standinLooks(customer);
  await standinControl("POST", "hold", { customer, ms: 3000 });
  let benGot: { status: number; body: any };
  try {
    const benAsks = api.call(ben, ...PAY(orgId));
    await expect.poll(() => standinLooks(customer)).toBeGreaterThan(benLooks);
    expect(await submitAna()).toBe(303);
    benGot = await benAsks;
  } finally {
    await standinControl("POST", "hold", { customer, ms: 0 });
  }
  expect(benGot.status, JSON.stringify(benGot.body)).toBe(200);
  expect(benGot.body.url).toMatch(/\/portal\//);
  expect((await charged(null)).asked).toBe(askedAgain);
  await expect.poll(async () => (await plan()).state).toBe("active");
  expect(await paymentsOf(customer)).toHaveLength(2);
  expect(await whoOpens(api, request, everyone, family)).toEqual(all);

  // Deleting the family while it pays: what the provider bills is canceled,
  // nothing is refunded, and nobody can ask to pay for it any more.
  const deleted = await api.call(ana, "DELETE", `/api/organizations/${orgId}`, { masterPasswordHash: ana.password });
  expect(deleted.status, JSON.stringify(deleted.body)).toBe(200);
  const after: { customers: { id: string; standing: { standing: string } | null }[] } = {
    customers: await standinControl("GET", "customers"),
  };
  expect(after.customers.find((c) => c.id === customer)!.standing!.standing).toBe("none");
  expect((await paymentsOf(customer)).filter((p) => p.refunded)).toEqual([]);
  expect((await api.call(ben, ...PAY(orgId))).status).toBe(404);
  await twoClockRuns();
  expect(await emails()).toEqual(endedEmails);
  await anaPages.dispose();
  await benPages.dispose();
});

test("a family with one parent and two children: only its own owner opens its items 30 days after its end, payment brings everyone back, a late refund ends it when it was refunded, and deleting it closes its open page", async ({
  request,
  playwright,
}) => {
  test.setTimeout(600_000);
  const api = new Api(request);
  const pages = await playwright.request.newContext({ ignoreHTTPSErrors: true });
  const dee = await api.account("family-release-dee");
  const eli = await api.account("family-release-eli");
  const fay = await api.account("family-release-fay");
  const everyone = [dee, eli, fay];
  const all = everyone.map((p) => p.email);
  const family = await makeFamily(api, request, dee, [
    { who: eli, type: 2 },
    { who: fay, type: 2 },
  ]);
  const { orgId, name } = family;
  const plan = async () => (await api.call(dee, "GET", `/api/keykeeper/plan?organization=${orgId}`)).body;

  const page = await api.call(dee, ...PAY(orgId));
  expect(await (await loadForm(pages, page.body.url))()).toBe(303);
  await expect.poll(async () => (await plan()).state).toBe("active");
  const customer = await customerOf(orgId);
  const first = await subscriptionOf(customer);

  // A renewal that failed long ago, its grace over 30 days ago, crossed: only
  // the parent (its own owner) opens the login and its file after, and can
  // still export it; the children can't read it or download its file.
  const ownersOnly = secondsFromNow(16 * SECOND);
  const lastPaid = new Date(ownersOnly - (OWNERS_ONLY_DAYS + GRACE_DAYS) * DAY).toISOString();
  await providerSays(customer, paidThrough(lastPaid, { subscription: first, failed: true }));
  await expect.poll(async () => (await plan()).state).toBe("ended");
  await crossing(
    ownersOnly,
    async () => expect(await whoOpens(api, request, everyone, family)).toEqual(all),
    async () => {
      expect(await whoOpens(api, request, everyone, family)).toEqual([dee.email]);
      const exported = await api.call(dee, "GET", `/api/organizations/${orgId}/export`);
      expect(exported.status, JSON.stringify(exported.body)).toBe(200);
      expect(JSON.stringify(exported.body)).toContain(family.itemId);
    },
  );
  // Grace ended a month ago: no email now.
  await twoClockRuns();
  expect(await planEmails(dee.email, name)).toEqual([]);
  // While the provider can still charge the old subscription, paying is
  // managing it; once it says it's over, a new page.
  const managing = await api.call(dee, ...PAY(orgId));
  expect(managing.body.url).toMatch(/\/portal\//);
  const looksBefore = await standinLooks(customer);
  await providerSays(customer, { plan: "families", standing: "none", renews: false, billed: "prepaid", subscription: first });
  await expect.poll(() => standinLooks(customer)).toBeGreaterThan(looksBefore);

  // Paying again brings everyone back.
  const again = await api.call(dee, ...PAY(orgId));
  expect(again.body.url).toMatch(/\/checkout\//);
  expect(await (await loadForm(pages, again.body.url))()).toBe(303);
  await expect.poll(async () => (await plan()).state).toBe("active");
  expect(await whoOpens(api, request, everyone, family)).toEqual(all);

  // A refund read a month late: it ends when it was refunded, not when the
  // server heard, and the trial doesn't come back. Its owners-only cutoff,
  // crossed.
  const refundOwnersOnly = secondsFromNow(16 * SECOND);
  const refundedAt = new Date(refundOwnersOnly - OWNERS_ONLY_DAYS * DAY).toISOString();
  await standinControl("POST", "refund", { customer, at: refundedAt });
  await standinControl("POST", "send", { url: `${serverBase}/api/keykeeper/billing/events/standin`, event: { customer } });
  await expect.poll(async () => (await plan()).state).toBe("ended");
  const refunded = await plan();
  expect(refunded).toMatchObject({ plan: "families", freeUntil: null, freeWhy: null });
  expect(moment(refunded.endsAt)).toBe(moment(refundedAt));
  await crossing(
    refundOwnersOnly,
    async () => expect(await whoOpens(api, request, everyone, family)).toEqual(all),
    async () => expect(await whoOpens(api, request, everyone, family)).toEqual([dee.email]),
  );
  const ledger = await paymentsOf(customer);
  expect(ledger.map((p) => p.refunded)).toEqual([false, true]);

  // Deleting the family with a page to pay open: the page is closed and
  // takes no payment, what the provider bills is canceled, and nobody can
  // ask to pay for it any more.
  const open = await api.call(dee, ...PAY(orgId));
  expect(open.body.url).toMatch(/\/checkout\//);
  const callsBefore: unknown[] = await standinControl("GET", "calls");
  const deleted = await api.call(dee, "DELETE", `/api/organizations/${orgId}`, { masterPasswordHash: dee.password });
  expect(deleted.status, JSON.stringify(deleted.body)).toBe(200);
  const callsAfter: { method: string; path: string }[] = await standinControl("GET", "calls");
  const madeCalls = callsAfter.slice(callsBefore.length).map((c) => `${c.method} ${c.path}`);
  expect(madeCalls).toContain("POST /expire");
  expect(madeCalls).toContain("POST /cancel");
  const closed = await pages.get(open.body.url);
  expect(await closed.text()).toContain("This page has expired");
  expect(await paymentsOf(customer)).toHaveLength(2);
  expect((await api.call(dee, ...PAY(orgId))).status).toBe(404);
  await pages.dispose();
});
