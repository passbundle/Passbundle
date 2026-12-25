// A Business billed by the day, from its trial on, and plans turned on for a
// server that already has data (DESIGN.md, "Plans and billing": "The trial
// clock", "Learning who has paid", "Billing by the day", and "What happens
// when payment stops"). Against billing-standin.mjs, with secrets made up for
// the run: no real provider is involved.
//
// - Plans turned on for a server that already has data, as they will be for
//   the first customers: an organization with no plan gets its 60-day trial
//   from then, and nobody is refused; one the operator recorded by hand as
//   paid through a date gets no trial, and once its card is on file the month
//   job never bills a day it paid for; a person who had Premium's features is
//   on Free and keeps the files they attached; and no day before is billed.
// - Three people on Business: the trial, a card put on file, someone joining
//   and someone leaving, a month's invoice from the month job, a payment that
//   fails, grace, grace over with the invoice still unpaid, paying again, and
//   the card removed, which ends the plan then, with its 30 days after. Pay
//   goes to the page to manage the plan while anything can still be charged,
//   and an owner removed while their page is made gets none.
//
// The servers keep their data on the job's database: SQLite, or PostgreSQL
// in the PostgreSQL job (through psql, as server.mjs makes those databases).
// The server's clock can't be moved, so a month that has ended is written as
// readings into the database, and a trial is ended there. Two month ends in a
// row are the server's own test (src/keykeeper_billing/invoices.rs).
import { type ChildProcess, execFileSync, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { type APIRequestContext, expect, test } from "@playwright/test";

import { businessServerPort, businessStandinPagesPort, businessStandinPort } from "../../paths.mjs";

import { type Account, Api, type Result, encString } from "./support";

const e2eDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

const DAY = 86_400_000;
const MINUTE = 60_000;

/** The run's secrets, made up here and kept in memory only. */
const made = (prefix: string) => `${prefix}${randomBytes(18).toString("base64url")}`;
const API_KEY = made("sk_test_");
const SECRET = made("whsec_");

const standinBase = `http://127.0.0.1:${businessStandinPort}`;
const pagesBase = `https://127.0.0.1:${businessStandinPagesPort}`;
const ATTACHING_IS_PREMIUM = "Attaching files is part of Premium.";
/** PLAN_TRIAL_DAYS, PLAN_GRACE_DAYS, and PLAN_OWNERS_ONLY_DAYS as the server ships them. */
const TRIAL_DAYS = 60;
const GRACE_DAYS = 7;
const OWNERS_ONLY_DAYS = 30;

/** A moment this far from now, to the second. */
const fromNow = (ms: number) => new Date(Math.floor((Date.now() + ms) / 1000) * 1000).toISOString();
/** A date the server sent or took, as a number. */
const moment = (date: string | null | undefined) => (date ? new Date(date).getTime() : null);

/** Today, and the month that has just ended (the one the month job bills), in UTC. */
function today(): string {
  return new Date().toISOString().slice(0, 10);
}
function lastMonth(): { month: string; days: number; words: string } {
  const first = new Date();
  first.setUTCDate(1);
  first.setUTCMonth(first.getUTCMonth() - 1);
  const month = first.toISOString().slice(0, 7);
  const days = new Date(Date.UTC(first.getUTCFullYear(), first.getUTCMonth() + 1, 0)).getUTCDate();
  const words = first.toLocaleString("en-US", { month: "long", year: "numeric", timeZone: "UTC" });
  return { month, days, words };
}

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

/** The stand-in, as a test drives it. */
class Standin {
  constructor(private readonly http: APIRequestContext) {}

  private async control(method: "GET" | "POST", what: string, data?: unknown) {
    const answer = await this.http.fetch(`${standinBase}/control/${what}`, { method, data });
    expect(answer.status(), `stand-in ${what}`).toBe(200);
    return answer.json();
  }

  /** The customer the server was given for an owner (`organization:<id>` and the like). */
  async customerOf(whose: string): Promise<string> {
    const customers: { id: string; whose: string }[] = await this.control("GET", "customers");
    const found = customers.filter((c) => c.whose === whose);
    expect(found.length, `one customer for ${whose}`).toBe(1);
    return found[0].id;
  }

  /** What the provider will say about a customer from now on. */
  async setStanding(customer: string, standing: object) {
    await this.control("POST", "standing", { customer, standing });
  }

  /** Holds each page to pay or manage for `ms` before it's made. 0 ends it. */
  async holdPages(ms: number) {
    await this.control("POST", "hold-pages", { ms });
  }

  /** The invoices the server asked for. */
  async invoices(): Promise<{ customer: string; month: string; lines: { description: string; amountCents: number }[] }[]> {
    return this.control("GET", "invoices");
  }

  /** How many pages to pay the server asked for. */
  async pagesAsked(): Promise<number> {
    const calls: { method: string; path: string }[] = await this.control("GET", "calls");
    return calls.filter((c) => c.method === "POST" && c.path === "/pay").length;
  }

  /** Has the stand-in send the server a webhook about a customer, as the provider would. */
  async webhook(customer: string) {
    const sent = await this.control("POST", "send", {
      url: `https://127.0.0.1:${businessServerPort}/api/keykeeper/billing/events/standin`,
      event: { customer },
    });
    expect(sent.status, "the webhook is taken").toBe(200);
  }
}

/** What the provider says of a plan billed by the day. */
const onFile = { plan: "business", standing: "open", renews: true, billed: "by_the_day" };
const failedAt = (until: string) => ({ plan: "business", standing: "until", until, renews: true, billed: "by_the_day" });
const nothingOnFile = { plan: "business", standing: "none", renews: false, billed: "by_the_day" };

type Server = { process: ChildProcess; dataDir: string; admin: APIRequestContext };

/** A server of the test's own on `dataDir`, with plans enforced or not, and the admin page signed in. */
async function start(
  playwright: { request: { newContext(options: object): Promise<APIRequestContext> } },
  dataDir: string,
  enforced: boolean,
): Promise<Server> {
  const adminToken = randomBytes(32).toString("base64url");
  const env: Record<string, string | undefined> = {
    ...process.env,
    KK_PORT: businessServerPort,
    KK_DATA_DIR: dataDir,
    KK_ADMIN_TOKEN: adminToken,
    KK_SERVER_LOG: process.env.KK_SERVER_LOG
      ? path.join(path.dirname(process.env.KK_SERVER_LOG), "business.log")
      : path.join(dataDir, "server.log"),
    KK_PLANS_ENFORCED: enforced ? "1" : "",
    KK_BILLING_PROVIDER: enforced ? "standin" : "",
    KK_BILLING_API_BASE: standinBase,
    KK_BILLING_API_KEY: API_KEY,
    KK_BILLING_WEBHOOK_SECRET: SECRET,
    KK_BILLING_WEBHOOK_SECRET_OLD: "",
    KK_BILLING_LOOK_SCHEDULE: "",
    // The month job and the day's seats, every second.
    KK_BILLING_INVOICE_SCHEDULE: enforced ? "* * * * * *" : "",
    KK_BILLING_SEAT_PRICES_MSP: "1:1.50,500:1.25,2500:1.00",
    KK_BILLING_SEAT_PRICES_BUSINESS: "1:2.00,250:1.75",
    KK_SEATS_SCHEDULE: enforced ? "* * * * * *" : "",
  };
  // The job's database: PostgreSQL in the PostgreSQL job, SQLite otherwise.
  delete env.KK_SQLITE;
  const child = spawn(process.execPath, ["server.mjs"], { cwd: e2eDir, env, stdio: "ignore" });
  const admin = await playwright.request.newContext({
    baseURL: `https://127.0.0.1:${businessServerPort}`,
    ignoreHTTPSErrors: true,
  });
  await expect
    .poll(async () => (await admin.get("/alive").catch(() => null))?.status() ?? 0, { timeout: 60_000 })
    .toBe(200);
  const signedIn = await admin.post("/admin", { form: { token: adminToken } });
  expect(signedIn.status(), "the operator's sign-in to the admin page").toBe(200);
  return { process: child, dataDir, admin };
}

/** Stops a server, keeping its data for the next one when asked. */
async function stop(server: Server | undefined, keep = false) {
  if (!server) {
    return;
  }
  await server.admin.dispose();
  const exited = new Promise((resolve) => server.process.once("exit", resolve));
  server.process.kill("SIGTERM");
  await exited;
  if (!keep) {
    fs.rmSync(server.dataDir, { recursive: true, force: true });
  }
}

/**
 * Runs one statement on a server's own database and answers its rows as text,
 * one line each: SQLite's file, or in the PostgreSQL job the database
 * server.mjs made for it, named in its data folder.
 */
async function sql(dataDir: string, statement: string): Promise<string[]> {
  const postgres = process.env.KK_DATABASE_URL;
  if (postgres) {
    const url = new URL(postgres);
    url.pathname = `/${fs.readFileSync(path.join(dataDir, "postgresql-database"), "utf8").trim()}`;
    const out = execFileSync(
      "psql",
      ["--no-psqlrc", "--quiet", "--tuples-only", "--no-align", "--set", "ON_ERROR_STOP=1", "--dbname", url.toString()],
      { input: statement, encoding: "utf8" },
    );
    return out.split("\n").filter((line) => line !== "");
  }
  const { DatabaseSync } = await import("node:sqlite");
  const db = new DatabaseSync(path.join(dataDir, "db.sqlite3"));
  try {
    db.exec("PRAGMA busy_timeout = 5000");
    const prepared = db.prepare(statement);
    if (/^\s*select/i.test(statement)) {
      return prepared.all().map((row) => Object.values(row as object).join("|"));
    }
    prepared.run();
    return [];
  } finally {
    db.close();
  }
}

/** An organization's plan, as someone who manages it reads it. */
async function planOf(api: Api, as: Account, orgId: string): Promise<any> {
  const answer = await api.call(as, "GET", `/api/keykeeper/plan?organization=${orgId}`);
  expect(answer.status, JSON.stringify(answer.body)).toBe(200);
  return answer.body;
}

/** An organization's plan as someone in it gets it in their sync. */
async function planInSync(api: Api, as: Account, orgId: string): Promise<any> {
  const sync = await api.call(as, "GET", "/api/sync?excludeDomains=true");
  expect(sync.status, JSON.stringify(sync.body)).toBe(200);
  const org = sync.body.profile.organizations.find((o: { id: string }) => o.id === orgId);
  expect(org, `${orgId} in the sync of ${as.email}`).toBeTruthy();
  return org.keykeeperPlan;
}

/** The operator's read of an organization's plan row. */
async function rowOf(server: Server, orgId: string): Promise<any> {
  const read = await result(await server.admin.get(`/admin/plans/organizations/${orgId}`));
  expect(read.status, JSON.stringify(read.body)).toBe(200);
  return read.body.plan;
}

/** Someone's membership id in an organization, by their address. */
async function membershipOf(api: Api, owner: Account, orgId: string, who: Account): Promise<string> {
  const found = (await api.members(owner, orgId)).find((m) => m.email === who.email);
  expect(found, `${who.email} in the organization`).toBeTruthy();
  return found!.id;
}

/** An organization of three: its owner and two members. */
async function threePeople(api: Api, prefix: string, name: string) {
  const owner = await api.account(`${prefix}-owner`);
  const orgId = await api.organization(owner, name);
  const first = await api.account(`${prefix}-first`);
  const second = await api.account(`${prefix}-second`);
  await api.addMember(owner, orgId, first, "user");
  await api.addMember(owner, orgId, second, "user");
  return { owner, orgId, first, second };
}

/** Last month's daily readings for an organization: `seats(day)` people, the plan in effect. */
async function writeLastMonth(dataDir: string, orgId: string, seats: (day: number) => number) {
  const { month, days } = lastMonth();
  const rows = Array.from({ length: days }, (_, i) => {
    const day = `${month}-${String(i + 1).padStart(2, "0")}`;
    return `('${orgId}', '${day}', ${seats(i + 1)}, TRUE)`;
  });
  await sql(dataDir, `INSERT INTO org_seats (org_uuid, day, seats, in_effect) VALUES ${rows.join(", ")}`);
}

/** Opens the stand-in's page and presses its button, as a person's browser does. */
async function press(browser: APIRequestContext, url: string) {
  expect(url.startsWith(`${pagesBase}/`), url).toBe(true);
  const opened = await browser.get(url);
  expect(opened.status(), url).toBe(200);
  const action = (await opened.text()).match(/<form method="post" action="([^"]+)">/)![1].replaceAll("&amp;", "&");
  const pressed = await browser.post(new URL(action, url).toString(), { maxRedirects: 0 });
  expect(pressed.status()).toBe(303);
}

/** An attachment's two steps, as the apps take them. */
async function declare(api: Api, as: Account, itemId: string, size: number): Promise<Result> {
  return api.call(as, "POST", `/api/ciphers/${itemId}/attachment/v2`, {
    key: encString("attachment-key"),
    fileName: encString("attachment-name"),
    fileSize: size,
  });
}

async function attach(api: Api, request: APIRequestContext, as: Account, itemId: string, data: Buffer): Promise<string> {
  const declared = await declare(api, as, itemId, data.length);
  expect(declared.status, JSON.stringify(declared.body)).toBe(200);
  const uploaded = await result(
    await request.fetch(`/api/ciphers/${itemId}/attachment/${declared.body.attachmentId}`, {
      method: "POST",
      headers: { Authorization: `Bearer ${as.token}` },
      multipart: { data: { name: "file.bin", mimeType: "application/octet-stream", buffer: data } },
    }),
  );
  expect(uploaded.status, JSON.stringify(uploaded.body)).toBe(200);
  return declared.body.attachmentId;
}

async function download(api: Api, request: APIRequestContext, as: Account, itemId: string, fileId: string): Promise<Buffer> {
  const where = await api.call(as, "GET", `/api/ciphers/${itemId}/attachment/${fileId}`);
  expect(where.status, JSON.stringify(where.body)).toBe(200);
  const file = await request.get(where.body.url);
  expect(file.status()).toBe(200);
  return file.body();
}

let standinProcess: ChildProcess | undefined;
let standinHttp: APIRequestContext;
let standin: Standin;
let browser: APIRequestContext;

test.beforeAll(async ({ playwright }) => {
  standinProcess = spawn(process.execPath, ["billing-standin.mjs"], {
    cwd: e2eDir,
    env: {
      ...process.env,
      KK_BILLING_STANDIN_PORT: businessStandinPort,
      KK_BILLING_STANDIN_PAGES_PORT: businessStandinPagesPort,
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
  browser = await playwright.request.newContext({ ignoreHTTPSErrors: true });
});

test.afterAll(async () => {
  await browser?.dispose();
  await standinHttp?.dispose();
  if (standinProcess) {
    const exited = new Promise((resolve) => standinProcess!.once("exit", resolve));
    standinProcess.kill("SIGTERM");
    await exited;
  }
});

test.describe("a Business billed by the day", () => {
  test.use({ baseURL: `https://127.0.0.1:${businessServerPort}` });

  test.beforeEach(async () => {
    await standinHttp.post(`${standinBase}/control/reset`);
  });

  test("plans turned on for a server that already has data: a trial from then for an organization with none, no trial and no day billed twice for one paid by hand, and Free for a person", async ({
    playwright,
    request,
  }) => {
    test.setTimeout(300_000);
    const api = new Api(request);
    const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "keykeeper-e2e-business-on-"));
    let server: Server | undefined = await start(playwright, dataDir, false);
    try {
      // Before: plans aren't enforced, and everyone gets everything.
      const fresh = await threePeople(api, "on-fresh", "Fresh Business");
      const hand = await threePeople(api, "on-hand", "Paid By Hand");
      // The operator records what was paid by hand, through a date ahead.
      const paidThrough = fromNow(10 * DAY);
      const recorded = await result(
        await server.admin.post(`/admin/plans/organizations/${hand.orgId}`, {
          data: { plan: "business", standing: "until", until: paidThrough, renews: false, billed: "by_hand" },
        }),
      );
      expect(recorded.status, JSON.stringify(recorded.body)).toBe(200);
      const pat = await api.account("on-premium-person");
      const itemId = await api.personalItem(pat);
      const kept = Buffer.from("attached while everyone had everything");
      const fileId = await attach(api, request, pat, itemId, kept);
      expect(await planOf(api, fresh.owner, fresh.orgId)).toEqual({ enforced: false });

      // Plans turned on, on the same data.
      await stop(server, true);
      const turnedOn = Date.now();
      server = await start(playwright, dataDir, true);

      // The organization with no plan: its 60-day trial from now, and nobody
      // is refused.
      const freshPlan = await planOf(api, fresh.owner, fresh.orgId);
      expect(freshPlan).toMatchObject({ plan: "business", state: "trial", freeWhy: "trial", canPay: true });
      const trialEnds = moment(freshPlan.freeUntil)!;
      expect(trialEnds).toBeGreaterThanOrEqual(turnedOn + TRIAL_DAYS * DAY - MINUTE);
      expect(trialEnds).toBeLessThanOrEqual(Date.now() + TRIAL_DAYS * DAY + MINUTE);
      await api.addMember(fresh.owner, fresh.orgId, await api.account("on-fresh-fourth"), "user");

      // The one paid by hand: no trial, its plan as the operator recorded it.
      const handPlan = await planOf(api, hand.owner, hand.orgId);
      expect(handPlan).toMatchObject({ plan: "business", state: "active", freeUntil: null, renews: false });
      expect(moment(handPlan.until)).toBe(moment(paidThrough));

      // The person: Free, and the file attached before still downloads.
      const theirs = await api.call(pat, "GET", "/api/keykeeper/plan");
      expect(theirs.body).toMatchObject({ plan: "free" });
      const refused = await declare(api, pat, itemId, 10);
      expect(refused.status, JSON.stringify(refused.body)).toBe(400);
      expect(refused.body.message).toBe(ATTACHING_IS_PREMIUM);
      expect(await download(api, request, pat, itemId, fileId)).toEqual(kept);

      // The seats are read from today on: none for a day before.
      await expect
        .poll(async () => (await sql(dataDir, `SELECT seats FROM org_seats WHERE org_uuid = '${fresh.orgId}' AND day = '${today()}'`))[0])
        .toBe("4");
      expect(await sql(dataDir, `SELECT day FROM org_seats WHERE day < '${today()}'`)).toEqual([]);

      // The one paid by hand puts a card on file: billed by the day from
      // now on, with the days it paid for free.
      const page = await api.call(hand.owner, "POST", "/api/keykeeper/plan/pay", { organization: hand.orgId, plan: "business" });
      expect(page.status, JSON.stringify(page.body)).toBe(200);
      await press(browser, page.body.url);
      await expect.poll(async () => (await rowOf(server!, hand.orgId)).setBy).toBe("provider");
      const row = await rowOf(server, hand.orgId);
      expect(row).toMatchObject({ plan: "business", standing: "open", billed: "by_the_day", freeWhy: "offer" });
      expect(moment(row.freeUntil)).toBe(moment(paidThrough));

      // The month job bills nothing it shouldn't, whatever readings it finds
      // for the month that has just ended: the days paid by hand are free,
      // and so are the new trial's.
      await writeLastMonth(dataDir, hand.orgId, () => 3);
      await writeLastMonth(dataDir, fresh.orgId, () => 3);
      await new Promise((resolve) => setTimeout(resolve, 3000));
      expect(await standin.invoices()).toEqual([]);
    } finally {
      await stop(server);
    }
  });

  test("three people on Business: a trial, a card on file, someone joining and leaving, a month's invoice, a failed payment and its grace, paying again, and the card removed", async ({
    playwright,
    request,
  }) => {
    test.setTimeout(300_000);
    const api = new Api(request);
    const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "keykeeper-e2e-business-year-"));
    const server = await start(playwright, dataDir, true);
    try {
      // The trial: three people, 60 days, nothing to pay yet.
      const { owner, orgId, first, second } = await threePeople(api, "year", "Three Person Co");
      const trial = await planOf(api, owner, orgId);
      expect(trial).toMatchObject({ plan: "business", state: "trial", freeWhy: "trial", canPay: true });
      const collectionId = await api.collection(owner, orgId);
      await api.orgItem(owner, orgId, collectionId);

      // A card on file during the trial: billed by the day, from the
      // trial's end. Asking to pay again is the page to manage it.
      const page = await api.call(owner, "POST", "/api/keykeeper/plan/pay", { organization: orgId, plan: "business" });
      expect(page.status, JSON.stringify(page.body)).toBe(200);
      await press(browser, page.body.url);
      await expect.poll(async () => (await planOf(api, owner, orgId)).state).toBe("active");
      expect(await planOf(api, owner, orgId)).toMatchObject({ renews: true, freeUntil: trial.freeUntil });
      const customer = await standin.customerOf(`organization:${orgId}`);
      const again = await api.call(owner, "POST", "/api/keykeeper/plan/pay", { organization: orgId, plan: "business" });
      expect(again.body.url).toMatch(new RegExp(`^${pagesBase}/portal/`));

      // Someone joins and someone leaves: today's reading counts who's in.
      const joined = await api.account("year-joined");
      await api.addMember(owner, orgId, joined, "user");
      const left = await api.call(owner, "DELETE", `/api/organizations/${orgId}/users/${await membershipOf(api, owner, orgId, second)}`);
      expect(left.status, JSON.stringify(left.body)).toBe(200);
      await expect
        .poll(async () => (await sql(dataDir, `SELECT seats FROM org_seats WHERE org_uuid = '${orgId}' AND day = '${today()}'`))[0])
        .toBe("3");

      // A month ends: its trial ended on its 11th, and its readings say a
      // fourth person was in from the 15th to the 20th. The month job bills
      // the days after the trial, over all of the month's days.
      const { month, days, words } = lastMonth();
      await sql(dataDir, `UPDATE plans SET free_until = '${month}-11 00:00:00' WHERE org_uuid = '${orgId}'`);
      const seats = (day: number) => (day >= 15 && day <= 20 ? 4 : 3);
      await writeLastMonth(dataDir, orgId, seats);
      let seatDays = 0;
      for (let day = 11; day <= days; day += 1) {
        seatDays += seats(day);
      }
      const prorated = Math.floor((200 * seatDays + days) / (2 * days));
      const amount = Math.floor((prorated * 200 + 50) / 100);
      const seatsText = `${Math.floor(prorated / 100)}.${String(prorated % 100).padStart(2, "0")}`;
      await expect.poll(async () => (await standin.invoices()).length, { timeout: 30_000 }).toBe(1);
      const asked = (await standin.invoices()).map(({ customer, month, lines }) => ({ customer, month, lines }));
      expect(asked).toEqual([
        {
          customer,
          month,
          lines: [
            {
              description: `Business, ${words}: ${seatDays} seat-days over the month's ${days} days (its first 10 days free), ${seatsText} seats at $2.00 a seat`,
              amountCents: amount,
            },
          ],
        },
      ]);
      // Once: the job runs every second, and makes nothing twice.
      await new Promise((resolve) => setTimeout(resolve, 2000));
      expect((await standin.invoices()).length).toBe(1);

      // Its payment failed an hour ago: grace, 7 days from then. Pay is the
      // page to manage it, to pay the invoice or change the card.
      const failed = fromNow(-60 * MINUTE);
      await standin.setStanding(customer, failedAt(failed));
      await standin.webhook(customer);
      await expect.poll(async () => (await planOf(api, owner, orgId)).state).toBe("paymentDue");
      expect(moment((await planOf(api, owner, orgId)).endsAt)).toBe(moment(failed)! + GRACE_DAYS * DAY);
      const inGrace = await api.call(owner, "POST", "/api/keykeeper/plan/pay", { organization: orgId, plan: "business" });
      expect(inGrace.body.url).toMatch(new RegExp(`^${pagesBase}/portal/`));

      // Grace over, the invoice still unpaid: ended, and Pay is still the page
      // to manage it, since a new card put on file from a page to pay would
      // never be the one charged.
      await standin.setStanding(customer, failedAt(fromNow(-8 * DAY)));
      await standin.webhook(customer);
      await expect.poll(async () => (await planOf(api, owner, orgId)).state).toBe("ended");
      const afterGrace = await api.call(owner, "POST", "/api/keykeeper/plan/pay", { organization: orgId, plan: "business" });
      expect(afterGrace.body.url).toMatch(new RegExp(`^${pagesBase}/portal/`));

      // Paid again: billed by the day as before. A second owner joins.
      await standin.setStanding(customer, onFile);
      await standin.webhook(customer);
      await expect.poll(async () => (await planOf(api, owner, orgId)).state).toBe("active");
      const coOwner = await api.account("year-co-owner");
      await api.addMember(owner, orgId, coOwner, "owner");

      // The card removed: the plan ends when that's first seen, and its
      // members open its shared items for the 30 days after.
      await standin.setStanding(customer, nothingOnFile);
      const removed = Date.now();
      await standin.webhook(customer);
      await expect.poll(async () => (await planOf(api, owner, orgId)).state).toBe("ended");
      const ended = await planOf(api, owner, orgId);
      const end = moment(ended.endsAt)!;
      expect(end).toBeGreaterThanOrEqual(removed - 2000);
      expect(end).toBeLessThanOrEqual(Date.now());
      expect(moment(ended.ownersOnlyFrom)).toBe(end + OWNERS_ONLY_DAYS * DAY);
      expect(await planInSync(api, first, orgId)).toMatchObject({ state: "ended", sharedItemsOpen: true });
      // Read again later: the same end.
      await standin.webhook(customer);
      await expect.poll(async () => moment((await planOf(api, owner, orgId)).endsAt)).toBe(end);

      // An owner removed while their page to put a card on file is made gets
      // none. Removing someone never waits for a payment.
      const pages = await standin.pagesAsked();
      await standin.holdPages(3000);
      const theirs = api.call(coOwner, "POST", "/api/keykeeper/plan/pay", { organization: orgId, plan: "business" });
      await expect.poll(() => standin.pagesAsked()).toBe(pages + 1);
      const out = await api.call(owner, "DELETE", `/api/organizations/${orgId}/users/${await membershipOf(api, owner, orgId, coOwner)}`);
      expect(out.status, JSON.stringify(out.body)).toBe(200);
      expect((await theirs).status).toBe(404);
      await standin.holdPages(0);

      // Nothing can be charged now: Pay is a page to put a card on file.
      const fresh = await api.call(owner, "POST", "/api/keykeeper/plan/pay", { organization: orgId, plan: "business" });
      expect(fresh.body.url).toMatch(new RegExp(`^${pagesBase}/checkout/`));
    } finally {
      await stop(server);
    }
  });
});
