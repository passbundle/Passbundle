// Learning who has paid (DESIGN.md, "Plans and billing", "Learning who has
// paid" and "Self-hosted servers"): the boundary to a payment provider, its
// webhook route and the checks there, looking again, and the routes that send
// someone to the provider's pages. Against billing-standin.mjs, a stand-in
// provider with secrets made up for the run: no real provider is involved.
//
// - A provider (BILLING_PROVIDER) is a second switch that does nothing unless
//   PLANS_ENFORCED is on. Without both, none of these routes exists and
//   nothing is asked of anyone.
// - A webhook is checked before anything in it is believed: the route is the
//   provider's, the body is at most 1 MiB, the signature is good with a
//   secret in use (two while one is replaced), its timestamp is within five
//   minutes, its id is new, and it's for the provider's mode. A refusal is an
//   empty 400. Then it only causes a look: the server asks the provider and
//   writes that answer, never what the webhook says.
// - The provider is asked again: when someone who manages the plan asks (at
//   most once a minute), when the plan's paid-through date passes, once a
//   day, and after a webhook whose look got no answer. A plan never ends on
//   a guess: when the provider can't be asked, the last answer stands.
// - Paying, managing, and looking are for whoever may pay for the plan, which
//   is what the sync's `canPay` says, and 404 for everyone else.
//
// The servers keep their data in SQLite, which the tests read to see what's
// kept, and write to make a plan's last answer older, since the server's clock
// can't be moved.
import { type ChildProcess, spawn } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import fs from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { type APIRequestContext, expect, test } from "@playwright/test";

import { SIGNATURE_HEADER, signatureHeader } from "../../billing-standin.mjs";
import {
  billingNoProviderServerPort,
  billingOffServerPort,
  billingRefusedServerPort,
  billingReplaceServerPort,
  billingServerPort,
  billingStandinPagesPort,
  billingStandinPort,
} from "../../paths.mjs";

import { type Account, Api, type Result, encString } from "./support";

const e2eDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

const DAY = 86_400_000;
const MIB = 1024 * 1024;

/** The run's secrets, made up here and kept in memory only. */
const made = (prefix: string) => `${prefix}${randomBytes(18).toString("base64url")}`;
const API_KEY = made("sk_test_");
const SECRET = made("whsec_");
const OLD_SECRET = made("whsec_");
const NOT_OURS = made("whsec_");

const standinBase = `http://127.0.0.1:${billingStandinPort}`;
/** Where the stand-in's pages are, over HTTPS, as a provider's are. */
const pagesBase = `https://127.0.0.1:${billingStandinPagesPort}`;
const UNREACHABLE = "The payment provider can't be reached right now. Try again in a few minutes.";
const PAGE_REFUSED = "The payment provider couldn't open a page to pay right now. Try again later.";
const PAYMENT_UNDER_WAY = "A payment for this plan was just made and is still being confirmed. Try again in a few minutes.";
const NOTHING_TO_MANAGE = "Nothing has been paid for this plan yet, so there's nothing to manage.";

/** A moment this far from now, to the second. */
const fromNow = (ms: number) => new Date(Math.floor((Date.now() + ms) / 1000) * 1000).toISOString();
/** A date the server sent or took, as a number. */
const moment = (date: string | null) => (date === null ? null : new Date(date).getTime());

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

  /** The customer the server was given for an owner (`user:<id>` and the like). */
  async customerOf(whose: string): Promise<string> {
    const customers: { id: string; whose: string }[] = await this.control("GET", "customers");
    const found = customers.filter((c) => c.whose === whose);
    expect(found.length, `one customer for ${whose}`).toBe(1);
    return found[0].id;
  }

  async customers(): Promise<{ id: string; whose: string; plan: string }[]> {
    return this.control("GET", "customers");
  }

  /** What the provider will say about a customer from now on. Null: nothing. */
  async setStanding(customer: string, standing: object | null) {
    await this.control("POST", "standing", { customer, standing });
  }

  async refuse(refuse: boolean) {
    await this.control("POST", "refuse", { refuse });
  }

  /** Holds each answer about a customer's standing for `ms`, as it stood when asked. 0 ends it. */
  async hold(customer: string, ms: number) {
    await this.control("POST", "hold", { customer, ms });
  }

  /** How many times the server asked about a customer's standing. */
  async looksAt(customer: string): Promise<number> {
    const calls: { method: string; path: string; customer: string | null }[] = await this.control("GET", "calls");
    return calls.filter((c) => c.method === "GET" && c.customer === customer).length;
  }

  async allCalls(): Promise<number> {
    return (await this.control("GET", "calls")).length;
  }

  /** The pages to pay the server asked for, since `before` calls. */
  async payCalls(before: number): Promise<number> {
    const calls: { method: string; path: string }[] = await this.control("GET", "calls");
    return calls.slice(before).filter((c) => c.method === "POST" && c.path === "/pay").length;
  }

  /** Whether the stand-in's pages lose the webhooks they send. */
  async quiet(quiet: boolean) {
    await this.control("POST", "quiet", { quiet });
  }

  /** The payments the stand-in's pages took for a customer. */
  async payments(customer: string): Promise<{ plan: string; subscription: string; refunded: boolean }[]> {
    return (await this.control("GET", "payments")).filter((p: { customer: string }) => p.customer === customer);
  }

  /** The pages the stand-in made, for whoever a customer is (`organization:<id>`). */
  async pagesFor(whose: string): Promise<{ id: string; customer: string; paid: boolean; expired: boolean }[]> {
    const customers = (await this.customers()).filter((c) => c.whose === whose).map((c) => c.id);
    return (await this.control("GET", "checkouts")).filter((page: { customer: string }) => customers.includes(page.customer));
  }

  /** Turns down the next `times` pages asked for, making nothing. */
  async refusePages(times: number) {
    await this.control("POST", "refuse-pages", { times });
  }

  /** Makes the next `times` pages asked for, and loses their answers on the way back. */
  async losePages(times: number) {
    await this.control("POST", "lose-pages", { times });
  }

  /** Answers the next page asked for only after `ms` (made at once). */
  async delayPage(ms: number) {
    await this.control("POST", "delay-page", { ms });
  }

  /** Fails the next `times` pages asked for, with nothing made. */
  async failPages(times: number) {
    await this.control("POST", "fail-pages", { times });
  }

  /** Fails the next `times` reads of a customer's standing. */
  async failReads(times: number) {
    await this.control("POST", "fail-reads", { times });
  }

  /** Refunds a customer's latest payment and cancels what it bought, now. */
  async refund(customer: string) {
    await this.control("POST", "refund", { customer });
  }

  /** Expires a page at the provider, as its own date does. */
  async expire(session: string) {
    const answer = await this.http.post(`${standinBase}/expire`, {
      headers: { Authorization: `Bearer ${API_KEY}` },
      data: { session },
    });
    expect(answer.status(), "the stand-in expired the page").toBe(200);
  }

  /** Has the stand-in send a webhook about a customer, signed with the run's secret. */
  async send(port: string, event: object): Promise<{ status: number; id: string }> {
    return this.control("POST", "send", { url: `https://127.0.0.1:${port}/api/keykeeper/billing/events/standin`, event });
  }
}

/** Paid through a moment, as the provider says it. */
const paidThrough = (plan: string, until: string, renews = true) => ({
  plan,
  standing: "until",
  until,
  renews,
  billed: plan === "msp" || plan === "business" ? "by_the_day" : "prepaid",
  subscription: `sub_${randomUUID().slice(0, 8)}`,
});
/** Over: the provider has the subscription, and nothing is paid. */
const over = (plan: string) => ({ plan, standing: "none", renews: false, billed: "prepaid" });

type BillingServer = {
  port: string;
  process: ChildProcess;
  dataDir: string;
  log: string;
  admin: APIRequestContext;
};

type ServerSetup = {
  enforced: boolean;
  provider?: string;
  apiBase?: string;
  apiKey?: string;
  secrets?: string[];
  schedule?: string;
};

function serverEnv(port: string, dataDir: string, setup: ServerSetup, adminToken: string) {
  return {
    ...process.env,
    KK_PORT: port,
    KK_DATA_DIR: dataDir,
    // A SQLite file in either job: the tests read and age its rows (database).
    KK_SQLITE: "1",
    KK_ADMIN_TOKEN: adminToken,
    KK_SERVER_LOG: path.join(dataDir, "server.log"),
    KK_PLANS_ENFORCED: setup.enforced ? "1" : "",
    KK_BILLING_PROVIDER: setup.provider ?? "",
    KK_BILLING_API_BASE: setup.apiBase ?? standinBase,
    KK_BILLING_API_KEY: setup.apiKey ?? API_KEY,
    KK_BILLING_WEBHOOK_SECRET: setup.secrets?.[0] ?? SECRET,
    KK_BILLING_WEBHOOK_SECRET_OLD: setup.secrets?.[1] ?? "",
    KK_BILLING_LOOK_SCHEDULE: setup.schedule ?? "",
  };
}

/** Starts a server of the test's own, with the admin page on, and signs the operator in. */
async function startServer(
  playwright: { request: { newContext(options: object): Promise<APIRequestContext> } },
  port: string,
  setup: ServerSetup,
): Promise<BillingServer> {
  const adminToken = randomBytes(32).toString("base64url");
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "keykeeper-e2e-billing-"));
  const child = spawn(process.execPath, ["server.mjs"], {
    cwd: e2eDir,
    env: serverEnv(port, dataDir, setup, adminToken),
    stdio: "ignore",
  });
  const admin = await playwright.request.newContext({ baseURL: `https://127.0.0.1:${port}`, ignoreHTTPSErrors: true });
  await expect
    .poll(async () => (await admin.get("/alive").catch(() => null))?.status() ?? 0, { timeout: 60_000 })
    .toBe(200);
  const signedIn = await admin.post("/admin", { form: { token: adminToken } });
  expect(signedIn.status(), "the operator's sign-in to the admin page").toBe(200);
  return { port, process: child, dataDir, log: path.join(dataDir, "server-restart.log"), admin };
}

async function stopServer(server: BillingServer | undefined) {
  if (!server) {
    return;
  }
  await server.admin.dispose();
  const exited = new Promise((resolve) => server.process.once("exit", resolve));
  server.process.kill("SIGTERM");
  await exited;
  fs.rmSync(server.dataDir, { recursive: true, force: true });
}

/** How a server that's set up wrong ends: its exit code, which never comes for one that starts. */
async function exitOf(port: string, setup: ServerSetup): Promise<number | null> {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "keykeeper-e2e-billing-refused-"));
  try {
    const child = spawn(process.execPath, ["server.mjs"], {
      cwd: e2eDir,
      env: serverEnv(port, dataDir, setup, randomBytes(32).toString("base64url")),
      stdio: "ignore",
    });
    const exited = new Promise<number | null>((resolve) => child.once("exit", (code) => resolve(code)));
    // Whether it answers, over the run's throwaway certificate.
    const alive = () =>
      new Promise<boolean>((resolve) => {
        https
          .get(`https://127.0.0.1:${port}/alive`, { rejectUnauthorized: false }, (response) => {
            response.resume();
            resolve(response.statusCode === 200);
          })
          .on("error", () => resolve(false));
      });
    let done = false;
    const started = (async () => {
      while (!done) {
        if (await alive()) {
          return "started" as const;
        }
        await new Promise((resolve) => setTimeout(resolve, 250));
      }
      return "started" as const;
    })();
    const first = await Promise.race([exited, started]);
    done = true;
    if (first === "started") {
      child.kill("SIGTERM");
      await exited;
      return null;
    }
    return first;
  } finally {
    fs.rmSync(dataDir, { recursive: true, force: true });
  }
}

/** Reads (or with `write`, changes) a server's SQLite database. */
async function database(server: BillingServer) {
  const { DatabaseSync } = await import("node:sqlite");
  const file = path.join(server.dataDir, "db.sqlite3");
  return {
    count(sql: string, ...params: string[]): number {
      const db = new DatabaseSync(file, { readOnly: true });
      try {
        return Number(Object.values(db.prepare(sql).get(...params) ?? {})[0] ?? 0);
      } finally {
        db.close();
      }
    },
    write(sql: string, ...params: string[]): number {
      const db = new DatabaseSync(file);
      try {
        db.exec("PRAGMA busy_timeout = 5000");
        return Number(db.prepare(sql).run(...params).changes);
      } finally {
        db.close();
      }
    },
  };
}

/** Makes the provider's last answer about someone's plan `hours` older. */
async function ageLastAnswer(server: BillingServer, userId: string, hours: number) {
  const db = await database(server);
  const changed = db.write(
    `UPDATE plans SET checked_at = strftime('%Y-%m-%d %H:%M:%f', checked_at, ?) WHERE user_uuid = ?`,
    `-${hours} hours`,
    userId,
  );
  expect(changed, "the plan's last answer was made older").toBe(1);
}

/** Opens a page the server handed out, and presses its one button, as the person would. */
async function pressPay(browser: APIRequestContext, url: string): Promise<boolean> {
  const opened = await browser.get(url);
  expect(opened.status(), url).toBe(200);
  const action = (await opened.text()).match(/<form method="post" action="([^"]+)">/)?.[1];
  if (action === undefined) {
    return false;
  }
  const pressed = await browser.post(new URL(action.replaceAll("&amp;", "&"), url).toString(), { maxRedirects: 0 });
  expect(pressed.status()).toBe(303);
  return true;
}

/** Gives the members `grants` to a collection, as its owner. */
async function share(api: Api, owner: Account, orgId: string, collectionId: string, members: string[]) {
  const saved = await api.call(owner, "PUT", `/api/organizations/${orgId}/collections/${collectionId}`, {
    name: encString("family-logins"),
    users: members.map((id) => ({ id, readOnly: false, hidePasswords: false, manage: false })),
    groups: [],
  });
  expect(saved.status, JSON.stringify(saved.body)).toBe(200);
}

/** The ids of the items in someone's sync. */
async function synced(api: Api, who: Account): Promise<string[]> {
  return ((await api.call(who, "GET", "/api/sync?excludeDomains=true")).body.ciphers as { id: string }[]).map((c) => c.id);
}

const wait = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** A webhook as anyone could send one: these bytes, and this signature header (or none). */
async function webhook(request: APIRequestContext, port: string, body: string | Buffer, header?: string | null, provider = "standin") {
  return result(
    await request.post(`https://127.0.0.1:${port}/api/keykeeper/billing/events/${provider}`, {
      headers: {
        "Content-Type": "application/json",
        ...(header === null || header === undefined ? {} : { [SIGNATURE_HEADER]: header }),
      },
      data: body,
    }),
  );
}

const event = (customer: string | null, extra: object = {}) =>
  JSON.stringify({ id: `evt_${randomUUID()}`, object: "event", livemode: false, type: "invoice.paid", customer, ...extra });

/** The caller's own plan, an organization's, or an MSP's, as `GET /api/keykeeper/plan` answers it. */
async function planOf(api: Api, as: Account, query = ""): Promise<any> {
  const answer = await api.call(as, "GET", `/api/keykeeper/plan${query}`);
  expect(answer.status, JSON.stringify(answer.body)).toBe(200);
  return answer.body;
}

/** A provisioning request (SCIM), with the organization's provisioning token. */
async function scim(request: APIRequestContext, token: string, method: string, path: string, body?: unknown) {
  return result(
    await request.fetch(path, {
      method,
      headers: {
        Accept: "application/scim+json",
        Authorization: `Bearer ${token}`,
        ...(body === undefined ? {} : { "Content-Type": "application/scim+json" }),
      },
      data: body === undefined ? undefined : JSON.stringify(body),
    }),
  );
}

/** Entra's request to provision someone by address. */
const scimUser = (email: string) => ({
  schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"],
  externalId: randomUUID(),
  userName: email,
  active: true,
  emails: [{ primary: true, type: "work", value: email }],
});

/** The design's sentence for a family with no room, with the people it has. */
const familyFull = (has: number) => `A Families plan covers 6 people, and this one has ${has}. Remove someone first.`;
/** The sentence while a payment for Families is under way, held to six meanwhile. */
const familiesPending = (has: number) =>
  `A payment for Families is under way, and Families covers 6 people: this organization has ${has}. Remove someone first, or wait until the payment is settled.`;

/** A Business trial of six, five of them from the directory, with its owner's requests. */
async function sixOnBusinessTrial(api: Api, request: APIRequestContext, label: string) {
  const owner = await api.account(`billing-hold-${label}`);
  const orgId = await api.organization(owner, `Billing Hold ${label}`);
  const made = await api.call(owner, "POST", `/api/keykeeper/organizations/${orgId}/provisioning/token`, {
    masterPasswordHash: owner.password,
  });
  expect(made.status, JSON.stringify(made.body)).toBe(200);
  const provision = (name: string) =>
    scim(request, made.body.newToken, "POST", `/scim/v2/${orgId}/Users`, scimUser(`billing-hold-${label}-${name}-${randomUUID().slice(0, 8)}@api.example.test`));
  for (let n = 0; n < 5; n++) expect((await provision(`${n}`)).status).toBe(201);
  const pay = (plan: string) => api.call(owner, "POST", "/api/keykeeper/plan/pay", { organization: orgId, plan });
  const plan = async () => planOf(api, owner, `?organization=${orgId}`);
  /** A seventh from the directory: let in (Business), or refused while Families is being paid for. */
  const seventh = async (admitted: boolean) => {
    const added = await provision(`seventh-${randomUUID().slice(0, 4)}`);
    if (admitted) {
      expect(added.status, JSON.stringify(added.body)).toBe(201);
      const removed = await scim(request, made.body.newToken, "DELETE", `/scim/v2/${orgId}/Users/${added.body.id}`);
      expect(removed.status, JSON.stringify(removed.body)).toBe(204);
    } else {
      expect(added.status, JSON.stringify(added.body)).toBe(400);
      expect(added.body.detail).toBe(familiesPending(6));
    }
  };
  return { owner, orgId, pay, plan, seventh };
}

/** Each payment route with a request it takes, for a person's own plan and for an organization's. */
const paymentRoutes = (orgId: string): [string, object][] => [
  ["pay", { plan: "premium" }],
  ["manage", {}],
  ["look", {}],
  ["pay", { organization: orgId, plan: "business" }],
  ["manage", { organization: orgId }],
];

/** Someone who has opened the provider's page to pay for their Premium, and the customer the provider made. */
async function payingPerson(api: Api, standin: Standin, prefix: string): Promise<{ person: Account; customer: string }> {
  const person = await api.account(prefix);
  const paid = await api.call(person, "POST", "/api/keykeeper/plan/pay", { plan: "premium" });
  expect(paid.status, JSON.stringify(paid.body)).toBe(200);
  expect(paid.body.url).toMatch(new RegExp(`^${pagesBase}/checkout/`));
  return { person, customer: await standin.customerOf(`user:${person.userId}`) };
}

let standinProcess: ChildProcess | undefined;
let standin: Standin;
let standinHttp: APIRequestContext;

test.beforeAll(async ({ playwright }) => {
  standinProcess = spawn(process.execPath, ["billing-standin.mjs"], {
    cwd: e2eDir,
    env: {
      ...process.env,
      KK_BILLING_STANDIN_PORT: billingStandinPort,
      KK_BILLING_STANDIN_PAGES_PORT: billingStandinPagesPort,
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
});

test.afterAll(async () => {
  await standinHttp?.dispose();
  if (standinProcess) {
    const exited = new Promise((resolve) => standinProcess!.once("exit", resolve));
    standinProcess.kill("SIGTERM");
    await exited;
  }
});

test.describe("where plans are enforced and the stand-in is the payment provider", () => {
  test.use({ baseURL: `https://127.0.0.1:${billingServerPort}` });

  let server: BillingServer | undefined;

  test.beforeAll(async ({ playwright }) => {
    // The billing job runs every second here, so the looks it makes are seen now.
    server = await startServer(playwright, billingServerPort, {
      enforced: true,
      provider: "standin",
      schedule: "* * * * * *",
    });
  });

  test.afterAll(async () => {
    await stopServer(server);
  });

  test("paying: the provider's page, and the plan changes only through a look after a good webhook", async ({
    request,
  }) => {
    const api = new Api(request);
    const person = await api.account("billing-pay");
    expect(await planOf(api, person)).toMatchObject({ plan: "free", state: null, canManage: true, canPay: true });

    // The page to pay, on the provider's site, as an https address.
    const paid = await api.call(person, "POST", "/api/keykeeper/plan/pay", { plan: "premium" });
    expect(paid.status, JSON.stringify(paid.body)).toBe(200);
    expect(Object.keys(paid.body)).toEqual(["url"]);
    expect(paid.body.url).toMatch(new RegExp(`^${pagesBase}/checkout/`));
    const customer = await standin.customerOf(`user:${person.userId}`);
    // Asking again uses the same customer, so its webhooks are about someone the server knows.
    expect((await api.call(person, "POST", "/api/keykeeper/plan/pay", { plan: "premium" })).status).toBe(200);
    expect(await standin.customerOf(`user:${person.userId}`)).toBe(customer);
    // A plan a person can't have: the server's ordinary 400.
    for (const plan of ["business", "families", "msp", "enterprise", ""]) {
      const wrong = await api.call(person, "POST", "/api/keykeeper/plan/pay", { plan });
      expect(wrong.status, plan).toBe(400);
    }
    // No plan, or something else in the request: a request the server can't read, as for any route.
    for (const data of [{}, { plan: "premium", until: "2099-01-01T00:00:00Z" }]) {
      const wrong = await api.call(person, "POST", "/api/keykeeper/plan/pay", data);
      expect(wrong.status, JSON.stringify(data)).toBe(422);
    }

    // Paid at the provider: nothing changes on its own.
    const until = fromNow(365 * DAY);
    await standin.setStanding(customer, paidThrough("premium", until));
    expect(await planOf(api, person)).toMatchObject({ plan: "free" });

    // A webhook whose body claims things is only a reason to look: what
    // the plan becomes is what the provider says when it's asked.
    const sent = await standin.send(billingServerPort, {
      customer,
      plan: "business",
      standing: "open",
      data: { object: { status: "active", current_period_end: 4102444800 } },
    });
    expect(sent.status).toBe(200);
    await expect.poll(async () => (await planOf(api, person)).state).toBe("active");
    const plan = await planOf(api, person);
    expect(plan).toMatchObject({ plan: "premium", state: "active", renews: true, canPay: true });
    expect(moment(plan.until)).toBe(moment(until));
    const profile = (await api.call(person, "GET", "/api/sync?excludeDomains=true")).body.profile;
    expect(profile.premium).toBe(true);
    expect(profile.keykeeperPlan).toEqual(plan);

    // The operator sees who set it and when the provider was asked.
    const read = await result(await server!.admin.get(`/admin/plans/users/${person.userId}`));
    expect(read.body.plan).toMatchObject({
      plan: "premium",
      standing: "until",
      setBy: "provider",
      provider: "standin",
      providerCustomer: customer,
    });
    expect(Date.now() - new Date(read.body.plan.checkedAt).getTime()).toBeLessThan(60_000);

    // Managing: the provider's page for that customer, which comes back to
    // the person's Plan page.
    const managed = await api.call(person, "POST", "/api/keykeeper/plan/manage", {});
    expect(managed.status, JSON.stringify(managed.body)).toBe(200);
    const back = `https://127.0.0.1:${billingServerPort}/#/settings/plan`;
    expect(managed.body.url).toBe(`${pagesBase}/portal/${customer}?back=${encodeURIComponent(back)}`);

    // A webhook about a Free person with nothing at the provider changes nothing.
    const free = await payingPerson(api, standin, "billing-pay-free");
    expect((await standin.send(billingServerPort, { customer: free.customer, plan: "premium" })).status).toBe(200);
    await expect.poll(() => standin.looksAt(free.customer)).toBe(1);
    expect(await planOf(api, free.person)).toMatchObject({ plan: "free", state: null });
    expect((await api.call(free.person, "POST", "/api/keykeeper/plan/manage", {})).status).toBe(200);
  });

  // The first household (DESIGN.md, "What happens when payment stops"): a
  // parent pays for a year, cancels it to end with the year, and the next
  // morning the other two still open the family's shared login, for the 30
  // days that follow its last paid day, however late or often the provider's
  // last word comes. An introductory trial from long before never shortens it.
  test("a family that pays, cancels at the end of its year, and the next morning the other two still open the shared login", async ({
    request,
  }) => {
    test.setTimeout(120_000);
    const api = new Api(request);
    const parent = await api.account("billing-family-parent");
    const others = [await api.account("billing-family-two"), await api.account("billing-family-three")];
    const orgId = await api.organization(parent, "Billing Family");
    const collectionId = await api.collection(parent, orgId);
    const memberIds = [];
    for (const other of others) memberIds.push(await api.addMember(parent, orgId, other, "user"));
    await share(api, parent, orgId, collectionId, memberIds);
    const itemId = await api.orgItem(parent, orgId, collectionId);
    // Its introductory trial ended long ago.
    const trial = await server!.admin.post(`/admin/plans/organizations/${orgId}`, {
      data: { plan: "business", freeUntil: fromNow(-330 * DAY), freeWhy: "trial", standing: "none", renews: false },
    });
    expect(trial.status(), await trial.text()).toBe(200);

    // The parent pays for the year, and cancels it to end with the year.
    const paid = await api.call(parent, "POST", "/api/keykeeper/plan/pay", { organization: orgId, plan: "families" });
    expect(paid.status, JSON.stringify(paid.body)).toBe(200);
    const customer = await standin.customerOf(`organization:${orgId}`);
    const yearEnds = fromNow(4000);
    await standin.setStanding(customer, paidThrough("families", yearEnds, false));
    await standin.send(billingServerPort, { customer });
    const plan = async (who: Account = parent) => (await planOf(api, who, `?organization=${orgId}`));
    await expect.poll(async () => (await plan()).state).toBe("active");
    // Paying ended the introductory trial.
    const read = await result(await server!.admin.get(`/admin/plans/organizations/${orgId}`));
    expect(read.body.plan).toMatchObject({ plan: "families", freeUntil: null, freeWhy: null });

    // The next morning: the year is over, and the provider says so.
    await wait(moment(yearEnds)! - Date.now() + 1500);
    await standin.setStanding(customer, over("families"));
    await standin.send(billingServerPort, { customer });
    await expect.poll(async () => (await plan()).state).toBe("ended");
    const ended = await plan();
    expect(moment(ended.endsAt)).toBe(moment(yearEnds));
    expect(moment(ended.ownersOnlyFrom)).toBe(moment(yearEnds)! + 30 * DAY);
    for (const who of [parent, ...others]) {
      expect(await synced(api, who), who.email).toContain(itemId);
    }
    // Said again days later, as a late webhook or the billing job would:
    // the same last day, and the same 30 days.
    await standin.send(billingServerPort, { customer });
    await expect.poll(() => standin.looksAt(customer)).toBeGreaterThanOrEqual(3);
    expect(moment((await plan()).ownersOnlyFrom)).toBe(moment(yearEnds)! + 30 * DAY);
    for (const who of others) {
      expect(await synced(api, who), who.email).toContain(itemId);
    }
  });

  test("a renewal nobody could confirm keeps the plan as it was, and only the provider's word of a failed payment starts its grace", async ({
    request,
  }) => {
    test.setTimeout(60_000);
    const api = new Api(request);
    const { person, customer } = await payingPerson(api, standin, "billing-unconfirmed");
    const renewsOn = fromNow(3000);
    await standin.setStanding(customer, paidThrough("premium", renewsOn));
    await standin.send(billingServerPort, { customer });
    await expect.poll(async () => (await planOf(api, person)).state).toBe("active");

    // The provider can't be asked from before the renewal until after it.
    await standin.refuse(true);
    try {
      await wait(moment(renewsOn)! - Date.now() + 2000);
      const kept = await planOf(api, person);
      expect(kept).toMatchObject({ plan: "premium", state: "active", endsAt: null });
      expect((await api.call(person, "GET", "/api/sync?excludeDomains=true")).body.profile.premium).toBe(true);
    } finally {
      await standin.refuse(false);
    }

    // Then it answers with the same period and no word of a failure, read
    // after the date: that proves nothing either.
    await standin.send(billingServerPort, { customer });
    await wait(3000);
    expect(await planOf(api, person)).toMatchObject({ plan: "premium", state: "active" });

    // Then it says the renewal's payment failed: the grace runs from the
    // renewal's date.
    await standin.setStanding(customer, { ...paidThrough("premium", renewsOn), failed: true });
    await standin.send(billingServerPort, { customer });
    await expect.poll(async () => (await planOf(api, person)).state).toBe("paymentDue");
    expect(moment((await planOf(api, person)).endsAt)).toBe(moment(renewsOn)! + 7 * DAY);
  });

  test("one page to pay at a time: two clicks and a second owner get the same page, and an answer that can't be had stops it", async ({
    playwright,
    request,
  }) => {
    const api = new Api(request);
    const browser = await playwright.request.newContext({ ignoreHTTPSErrors: true });
    try {
      const owner = await api.account("billing-one-page-owner");
      const second = await api.account("billing-one-page-second");
      const orgId = await api.organization(owner, "Billing One Page");
      await api.addMember(owner, orgId, second, "owner");
      const pay = (who: Account) => api.call(who, "POST", "/api/keykeeper/plan/pay", { organization: orgId, plan: "families" });
      const before = await standin.allCalls();
      const first = await pay(owner);
      expect(first.status, JSON.stringify(first.body)).toBe(200);
      for (const again of [await pay(owner), await pay(second), await pay(owner)]) {
        expect(again.body.url).toBe(first.body.url);
      }
      expect(await standin.payCalls(before)).toBe(1);

      // The provider can't be asked whether they've paid already: no page.
      await standin.refuse(true);
      try {
        expect(await pay(second)).toEqual({ status: 400, body: expect.objectContaining({ message: UNREACHABLE }) });
      } finally {
        await standin.refuse(false);
      }
      expect(await standin.payCalls(before)).toBe(1);

      // Paid on that page: from then on, the page to manage it.
      expect(await pressPay(browser, first.body.url)).toBe(true);
      await expect.poll(async () => (await planOf(api, owner, `?organization=${orgId}`)).state).toBe("active");
      const customer = await standin.customerOf(`organization:${orgId}`);
      expect((await pay(second)).body.url).toBe(`${pagesBase}/portal/${customer}?back=${encodeURIComponent(`https://127.0.0.1:${billingServerPort}/#/organizations/${orgId}/plan`)}`);
      expect(await standin.payCalls(before)).toBe(1);
    } finally {
      await browser.dispose();
    }
  });

  test("a family of seven from its Business trial is asked to make room before it pays for Families, and nobody is removed", async ({
    request,
  }) => {
    test.setTimeout(120_000);
    const api = new Api(request);
    const owner = await api.account("billing-seven-owner");
    const orgId = await api.organization(owner, "Billing Seven");
    const ids: string[] = [];
    for (let n = 0; n < 6; n++) ids.push(await api.addMember(owner, orgId, await api.account(`billing-seven-${n}`), "user"));
    const pay = () => api.call(owner, "POST", "/api/keykeeper/plan/pay", { organization: orgId, plan: "families" });
    expect(await pay()).toEqual({
      status: 400,
      body: expect.objectContaining({ message: "Families is for up to six people: remove someone first, or stay on Business." }),
    });
    expect((await api.call(owner, "GET", `/api/organizations/${orgId}/users`)).body.data.length).toBe(7);
    // With six, it can.
    expect((await api.call(owner, "DELETE", `/api/organizations/${orgId}/users/${ids[0]}`)).status).toBe(200);
    expect((await pay()).status).toBe(200);
  });

  test("while a page to pay for Families is open, the directory adds nobody past six and turns nobody back on past it, and paying meanwhile doesn't make seven", async ({
    playwright,
    request,
  }) => {
    test.setTimeout(120_000);
    const api = new Api(request);
    const browser = await playwright.request.newContext({ ignoreHTTPSErrors: true });
    try {
      const owner = await api.account("billing-directory-owner");
      const orgId = await api.organization(owner, "Billing Directory");
      const made = await api.call(owner, "POST", `/api/keykeeper/organizations/${orgId}/provisioning/token`, {
        masterPasswordHash: owner.password,
      });
      expect(made.status, JSON.stringify(made.body)).toBe(200);
      const token = made.body.newToken as string;
      const provision = (email: string) => scim(request, token, "POST", `/scim/v2/${orgId}/Users`, scimUser(email));
      const turn = (id: string, active: boolean) =>
        scim(request, token, "PATCH", `/scim/v2/${orgId}/Users/${id}`, {
          schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
          Operations: [{ op: "replace", path: "active", value: active }],
        });
      const address = (name: string) => `billing-directory-${name}-${randomUUID().slice(0, 8)}@api.example.test`;
      const counted = async () => (await api.members(owner, orgId)).filter((m) => m.status >= 0).length;
      const statusOf = async (id: string) => (await api.members(owner, orgId)).find((m) => m.id === id)?.status;

      // The owner and five from the directory, one of whom it turns off: five.
      const ids: string[] = [];
      for (let n = 0; n < 5; n++) {
        const added = await provision(address(`${n}`));
        expect(added.status, JSON.stringify(added.body)).toBe(201);
        ids.push(added.body.id);
      }
      const off = await turn(ids[0], false);
      expect(off.status, JSON.stringify(off.body)).toBe(200);
      expect(await counted()).toBe(5);

      // From the moment the page to pay opens, the Business trial is held to six.
      const page = await api.call(owner, "POST", "/api/keykeeper/plan/pay", { organization: orgId, plan: "families" });
      expect(page.status, JSON.stringify(page.body)).toBe(200);
      const sixth = await provision(address("sixth"));
      expect(sixth.status, JSON.stringify(sixth.body)).toBe(201);
      expect(await counted()).toBe(6);

      // A seventh is refused with the plan's sentence, and nothing of it is
      // left: no place, no account, no invitation.
      const seventh = address("seventh");
      const refused = await provision(seventh);
      expect(refused.status, JSON.stringify(refused.body)).toBe(400);
      expect(refused.body.detail).toBe(familiesPending(6));
      const db = await database(server!);
      expect(db.count("SELECT COUNT(*) FROM users WHERE email = ?", seventh)).toBe(0);
      expect(db.count("SELECT COUNT(*) FROM invitations WHERE email = ?", seventh)).toBe(0);
      // Turning the first back on is refused the same way, and they stay off.
      const back = await turn(ids[0], true);
      expect(back.status, JSON.stringify(back.body)).toBe(400);
      expect(back.body.detail).toBe(familiesPending(6));
      expect(await statusOf(ids[0])).toBe(-1);
      expect(await counted()).toBe(6);

      // Paid while the directory adds an eighth: it's refused either way,
      // held to six on the trial or with Families' own limit and no
      // provisioning once it's paid.
      const [paid, eighth] = await Promise.all([pressPay(browser, page.body.url), provision(address("eighth"))]);
      expect(paid).toBe(true);
      expect(eighth.status, JSON.stringify(eighth.body)).toBe(400);
      expect([familiesPending(6), familyFull(6), "That's part of the Business plan."]).toContain(eighth.body.detail);
      await expect.poll(async () => (await planOf(api, owner, `?organization=${orgId}`)).state).toBe("active");
      expect((await planOf(api, owner, `?organization=${orgId}`)).plan).toBe("families");
      expect(await counted()).toBe(6);
      const afterPaying = await turn(ids[0], true);
      expect(afterPaying.status, JSON.stringify(afterPaying.body)).toBe(400);
      expect(await statusOf(ids[0])).toBe(-1);
    } finally {
      await browser.dispose();
    }
  });

  test("an owner removed while the provider answers gets no page, and the one opened for them is closed, never another owner's", async ({
    playwright,
    request,
  }) => {
    test.setTimeout(90_000);
    const api = new Api(request);
    const browser = await playwright.request.newContext({ ignoreHTTPSErrors: true });
    try {
      const owner = await api.account("billing-payer-change-owner");
      const leaving = await api.account("billing-payer-change-leaving");
      const orgId = await api.organization(owner, "Billing Payer Change");
      const leavingId = await api.addMember(owner, orgId, leaving, "owner");
      const pay = (who: Account) => api.call(who, "POST", "/api/keykeeper/plan/pay", { organization: orgId, plan: "families" });
      const first = await pay(leaving);
      expect(first.status, JSON.stringify(first.body)).toBe(200);
      const customer = await standin.customerOf(`organization:${orgId}`);

      // Asked again while the provider is slow to answer, and no longer an
      // owner by the time it does: not found. The page they asked for before
      // is the family's, and stays, for the owner who still is.
      await standin.hold(customer, 3000);
      const asking = pay(leaving);
      await wait(500);
      const demoted = await api.call(owner, "PUT", `/api/organizations/${orgId}/users/${leavingId}`, {
        type: 2,
        collections: [],
        groups: [],
        accessAll: false,
        permissions: {},
      });
      expect(demoted.status, JSON.stringify(demoted.body)).toBe(200);
      expect((await asking).status).toBe(404);
      await standin.hold(customer, 0);
      const theirs = await pay(owner);
      expect(theirs.status, JSON.stringify(theirs.body)).toBe(200);
      expect(theirs.body.url).toBe(first.body.url);

      // A page made for someone who's no longer an owner by the time the
      // provider answers is closed before anyone else is served, with its
      // hold: not found, and nothing can be paid there.
      const owner3 = await api.account("billing-payer-change-owner3");
      const leaving3 = await api.account("billing-payer-change-leaving3");
      const orgId3 = await api.organization(owner3, "Billing Payer Change Three");
      const leaving3Id = await api.addMember(owner3, orgId3, leaving3, "owner");
      await standin.delayPage(3000);
      const made = api.call(leaving3, "POST", "/api/keykeeper/plan/pay", { organization: orgId3, plan: "families" });
      await wait(500);
      const demoted3 = await api.call(owner3, "PUT", `/api/organizations/${orgId3}/users/${leaving3Id}`, {
        type: 2,
        collections: [],
        groups: [],
        accessAll: false,
        permissions: {},
      });
      expect(demoted3.status, JSON.stringify(demoted3.body)).toBe(200);
      expect((await made).status).toBe(404);
      const closed = await standin.pagesFor(`organization:${orgId3}`);
      expect(closed).toHaveLength(1);
      expect(closed[0].expired).toBe(true);
      expect((await planOf(api, owner3, `?organization=${orgId3}`)).familiesPending).toBe(false);

      // Again, with the remaining owner's request for Business queued behind
      // the leaving owner's: it replaces the Families page before the leaving
      // owner's is closed, and only the leaving owner's page is closed, so
      // the remaining owner's stays payable.
      const owner2 = await api.account("billing-payer-change-owner2");
      const leaving2 = await api.account("billing-payer-change-leaving2");
      const orgId2 = await api.organization(owner2, "Billing Payer Change Two");
      const leaving2Id = await api.addMember(owner2, orgId2, leaving2, "owner");
      const pay2 = (who: Account, plan: string) =>
        api.call(who, "POST", "/api/keykeeper/plan/pay", { organization: orgId2, plan });
      const families = await pay2(leaving2, "families");
      expect(families.status, JSON.stringify(families.body)).toBe(200);
      const customer2 = await standin.customerOf(`organization:${orgId2}`);
      await standin.hold(customer2, 3000);
      let switched: Result;
      try {
        const asking2 = pay2(leaving2, "families");
        await wait(500);
        const switching = pay2(owner2, "business");
        await wait(300);
        const demoted2 = await api.call(owner2, "PUT", `/api/organizations/${orgId2}/users/${leaving2Id}`, {
          type: 2,
          collections: [],
          groups: [],
          accessAll: false,
          permissions: {},
        });
        expect(demoted2.status, JSON.stringify(demoted2.body)).toBe(200);
        expect((await asking2).status).toBe(404);
        switched = await switching;
      } finally {
        await standin.hold(customer2, 0);
      }
      expect(switched.status, JSON.stringify(switched.body)).toBe(200);
      expect(switched.body.url).toMatch(new RegExp(`^${pagesBase}/checkout/`));
      expect(switched.body.url).not.toBe(families.body.url);
      expect(await pressPay(browser, families.body.url)).toBe(false);
      expect(await pressPay(browser, switched.body.url)).toBe(true);
    } finally {
      await browser.dispose();
    }
  });

  test("a demoted co-owner never expires another owner's open or queued Families page or ends its hold, and is told not found whatever came of it", async ({
    playwright,
    request,
  }) => {
    test.setTimeout(120_000);
    const api = new Api(request);
    const browser = await playwright.request.newContext({ ignoreHTTPSErrors: true });
    const demote = (owner: Account, orgId: string, memberId: string) =>
      api.call(owner, "PUT", `/api/organizations/${orgId}/users/${memberId}`, {
        type: 2,
        collections: [],
        groups: [],
        accessAll: false,
        permissions: {},
      });
    try {
      // The remaining owner already has the Families page open, with its hold
      // on six; the co-owner asks for it too and is demoted meanwhile.
      const owner = await api.account("billing-keep-owner-page");
      const leaving = await api.account("billing-keep-leaving-page");
      const orgId = await api.organization(owner, "Billing Keep Owner Page");
      const leavingId = await api.addMember(owner, orgId, leaving, "owner");
      const made = await api.call(owner, "POST", `/api/keykeeper/organizations/${orgId}/provisioning/token`, {
        masterPasswordHash: owner.password,
      });
      expect(made.status, JSON.stringify(made.body)).toBe(200);
      const provision = (name: string) =>
        scim(request, made.body.newToken, "POST", `/scim/v2/${orgId}/Users`, scimUser(`billing-keep-${name}-${randomUUID().slice(0, 8)}@api.example.test`));
      for (let n = 0; n < 4; n++) expect((await provision(`${n}`)).status).toBe(201);
      const pay = (who: Account) => api.call(who, "POST", "/api/keykeeper/plan/pay", { organization: orgId, plan: "families" });
      const ownerPage = await pay(owner);
      expect(ownerPage.status, JSON.stringify(ownerPage.body)).toBe(200);
      expect((await provision("seventh-blocked")).status).toBe(400);
      const customer = await standin.customerOf(`organization:${orgId}`);
      await standin.hold(customer, 3000);
      try {
        const leavingAsking = pay(leaving);
        await wait(500);
        expect((await demote(owner, orgId, leavingId)).status).toBe(200);
        expect((await leavingAsking).status).toBe(404);
      } finally {
        await standin.hold(customer, 0);
      }
      expect((await provision("seventh-still-blocked")).status).toBe(400);
      expect((await planOf(api, owner, `?organization=${orgId}`)).familiesPending).toBe(true);
      expect(await pressPay(browser, ownerPage.body.url)).toBe(true);

      // The remaining owner asks for the same Families page, queued behind the
      // co-owner's request, which is answered not found: the page and its
      // hold stay, and the remaining owner's page works.
      const owner2 = await api.account("billing-same-plan-owner2");
      const leaving2 = await api.account("billing-same-plan-leaving2");
      const orgId2 = await api.organization(owner2, "Billing Same Plan Queued");
      const leaving2Id = await api.addMember(owner2, orgId2, leaving2, "owner");
      const pay2 = (who: Account) => api.call(who, "POST", "/api/keykeeper/plan/pay", { organization: orgId2, plan: "families" });
      expect((await pay2(leaving2)).status).toBe(200);
      const customer2 = await standin.customerOf(`organization:${orgId2}`);
      await standin.hold(customer2, 3000);
      let queuedOwnerPage: Result;
      try {
        const asking2 = pay2(leaving2);
        await wait(500);
        const queued = pay2(owner2);
        await wait(300);
        expect((await demote(owner2, orgId2, leaving2Id)).status).toBe(200);
        expect((await asking2).status).toBe(404);
        queuedOwnerPage = await queued;
      } finally {
        await standin.hold(customer2, 0);
      }
      expect(queuedOwnerPage.status, JSON.stringify(queuedOwnerPage.body)).toBe(200);
      expect((await planOf(api, owner2, `?organization=${orgId2}`)).familiesPending).toBe(true);
      expect(await pressPay(browser, queuedOwnerPage.body.url)).toBe(true);

      // A co-owner demoted while asking to pay for Families for seven is told
      // not found, never the refusal that says how many people it has.
      const owner3 = await api.account("billing-told-owner3");
      const leaving3 = await api.account("billing-told-leaving3");
      const orgId3 = await api.organization(owner3, "Billing Told Not Found");
      const leaving3Id = await api.addMember(owner3, orgId3, leaving3, "owner");
      for (let n = 0; n < 5; n++) await api.addMember(owner3, orgId3, await api.account(`billing-told-${n}`), "user");
      const pay3 = (who: Account) => api.call(who, "POST", "/api/keykeeper/plan/pay", { organization: orgId3, plan: "families" });
      expect((await pay3(owner3)).body.message).toBe("Families is for up to six people: remove someone first, or stay on Business.");
      // The customer exists once a page was asked for; it was refused before
      // any, so slow the provider's first read through another way: a page
      // for Business first, which makes the customer.
      expect((await api.call(owner3, "POST", "/api/keykeeper/plan/pay", { organization: orgId3, plan: "business" })).status).toBe(200);
      const customer3 = await standin.customerOf(`organization:${orgId3}`);
      await standin.hold(customer3, 3000);
      try {
        const asking3 = pay3(leaving3);
        await wait(500);
        expect((await demote(owner3, orgId3, leaving3Id)).status).toBe(200);
        expect((await asking3).status).toBe(404);
      } finally {
        await standin.hold(customer3, 0);
      }

      // The remaining owner has the Families page open, with its hold on six;
      // the co-owner asks for Business instead and is demoted meanwhile:
      // nothing of theirs is done, so the Families page stays payable and the
      // hold stays.
      const owner4 = await api.account("billing-cross-plan-owner4");
      const leaving4 = await api.account("billing-cross-plan-leaving4");
      const orgId4 = await api.organization(owner4, "Billing Cross Plan Demoted");
      const leaving4Id = await api.addMember(owner4, orgId4, leaving4, "owner");
      const made4 = await api.call(owner4, "POST", `/api/keykeeper/organizations/${orgId4}/provisioning/token`, {
        masterPasswordHash: owner4.password,
      });
      expect(made4.status, JSON.stringify(made4.body)).toBe(200);
      const provision4 = (name: string) =>
        scim(request, made4.body.newToken, "POST", `/scim/v2/${orgId4}/Users`, scimUser(`billing-cross4-${name}-${randomUUID().slice(0, 8)}@api.example.test`));
      for (let n = 0; n < 4; n++) expect((await provision4(`${n}`)).status).toBe(201);
      const familiesPage = await api.call(owner4, "POST", "/api/keykeeper/plan/pay", { organization: orgId4, plan: "families" });
      expect(familiesPage.status, JSON.stringify(familiesPage.body)).toBe(200);
      expect((await provision4("seventh-blocked")).status).toBe(400);
      const customer4 = await standin.customerOf(`organization:${orgId4}`);
      await standin.hold(customer4, 3000);
      try {
        const leavingBusiness = api.call(leaving4, "POST", "/api/keykeeper/plan/pay", { organization: orgId4, plan: "business" });
        await wait(500);
        expect((await demote(owner4, orgId4, leaving4Id)).status).toBe(200);
        expect((await leavingBusiness).status).toBe(404);
      } finally {
        await standin.hold(customer4, 0);
      }
      expect((await provision4("seventh-still-blocked")).status).toBe(400);
      expect((await planOf(api, owner4, `?organization=${orgId4}`)).familiesPending).toBe(true);
      expect(await pressPay(browser, familiesPage.body.url)).toBe(true);
    } finally {
      await browser.dispose();
    }
  });

  test("a Business trial with a Families payment under way adds nobody past six through the directory import or the install command", async ({
    playwright,
    request,
  }) => {
    test.setTimeout(150_000);
    const api = new Api(request);
    const browser = await playwright.request.newContext({ ignoreHTTPSErrors: true });
    const members = async (owner: Account, orgId: string) =>
      ((await api.call(owner, "GET", `/api/organizations/${orgId}/users`)).body.data as unknown[]).length;
    try {
      // The directory's import, with the organization's API key.
      const owner = await api.account("billing-import-hold-owner");
      const orgId = await api.organization(owner, "Billing Import Hold");
      for (let n = 0; n < 5; n++) await api.addMember(owner, orgId, await api.account(`billing-import-hold-${n}`), "user");
      const key = await api.call(owner, "POST", `/api/organizations/${orgId}/api-key`, { masterPasswordHash: owner.password });
      expect(key.status, JSON.stringify(key.body)).toBe(200);
      const signedIn = await request.post("/identity/connect/token", {
        form: {
          grant_type: "client_credentials",
          scope: "api.organization",
          client_id: `organization.${orgId}`,
          client_secret: key.body.apiKey,
          deviceType: "10",
          deviceIdentifier: randomUUID(),
          deviceName: "api-test",
        },
      });
      expect(signedIn.status(), await signedIn.text()).toBe(200);
      const directory = (await signedIn.json()).access_token as string;
      const page = await api.call(owner, "POST", "/api/keykeeper/plan/pay", { organization: orgId, plan: "families" });
      expect(page.status, JSON.stringify(page.body)).toBe(200);
      expect((await planOf(api, owner, `?organization=${orgId}`)).familiesPending).toBe(true);
      const imported = await result(
        await request.post("/api/public/organization/import", {
          headers: { Authorization: `Bearer ${directory}` },
          data: {
            groups: [],
            members: [
              { email: `billing-dir-7-${randomUUID().slice(0, 8)}@api.example.test`, externalId: randomUUID(), deleted: false },
              { email: `billing-dir-8-${randomUUID().slice(0, 8)}@api.example.test`, externalId: randomUUID(), deleted: false },
            ],
            overwriteExisting: false,
          },
        }),
      );
      expect(imported.status, JSON.stringify(imported.body)).toBe(400);
      expect(await members(owner, orgId)).toBe(6);

      // The install command.
      const owner2 = await api.account("billing-enroll-hold-owner");
      const orgId2 = await api.organization(owner2, "Billing Enroll Hold");
      for (let n = 0; n < 5; n++) await api.addMember(owner2, orgId2, await api.account(`billing-enroll-hold-${n}`), "user");
      const command = await api.call(owner2, "POST", `/api/keykeeper/organizations/${orgId2}/enrollment`);
      expect(command.status, JSON.stringify(command.body)).toBe(200);
      expect(command.body.token).toBeTruthy();
      const page2 = await api.call(owner2, "POST", "/api/keykeeper/plan/pay", { organization: orgId2, plan: "families" });
      expect(page2.status, JSON.stringify(page2.body)).toBe(200);
      const seventh = await api.account("billing-enroll-seventh");
      const joined = await api.call(seventh, "POST", "/api/keykeeper/enrollment/join", { token: command.body.token });
      expect(joined.status, JSON.stringify(joined.body)).toBe(400);
      expect(joined.body.message).toBe(familiesPending(6));
      expect(await members(owner2, orgId2)).toBe(6);
      expect(await pressPay(browser, page2.body.url)).toBe(true);
      await expect.poll(async () => (await planOf(api, owner2, `?organization=${orgId2}`)).plan).toBe("families");
      expect(await members(owner2, orgId2)).toBe(6);
    } finally {
      await browser.dispose();
    }
  });

  test("a completed Families page whose first payment is still under way past three days keeps its hold until the provider says how it went", async ({
    playwright,
    request,
  }) => {
    test.setTimeout(90_000);
    const api = new Api(request);
    const browser = await playwright.request.newContext({ ignoreHTTPSErrors: true });
    const db = await database(server!);
    try {
      const six = await sixOnBusinessTrial(api, request, "under-way-past-three-days");
      const page = await six.pay("families");
      expect(page.status, JSON.stringify(page.body)).toBe(200);
      await standin.quiet(true);
      try {
        expect(await pressPay(browser, page.body.url)).toBe(true);
      } finally {
        await standin.quiet(false);
      }
      const customer = await standin.customerOf(`organization:${six.orgId}`);
      const [{ subscription }] = await standin.payments(customer);
      // Its first payment still clearing (a bank debit, say), four days after
      // the page opened: the provider names it as still under way.
      await standin.setStanding(customer, { plan: null, collectible: true, underWay: [subscription] });
      const looks = await standin.looksAt(customer);
      db.write(
        `UPDATE billing_checkouts SET created_at = strftime('%Y-%m-%d %H:%M:%f', created_at, '-4 days'), looked_at = NULL WHERE customer = ?`,
        customer,
      );
      await expect.poll(() => standin.looksAt(customer), { timeout: 20_000 }).toBeGreaterThan(looks);
      await wait(1500);
      expect((await six.plan()).familiesPending).toBe(true);
      await six.seventh(false);
      // It clears: Families, held to six until then.
      await standin.setStanding(customer, { ...paidThrough("families", fromNow(365 * DAY)), subscription });
      await standin.send(billingServerPort, { customer });
      await expect.poll(async () => (await six.plan()).plan).toBe("families");
      await expect.poll(async () => (await six.plan()).familiesPending).toBe(false);
    } finally {
      await browser.dispose();
    }
  });

  test("deleting a family closes the page it left open, and a payment made there anyway is canceled", async ({
    playwright,
    request,
  }) => {
    test.setTimeout(60_000);
    const api = new Api(request);
    const browser = await playwright.request.newContext({ ignoreHTTPSErrors: true });
    const deleteOrg = (owner: Account, orgId: string) =>
      api.call(owner, "DELETE", `/api/organizations/${orgId}`, { masterPasswordHash: owner.password });
    try {
      // Deleted with the page open: nothing can be paid there after.
      const owner = await api.account("billing-delete-open");
      const orgId = await api.organization(owner, "Billing Delete Open");
      const page = await api.call(owner, "POST", "/api/keykeeper/plan/pay", { organization: orgId, plan: "families" });
      const customer = await standin.customerOf(`organization:${orgId}`);
      expect((await deleteOrg(owner, orgId)).status).toBe(200);
      expect(await pressPay(browser, page.body.url)).toBe(false);
      expect((await standin.customers()).find((c) => c.id === customer)).toMatchObject({ standing: null });

      // Deleted while the provider can't be reached, and paid there after:
      // the server cancels it as soon as it hears.
      const late = await api.account("billing-delete-late");
      const lateOrg = await api.organization(late, "Billing Delete Late");
      const latePage = await api.call(late, "POST", "/api/keykeeper/plan/pay", { organization: lateOrg, plan: "families" });
      const lateCustomer = await standin.customerOf(`organization:${lateOrg}`);
      await standin.refuse(true);
      try {
        expect((await deleteOrg(late, lateOrg)).status).toBe(200);
      } finally {
        await standin.refuse(false);
      }
      expect(await pressPay(browser, latePage.body.url)).toBe(true);
      await expect
        .poll(async () => (await standin.customers()).find((c) => c.id === lateCustomer)?.standing?.standing)
        .toBe("none");

      // Deleted with a page whose answer never came (made at the provider, its
      // reply lost), and paid there after: the note to cancel stays until that
      // page couldn't be paid any more, so the payment is canceled.
      const lost = await api.account("billing-delete-unanswered");
      const lostOrg = await api.organization(lost, "Billing Delete Unanswered");
      const payLost = () => api.call(lost, "POST", "/api/keykeeper/plan/pay", { organization: lostOrg, plan: "families" });
      const firstLost = await payLost();
      expect(firstLost.status, JSON.stringify(firstLost.body)).toBe(200);
      const lostCustomer = await standin.customerOf(`organization:${lostOrg}`);
      await standin.quiet(true);
      try {
        expect(await pressPay(browser, firstLost.body.url)).toBe(true);
      } finally {
        await standin.quiet(false);
      }
      await standin.refund(lostCustomer);
      await standin.losePages(1);
      expect((await payLost()).status).toBe(400);
      const unanswered = `${pagesBase}/checkout/${(await standin.pagesFor(`organization:${lostOrg}`)).at(-1)!.id}`;
      expect(unanswered).not.toBe(firstLost.body.url);
      expect((await deleteOrg(lost, lostOrg)).status).toBe(200);
      await wait(2500);
      expect(await pressPay(browser, unanswered)).toBe(true);
      await expect
        .poll(async () => (await standin.customers()).find((c) => c.id === lostCustomer)?.standing?.standing)
        .toBe("none");
    } finally {
      await browser.dispose();
    }
  });

  test("a first payment whose webhook never came is found by the billing job", async ({ playwright, request }) => {
    test.setTimeout(60_000);
    const api = new Api(request);
    const browser = await playwright.request.newContext({ ignoreHTTPSErrors: true });
    try {
      const owner = await api.account("billing-lost-webhook");
      const orgId = await api.organization(owner, "Billing Lost Webhook");
      const page = await api.call(owner, "POST", "/api/keykeeper/plan/pay", { organization: orgId, plan: "families" });
      await standin.quiet(true);
      try {
        expect(await pressPay(browser, page.body.url)).toBe(true);
      } finally {
        await standin.quiet(false);
      }
      const plan = async () => (await planOf(api, owner, `?organization=${orgId}`)).plan;
      expect(await plan()).toBe("business");
      // The page is ten minutes old: the job asks, and the family is paid for.
      const customer = await standin.customerOf(`organization:${orgId}`);
      const db = await database(server!);
      const aged = db.write(
        `UPDATE billing_checkouts SET created_at = strftime('%Y-%m-%d %H:%M:%f', created_at, '-11 minutes') WHERE customer = ?`,
        customer,
      );
      expect(aged).toBe(1);
      await expect.poll(plan, { timeout: 20_000 }).toBe("families");
      expect(db.count("SELECT COUNT(*) FROM billing_checkouts WHERE customer = ?", customer)).toBe(0);
    } finally {
      await browser.dispose();
    }
  });

  test("a payment made while another owner asks for a page: the other gets the page to manage it, and nothing is paid twice", async ({
    playwright,
    request,
  }) => {
    test.setTimeout(60_000);
    const api = new Api(request);
    const browser = await playwright.request.newContext({ ignoreHTTPSErrors: true });
    try {
      const owner = await api.account("billing-race-owner");
      const second = await api.account("billing-race-second");
      const orgId = await api.organization(owner, "Billing Race");
      await api.addMember(owner, orgId, second, "owner");
      const pay = (who: Account) => api.call(who, "POST", "/api/keykeeper/plan/pay", { organization: orgId, plan: "families" });
      const first = await pay(owner);
      expect(first.body.url).toMatch(new RegExp(`^${pagesBase}/checkout/`));
      const customer = await standin.customerOf(`organization:${orgId}`);
      const before = await standin.allCalls();
      // The second owner's request reads the provider first, and its answer
      // (nothing paid) is held; the first owner pays meanwhile.
      await standin.hold(customer, 3000);
      let asked: Result;
      try {
        const looks = await standin.looksAt(customer);
        const asking = pay(second);
        await expect.poll(() => standin.looksAt(customer)).toBeGreaterThan(looks);
        expect(await pressPay(browser, first.body.url)).toBe(true);
        asked = await asking;
      } finally {
        await standin.hold(customer, 0);
      }
      expect(asked.status, JSON.stringify(asked.body)).toBe(200);
      expect(asked.body.url).toBe(`${pagesBase}/portal/${customer}?back=${encodeURIComponent(`https://127.0.0.1:${billingServerPort}/#/organizations/${orgId}/plan`)}`);
      // No second page was asked for, one payment was taken, and it's Families.
      expect(await standin.payCalls(before)).toBe(0);
      expect(await standin.pagesFor(`organization:${orgId}`)).toHaveLength(1);
      expect(await standin.payments(customer)).toHaveLength(1);
      await expect.poll(async () => (await planOf(api, owner, `?organization=${orgId}`)).state).toBe("active");
      expect((await planOf(api, owner, `?organization=${orgId}`)).plan).toBe("families");
    } finally {
      await browser.dispose();
    }
  });

  test("a page paid and refunded before the server ever heard: asking again gets a new page that works", async ({ playwright, request }) => {
    test.setTimeout(60_000);
    const api = new Api(request);
    const browser = await playwright.request.newContext({ ignoreHTTPSErrors: true });
    try {
      const owner = await api.account("billing-refunded-first");
      const orgId = await api.organization(owner, "Billing Refunded First");
      const pay = () => api.call(owner, "POST", "/api/keykeeper/plan/pay", { organization: orgId, plan: "families" });
      const first = await pay();
      expect(first.status, JSON.stringify(first.body)).toBe(200);
      await standin.quiet(true);
      try {
        expect(await pressPay(browser, first.body.url)).toBe(true);
      } finally {
        await standin.quiet(false);
      }
      const customer = await standin.customerOf(`organization:${orgId}`);
      const refunded = await standinHttp.post(`${standinBase}/control/refund`, { data: { customer } });
      expect(refunded.status()).toBe(200);
      const again = await pay();
      expect(again.status, JSON.stringify(again.body)).toBe(200);
      expect(again.body.url).toMatch(new RegExp(`^${pagesBase}/checkout/`));
      expect(again.body.url).not.toBe(first.body.url);
      expect(await pressPay(browser, again.body.url)).toBe(true);
      await expect.poll(async () => (await planOf(api, owner, `?organization=${orgId}`)).state).toBe("active");
      expect(await standin.payments(customer)).toHaveLength(2);
    } finally {
      await browser.dispose();
    }
  });

  test("the billing job asks while a first payment lands, and while the provider is down for days: paid for once, held to six until it shows, then Families", async ({
    playwright,
    request,
  }) => {
    test.setTimeout(180_000);
    const api = new Api(request);
    const browser = await playwright.request.newContext({ ignoreHTTPSErrors: true });
    const db = await database(server!);
    try {
      for (const outage of [false, true]) {
        const label = outage ? "down" : "slow";
        const owner = await api.account(`billing-job-race-${label}`);
        const orgId = await api.organization(owner, `Billing Job Race ${label}`);
        const made = await api.call(owner, "POST", `/api/keykeeper/organizations/${orgId}/provisioning/token`, {
          masterPasswordHash: owner.password,
        });
        expect(made.status, JSON.stringify(made.body)).toBe(200);
        const provision = (name: string) =>
          scim(request, made.body.newToken, "POST", `/scim/v2/${orgId}/Users`, scimUser(`billing-job-${label}-${name}-${randomUUID().slice(0, 8)}@api.example.test`));
        for (let n = 0; n < 5; n++) expect((await provision(`${n}`)).status).toBe(201);
        const plan = async () => planOf(api, owner, `?organization=${orgId}`);
        const page = await api.call(owner, "POST", "/api/keykeeper/plan/pay", { organization: orgId, plan: "families" });
        expect(page.status, JSON.stringify(page.body)).toBe(200);
        const customer = await standin.customerOf(`organization:${orgId}`);
        const before = await standin.allCalls();
        const seventhRefused = async () => {
          const seventh = await provision("seventh");
          expect(seventh.status, JSON.stringify(seventh.body)).toBe(400);
        };
        await standin.quiet(true);
        try {
          if (!outage) {
            // The job's read is held with nothing paid in it, and the payment
            // lands meanwhile, its webhook lost.
            await standin.hold(customer, 3000);
            const looks = await standin.looksAt(customer);
            db.write(
              `UPDATE billing_checkouts SET created_at = strftime('%Y-%m-%d %H:%M:%f', created_at, '-11 minutes') WHERE customer = ?`,
              customer,
            );
            await expect.poll(() => standin.looksAt(customer), { timeout: 20_000 }).toBeGreaterThan(looks);
            expect(await pressPay(browser, page.body.url)).toBe(true);
            await seventhRefused();
          } else {
            // Paid while the provider can't be asked, and still so three days
            // and more after: the page, its hold, and the trial stay.
            await standin.refuse(true);
            expect(await pressPay(browser, page.body.url)).toBe(true);
            const aged = db.write(
              `UPDATE billing_checkouts SET created_at = strftime('%Y-%m-%d %H:%M:%f', created_at, '-4 days'), expires_at = strftime('%Y-%m-%d %H:%M:%f', expires_at, '-4 days') WHERE customer = ?`,
              customer,
            );
            expect(aged).toBe(1);
            expect(
              db.write(`UPDATE families_reservations SET reserved_at = strftime('%Y-%m-%d %H:%M:%f', reserved_at, '-4 days') WHERE org_uuid = ?`, orgId),
            ).toBe(1);
            await wait(3000);
            expect(await plan()).toMatchObject({ plan: "business", familiesPending: true });
            await seventhRefused();
            expect(db.count("SELECT COUNT(*) FROM billing_checkouts WHERE customer = ?", customer)).toBe(1);
            expect(db.count("SELECT COUNT(*) FROM families_reservations WHERE org_uuid = ?", orgId)).toBe(1);
            // The provider answers again, and the job asks within the hour.
            await standin.refuse(false);
            db.write(`UPDATE billing_checkouts SET looked_at = NULL WHERE customer = ?`, customer);
          }
          await expect.poll(async () => (await plan()).plan, { timeout: 30_000 }).toBe("families");
        } finally {
          await standin.hold(customer, 0);
          await standin.refuse(false);
          await standin.quiet(false);
        }
        // The page is settled with the payment matched to it, and its hold ends.
        await expect.poll(async () => (await plan()).familiesPending).toBe(false);
        expect(await plan()).toMatchObject({ plan: "families", state: "active", familiesPending: false });
        expect(await standin.payCalls(before)).toBe(0);
        expect(await standin.payments(customer)).toHaveLength(1);
        expect(db.count("SELECT COUNT(*) FROM billing_checkouts WHERE customer = ?", customer)).toBe(0);
        expect(db.count("SELECT COUNT(*) FROM families_reservations WHERE org_uuid = ?", orgId)).toBe(0);
        await seventhRefused();
      }
    } finally {
      await browser.dispose();
    }
  });

  test("a page for Families turned down, lost, or replaced by Business holds no places once nothing can be paid on it", async ({
    request,
  }) => {
    test.setTimeout(180_000);
    const api = new Api(request);
    const db = await database(server!);
    /** A Business trial of six, five from the directory. */
    const ageHolds = (orgId: string) =>
      db.write(`UPDATE families_reservations SET reserved_at = strftime('%Y-%m-%d %H:%M:%f', reserved_at, '-4 days') WHERE org_uuid = ?`, orgId);

    // Turned down by the provider, which made nothing: nothing is held, it
    // stays a Business trial with its features, and a seventh gets in.
    const refused = await sixOnBusinessTrial(api, request, "refused");
    await standin.refusePages(1);
    expect(await refused.pay("families")).toEqual({ status: 400, body: expect.objectContaining({ message: PAGE_REFUSED }) });
    expect(await refused.plan()).toMatchObject({ plan: "business", state: "trial", familiesPending: false });
    await refused.seventh(true);
    // Asked again, a page.
    expect((await refused.pay("families")).body.url).toMatch(new RegExp(`^${pagesBase}/checkout/`));

    // Its answer lost on the way back: the page may be out there, so six
    // are held, and asking again gets that same page. Once the provider says
    // it expired unpaid, the hold ends at once.
    const lost = await sixOnBusinessTrial(api, request, "lost");
    await standin.losePages(1);
    expect(await lost.pay("families")).toEqual({ status: 400, body: expect.objectContaining({ message: UNREACHABLE }) });
    expect((await lost.plan()).familiesPending).toBe(true);
    await lost.seventh(false);
    const again = await lost.pay("families");
    expect(again.status, JSON.stringify(again.body)).toBe(200);
    const pages = await standin.pagesFor(`organization:${lost.orgId}`);
    expect(pages).toHaveLength(1);
    expect(again.body.url).toBe(`${pagesBase}/checkout/${pages[0].id}`);
    ageHolds(lost.orgId);
    await standin.expire(pages[0].id);
    const lostCustomer = await standin.customerOf(`organization:${lost.orgId}`);
    db.write(
      `UPDATE billing_checkouts SET created_at = strftime('%Y-%m-%d %H:%M:%f', created_at, '-11 minutes') WHERE customer = ?`,
      lostCustomer,
    );
    await expect.poll(async () => (await lost.plan()).familiesPending, { timeout: 20_000 }).toBe(false);
    await lost.seventh(true);
    expect(await lost.plan()).toMatchObject({ plan: "business", state: "trial" });

    // Lost, and never asked for again: nobody has that page, so once its key
    // is no longer honored (a day on), the hold ends.
    const forgotten = await sixOnBusinessTrial(api, request, "forgotten");
    await standin.losePages(1);
    expect((await forgotten.pay("families")).status).toBe(400);
    await forgotten.seventh(false);
    db.write(
      `UPDATE billing_first_pages SET created_at = strftime('%Y-%m-%d %H:%M:%f', created_at, '-1 day') WHERE whose = ?`,
      `organization:${forgotten.orgId}`,
    );
    await expect.poll(async () => (await forgotten.plan()).familiesPending, { timeout: 20_000 }).toBe(false);
    await forgotten.seventh(true);

    // A page for Families past its date here, replaced by one for Business:
    // the old one is closed at the provider, and its hold ends with it, now
    // and three days on.
    const replaced = await sixOnBusinessTrial(api, request, "replaced");
    const families = await replaced.pay("families");
    expect(families.status, JSON.stringify(families.body)).toBe(200);
    const replacedCustomer = await standin.customerOf(`organization:${replaced.orgId}`);
    db.write(
      `UPDATE billing_checkouts SET expires_at = strftime('%Y-%m-%d %H:%M:%f', expires_at, '-2 days') WHERE customer = ?`,
      replacedCustomer,
    );
    await replaced.seventh(false);
    const business = await replaced.pay("business");
    expect(business.status, JSON.stringify(business.body)).toBe(200);
    expect(business.body.url).not.toBe(families.body.url);
    const byPage = await standin.pagesFor(`organization:${replaced.orgId}`);
    expect(byPage.find((p) => families.body.url.endsWith(p.id))?.expired).toBe(true);
    expect((await replaced.plan()).familiesPending).toBe(false);
    await replaced.seventh(true);
    ageHolds(replaced.orgId);
    await wait(2500);
    expect(await replaced.plan()).toMatchObject({ plan: "business", state: "trial", familiesPending: false });
    await replaced.seventh(true);
  });

  test("a page that can never become a purchase stops blocking Pay: a card put on file and removed, or a first payment that failed for good; anything less stays", async ({
    playwright,
    request,
  }) => {
    test.setTimeout(240_000);
    const api = new Api(request);
    const browser = await playwright.request.newContext({ ignoreHTTPSErrors: true });
    const db = await database(server!);
    /**
     * The billing job asks about the customer's page, as it does once it's ten
     * minutes old, and again an hour after while the page is still there (a
     * page done with isn't asked about again: the job runs once more).
     */
    const jobLooks = async (customer: string) => {
      for (let run = 0; run < 2; run++) {
        const looks = await standin.looksAt(customer);
        const due = db.write(
          `UPDATE billing_checkouts SET created_at = strftime('%Y-%m-%d %H:%M:%f', created_at, '-11 minutes'), looked_at = NULL WHERE customer = ?`,
          customer,
        );
        if (due === 0) {
          await wait(2500);
          continue;
        }
        await expect.poll(() => standin.looksAt(customer), { timeout: 20_000 }).toBeGreaterThan(looks);
        await wait(1500);
      }
    };
    /** An owner whose page for `plan` was paid with its webhook lost, and the provider's customer. */
    const paidQuietly = async (label: string, plan: string) => {
      const owner = await api.account(`billing-never-${label}`);
      const orgId = await api.organization(owner, `Billing Never ${label}`);
      const pay = (which: string) => api.call(owner, "POST", "/api/keykeeper/plan/pay", { organization: orgId, plan: which });
      const page = await pay(plan);
      expect(page.status, JSON.stringify(page.body)).toBe(200);
      await standin.quiet(true);
      try {
        expect(await pressPay(browser, page.body.url)).toBe(true);
      } finally {
        await standin.quiet(false);
      }
      const customer = await standin.customerOf(`organization:${orgId}`);
      const [{ subscription }] = await standin.payments(customer);
      const plan_ = async () => planOf(api, owner, `?organization=${orgId}`);
      return { owner, orgId, pay, customer, subscription, plan: plan_, page: page.body.url as string };
    };
    const pages = (customer: string) => db.count("SELECT COUNT(*) FROM billing_checkouts WHERE customer = ?", customer);
    try {
      // A card put on file for Business, its webhook lost, and the card gone
      // before anyone looked: done with, and Pay for Families gets a page.
      const card = await paidQuietly("card", "business");
      await standin.setStanding(card.customer, null);
      await jobLooks(card.customer);
      expect(pages(card.customer)).toBe(0);
      const families = await card.pay("families");
      expect(families.body.url).toMatch(new RegExp(`^${pagesBase}/checkout/`));
      expect(await pressPay(browser, families.body.url)).toBe(true);
      await expect.poll(async () => (await card.plan()).plan).toBe("families");

      // A payment for Families that's over for good (a first payment that
      // failed, or one canceled however it was paid): done with, its hold
      // ends, and a new page works.
      const failed = await paidQuietly("failed", "families");
      await standin.setStanding(failed.customer, {
        ...over("families"),
        subscription: failed.subscription,
        overForGood: [failed.subscription],
      });
      await jobLooks(failed.customer);
      expect(pages(failed.customer)).toBe(0);
      expect((await failed.plan()).familiesPending).toBe(false);
      const again = await failed.pay("families");
      expect(again.body.url).toMatch(new RegExp(`^${pagesBase}/checkout/`));
      expect(again.body.url).not.toBe(failed.page);
      expect(await pressPay(browser, again.body.url)).toBe(true);
      await expect.poll(async () => (await failed.plan()).state).toBe("active");

      // Paid for Families and canceled, with a Business card put on file
      // since: the page is done with and its hold ends, so the Business
      // organization isn't held to six; Pay manages the card.
      const superseded = await paidQuietly("superseded", "families");
      await standin.setStanding(superseded.customer, {
        ...paidThrough("business", fromNow(0)),
        standing: "open",
        until: undefined,
        overForGood: [superseded.subscription],
      });
      await jobLooks(superseded.customer);
      expect(pages(superseded.customer)).toBe(0);
      expect(await superseded.plan()).toMatchObject({ plan: "business", state: "active", familiesPending: false });
      expect((await superseded.pay("families")).body.url).toMatch(/\/portal\//);

      // Nothing said of it three days on, with the provider answering: settled
      // on what it says (nothing can charge them), and a new page works.
      const silent = await paidQuietly("silent", "families");
      await standin.setStanding(silent.customer, null);
      db.write(
        `UPDATE billing_checkouts SET created_at = strftime('%Y-%m-%d %H:%M:%f', created_at, '-4 days') WHERE customer = ?`,
        silent.customer,
      );
      await jobLooks(silent.customer);
      expect(pages(silent.customer)).toBe(0);
      expect((await silent.plan()).familiesPending).toBe(false);
      expect((await silent.pay("families")).body.url).toMatch(new RegExp(`^${pagesBase}/checkout/`));

      // Nothing said of it yet, another subscription that failed, or a first
      // payment still under way: the page and its hold stay.
      for (const [label, standing] of [
        ["absent", null],
        ["another", (sub: string) => ({ ...over("families"), subscription: sub, overForGood: ["sub_other"] })],
        ["under way", () => ({ plan: null, collectible: true })],
      ] as const) {
        const pending = await paidQuietly(label.replace(" ", "-"), "families");
        await standin.setStanding(pending.customer, typeof standing === "function" ? standing(pending.subscription) : standing);
        await jobLooks(pending.customer);
        expect(pages(pending.customer), label).toBe(1);
        expect((await pending.plan()).familiesPending, label).toBe(true);
        const asked = await pending.pay("families");
        if (label === "under way") {
          expect(asked.body.url, label).toMatch(/\/portal\//);
        } else {
          expect(asked, label).toEqual({ status: 400, body: expect.objectContaining({ message: PAYMENT_UNDER_WAY }) });
        }
      }
    } finally {
      await browser.dispose();
    }
  });

  test("a refund between two reads ends the plan at once and Pay gets a working page, for Pay and the job; a failed or different second read keeps the page", async ({
    playwright,
    request,
  }) => {
    test.setTimeout(180_000);
    const api = new Api(request);
    const browser = await playwright.request.newContext({ ignoreHTTPSErrors: true });
    const db = await database(server!);
    const paidQuietly = async (label: string) => {
      const owner = await api.account(`billing-between-${label}`);
      const orgId = await api.organization(owner, `Billing Between ${label}`);
      const pay = () => api.call(owner, "POST", "/api/keykeeper/plan/pay", { organization: orgId, plan: "families" });
      const page = await pay();
      expect(page.status, JSON.stringify(page.body)).toBe(200);
      await standin.quiet(true);
      try {
        expect(await pressPay(browser, page.body.url)).toBe(true);
      } finally {
        await standin.quiet(false);
      }
      const customer = await standin.customerOf(`organization:${orgId}`);
      const plan = async () => planOf(api, owner, `?organization=${orgId}`);
      return { orgId, pay, customer, plan, page: page.body.url as string };
    };
    const pages = (customer: string) => db.count("SELECT COUNT(*) FROM billing_checkouts WHERE customer = ?", customer);
    /** The first read starts, held as it stood (in effect); `meanwhile` happens before the second. */
    const between = async (customer: string, start: () => Promise<unknown>, meanwhile: () => Promise<void>) => {
      await standin.hold(customer, 2000);
      try {
        const looks = await standin.looksAt(customer);
        const started = start();
        await expect.poll(() => standin.looksAt(customer), { timeout: 20_000 }).toBeGreaterThan(looks);
        await meanwhile();
        return await started;
      } finally {
        await standin.hold(customer, 0);
      }
    };
    try {
      // Pay: refunded between the reads. The refund's end is written, and a
      // new page is handed out.
      const paying = await paidQuietly("pay");
      const asked = (await between(paying.customer, paying.pay, () => standin.refund(paying.customer))) as Result;
      expect(asked.status, JSON.stringify(asked.body)).toBe(200);
      expect(asked.body.url).toMatch(new RegExp(`^${pagesBase}/checkout/`));
      expect(asked.body.url).not.toBe(paying.page);
      expect((await paying.plan()).state).toBe("ended");
      expect(await pressPay(browser, asked.body.url)).toBe(true);
      await expect.poll(async () => (await paying.plan()).state).toBe("active");

      // The job: the same.
      const job = await paidQuietly("job");
      await between(
        job.customer,
        async () =>
          db.write(
            `UPDATE billing_checkouts SET created_at = strftime('%Y-%m-%d %H:%M:%f', created_at, '-11 minutes') WHERE customer = ?`,
            job.customer,
          ),
        () => standin.refund(job.customer),
      );
      await expect.poll(async () => (await job.plan()).state, { timeout: 20_000 }).toBe("ended");
      await expect.poll(() => pages(job.customer), { timeout: 20_000 }).toBe(0);
      const fresh = await job.pay();
      expect(fresh.body.url).toMatch(new RegExp(`^${pagesBase}/checkout/`));

      // The second read fails, or names another subscription: the page and
      // its hold stay, and Pay sends them to manage what can still charge them.
      for (const [label, meanwhile] of [
        ["failed", (customer: string) => standin.failReads(1)],
        [
          "another",
          (customer: string) =>
            standin.setStanding(customer, paidThrough("families", fromNow(365 * DAY))),
        ],
      ] as const) {
        const kept = await paidQuietly(label);
        const got = (await between(kept.customer, kept.pay, () => meanwhile(kept.customer))) as Result;
        expect(got.body.url, label).toMatch(/\/portal\//);
        expect(pages(kept.customer), label).toBe(1);
        expect((await kept.plan()).familiesPending, label).toBe(true);
      }
    } finally {
      await standin.failReads(0);
      await browser.dispose();
    }
  });

  test("a lost answer recovered after its page expired gets a new page; a page turned down while switching plans ends its hold, and one that can't be asked keeps it", async ({
    playwright,
    request,
  }) => {
    test.setTimeout(180_000);
    const api = new Api(request);
    const browser = await playwright.request.newContext({ ignoreHTTPSErrors: true });
    const db = await database(server!);
    try {
      // A mapped customer's Families answer lost, asked for again a day and
      // more later, when that page has expired: a new page that works.
      const owner = await api.account("billing-recovered");
      const orgId = await api.organization(owner, "Billing Recovered");
      const pay = (plan: string) => api.call(owner, "POST", "/api/keykeeper/plan/pay", { organization: orgId, plan });
      const first = await pay("families");
      expect(first.status, JSON.stringify(first.body)).toBe(200);
      const whose = `organization:${orgId}`;
      await standin.expire((await standin.pagesFor(whose))[0].id);
      await standin.losePages(1);
      expect(await pay("families")).toEqual({ status: 400, body: expect.objectContaining({ message: UNREACHABLE }) });
      const lostPage = (await standin.pagesFor(whose)).at(-1)!;
      expect(first.body.url).not.toBe(`${pagesBase}/checkout/${lostPage.id}`);
      const customer = await standin.customerOf(whose);
      db.write(
        `UPDATE billing_checkouts SET created_at = strftime('%Y-%m-%d %H:%M:%f', created_at, '-25 hours'), expires_at = strftime('%Y-%m-%d %H:%M:%f', expires_at, '-25 hours') WHERE customer = ?`,
        customer,
      );
      await standin.expire(lostPage.id);
      const recovered = await pay("families");
      expect(recovered.status, JSON.stringify(recovered.body)).toBe(200);
      expect(recovered.body.url).not.toBe(`${pagesBase}/checkout/${lostPage.id}`);
      expect(await pressPay(browser, recovered.body.url)).toBe(true);

      // Six on a Business trial: a page for Families that never reached the
      // provider, then Business asked for. Asked again with its key to close
      // it, the provider turns it down: it made nothing, its hold ends, and a
      // seventh gets in at once. One the provider can't be asked about keeps
      // its hold.
      for (const turnedDown of [true, false]) {
        const six = await sixOnBusinessTrial(api, request, turnedDown ? "switch-refused" : "switch-unreachable");
        const page = await six.pay("families");
        expect(page.status, JSON.stringify(page.body)).toBe(200);
        const theirs = `organization:${six.orgId}`;
        await standin.expire((await standin.pagesFor(theirs))[0].id);
        await standin.failPages(1);
        expect(await six.pay("families")).toEqual({ status: 400, body: expect.objectContaining({ message: UNREACHABLE }) });
        await six.seventh(false);
        if (turnedDown) {
          await standin.refusePages(1);
          const business = await six.pay("business");
          expect(business.status, JSON.stringify(business.body)).toBe(200);
          expect((await six.plan()).familiesPending).toBe(false);
          await six.seventh(true);
        } else {
          await standin.failPages(1);
          expect(await six.pay("business")).toEqual({ status: 400, body: expect.objectContaining({ message: UNREACHABLE }) });
          expect((await six.plan()).familiesPending).toBe(true);
          await six.seventh(false);
        }
      }
    } finally {
      await browser.dispose();
    }
  });

  test("the provider's pages: paying and canceling there come back to the Plan page, and the plan follows", async ({
    playwright,
    request,
  }) => {
    test.setTimeout(120_000);
    const api = new Api(request);
    const browser = await playwright.request.newContext({ ignoreHTTPSErrors: true });
    try {
      /** Opens a page the server handed out, and presses its one button. */
      const press = async (url: string, button: "pay" | "cancel") => {
        const opened = await browser.get(url);
        expect(opened.status(), url).toBe(200);
        const html = await opened.text();
        const action = html.match(/<form method="post" action="([^"]+)">/)![1].replaceAll("&amp;", "&");
        const pressed = await browser.post(new URL(action, url).toString(), { maxRedirects: 0 });
        expect(pressed.status(), button).toBe(303);
        return { html, location: pressed.headers().location };
      };
      const vault = `https://127.0.0.1:${billingServerPort}/#`;

      // A person's Premium.
      const person = await api.account("billing-pages");
      const paid = await api.call(person, "POST", "/api/keykeeper/plan/pay", { plan: "premium" });
      const pay = await press(paid.body.url, "pay");
      expect(pay.html).toContain(`href="${vault}/settings/plan"`);
      expect(pay.location).toBe(`${vault}/settings/plan`);
      await expect.poll(async () => (await planOf(api, person)).state).toBe("active");
      expect(await planOf(api, person)).toMatchObject({ plan: "premium", renews: true });
      const managed = await api.call(person, "POST", "/api/keykeeper/plan/manage", {});
      expect((await press(managed.body.url, "cancel")).location).toBe(`${vault}/settings/plan`);
      await expect.poll(async () => (await planOf(api, person)).renews).toBe(false);
      expect((await planOf(api, person)).state).toBe("active");

      // An organization's Business, for its owner.
      const owner = await api.account("billing-pages-owner");
      const orgId = await api.organization(owner, "Billing Pages Org");
      const orgPaid = await api.call(owner, "POST", "/api/keykeeper/plan/pay", { organization: orgId, plan: "business" });
      expect(orgPaid.status, JSON.stringify(orgPaid.body)).toBe(200);
      expect((await press(orgPaid.body.url, "pay")).location).toBe(`${vault}/organizations/${orgId}/plan`);
      await expect.poll(async () => (await planOf(api, owner, `?organization=${orgId}`)).state).toBe("active");

      // An MSP's pool, for its admins: a card on file.
      const mspAdmin = await api.account("billing-pages-msp");
      const mspId = await api.msp(mspAdmin, "Billing Pages MSP");
      const poolPaid = await api.call(mspAdmin, "POST", "/api/keykeeper/plan/pay", { msp: mspId, plan: "msp" });
      expect(poolPaid.status, JSON.stringify(poolPaid.body)).toBe(200);
      expect((await press(poolPaid.body.url, "pay")).location).toBe(`${vault}/msp`);
      await expect.poll(async () => (await planOf(api, mspAdmin, `?msp=${mspId}`)).state).toBe("active");
      expect(await planOf(api, mspAdmin, `?msp=${mspId}`)).toMatchObject({ plan: "msp", until: null, canPay: true });
    } finally {
      await browser.dispose();
    }
  });

  test("a wrong secret, a changed byte, an old or early timestamp, another scheme, or no signature: an empty 400, and nothing kept or looked at", async ({
    request,
  }) => {
    const api = new Api(request);
    const { person, customer } = await payingPerson(api, standin, "billing-refused");
    await standin.setStanding(customer, paidThrough("premium", fromNow(365 * DAY)));
    const db = await database(server!);
    const kept = db.count("SELECT COUNT(*) FROM billing_events");
    const now = Math.floor(Date.now() / 1000);

    const body = event(customer);
    const changed = body.replace(customer, `${customer.slice(0, -1)}${customer.endsWith("0") ? "1" : "0"}`);
    expect(changed.length).toBe(body.length);
    const marker = `refused-body-${randomUUID()}`;
    const withMarker = event(customer, { note: marker });
    const refusals: [string, string, string | null][] = [
      ["a secret not in use", body, signatureHeader([NOT_OURS], body)],
      ["the API key as the secret", body, signatureHeader([API_KEY], body)],
      ["a body changed by one byte", changed, signatureHeader([SECRET], body)],
      ["a timestamp six minutes old", body, signatureHeader([SECRET], body, now - 360)],
      ["a timestamp six minutes ahead", body, signatureHeader([SECRET], body, now + 360)],
      ["another scheme", body, signatureHeader([SECRET], body).replace("v1=", "v0=")],
      ["no signature", body, null],
      ["an empty signature header", body, ""],
      ["a signature over nothing", body, signatureHeader([SECRET], "")],
      ["a body to remember", withMarker, signatureHeader([NOT_OURS], withMarker)],
    ];
    for (const [what, sentBody, header] of refusals) {
      const answer = await webhook(request, billingServerPort, sentBody, header);
      // A 400 that says nothing about why.
      expect(answer, what).toEqual({ status: 400, body: null });
    }
    expect(db.count("SELECT COUNT(*) FROM billing_events")).toBe(kept);
    expect(await standin.looksAt(customer)).toBe(0);
    expect(await planOf(api, person)).toMatchObject({ plan: "free" });

    // The route is only the provider's that's set: any other is a path the server doesn't have.
    const nowhere = await api.call(person, "POST", `/api/keykeeper/no-such-route-${randomUUID()}`);
    for (const provider of ["stripe", "Standin", "standin2"]) {
      const answer = await webhook(request, billingServerPort, body, signatureHeader([SECRET], body), provider);
      expect(answer, provider).toEqual(nowhere);
    }

    // The same body, signed with the secret in use, is taken.
    const taken = await webhook(request, billingServerPort, body, signatureHeader([SECRET], body));
    expect(taken).toEqual({ status: 200, body: null });
    await expect.poll(async () => (await planOf(api, person)).plan).toBe("premium");
    expect(db.count("SELECT COUNT(*) FROM billing_events")).toBe(kept + 1);
    // The refused body was never written to the log.
    expect(fs.readFileSync(server!.log, "utf8")).not.toContain(marker);
  });

  test("the same event twice is answered and dropped, and the other mode is dropped", async ({ request }) => {
    const api = new Api(request);
    const { person, customer } = await payingPerson(api, standin, "billing-twice");
    const db = await database(server!);
    await standin.setStanding(customer, paidThrough("premium", fromNow(365 * DAY)));
    const body = event(customer);
    const id = JSON.parse(body).id;
    expect(await webhook(request, billingServerPort, body, signatureHeader([SECRET], body))).toEqual({
      status: 200,
      body: null,
    });
    await expect.poll(() => standin.looksAt(customer)).toBe(1);
    await expect.poll(async () => (await planOf(api, person)).renews).toBe(true);

    // Canceled at the provider. The same event again, freshly signed as a
    // provider resends one, is answered and causes no look.
    await standin.setStanding(customer, paidThrough("premium", fromNow(365 * DAY), false));
    expect(await webhook(request, billingServerPort, body, signatureHeader([SECRET], body))).toEqual({
      status: 200,
      body: null,
    });
    // A live event, on a server whose provider is in test mode, the same.
    const live = event(customer, { livemode: true });
    expect(await webhook(request, billingServerPort, live, signatureHeader([SECRET], live))).toEqual({
      status: 200,
      body: null,
    });
    expect(db.count("SELECT COUNT(*) FROM billing_events WHERE event_id = ?", id)).toBe(1);
    expect(
      db.count("SELECT COUNT(*) FROM billing_events WHERE event_id = ? AND pending_customer IS NULL", JSON.parse(live).id),
    ).toBe(1);
    expect((await planOf(api, person)).renews).toBe(true);

    // A new event does cause one, which is the only other look there was.
    expect((await standin.send(billingServerPort, { customer })).status).toBe(200);
    await expect.poll(async () => (await planOf(api, person)).renews).toBe(false);
    expect(await standin.looksAt(customer)).toBe(2);
  });

  test("webhooks that come while the provider is being asked get the look after, once between them", async ({
    request,
  }) => {
    const api = new Api(request);
    const { person, customer } = await payingPerson(api, standin, "billing-in-flight");
    await standin.setStanding(customer, paidThrough("premium", fromNow(365 * DAY)));
    // The provider is slow to answer the first webhook's look.
    await standin.hold(customer, 2_000);
    try {
      expect((await standin.send(billingServerPort, { customer })).status).toBe(200);
      await expect.poll(() => standin.looksAt(customer)).toBe(1);
      // While it's being asked, the plan is canceled there, and two webhooks say so.
      await standin.setStanding(customer, paidThrough("premium", fromNow(365 * DAY), false));
      expect((await standin.send(billingServerPort, { customer })).status).toBe(200);
      expect((await standin.send(billingServerPort, { customer })).status).toBe(200);
    } finally {
      await standin.hold(customer, 0);
    }
    // The first answer is from before the cancellation, so the webhooks
    // after it are still owed a look, and the one look after it answers both.
    await expect.poll(async () => (await planOf(api, person)).renews, { timeout: 15_000 }).toBe(false);
    await new Promise((resolve) => setTimeout(resolve, 3_000));
    expect(await standin.looksAt(customer)).toBe(2);
  });

  test("a body over 1 MiB is refused, and one of exactly 1 MiB taken", async ({ request }) => {
    const api = new Api(request);
    const { person, customer } = await payingPerson(api, standin, "billing-size");
    await standin.setStanding(customer, paidThrough("premium", fromNow(365 * DAY)));
    const base = event(customer);
    // The same event padded with spaces, which JSON allows, to a size.
    const padded = (size: number) => `${base.slice(0, -1)}${" ".repeat(size - base.length)}}`;
    const tooLarge = padded(MIB + 1);
    expect(Buffer.byteLength(tooLarge)).toBe(MIB + 1);
    expect(await webhook(request, billingServerPort, tooLarge, signatureHeader([SECRET], tooLarge))).toEqual({
      status: 400,
      body: null,
    });
    expect(await standin.looksAt(customer)).toBe(0);
    const largest = padded(MIB);
    expect(Buffer.byteLength(largest)).toBe(MIB);
    expect(await webhook(request, billingServerPort, largest, signatureHeader([SECRET], largest))).toEqual({
      status: 200,
      body: null,
    });
    await expect.poll(async () => (await planOf(api, person)).plan).toBe("premium");
  });

  test("an event about nobody the server knows, or about no customer, is answered and dropped", async ({ request }) => {
    const db = await database(server!);
    for (const customer of ["cus_nobody", null]) {
      const body = event(customer);
      expect(await webhook(request, billingServerPort, body, signatureHeader([SECRET], body))).toEqual({
        status: 200,
        body: null,
      });
      await expect
        .poll(() => db.count("SELECT COUNT(*) FROM billing_events WHERE event_id = ? AND pending_customer IS NULL", JSON.parse(body).id))
        .toBe(1);
    }
    // The provider wasn't asked about the customer it never had.
    expect(await standin.looksAt("cus_nobody")).toBe(0);
    // An id the server won't keep is refused like a bad signature.
    const odd = JSON.stringify({ id: "evt with spaces", livemode: false, customer: null });
    expect((await webhook(request, billingServerPort, odd, signatureHeader([SECRET], odd))).status).toBe(400);
    const notAnEvent = "[1,2,3]";
    expect((await webhook(request, billingServerPort, notAnEvent, signatureHeader([SECRET], notAnEvent))).status).toBe(400);
  });

  test("a webhook that never came is made up by looking again: when asked, when the plan's date passes, and once a day", async ({
    request,
  }) => {
    test.setTimeout(120_000);
    const api = new Api(request);

    // Back from the provider's page, the Plan page asks, so the plan shows
    // before any webhook: at most once a minute for each plan.
    const asked = await payingPerson(api, standin, "billing-look-asked");
    await standin.setStanding(asked.customer, paidThrough("premium", fromNow(365 * DAY)));
    const looked = await api.call(asked.person, "POST", "/api/keykeeper/plan/look", {});
    expect(looked.status).toBe(200);
    expect(looked.body).toMatchObject({ plan: "premium", state: "active", renews: true, canPay: true });
    expect(looked.body).toEqual(await planOf(api, asked.person));
    await standin.setStanding(asked.customer, paidThrough("premium", fromNow(365 * DAY), false));
    const again = await api.call(asked.person, "POST", "/api/keykeeper/plan/look", {});
    expect(again.status).toBe(200);
    expect(again.body.renews).toBe(true);
    expect(await standin.looksAt(asked.customer)).toBe(1);

    // The date it's paid through passes, and the provider renewed it
    // without a webhook: the server asks then.
    const renewed = await payingPerson(api, standin, "billing-look-renewed");
    await standin.setStanding(renewed.customer, paidThrough("premium", fromNow(8_000)));
    expect((await standin.send(billingServerPort, { customer: renewed.customer })).status).toBe(200);
    await expect.poll(async () => (await planOf(api, renewed.person)).state).toBe("active");
    const nextYear = fromNow(365 * DAY);
    await standin.setStanding(renewed.customer, paidThrough("premium", nextYear));
    await expect
      .poll(async () => moment((await planOf(api, renewed.person)).until), { timeout: 30_000 })
      .toBe(moment(nextYear));
    expect((await planOf(api, renewed.person)).state).toBe("active");

    // Once a day, every plan the provider set: canceled at the provider
    // with no webhook, seen once the last answer is a day old. One plan's
    // answer is 23 hours old and the other's 25: the run of the job that
    // looks at the second has seen the first, and leaves it.
    const [young, old] = [
      await payingPerson(api, standin, "billing-look-young"),
      await payingPerson(api, standin, "billing-look-daily"),
    ];
    for (const { person, customer } of [young, old]) {
      await standin.setStanding(customer, paidThrough("premium", fromNow(365 * DAY)));
      expect((await standin.send(billingServerPort, { customer })).status).toBe(200);
      await expect.poll(async () => (await planOf(api, person)).renews).toBe(true);
      await standin.setStanding(customer, paidThrough("premium", fromNow(365 * DAY), false));
    }
    await ageLastAnswer(server!, young.person.userId, 23);
    await ageLastAnswer(server!, old.person.userId, 25);
    await expect.poll(async () => (await planOf(api, old.person)).renews, { timeout: 30_000 }).toBe(false);
    expect(await standin.looksAt(old.customer)).toBe(2);
    expect(await standin.looksAt(young.customer)).toBe(1);
    expect((await planOf(api, young.person)).renews).toBe(true);
    // An hour on, it's a day old too.
    await ageLastAnswer(server!, young.person.userId, 2);
    await expect.poll(async () => (await planOf(api, young.person)).renews, { timeout: 30_000 }).toBe(false);
    expect(await standin.looksAt(young.customer)).toBe(2);
  });

  test("events out of order leave the plan the provider has now", async ({ request }) => {
    const api = new Api(request);
    const { person, customer } = await payingPerson(api, standin, "billing-order");
    const until = fromNow(365 * DAY);
    // Paid, then canceled: the provider's truth is canceled.
    await standin.setStanding(customer, paidThrough("premium", until, false));
    // The cancellation's event comes first, and the payment's after.
    expect((await standin.send(billingServerPort, { customer, type: "customer.subscription.updated" })).status).toBe(
      200,
    );
    await expect.poll(() => standin.looksAt(customer)).toBe(1);
    expect((await standin.send(billingServerPort, { customer, type: "customer.subscription.created" })).status).toBe(
      200,
    );
    await expect.poll(() => standin.looksAt(customer)).toBe(2);
    const plan = await planOf(api, person);
    expect(plan).toMatchObject({ plan: "premium", state: "active", renews: false });
    expect(moment(plan.until)).toBe(moment(until));

    // Over at the provider, then a late event from when it was paid: over.
    await standin.setStanding(customer, over("premium"));
    expect((await standin.send(billingServerPort, { customer, type: "customer.subscription.deleted" })).status).toBe(
      200,
    );
    await expect.poll(async () => (await planOf(api, person)).state).toBe("ended");
    expect((await standin.send(billingServerPort, { customer, type: "invoice.paid" })).status).toBe(200);
    await expect.poll(() => standin.looksAt(customer)).toBe(4);
    expect(await planOf(api, person)).toMatchObject({ plan: "premium", state: "ended" });
  });

  test("a provider that refuses every call leaves the plan as it was, the server keeps asking, and the operator is told after a day", async ({
    request,
  }) => {
    test.setTimeout(120_000);
    const api = new Api(request);
    const { person, customer } = await payingPerson(api, standin, "billing-refusing");
    const until = fromNow(365 * DAY);
    await standin.setStanding(customer, paidThrough("premium", until));
    expect((await standin.send(billingServerPort, { customer })).status).toBe(200);
    await expect.poll(async () => (await planOf(api, person)).state).toBe("active");
    const db = await database(server!);
    const before = await planOf(api, person);

    try {
      await standin.refuse(true);
      // Ended at the provider, which can't be asked: nothing ends on a guess.
      await standin.setStanding(customer, over("premium"));
      const sent = await standin.send(billingServerPort, { customer });
      expect(sent.status).toBe(200);
      await expect
        .poll(() => db.count("SELECT COUNT(*) FROM billing_events WHERE event_id = ? AND pending_customer = ?", sent.id, customer))
        .toBe(1);
      const looked = await api.call(person, "POST", "/api/keykeeper/plan/look", {});
      expect(looked.status).toBe(200);
      expect(looked.body).toEqual(before);
      // Pages can't be had either, and say so.
      for (const [route, data] of [
        ["pay", { plan: "premium" }],
        ["manage", {}],
      ] as const) {
        const page = await api.call(person, "POST", `/api/keykeeper/plan/${route}`, data);
        expect(page.status, route).toBe(400);
        expect(page.body.message).toBe(UNREACHABLE);
      }

      // A day without an answer: the job keeps asking, the operator is told,
      // and the plan still stands.
      const asked = await standin.looksAt(customer);
      await ageLastAnswer(server!, person.userId, 25);
      await expect.poll(() => standin.looksAt(customer), { timeout: 30_000 }).toBeGreaterThan(asked + 1);
      await expect
        .poll(() => fs.readFileSync(server!.log, "utf8"), { timeout: 30_000 })
        .toMatch(/\[ERROR\].*The payment provider `standin` hasn't answered about \d+ plan\(s\) for more than a day/);
      expect(await planOf(api, person)).toEqual(before);
      expect(db.count("SELECT COUNT(*) FROM billing_events WHERE pending_customer = ?", customer)).toBe(1);
    } finally {
      await standin.refuse(false);
    }

    // Answering again: the job's next look writes what the provider says, and
    // the webhook's look is no longer owed.
    await expect.poll(async () => (await planOf(api, person)).state, { timeout: 30_000 }).toBe("ended");
    await expect.poll(() => db.count("SELECT COUNT(*) FROM billing_events WHERE pending_customer = ?", customer)).toBe(0);
  });

  test("webhooks' ids are kept 35 days, and cleared by the job after", async ({ request }) => {
    const db = await database(server!);
    const kept = event(null);
    const cleared = event(null);
    for (const body of [kept, cleared]) {
      expect((await webhook(request, billingServerPort, body, signatureHeader([SECRET], body))).status).toBe(200);
    }
    const age = (body: string, days: number) =>
      db.write(
        `UPDATE billing_events SET received_at = strftime('%Y-%m-%d %H:%M:%f', received_at, ?) WHERE event_id = ?`,
        `-${days} days`,
        JSON.parse(body).id,
      );
    expect(age(kept, 34)).toBe(1);
    expect(age(cleared, 36)).toBe(1);
    await expect
      .poll(() => db.count("SELECT COUNT(*) FROM billing_events WHERE event_id = ?", JSON.parse(cleared).id), {
        timeout: 30_000,
      })
      .toBe(0);
    expect(db.count("SELECT COUNT(*) FROM billing_events WHERE event_id = ?", JSON.parse(kept).id)).toBe(1);
    // Still within its 35 days, it's still a repeat.
    expect((await webhook(request, billingServerPort, kept, signatureHeader([SECRET], kept))).status).toBe(200);
    expect(db.count("SELECT COUNT(*) FROM billing_events WHERE event_id = ?", JSON.parse(kept).id)).toBe(1);
  });

  test("paying, managing, and looking are for whoever may pay for the plan, which canPay says, and 404 for everyone else", async ({
    request,
  }) => {
    test.setTimeout(180_000);
    const api = new Api(request);
    const owner = await api.account("billing-who-owner");
    const orgId = await api.organization(owner, "Billing Who Org");
    const orgAdmin = await api.account("billing-who-org-admin");
    await api.addMember(owner, orgId, orgAdmin, "admin");
    const manager = await api.account("billing-who-manager");
    await api.addMember(owner, orgId, manager, "manager");
    const member = await api.account("billing-who-member");
    await api.addMember(owner, orgId, member, "user");
    const unconfirmed = await api.account("billing-who-unconfirmed");
    await api.addMember(owner, orgId, unconfirmed, "owner", { confirm: false });
    const mspAdmin = await api.account("billing-who-msp-admin");
    const mspId = await api.msp(mspAdmin, "Billing Who MSP");
    const clientId = await api.client(mspAdmin, mspId, "Billing Who Client");
    const tech = await api.account("billing-who-tech");
    await api.addStaff(mspAdmin, mspId, tech, "technician");
    const clientOwner = await api.account("billing-who-client-owner");
    await api.addMember(mspAdmin, clientId, clientOwner, "owner");
    const outsider = await api.account("billing-who-outsider");
    const otherOwner = await api.account("billing-who-other-owner");
    await api.organization(otherOwner, "Billing Who Other");

    const everyone = { owner, orgAdmin, manager, member, unconfirmed, mspAdmin, tech, clientOwner, outsider, otherOwner };
    type Name = keyof typeof everyone;
    const orgPlanBefore = await planOf(api, owner, `?organization=${orgId}`);
    // Whose plan, the plan paid for, and who may pay for it. A client's plan
    // is its MSP's pool: its MSP's admins manage it, and pay for it as the pool.
    const plans: [{ organization: string } | { msp: string }, string, Name[]][] = [
      [{ organization: orgId }, "business", ["owner"]],
      [{ msp: mspId }, "msp", ["mspAdmin"]],
      [{ organization: clientId }, "business", []],
      [{ organization: randomUUID() }, "business", []],
      [{ msp: orgId }, "msp", []],
    ];
    for (const [whose, plan, may] of plans) {
      const [kind, id] = Object.entries(whose)[0];
      for (const name of Object.keys(everyone) as Name[]) {
        const as = everyone[name];
        const label = `${name} ${kind} ${id}`;
        const read = await api.call(as, "GET", `/api/keykeeper/plan?${kind}=${id}`);
        const pay = await api.call(as, "POST", "/api/keykeeper/plan/pay", { ...whose, plan });
        const manage = await api.call(as, "POST", "/api/keykeeper/plan/manage", whose);
        const look = await api.call(as, "POST", "/api/keykeeper/plan/look", whose);
        // What canPay says and what the routes answer agree.
        const canPay = read.status === 200 && read.body.canPay === true;
        expect(canPay, label).toBe(may.includes(name));
        if (canPay) {
          expect(pay.status, label).toBe(200);
          expect(manage, label).toEqual({ status: 200, body: expect.objectContaining({ url: expect.any(String) }) });
          expect(look.status, label).toBe(200);
        } else {
          for (const [route, answer] of [
            ["pay", pay],
            ["manage", manage],
            ["look", look],
          ] as const) {
            // Never 403, which would sign the web vault out.
            expect(answer, `${label} ${route}`).toEqual({
              status: 404,
              body: expect.objectContaining({ message: "Plan not found" }),
            });
          }
        }
      }
    }
    // The MSP's admin manages the client's plan, and pays for it as the pool.
    expect(await planOf(api, mspAdmin, `?organization=${clientId}`)).toMatchObject({ canManage: true, canPay: false });

    // Everyone may pay for their own Premium, and manage it once there's
    // something paid for at the provider.
    for (const name of Object.keys(everyone) as Name[]) {
      const as = everyone[name];
      expect((await planOf(api, as)).canPay, name).toBe(true);
    }
    const fresh = await api.account("billing-who-fresh");
    expect(await api.call(fresh, "POST", "/api/keykeeper/plan/manage", {})).toEqual({
      status: 400,
      body: expect.objectContaining({ message: NOTHING_TO_MANAGE }),
    });
    // Not signed in: sign in first.
    for (const [route, data] of paymentRoutes(orgId)) {
      expect((await api.call(null, "POST", `/api/keykeeper/plan/${route}`, data)).status, route).toBe(401);
    }
    // An organization or an MSP, not both.
    expect(
      (await api.call(owner, "POST", "/api/keykeeper/plan/manage", { organization: orgId, msp: mspId })).status,
    ).toBe(400);
    // Nobody writes a plan through these: with nothing paid at the provider,
    // the organization's plan is as it was.
    expect(await planOf(api, owner, `?organization=${orgId}`)).toEqual(orgPlanBefore);
  });

  test("the provider's secrets never reach a log, the admin page, or its support details", async () => {
    const log = fs.readFileSync(server!.log, "utf8");
    expect(log.length).toBeGreaterThan(0);
    const pages = await Promise.all(
      // The settings page, and the configuration the diagnostics page hands
      // out as support details. (The diagnostics page itself asks the
      // internet for the latest versions, which these tests never reach.)
      ["/admin", "/admin/diagnostics/config"].map(async (page) => {
        const answer = await server!.admin.get(page, {
          headers: { Accept: page.endsWith("config") ? "application/json" : "text/html" },
        });
        expect(answer.status(), page).toBe(200);
        return answer.text();
      }),
    );
    for (const secret of [API_KEY, SECRET]) {
      expect(log.includes(secret)).toBe(false);
      for (const page of pages) {
        expect(page.includes(secret)).toBe(false);
      }
    }
    // The admin page names the provider, which isn't a secret.
    expect(pages[1]).toMatch(/"billing_provider":\s*"standin"/);
  });
});

test.describe("while a signing secret is replaced", () => {
  test.use({ baseURL: `https://127.0.0.1:${billingReplaceServerPort}` });

  let server: BillingServer | undefined;

  test.beforeAll(async ({ playwright }) => {
    server = await startServer(playwright, billingReplaceServerPort, {
      enforced: true,
      provider: "standin",
      secrets: [SECRET, OLD_SECRET],
    });
  });

  test.afterAll(async () => {
    await stopServer(server);
  });

  test("either secret signs, alone or beside the other, and nothing else does", async ({ request }) => {
    const api = new Api(request);
    const { person, customer } = await payingPerson(api, standin, "billing-replace");
    await standin.setStanding(customer, paidThrough("premium", fromNow(365 * DAY)));
    const signed: [string, string[], number][] = [
      ["the old secret alone", [OLD_SECRET], 200],
      ["the new secret alone", [SECRET], 200],
      ["both, as the provider sends while both are in use", [OLD_SECRET, SECRET], 200],
      ["a secret not in use beside the old one", [NOT_OURS, OLD_SECRET], 200],
      ["a secret not in use", [NOT_OURS], 400],
    ];
    let looks = 0;
    for (const [what, secrets, status] of signed) {
      const body = event(customer);
      expect(await webhook(request, billingReplaceServerPort, body, signatureHeader(secrets, body)), what).toEqual({
        status,
        body: null,
      });
      if (status === 200) {
        looks += 1;
        await expect.poll(() => standin.looksAt(customer), { message: what }).toBe(looks);
      }
    }
    expect(await planOf(api, person)).toMatchObject({ plan: "premium", state: "active" });
  });
});

test.describe("where plans are enforced and no payment provider is set", () => {
  test.use({ baseURL: `https://127.0.0.1:${billingNoProviderServerPort}` });

  let server: BillingServer | undefined;

  test.beforeAll(async ({ playwright }) => {
    server = await startServer(playwright, billingNoProviderServerPort, { enforced: true });
  });

  test.afterAll(async () => {
    await stopServer(server);
  });

  test("there's no webhook route, no page to pay or manage, and canPay is false for everyone", async ({ request }) => {
    const api = new Api(request);
    const person = await api.account("billing-none");
    const orgId = await api.organization(person, "Billing None Org");
    const nowhere = await api.call(person, "POST", `/api/keykeeper/no-such-route-${randomUUID()}`);
    expect(nowhere.status).toBe(404);
    const body = event(null);
    for (const provider of ["standin", "stripe", ""]) {
      const answer = await webhook(request, billingNoProviderServerPort, body, signatureHeader([SECRET], body), provider);
      expect(answer, provider).toEqual(nowhere);
    }
    for (const [route, data] of paymentRoutes(orgId)) {
      expect(await api.call(person, "POST", `/api/keykeeper/plan/${route}`, data), route).toEqual(nowhere);
    }
    expect(await planOf(api, person)).toMatchObject({ enforced: true, canManage: true, canPay: false });
    expect(await planOf(api, person, `?organization=${orgId}`)).toMatchObject({ canManage: true, canPay: false });
    const db = await database(server!);
    expect(db.count("SELECT COUNT(*) FROM billing_events")).toBe(0);
  });
});

test.describe("where plans aren't enforced, with a payment provider set", () => {
  test.use({ baseURL: `https://127.0.0.1:${billingOffServerPort}` });

  let server: BillingServer | undefined;

  test.beforeAll(async ({ playwright }) => {
    server = await startServer(playwright, billingOffServerPort, {
      enforced: false,
      provider: "standin",
      schedule: "* * * * * *",
    });
  });

  test.afterAll(async () => {
    await stopServer(server);
  });

  test("the provider does nothing: no route, nothing asked of it, and the sync as it has always been", async ({
    request,
  }) => {
    const api = new Api(request);
    const before = await standin.allCalls();
    const person = await api.account("billing-off");
    const orgId = await api.organization(person, "Billing Off Org");
    const nowhere = await api.call(person, "POST", `/api/keykeeper/no-such-route-${randomUUID()}`);
    expect(nowhere.status).toBe(404);
    const body = event("cus_anyone");
    expect(await webhook(request, billingOffServerPort, body, signatureHeader([SECRET], body))).toEqual(nowhere);
    for (const [route, data] of paymentRoutes(orgId)) {
      expect(await api.call(person, "POST", `/api/keykeeper/plan/${route}`, data), route).toEqual(nowhere);
    }
    // Every plan field is as it has always been: no canPay, and nothing else.
    expect(await api.call(person, "GET", "/api/keykeeper/plan")).toEqual({ status: 200, body: { enforced: false } });
    const profile = (await api.call(person, "GET", "/api/sync?excludeDomains=true")).body.profile;
    expect(profile.premium).toBe(true);
    expect(profile.keykeeperPlan).toEqual({ enforced: false });
    expect(profile.organizations[0].keykeeperPlan).toEqual({ enforced: false });
    // A plan the operator recorded is never looked at, by any job.
    const set = await server!.admin.post(`/admin/plans/users/${person.userId}`, {
      data: { plan: "premium", standing: "until", until: fromNow(-2 * DAY), renews: true },
    });
    expect(set.status()).toBe(200);
    const db = await database(server!);
    expect(db.count("SELECT COUNT(*) FROM billing_events")).toBe(0);
    expect(db.count("SELECT COUNT(*) FROM billing_customers")).toBe(0);
    expect(await standin.allCalls()).toBe(before);
    expect(fs.readFileSync(server!.log, "utf8")).toContain("BILLING_PROVIDER does nothing while PLANS_ENFORCED is off.");
  });
});

test.describe("a server set up with the stand-in for anything but tests", () => {
  test("doesn't start: an address off this machine, a name, or a key that looks live", async () => {
    test.setTimeout(180_000);
    for (const [what, setup] of [
      ["an address off this machine", { apiBase: "http://192.0.2.10:8124" }],
      ["a name for this machine", { apiBase: `http://localhost:${billingStandinPort}` }],
      ["no address", { apiBase: "" }],
      ["a key that looks live", { apiKey: "rk_live_madeup" }],
      ["no webhook secret", { secrets: [""] }],
      ["a provider the server doesn't have", { provider: "nonesuch" }],
    ] as [string, Partial<ServerSetup>][]) {
      const code = await exitOf(billingRefusedServerPort, { enforced: true, provider: "standin", ...setup });
      expect(code, what).not.toBeNull();
      expect(code, what).not.toBe(0);
    }
  });
});
