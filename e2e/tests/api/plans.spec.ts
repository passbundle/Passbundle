// Plans (DESIGN.md, "Plans and billing"): the first piece, which records a
// plan for a person, an organization, or an MSP, works out what each person
// gets from it, and tells the apps in the sync; and the second, Premium's
// limits, where plans are enforced: attaching files (by the plan of whoever
// owns the item), sending files, and the data breach report; and the fourth,
// trials and endings: the 30 days a new organization, a new MSP's pool, and a
// client that leaves its MSP get, and an ended organization, which adds
// nothing new and keeps everything else working. The reminder emails are the
// mail tests' (tests/mail/plans.spec.ts).
//
// - Where plans aren't enforced (every server but one here, and every
//   self-hosted server unless it turns PLANS_ENFORCED on), a sync says what it
//   has always said, whatever plans are recorded, plus `keykeeperPlan` saying
//   so.
// - Where they are, the profile's `premium` and `premiumFromOrganization` and
//   each organization's `usersGetPremium`, `maxStorageGb`, `seats`, and
//   `productTierType` are true values, and `keykeeperPlan` says the rest.
//   `enabled` stays true: a plan never suspends an organization.
// - Where they are, only adding is refused, with one sentence in `message`.
//   Downloading, removing, and exporting files never look at a plan, and a
//   file Send made with Premium works after it ends. The operator's own caps
//   still apply, and a plan never gives more than one.
// - Only the operator writes a plan, through the admin page. A signed-in
//   person can only read one they manage, and anyone else gets "not found",
//   never 403, which would sign the web vault out.
//
// The server's clock can't be moved, so the tests move a plan's dates, through
// the operator's route. The exact moments (the second a trial ends, grace's
// first and last) are the server's unit tests'.
//
// The operator's route needs the admin page, which no other test server has
// on, so these tests start three servers of their own: one that enforces
// plans, one that doesn't, and one that enforces them under the operator's
// own caps, with a key for the breach report whose lookups it never makes.
// Each takes an admin token made up for the run, which is kept in memory
// only.
import { type ChildProcess, spawn } from "node:child_process";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import fs from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { type APIRequestContext, expect, test } from "@playwright/test";

import { plansCapsServerPort, plansOffServerPort, plansServerPort } from "../../paths.mjs";

import { type Account, Api, type Result, encString, withMasterPassword } from "./support";

const e2eDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

const DAY = 86_400_000;
const HOUR = 3_600_000;
/** PLAN_GRACE_DAYS as the server ships it (the owner's answer, December 6, 2026). */
const GRACE = 7 * DAY;
/**
 * The trials the site and the Terms promise (`site/site.json`): a business's,
 * which has to be PLAN_TRIAL_DAYS as the server ships it, and an MSP's,
 * PLAN_MSP_TRIAL_DAYS. The servers here set neither, and the trial tests
 * below check their trials are exactly this long.
 */
const { prices: SITE_PRICES, offers: SITE_OFFERS } = JSON.parse(fs.readFileSync(path.join(e2eDir, "../site/site.json"), "utf8"));
const TRIAL = Number(SITE_PRICES.trialDays) * DAY;
const MSP_TRIAL = Number(SITE_OFFERS.mspTrialDays) * DAY;
/**
 * The least an organization's plan gives for attachments, as the Pricing page
 * says it (`site/site.json`), which has to be PLAN_ORG_STORAGE_MIN_GB as the
 * server ships it: a new organization of one or two people has that much.
 */
const ORG_STORAGE_MIN_GB = Number(SITE_PRICES.orgStorageMinGb);

/** A moment this far from now, to the second, as the operator's route takes dates. */
const fromNow = (ms: number) => new Date(Math.floor((Date.now() + ms) / 1000) * 1000).toISOString();
/** A date the server sent or took, as a number. */
const moment = (date: string | null) => (date === null ? null : new Date(date).getTime());

type Kind = "users" | "organizations" | "msps";

/** A plan as the operator writes it. */
type PlanData = {
  plan: string;
  freeUntil?: string;
  freeWhy?: string;
  standing: string;
  until?: string;
  renews: boolean;
  billed?: string;
};

/** Good standing through a moment, renewing unless told otherwise. */
const paidUntil = (plan: string, until: string, renews = true): PlanData => ({ plan, standing: "until", until, renews });
/** Free until a moment, with nothing paid. */
const freeUntil = (plan: string, until: string, why = "trial"): PlanData => ({
  plan,
  freeUntil: until,
  freeWhy: why,
  standing: "none",
  renews: false,
});
/** Paid for as it goes, with no end date: an MSP's pool. */
const open = (plan: string): PlanData => ({ plan, standing: "open", renews: true, billed: "by_the_day" });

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

/** The operator: the admin page's sign-in on one server, which only its cookie carries. */
class Operator {
  constructor(private readonly http: APIRequestContext) {}

  async read(kind: Kind | string, id: string): Promise<Result> {
    return result(await this.http.get(`/admin/plans/${kind}/${id}`));
  }

  async write(kind: Kind | string, id: string, data: unknown): Promise<Result> {
    return result(await this.http.post(`/admin/plans/${kind}/${id}`, { data }));
  }

  /** Writes a plan that has to be taken. */
  async set(kind: Kind, id: string, data: PlanData): Promise<any> {
    const written = await this.write(kind, id, data);
    expect(written.status, JSON.stringify(written.body)).toBe(200);
    return written.body;
  }

  async remove(kind: Kind | string, id: string): Promise<Result> {
    return result(
      await this.http.post(`/admin/plans/${kind}/${id}/remove`, { headers: { "Content-Type": "application/json" } }),
    );
  }

  async dispose() {
    await this.http.dispose();
  }
}

type PlansServer = { process: ChildProcess; dataDir: string; operator: Operator };

/**
 * Starts a server with the admin page on, and signs the operator in to it,
 * once: every test on it shares that sign-in.
 */
async function startServer(
  playwright: { request: { newContext(options: object): Promise<APIRequestContext> } },
  port: string,
  enforced: boolean,
  extra: Record<string, string> = {},
): Promise<PlansServer> {
  const adminToken = randomBytes(32).toString("base64url");
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "keykeeper-e2e-plans-"));
  const process_ = spawn(process.execPath, ["server.mjs"], {
    cwd: e2eDir,
    env: {
      ...process.env,
      KK_PORT: port,
      KK_DATA_DIR: dataDir,
      KK_ADMIN_TOKEN: adminToken,
      ...(enforced ? { KK_PLANS_ENFORCED: "1" } : {}),
      ...extra,
    },
    stdio: "ignore",
  });
  const baseURL = `https://127.0.0.1:${port}`;
  const http = await playwright.request.newContext({ baseURL, ignoreHTTPSErrors: true });
  await expect
    .poll(async () => (await http.get("/alive").catch(() => null))?.status() ?? 0, { timeout: 60_000 })
    .toBe(200);
  const signedIn = await http.post("/admin", { form: { token: adminToken } });
  expect(signedIn.status(), "the operator's sign-in to the admin page").toBe(200);
  return { process: process_, dataDir, operator: new Operator(http) };
}

async function stopServer(server: PlansServer | undefined) {
  if (!server) {
    return;
  }
  await server.operator.dispose();
  const exited = new Promise((resolve) => server.process.once("exit", resolve));
  server.process.kill("SIGTERM");
  await exited;
  fs.rmSync(server.dataDir, { recursive: true, force: true });
}

/** The profile a sync carries. */
async function profileOf(api: Api, account: Account): Promise<any> {
  const sync = await api.call(account, "GET", "/api/sync?excludeDomains=true");
  expect(sync.status, JSON.stringify(sync.body)).toBe(200);
  return sync.body.profile;
}

/** An organization as someone's sync has it. */
async function orgOf(api: Api, account: Account, orgId: string): Promise<any> {
  const profile = await profileOf(api, account);
  const org = profile.organizations.find((o: { id: string }) => o.id === orgId);
  expect(org, `organization ${orgId} in the profile of ${account.email}`).toBeTruthy();
  return org;
}

/** When an account last changed, which is what tells an app to sync. */
async function revisionOf(api: Api, account: Account): Promise<number> {
  const revision = await api.call(account, "GET", "/api/accounts/revision-date");
  expect(revision.status).toBe(200);
  return revision.body;
}

/** The fields of an organization that say it has the company features. */
const companyFeatures = [
  "usePolicies",
  "useGroups",
  "useEvents",
  "useSso",
  "useScim",
  "useResetPassword",
  "useCustomPermissions",
  "useApi",
];

/** What a sync has always said about plans, and says wherever they aren't enforced. */
function expectAsAlways(profile: any, orgIds: string[]) {
  expect(profile.premium).toBe(true);
  expect(profile.premiumFromOrganization).toBe(false);
  expect(profile.keykeeperPlan).toEqual({ enforced: false });
  expect(profile.organizations.map((o: { id: string }) => o.id).sort()).toEqual([...orgIds].sort());
  for (const org of profile.organizations) {
    expect(org.usersGetPremium).toBe(true);
    expect(org.maxStorageGb).toBe(32767);
    expect(org.seats).toBe(20);
    expect(org.productTierType).toBe(3);
    expect(org.enabled).toBe(true);
    expect(org.usePolicies).toBe(true);
    expect(org.useSso).toBe(true);
    expect(org.useCustomPermissions).toBe(true);
    expect(org.useApi).toBe(true);
    expect(org.keykeeperPlan).toEqual({ enforced: false });
  }
}

/** `keykeeperPlan` for someone or something with no plan, where plans are enforced. */
const noPlan = (plan: "free" | null, canManage: boolean) => ({
  enforced: true,
  plan,
  state: null,
  freeUntil: null,
  freeWhy: null,
  until: null,
  renews: null,
  endsAt: null,
  storageGb: 0,
  people: null,
  coveredBy: null,
  canManage,
  // These servers have no payment provider (tests/api/billing.spec.ts has).
  canPay: false,
  ownersOnlyFrom: null,
  sharedItemsOpen: true,
});

/**
 * Listens for a person's notifications as an open app does, and counts the
 * ones that tell it to sync. The server sends them over a WebSocket, as
 * MessagePack; a sync notice is the one whose `Type` is 5.
 */
async function listen(port: string, account: Account) {
  const syncNotice = Buffer.from([0xa4, 0x54, 0x79, 0x70, 0x65, 0x05]);
  let syncs = 0;
  let waiting = Buffer.alloc(0);
  const socket = await new Promise<import("node:stream").Duplex>((resolve, reject) => {
    const request = https.request({
      host: "127.0.0.1",
      port,
      path: `/notifications/hub?access_token=${account.token}`,
      rejectUnauthorized: false,
      headers: {
        Connection: "Upgrade",
        Upgrade: "websocket",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": randomBytes(16).toString("base64"),
      },
    });
    request.on("upgrade", (_response, upgraded, head) => {
      upgraded.unshift(head);
      resolve(upgraded);
    });
    request.on("response", (response) => reject(new Error(`No notifications: ${response.statusCode}`)));
    request.on("error", reject);
    request.end();
  });
  socket.on("error", () => {});
  socket.on("data", (chunk: Buffer) => {
    waiting = Buffer.concat([waiting, chunk]);
    // The server's frames aren't masked: a byte of flags and kind, a length
    // (7 bits, or 16 or 64 after a marker), and the payload.
    for (;;) {
      if (waiting.length < 2) {
        return;
      }
      let length = waiting[1] & 0x7f;
      let start = 2;
      if (length === 126) {
        if (waiting.length < 4) {
          return;
        }
        length = waiting.readUInt16BE(2);
        start = 4;
      } else if (length === 127) {
        if (waiting.length < 10) {
          return;
        }
        length = Number(waiting.readBigUInt64BE(2));
        start = 10;
      }
      if (waiting.length < start + length) {
        return;
      }
      const binary = (waiting[0] & 0x0f) === 2;
      if (binary && waiting.subarray(start, start + length).includes(syncNotice)) {
        syncs += 1;
      }
      waiting = waiting.subarray(start + length);
    }
  });
  return { syncs: () => syncs, close: () => socket.destroy() };
}

/** What a refusal says, as the server writes it (DESIGN.md, "What the server refuses"). */
const ATTACHING_IS_PREMIUM = "Attaching files is part of Premium.";
const SENDING_FILES_IS_PREMIUM = "Sending files is part of Premium. Sending text is free.";
const BREACH_REPORT_IS_PREMIUM = "The data breach report is part of Premium.";
const ORGANIZATION_ENDED = "This organization's plan has ended, so nothing new can be added. Nothing in it is deleted.";
/** 30 days after its plan ended, to anyone who isn't one of its own owners. */
const ITEMS_CLOSED = "Only this organization's owners can open its items until its plan is paid for.";
/** Storage that's full, with whose it is ("Your", "Acme's") and the real figure. */
const full = (whose: string, size: string) => `${whose} ${size} for attachments is full. Delete some to make room.`;
/** What the server has always said to someone who can't change the item. */
const NOT_WRITABLE = "Cipher is not write accessible";
/**
 * What the server says, as it always has, when it's told never to reach a
 * host (HTTP_REQUEST_BLOCK_REGEX), as the third server is for the breach
 * report's: the kind of error, with the reason only in its log.
 */
const BLOCKED_LOOKUP = "CustomHttpClient";

const MB = 1024 * 1024;
/** The largest file the server takes, which an upload's first step can ask room for without sending it. */
const LARGEST = 525 * MB;

/** A refusal: the server's ordinary 400, with one sentence in `message`. */
function expectRefused(answer: Result, sentence: string) {
  expect(answer.status, JSON.stringify(answer.body)).toBe(400);
  expect(answer.body.message).toBe(sentence);
}

/** A file's bytes as an app uploads them. They're encrypted already, so any bytes do. */
const bytesOf = (size: number, fill: number) => Buffer.alloc(size, fill);

/** What a Send says it holds, as the apps make one: text, which every plan has. */
const textSend = () => ({
  type: 0,
  key: encString("send-key"),
  name: encString("send-name"),
  notes: null,
  text: { text: encString("send-text"), hidden: false },
  deletionDate: fromNow(7 * DAY),
  expirationDate: null,
  maxAccessCount: null,
  password: null,
  disabled: false,
  hideEmail: false,
});
/** The name a file Send's file goes by, which its upload has to repeat. */
const SEND_FILE_NAME = "send-file.bin";
/** A Send of a file of this size. */
const fileSend = (size: number) => ({
  ...textSend(),
  type: 1,
  text: null,
  file: { fileName: SEND_FILE_NAME },
  fileLength: size,
});

/** The answer the breach report has always given where the server has no key: a link to the site's own free page. */
const breachLink = (username: string) => {
  const name = encodeURIComponent(username);
  return [
    {
      name: "HaveIBeenPwned",
      title: "Manual HIBP Check",
      domain: "haveibeenpwned.com",
      breachDate: "2019-08-18T00:00:00Z",
      addedDate: "2019-08-18T00:00:00Z",
      description: `Go to: <a href="https://haveibeenpwned.com/account/${name}" target="_blank" rel="noreferrer">https://haveibeenpwned.com/account/${name}</a> for a manual check.<br/><br/>HaveIBeenPwned API key not set!<br/>Go to <a href="https://haveibeenpwned.com/API/Key" target="_blank" rel="noreferrer">https://haveibeenpwned.com/API/Key</a> to purchase an API key from HaveIBeenPwned.<br/><br/>`,
      logoPath: "vw_static/hibp.png",
      pwnCount: 0,
      dataClasses: ["Error - No API key set!"],
    },
  ];
};

/** Someone's breach report for an address, as the web vault's report asks for it. */
const breachReport = (api: Api, as: Account | null, username: string) =>
  api.call(as, "GET", `/api/hibp/breach?username=${encodeURIComponent(username)}`);

/** Attachments and Sends as the apps make and fetch them, on one server. */
class Files {
  constructor(
    private readonly request: APIRequestContext,
    private readonly api: Api,
  ) {}

  private headers(as: { token: string } | null) {
    return as ? { Authorization: `Bearer ${as.token}` } : {};
  }

  private async multipart(as: { token: string } | null, path: string, data: Buffer, key = true, name = "file.bin") {
    return result(
      await this.request.fetch(path, {
        method: "POST",
        headers: this.headers(as),
        multipart: {
          ...(key ? { key: encString("attachment-key") } : {}),
          data: { name, mimeType: "application/octet-stream", buffer: data },
        },
      }),
    );
  }

  /**
   * An upload's first step, as the apps take it: the server makes a record
   * of the file's size, which counts as kept from then on, and says where
   * the file goes.
   */
  declare(as: Account | null, itemId: string, size: number): Promise<Result> {
    return this.api.call(as, "POST", `/api/ciphers/${itemId}/attachment/v2`, {
      key: encString("attachment-key"),
      fileName: encString("attachment-name"),
      fileSize: size,
    });
  }

  /** The second step: the file itself, for the record the first made. */
  upload(as: Account | null, itemId: string, attachmentId: string, data: Buffer): Promise<Result> {
    return this.multipart(as, `/api/ciphers/${itemId}/attachment/${attachmentId}`, data, false);
  }

  /** Both steps, which have to go through. Returns the attachment's id. */
  async attach(as: Account, itemId: string, data: Buffer): Promise<string> {
    const declared = await this.declare(as, itemId, data.length);
    expect(declared.status, JSON.stringify(declared.body)).toBe(200);
    const uploaded = await this.upload(as, itemId, declared.body.attachmentId, data);
    expect(uploaded.status, JSON.stringify(uploaded.body)).toBe(200);
    return declared.body.attachmentId;
  }

  /**
   * The older way, in one request, which older clients and scripts use, or
   * the organization view's route for it (`attachment-admin`).
   */
  attachInOne(
    as: Account | null,
    itemId: string,
    data: Buffer,
    route: "attachment" | "attachment-admin" = "attachment",
  ): Promise<Result> {
    return this.multipart(as, `/api/ciphers/${itemId}/${route}`, data);
  }

  /**
   * Replaces a file with another, as the apps do for each file when an item
   * moves into an organization: the old one goes, and the new one is added.
   */
  replace(as: Account, itemId: string, attachmentId: string, data: Buffer): Promise<Result> {
    return this.multipart(as, `/api/ciphers/${itemId}/attachment/${attachmentId}/share`, data);
  }

  /** A file, downloaded as an app does: its address, then its bytes. */
  async download(as: Account, itemId: string, attachmentId: string): Promise<Buffer> {
    const where = await this.api.call(as, "GET", `/api/ciphers/${itemId}/attachment/${attachmentId}`);
    expect(where.status, JSON.stringify(where.body)).toBe(200);
    const file = await this.request.get(where.body.url);
    expect(file.status()).toBe(200);
    return file.body();
  }

  remove(as: Account, itemId: string, attachmentId: string): Promise<Result> {
    return this.api.call(as, "DELETE", `/api/ciphers/${itemId}/attachment/${attachmentId}`);
  }

  /** The ids of an item's files, as someone's sync carries them, which is what the apps export a vault from. */
  async inSync(as: Account, itemId: string): Promise<string[]> {
    const sync = await this.api.call(as, "GET", "/api/sync?excludeDomains=true");
    expect(sync.status, JSON.stringify(sync.body)).toBe(200);
    const item = sync.body.ciphers.find((c: { id: string }) => c.id === itemId);
    expect(item, `item ${itemId} in the sync of ${as.email}`).toBeTruthy();
    return (item.attachments ?? []).map((a: { id: string }) => a.id).sort();
  }

  /** A file Send's first step: the Send, and where its file goes. */
  declareSend(as: Account | null, size: number): Promise<Result> {
    return this.api.call(as, "POST", "/api/sends/file/v2", fileSend(size));
  }

  /** A file Send's second step: the file. */
  uploadSend(as: Account, sendId: string, fileId: string, data: Buffer): Promise<Result> {
    return this.multipart(as, `/api/sends/${sendId}/file/${fileId}`, data, false, SEND_FILE_NAME);
  }

  /** A file Send, both steps, which have to go through. */
  async sendFile(as: Account, data: Buffer): Promise<{ sendId: string; accessId: string; fileId: string }> {
    const declared = await this.declareSend(as, data.length);
    expect(declared.status, JSON.stringify(declared.body)).toBe(200);
    const made = {
      sendId: declared.body.sendResponse.id,
      accessId: declared.body.sendResponse.accessId,
      fileId: declared.body.sendResponse.file.id,
    };
    const uploaded = await this.uploadSend(as, made.sendId, made.fileId, data);
    expect(uploaded.status, JSON.stringify(uploaded.body)).toBe(200);
    return made;
  }

  /** What someone given a Send's link gets, with no account: its file's bytes. */
  async receive(accessId: string, fileId: string): Promise<Buffer> {
    const token = await this.request.post("/identity/connect/token", {
      form: { grant_type: "send_access", client_id: "send", scope: "api.send.access", send_id: accessId },
    });
    expect(token.status(), await token.text()).toBe(200);
    const access = await this.request.post(`/api/sends/access/file/${fileId}`, {
      headers: { Authorization: `Bearer ${(await token.json()).access_token}` },
    });
    expect(access.status(), await access.text()).toBe(200);
    const file = await this.request.get((await access.json()).url);
    expect(file.status()).toBe(200);
    return file.body();
  }
}

/** A login as the apps make one, in someone's own vault or an organization. */
const login = (owner: Account, organizationId: string | null, password: string) => ({
  type: 1,
  name: encString("shared-login"),
  notes: null,
  login: {
    username: encString("someone"),
    password: encString(password),
    uris: [{ uri: encString("https://site.example.test"), match: null }],
    totp: null,
  },
  organizationId,
  encryptedFor: owner.userId,
  favorite: false,
  reprompt: 0,
  fields: [],
});

/** A login in an organization's shared folder. Returns its id. */
async function sharedLogin(api: Api, owner: Account, orgId: string, collectionId: string, password: string) {
  const made = await api.call(owner, "POST", "/api/ciphers/create", {
    cipher: login(owner, orgId, password),
    collectionIds: [collectionId],
  });
  expect(made.status, JSON.stringify(made.body)).toBe(200);
  return made.body.id as string;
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

/** Someone the directory sends, as Microsoft Entra ID's provisioning does. */
const scimUser = (email: string) => ({
  schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"],
  externalId: randomUUID(),
  userName: email,
  active: true,
  emails: [{ primary: true, type: "work", value: email }],
});

/** The organization's API key's token, as Directory Connector signs in with it. */
async function orgApiToken(request: APIRequestContext, api: Api, owner: Account, orgId: string) {
  const key = await api.call(owner, "POST", `/api/organizations/${orgId}/api-key`, { masterPasswordHash: owner.password });
  expect(key.status, JSON.stringify(key.body)).toBe(200);
  const token = await request.post("/identity/connect/token", {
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
  expect(token.status(), await token.text()).toBe(200);
  return (await token.json()).access_token as string;
}

/** Directory Connector's import, with the organization's API key's token. */
async function directoryImport(request: APIRequestContext, token: string, members: unknown[]) {
  return result(
    await request.post("/api/public/organization/import", {
      headers: { Authorization: `Bearer ${token}` },
      data: { groups: [], members, overwriteExisting: false },
    }),
  );
}

/** A bulk form's answer for one member: the error it carries, or "" when it went through. */
function bulkError(answer: Result, id: string): string {
  expect(answer.status, JSON.stringify(answer.body)).toBe(200);
  const row = answer.body.data.find((r: { id: string }) => r.id === id);
  expect(row, `${id} in ${JSON.stringify(answer.body)}`).toBeTruthy();
  return row.error;
}

/** What an MSP's console reads once its pool has ended. */
const POOL_ENDED = "This MSP's plan has ended, so nothing new can be added to its clients. Nothing in them is deleted.";

/** Gives members of an organization its one shared folder: each `edit` or `view`. */
/**
 * An MSP's client with what the owners-only rule guards beyond sync and the
 * item routes (DESIGN.md, "What happens when payment stops"): an item in a
 * shared folder, the client's own owner and one of its admins, and a script
 * token made by each that reads the item. The MSP's admin is an owner there
 * through the MSP, so it's the one whose purge the rule refuses.
 */
async function clientWithScripts(request: APIRequestContext, api: Api, prefix: string) {
  const admin = await api.account(`${prefix}-msp-admin`);
  const mspId = await api.msp(admin, `${prefix} MSP`);
  const clientId = await api.client(admin, mspId, `${prefix} Client`);
  const clientOwner = await api.account(`${prefix}-own-owner`);
  await api.addMember(admin, clientId, clientOwner, "owner");
  const clientAdmin = await api.account(`${prefix}-client-admin`);
  await api.addMember(admin, clientId, clientAdmin, "admin");
  const collectionId = await api.collection(admin, clientId);
  const itemId = await api.orgItem(admin, clientId, collectionId);
  const token = async (who: Account) => {
    const id = randomUUID();
    const authSecret = randomBytes(32);
    const read = await api.call(who, "GET", `/api/ciphers/${itemId}`);
    expect(read.status, JSON.stringify(read.body)).toBe(200);
    const made = await api.call(
      who,
      "POST",
      `/api/keykeeper/organizations/${clientId}/script-tokens`,
      withMasterPassword(who, {
        id,
        name: `Script by ${who.email}`,
        expiresAt: fromNow(90 * DAY),
        networks: [],
        authHash: createHash("sha256").update(authSecret).digest("base64"),
        sealedKey: encString(`sealed-key-${id}`),
        grants: [
          { itemId, copy: encString(`copy-${itemId}`), revision: read.body.revisionDate, sealedSpec: encString(`spec-${itemId}`) },
        ],
      }),
    );
    expect(made.status, JSON.stringify(made.body)).toBe(200);
    return { id, authorization: `PassBundleScript ${id}.${authSecret.toString("base64url")}` };
  };
  const ownersToken = await token(clientOwner);
  const adminsToken = await token(clientAdmin);
  /** A script's read of the item, with a token: its status. */
  const scriptReads = async (with_: { authorization: string }) =>
    (await request.get(`/api/keykeeper/script/items/${itemId}`, { headers: { Authorization: with_.authorization } })).status();
  /** The items someone's admin console lists in the folders they reach. */
  const assigned = async (who: Account) => {
    const listed = await api.call(who, "GET", `/api/ciphers/organization-details/assigned?organizationId=${clientId}`);
    expect(listed.status, JSON.stringify(listed.body)).toBe(200);
    return (listed.body.data as { id: string }[]).map((c) => c.id);
  };
  /** Purging the client's items, by an owner of it, with their master password. */
  const purge = (who: Account) =>
    api.call(who, "POST", `/api/ciphers/purge?organizationId=${clientId}`, { masterPasswordHash: who.password });
  const itemThere = async () => (await api.call(clientOwner, "GET", `/api/ciphers/${itemId}`)).status === 200;
  return { admin, mspId, clientId, clientOwner, clientAdmin, itemId, ownersToken, adminsToken, scriptReads, assigned, purge, itemThere };
}

async function share(api: Api, owner: Account, orgId: string, collectionId: string, grants: [string, "edit" | "view"][]) {
  const saved = await api.call(owner, "PUT", `/api/organizations/${orgId}/collections/${collectionId}`, {
    name: encString("shared-files"),
    users: grants.map(([id, how]) => ({ id, readOnly: how === "view", hidePasswords: false, manage: false })),
    groups: [],
  });
  expect(saved.status, JSON.stringify(saved.body)).toBe(200);
}

test.describe("where plans aren't enforced and the admin page is off, as on every other test server", () => {
  test("a sync says what it has always said, and adds only that plans aren't enforced", async ({ request }) => {
    const api = new Api(request);
    const owner = await api.account("plans-main-owner");
    const member = await api.account("plans-main-member");
    const orgId = await api.organization(owner, "Plans Main Org");
    await api.addMember(owner, orgId, member, "user");

    expectAsAlways(await profileOf(api, owner), [orgId]);
    expectAsAlways(await profileOf(api, member), [orgId]);
    // The profile on its own carries the same.
    const profile = await api.call(owner, "GET", "/api/accounts/profile");
    expectAsAlways(profile.body, [orgId]);

    // Asking about a plan gets the same answer, for whoever could manage it.
    const own = await api.call(owner, "GET", "/api/keykeeper/plan");
    expect(own).toEqual({ status: 200, body: { enforced: false } });
    const orgs = await api.call(owner, "GET", `/api/keykeeper/plan?organization=${orgId}`);
    expect(orgs).toEqual({ status: 200, body: { enforced: false } });
    expect((await api.call(member, "GET", `/api/keykeeper/plan?organization=${orgId}`)).status).toBe(404);
  });

  test("there's no operator's route, for anyone", async ({ request }) => {
    const api = new Api(request);
    const owner = await api.account("plans-main-nobody");
    const orgId = await api.organization(owner, "Plans Main Closed");
    const plan = paidUntil("premium", fromNow(30 * DAY));

    for (const who of [null, owner]) {
      expect((await api.call(who, "GET", `/admin/plans/users/${owner.userId}`)).status).toBe(404);
      expect((await api.call(who, "POST", `/admin/plans/users/${owner.userId}`, plan)).status).toBe(404);
      expect((await api.call(who, "POST", `/admin/plans/users/${owner.userId}/remove`, {})).status).toBe(404);
      expect(
        (await api.call(who, "POST", `/admin/plans/organizations/${orgId}`, paidUntil("business", fromNow(30 * DAY))))
          .status,
      ).toBe(404);
    }
    expectAsAlways(await profileOf(api, owner), [orgId]);
  });
});

test.describe("where plans aren't enforced, with an operator", () => {
  test.use({ baseURL: `https://127.0.0.1:${plansOffServerPort}` });

  let server: PlansServer | undefined;
  let operator: Operator;

  test.beforeAll(async ({ playwright }) => {
    server = await startServer(playwright, plansOffServerPort, false);
    operator = server.operator;
  });

  test.afterAll(async () => {
    await stopServer(server);
  });

  test("an MSP client's plan ended long ago changes nothing: its items purge, list in its folders, and read by script for its MSP's people and its admins", async ({
    request,
  }) => {
    test.setTimeout(180_000);
    const api = new Api(request);
    const c = await clientWithScripts(request, api, "plans-off-owners-only");
    await operator.set("msps", c.mspId, paidUntil("msp", fromNow(-400 * DAY), false));
    for (const who of [c.admin, c.clientAdmin, c.clientOwner]) {
      expect(await c.assigned(who)).toContain(c.itemId);
    }
    expect(await c.scriptReads(c.adminsToken)).toBe(200);
    expect(await c.scriptReads(c.ownersToken)).toBe(200);
    // The MSP's admin, an owner there through the MSP, purges its items.
    const purged = await c.purge(c.admin);
    expect(purged.status, JSON.stringify(purged.body)).toBe(200);
    expect(await c.itemThere()).toBe(false);
  });

  test("a plan that's recorded changes nothing anyone sees, and nobody is told to sync", async ({ request }) => {
    const api = new Api(request);
    const owner = await api.account("plans-off-owner");
    const member = await api.account("plans-off-member");
    const orgId = await api.organization(owner, "Plans Off Org");
    await api.addMember(owner, orgId, member, "user");

    const before = { owner: await profileOf(api, owner), member: await profileOf(api, member) };
    expectAsAlways(before.owner, [orgId]);
    expectAsAlways(before.member, [orgId]);
    const revision = { owner: await revisionOf(api, owner), member: await revisionOf(api, member) };

    // Plans that ended long ago, which would take everything away if they
    // were enforced.
    const person = await operator.set("users", owner.userId, paidUntil("premium", fromNow(-60 * DAY), false));
    expect(person.enforced).toBe(false);
    expect(person.state).toBe("ended");
    expect(person.plan.plan).toBe("premium");
    const org = await operator.set("organizations", orgId, paidUntil("families", fromNow(-60 * DAY), false));
    expect(org.enforced).toBe(false);
    expect(org.state).toBe("ended");

    expect(await profileOf(api, owner)).toEqual(before.owner);
    expect(await profileOf(api, member)).toEqual(before.member);
    expect(await revisionOf(api, owner)).toBe(revision.owner);
    expect(await revisionOf(api, member)).toBe(revision.member);
    const asked = await api.call(owner, "GET", "/api/keykeeper/plan");
    expect(asked).toEqual({ status: 200, body: { enforced: false } });

    // The rows are there for the day the server enforces them.
    const read = await operator.read("organizations", orgId);
    expect(read.status).toBe(200);
    expect(read.body.plan.plan).toBe("families");
    expect((await operator.remove("users", owner.userId)).status).toBe(200);
    expect((await operator.remove("organizations", orgId)).status).toBe(200);
    expect(await profileOf(api, owner)).toEqual(before.owner);
    expect(await revisionOf(api, owner)).toBe(revision.owner);
  });

  test("a new organization and a new MSP get no trial, and an ended plan refuses nothing: every add goes through", async ({
    request,
  }) => {
    test.setTimeout(120_000);
    const api = new Api(request);
    const owner = await api.account("plans-off-trial-owner");
    const newcomer = await api.account("plans-off-trial-newcomer");
    const orgId = await api.organization(owner, "Plans Off Trial Org");
    const admin = await api.account("plans-off-trial-admin");
    const mspId = await api.msp(admin, "Plans Off Trial MSP");
    const clientId = await api.client(admin, mspId, "Plans Off Trial Client");

    // Nothing is written for any of them.
    for (const [kind, id] of [
      ["organizations", orgId],
      ["msps", mspId],
      ["organizations", clientId],
    ] as const) {
      expect((await operator.read(kind, id)).body.plan, `${kind} ${id}`).toBeNull();
    }
    expectAsAlways(await profileOf(api, owner), [orgId]);

    // An ended plan, which would refuse all of this if it were enforced.
    await operator.set("organizations", orgId, paidUntil("business", fromNow(-60 * DAY), false));
    await operator.set("msps", mspId, paidUntil("msp", fromNow(-60 * DAY), false));
    const collectionId = await api.collection(owner, orgId);
    await sharedLogin(api, owner, orgId, collectionId, "still-adds");
    await api.addMember(owner, orgId, newcomer, "user");
    expect((await api.call(admin, "POST", `/api/keykeeper/msp/${mspId}/staff`, { email: newcomer.email, role: "technician" })).status).toBe(
      200,
    );
    expectAsAlways(await profileOf(api, owner), [orgId]);

    // A client that leaves its MSP gets nothing written either.
    const clientOwner = await api.account("plans-off-trial-client-owner");
    await api.addMember(admin, clientId, clientOwner, "owner");
    expect((await api.call(clientOwner, "DELETE", `/api/keykeeper/organizations/${clientId}/msp`)).status).toBe(200);
    expect((await operator.read("organizations", clientId)).body.plan).toBeNull();
  });

  test("nothing a plan would refuse is refused: files, file Sends, and the breach report answer as they always have", async ({
    request,
  }) => {
    const api = new Api(request);
    const files = new Files(request, api);
    const ended = await api.account("plans-off-ended");
    const nobody = await api.account("plans-off-nobody");
    const owner = await api.account("plans-off-files-owner");
    const orgId = await api.organization(owner, "Plans Off Files");
    const collectionId = await api.collection(owner, orgId);
    const sharedItem = await api.orgItem(owner, orgId, collectionId);
    // Plans that ended long ago, which would refuse all of it if they were
    // enforced; and someone with no plan at all, who would be on Free.
    await operator.set("users", ended.userId, paidUntil("premium", fromNow(-60 * DAY), false));
    await operator.set("organizations", orgId, paidUntil("business", fromNow(-60 * DAY), false));

    const data = bytesOf(1000, 6);
    for (const who of [ended, nobody]) {
      const itemId = await api.personalItem(who);
      const id = await files.attach(who, itemId, data);
      const inOne = await files.attachInOne(who, itemId, data);
      expect(inOne.status, JSON.stringify(inOne.body)).toBe(200);
      expect(await files.download(who, itemId, id)).toEqual(data);
      const send = await files.sendFile(who, data);
      expect(await files.receive(send.accessId, send.fileId)).toEqual(data);
      const asked = await breachReport(api, who, "someone@example.test");
      expect(asked).toEqual({ status: 200, body: breachLink("someone@example.test") });
    }
    const shared = await files.attach(owner, sharedItem, data);
    expect(await files.download(owner, sharedItem, shared)).toEqual(data);
  });
});

test.describe("where plans are enforced", () => {
  test.use({ baseURL: `https://127.0.0.1:${plansServerPort}` });

  let server: PlansServer | undefined;
  let operator: Operator;

  test.beforeAll(async ({ playwright }) => {
    // Groups on, so a new group can be refused where a plan has ended.
    server = await startServer(playwright, plansServerPort, true, { KK_GROUPS: "1" });
    operator = server.operator;
  });

  test.afterAll(async () => {
    await stopServer(server);
  });

  test("an account with no plan is on Free", async ({ request }) => {
    const api = new Api(request);
    const person = await api.account("plans-free");

    const profile = await profileOf(api, person);
    expect(profile.premium).toBe(false);
    expect(profile.premiumFromOrganization).toBe(false);
    expect(profile.keykeeperPlan).toEqual(noPlan("free", true));
    expect(profile.organizations).toEqual([]);

    const asked = await api.call(person, "GET", "/api/keykeeper/plan");
    expect(asked).toEqual({ status: 200, body: noPlan("free", true) });
    expect((await operator.read("users", person.userId)).body).toEqual({
      enforced: true,
      plan: null,
      state: null,
      coveredBy: null,
    });

    // The sign-in token's own `premium` claim is what it has always been:
    // nothing reads a plan from it.
    const claims = JSON.parse(Buffer.from(person.token.split(".")[1], "base64url").toString());
    expect(claims.premium).toBe(true);
  });

  test("Premium is a person's while it's free, paid for, or within grace, and not after", async ({ request }) => {
    const api = new Api(request);
    const person = await api.account("plans-premium");
    const plan = async () => (await profileOf(api, person)).keykeeperPlan;
    const premium = async () => (await profileOf(api, person)).premium;

    // A trial that has days left.
    let date = fromNow(7 * DAY);
    const written = await operator.set("users", person.userId, freeUntil("premium", date));
    expect(written.state).toBe("trial");
    expect(written.plan).toMatchObject({
      plan: "premium",
      freeWhy: "trial",
      standing: "none",
      until: null,
      renews: false,
      billed: "by_hand",
      setBy: "operator",
      provider: null,
      providerCustomer: null,
      providerSubscription: null,
      checkedAt: null,
    });
    expect(moment(written.plan.freeUntil)).toBe(moment(date));
    let profile = await profileOf(api, person);
    expect(profile.premium).toBe(true);
    expect(profile.premiumFromOrganization).toBe(false);
    expect(profile.keykeeperPlan).toMatchObject({
      enforced: true,
      plan: "premium",
      state: "trial",
      freeWhy: "trial",
      until: null,
      renews: false,
      storageGb: 5,
      people: null,
      coveredBy: null,
      canManage: true,
      canPay: false,
    });
    expect(moment(profile.keykeeperPlan.freeUntil)).toBe(moment(date));
    // When it stops being in effect: a trial, when its free time ends.
    expect(moment(profile.keykeeperPlan.endsAt)).toBe(moment(date));
    expect((await api.call(person, "GET", "/api/keykeeper/plan")).body).toEqual(profile.keykeeperPlan);

    // The trial is over and nothing was paid: Free again, with the plan
    // still on record as ended.
    await operator.set("users", person.userId, freeUntil("premium", fromNow(-HOUR)));
    profile = await profileOf(api, person);
    expect(profile.premium).toBe(false);
    expect(profile.keykeeperPlan).toMatchObject({ plan: "premium", state: "ended", storageGb: 0, canManage: true });

    // Paid through a date.
    date = fromNow(30 * DAY);
    await operator.set("users", person.userId, paidUntil("premium", date));
    profile = await profileOf(api, person);
    expect(profile.premium).toBe(true);
    expect(profile.keykeeperPlan).toMatchObject({
      plan: "premium",
      state: "active",
      freeUntil: null,
      freeWhy: null,
      renews: true,
      storageGb: 5,
    });
    expect(moment(profile.keykeeperPlan.until)).toBe(moment(date));
    // Set to renew: the grace days after the date it's paid through.
    expect(moment(profile.keykeeperPlan.endsAt)).toBe(moment(date)! + GRACE);

    // A renewal that didn't go through: payment is due, and nothing is
    // taken away for the grace days.
    await operator.set("users", person.userId, paidUntil("premium", fromNow(-DAY)));
    expect(await plan()).toMatchObject({ state: "paymentDue", storageGb: 5, renews: true });
    expect(await premium()).toBe(true);
    await operator.set("users", person.userId, paidUntil("premium", fromNow(-GRACE + HOUR)));
    expect(await plan()).toMatchObject({ state: "paymentDue", storageGb: 5 });
    expect(await premium()).toBe(true);
    // Past them, it has ended.
    await operator.set("users", person.userId, paidUntil("premium", fromNow(-GRACE - HOUR)));
    expect(await plan()).toMatchObject({ state: "ended", storageGb: 0 });
    expect(await premium()).toBe(false);

    // A plan the person canceled ends at its date, with no grace.
    date = fromNow(DAY);
    await operator.set("users", person.userId, paidUntil("premium", date, false));
    expect(await plan()).toMatchObject({ state: "active", renews: false });
    expect(moment((await plan()).endsAt)).toBe(moment(date));
    expect(await premium()).toBe(true);
    await operator.set("users", person.userId, paidUntil("premium", fromNow(-HOUR), false));
    expect(await plan()).toMatchObject({ state: "ended", renews: false });
    expect(await premium()).toBe(false);

    // An offer's free months read as a trial does, and say why.
    date = fromNow(90 * DAY);
    await operator.set("users", person.userId, freeUntil("premium", date, "offer"));
    expect(await plan()).toMatchObject({ state: "trial", freeWhy: "offer", storageGb: 5 });
    expect(await premium()).toBe(true);

    // A plan paid for while it's still free is active, and keeps the date
    // the free time ran to.
    await operator.set("users", person.userId, {
      ...paidUntil("premium", fromNow(30 * DAY)),
      freeUntil: date,
      freeWhy: "offer",
    });
    expect(await plan()).toMatchObject({ state: "active", freeWhy: "offer" });

    // With no end date at all.
    await operator.set("users", person.userId, { plan: "premium", standing: "open", renews: true });
    expect(await plan()).toMatchObject({ state: "active", until: null, renews: true, endsAt: null });
    expect(await premium()).toBe(true);

    // The row removed: Free, as someone who never had one.
    expect((await operator.remove("users", person.userId)).status).toBe(200);
    profile = await profileOf(api, person);
    expect(profile.premium).toBe(false);
    expect(profile.keykeeperPlan).toEqual(noPlan("free", true));
    expect((await operator.remove("users", person.userId)).status).toBe(404);
  });

  test("a new organization gets 30 days of Business from the moment it's made, and one found with no plan gets them then", async ({
    request,
  }) => {
    const api = new Api(request);
    const owner = await api.account("plans-trial-owner");
    const member = await api.account("plans-trial-member");
    const before = Date.now();
    const orgId = await api.organization(owner, "Plans Trial Org");
    const after = Date.now();
    await api.addMember(owner, orgId, member, "user");

    // The server wrote it, with nothing asked and nothing paid.
    const written = (await operator.read("organizations", orgId)).body;
    expect(written.state).toBe("trial");
    expect(written.plan).toMatchObject({
      plan: "business",
      freeWhy: "trial",
      standing: "none",
      until: null,
      renews: false,
      setBy: "server",
    });
    const freeUntil = moment(written.plan.freeUntil)!;
    // PLAN_TRIAL_DAYS as the server ships it: 30 days from the moment it's made.
    expect(freeUntil).toBeGreaterThanOrEqual(Math.floor(before / 1000) * 1000 + TRIAL);
    expect(freeUntil).toBeLessThanOrEqual(after + TRIAL);

    for (const who of [owner, member]) {
      const profile = await profileOf(api, who);
      expect(profile.premium).toBe(false);
      expect(profile.premiumFromOrganization).toBe(true);
      const org = profile.organizations.find((o: { id: string }) => o.id === orgId);
      expect(org.usersGetPremium).toBe(true);
      expect(org.maxStorageGb).toBe(ORG_STORAGE_MIN_GB);
      expect(org.seats).toBeNull();
      expect(org.productTierType).toBe(3);
      expect(org.enabled).toBe(true);
      expect(org.usePolicies).toBe(true);
      expect(org.useSso).toBe(true);
      expect(org.keykeeperPlan).toMatchObject({ plan: "business", state: "trial", storageGb: ORG_STORAGE_MIN_GB, canManage: who === owner });
    }
    // Its owner is told the dates, and when it ends: when its free time does.
    const plan = (await orgOf(api, owner, orgId)).keykeeperPlan;
    expect(plan).toMatchObject({ freeWhy: "trial", until: null, renews: false });
    expect(moment(plan.freeUntil)).toBe(freeUntil);
    expect(moment(plan.endsAt)).toBe(freeUntil);
    // A member is told only what they get.
    expect((await orgOf(api, member, orgId)).keykeeperPlan).toMatchObject({ freeUntil: null, endsAt: null });

    // An organization found with no plan (here, its row removed) gets one
    // from that moment, so turning enforcement on never ends anything at once.
    expect((await operator.remove("organizations", orgId)).status).toBe(200);
    const found = Date.now();
    const again = await orgOf(api, member, orgId);
    expect(again.keykeeperPlan).toMatchObject({ plan: "business", state: "trial" });
    expect(again.usersGetPremium).toBe(true);
    const rewritten = (await operator.read("organizations", orgId)).body.plan;
    expect(rewritten.setBy).toBe("server");
    expect(moment(rewritten.freeUntil)).toBeGreaterThanOrEqual(Math.floor(found / 1000) * 1000 + TRIAL);

    // Nobody gets a trial of Premium: Free is how a person tries PassBundle.
    expect((await operator.read("users", owner.userId)).body.plan).toBeNull();
    expect((await profileOf(api, owner)).keykeeperPlan).toEqual({ ...noPlan("free", true), storageGb: 5 });
  });

  test("a new MSP's pool gets 60 days, which cover its clients, and a client that leaves gets 30 days of its own from then", async ({
    request,
  }) => {
    test.setTimeout(120_000);
    const api = new Api(request);
    const admin = await api.account("plans-trial-msp-admin");
    const before = Date.now();
    const mspId = await api.msp(admin, "Plans Trial MSP");
    const after = Date.now();
    const clientId = await api.client(admin, mspId, "Plans Trial Client");
    const clientOwner = await api.account("plans-trial-client-owner");
    await api.addMember(admin, clientId, clientOwner, "owner");

    const pool = await api.call(admin, "GET", `/api/keykeeper/plan?msp=${mspId}`);
    expect(pool.status).toBe(200);
    expect(pool.body).toMatchObject({ plan: "msp", state: "trial", freeWhy: "trial", until: null, storageGb: null });
    const freeUntil = moment(pool.body.freeUntil)!;
    // PLAN_MSP_TRIAL_DAYS as the server ships it: 60 days from the moment it's made.
    expect(freeUntil).toBeGreaterThanOrEqual(Math.floor(before / 1000) * 1000 + MSP_TRIAL);
    expect(freeUntil).toBeLessThanOrEqual(after + MSP_TRIAL);
    expect(moment(pool.body.endsAt)).toBe(freeUntil);
    expect((await profileOf(api, admin)).premiumFromOrganization).toBe(true);
    // The client is the pool's, and has no row of its own.
    expect((await operator.read("organizations", clientId)).body).toMatchObject({
      plan: null,
      state: "trial",
      coveredBy: { id: mspId, name: "Plans Trial MSP" },
    });
    expect((await orgOf(api, clientOwner, clientId)).keykeeperPlan).toMatchObject({
      plan: "msp",
      state: "trial",
      coveredBy: { id: mspId, name: "Plans Trial MSP" },
      canManage: false,
    });

    // An MSP found with no plan (here, its pool's row removed) gets its 60
    // days from that moment.
    expect((await operator.remove("msps", mspId)).status).toBe(200);
    const found = Date.now();
    const again = await api.call(admin, "GET", `/api/keykeeper/plan?msp=${mspId}`);
    expect(again.body).toMatchObject({ plan: "msp", state: "trial", freeWhy: "trial" });
    expect(moment(again.body.freeUntil)).toBeGreaterThanOrEqual(Math.floor(found / 1000) * 1000 + MSP_TRIAL);
    expect(moment(again.body.freeUntil)).toBeLessThanOrEqual(Date.now() + MSP_TRIAL);

    // The pool ends; the client leaves its MSP, and from that moment has
    // 30 days of its own to make its own arrangement.
    await operator.set("msps", mspId, paidUntil("msp", fromNow(-10 * DAY), false));
    expect((await orgOf(api, clientOwner, clientId)).keykeeperPlan.state).toBe("ended");
    const left = Date.now();
    const removed = await api.call(clientOwner, "DELETE", `/api/keykeeper/organizations/${clientId}/msp`);
    expect(removed.status, JSON.stringify(removed.body)).toBe(200);
    const org = await orgOf(api, clientOwner, clientId);
    expect(org.usersGetPremium).toBe(true);
    expect(org.keykeeperPlan).toMatchObject({ plan: "business", state: "trial", coveredBy: null, canManage: true });
    expect(moment(org.keykeeperPlan.freeUntil)).toBeGreaterThanOrEqual(Math.floor(left / 1000) * 1000 + TRIAL);
    expect(moment(org.keykeeperPlan.freeUntil)).toBeLessThanOrEqual(Date.now() + TRIAL);
    expect((await operator.read("organizations", clientId)).body.plan).toMatchObject({ freeWhy: "trial", setBy: "server" });
  });

  test("Business covers every member while it's in effect, and tells only its owners the dates", async ({
    request,
  }) => {
    const api = new Api(request);
    const owner = await api.account("plans-biz-owner");
    const admin = await api.account("plans-biz-admin");
    const member = await api.account("plans-biz-member");
    const waiting = await api.account("plans-biz-waiting");
    const revoked = await api.account("plans-biz-revoked");
    const orgId = await api.organization(owner, "Plans Business Org");
    await api.addMember(owner, orgId, admin, "admin");
    await api.addMember(owner, orgId, member, "user");
    // Joined, and not confirmed yet: a seat all the same.
    await api.addMember(owner, orgId, waiting, "user", { confirm: false });
    // Revoked: no seat.
    const revokedId = await api.addMember(owner, orgId, revoked, "user");
    const revoking = await api.call(owner, "PUT", `/api/organizations/${orgId}/users/${revokedId}/revoke`);
    expect(revoking.status, JSON.stringify(revoking.body)).toBe(200);

    const date = fromNow(30 * DAY);
    const written = await operator.set("organizations", orgId, paidUntil("business", date));
    expect(written.state).toBe("active");
    expect(written.plan.plan).toBe("business");

    // Its owner: everything about the plan.
    let org = await orgOf(api, owner, orgId);
    expect(org.usersGetPremium).toBe(true);
    // 1 GB a seat, and never less than 5.
    expect(org.maxStorageGb).toBe(5);
    expect(org.seats).toBeNull();
    expect(org.productTierType).toBe(3);
    expect(org.enabled).toBe(true);
    expect(org.usePolicies).toBe(true);
    expect(org.useSso).toBe(true);
    expect(org.useCustomPermissions).toBe(true);
    expect(org.useApi).toBe(true);
    expect(org.keykeeperPlan).toMatchObject({
      enforced: true,
      plan: "business",
      state: "active",
      freeUntil: null,
      freeWhy: null,
      renews: true,
      storageGb: 5,
      people: null,
      coveredBy: null,
      canManage: true,
      canPay: false,
    });
    expect(moment(org.keykeeperPlan.until)).toBe(moment(date));
    expect(moment(org.keykeeperPlan.endsAt)).toBe(moment(date)! + GRACE);
    const asked = await api.call(owner, "GET", `/api/keykeeper/plan?organization=${orgId}`);
    expect(asked).toEqual({ status: 200, body: org.keykeeperPlan });

    // Everyone else who has joined: what they get, and no more.
    const covered = {
      enforced: true,
      plan: "business",
      state: "active",
      freeUntil: null,
      freeWhy: null,
      until: null,
      renews: null,
      endsAt: null,
      storageGb: 5,
      people: null,
      coveredBy: null,
      canManage: false,
      canPay: false,
      ownersOnlyFrom: null,
      sharedItemsOpen: true,
    };
    for (const who of [admin, member]) {
      const profile = await profileOf(api, who);
      // Premium's features come from the organization, not a plan of their own.
      expect(profile.premium).toBe(false);
      expect(profile.premiumFromOrganization).toBe(true);
      expect(profile.keykeeperPlan).toEqual({ ...noPlan("free", true), storageGb: 5 });
      org = profile.organizations.find((o: { id: string }) => o.id === orgId);
      expect(org.usersGetPremium).toBe(true);
      expect(org.maxStorageGb).toBe(5);
      expect(org.enabled).toBe(true);
      expect(org.keykeeperPlan).toEqual(covered);
    }
    let profile = await profileOf(api, waiting);
    expect(profile.premium).toBe(false);
    expect(profile.premiumFromOrganization).toBe(true);
    expect(profile.keykeeperPlan).toEqual({ ...noPlan("free", true), storageGb: 5 });
    profile = await profileOf(api, revoked);
    expect(profile.premium).toBe(false);
    expect(profile.premiumFromOrganization).toBe(false);
    expect(profile.keykeeperPlan).toEqual(noPlan("free", true));

    // Payment is due: the owner is told, and to everyone else it's as it was.
    await operator.set("organizations", orgId, paidUntil("business", fromNow(-DAY)));
    org = await orgOf(api, owner, orgId);
    expect(org.usersGetPremium).toBe(true);
    expect(org.maxStorageGb).toBe(5);
    expect(org.keykeeperPlan).toMatchObject({ state: "paymentDue", renews: true, canManage: true });
    org = await orgOf(api, member, orgId);
    expect(org.usersGetPremium).toBe(true);
    expect(org.keykeeperPlan).toEqual(covered);
    expect((await profileOf(api, member)).premiumFromOrganization).toBe(true);

    // Past the grace days it has ended. The organization stays enabled, so
    // everyone can still open it and get everything out.
    await operator.set("organizations", orgId, paidUntil("business", fromNow(-GRACE - HOUR)));
    for (const who of [owner, admin, member]) {
      profile = await profileOf(api, who);
      expect(profile.premium).toBe(false);
      expect(profile.premiumFromOrganization).toBe(false);
      expect(profile.keykeeperPlan).toEqual(noPlan("free", true));
      org = profile.organizations.find((o: { id: string }) => o.id === orgId);
      expect(org.usersGetPremium).toBe(false);
      expect(org.maxStorageGb).toBe(0);
      expect(org.seats).toBeNull();
      expect(org.productTierType).toBe(3);
      expect(org.enabled).toBe(true);
      expect(org.usePolicies).toBe(true);
      expect(org.keykeeperPlan).toMatchObject({
        plan: "business",
        state: "ended",
        storageGb: 0,
        canManage: who === owner,
        canPay: false,
      });
    }

    // Someone with a plan of their own keeps it whatever the organization's does.
    await operator.set("users", member.userId, paidUntil("premium", fromNow(30 * DAY)));
    profile = await profileOf(api, member);
    expect(profile.premium).toBe(true);
    expect(profile.premiumFromOrganization).toBe(false);
    expect(profile.keykeeperPlan).toMatchObject({ plan: "premium", state: "active", storageGb: 5 });
  });

  test("someone in two organizations is covered while either's plan is in effect", async ({ request }) => {
    const api = new Api(request);
    const ownerA = await api.account("plans-two-owner-a");
    const ownerB = await api.account("plans-two-owner-b");
    const member = await api.account("plans-two-member");
    const ended = await api.organization(ownerA, "Plans Two Ended");
    const running = await api.organization(ownerB, "Plans Two Running");
    await api.addMember(ownerA, ended, member, "user");
    await api.addMember(ownerB, running, member, "user");
    await operator.set("organizations", ended, paidUntil("business", fromNow(-DAY), false));
    await operator.set("organizations", running, paidUntil("business", fromNow(DAY)));

    let profile = await profileOf(api, member);
    expect(profile.premiumFromOrganization).toBe(true);
    const byId = Object.fromEntries(profile.organizations.map((o: { id: string }) => [o.id, o]));
    expect(byId[ended].usersGetPremium).toBe(false);
    expect(byId[ended].keykeeperPlan.state).toBe("ended");
    expect(byId[running].usersGetPremium).toBe(true);
    expect(byId[running].keykeeperPlan.state).toBe("active");

    await operator.set("organizations", running, paidUntil("business", fromNow(-DAY), false));
    profile = await profileOf(api, member);
    expect(profile.premiumFromOrganization).toBe(false);
    // The first organization's owner was never in the second.
    expect((await profileOf(api, ownerA)).premiumFromOrganization).toBe(false);
  });

  test("a family's organization has six places and none of the company features", async ({ request }) => {
    const api = new Api(request);
    const owner = await api.account("plans-family-owner");
    const member = await api.account("plans-family-member");
    const orgId = await api.organization(owner, "Plans Family");
    await api.addMember(owner, orgId, member, "user");

    await operator.set("organizations", orgId, paidUntil("families", fromNow(30 * DAY)));
    for (const who of [owner, member]) {
      const profile = await profileOf(api, who);
      expect(profile.premium).toBe(false);
      expect(profile.premiumFromOrganization).toBe(true);
      const org = profile.organizations.find((o: { id: string }) => o.id === orgId);
      expect(org.usersGetPremium).toBe(true);
      expect(org.maxStorageGb).toBe(5);
      expect(org.seats).toBe(6);
      expect(org.productTierType).toBe(1);
      expect(org.enabled).toBe(true);
      for (const feature of companyFeatures) {
        expect(org[feature], feature).toBe(false);
      }
      expect(org.keykeeperPlan).toMatchObject({
        enforced: true,
        plan: "families",
        state: "active",
        storageGb: 5,
        people: 6,
        coveredBy: null,
        canManage: who === owner,
        canPay: false,
      });
    }

    // Ended: still a family's, still enabled, and nobody is covered.
    await operator.set("organizations", orgId, paidUntil("families", fromNow(-DAY), false));
    const profile = await profileOf(api, member);
    expect(profile.premiumFromOrganization).toBe(false);
    const org = profile.organizations.find((o: { id: string }) => o.id === orgId);
    expect(org.usersGetPremium).toBe(false);
    expect(org.maxStorageGb).toBe(0);
    expect(org.seats).toBe(6);
    expect(org.productTierType).toBe(1);
    expect(org.enabled).toBe(true);
    expect(org.usePolicies).toBe(false);
    expect(org.keykeeperPlan).toMatchObject({ plan: "families", state: "ended", storageGb: 0, people: 6 });
  });

  test("an MSP's pool covers its staff and each client, whatever plan a client has of its own", async ({
    request,
  }) => {
    test.setTimeout(120_000);
    const api = new Api(request);
    const admin = await api.account("plans-msp-admin");
    const mspId = await api.msp(admin, "Plans MSP");
    const clientId = await api.client(admin, mspId, "Plans Client");
    const tech = await api.account("plans-msp-tech");
    await api.addStaff(admin, mspId, tech, "technician");
    const clientOwner = await api.account("plans-client-owner");
    await api.addMember(admin, clientId, clientOwner, "owner");
    const clientMember = await api.account("plans-client-member");
    await api.addMember(admin, clientId, clientMember, "user");
    const coveredBy = { id: mspId, name: "Plans MSP" };

    // The pool's trial, from when the MSP was made: the client is the MSP's
    // all the same.
    let org = await orgOf(api, clientOwner, clientId);
    expect(org.usersGetPremium).toBe(true);
    expect(org.enabled).toBe(true);
    expect(org.keykeeperPlan).toMatchObject({ plan: "msp", state: "trial", coveredBy, canManage: false });
    expect((await profileOf(api, tech)).premiumFromOrganization).toBe(true);
    let pool = await api.call(admin, "GET", `/api/keykeeper/plan?msp=${mspId}`);
    expect(pool.body).toMatchObject({ plan: "msp", state: "trial", freeWhy: "trial", storageGb: null, canManage: true });

    // The pool, paid for as it goes.
    const written = await operator.set("msps", mspId, open("msp"));
    expect(written.state).toBe("active");
    expect(written.plan).toMatchObject({ plan: "msp", standing: "open", until: null, renews: true, billed: "by_the_day" });
    pool = await api.call(admin, "GET", `/api/keykeeper/plan?msp=${mspId}`);
    expect(pool).toEqual({
      status: 200,
      body: {
        enforced: true,
        plan: "msp",
        state: "active",
        freeUntil: null,
        freeWhy: null,
        until: null,
        renews: true,
        endsAt: null,
        // A pool has no storage of its own: each client has.
        storageGb: null,
        people: null,
        coveredBy: null,
        canManage: true,
        canPay: false,
        ownersOnlyFrom: null,
        sharedItemsOpen: true,
      },
    });

    // Its staff have Premium's features, with or without a place in a client.
    for (const who of [admin, tech]) {
      const profile = await profileOf(api, who);
      expect(profile.premium).toBe(false);
      expect(profile.premiumFromOrganization).toBe(true);
      expect(profile.keykeeperPlan).toEqual({ ...noPlan("free", true), storageGb: 5 });
    }

    // The client's people are covered by it, and none of them manages it:
    // not even the client's own owner.
    const covered = {
      enforced: true,
      plan: "msp",
      state: "active",
      freeUntil: null,
      freeWhy: null,
      until: null,
      renews: null,
      endsAt: null,
      storageGb: 5,
      people: null,
      coveredBy,
      canManage: false,
      canPay: false,
      ownersOnlyFrom: null,
      sharedItemsOpen: true,
    };
    for (const who of [clientOwner, clientMember]) {
      const profile = await profileOf(api, who);
      expect(profile.premium).toBe(false);
      expect(profile.premiumFromOrganization).toBe(true);
      org = profile.organizations.find((o: { id: string }) => o.id === clientId);
      expect(org.usersGetPremium).toBe(true);
      expect(org.maxStorageGb).toBe(5);
      expect(org.seats).toBeNull();
      expect(org.productTierType).toBe(3);
      expect(org.enabled).toBe(true);
      expect(org.usePolicies).toBe(true);
      expect(org.keykeeperPlan).toEqual(covered);
    }
    // The MSP's admin manages what covers the client.
    org = await orgOf(api, admin, clientId);
    expect(org.keykeeperPlan).toEqual({ ...covered, renews: true, canManage: true });
    const asked = await api.call(admin, "GET", `/api/keykeeper/plan?organization=${clientId}`);
    expect(asked).toEqual({ status: 200, body: org.keykeeperPlan });

    // A plan of the client's own, long ended, is kept and ignored while it's
    // a client.
    const own = await operator.set("organizations", clientId, paidUntil("business", fromNow(-60 * DAY), false));
    expect(own.plan.plan).toBe("business");
    expect(own.state).toBe("active");
    expect(own.coveredBy).toEqual(coveredBy);
    org = await orgOf(api, clientMember, clientId);
    expect(org.usersGetPremium).toBe(true);
    expect(org.keykeeperPlan).toEqual(covered);

    // The pool ends: its staff and its clients' people are no longer covered,
    // and the client stays open.
    await operator.set("msps", mspId, { plan: "msp", standing: "none", renews: false });
    for (const who of [admin, tech, clientOwner, clientMember]) {
      const profile = await profileOf(api, who);
      expect(profile.premiumFromOrganization).toBe(false);
      expect(profile.keykeeperPlan).toEqual(noPlan("free", true));
    }
    org = await orgOf(api, clientMember, clientId);
    expect(org.usersGetPremium).toBe(false);
    expect(org.maxStorageGb).toBe(0);
    expect(org.enabled).toBe(true);
    // Once ended, everyone in it is told when only its own owners open its
    // shared items: 30 days on.
    expect(org.keykeeperPlan).toEqual({ ...covered, state: "ended", storageGb: 0, ownersOnlyFrom: expect.any(String) });

    // The pool is paid for again, and the client leaves: from that moment
    // the pool isn't the client's, and the plan it has of its own is, which
    // its own owner manages, with 30 days on it to make its own arrangement.
    await operator.set("msps", mspId, open("msp"));
    expect((await orgOf(api, clientMember, clientId)).usersGetPremium).toBe(true);
    const left = await api.call(clientOwner, "DELETE", `/api/keykeeper/organizations/${clientId}/msp`);
    expect(left.status, JSON.stringify(left.body)).toBe(200);
    for (const who of [clientOwner, clientMember]) {
      const profile = await profileOf(api, who);
      expect(profile.premiumFromOrganization).toBe(true);
      org = profile.organizations.find((o: { id: string }) => o.id === clientId);
      expect(org.usersGetPremium).toBe(true);
      expect(org.maxStorageGb).toBe(5);
      expect(org.enabled).toBe(true);
      expect(org.keykeeperPlan).toMatchObject({
        plan: "business",
        state: "trial",
        storageGb: 5,
        coveredBy: null,
        canManage: who === clientOwner,
        canPay: false,
      });
    }
    expect((await api.call(clientOwner, "GET", `/api/keykeeper/plan?organization=${clientId}`)).status).toBe(200);
    expect((await api.call(admin, "GET", `/api/keykeeper/plan?organization=${clientId}`)).status).toBe(404);
    const ownNow = (await operator.read("organizations", clientId)).body;
    expect(ownNow).toMatchObject({ state: "trial", coveredBy: null });
    // Its own row, long ended, is the one it has: with the 30 days on it.
    expect(ownNow.plan).toMatchObject({ plan: "business", standing: "until", freeWhy: "trial", setBy: "server" });
    // The MSP's staff are still the pool's.
    expect((await profileOf(api, tech)).premiumFromOrganization).toBe(true);
    expect((await profileOf(api, admin)).premiumFromOrganization).toBe(true);
  });

  test("a plan that changes tells the people it reaches to sync, and nobody else", async ({ request }) => {
    test.setTimeout(120_000);
    const api = new Api(request);
    const person = await api.account("plans-notice-person");
    const owner = await api.account("plans-notice-owner");
    const member = await api.account("plans-notice-member");
    const orgId = await api.organization(owner, "Plans Notice Org");
    await api.addMember(owner, orgId, member, "user");
    const admin = await api.account("plans-notice-admin");
    const mspId = await api.msp(admin, "Plans Notice MSP");
    const clientId = await api.client(admin, mspId, "Plans Notice Client");
    const tech = await api.account("plans-notice-tech");
    await api.addStaff(admin, mspId, tech, "technician");
    const clientMember = await api.account("plans-notice-client-member");
    await api.addMember(admin, clientId, clientMember, "user");
    const bystander = await api.account("plans-notice-bystander");

    const everyone = { person, owner, member, admin, tech, clientMember, bystander };
    type Name = keyof typeof everyone;
    const names = Object.keys(everyone) as Name[];
    const open_: Partial<Record<Name, Awaited<ReturnType<typeof listen>>>> = {};
    try {
      for (const name of names) {
        open_[name] = await listen(plansServerPort, everyone[name]);
      }
      const heard = (name: Name) => open_[name]!.syncs();
      const revisions = async () => {
        const all = {} as Record<Name, number>;
        for (const name of names) {
          all[name] = await revisionOf(api, everyone[name]);
        }
        return all;
      };
      /** After a change: these people were told to sync, once more each, and nobody else's account moved. */
      const expectTold = async (before: Record<Name, number>, heardBefore: Record<Name, number>, told: Name[]) => {
        const after = await revisions();
        for (const name of names) {
          if (told.includes(name)) {
            expect(after[name], `${name}'s account changed`).toBeGreaterThan(before[name]);
            await expect.poll(() => heard(name), { message: `${name} is told to sync` }).toBe(heardBefore[name] + 1);
          } else {
            expect(after[name], `${name}'s account didn't change`).toBe(before[name]);
          }
        }
        for (const name of names.filter((n) => !told.includes(n))) {
          expect(heard(name), `${name} isn't told to sync`).toBe(heardBefore[name]);
        }
      };
      const heardNow = () => Object.fromEntries(names.map((name) => [name, heard(name)])) as Record<Name, number>;

      // A person's own plan: that person.
      let before = await revisions();
      let heardBefore = heardNow();
      await operator.set("users", person.userId, paidUntil("premium", fromNow(30 * DAY)));
      await expectTold(before, heardBefore, ["person"]);

      // An organization's: everyone who has joined it.
      before = await revisions();
      heardBefore = heardNow();
      await operator.set("organizations", orgId, paidUntil("business", fromNow(30 * DAY)));
      await expectTold(before, heardBefore, ["owner", "member"]);

      // An MSP's pool: its staff, and the people of each client.
      before = await revisions();
      heardBefore = heardNow();
      await operator.set("msps", mspId, open("msp"));
      await expectTold(before, heardBefore, ["admin", "tech", "clientMember"]);

      // A plan removed is a change too.
      before = await revisions();
      heardBefore = heardNow();
      expect((await operator.remove("organizations", orgId)).status).toBe(200);
      await expectTold(before, heardBefore, ["owner", "member"]);

      expect(heard("bystander")).toBe(0);
    } finally {
      for (const listener of Object.values(open_)) {
        listener?.close();
      }
    }
  });

  test("nobody but the operator writes a plan", async ({ request }) => {
    test.setTimeout(120_000);
    const api = new Api(request);
    const person = await api.account("plans-write-person");
    const owner = await api.account("plans-write-owner");
    const orgId = await api.organization(owner, "Plans Write Org");
    const admin = await api.account("plans-write-admin");
    const mspId = await api.msp(admin, "Plans Write MSP");

    const plans: [Kind, string, PlanData][] = [
      ["users", person.userId, paidUntil("premium", fromNow(30 * DAY))],
      ["users", owner.userId, paidUntil("premium", fromNow(30 * DAY))],
      ["organizations", orgId, paidUntil("business", fromNow(30 * DAY))],
      ["msps", mspId, open("msp")],
    ];
    // The operator's route takes the admin page's sign-in and nothing else:
    // not a signed-in person's token, whoever they are, for their own plan
    // or anyone's.
    for (const who of [null, person, owner, admin]) {
      for (const [kind, id, plan] of plans) {
        expect((await api.call(who, "POST", `/admin/plans/${kind}/${id}`, plan)).status).toBe(401);
        expect((await api.call(who, "POST", `/admin/plans/${kind}/${id}/remove`, {})).status).toBe(401);
        expect((await api.call(who, "GET", `/admin/plans/${kind}/${id}`)).status).toBe(401);
      }
    }
    // And the API a signed-in person uses has no way to write one at all.
    for (const who of [person, owner, admin]) {
      for (const method of ["POST", "PUT", "DELETE"] as const) {
        for (const query of ["", `?organization=${orgId}`, `?msp=${mspId}`]) {
          const answer = await api.call(who, method, `/api/keykeeper/plan${query}`, plans[0][2]);
          expect(answer.status, `${method} /api/keykeeper/plan${query}`).toBe(404);
        }
      }
    }

    // Nothing was written: the people have no plan, and the organization
    // and the MSP have the trials the server gave them when they were made.
    for (const [kind, id] of plans) {
      const read = (await operator.read(kind, id)).body;
      if (kind === "users") {
        expect(read).toEqual({ enforced: true, plan: null, state: null, coveredBy: null });
      } else {
        expect(read.state).toBe("trial");
        expect(read.plan).toMatchObject({ freeWhy: "trial", standing: "none", setBy: "server" });
      }
    }
    expect((await profileOf(api, person)).premium).toBe(false);
    expect((await orgOf(api, owner, orgId)).keykeeperPlan.state).toBe("trial");
  });

  test("a plan is read only by whoever manages it, and anyone else is told it isn't there", async ({ request }) => {
    test.setTimeout(180_000);
    const api = new Api(request);
    // An organization of its own: its owner manages its plan.
    const owner = await api.account("plans-read-owner");
    const orgId = await api.organization(owner, "Plans Read Org");
    const orgAdmin = await api.account("plans-read-org-admin");
    await api.addMember(owner, orgId, orgAdmin, "admin");
    const manager = await api.account("plans-read-manager");
    await api.addMember(owner, orgId, manager, "manager");
    const member = await api.account("plans-read-member");
    await api.addMember(owner, orgId, member, "user");
    // An owner who hasn't been confirmed isn't one yet.
    const unconfirmed = await api.account("plans-read-unconfirmed");
    await api.addMember(owner, orgId, unconfirmed, "owner", { confirm: false });
    // An MSP and its client: the MSP's admins manage the pool and what covers
    // the client.
    const mspAdmin = await api.account("plans-read-msp-admin");
    const mspId = await api.msp(mspAdmin, "Plans Read MSP");
    const clientId = await api.client(mspAdmin, mspId, "Plans Read Client");
    const tech = await api.account("plans-read-tech");
    await api.addStaff(mspAdmin, mspId, tech, "technician");
    const clientOwner = await api.account("plans-read-client-owner");
    await api.addMember(mspAdmin, clientId, clientOwner, "owner");
    const outsider = await api.account("plans-read-outsider");
    // Another organization's owner manages that one, and no other.
    const otherOwner = await api.account("plans-read-other-owner");
    const otherOrgId = await api.organization(otherOwner, "Plans Read Other");

    await operator.set("organizations", orgId, paidUntil("business", fromNow(30 * DAY)));
    await operator.set("organizations", otherOrgId, paidUntil("business", fromNow(30 * DAY)));
    await operator.set("msps", mspId, open("msp"));

    const everyone = { owner, orgAdmin, manager, member, unconfirmed, mspAdmin, tech, clientOwner, outsider, otherOwner };
    type Name = keyof typeof everyone;
    const allowed: [string, Name[]][] = [
      [`?organization=${orgId}`, ["owner"]],
      [`?organization=${otherOrgId}`, ["otherOwner"]],
      [`?organization=${clientId}`, ["mspAdmin"]],
      [`?msp=${mspId}`, ["mspAdmin"]],
      // Nothing by these ids, or the wrong kind of id.
      [`?organization=${randomUUID()}`, []],
      [`?msp=${randomUUID()}`, []],
      [`?organization=${mspId}`, []],
      [`?msp=${orgId}`, []],
      [`?organization=${owner.userId}`, []],
    ];
    for (const [query, may] of allowed) {
      for (const name of Object.keys(everyone) as Name[]) {
        const answer = await api.call(everyone[name], "GET", `/api/keykeeper/plan${query}`);
        if (may.includes(name)) {
          expect(answer.status, `${name} ${query}`).toBe(200);
          expect(answer.body.canManage).toBe(true);
        } else {
          // Never 403, which would sign the web vault out, and the same
          // answer as for an id that doesn't exist.
          expect(answer, `${name} ${query}`).toEqual({
            status: 404,
            body: expect.objectContaining({ message: "Plan not found" }),
          });
        }
      }
    }

    // Everyone reads their own, and only by asking for nothing else.
    for (const name of Object.keys(everyone) as Name[]) {
      const own = await api.call(everyone[name], "GET", "/api/keykeeper/plan");
      expect(own.status, name).toBe(200);
      expect(own.body).toMatchObject({ enforced: true, plan: "free", canManage: true });
    }
    // Not signed in: sign in first.
    for (const query of ["", `?organization=${orgId}`, `?msp=${mspId}`]) {
      expect((await api.call(null, "GET", `/api/keykeeper/plan${query}`)).status).toBe(401);
    }
    // An organization or an MSP, not both.
    const both = await api.call(owner, "GET", `/api/keykeeper/plan?organization=${orgId}&msp=${mspId}`);
    expect(both.status).toBe(400);
  });

  test("the operator's route takes a plan that fits its owner and makes sense, and nothing else", async ({
    request,
  }) => {
    const api = new Api(request);
    const person = await api.account("plans-fits-person");
    const owner = await api.account("plans-fits-owner");
    const orgId = await api.organization(owner, "Plans Fits Org");
    const admin = await api.account("plans-fits-admin");
    const mspId = await api.msp(admin, "Plans Fits MSP");
    const soon = fromNow(30 * DAY);

    // Premium is a person's, Families and Business an organization's, and
    // the pool an MSP's.
    const fits: Record<Kind, string[]> = {
      users: ["premium"],
      organizations: ["families", "business"],
      msps: ["msp"],
    };
    const ids: Record<Kind, string> = { users: person.userId, organizations: orgId, msps: mspId };
    for (const kind of Object.keys(fits) as Kind[]) {
      for (const plan of ["premium", "families", "business", "msp"]) {
        const written = await operator.write(kind, ids[kind], paidUntil(plan, soon));
        expect(written.status, `${plan} for ${kind}: ${JSON.stringify(written.body)}`).toBe(
          fits[kind].includes(plan) ? 200 : 400,
        );
      }
    }

    // What doesn't make sense is refused, and the plan stays as it was.
    const before = (await operator.read("users", person.userId)).body;
    expect(before.plan).toMatchObject({ plan: "premium", standing: "until", renews: true, setBy: "operator" });
    const refused: unknown[] = [
      { plan: "enterprise", standing: "open", renews: true },
      { plan: "premium", standing: "paid", renews: true },
      { plan: "premium", standing: "until", renews: true },
      { plan: "premium", standing: "open", until: soon, renews: true },
      { plan: "premium", standing: "none", until: soon, renews: false },
      { plan: "premium", standing: "none", freeUntil: soon, renews: false },
      { plan: "premium", standing: "none", freeWhy: "trial", renews: false },
      { plan: "premium", standing: "none", freeUntil: soon, freeWhy: "gift", renews: false },
      { plan: "premium", standing: "until", until: "next month", renews: true },
      { plan: "premium", standing: "open", renews: true, billed: "in kind" },
    ];
    for (const data of refused) {
      const written = await operator.write("users", person.userId, data);
      expect(written.status, JSON.stringify(data)).toBe(400);
    }
    // A field the operator doesn't set, or something missing: not taken.
    const malformed: unknown[] = [
      { plan: "premium", standing: "open", renews: true, setBy: "provider" },
      { plan: "premium", standing: "open", renews: true, enabled: false },
      { plan: "premium", standing: "open" },
      { standing: "open", renews: true },
      {},
    ];
    for (const data of malformed) {
      const written = await operator.write("users", person.userId, data);
      expect(written.status, JSON.stringify(data)).toBe(422);
    }
    expect((await operator.read("users", person.userId)).body).toEqual(before);

    // Nobody and nothing by that name: not found.
    const plan = paidUntil("premium", soon);
    expect((await operator.read("users", randomUUID())).status).toBe(404);
    expect((await operator.write("users", randomUUID(), plan)).status).toBe(404);
    expect((await operator.write("organizations", randomUUID(), paidUntil("business", soon))).status).toBe(404);
    expect((await operator.write("msps", randomUUID(), open("msp"))).status).toBe(404);
    expect((await operator.remove("users", randomUUID())).status).toBe(404);
    expect((await operator.read("teams", person.userId)).status).toBe(404);
    expect((await operator.write("teams", person.userId, plan)).status).toBe(404);
    expect((await operator.remove("teams", person.userId)).status).toBe(404);
    // An id of another kind names nobody of this one.
    expect((await operator.write("users", orgId, plan)).status).toBe(404);
    expect((await operator.read("organizations", person.userId)).status).toBe(404);

    // A plan the operator sets again replaces the one before: there's one.
    const again = await operator.set("users", person.userId, freeUntil("premium", soon, "offer"));
    expect(again.plan).toMatchObject({ plan: "premium", freeWhy: "offer", standing: "none", until: null, renews: false });
    expect((await operator.read("users", person.userId)).body).toEqual(again);
    expect((await operator.remove("users", person.userId)).status).toBe(200);
    expect((await operator.read("users", person.userId)).body.plan).toBeNull();
  });

  test("a person's own items: Free attaches nothing, Premium up to its 5 GB, and after Premium every file still downloads, syncs, and can be removed", async ({
    request,
  }) => {
    test.setTimeout(120_000);
    const api = new Api(request);
    const files = new Files(request, api);
    const person = await api.account("plans-files-person");
    const itemId = await api.personalItem(person);
    const first = bytesOf(1000, 1);
    const second = bytesOf(2000, 2);

    // On Free, every way of adding a file is refused, and nothing is kept.
    expectRefused(await files.declare(person, itemId, first.length), ATTACHING_IS_PREMIUM);
    expectRefused(await files.attachInOne(person, itemId, first), ATTACHING_IS_PREMIUM);
    expectRefused(await files.attachInOne(person, itemId, first, "attachment-admin"), ATTACHING_IS_PREMIUM);
    expect(await files.inSync(person, itemId)).toEqual([]);
    // Nobody signed in is turned away before any plan is asked.
    expect((await files.declare(null, itemId, first.length)).status).toBe(401);
    expect((await files.attachInOne(null, itemId, first)).status).toBe(401);

    // Premium: both ways.
    await operator.set("users", person.userId, paidUntil("premium", fromNow(30 * DAY)));
    const firstId = await files.attach(person, itemId, first);
    const inOne = await files.attachInOne(person, itemId, second);
    expect(inOne.status, JSON.stringify(inOne.body)).toBe(200);
    const secondId = (await files.inSync(person, itemId)).find((id) => id !== firstId)!;

    // Its 5 GB: nine of the largest files leave too little room for a tenth.
    const large: string[] = [];
    for (let i = 0; i < 9; i += 1) {
      const declared = await files.declare(person, itemId, LARGEST);
      expect(declared.status, JSON.stringify(declared.body)).toBe(200);
      large.push(declared.body.attachmentId);
    }
    expectRefused(await files.declare(person, itemId, LARGEST), full("Your", "5 GB"));
    // A file that takes the place of one the same size adds nothing, and goes through.
    const replaced = await files.replace(person, itemId, firstId, first);
    expect(replaced.status, JSON.stringify(replaced.body)).toBe(200);
    const kept = await files.inSync(person, itemId);
    expect(kept).not.toContain(firstId);
    const movedId = kept.find((id) => id !== secondId && !large.includes(id))!;
    expect(await files.download(person, itemId, movedId)).toEqual(first);
    // Deleting makes room.
    expect((await files.remove(person, itemId, large.pop()!)).status).toBe(200);
    const again = await files.declare(person, itemId, LARGEST);
    expect(again.status, JSON.stringify(again.body)).toBe(200);
    large.push(again.body.attachmentId);

    // Premium ends: adding is refused again, a file that would replace one too,
    // and the one it would have replaced stays.
    await operator.set("users", person.userId, paidUntil("premium", fromNow(-60 * DAY), false));
    expectRefused(await files.declare(person, itemId, first.length), ATTACHING_IS_PREMIUM);
    expectRefused(await files.attachInOne(person, itemId, first), ATTACHING_IS_PREMIUM);
    expectRefused(await files.replace(person, itemId, movedId, first), ATTACHING_IS_PREMIUM);
    // Everything attached with Premium downloads, is in the sync the apps
    // export a vault from, and can be removed, though it's all over Free's
    // limit of nothing.
    expect(await files.download(person, itemId, movedId)).toEqual(first);
    expect(await files.download(person, itemId, secondId)).toEqual(second);
    expect(await files.inSync(person, itemId)).toEqual([movedId, secondId, ...large].sort());
    for (const id of [movedId, secondId, ...large]) {
      const removed = await files.remove(person, itemId, id);
      expect(removed.status, JSON.stringify(removed.body)).toBe(200);
    }
    expect(await files.inSync(person, itemId)).toEqual([]);
  });

  test("a shared item goes by its organization's plan, the sentence names the organization, and only someone who could add a file hears it", async ({
    request,
  }) => {
    test.setTimeout(180_000);
    const api = new Api(request);
    const files = new Files(request, api);
    const owner = await api.account("plans-shared-owner");
    const admin = await api.account("plans-shared-admin");
    const manager = await api.account("plans-shared-manager");
    const editor = await api.account("plans-shared-editor");
    const viewer = await api.account("plans-shared-viewer");
    const outsider = await api.account("plans-shared-outsider");
    const orgId = await api.organization(owner, "Plans Shared Org");
    const collectionId = await api.collection(owner, orgId);
    await api.addMember(owner, orgId, admin, "admin");
    const managerId = await api.addMember(owner, orgId, manager, "manager");
    const editorId = await api.addMember(owner, orgId, editor, "user");
    const viewerId = await api.addMember(owner, orgId, viewer, "user");
    await share(api, owner, orgId, collectionId, [
      [managerId, "edit"],
      [editorId, "edit"],
      [viewerId, "view"],
    ]);
    // Another organization's owner, with a plan in effect of its own.
    const elsewhere = await api.organization(outsider, "Plans Shared Elsewhere");
    await operator.set("organizations", elsewhere, paidUntil("business", fromNow(30 * DAY)));
    const itemId = await api.orgItem(owner, orgId, collectionId);
    const canAdd = [owner, admin, manager, editor];
    const cannot = [viewer, outsider];
    const data = bytesOf(1000, 4);
    const theirs = (size: string) => full("Plans Shared Org's", size);

    // A plan that has ended: refused for everyone who could add a file, even
    // someone with Premium of their own.
    await operator.set("users", editor.userId, paidUntil("premium", fromNow(30 * DAY)));
    // Within its first 30 days after: everyone still opens its items.
    await operator.set("organizations", orgId, paidUntil("business", fromNow(-10 * DAY), false));
    for (const who of canAdd) {
      expectRefused(await files.declare(who, itemId, data.length), ORGANIZATION_ENDED);
      expectRefused(await files.attachInOne(who, itemId, data, "attachment-admin"), ORGANIZATION_ENDED);
    }
    // Anyone else hears what they always have, and nothing about a plan.
    for (const who of cannot) {
      expectRefused(await files.declare(who, itemId, data.length), NOT_WRITABLE);
      expectRefused(await files.attachInOne(who, itemId, data), NOT_WRITABLE);
    }
    expect((await files.declare(null, itemId, data.length)).status).toBe(401);

    // Business: every one of them adds a file, and nobody else does.
    await operator.set("organizations", orgId, paidUntil("business", fromNow(30 * DAY)));
    const attached: string[] = [];
    for (const who of canAdd) {
      attached.push(await files.attach(who, itemId, data));
    }
    for (const who of cannot) {
      expectRefused(await files.declare(who, itemId, data.length), NOT_WRITABLE);
    }

    // Five people, so the least an organization gets: 5 GB, whatever anyone's
    // own plan gives.
    const large: string[] = [];
    const fill = async (count: number) => {
      for (let i = 0; i < count; i += 1) {
        const declared = await files.declare(owner, itemId, LARGEST);
        expect(declared.status, JSON.stringify(declared.body)).toBe(200);
        large.push(declared.body.attachmentId);
      }
    };
    await fill(9);
    for (const who of canAdd) {
      expectRefused(await files.declare(who, itemId, LARGEST), theirs("5 GB"));
    }
    // 1 GB a person: two more people, 7 GB.
    for (const name of ["plans-shared-sixth", "plans-shared-seventh"]) {
      await api.addMember(owner, orgId, await api.account(name), "user");
    }
    await fill(4);
    expectRefused(await files.declare(owner, itemId, LARGEST), theirs("7 GB"));

    // A file whose record was made while the plan was in effect, and which
    // arrives after it ends.
    const waiting = await files.declare(editor, itemId, data.length);
    expect(waiting.status, JSON.stringify(waiting.body)).toBe(200);

    // The plan ends: nothing new, for anyone. Within its first 30 days, so
    // everyone still opens its items.
    await operator.set("organizations", orgId, paidUntil("business", fromNow(-10 * DAY), false));
    for (const who of canAdd) {
      expectRefused(await files.declare(who, itemId, data.length), ORGANIZATION_ENDED);
      expectRefused(await files.attachInOne(who, itemId, data), ORGANIZATION_ENDED);
    }
    // Its upload is refused, and its record goes with the refusal (DESIGN.md,
    // "An item's files: never lost or left half made").
    expectRefused(await files.upload(editor, itemId, waiting.body.attachmentId, data), ORGANIZATION_ENDED);
    for (const who of cannot) {
      expectRefused(await files.declare(who, itemId, data.length), NOT_WRITABLE);
    }
    // Every file downloads for whoever can open the item, is in the
    // organization's export, and can be removed.
    for (const who of [...canAdd, viewer]) {
      expect(await files.download(who, itemId, attached[0])).toEqual(data);
    }
    const exported = await api.call(owner, "GET", `/api/organizations/${orgId}/export`);
    expect(exported.status, JSON.stringify(exported.body)).toBe(200);
    const inExport = exported.body.ciphers.find((c: { id: string }) => c.id === itemId);
    const everyFile = [...attached, ...large].sort();
    expect(inExport.attachments.map((a: { id: string }) => a.id).sort()).toEqual(everyFile);
    expect((await files.remove(editor, itemId, attached[3])).status).toBe(200);
    for (const id of everyFile.filter((id) => id !== attached[3])) {
      const removed = await files.remove(owner, itemId, id);
      expect(removed.status, JSON.stringify(removed.body)).toBe(200);
    }
    expect(await files.inSync(owner, itemId)).toEqual([]);
  });

  test("an organization whose plan has ended adds nothing new by any route, and everything in it still opens, changes, exports, and deletes", async ({
    request,
  }) => {
    test.setTimeout(300_000);
    const api = new Api(request);
    const files = new Files(request, api);
    const owner = await api.account("plans-ended-owner");
    await api.giveAuthenticator(owner);
    const admin = await api.account("plans-ended-admin");
    const editor = await api.account("plans-ended-editor");
    const waiting = await api.account("plans-ended-waiting");
    const toRevoke = await api.account("plans-ended-revoked");
    const toRemove = await api.account("plans-ended-removed");
    const leaver = await api.account("plans-ended-leaver");
    const goner = await api.account("plans-ended-goner");
    const newcomer = await api.account("plans-ended-newcomer");
    const orgId = await api.organization(owner, "Plans Ended Org");
    const collectionId = await api.collection(owner, orgId);
    await api.addMember(owner, orgId, admin, "admin");
    const editorId = await api.addMember(owner, orgId, editor, "user");
    // Joined, waiting to be confirmed.
    const waitingId = await api.addMember(owner, orgId, waiting, "user", { confirm: false });
    const revokedId = await api.addMember(owner, orgId, toRevoke, "user");
    const removedId = await api.addMember(owner, orgId, toRemove, "user");
    await api.addMember(owner, orgId, leaver, "user");
    await api.addMember(owner, orgId, goner, "user");
    await share(api, owner, orgId, collectionId, [[editorId, "edit"]]);
    // Invited by an address with no account yet: waiting to accept.
    const unknown = `plans-ended-invited-${randomUUID().slice(0, 8)}@api.example.test`;
    const invited = await api.call(owner, "POST", `/api/organizations/${orgId}/users/invite`, {
      emails: [unknown],
      type: 2,
      collections: [],
      groups: [],
      permissions: {},
    });
    expect(invited.status, JSON.stringify(invited.body)).toBe(200);
    const invitedId = (await api.members(owner, orgId)).find((m) => m.email === unknown)!.id;
    // What it had while its trial ran: a shared login, a file on it, a person
    // the directory sent, and the directory's API key.
    const itemId = await sharedLogin(api, owner, orgId, collectionId, "first-password");
    const data = bytesOf(1000, 9);
    const fileId = await files.attach(owner, itemId, data);
    const made = await api.call(owner, "POST", `/api/keykeeper/organizations/${orgId}/provisioning/token`, {
      masterPasswordHash: owner.password,
    });
    expect(made.status, JSON.stringify(made.body)).toBe(200);
    const scimToken = made.body.newToken as string;
    const directed = await scim(request, scimToken, "POST", `/scim/v2/${orgId}/Users`, scimUser(`plans-ended-scim-${randomUUID().slice(0, 8)}@api.example.test`));
    expect(directed.status, JSON.stringify(directed.body)).toBe(201);
    const apiToken = await orgApiToken(request, api, owner, orgId);
    const personalId = await api.personalItem(editor);

    // The plan ends, 10 days ago: within the 30 days in which everyone still
    // opens its items.
    await operator.set("organizations", orgId, paidUntil("business", fromNow(-10 * DAY), false));
    expect((await orgOf(api, owner, orgId)).keykeeperPlan.state).toBe("ended");

    // New people, by every way in: invitations (one or many), resending one,
    // confirming (one or many), restoring (one or many), provisioning, and
    // the directory's import.
    const invite = (emails: string[]) =>
      api.call(owner, "POST", `/api/organizations/${orgId}/users/invite`, {
        emails,
        type: 2,
        collections: [],
        groups: [],
        permissions: {},
      });
    expectRefused(await invite([newcomer.email]), ORGANIZATION_ENDED);
    expectRefused(await invite([newcomer.email, `plans-ended-more-${randomUUID().slice(0, 8)}@api.example.test`]), ORGANIZATION_ENDED);
    expectRefused(await api.call(owner, "POST", `/api/organizations/${orgId}/users/${invitedId}/reinvite`), ORGANIZATION_ENDED);
    expect(bulkError(await api.call(owner, "POST", `/api/organizations/${orgId}/users/reinvite`, { ids: [invitedId] }), invitedId)).toBe(
      ORGANIZATION_ENDED,
    );
    const key = await api.orgKeyFor(owner, waiting);
    expectRefused(await api.call(owner, "POST", `/api/organizations/${orgId}/users/${waitingId}/confirm`, { key }), ORGANIZATION_ENDED);
    expect(
      bulkError(await api.call(owner, "POST", `/api/organizations/${orgId}/users/confirm`, { keys: [{ id: waitingId, key }] }), waitingId),
    ).toBe(ORGANIZATION_ENDED);
    // Revoking works, and restoring doesn't.
    const revoked = await api.call(owner, "PUT", `/api/organizations/${orgId}/users/${revokedId}/revoke`);
    expect(revoked.status, JSON.stringify(revoked.body)).toBe(200);
    expectRefused(await api.call(owner, "PUT", `/api/organizations/${orgId}/users/${revokedId}/restore`), ORGANIZATION_ENDED);
    expect(bulkError(await api.call(owner, "PUT", `/api/organizations/${orgId}/users/restore`, { ids: [revokedId] }), revokedId)).toBe(
      ORGANIZATION_ENDED,
    );
    const provisioned = await scim(request, scimToken, "POST", `/scim/v2/${orgId}/Users`, scimUser(`plans-ended-scim-new-${randomUUID().slice(0, 8)}@api.example.test`));
    expect(provisioned.status, JSON.stringify(provisioned.body)).toBe(400);
    expect(provisioned.body.detail).toBe(ORGANIZATION_ENDED);
    const scimGroup = await scim(request, scimToken, "POST", `/scim/v2/${orgId}/Groups`, {
      schemas: ["urn:ietf:params:scim:schemas:core:2.0:Group"],
      displayName: "Plans Ended Directory Group",
    });
    expect(scimGroup.status, JSON.stringify(scimGroup.body)).toBe(400);
    expect(scimGroup.body.detail).toBe(ORGANIZATION_ENDED);
    expectRefused(
      await directoryImport(request, apiToken, [{ email: newcomer.email, externalId: "newcomer", deleted: false }]),
      ORGANIZATION_ENDED,
    );
    // Nobody new got in, and nobody came back.
    const members = await api.members(owner, orgId);
    expect(members.map((m) => m.email)).not.toContain(newcomer.email);
    expect(members.find((m) => m.id === waitingId)!.status).toBe(1);
    expect(members.find((m) => m.id === revokedId)!.status).toBeLessThan(0);

    // Nothing new in it: shared items, by making one, copying one in,
    // moving one in, or importing; shared folders; groups; files; and
    // places its events go.
    expectRefused(
      await api.call(editor, "POST", "/api/ciphers/create", { cipher: login(editor, orgId, "new"), collectionIds: [collectionId] }),
      ORGANIZATION_ENDED,
    );
    expectRefused(
      await api.call(owner, "POST", "/api/ciphers/admin", { cipher: login(owner, orgId, "copy"), collectionIds: [collectionId] }),
      ORGANIZATION_ENDED,
    );
    expectRefused(
      await api.call(editor, "PUT", `/api/ciphers/${personalId}/share`, {
        cipher: { ...login(editor, orgId, "moved"), type: 2, login: null, secureNote: { type: 0 } },
        collectionIds: [collectionId],
      }),
      ORGANIZATION_ENDED,
    );
    expectRefused(
      await api.call(owner, "POST", `/api/ciphers/import-organization?organizationId=${orgId}`, {
        ciphers: [login(owner, orgId, "imported")],
        collections: [],
        collectionRelationships: [],
      }),
      ORGANIZATION_ENDED,
    );
    expectRefused(
      await api.call(owner, "POST", `/api/organizations/${orgId}/collections`, { name: encString("new-folder"), groups: [], users: [] }),
      ORGANIZATION_ENDED,
    );
    expectRefused(
      await api.call(owner, "POST", `/api/organizations/${orgId}/groups`, {
        name: "New group",
        accessAll: false,
        externalId: null,
        collections: [],
        users: [],
      }),
      ORGANIZATION_ENDED,
    );
    expectRefused(await files.declare(editor, itemId, data.length), ORGANIZATION_ENDED);
    expectRefused(
      await api.call(owner, "POST", `/api/keykeeper/organizations/${orgId}/event-streaming`, {
        name: "SIEM webhook",
        kind: "webhook",
        webhook: { url: "https://siem.example.test/events" },
      }),
      ORGANIZATION_ENDED,
    );
    // The item that stayed personal is still its owner's.
    expect((await api.call(editor, "GET", `/api/ciphers/${personalId}`)).body.organizationId).toBeNull();

    // Everything else goes on. Signing in, with two-step login.
    const signedIn = { ...owner, token: await api.logIn(owner.email, owner.password) };
    // The organization stays enabled, and its members' Premium from it has stopped.
    for (const who of [signedIn, admin, editor]) {
      const profile = await profileOf(api, who);
      expect(profile.premiumFromOrganization).toBe(false);
      const org = profile.organizations.find((o: { id: string }) => o.id === orgId);
      expect(org.enabled).toBe(true);
      expect(org.keykeeperPlan.state).toBe("ended");
    }
    // Reading the shared login, and changing its password (rotated after
    // someone left, say).
    const read = await api.call(editor, "GET", `/api/ciphers/${itemId}`);
    expect(read.status, JSON.stringify(read.body)).toBe(200);
    const changed = await api.call(editor, "PUT", `/api/ciphers/${itemId}`, {
      ...login(editor, orgId, "rotated-password"),
      lastKnownRevisionDate: read.body.revisionDate,
    });
    expect(changed.status, JSON.stringify(changed.body)).toBe(200);
    expect(changed.body.login.password).toBe(encString("rotated-password"));
    // The file downloads, the organization exports with everything in it,
    // and the sync carries it.
    expect(await files.download(editor, itemId, fileId)).toEqual(data);
    const exported = await api.call(owner, "GET", `/api/organizations/${orgId}/export`);
    expect(exported.status, JSON.stringify(exported.body)).toBe(200);
    expect(exported.body.ciphers.map((c: { id: string }) => c.id)).toContain(itemId);
    expect(await files.inSync(editor, itemId)).toEqual([fileId]);
    expect((await files.remove(editor, itemId, fileId)).status).toBe(200);
    // People go: removed, leaving, through the directory (by its import and
    // by provisioning), and by deleting their account.
    expect((await api.call(owner, "DELETE", `/api/organizations/${orgId}/users/${removedId}`)).status).toBe(200);
    expect((await api.call(leaver, "POST", `/api/organizations/${orgId}/leave`)).status).toBe(200);
    const gone = await directoryImport(request, apiToken, [{ email: admin.email, externalId: "admin", deleted: true }]);
    expect(gone.status, JSON.stringify(gone.body)).toBe(200);
    expect((await api.members(owner, orgId)).find((m) => m.email === admin.email)!.status).toBeLessThan(0);
    const unprovisioned = await scim(request, scimToken, "DELETE", `/scim/v2/${orgId}/Users/${directed.body.id}`);
    expect(unprovisioned.status, JSON.stringify(unprovisioned.body)).toBe(204);
    const deleted = await api.call(goner, "DELETE", "/api/accounts", { masterPasswordHash: goner.password });
    expect(deleted.status, JSON.stringify(deleted.body)).toBe(200);
    const left = (await api.members(owner, orgId)).map((m) => m.email);
    for (const who of [toRemove, leaver, goner]) {
      expect(left).not.toContain(who.email);
    }
    // Deleting the item, and then the organization.
    expect((await api.call(editor, "PUT", `/api/ciphers/${itemId}/delete`)).status).toBe(200);
    const removedOrg = await api.call(signedIn, "DELETE", `/api/organizations/${orgId}`, { masterPasswordHash: owner.password });
    expect(removedOrg.status, JSON.stringify(removedOrg.body)).toBe(200);
    expect((await profileOf(api, editor)).organizations).toEqual([]);
  });

  test("an MSP whose pool has ended adds nothing to its clients, and its console and its staff's access to them keep working", async ({
    request,
  }) => {
    test.setTimeout(180_000);
    const api = new Api(request);
    const admin = await api.account("plans-pool-ended-admin");
    const mspId = await api.msp(admin, "Plans Pool Ended MSP");
    const clientId = await api.client(admin, mspId, "Plans Pool Ended Client");
    const tech = await api.account("plans-pool-ended-tech");
    await api.addStaff(admin, mspId, tech, "technician");
    await api.confirmPending(admin, mspId);
    const clientOwner = await api.account("plans-pool-ended-client-owner");
    await api.addMember(admin, clientId, clientOwner, "owner");
    const collectionId = await api.collection(admin, clientId);
    const itemId = await sharedLogin(api, admin, clientId, collectionId, "client-password");
    const enrollment = await api.call(admin, "GET", `/api/keykeeper/msp/${mspId}/clients/${clientId}/enrollment`);
    expect(enrollment.status, JSON.stringify(enrollment.body)).toBe(200);
    const newcomer = await api.account("plans-pool-ended-newcomer");
    const another = await api.account("plans-pool-ended-staff");

    // 10 days ago: within the 30 days in which its staff still open its clients' items.
    await operator.set("msps", mspId, paidUntil("msp", fromNow(-10 * DAY), false));

    // Every client it covers has ended: nobody new, by invitation or the install command.
    for (const who of [clientOwner, admin]) {
      const org = await orgOf(api, who, clientId);
      expect(org.keykeeperPlan).toMatchObject({ state: "ended", coveredBy: { id: mspId } });
      expect(org.enabled).toBe(true);
    }
    expectRefused(
      await api.call(clientOwner, "POST", `/api/organizations/${clientId}/users/invite`, {
        emails: [newcomer.email],
        type: 2,
        collections: [],
        groups: [],
        permissions: {},
      }),
      ORGANIZATION_ENDED,
    );
    expectRefused(await api.call(newcomer, "POST", "/api/keykeeper/enrollment/join", { token: enrollment.body.token }), ORGANIZATION_ENDED);
    // And the console takes on nothing new: no client, no staff, no place its events go.
    const client = await api.call(admin, "POST", `/api/keykeeper/msp/${mspId}/clients`, {
      name: "Plans Pool Ended Second",
      collectionName: encString("collection"),
      ...(await api.orgCreation(admin, "Plans Pool Ended Second")),
    });
    expectRefused(client, POOL_ENDED);
    expectRefused(await api.call(admin, "POST", `/api/keykeeper/msp/${mspId}/staff`, { email: another.email, role: "technician" }), POOL_ENDED);
    expectRefused(
      await api.call(admin, "POST", `/api/keykeeper/msp/${mspId}/event-streaming`, {
        name: "SIEM webhook",
        kind: "webhook",
        webhook: { url: "https://siem.example.test/events" },
      }),
      POOL_ENDED,
    );

    // The console opens, its staff reach the client's items and change them,
    // and a technician can be removed.
    const console_ = await api.call(admin, "GET", `/api/keykeeper/msp/${mspId}`);
    expect(console_.status, JSON.stringify(console_.body)).toBe(200);
    const read = await api.call(tech, "GET", `/api/ciphers/${itemId}`);
    expect(read.status, JSON.stringify(read.body)).toBe(200);
    const changed = await api.call(tech, "PUT", `/api/ciphers/${itemId}`, {
      ...login(tech, clientId, "rotated-by-the-msp"),
      lastKnownRevisionDate: read.body.revisionDate,
    });
    expect(changed.status, JSON.stringify(changed.body)).toBe(200);
    expect((await api.call(admin, "DELETE", `/api/keykeeper/msp/${mspId}/staff/${tech.userId}`)).status).toBe(200);
    expect((await api.orgsOf(tech)).includes(clientId)).toBe(false);

    // Handing the client back works too, and it has 30 days of its own then.
    const handedBack = await api.call(clientOwner, "DELETE", `/api/keykeeper/organizations/${clientId}/msp`);
    expect(handedBack.status, JSON.stringify(handedBack.body)).toBe(200);
    expect((await orgOf(api, clientOwner, clientId)).keykeeperPlan).toMatchObject({ state: "trial", coveredBy: null });
    const invitedNow = await api.call(clientOwner, "POST", `/api/organizations/${clientId}/users/invite`, {
      emails: [newcomer.email],
      type: 2,
      collections: [],
      groups: [],
      permissions: {},
    });
    expect(invitedNow.status, JSON.stringify(invitedNow.body)).toBe(200);
  });

  // The owner's answers of December 6, 2026 (DESIGN.md, "What happens when
  // payment stops"): 7 days of grace and none after a trial; for 30 days
  // after an organization's plan ends nothing new is added and edits still
  // save; after that only its own owners open its shared items until it's
  // paid for, nothing is deleted, and they can always export it.

  test("a failed payment gets 7 days of grace, and a trial gets none", async ({ request }) => {
    const api = new Api(request);
    const owner = await api.account("plans-grace-owner");
    const orgId = await api.organization(owner, "Plans Grace Org");
    const state = async () => (await orgOf(api, owner, orgId)).keykeeperPlan.state;
    await operator.set("organizations", orgId, paidUntil("business", fromNow(-7 * DAY + HOUR)));
    expect(await state()).toBe("paymentDue");
    await operator.set("organizations", orgId, paidUntil("business", fromNow(-7 * DAY - HOUR)));
    expect(await state()).toBe("ended");
    await operator.set("organizations", orgId, freeUntil("business", fromNow(HOUR)));
    expect(await state()).toBe("trial");
    await operator.set("organizations", orgId, freeUntil("business", fromNow(-HOUR)));
    expect(await state()).toBe("ended");
  });

  test("30 days after an organization's plan ended, only its owners open its shared items until it's paid for, and nothing is deleted", async ({
    request,
  }) => {
    test.setTimeout(180_000);
    const api = new Api(request);
    const files = new Files(request, api);
    const owner = await api.account("plans-owners-only-owner");
    const admin = await api.account("plans-owners-only-admin");
    const editor = await api.account("plans-owners-only-editor");
    const orgId = await api.organization(owner, "Plans Owners Only Org");
    const collectionId = await api.collection(owner, orgId);
    await api.addMember(owner, orgId, admin, "admin");
    const editorId = await api.addMember(owner, orgId, editor, "user");
    await share(api, owner, orgId, collectionId, [[editorId, "edit"]]);
    const itemId = await sharedLogin(api, owner, orgId, collectionId, "shared-password");
    const data = bytesOf(1000, 5);
    const fileId = await files.attach(owner, itemId, data);
    const personalId = await api.personalItem(editor);
    const synced = async (who: Account) =>
      ((await api.call(who, "GET", "/api/sync?excludeDomains=true")).body.ciphers as { id: string }[]).map((c) => c.id);

    // Ended 29 days ago, canceled so with no grace: everyone still opens and
    // edits its items, and everyone in it is told when that stops.
    await operator.set("organizations", orgId, paidUntil("business", fromNow(-29 * DAY), false));
    for (const who of [owner, admin, editor]) {
      expect(await synced(who)).toContain(itemId);
      const plan = (await orgOf(api, who, orgId)).keykeeperPlan;
      expect(plan).toMatchObject({ state: "ended", sharedItemsOpen: true });
      const left = moment(plan.ownersOnlyFrom)! - Date.now();
      expect(left).toBeGreaterThan(0);
      expect(left).toBeLessThan(DAY + HOUR);
    }
    let read = await api.call(editor, "GET", `/api/ciphers/${itemId}`);
    expect(read.status, JSON.stringify(read.body)).toBe(200);
    const edited = await api.call(editor, "PUT", `/api/ciphers/${itemId}`, {
      ...login(editor, orgId, "rotated-in-the-30-days"),
      lastKnownRevisionDate: read.body.revisionDate,
    });
    expect(edited.status, JSON.stringify(edited.body)).toBe(200);

    // Ended 31 days ago: only its owner.
    await operator.set("organizations", orgId, paidUntil("business", fromNow(-31 * DAY), false));
    // Its owner opens, downloads, changes, lists, and exports everything.
    expect(await synced(owner)).toContain(itemId);
    expect((await orgOf(api, owner, orgId)).keykeeperPlan).toMatchObject({
      state: "ended",
      sharedItemsOpen: true,
      canManage: true,
    });
    read = await api.call(owner, "GET", `/api/ciphers/${itemId}`);
    expect(read.status, JSON.stringify(read.body)).toBe(200);
    expect(await files.download(owner, itemId, fileId)).toEqual(data);
    const changed = await api.call(owner, "PUT", `/api/ciphers/${itemId}`, {
      ...login(owner, orgId, "rotated-by-its-owner"),
      lastKnownRevisionDate: read.body.revisionDate,
    });
    expect(changed.status, JSON.stringify(changed.body)).toBe(200);
    const ownersList = await api.call(owner, "GET", `/api/ciphers/organization-details?organizationId=${orgId}`);
    expect(ownersList.status, JSON.stringify(ownersList.body)).toBe(200);
    expect(ownersList.body.data.map((c: { id: string }) => c.id)).toContain(itemId);
    const exported = await api.call(owner, "GET", `/api/organizations/${orgId}/export`);
    expect(exported.status, JSON.stringify(exported.body)).toBe(200);
    expect(exported.body.ciphers.map((c: { id: string }) => c.id)).toContain(itemId);

    // Its admin and its member: still members, told so, and none of its
    // items, by any way; their own items stay theirs.
    for (const who of [admin, editor]) {
      expect(await synced(who)).not.toContain(itemId);
      const org = await orgOf(api, who, orgId);
      expect(org.enabled).toBe(true);
      expect(org.keykeeperPlan).toMatchObject({ state: "ended", sharedItemsOpen: false });
      expect(org.keykeeperPlan.ownersOnlyFrom).toEqual(expect.any(String));
      expect((await api.call(who, "GET", `/api/ciphers/${itemId}`)).status).toBe(400);
      expect((await api.call(who, "GET", `/api/ciphers/${itemId}/attachment/${fileId}`)).status).toBe(400);
      const notTheirs = await api.call(who, "PUT", `/api/ciphers/${itemId}`, {
        ...login(who, orgId, "not-theirs-to-change"),
        lastKnownRevisionDate: changed.body.revisionDate,
      });
      expect(notTheirs.status, JSON.stringify(notTheirs.body)).toBe(400);
      expect((await api.call(who, "PUT", `/api/ciphers/${itemId}/delete`)).status).toBe(400);
    }
    expect(await synced(editor)).toContain(personalId);
    // The admin console opens for its admin, with its members and none of
    // its items, and its export is refused.
    expect((await api.call(admin, "GET", `/api/organizations/${orgId}/users`)).status).toBe(200);
    const adminsList = await api.call(admin, "GET", `/api/ciphers/organization-details?organizationId=${orgId}`);
    expect(adminsList.status, JSON.stringify(adminsList.body)).toBe(200);
    expect(adminsList.body.data).toEqual([]);
    expectRefused(await api.call(admin, "GET", `/api/organizations/${orgId}/export`), ITEMS_CLOSED);
    // Nothing was deleted: the item, its file, and its latest password are all there.
    expect((await api.call(owner, "GET", `/api/ciphers/${itemId}`)).body.login.password).toBe(
      encString("rotated-by-its-owner"),
    );

    // Paid again: everything opens again at once, with nothing to restore.
    await operator.set("organizations", orgId, paidUntil("business", fromNow(30 * DAY)));
    for (const who of [owner, admin, editor]) {
      expect(await synced(who)).toContain(itemId);
      expect((await orgOf(api, who, orgId)).keykeeperPlan.sharedItemsOpen).toBe(true);
    }
    expect(await files.download(editor, itemId, fileId)).toEqual(data);
  });

  test("in an MSP's client, 30 days after its MSP's plan ended, the client's own owners keep its items and the MSP's people wait until it pays", async ({
    request,
  }) => {
    test.setTimeout(180_000);
    const api = new Api(request);
    const admin = await api.account("plans-owners-only-msp-admin");
    const mspId = await api.msp(admin, "Plans Owners Only MSP");
    const clientId = await api.client(admin, mspId, "Plans Owners Only Client");
    const tech = await api.account("plans-owners-only-tech");
    await api.addStaff(admin, mspId, tech, "technician");
    await api.confirmPending(admin, mspId);
    const clientOwner = await api.account("plans-owners-only-client-owner");
    await api.addMember(admin, clientId, clientOwner, "owner");
    const collectionId = await api.collection(admin, clientId);
    const itemId = await sharedLogin(api, admin, clientId, collectionId, "client-password");
    const synced = async (who: Account) =>
      ((await api.call(who, "GET", "/api/sync?excludeDomains=true")).body.ciphers as { id: string }[]).map((c) => c.id);
    for (const who of [admin, tech, clientOwner]) {
      expect(await synced(who)).toContain(itemId);
    }

    await operator.set("msps", mspId, paidUntil("msp", fromNow(-31 * DAY), false));

    // The client's own owner keeps everything, and its export.
    expect(await synced(clientOwner)).toContain(itemId);
    expect((await orgOf(api, clientOwner, clientId)).keykeeperPlan).toMatchObject({
      state: "ended",
      coveredBy: { id: mspId },
      sharedItemsOpen: true,
    });
    expect((await api.call(clientOwner, "GET", `/api/ciphers/${itemId}`)).status).toBe(200);
    const exported = await api.call(clientOwner, "GET", `/api/organizations/${clientId}/export`);
    expect(exported.status, JSON.stringify(exported.body)).toBe(200);
    expect(exported.body.ciphers.map((c: { id: string }) => c.id)).toContain(itemId);

    // The MSP's admin, an owner there through the MSP, and its technician wait.
    for (const who of [admin, tech]) {
      expect(await synced(who)).not.toContain(itemId);
      expect((await orgOf(api, who, clientId)).keykeeperPlan).toMatchObject({ state: "ended", sharedItemsOpen: false });
      expect((await api.call(who, "GET", `/api/ciphers/${itemId}`)).status).toBe(400);
    }
    expectRefused(await api.call(admin, "GET", `/api/organizations/${clientId}/export`), ITEMS_CLOSED);
    // The console still opens, and names the client's own owners.
    const console_ = await api.call(admin, "GET", `/api/keykeeper/msp/${mspId}`);
    expect(console_.status, JSON.stringify(console_.body)).toBe(200);
    const listed = console_.body.clients.find((c: { id: string }) => c.id === clientId);
    expect(listed.ownOwners).toContainEqual({ email: clientOwner.email, joined: true });

    // The MSP pays: its people open them again at once.
    await operator.set("msps", mspId, open("msp"));
    for (const who of [admin, tech]) {
      expect(await synced(who)).toContain(itemId);
    }
  });

  test("31 days after an MSP client's plan ended, only its own owners purge its items, list them in its folders, or read them with a script token", async ({
    request,
  }) => {
    test.setTimeout(180_000);
    const api = new Api(request);
    const c = await clientWithScripts(request, api, "plans-owners-only-paths");
    // In effect: everyone does all three.
    for (const who of [c.admin, c.clientAdmin, c.clientOwner]) {
      expect(await c.assigned(who)).toContain(c.itemId);
    }
    expect(await c.scriptReads(c.adminsToken)).toBe(200);
    expect(await c.scriptReads(c.ownersToken)).toBe(200);

    // The pool ended 29 days ago: still everyone.
    await operator.set("msps", c.mspId, paidUntil("msp", fromNow(-29 * DAY), false));
    expect(await c.assigned(c.clientAdmin)).toContain(c.itemId);
    expect(await c.scriptReads(c.adminsToken)).toBe(200);

    // 31 days ago: only the client's own owner.
    await operator.set("msps", c.mspId, paidUntil("msp", fromNow(-31 * DAY), false));
    // The folders' item list is empty for the MSP's admin and the client's
    // admin, not an error, and still has the item for its own owner.
    expect(await c.assigned(c.admin)).toEqual([]);
    expect(await c.assigned(c.clientAdmin)).toEqual([]);
    expect(await c.assigned(c.clientOwner)).toContain(c.itemId);
    // A script token its admin made stops, and says why in its reads; its
    // own owner's goes on.
    expect(await c.scriptReads(c.adminsToken)).toBe(401);
    expect(await c.scriptReads(c.ownersToken)).toBe(200);
    const reads = await api.call(c.clientOwner, "GET", `/api/keykeeper/organizations/${c.clientId}/script-tokens/${c.adminsToken.id}/reads`);
    expect(reads.status, JSON.stringify(reads.body)).toBe(200);
    expect(reads.body.data.map((r: { allowed: boolean; reason: string }) => [r.allowed, r.reason])).toContainEqual([
      false,
      "its organization's plan has ended",
    ]);
    // The MSP's admin, an owner there through the MSP, can't purge its
    // items, and nothing is deleted.
    expectRefused(await c.purge(c.admin), ITEMS_CLOSED);
    expect(await c.itemThere()).toBe(true);
    expect(await c.scriptReads(c.ownersToken)).toBe(200);

    // Paid again: the admin's token and list work again at once.
    await operator.set("msps", c.mspId, open("msp"));
    expect(await c.assigned(c.clientAdmin)).toContain(c.itemId);
    expect(await c.scriptReads(c.adminsToken)).toBe(200);

    // Ended again: its own owner purges it, as an owner always can.
    await operator.set("msps", c.mspId, paidUntil("msp", fromNow(-31 * DAY), false));
    const purged = await c.purge(c.clientOwner);
    expect(purged.status, JSON.stringify(purged.body)).toBe(200);
    expect(await c.itemThere()).toBe(false);
  });

  test("an MSP names one of a client's own people as its owner when it adds the client, and the last of them who has joined stays", async ({
    request,
  }) => {
    test.setTimeout(180_000);
    const api = new Api(request);
    const admin = await api.account("plans-client-owner-admin");
    const mspId = await api.msp(admin, "Plans Client Owner MSP");
    const tech = await api.account("plans-client-owner-tech");
    await api.addStaff(admin, mspId, tech, "technician");
    expect((await api.call(admin, "GET", `/api/keykeeper/msp/${mspId}`)).body.clientOwnerRequired).toBe(true);
    const add = async (name: string, owner?: string) =>
      api.call(admin, "POST", `/api/keykeeper/msp/${mspId}/clients`, {
        name,
        collectionName: encString("collection"),
        ...(await api.orgCreation(admin, name)),
        owner,
      });

    // Nobody, or someone on its staff: refused, and nothing is made.
    expectRefused(await add("Plans Unowned Client"), "Name one of the client's own people as its owner.");
    expectRefused(await add("Plans Unowned Client", "  "), "Name one of the client's own people as its owner.");
    for (const staff of [tech.email, admin.email.toUpperCase()]) {
      expectRefused(await add("Plans Staff Client", staff), "Name someone at the client, not someone on your staff.");
    }
    expect((await api.call(admin, "GET", `/api/keykeeper/msp/${mspId}`)).body.clients).toEqual([]);

    // One of its own: invited as an owner, as the organization's own.
    const dana = await api.account("plans-client-owner-dana");
    const made = await add("Plans Owned Client", dana.email);
    expect(made.status, JSON.stringify(made.body)).toBe(200);
    const clientId = made.body.id as string;
    const clientRow = async () =>
      (await api.call(admin, "GET", `/api/keykeeper/msp/${mspId}`)).body.clients.find(
        (c: { id: string }) => c.id === clientId,
      );
    expect((await clientRow()).ownOwners).toEqual([{ email: dana.email, joined: false }]);
    const danas = (await api.members(admin, clientId)).find((m) => m.email === dana.email)!;
    expect(danas.type).toBe(0);
    // An owner confirms her (nothing vouched for her); then she's its own owner.
    await api.acceptRole(dana, clientId);
    const confirmed = await api.call(admin, "POST", `/api/organizations/${clientId}/users/${danas.id}/confirm`, {
      key: await api.orgKeyFor(admin, dana),
    });
    expect(confirmed.status, JSON.stringify(confirmed.body)).toBe(200);
    expect((await clientRow()).ownOwners).toEqual([{ email: dana.email, joined: true }]);

    // The last of its own owners who has joined can't leave or step down.
    const stays = "Make someone else at Plans Owned Client an owner first: an organization an IT provider manages keeps at least one owner of its own.";
    expectRefused(await api.call(dana, "POST", `/api/organizations/${clientId}/leave`), stays);
    // Once another of its own has joined, she can: the name changes.
    const lee = await api.account("plans-client-owner-lee");
    await api.addMember(dana, clientId, lee, "owner");
    expect((await api.call(dana, "POST", `/api/organizations/${clientId}/leave`)).status).toBe(200);
    expect((await clientRow()).ownOwners).toEqual([{ email: lee.email, joined: true }]);
  });

  test("Free sends text and not files, Premium sends files by any of its three ways, and a file Send outlives Premium", async ({
    request,
  }) => {
    test.setTimeout(120_000);
    const api = new Api(request);
    const files = new Files(request, api);
    const person = await api.account("plans-send-person");
    const data = bytesOf(1500, 5);

    // On Free: text, and no file.
    expectRefused(await files.declareSend(person, data.length), SENDING_FILES_IS_PREMIUM);
    const text = await api.call(person, "POST", "/api/sends", textSend());
    expect(text.status, JSON.stringify(text.body)).toBe(200);
    const sends = await api.call(person, "GET", "/api/sends");
    expect(sends.body.data.map((s: { type: number }) => s.type)).toEqual([0]);
    expect((await files.declareSend(null, data.length)).status).toBe(401);

    // Premium: a file Send, which someone with no account receives.
    await operator.set("users", person.userId, paidUntil("premium", fromNow(30 * DAY)));
    const sent = await files.sendFile(person, data);
    expect(await files.receive(sent.accessId, sent.fileId)).toEqual(data);
    // Another, whose file is still on its way when Premium ends.
    const waiting = await files.declareSend(person, data.length);
    expect(waiting.status, JSON.stringify(waiting.body)).toBe(200);

    // Premium ends: no new file Send, and text as ever.
    await operator.set("users", person.userId, paidUntil("premium", fromNow(-60 * DAY), false));
    expectRefused(await files.declareSend(person, data.length), SENDING_FILES_IS_PREMIUM);
    expect((await api.call(person, "POST", "/api/sends", textSend())).status).toBe(200);
    // The file Sends made with Premium keep working until they expire or are
    // deleted, the one whose file arrives now too.
    expect(await files.receive(sent.accessId, sent.fileId)).toEqual(data);
    const late = waiting.body.sendResponse;
    const uploaded = await files.uploadSend(person, late.id, late.file.id, data);
    expect(uploaded.status, JSON.stringify(uploaded.body)).toBe(200);
    expect(await files.receive(late.accessId, late.file.id)).toEqual(data);
    for (const id of [sent.sendId, late.id]) {
      expect((await api.call(person, "DELETE", `/api/sends/${id}`)).status).toBe(200);
    }

    // Premium's features come with a place in an organization whose plan is
    // in effect, and with an MSP's staff: files on their own items, and file
    // Sends.
    const seat = await api.account("plans-send-seat");
    const orgId = await api.organization(seat, "Plans Send Org");
    const staff = await api.account("plans-send-staff");
    const mspId = await api.msp(staff, "Plans Send MSP");
    // Their trials over, with nothing paid: no file Sends.
    await operator.set("organizations", orgId, paidUntil("business", fromNow(-60 * DAY), false));
    await operator.set("msps", mspId, paidUntil("msp", fromNow(-60 * DAY), false));
    for (const who of [seat, staff]) {
      expectRefused(await files.declareSend(who, data.length), SENDING_FILES_IS_PREMIUM);
    }
    await operator.set("organizations", orgId, paidUntil("business", fromNow(30 * DAY)));
    await operator.set("msps", mspId, open("msp"));
    for (const who of [seat, staff]) {
      const made = await files.sendFile(who, data);
      expect(await files.receive(made.accessId, made.fileId)).toEqual(data);
      const itemId = await api.personalItem(who);
      const id = await files.attach(who, itemId, data);
      expect(await files.download(who, itemId, id)).toEqual(data);
    }
  });

  test("without a key of the server's own, the breach report is the link it has always been, on every plan", async ({
    request,
  }) => {
    const api = new Api(request);
    const person = await api.account("plans-breach-link");
    const asked = "someone@example.test";
    expect(await breachReport(api, person, asked)).toEqual({ status: 200, body: breachLink(asked) });
    await operator.set("users", person.userId, paidUntil("premium", fromNow(30 * DAY)));
    expect(await breachReport(api, person, asked)).toEqual({ status: 200, body: breachLink(asked) });
    expect((await breachReport(api, null, asked)).status).toBe(401);
  });
});

test.describe("where plans are enforced and the operator caps storage below them", () => {
  test.use({ baseURL: `https://127.0.0.1:${plansCapsServerPort}` });

  let server: PlansServer | undefined;
  let operator: Operator;

  test.beforeAll(async ({ playwright }) => {
    // server.mjs, KK_PLANS_CAPS: 2 MB for a person, 3 MB for an organization,
    // 1 MB of Send files, and a key for the breach report.
    server = await startServer(playwright, plansCapsServerPort, true, { KK_PLANS_CAPS: "1" });
    operator = server.operator;
  });

  test.afterAll(async () => {
    await stopServer(server);
  });

  test("a cap the operator set is the most a plan gives, and the sentence says the cap", async ({ request }) => {
    const api = new Api(request);
    const files = new Files(request, api);
    const person = await api.account("plans-caps-person");
    await operator.set("users", person.userId, paidUntil("premium", fromNow(30 * DAY)));
    const itemId = await api.personalItem(person);
    const file = bytesOf(MB, 7);

    // Premium gives 5 GB, and the cap 2 MB: the cap, to the last byte.
    const fileId = await files.attach(person, itemId, file);
    expectRefused(await files.declare(person, itemId, MB + 1), full("Your", "2 MB"));
    const rest = await files.declare(person, itemId, MB);
    expect(rest.status, JSON.stringify(rest.body)).toBe(200);
    expectRefused(await files.declare(person, itemId, 1), full("Your", "2 MB"));
    expectRefused(await files.attachInOne(person, itemId, bytesOf(1, 7)), full("Your", "2 MB"));
    // Full, its files still download, and removing one makes room.
    expect(await files.download(person, itemId, fileId)).toEqual(file);
    expect((await files.remove(person, itemId, rest.body.attachmentId)).status).toBe(200);
    expect((await files.declare(person, itemId, MB)).status).toBe(200);

    // On Free, what the plan says comes first.
    const free = await api.account("plans-caps-free");
    expectRefused(await files.declare(free, await api.personalItem(free), 1), ATTACHING_IS_PREMIUM);

    // An organization's plan gives it 5 GB, and the cap 3 MB.
    const orgId = await api.organization(person, "Plans Capped Org");
    const collectionId = await api.collection(person, orgId);
    const shared = await api.orgItem(person, orgId, collectionId);
    await operator.set("organizations", orgId, paidUntil("business", fromNow(30 * DAY)));
    expect((await files.declare(person, shared, 3 * MB)).status).toBe(200);
    expectRefused(await files.declare(person, shared, 1), full("Plans Capped Org's", "3 MB"));
  });

  test("a file Send's allowance stays the server's, and the plan is asked first", async ({ request }) => {
    const api = new Api(request);
    const files = new Files(request, api);
    const person = await api.account("plans-caps-sender");

    expectRefused(await files.declareSend(person, MB + 1), SENDING_FILES_IS_PREMIUM);
    await operator.set("users", person.userId, paidUntil("premium", fromNow(30 * DAY)));
    // What the server has always said past its 1 MB.
    expectRefused(await files.declareSend(person, MB + 1), "Send storage limit exceeded with this file");
    expect((await files.declareSend(person, MB)).status).toBe(200);
    expectRefused(await files.declareSend(person, 1), "Send storage limit reached! Delete some sends to free up space");
  });

  test("with a key, the breach report is Premium's: Free is refused, and Premium reaches the lookup", async ({
    request,
  }) => {
    const api = new Api(request);
    const asked = "someone@example.test";
    const free = await api.account("plans-caps-breach-free");
    expectRefused(await breachReport(api, free, asked), BREACH_REPORT_IS_PREMIUM);
    expect((await breachReport(api, null, asked)).status).toBe(401);

    // Premium, and a place in an organization whose plan is in effect, get
    // past the plan to the lookup itself, which this server is told never to
    // make: it stops there, before anything leaves the machine.
    const premium = await api.account("plans-caps-breach-premium");
    await operator.set("users", premium.userId, paidUntil("premium", fromNow(30 * DAY)));
    const seat = await api.account("plans-caps-breach-seat");
    const orgId = await api.organization(seat, "Plans Breach Org");
    await operator.set("organizations", orgId, paidUntil("business", fromNow(30 * DAY)));
    for (const who of [premium, seat]) {
      expectRefused(await breachReport(api, who, asked), BLOCKED_LOOKUP);
    }
  });
});
