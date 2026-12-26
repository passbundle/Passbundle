// The two-step recovery code where a company requires two-step login, and "has
// to set up two-step login" (DESIGN.md, "The two-step recovery code where a
// company requires two-step login"), over the API, on a server of its own with
// the new-device check on, as in production, and email: the emails when the
// code starts a setup session (at most once an hour) and when its save is
// done; and an admin's "Recover account" that resets someone's two-step login,
// which marks them, so their new device gets a code by email at once, though
// a rule covers them.
import { type ChildProcess, spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { type APIRequestContext, expect, request as apiRequest, test } from "@playwright/test";

import { mailHttpPort, twoStepWayBackApiServerPort } from "../../paths.mjs";
import { joinByEmail, waitForMessage } from "../mail/mailbox";

import { type Account, Api, encString, nextTotp, type Result, totp, withMasterPassword } from "./support";

const e2eDir = path.join(path.dirname(fileURLToPath(import.meta.url)), "../..");

test.describe.configure({ mode: "serial", timeout: 180_000 });

let server: ChildProcess;
let dataDir: string;
let http: APIRequestContext;

test.beforeAll(async () => {
  dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "keykeeper-e2e-two-step-way-back-api-"));
  server = spawn(process.execPath, ["server.mjs"], {
    cwd: e2eDir,
    env: {
      ...process.env,
      KK_PORT: twoStepWayBackApiServerPort,
      KK_DATA_DIR: dataDir,
      // A SQLite file in either job: the tests read the mark in it (rows).
      KK_SQLITE: "1",
      KK_MAIL: "1",
      KK_NEW_DEVICE: "1",
    },
    stdio: "ignore",
  });
  http = await apiRequest.newContext({
    baseURL: `https://127.0.0.1:${twoStepWayBackApiServerPort}`,
    ignoreHTTPSErrors: true,
  });
  await expect
    .poll(async () => (await http.get("/alive").catch(() => null))?.status() ?? 0, { timeout: 60_000 })
    .toBe(200);
});

test.afterAll(async () => {
  await http?.dispose();
  const exited = new Promise((resolve) => server.once("exit", resolve));
  server.kill("SIGTERM");
  await exited;
  fs.rmSync(dataDir, { recursive: true, force: true });
});

/** Reads the test server's database. */
async function rows(statement: string, ...params: string[]): Promise<Record<string, unknown>[]> {
  const { DatabaseSync } = await import("node:sqlite");
  const db = new DatabaseSync(path.join(dataDir, "db.sqlite3"));
  try {
    db.exec("PRAGMA busy_timeout = 5000");
    return db.prepare(statement).all(...params) as Record<string, unknown>[];
  } finally {
    db.close();
  }
}

/** Changes the test server's database, to set up what a test can't reach otherwise. */
async function sql(statement: string, ...params: string[]): Promise<number> {
  const { DatabaseSync } = await import("node:sqlite");
  const db = new DatabaseSync(path.join(dataDir, "db.sqlite3"));
  try {
    db.exec("PRAGMA busy_timeout = 5000");
    return Number(db.prepare(statement).run(...params).changes);
  } finally {
    db.close();
  }
}

/** The messages to an address so far whose subject matches. */
async function messages(to: string, subject: RegExp): Promise<number> {
  const response = await fetch(`http://127.0.0.1:${mailHttpPort}/messages?to=${encodeURIComponent(to)}`);
  return ((await response.json()) as { subject: string }[]).filter((m) => subject.test(m.subject)).length;
}

function expectSetup(result: Result) {
  expect(result.status, JSON.stringify(result.body)).toBe(400);
  expect(result.body.KeykeeperTwoStepSetup, JSON.stringify(result.body)).toMatch(/^[A-Za-z0-9_-]{43}$/);
}

async function requireIt(api: Api, owner: Account, orgId: string) {
  const on = await api.call(
    owner,
    "PUT",
    `/api/keykeeper/organizations/${orgId}/admin-two-step`,
    withMasterPassword(owner, { required: true, everyone: false }),
  );
  expect(on.status, JSON.stringify(on.body)).toBe(200);
}

/** An authenticator app for someone, with the two-step recovery code its first method makes. */
async function authenticatorWithCode(api: Api, who: Account): Promise<string> {
  const started = await api.call(who, "POST", "/api/two-factor/get-authenticator", {
    masterPasswordHash: who.password,
  });
  expect(started.status, JSON.stringify(started.body)).toBe(200);
  const key = started.body.authenticator.key as string;
  const on = await api.call(who, "POST", "/api/two-factor/authenticator", {
    key,
    token: totp(key),
    userVerificationToken: started.body.userVerificationToken,
  });
  expect(on.status, JSON.stringify(on.body)).toBe(200);
  expect(on.body.keykeeperRecoveryCode, JSON.stringify(on.body)).toBeTruthy();
  return on.body.keykeeperRecoveryCode as string;
}

const NEW_DEVICE_CODE = /Your code to sign in on a new device/;

/**
 * A sign-in from `device`, as the web vault signs in (it asks for a new master
 * password when one was given), that the new-device check holds and offers a
 * code by email for at once; the emailed code then passes it, and the sign-in
 * gets a session to set up two-step login, never a login.
 */
async function inByEmailToSetUp(api: Api, who: Account, device: string, password = who.password) {
  const signIn = (extra: Record<string, string> = {}) =>
    api.signIn(who.email, password, { deviceIdentifier: device, keykeeperChoosesPassword: "1", ...extra });
  const held = await signIn();
  expect(held.status, JSON.stringify(held.body)).toBe(400);
  const check = held.body.KeykeeperNewDeviceCheck;
  expect(check, JSON.stringify(held.body)).toBeTruthy();
  expect(check.email).toBe("now");
  const before = await messages(who.email, NEW_DEVICE_CODE);
  const sent = await http.post("/api/keykeeper/new-device-check/email", { data: { id: check.id, token: check.token } });
  expect(sent.status(), await sent.text()).toBe(200);
  await expect.poll(() => messages(who.email, NEW_DEVICE_CODE), { timeout: 15_000 }).toBeGreaterThan(before);
  const mail = await waitForMessage(who.email, NEW_DEVICE_CODE);
  const code = /\b(\d{8})\b/.exec(mail.text)?.[1];
  expect(code, mail.text).toBeTruthy();
  const passed = await signIn({ newDeviceOtp: code! });
  expectSetup(passed);
  expect(passed.body).not.toHaveProperty("access_token");
}

/** A Business-like organization requiring two-step login, with account recovery on. */
async function company(api: Api, everyone = false): Promise<{ owner: Account; orgId: string; orgName: string }> {
  const owner = await api.account("way-back-company-owner");
  await api.giveAuthenticator(owner);
  const orgName = `Harbor Print ${randomUUID().slice(0, 6)}`;
  const orgId = await api.organization(owner, orgName);
  const on = await api.call(
    owner,
    "PUT",
    `/api/keykeeper/organizations/${orgId}/admin-two-step`,
    withMasterPassword(owner, { required: true, everyone }),
  );
  expect(on.status, JSON.stringify(on.body)).toBe(200);
  const policy = await api.call(owner, "PUT", `/api/organizations/${orgId}/policies/8`, {
    policy: { enabled: true, data: { autoEnrollEnabled: true } },
  });
  expect(policy.status, JSON.stringify(policy.body)).toBe(200);
  return { owner, orgId, orgName };
}

const STARTED = /Your two-step recovery code was used/;
const SAVED = /Two-Step Login Recovered/;

test("the code's setup session is emailed when it starts, at most once an hour, and its save is emailed when it's done", async () => {
  const api = new Api(http);
  const ana = await api.account("way-back-ana");
  const code = await authenticatorWithCode(api, ana);
  const orgId = await api.organization(ana, `Acme Dental ${randomUUID().slice(0, 6)}`);
  await requireIt(api, ana, orgId);
  const withCode = () => api.signIn(ana.email, ana.password, { twoFactorProvider: "8", twoFactorToken: code });

  const first = await withCode();
  expectSetup(first);
  const message = await waitForMessage(ana.email, STARTED);
  expect(message.text).toContain("Nothing has changed yet.");
  expect(message.text).toContain("If it wasn't you, change your master password and make a new recovery code.");
  expect(await messages(ana.email, SAVED)).toBe(0);

  // Again within the hour: another session, and no second email.
  const second = await withCode();
  expectSetup(second);
  await new Promise((resolve) => setTimeout(resolve, 3_000));
  expect(await messages(ana.email, STARTED)).toBe(1);

  // The save, in that session: the email that two-step login was recovered.
  await api.turnOnAuthenticator({ token: second.body.KeykeeperTwoStepSetup as string }, ana.password);
  await waitForMessage(ana.email, SAVED);
  expect(await messages(ana.email, STARTED)).toBe(1);
});

test("an admin's reset of someone's two-step login marks them: their new device gets a code by email at once, then a setup session", async () => {
  const api = new Api(http);
  const owner = await api.account("way-back-owner");
  await api.giveAuthenticator(owner);
  const orgName = `Recovered Dental ${randomUUID().slice(0, 6)}`;
  const orgId = await api.organization(owner, orgName);
  await requireIt(api, owner, orgId);
  const policy = await api.call(owner, "PUT", `/api/organizations/${orgId}/policies/8`, {
    policy: { enabled: true, data: { autoEnrollEnabled: true } },
  });
  expect(policy.status, JSON.stringify(policy.body)).toBe(200);

  // An admin with an authenticator app joins by email, enrolling in account
  // recovery: nothing marks them.
  const erin = await api.account("way-back-erin");
  await api.giveAuthenticator(erin);
  const memberId = await joinByEmail(api, owner, orgId, orgName, erin, { type: 1 });
  const mark = () =>
    rows("SELECT cause FROM two_step_setup_marks WHERE user_uuid = (SELECT uuid FROM users WHERE email = ?)", erin.email);
  expect(await mark()).toEqual([]);

  // She loses her phone; the owner resets her two-step login only.
  const reset = await api.call(owner, "PUT", `/api/organizations/${orgId}/users/${memberId}/recover-account`, {
    resetMasterPassword: false,
    resetTwoFactor: true,
  });
  expect(reset.status, JSON.stringify(reset.body)).toBe(200);
  expect(await mark()).toHaveLength(1);

  // Her new device: nobody can approve it, and the rule covers her, but the
  // mark has the check offer a code by email at once.
  const device = randomUUID();
  const signIn = (extra: Record<string, string> = {}) =>
    api.signIn(erin.email, erin.password, { deviceIdentifier: device, ...extra });
  const held = await signIn();
  expect(held.status, JSON.stringify(held.body)).toBe(400);
  const check = held.body.KeykeeperNewDeviceCheck;
  expect(check, JSON.stringify(held.body)).toBeTruthy();
  expect(check.email).toBe("now");
  const sent = await http.post("/api/keykeeper/new-device-check/email", { data: { id: check.id, token: check.token } });
  expect(sent.status(), await sent.text()).toBe(200);
  const mail = await waitForMessage(erin.email, /Your code to sign in on a new device/);
  const emailed = /\b(\d{8})\b/.exec(mail.text)?.[1];
  expect(emailed, mail.text).toBeTruthy();

  // The code passes the check, and the sign-in gets a setup session, with the
  // device's token.
  const passed = await signIn({ newDeviceOtp: emailed! });
  expectSetup(passed);
  expect(passed.body.TwoFactorToken, JSON.stringify(passed.body)).toBeTruthy();
});

test("an admin's reset of someone who still has to set two-step login up ends the web vault they were held back in, and they set it up at their next sign-in", async () => {
  const api = new Api(http);
  const { owner, orgId, orgName } = await company(api);
  // No second step: joining as an owner leads the web vault she joins in to
  // setting one up.
  const kit = await api.account("way-back-kit");
  const memberId = await joinByEmail(api, owner, orgId, orgName, kit, { type: 0 });
  expect(await api.sessionState(kit.token)).toBe("held");

  const reset = await api.call(owner, "PUT", `/api/organizations/${orgId}/users/${memberId}/recover-account`, {
    resetMasterPassword: false,
    resetTwoFactor: true,
  });
  expect(reset.status, JSON.stringify(reset.body)).toBe(200);
  expect(await api.sessionState(kit.token)).toBe("ended");
  await inByEmailToSetUp(api, kit, randomUUID());
});

test("with the mark and a device that can approve, the new device waits as anyone's does, with no code by email at once", async () => {
  const api = new Api(http);
  const owner = await api.account("way-back-owner2");
  await api.giveAuthenticator(owner);
  const orgName = `Contoso ${randomUUID().slice(0, 6)}`;
  const orgId = await api.organization(owner, orgName);
  await requireIt(api, owner, orgId);

  // Hal joins as a member, whom the rule doesn't cover, and is signed in on
  // the device he made his account on. Then, with that session still on, he's
  // an admin and marked, as a reset would mark him (in the database here: the
  // server's own changes end his sessions).
  const hal = await api.account("way-back-hal");
  const memberId = await joinByEmail(api, owner, orgId, orgName, hal, { type: 2 });
  expect(await sql("UPDATE users_organizations SET atype = 1 WHERE uuid = ?", memberId)).toBe(1);
  expect(
    await sql(
      "INSERT INTO two_step_setup_marks (user_uuid, cause, set_at) VALUES ((SELECT uuid FROM users WHERE email = ?), 'reset', strftime('%Y-%m-%d %H:%M:%f', 'now'))",
      hal.email,
    ),
  ).toBe(1);

  const held = await api.signIn(hal.email, hal.password);
  expect(held.status, JSON.stringify(held.body)).toBe(400);
  expect(held.body.KeykeeperNewDeviceCheck, JSON.stringify(held.body)).toBeTruthy();
  expect(held.body.KeykeeperNewDeviceCheck.email).toBe("later");
});

test("a second owner's Recover account, two-step login alone and then with a new master password: she gets in by email, only to set it up, on her usual browser and on a new device", async () => {
  const api = new Api(http);
  const { owner, orgId, orgName } = await company(api);
  const gail = await api.account("way-back-gail");
  await api.giveAuthenticator(gail);
  const memberId = await joinByEmail(api, owner, orgId, orgName, gail, { type: 0 });
  // Her usual browser, signed in with her authenticator app: no device token.
  const usual = randomUUID();
  const signedIn = await api.signIn(gail.email, gail.password, {
    deviceIdentifier: usual,
    twoFactorProvider: "0",
    twoFactorToken: await nextTotp(gail.email),
  });
  expect(signedIn.status, JSON.stringify(signedIn.body)).toBe(200);

  const recover = (data: Record<string, unknown>) =>
    api.call(owner, "PUT", `/api/organizations/${orgId}/users/${memberId}/recover-account`, data);
  const reset = await recover({ resetMasterPassword: false, resetTwoFactor: true });
  expect(reset.status, JSON.stringify(reset.body)).toBe(200);
  await inByEmailToSetUp(api, gail, usual);
  await inByEmailToSetUp(api, gail, randomUUID());

  const newHash = Buffer.from(`new-hash-${gail.email}`).toString("base64");
  const both = await recover({
    newMasterPasswordHash: newHash,
    key: encString(`user-key-after-recovery-${gail.email}`),
    resetMasterPassword: true,
    resetTwoFactor: true,
  });
  expect(both.status, JSON.stringify(both.body)).toBe(200);
  // An app that doesn't ask for a new master password is sent to the web
  // vault first, before any check or second step.
  const older = await api.signIn(gail.email, newHash, { deviceIdentifier: randomUUID() });
  expect(older.status, JSON.stringify(older.body)).toBe(400);
  expect(older.body.KeykeeperChoosePassword, JSON.stringify(older.body)).toBe(true);
  expect(older.body.KeykeeperNewDeviceCheck).toBeUndefined();
  await inByEmailToSetUp(api, gail, randomUUID(), newHash);
});

test("a recovery with a two-step reset names who really requires two-step login, not the organization that recovered her", async () => {
  const api = new Api(http);
  // Harbor Print requires two-step login of its admins; Mia is one.
  const { owner: harborOwner, orgId: harborId, orgName: harborName } = await company(api);
  const mia = await api.account("way-back-mia-two-orgs");
  await api.giveAuthenticator(mia);
  await joinByEmail(api, harborOwner, harborId, harborName, mia, { type: 1 });
  // Acme Dental, with account recovery and no rule, where she's a member.
  const acmeOwner = await api.account("way-back-acme-owner");
  await api.giveAuthenticator(acmeOwner);
  const acmeName = `Acme Dental ${randomUUID().slice(0, 6)}`;
  const acmeId = await api.organization(acmeOwner, acmeName);
  const policy = await api.call(acmeOwner, "PUT", `/api/organizations/${acmeId}/policies/8`, {
    policy: { enabled: true, data: { autoEnrollEnabled: true } },
  });
  expect(policy.status, JSON.stringify(policy.body)).toBe(200);
  const memberId = await joinByEmail(api, acmeOwner, acmeId, acmeName, mia, { type: 2 });

  const recovers = async (n: number) => {
    const newHash = Buffer.from(`new-hash-${n}-${mia.email}`).toString("base64");
    const both = await api.call(acmeOwner, "PUT", `/api/organizations/${acmeId}/users/${memberId}/recover-account`, {
      newMasterPasswordHash: newHash,
      key: encString(`user-key-after-recovery-${n}-${mia.email}`),
      resetMasterPassword: true,
      resetTwoFactor: true,
    });
    expect(both.status, JSON.stringify(both.body)).toBe(200);
  };
  const said = async (words: string) => {
    let text = "";
    await expect
      .poll(async () => {
        text = (await waitForMessage(mia.email, /recovered your PassBundle account/)).text;
        return text.includes(words);
      }, { timeout: 30_000 })
      .toBe(true);
    return text;
  };

  await recovers(1);
  const first = await said("requires it, so you set it up again first.");
  expect(first).toContain(`${harborName} requires it, so you set it up again first.`);
  expect(first).not.toContain(`${acmeName} requires it`);

  // Acme Dental requires it of everyone too: both are named.
  const on = await api.call(
    acmeOwner,
    "PUT",
    `/api/keykeeper/organizations/${acmeId}/admin-two-step`,
    withMasterPassword(acmeOwner, { required: true, everyone: true }),
  );
  expect(on.status, JSON.stringify(on.body)).toBe(200);
  await recovers(2);
  const second = await said(" require it, so you set it up again first.");
  expect(second).toContain(acmeName);
  expect(second).toContain(harborName);
});

test("an ordinary member, where the rule is on for everyone, whose two-step login an admin resets gets in by email, only to set it up", async () => {
  const api = new Api(http);
  const { owner, orgId, orgName } = await company(api, true);
  const hugo = await api.account("way-back-hugo");
  await api.giveAuthenticator(hugo);
  const memberId = await joinByEmail(api, owner, orgId, orgName, hugo, { type: 2 });
  const reset = await api.call(owner, "PUT", `/api/organizations/${orgId}/users/${memberId}/recover-account`, {
    resetMasterPassword: false,
    resetTwoFactor: true,
  });
  expect(reset.status, JSON.stringify(reset.body)).toBe(200);
  await inByEmailToSetUp(api, hugo, randomUUID());
});

test("someone just made an owner, whose first sign-in after that is on another computer, gets in by email, only to set it up", async () => {
  const api = new Api(http);
  const { owner, orgId, orgName } = await company(api);
  const iris = await api.account("way-back-iris");
  const memberId = await joinByEmail(api, owner, orgId, orgName, iris, { type: 2 });
  const promoted = await api.call(owner, "PUT", `/api/organizations/${orgId}/users/${memberId}`, {
    type: 0,
    collections: [],
    groups: [],
    accessAll: false,
    permissions: {},
  });
  expect(promoted.status, JSON.stringify(promoted.body)).toBe(200);
  await inByEmailToSetUp(api, iris, randomUUID());
});

test("someone who closes the tab halfway through setting up gets in again by email from another browser and from our app", async () => {
  const api = new Api(http);
  const { owner, orgId, orgName } = await company(api);
  const jon = await api.account("way-back-jon");
  const memberId = await joinByEmail(api, owner, orgId, orgName, jon, { type: 2 });
  const promoted = await api.call(owner, "PUT", `/api/organizations/${orgId}/users/${memberId}`, {
    type: 1,
    collections: [],
    groups: [],
    accessAll: false,
    permissions: {},
  });
  expect(promoted.status, JSON.stringify(promoted.body)).toBe(200);
  // Set-up started on one browser and given up.
  await inByEmailToSetUp(api, jon, randomUUID());
  // Another browser, then the app (an Android phone).
  await inByEmailToSetUp(api, jon, randomUUID());
  const phone = randomUUID();
  const held = await api.signIn(jon.email, jon.password, { deviceIdentifier: phone, deviceType: "0", deviceName: "pixel" });
  expect(held.status, JSON.stringify(held.body)).toBe(400);
  expect(held.body.KeykeeperNewDeviceCheck?.email, JSON.stringify(held.body)).toBe("now");
});

test("nobody recovers their own account, for two-step login or the master password, and is told where to go instead; another owner's reset of you works", async () => {
  const api = new Api(http);
  const { owner, orgId, orgName } = await company(api);
  const gail = await api.account("way-back-gail-own");
  await api.giveAuthenticator(gail);
  const gailId = await joinByEmail(api, owner, orgId, orgName, gail, { type: 0 });

  for (const body of [
    { resetMasterPassword: false, resetTwoFactor: true },
    { resetMasterPassword: true, resetTwoFactor: false, newMasterPasswordHash: "dGFrZW4=", key: encString("taken") },
  ]) {
    const own = await api.call(gail, "PUT", `/api/organizations/${orgId}/users/${gailId}/recover-account`, body);
    expect(own.status, JSON.stringify(own.body)).toBe(400);
    const words = own.body.message as string;
    expect(words).toMatch(
      /^You can't recover your own account\. If you know your master password, change it in Settings, Security\. If you forgot it, /,
    );
    // Only what's true for her: another owner there can recover her.
    expect(words).toContain(`ask another owner of ${orgName} to recover your account`);
    expect(words).toMatch(
      /If you lost your two-step login method, sign out, then use your two-step recovery code when you sign in\.$/,
    );
  }

  // Nothing changed for her: her session goes on, her authenticator app is
  // still on, and her master password still signs her in, with it.
  const methods = await api.call(gail, "GET", "/api/two-factor");
  expect(methods.status, JSON.stringify(methods.body)).toBe(200);
  expect((methods.body as { data: { type: number; enabled: boolean }[] }).data).toContainEqual(
    expect.objectContaining({ type: 0, enabled: true }),
  );
  const asked = await api.signIn(gail.email, gail.password);
  expect(asked.status, JSON.stringify(asked.body)).toBe(400);
  expect(asked.body, "her password, then her authenticator app").toHaveProperty(["TwoFactorProviders2", "0"]);
  await api.logIn(gail.email, gail.password);

  const theirs = await api.call(owner, "PUT", `/api/organizations/${orgId}/users/${gailId}/recover-account`, {
    resetMasterPassword: false,
    resetTwoFactor: true,
  });
  expect(theirs.status, JSON.stringify(theirs.body)).toBe(200);
});
