// The two-step recovery code where a company requires two-step login (DESIGN.md,
// "The two-step recovery code where a company requires two-step login"), in the
// web vault, on a server of its own with the new-device check on, as in
// production, and email. The account and its Business are made with real keys
// over the API, as the web vault makes them (the Business preset, so it
// requires two-step login of its admins from the start), since a browser the
// account has used would be one more device the check has to let in. Its only owner uses
// her recovery code on the "Recover two-step login" page from a browser she
// has never used, is taken to set up a new authenticator app, and signs in
// with it; and given up halfway, the code works again, from a new browser and
// from the same one. And a legacy contact's takeover (DESIGN.md, "Legacy
// contacts"), the grantor's mailbox never opened: the device token the
// takeover gives the contact's browser lets them sign in to the account there,
// a family member's straight to the vault, and a Business's only owner's
// through setting up two-step login to the company's vault. And an admin whose
// owner's Recover account gave her a new master password and reset her
// two-step login at once: she sets up two-step login first, then chooses her
// own master password, then her vault opens. And "Straight to set-up":
// someone who joins a company that requires two-step login goes straight to
// setting it up, then on into her vault; and a rule that comes on while she
// edits an item leaves her window open until she closes it.
import { type ChildProcess, spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  type APIRequestContext,
  type Browser,
  type BrowserContext,
  expect,
  type Page,
  request as playwrightRequest,
  test,
} from "@playwright/test";

import { twoStepWayBackServerPort } from "../paths.mjs";

import { totp } from "./api/support";
import { inviteParams, waitForMessage } from "./mail/mailbox";
import { chooseOwnPassword, expectChoosesOwn, notInAnyLeak } from "./support/recovered";
import { type WebUser } from "./support/web";
import {
  encrypt,
  masterKeys,
  newOrganizationKeys,
  type RealAccount,
  realAccount,
  realPersonalLogin,
  wrapForRecovery,
  wrapLegacyContactKey,
  wrapOrganizationKey,
} from "./support/vault-crypto";

const e2eDir = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const server = `https://127.0.0.1:${twoStepWayBackServerPort}`;

test.describe.configure({ mode: "serial", timeout: 300_000 });

let child: ChildProcess;
let dataDir: string;
let api: APIRequestContext;

test.beforeAll(async () => {
  dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "keykeeper-e2e-two-step-way-back-"));
  child = spawn(process.execPath, ["server.mjs"], {
    cwd: e2eDir,
    env: {
      ...process.env,
      KK_PORT: twoStepWayBackServerPort,
      KK_DATA_DIR: dataDir,
      KK_MAIL: "1",
      KK_NEW_DEVICE: "1",
    },
    stdio: "ignore",
  });
  api = await playwrightRequest.newContext({ baseURL: server, ignoreHTTPSErrors: true });
  await expect
    .poll(async () => (await api.get("/alive").catch(() => null))?.status() ?? 0, { timeout: 60_000 })
    .toBe(200);
});

test.afterAll(async () => {
  await api.dispose();
  const exited = new Promise((resolve) => child.once("exit", resolve));
  child.kill("SIGTERM");
  await exited;
  fs.rmSync(dataDir, { recursive: true, force: true });
});


/** A browser of its own, as a computer the account has never used. */
async function newBrowser(browser: Browser): Promise<{ context: BrowserContext; page: Page }> {
  const context = await browser.newContext({ baseURL: server, ignoreHTTPSErrors: true });
  return { context, page: await context.newPage() };
}

/**
 * A Business's only owner, made with real keys over the API: her account,
 * signed in there once (its first sign-in); an authenticator app, as the web
 * vault's two-step login settings turn one on, with the two-step recovery code
 * its first method makes; and the Business, as the web vault's New
 * organization makes one. Returns how she signs in, and the code.
 */
async function businessOwner(
  name: string,
  business: string,
): Promise<{
  who: WebUser;
  code: string;
  key: string;
  account: RealAccount;
  org: { id: string; key: Buffer; kem: ReturnType<typeof newOrganizationKeys>["kem"] };
}> {
  const owner = await realAccount(api, name);
  const headers = { Authorization: `Bearer ${owner.token}` };
  const started = await (
    await api.post("/api/two-factor/get-authenticator", { headers, data: { masterPasswordHash: owner.passwordHash } })
  ).json();
  const key = started.authenticator.key as string;
  const on = await api.post("/api/two-factor/authenticator", {
    headers,
    data: { key, token: totp(key, Date.now()), userVerificationToken: started.userVerificationToken },
  });
  const turnedOn = await on.json();
  expect(on.status(), JSON.stringify(turnedOn)).toBe(200);
  expect(turnedOn.keykeeperRecoveryCode, JSON.stringify(turnedOn)).toBeTruthy();

  const made = newOrganizationKeys(owner);
  const created = await api.post("/api/keykeeper/organizations", {
    headers,
    data: {
      name: business,
      preset: "business",
      billingEmail: owner.email,
      collectionName: encrypt(made.key, "Everyone"),
      adminsCollectionName: encrypt(made.key, "Admins"),
      ...made.body,
    },
  });
  expect(created.status(), await created.text()).toBe(200);
  const rule = await api.get(`/api/keykeeper/organizations/${made.id}/admin-two-step`, { headers });
  expect((await rule.json()).required, "the Business preset requires it of admins").toBe(true);
  return {
    who: { email: owner.email, name, password: owner.password },
    code: turnedOn.keykeeperRecoveryCode,
    key,
    account: owner,
    org: { id: made.id, key: made.key, kem: made.kem },
  };
}

/** The "Recover two-step login" page, filled in and sent. */
async function useRecoveryCode(page: Page, user: WebUser, code: string) {
  await page.goto("/#/recover-2fa");
  await page.getByLabel(/Email address/).fill(user.email);
  await page.getByRole("textbox", { name: /Master password/ }).fill(user.password);
  await page.getByRole("textbox", { name: /Recovery code/ }).fill(code);
  await page.getByRole("button", { name: "Submit" }).click();
}

/** "Set up two-step login to continue", up to the new key on the screen. */
async function startSettingUp(page: Page, user: WebUser): Promise<string> {
  await page.waitForURL(/#\/two-step-setup/, { timeout: 30_000 });
  const password = page.getByTestId("two-step-setup-password");
  if (await password.isVisible().catch(() => false)) {
    await password.fill(user.password);
  }
  await page.getByTestId("two-step-setup-authenticator").click();
  const key = (await page.getByTestId("two-step-setup-key").innerText()).trim();
  expect(key).toMatch(/^[A-Z2-7]{32}$/);
  return key;
}

test("the only owner uses her two-step recovery code to the end from a browser she has never used, then signs in with her new authenticator app", async ({
  browser,
}) => {
  const { who: ana, code } = await businessOwner("way-back-ana", "Acme Dental");

  const other = await newBrowser(browser);
  await useRecoveryCode(other.page, ana, code);
  const key = await startSettingUp(other.page, ana);
  await other.page.getByTestId("two-step-setup-code").fill(totp(key, Date.now()));
  await other.page.getByRole("button", { name: "Turn on" }).click();
  await expect(other.page.getByTestId("two-step-setup-done")).toBeVisible();
  const newCode = (await other.page.getByTestId("two-step-setup-recovery").innerText()).trim();
  expect(newCode.replace(/\s/g, "").toLowerCase()).not.toBe(code.replace(/\s/g, "").toLowerCase());
  await other.page.getByTestId("two-step-setup-continue").click();
  await other.page.waitForURL(/#\/login/);

  // Signed in with the new authenticator app.
  await other.page.getByLabel(/Email address/).fill(ana.email);
  await other.page.getByRole("button", { name: "Continue" }).click();
  await other.page.getByRole("textbox", { name: /Master password/ }).fill(ana.password);
  await other.page.getByRole("button", { name: "Sign in", exact: true }).click();
  await other.page.waitForURL(/#\/2fa/);
  await other.page.getByRole("textbox", { name: /Verification code/ }).fill(totp(key, Date.now() + 30_000));
  await other.page.getByRole("button", { name: "Continue" }).click();
  await other.page.waitForURL(/#\/vault/);

  // The old code is used up.
  const third = await newBrowser(browser);
  await useRecoveryCode(third.page, ana, code);
  await expect(third.page.getByText(/invalid/i).first()).toBeVisible();
  await other.context.close();
  await third.context.close();
});

test("given up halfway, the code works again, from a new browser and from the same one, and nothing changed meanwhile", async ({
  browser,
}) => {
  const { who: ben, code } = await businessOwner("way-back-ben", "Contoso");

  const first = await newBrowser(browser);
  await useRecoveryCode(first.page, ben, code);
  await startSettingUp(first.page, ben);
  await first.page.close();

  const second = await newBrowser(browser);
  await useRecoveryCode(second.page, ben, code);
  await startSettingUp(second.page, ben);
  await second.page.close();

  const again = await first.context.newPage();
  await useRecoveryCode(again, ben, code);
  await startSettingUp(again, ben);
  await first.context.close();
  await second.context.close();
});

test("the only owner can't turn off her last authenticator app, and moves to a new phone with her two-step recovery code instead", async ({
  browser,
}) => {
  const { who: cleo, code, key } = await businessOwner("way-back-cleo", "Harbor Print");

  // Her laptop, signed in with her authenticator app.
  const laptop = await newBrowser(browser);
  await laptop.page.goto("/#/login");
  await laptop.page.getByLabel(/Email address/).fill(cleo.email);
  await laptop.page.getByRole("button", { name: "Continue" }).click();
  await laptop.page.getByRole("textbox", { name: /Master password/ }).fill(cleo.password);
  await laptop.page.getByRole("button", { name: "Sign in", exact: true }).click();
  await laptop.page.waitForURL(/#\/2fa/);
  await laptop.page.getByRole("textbox", { name: /Verification code/ }).fill(totp(key, Date.now() + 30_000));
  await laptop.page.getByRole("button", { name: "Continue" }).click();
  await laptop.page.waitForURL(/#\/vault/);

  // "Turn off" for her only method: refused in the window, saying how to move
  // to a new phone, and still there after a toast would have gone.
  await laptop.page.goto("/#/settings/security/two-factor");
  await laptop.page
    .locator("bit-item")
    .filter({ has: laptop.page.getByRole("heading", { name: /^Authenticator app/ }) })
    .getByRole("button", { name: "Manage" })
    .click();
  const confirm = laptop.page.getByRole("dialog").filter({ has: laptop.page.getByRole("button", { name: "Continue" }) });
  await confirm.getByRole("textbox", { name: /Master password/ }).fill(cleo.password);
  await confirm.getByRole("button", { name: "Continue" }).click();
  const dialog = laptop.page.getByRole("dialog").filter({ has: laptop.page.getByRole("button", { name: "Turn off" }) });
  await dialog.getByRole("button", { name: "Turn off" }).click();
  await laptop.page.getByRole("dialog").getByRole("button", { name: "Yes" }).click();
  // In a warning callout, whose label for screen readers comes first.
  const refused = dialog.getByTestId("two-step-last-method");
  await expect(refused).toContainText(
    "Harbor Print requires two-step login, so this can't be turned off yet. Add a passkey or a security key first. New phone? Scan the code above with it. Lost the old one? Sign out, then use your two-step recovery code when you sign in, so the old one stops working.",
  );
  await laptop.page.waitForTimeout(7_000);
  await expect(refused).toBeVisible();
  await laptop.context.close();

  // Or, with the phone already gone: signed out, the code on the next sign-in
  // sets up the new phone; then she signs in with it.
  const later = await newBrowser(browser);
  await useRecoveryCode(later.page, cleo, code);
  const newKey = await startSettingUp(later.page, cleo);
  await later.page.getByTestId("two-step-setup-code").fill(totp(newKey, Date.now()));
  await later.page.getByRole("button", { name: "Turn on" }).click();
  await expect(later.page.getByTestId("two-step-setup-done")).toBeVisible();
  await later.page.getByTestId("two-step-setup-continue").click();
  await later.page.waitForURL(/#\/login/);
  await later.page.getByLabel(/Email address/).fill(cleo.email);
  await later.page.getByRole("button", { name: "Continue" }).click();
  await later.page.getByRole("textbox", { name: /Master password/ }).fill(cleo.password);
  await later.page.getByRole("button", { name: "Sign in", exact: true }).click();
  await later.page.waitForURL(/#\/2fa/);
  await later.page.getByRole("textbox", { name: /Verification code/ }).fill(totp(newKey, Date.now() + 30_000));
  await later.page.getByRole("button", { name: "Continue" }).click();
  await later.page.waitForURL(/#\/vault/);
  await later.context.close();
});

/**
 * `contact` is `grantor`'s legacy contact for Takeover, approved, over the API
 * with real keys as the web vaults do it: named, accepted from the emailed
 * invitation, confirmed with the grantor's user key wrapped to the contact's
 * own quantum-safe key, asked for, and approved by the grantor.
 */
async function approvedContact(grantor: RealAccount, contact: RealAccount) {
  const as = (who: RealAccount) => ({ Authorization: `Bearer ${who.token}` });
  const invited = await api.post("/api/emergency-access/invite", {
    headers: as(grantor),
    data: { email: contact.email, type: 1, waitTimeDays: 7 },
  });
  expect(invited.status(), await invited.text()).toBe(200);
  const message = await waitForMessage(contact.email, /Emergency access for/);
  const address = /https?:\/\/\S*accept-emergency\S*/.exec(message.text)![0];
  const link = new URLSearchParams(address.slice(address.indexOf("?") + 1));
  const id = link.get("id")!;
  const step = async (who: RealAccount, what: string, data?: object) => {
    const answer = await api.post(`/api/emergency-access/${id}/${what}`, { headers: as(who), data });
    expect(answer.status(), `${what}: ${await answer.text()}`).toBe(200);
  };
  await step(contact, "accept", { token: link.get("token") });
  await step(grantor, "confirm", { key: wrapLegacyContactKey(contact, id, grantor.userId, grantor.userKey) });
  await step(contact, "initiate");
  await step(grantor, "approve");
}

/**
 * The contact signs in to their own account in a browser they've never used:
 * held by the new-device check, and approved, with the number the browser
 * shows, from the session they're signed in with elsewhere.
 */
async function contactSignsIn(browser: Browser, contact: RealAccount) {
  const { context, page } = await newBrowser(browser);
  await signIn(page, contact.email, contact.password);
  await page.waitForURL(/#\/device-verification/, { timeout: 30_000 });
  const shown = page.getByTestId("keykeeper-new-device-number");
  await expect(shown).toHaveText(/^\s*[1-9][0-9]\s*$/);
  const number = (await shown.innerText()).trim();
  const headers = { Authorization: `Bearer ${contact.token}` };
  const checks = await (await api.get("/api/keykeeper/new-device-checks", { headers })).json();
  expect(checks.data, JSON.stringify(checks)).toHaveLength(1);
  const approved = await api.post(`/api/keykeeper/new-device-checks/${checks.data[0].id}/approve`, {
    headers,
    data: { number },
  });
  expect(approved.status(), await approved.text()).toBe(200);
  await page.waitForURL(/#\/vault/, { timeout: 30_000 });
  return { context, page };
}

/** The web vault's sign-in, up to the point the server answers. */
async function signIn(page: Page, email: string, password: string) {
  await page.goto("/#/login");
  await page.getByLabel(/Email address/).fill(email);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("textbox", { name: /Master password/ }).fill(password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
}

/**
 * Signs in again where the web vault already is on its sign-in page: after
 * setting up two-step login it goes there with the email filled in, on the
 * master password's step.
 */
async function signInAgain(page: Page, email: string, password: string) {
  const emailBox = page.getByLabel(/Email address/);
  const passwordBox = page.getByRole("textbox", { name: /Master password/ });
  await expect
    .poll(async () => (await emailBox.isVisible()) || (await passwordBox.isVisible()), { timeout: 30_000 })
    .toBe(true);
  if (await emailBox.isVisible()) {
    await emailBox.fill(email);
    await page.getByRole("button", { name: "Continue" }).click();
  }
  await passwordBox.fill(password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
}

/**
 * The contact takes over in their web vault: a new master password, saved
 * once the leaked-password check (a stand-in for the service here) says it's
 * in no list.
 */
async function takeOver(context: BrowserContext, page: Page, grantorEmail: string, password: string) {
  await context.route("https://api.pwnedpasswords.com/**", async (route) => {
    const prefix = new URL(route.request().url()).pathname.slice("/range/".length);
    const lines = Array.from(
      { length: 400 },
      (_, i) => `${prefix}${i}`.padEnd(35, "0").slice(0, 35).toUpperCase() + ":0",
    );
    await route.fulfill({
      status: 200,
      contentType: "text/plain",
      headers: { "access-control-allow-origin": "*" },
      body: lines.join("\r\n"),
    });
  });
  await page.goto("/#/settings/emergency-access");
  const row = page.getByRole("row").filter({ hasText: grantorEmail });
  await expect(row).toBeVisible({ timeout: 30_000 });
  await row.getByRole("button", { name: "Options" }).click();
  await page.getByRole("menuitem", { name: "Takeover" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("textbox", { name: /^New master password/ }).first().fill(password);
  await dialog.getByRole("textbox", { name: /Confirm new master password/ }).fill(password);
  await dialog.getByRole("button", { name: "Save" }).click();
  // Where to sign in to it first, in a window that stays until it's read.
  const done = page.getByRole("dialog").filter({ hasText: "Sign in to their account in this browser first." });
  await expect(done).toBeVisible({ timeout: 60_000 });
  await done.getByRole("button", { name: "Ok" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
}

test("a spouse takes over a family member's account and signs in to it from the same browser, while another browser waits for a code by email", async ({
  browser,
}) => {
  // Paul is in his family's organization, and has something of his own.
  const paul = await realAccount(api, "takeover-paul");
  const family = newOrganizationKeys(paul);
  const made = await api.post("/api/keykeeper/organizations", {
    headers: { Authorization: `Bearer ${paul.token}` },
    data: {
      name: "The Lopez family",
      preset: "family",
      billingEmail: paul.email,
      collectionName: encrypt(family.key, "Family"),
      ...family.body,
    },
  });
  expect(made.status(), await made.text()).toBe(200);
  await realPersonalLogin(api, paul, {
    name: "Credit union",
    username: "paul@credit-union.test",
    password: "not-a-real-password-2",
    uri: "https://credit-union.test",
  });
  const rosa = await realAccount(api, "takeover-rosa");
  await approvedContact(paul, rosa);

  const rosas = await contactSignsIn(browser, rosa);
  const newPassword = "rosa picked this long sentence for the family vault 9";
  await takeOver(rosas.context, rosas.page, paul.email, newPassword);

  // Another browser: a new device to Paul's account, which every session of
  // his has left, so only a code by email would let it in.
  const elsewhere = await newBrowser(browser);
  await signIn(elsewhere.page, paul.email, newPassword);
  await elsewhere.page.waitForURL(/#\/device-verification/, { timeout: 30_000 });
  await expect(elsewhere.page.getByTestId("keykeeper-new-device-send-code")).toBeVisible();
  await elsewhere.context.close();

  // Rosa's browser, in a new tab: straight to Paul's vault.
  const tab = await rosas.context.newPage();
  await signIn(tab, paul.email, newPassword);
  await tab.waitForURL(/#\/vault/, { timeout: 30_000 });
  await expect(tab.getByText("Credit union")).toBeVisible({ timeout: 60_000 });
  await rosas.context.close();
});

test("a legacy contact takes over a Business's only owner's account, sets up two-step login, and opens the company's vault", async ({
  browser,
}) => {
  const { who: dana, account } = await businessOwner("takeover-dana", "Birch Dental");
  const eli = await realAccount(api, "takeover-eli");
  await approvedContact(account, eli);

  const elis = await contactSignsIn(browser, eli);
  const newPassword = "eli picked this long sentence for the dental vault 4";
  await takeOver(elis.context, elis.page, dana.email, newPassword);

  // In Eli's browser, in a new tab: Dana's account, whose role requires two-step
  // login, goes on to set it up.
  const tab = await elis.context.newPage();
  const taken: WebUser = { ...dana, password: newPassword };
  await signIn(tab, dana.email, newPassword);
  const key = await startSettingUp(tab, taken);
  await tab.getByTestId("two-step-setup-code").fill(totp(key, Date.now()));
  await tab.getByRole("button", { name: "Turn on" }).click();
  await expect(tab.getByTestId("two-step-setup-done")).toBeVisible();
  await tab.getByTestId("two-step-setup-continue").click();
  await tab.waitForURL(/#\/login/);

  // Signed in with the new authenticator app: the company's vault.
  await signInAgain(tab, dana.email, newPassword);
  await tab.waitForURL(/#\/2fa/);
  await tab.getByRole("textbox", { name: /Verification code/ }).fill(totp(key, Date.now() + 30_000));
  await tab.getByRole("button", { name: "Continue" }).click();
  await tab.waitForURL(/#\/vault/);
  await expect(tab.getByText("Birch Dental").first()).toBeVisible({ timeout: 60_000 });
  await expect(tab.getByText("Everyone").first()).toBeVisible();
  await elis.context.close();
});

/** An authenticator app for an account, as the web vault's settings turn one on, with its session. */
async function turnOnAuthenticator(account: RealAccount): Promise<string> {
  const headers = { Authorization: `Bearer ${account.token}` };
  const started = await (
    await api.post("/api/two-factor/get-authenticator", { headers, data: { masterPasswordHash: account.passwordHash } })
  ).json();
  const key = started.authenticator.key as string;
  const on = await api.post("/api/two-factor/authenticator", {
    headers,
    data: { key, token: totp(key, Date.now()), userVerificationToken: started.userVerificationToken },
  });
  expect(on.status(), await on.text()).toBe(200);
  return key;
}

/**
 * An authenticator app's code for a time step after `used`, the last one the
 * server took: it takes each step once. Waits for the clock when it has to.
 */
async function codeAfter(page: Page, key: string, used: number): Promise<{ code: string; step: number }> {
  for (;;) {
    const step = Math.floor(Date.now() / 30_000) + 1;
    if (step > used) {
      return { code: totp(key, step * 30_000), step };
    }
    await page.waitForTimeout(2_000);
  }
}

test("an admin whose owner gave her a new master password and reset her two-step login sets it up, then chooses her own, then opens her vault", async ({
  browser,
}) => {
  const { account: olivia, org } = await businessOwner("both-olivia", "Juniper Dental");
  const asOlivia = { Authorization: `Bearer ${olivia.token}` };
  const policy = await api.put(`/api/organizations/${org.id}/policies/8`, {
    headers: asOlivia,
    data: { policy: { enabled: true, data: { autoEnrollEnabled: true } } },
  });
  expect(policy.status(), await policy.text()).toBe(200);

  // Mia: an authenticator app, something of her own, and an admin of Juniper
  // Dental, which requires two-step login of its admins, enrolled in account
  // recovery.
  const mia = await realAccount(api, "both-mia");
  await turnOnAuthenticator(mia);
  await realPersonalLogin(api, mia, {
    name: "Mia's own bank",
    username: "mia",
    password: "bank-secret",
    uri: "https://bank.example.test",
  });
  const invited = await api.post(`/api/organizations/${org.id}/users/invite`, {
    headers: asOlivia,
    data: { emails: [mia.email], type: 1, collections: [], groups: [], permissions: {} },
  });
  expect(invited.status(), await invited.text()).toBe(200);
  const link = inviteParams(await waitForMessage(mia.email, /Join Juniper Dental/));
  const place = `/api/organizations/${org.id}/users/${link.get("organizationUserId")}`;
  const accepted = await api.post(`${place}/accept`, {
    headers: { Authorization: `Bearer ${mia.token}` },
    data: { token: link.get("token"), resetPasswordKey: wrapForRecovery(org, mia.userId, mia.userKey) },
  });
  expect(accepted.status(), await accepted.text()).toBe(200);
  const confirmed = await api.post(`${place}/confirm`, {
    headers: asOlivia,
    data: { key: wrapOrganizationKey(mia, org.id, org.key) },
  });
  expect(confirmed.status(), await confirmed.text()).toBe(200);

  // Olivia's Recover account: a new master password, and two-step login reset.
  const GIVEN = "a passphrase Olivia made up for Mia 2026";
  const OWN = "only Mia knows this passphrase now 2026";
  const given = masterKeys(mia.email, GIVEN);
  const recovered = await api.put(`${place}/recover-account`, {
    headers: asOlivia,
    data: {
      newMasterPasswordHash: given.passwordHash,
      key: encrypt(given.stretched, mia.userKey),
      resetMasterPassword: true,
      resetTwoFactor: true,
    },
  });
  expect(recovered.status(), await recovered.text()).toBe(200);

  // A browser she has never used: every session of hers ended with the
  // recovery, so a code by email lets it in, as it does after a reset.
  const { context, page } = await newBrowser(browser);
  await notInAnyLeak(context);
  await signIn(page, mia.email, GIVEN);
  await page.waitForURL(/#\/device-verification/, { timeout: 30_000 });
  await page.getByTestId("keykeeper-new-device-send-code").click();
  const mail = await waitForMessage(mia.email, /Your code to sign in on a new device/);
  await page.getByTestId("keykeeper-new-device-code").fill(/\b(\d{8})\b/.exec(mail.text)![1]);
  await page.getByRole("button", { name: "Continue signing in" }).click();

  // First two-step login.
  const key = await startSettingUp(page, { email: mia.email, name: "both-mia", password: GIVEN });
  const setUp = await codeAfter(page, key, 0);
  await page.getByTestId("two-step-setup-code").fill(setUp.code);
  await page.getByRole("button", { name: "Turn on" }).click();
  await expect(page.getByTestId("two-step-setup-done")).toBeVisible();
  await page.getByTestId("two-step-setup-continue").click();
  await page.waitForURL(/#\/login/);

  // Then her own master password.
  await signInAgain(page, mia.email, GIVEN);
  await page.waitForURL(/#\/2fa/);
  const second = await codeAfter(page, key, setUp.step);
  await page.getByRole("textbox", { name: /Verification code/ }).fill(second.code);
  await page.getByRole("button", { name: "Continue" }).click();
  await expectChoosesOwn(page);
  await chooseOwnPassword(page, GIVEN, OWN);

  // Then her vault.
  await signInAgain(page, mia.email, OWN);
  await page.waitForURL(/#\/2fa/);
  const third = await codeAfter(page, key, second.step);
  await page.getByRole("textbox", { name: /Verification code/ }).fill(third.code);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.waitForURL(/#\/vault/, { timeout: 30_000 });
  await expect(page.getByText("Mia's own bank").first()).toBeVisible({ timeout: 60_000 });
  await context.close();
});

test("an only owner's Recover account on her own row shows her own ways back, and Save stays off", async ({
  browser,
}) => {
  const { who: maria, account, org, key } = await businessOwner("own-maria", "Harbor Print");
  const asMaria = { Authorization: `Bearer ${account.token}` };
  // Account recovery on, and Maria enrolled in it, as the web vault enrolls her.
  const policy = await api.put(`/api/organizations/${org.id}/policies/8`, {
    headers: asMaria,
    data: { policy: { enabled: true, data: { autoEnrollEnabled: false } } },
  });
  expect(policy.status(), await policy.text()).toBe(200);
  const enrolled = await api.put(`/api/organizations/${org.id}/users/${account.userId}/reset-password-enrollment`, {
    headers: asMaria,
    data: {
      resetPasswordKey: wrapForRecovery(org, account.userId, account.userKey),
      masterPasswordHash: account.passwordHash,
    },
  });
  expect(enrolled.status(), await enrolled.text()).toBe(200);
  // A legacy contact who can take over.
  await approvedContact(account, await realAccount(api, "own-paul"));

  // Her browser, signed in with her authenticator app.
  const { context, page } = await newBrowser(browser);
  await signIn(page, maria.email, maria.password);
  await page.waitForURL(/#\/2fa/);
  await page.getByRole("textbox", { name: /Verification code/ }).fill(totp(key, Date.now() + 30_000));
  await page.getByRole("button", { name: "Continue" }).click();
  await page.waitForURL(/#\/vault/);

  // Her own row: only her own ways back, and nothing to save.
  await page.goto(`/#/organizations/${org.id}/members`);
  await page.getByRole("row").filter({ hasText: maria.email }).getByRole("button", { name: "Options" }).click();
  await page.getByRole("menuitem", { name: "Recover account" }).click();
  const dialog = page.getByRole("dialog", { name: /Recover account/ });
  await expect(dialog.getByTestId("recover-account-own")).toHaveText(
    "You can't recover your own account. If you know your master password, change it in Settings, Security. If you forgot it, ask your legacy contact to take over your account. If you lost your two-step login method, sign out, then use your two-step recovery code when you sign in.",
    { timeout: 30_000 },
  );
  await expect(dialog.getByRole("button", { name: "Save" })).toBeDisabled();
  await context.close();
});

/** Invites `account` to the organization, by email. Returns her place there and the invitation's link. */
async function invite(owner: RealAccount, orgId: string, account: RealAccount, type: number) {
  const invited = await api.post(`/api/organizations/${orgId}/users/invite`, {
    headers: { Authorization: `Bearer ${owner.token}` },
    data: { emails: [account.email], type, collections: [], groups: [], permissions: {} },
  });
  expect(invited.status(), await invited.text()).toBe(200);
  const link = inviteParams(await waitForMessage(account.email, /^Join /));
  return { place: `/api/organizations/${orgId}/users/${link.get("organizationUserId")}`, link };
}

/**
 * Opens the account's vault in a browser it has never used. Its other
 * sessions end first, so no device of its own can approve this one and a code
 * by email lets it in. `at` is the page to open, the sign-in page if none.
 */
async function openVault(browser: Browser, account: RealAccount, at?: string) {
  const ended = await api.post("/api/accounts/security-stamp", {
    headers: { Authorization: `Bearer ${account.token}` },
    data: { masterPasswordHash: account.passwordHash },
  });
  expect(ended.status(), await ended.text()).toBe(200);
  const opened = await newBrowser(browser);
  const { page } = opened;
  if (at == null) {
    await signIn(page, account.email, account.password);
  } else {
    await page.goto(at);
    await signInAgain(page, account.email, account.password);
  }
  await page.waitForURL(/#\/device-verification/, { timeout: 30_000 });
  await page.getByTestId("keykeeper-new-device-send-code").click();
  const mail = await waitForMessage(account.email, /Your code to sign in on a new device/);
  await page.getByTestId("keykeeper-new-device-code").fill(/\b(\d{8})\b/.exec(mail.text)![1]);
  await page.getByRole("button", { name: "Continue signing in" }).click();
  return opened;
}

/** Every page the tab was on, in order, so a test can say one was never there. */
function pagesOf(page: Page): string[] {
  const pages: string[] = [];
  page.on("framenavigated", (frame) => {
    if (frame === page.mainFrame()) {
      pages.push(frame.url());
    }
  });
  return pages;
}

/** "Set up two-step login to continue", from the choice to the vault, which opens without signing in again. */
async function setUpAndGoOn(page: Page, user: WebUser) {
  const pages = pagesOf(page);
  const key = await startSettingUp(page, user);
  await page.getByTestId("two-step-setup-code").fill(totp(key, Date.now()));
  await page.getByRole("button", { name: "Turn on" }).click();
  await expect(page.getByTestId("two-step-setup-recovery")).toHaveText(/^\s*[A-Z2-7]{32}\s*$/);
  await expect(page.getByText("Now sign in again")).toHaveCount(0);
  await page.getByTestId("two-step-setup-continue").click();
  await page.waitForURL(/#\/vault/, { timeout: 30_000 });
  await expect(page).toHaveTitle(/^Items/);
  expect(
    pages.filter((url) => /#\/(login|lock|2fa)/.test(url)),
    "never the sign-in page",
  ).toEqual([]);
}

test("someone who joins a company that requires two-step login goes straight to setting it up, then on into her vault", async ({
  browser,
}) => {
  const { account: olivia, org } = await businessOwner("join-olivia", "Harbor Print Co.");
  const nora = await realAccount(api, "join-nora");
  const { link } = await invite(olivia, org.id, nora, 1);

  // Her invitation's link, in a browser she has never used: she signs in,
  // which accepts it, and the next page is set-up, naming the company. The
  // master password she just typed isn't asked for again.
  const { context, page } = await openVault(browser, nora, `/#/accept-organization/?${link}`);
  await page.waitForURL(/#\/two-step-setup/, { timeout: 30_000 });
  await expect(page.getByTestId("two-step-setup-why")).toContainText("Two-step login is required at Harbor Print Co.");
  await expect(page.getByTestId("two-step-setup-password")).toHaveCount(0);
  await setUpAndGoOn(page, { email: nora.email, name: "join-nora", password: nora.password });
  await context.close();
});

/**
 * Opal is editing an item, her user name changed and not saved, when a rule
 * comes to require two-step login of her, which she doesn't have. Her window
 * stays, with what she typed, and saving it says why it can't.
 */
async function editingAsTheRuleComesOn(browser: Browser, mark: string) {
  const { account: olivia, org } = await businessOwner(`${mark}-olivia`, "Harbor Print Co.");
  // Opal: no two-step login, a member of Harbor Print Co., which requires it
  // only of its admins.
  const opal = await realAccount(api, `${mark}-opal`);
  await realPersonalLogin(api, opal, {
    name: "Opal's paper supplier",
    username: "opal",
    password: "paper-secret",
    uri: "https://paper.example.test",
  });
  const { place, link } = await invite(olivia, org.id, opal, 2);
  const accepted = await api.post(`${place}/accept`, {
    headers: { Authorization: `Bearer ${opal.token}` },
    data: { token: link.get("token"), resetPasswordKey: wrapForRecovery(org, opal.userId, opal.userKey) },
  });
  expect(accepted.status(), await accepted.text()).toBe(200);
  const confirmed = await api.post(`${place}/confirm`, {
    headers: { Authorization: `Bearer ${olivia.token}` },
    data: { key: wrapOrganizationKey(opal, org.id, org.key) },
  });
  expect(confirmed.status(), await confirmed.text()).toBe(200);

  const { context, page } = await openVault(browser, opal);
  await page.waitForURL(/#\/vault/, { timeout: 30_000 });
  await page.getByRole("button", { name: "Opal's paper supplier" }).first().click();
  const view = page.getByRole("dialog", { name: /View login/i });
  await view.getByRole("button", { name: "Edit" }).click();
  const edit = page.getByRole("dialog", { name: /Edit login/i });
  const username = edit.getByRole("textbox", { name: "Username", exact: true });
  await username.fill("opal@paper.example.test");

  // Olivia makes her an owner: the rule covers her now, and she has no method.
  const owner = await api.put(place, {
    headers: { Authorization: `Bearer ${olivia.token}` },
    data: { type: 0, collections: [], groups: [], permissions: {} },
  });
  expect(owner.status(), await owner.text()).toBe(200);

  await edit.getByRole("button", { name: "Save" }).click();
  await expect(
    page.getByText("Harbor Print Co. requires two-step login. Set it up before you go on."),
  ).toBeVisible();
  await expect(username).toHaveValue("opal@paper.example.test");
  expect(page.url()).toMatch(/#\/vault/);
  return { opal, context, page, edit };
}

test("a two-step rule that comes on while she edits an item keeps what she typed, says why it can't be saved, and goes to set-up when she closes it", async ({
  browser,
}) => {
  const { opal, context, page, edit } = await editingAsTheRuleComesOn(browser, "edit");

  // Closing it goes to set-up, and set-up on into her vault, with the item
  // as it was.
  await edit.getByRole("button", { name: "Close" }).click();
  const discard = page.getByRole("dialog").getByRole("button", { name: /Discard|Leave|Yes/ });
  if (await discard.isVisible().catch(() => false)) {
    await discard.click();
  }
  await page.waitForURL(/#\/two-step-setup/, { timeout: 30_000 });
  await expect(page.getByTestId("two-step-setup-why")).toContainText("Two-step login is required at Harbor Print Co.");
  await setUpAndGoOn(page, { email: opal.email, name: "edit-opal", password: opal.password });
  await page.getByRole("button", { name: "Opal's paper supplier" }).first().click();
  const view = page.getByRole("dialog", { name: /View login/i });
  await expect(view.getByRole("textbox", { name: "Username" })).toHaveValue("opal");
  await context.close();
});

test("setting two-step login up in another tab signs out the one with an item open, which says so on its sign-in page", async ({
  browser,
}) => {
  const { opal, context, page } = await editingAsTheRuleComesOn(browser, "tabs");

  // She leaves it open, and signs in in a second tab, where she sets it up.
  const other = await context.newPage();
  await signIn(other, opal.email, opal.password);
  const key = await startSettingUp(other, { email: opal.email, name: "tabs-opal", password: opal.password });
  const pages = pagesOf(page);
  await other.getByTestId("two-step-setup-code").fill(totp(key, Date.now()));
  await other.getByRole("button", { name: "Turn on" }).click();
  await expect(other.getByTestId("two-step-setup-done")).toBeVisible();

  // The first tab ends on the sign-in page, not on a set-up that's over.
  await page.waitForURL(/#\/login/, { timeout: 30_000 });
  await expect(page.getByTestId("keykeeper-signed-out")).toContainText("You've been signed out.");
  expect(pages.filter((url) => url.includes("two-step-setup"))).toEqual([]);
  await context.close();
});

for (const both of [false, true]) {
  test(`after her admin resets ${both ? "her master password and her two-step login" : "only her two-step login"}, a new device a minute later: every screen to her vault`, async ({
    browser,
  }, testInfo) => {
    const tag = both ? "both" : "two-step";
    const { account: olivia, org } = await businessOwner(`screens-olivia-${tag}`, "Juniper Dental");
    const asOlivia = { Authorization: `Bearer ${olivia.token}` };
    const policy = await api.put(`/api/organizations/${org.id}/policies/8`, {
      headers: asOlivia,
      data: { policy: { enabled: true, data: { autoEnrollEnabled: true } } },
    });
    expect(policy.status(), await policy.text()).toBe(200);
    const mia = await realAccount(api, `screens-mia-${tag}`);
    await turnOnAuthenticator(mia);
    await realPersonalLogin(api, mia, {
      name: "Mia's own bank",
      username: "mia",
      password: "bank-secret",
      uri: "https://bank.example.test",
    });
    const invited = await api.post(`/api/organizations/${org.id}/users/invite`, {
      headers: asOlivia,
      data: { emails: [mia.email], type: 1, collections: [], groups: [], permissions: {} },
    });
    expect(invited.status(), await invited.text()).toBe(200);
    const link = inviteParams(await waitForMessage(mia.email, /Join Juniper Dental/));
    const place = `/api/organizations/${org.id}/users/${link.get("organizationUserId")}`;
    const accepted = await api.post(`${place}/accept`, {
      headers: { Authorization: `Bearer ${mia.token}` },
      data: { token: link.get("token"), resetPasswordKey: wrapForRecovery(org, mia.userId, mia.userKey) },
    });
    expect(accepted.status(), await accepted.text()).toBe(200);
    const confirmed = await api.post(`${place}/confirm`, {
      headers: asOlivia,
      data: { key: wrapOrganizationKey(mia, org.id, org.key) },
    });
    expect(confirmed.status(), await confirmed.text()).toBe(200);

    // Olivia's Recover account.
    const GIVEN = "a passphrase Olivia made up for Mia 2026";
    const OWN = "only Mia knows this passphrase now 2026";
    const given = masterKeys(mia.email, GIVEN);
    const recovered = await api.put(`${place}/recover-account`, {
      headers: asOlivia,
      data: both
        ? {
            newMasterPasswordHash: given.passwordHash,
            key: encrypt(given.stretched, mia.userKey),
            resetMasterPassword: true,
            resetTwoFactor: true,
          }
        : { resetMasterPassword: false, resetTwoFactor: true },
    });
    expect(recovered.status(), await recovered.text()).toBe(200);
    const password = both ? GIVEN : mia.password;

    // Each screen she sees, and what she does there.
    const screens: string[] = [];
    const { context, page } = await newBrowser(browser);
    const seen = async (what: string) => {
      await page.waitForLoadState("networkidle").catch(() => {});
      const where = new URL(page.url()).hash.replace(/\?.*$/, "");
      const heading = (await page.locator("main h1, main h2, h1, h2").first().innerText().catch(() => "")).trim();
      screens.push(`${screens.length + 1}. ${where} "${heading}": ${what}`);
      await page.screenshot({ path: testInfo.outputPath(`${tag}-${screens.length}.png`), fullPage: true });
    };

    await page.goto("/#/login");
    await seen("types her email, Continue");
    await page.getByLabel(/Email address/).fill(mia.email);
    await page.getByRole("button", { name: "Continue" }).click();
    await page.getByRole("textbox", { name: /Master password/ }).waitFor();
    await seen(`types the master password ${both ? "Olivia gave her" : "she knows"}, Sign in`);
    await page.getByRole("textbox", { name: /Master password/ }).fill(password);
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await page.waitForURL(/#\/device-verification/, { timeout: 30_000 });
    await seen("Send code");
    await page.getByTestId("keykeeper-new-device-send-code").click();
    const mail = await waitForMessage(mia.email, /Your code to sign in on a new device/);
    await seen("types the emailed code, Continue signing in");
    await page.getByTestId("keykeeper-new-device-code").fill(/\b(\d{8})\b/.exec(mail.text)![1]);
    await page.getByRole("button", { name: "Continue signing in" }).click();

    await page.waitForURL(/#\/two-step-setup/, { timeout: 30_000 });
    const asks = await page.getByTestId("two-step-setup-password").isVisible().catch(() => false);
    await seen(`${asks ? "types her master password again, " : ""}picks an authenticator app`);
    if (asks) {
      await page.getByTestId("two-step-setup-password").fill(password);
    }
    await page.getByTestId("two-step-setup-authenticator").click();
    const key = (await page.getByTestId("two-step-setup-key").innerText()).trim();
    await seen("scans the code with her phone, types its code, Turn on");
    const setUp = await codeAfter(page, key, 0);
    await page.getByTestId("two-step-setup-code").fill(setUp.code);
    await page.getByRole("button", { name: "Turn on" }).click();
    await expect(page.getByTestId("two-step-setup-done")).toBeVisible();
    await seen("keeps her new two-step recovery code, Continue");
    await page.getByTestId("two-step-setup-continue").click();

    // Then wherever it goes, until her vault.
    let step = setUp.step;
    let chosen = false;
    for (let i = 0; i < 6 && !/#\/vault/.test(page.url()); i++) {
      await page.waitForURL(/#\/(login|2fa|vault|update-temp-password|set-password|change-password)/, { timeout: 30_000 });
      const at = new URL(page.url()).hash;
      if (/#\/vault/.test(at)) {
        break;
      }
      if (/#\/login/.test(at)) {
        await seen("types her master password again, Sign in");
        await signInAgain(page, mia.email, chosen ? OWN : password);
      } else if (/#\/2fa/.test(at)) {
        await seen("types her authenticator app's code, Continue");
        const next = await codeAfter(page, key, step);
        step = next.step;
        await page.getByRole("textbox", { name: /Verification code/ }).fill(next.code);
        await page.getByRole("button", { name: "Continue" }).click();
      } else {
        await seen("types the given one, then her own twice, Change master password");
        await chooseOwnPassword(page, GIVEN, OWN);
        chosen = true;
      }
      await page.waitForURL((url) => url.hash !== at, { timeout: 30_000 }).catch(() => {});
    }
    await page.waitForURL(/#\/vault/, { timeout: 30_000 });
    await expect(page.getByText("Mia's own bank").first()).toBeVisible({ timeout: 60_000 });
    await seen("her vault");
    console.log(`SCREENS ${tag}:\n${screens.join("\n")}`);
    fs.writeFileSync(testInfo.outputPath(`${tag}-screens.txt`), screens.join("\n") + "\n");
    await context.close();
  });
}
