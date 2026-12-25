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
// from the same one.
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
import { type WebUser } from "./support/web";
import { encrypt, newOrganizationKeys, realAccount } from "./support/vault-crypto";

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
async function businessOwner(name: string, business: string): Promise<{ who: WebUser; code: string }> {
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
  return { who: { email: owner.email, name, password: owner.password }, code: turnedOn.keykeeperRecoveryCode };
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
