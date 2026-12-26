// Getting back into a personal account, in the web vault (DESIGN.md, "Getting
// back into a personal account"): the sign-up steps "If you forget your master
// password" and the recovery code, Strict at sign-up, and (below) forgetting the
// master password and getting back in with the code. Each test signs up in the
// browser on a server of its own (tests/support/recovery-server.ts), which runs
// the job that ends waits every second, and reads what the server kept from its
// database.
import { randomUUID } from "node:crypto";
import fs from "node:fs";

import { type Browser, type BrowserContext, expect, type Page, test } from "@playwright/test";

import { mailHttpPort, noEmailRecoveryWebServerPort, recoveryWebServerPort } from "../paths.mjs";
import {
  createAccount as createExtensionAccount,
  extensionIdOf,
  launchWithExtension,
  logInPopup,
  openPopup,
} from "./support/extension";
import { signInWithPassword } from "./support/recovered";
import { fromWords, recoveryVectors } from "./support/recovery-code";
import { emailedCode, linkToken, type Person, RecoveryServer, typedPassword } from "./support/recovery-server";
import { inviteParams, joinByEmail, waitForMessage } from "./mail/mailbox";
import { totp } from "./api/support";
import { answerTwoStep, giveAuthenticator, masterPasswordHash } from "./support/two-step";
import {
  encrypt,
  newOrganizationKeys,
  realAccount,
  wrapForRecovery,
  wrapOrganizationKey,
} from "./support/vault-crypto";
import { keepAWayBack, saveRecoveryCode, skipImport, skipSecondStep } from "./support/web";

// Each test signs up, and some go on through several pages and emails.
test.describe.configure({ timeout: 240_000 });

const server = new RecoveryServer(recoveryWebServerPort);
const noEmail = new RecoveryServer(noEmailRecoveryWebServerPort);
const withEmail = `https://127.0.0.1:${recoveryWebServerPort}`;
const withoutEmail = `https://127.0.0.1:${noEmailRecoveryWebServerPort}`;

test.beforeAll(async () => {
  await server.start();
  await noEmail.start({ KK_MAIL: "0" });
});

test.afterAll(async () => {
  await server.end();
  await noEmail.end();
});

const PASSWORD = "the long walk home from the lighthouse in 1998";

/** Someone new, and the sign-up form filled in up to Create account. */
async function createAccount(page: Page, base: string, name: string) {
  const email = `${name}-${randomUUID().slice(0, 8)}@recovery.example.test`;
  await page.goto(`${base}/#/signup`);
  await page.getByLabel(/Email address/).fill(email);
  await page.getByLabel("Name").fill(name);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("textbox", { name: /^Master password/ }).first().fill(PASSWORD);
  await page.getByRole("textbox", { name: /Confirm master password/ }).fill(PASSWORD);
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page.getByRole("heading", { name: "If you forget your master password" })).toBeVisible();
  return email;
}

const userId = (on: RecoveryServer, email: string) =>
  on.read("SELECT uuid FROM users WHERE email = ?", email) as Promise<string | null>;

/** What every unlock shows after "This wasn't me", until a new master password is set. */
const MUST_CHANGE = `Someone used "This wasn't me" for this account, so set a new master password before you go on.`;

/** Unlocks a web vault tab from its lock screen with the master password. */
async function unlockTab(page: Page) {
  const masterPassword = page.getByRole("textbox", { name: /^Master password/ });
  await expect(masterPassword).toBeVisible({ timeout: 30_000 });
  await masterPassword.fill(PASSWORD);
  await page.getByRole("button", { name: "Unlock", exact: true }).click();
  await expect(masterPassword).toHaveCount(0, { timeout: 30_000 });
}

/** Whether the tab keeps a reload key's record ("Staying unlocked across a reload"). */
const reloadKeyKept = (page: Page) =>
  page.evaluate(() => Object.keys(sessionStorage).some((key) => key.endsWith("_keykeeperReloadKey_reloadKey")));

/** How many new-sign-in emails went to `email`. */
async function newSignIns(email: string): Promise<number> {
  const response = await fetch(`http://127.0.0.1:${mailHttpPort}/messages?to=${encodeURIComponent(email)}`);
  const messages: { subject: string }[] = await response.json();
  return messages.filter((m) => /^New sign-in to your PassBundle account/.test(m.subject)).length;
}

test("signing up: nothing picked, then each choice's button and line, then Keep a way back and the recovery code it keeps", async ({
  page,
}) => {
  const email = await createAccount(page, withEmail, "keep");
  await expect(page.getByText("Pick one. This decides whether you can ever get back into your vault.")).toBeVisible();
  await expect(page.getByText("You can change this later in Settings, under Getting back in.")).toBeVisible();

  // Nothing picked.
  await expect(page.getByRole("radio", { checked: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Continue", exact: true })).toBeDisabled();
  await expect(page.getByText("Pick one to continue.")).toBeVisible();

  // Keep's path names the emailed code on a server that sends email.
  const keep = page.getByRole("radio", { name: /Keep a way back/ });
  const strict = page.getByRole("radio", { name: /Strict: no way back/ });
  await expect(keep).toContainText("Most people pick this");
  await expect(keep).toContainText("Recovery code");
  await expect(keep).toContainText("Emailed code");
  await expect(keep).toContainText("3-day wait");
  await expect(keep).toContainText("You're back in");
  await expect(keep).toContainText("Next you get 12 words to write down or print, and keep somewhere safe.");
  await expect(strict).toContainText("For people who never forget");
  await expect(strict).toContainText("Your vault is gone");
  await expect(strict).toContainText("Nobody can get you back in: not us, not a code, not anyone.");

  // Strict: the warning and its tick, unticked each time it's picked.
  await strict.click();
  await expect(strict).toHaveAttribute("aria-checked", "true");
  await expect(page.getByText("With Strict, forgetting your master password means losing everything in your vault.")).toBeVisible();
  const understand = page.getByRole("checkbox", { name: "I understand nobody can get me back in" });
  await expect(understand).not.toBeChecked();
  await expect(page.getByRole("button", { name: "Turn on Strict" })).toBeDisabled();
  await expect(page.getByText("Tick the box to continue with Strict.")).toBeVisible();
  await understand.check();
  await expect(page.getByRole("button", { name: "Turn on Strict" })).toBeEnabled();
  await expect(page.getByText("Next: your second step. No recovery code is made.")).toBeVisible();

  // Keep, picked with Space from the keyboard: its button and line.
  await keep.focus();
  await page.keyboard.press("Space");
  await expect(keep).toHaveAttribute("aria-checked", "true");
  await expect(page.getByText("Next: your 12-word recovery code.")).toBeVisible();
  await strict.click();
  await expect(page.getByRole("checkbox", { name: "I understand nobody can get me back in" })).not.toBeChecked();
  await keep.click();
  await page.getByRole("button", { name: "Continue to my recovery code" }).click();

  // The sheet: 12 words, the email, the server, and Continue only once saved.
  const words = page.getByTestId("keykeeper-recovery-code-word");
  await expect(words).toHaveCount(12);
  await expect(page.getByTestId("keykeeper-recovery-code-email")).toHaveText(email);
  await expect(page.getByTestId("keykeeper-recovery-code-server")).toContainText(`127.0.0.1:${recoveryWebServerPort}`);
  await expect(page.getByTestId("keykeeper-recovery-code-sheet-lines")).toHaveText(/^\s*With your email, this sheet can open your vault\./);
  await expect(page.getByTestId("keykeeper-recovery-code-continue")).toBeDisabled();
  await page.getByRole("checkbox", { name: "I saved my recovery code" }).check();
  await page.getByTestId("keykeeper-recovery-code-continue").click();

  // A wrong word shows the sheet again.
  const prompt = await page.getByTestId("keykeeper-recovery-code-check-prompt").innerText();
  const [, first, second] = /word (\d+) and word (\d+)/.exec(prompt) ?? [];
  expect(Number(first)).toBeLessThan(Number(second));
  await page.getByLabel(`Word ${first}`, { exact: true }).fill("notaword");
  await page.getByLabel(`Word ${second}`, { exact: true }).fill("notaword");
  await page.getByTestId("keykeeper-recovery-code-check-continue").click();
  await expect(page.getByText("One of those words wasn't right. Check your sheet and try again.")).toBeVisible();
  await expect(words).toHaveCount(12);

  // Then the right two: the account is made with that code.
  await page.getByRole("checkbox", { name: "I saved my recovery code" }).check();
  const shown = (await words.allInnerTexts()).map((text) => text.replace(/^\s*\d+\.\s*/, "").trim());
  await page.getByTestId("keykeeper-recovery-code-continue").click();
  const again = await page.getByTestId("keykeeper-recovery-code-check-prompt").innerText();
  const [, a, b] = /word (\d+) and word (\d+)/.exec(again) ?? [];
  await page.getByLabel(`Word ${a}`, { exact: true }).fill(shown[Number(a) - 1]);
  await page.getByLabel(`Word ${b}`, { exact: true }).fill(shown[Number(b) - 1].toUpperCase());
  await page.getByTestId("keykeeper-recovery-code-check-continue").click();
  await skipSecondStep(page);
  await skipImport(page);

  const id = await userId(server, email);
  expect(id).toBeTruthy();
  expect(await server.read("SELECT proof_hash FROM keykeeper_recovery_codes WHERE user_uuid = ?", id!)).toBe(
    fromWords(shown.join(" ")).proofHash,
  );
  expect(await server.read("SELECT strict FROM keykeeper_account_recovery WHERE user_uuid = ?", id!)).not.toBe(1);
  // Signing in after sign-up was an unlock with the master password: it
  // registered the user key's signing key, which every recovery needs.
  await expect
    .poll(() => server.read("SELECT signing_key FROM keykeeper_account_recovery WHERE user_uuid = ?", id!))
    .toMatch(/^B[A-Za-z0-9+/]{129}==$/);
});

test("signing up with Strict keeps no recovery code, even one shown before going back to pick it", async ({ page }) => {
  const email = await createAccount(page, withEmail, "strict");
  await page.getByRole("radio", { name: /Keep a way back/ }).click();
  await page.getByRole("button", { name: "Continue to my recovery code" }).click();
  await expect(page.getByTestId("keykeeper-recovery-code-word")).toHaveCount(12);
  await page.getByTestId("keykeeper-recovery-code-back").first().click();

  await page.getByRole("radio", { name: /Strict: no way back/ }).click();
  await page.getByRole("checkbox", { name: "I understand nobody can get me back in" }).check();
  await page.getByRole("button", { name: "Turn on Strict" }).click();
  await skipSecondStep(page, { strict: true });
  await skipImport(page);

  const id = await userId(server, email);
  expect(id).toBeTruthy();
  expect(await server.read("SELECT count(*) FROM keykeeper_recovery_codes WHERE user_uuid = ?", id!)).toBe(0);
  expect(await server.read("SELECT strict FROM keykeeper_account_recovery WHERE user_uuid = ?", id!)).toBe(1);
});

test("on a server that sends no email, Keep's path and the sheet leave the emailed code out", async ({ page }) => {
  await createAccount(page, withoutEmail, "noemail");
  const keep = page.getByRole("radio", { name: /Keep a way back/ });
  await expect(keep).toContainText("Recovery code");
  await expect(keep).toContainText("3-day wait");
  await expect(keep).not.toContainText("Emailed code");
  await keep.click();
  await page.getByRole("button", { name: "Continue to my recovery code" }).click();
  await expect(page.getByTestId("keykeeper-recovery-code-sheet-lines")).toHaveText(/^\s*This sheet can open your vault\./);
});

/** Signs up in the browser with a recovery code, and gives the code's words. */
async function personWithCode(page: Page, base: string, on: RecoveryServer, name: string) {
  const email = await createAccount(page, base, name);
  const words = await keepAWayBack(page);
  await skipSecondStep(page);
  await skipImport(page);
  const id = await userId(on, email);
  // Its first unlock registered the signing key, which a recovery needs.
  await expect
    .poll(() => on.read("SELECT signing_key FROM keykeeper_account_recovery WHERE user_uuid = ?", id!))
    .toMatch(/^B[A-Za-z0-9+/]{129}==$/);
  return { email, words, id: id! };
}

/** Another device: a browser of its own, on the sign-in page for this email. */
async function anotherDevice(browser: Browser, base: string, email: string) {
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const device = await context.newPage();
  await device.goto(`${base}/#/login`);
  await device.getByLabel(/Email address/).fill(email);
  await device.getByRole("button", { name: "Continue" }).click();
  return device;
}

test("forgetting the master password: the words, the code by email, the wait, and a Cancel from another device", async ({
  page,
  browser,
}) => {
  const { email, words } = await personWithCode(page, withEmail, server, "forgot");
  const device = await anotherDevice(browser, withEmail, email);

  await device.getByRole("button", { name: "Forgot your master password?" }).click();
  await device.getByRole("button", { name: "Use my recovery code" }).click();
  const field = device.getByTestId("keykeeper-recovery-code-words");
  // Nothing goes to the server until the words check out.
  await field.fill(words.slice(0, 11).join(" "));
  await device.getByRole("button", { name: "Continue" }).click();
  await expect(device.getByText("A recovery code has 12 words. That's 11.")).toBeVisible();
  await field.fill(`${words.slice(0, 4).join(" ")} notaword ${words.slice(5).join(" ")}`);
  await device.getByRole("button", { name: "Continue" }).click();
  await expect(device.getByText("Word 5 isn't one of the recovery code's words. Check it.")).toBeVisible();
  // As written on the sheet, numbers and capitals included.
  await field.fill(words.map((word, i) => `${i + 1}. ${word.toUpperCase()}`).join("\n"));
  await device.getByRole("button", { name: "Continue" }).click();

  await expect(device.getByText("Enter the code we sent to your email.")).toBeVisible();
  await device.getByLabel("Code from the email").fill(await emailedCode(email));
  await device.getByRole("button", { name: "Continue" }).click();
  await expect(device.getByText(/Your vault opens on this device on .+ We've told your email and your devices;/)).toBeVisible();

  // Closing the page and coming back: the sign-in page knows the request.
  await device.goto(`${withEmail}/#/login`);
  await device.getByLabel(/Email address/).fill(email);
  await device.getByRole("button", { name: "Continue" }).click();
  await expect(device.getByText(/You're getting back into this account\./)).toBeVisible();

  // The person's own web vault, still open, says so over the vault, and cancels it.
  const prompt = page.getByTestId("keykeeper-recovery-prompt");
  await expect(prompt).toBeVisible({ timeout: 30_000 });
  await expect(prompt).toContainText("Someone is getting back into your account with your recovery code.");
  await expect(prompt.getByTestId("keykeeper-recovery-prompt-device")).toContainText("Web vault");
  await prompt.getByTestId("keykeeper-recovery-prompt-cancel").click();
  // Then the fix for what it shows: the recovery code is someone else's now.
  await expect(page.getByText("Someone has your recovery code. Make a new one.")).toBeVisible();

  await device.getByRole("button", { name: "Go to it" }).click();
  await expect(device.getByText("This was canceled from one of your devices or your email.")).toBeVisible();
});

test("without a recovery code, the page says who can help and what nobody can do, the same for any address, and goes back to sign in", async ({
  page,
  browser,
}) => {
  // One has an account, and a code; the other has neither.
  const someone = await server.person("forgot-lone");
  const said: string[] = [];
  for (const email of [someone.email, `nobody-${randomUUID().slice(0, 8)}@recovery.example.test`]) {
    const device = await anotherDevice(browser, withEmail, email);
    await device.getByRole("button", { name: "Forgot your master password?" }).click();
    await expect(device.getByRole("button", { name: "Use my recovery code" })).toBeVisible();
    const without = device.getByTestId("keykeeper-forgot-no-code");
    await expect(without.getByRole("heading", { name: "If you don't have a recovery code" })).toBeVisible();
    await expect(without).toContainText("Ask an owner or admin of your company.");
    await expect(without).toContainText(
      "nobody can open your vault. The people who run PassBundle don't have your master password and can't reset it.",
    );
    await expect(without).toContainText("The person who runs this server can help you start again with an empty vault.");
    said.push(await without.innerText());

    await device.getByRole("link", { name: "Back to sign in" }).click();
    await expect(device).toHaveURL(/#\/login/);
    await expect(device.getByLabel(/Email address/)).toBeVisible();
    await device.context().close();
  }
  expect(said[1], "an address with no account").toBe(said[0]);
});

test("the emailed delete link tells an organization's only owner that the account stays, and what to do", async ({
  page,
}) => {
  const owner = await server.person("delete-lone");
  await server.api.organization(owner, "Harbor Print Co");
  expect((await server.api.call(null, "POST", "/api/accounts/delete-recover", { email: owner.email })).status).toBe(200);
  const mail = await waitForMessage(owner.email, /Delete Your Account/i);
  const link = /https?:\/\/\S*verify-recover-delete\?\S+/.exec(mail.text)![0];

  await page.goto(`${withEmail}/${link.slice(link.indexOf("#"))}`);
  await page.getByRole("button", { name: "Delete account" }).click();
  const stays = page.getByTestId("keykeeper-delete-stays");
  await expect(stays).toContainText(
    "You're the only owner of Harbor Print Co, so your account won't be deleted unless you first make someone else an owner or delete Harbor Print Co.",
  );
  await expect(stays).toContainText("If you can't sign in to do that, ask the person who runs this server.");
  await expect(page.getByText(/Your account will be deleted on/)).toHaveCount(0);
  await page.getByRole("link", { name: "Back to sign in" }).click();
  await expect(page).toHaveURL(/#\/login/);
});

test("getting back in with the recovery code: after the wait, the words again, a new master password and a new recovery code, then signed in", async ({
  page,
  browser,
}) => {
  const { email, words } = await personWithCode(page, withEmail, server, "back");
  const device = await anotherDevice(browser, withEmail, email);
  await device.getByRole("button", { name: "Forgot your master password?" }).click();
  await device.getByRole("button", { name: "Use my recovery code" }).click();
  await device.getByTestId("keykeeper-recovery-code-words").fill(words.join(" "));
  await device.getByRole("button", { name: "Continue" }).click();
  await device.getByLabel("Code from the email").fill(await emailedCode(email));
  await device.getByRole("button", { name: "Continue" }).click();
  await expect(device.getByText(/Your vault opens on this device on/)).toBeVisible();

  // Three days pass (the test server's database stands in for the time).
  const oldHash = await masterPasswordHash(server.http, { email, password: PASSWORD });
  const token = await server.api.logIn(email, oldHash);
  const waiting = await server.api.call({ token }, "GET", "/api/keykeeper/recovery/waiting");
  await server.age(waiting.body.data[0].id, 73);

  // Coming back to the page: the wait is over by the server's end.
  await device.goto(`${withEmail}/#/login`);
  await device.getByLabel(/Email address/).fill(email);
  await device.getByRole("button", { name: "Continue" }).click();
  await device.getByRole("button", { name: "Go to it" }).click();
  await expect(device.getByText("Your wait is over.")).toBeVisible();
  await device.getByRole("button", { name: "Continue" }).click();

  // The words again: this device didn't keep them.
  await expect(device.getByText("Enter your 12 words again to open your vault. This device didn't keep them.")).toBeVisible();
  await device.getByTestId("keykeeper-recovery-finish-words").fill(words.join(" "));
  await device.getByTestId("keykeeper-recovery-finish-open").click();

  // A new master password, by the rules, then a new recovery code.
  const newPassword = "the second long walk home from the lighthouse";
  await expect(device.getByRole("heading", { name: "Set a new master password" }))
    .toBeVisible()
    .catch(async (e: Error) => {
      // What the server holds, to tell a cancel from a page that went elsewhere.
      const states = await server.read(
        "SELECT group_concat(uuid || ' ' || kind || ' ' || state || ' ' || coalesce(canceled_by, '-'), '; ') FROM keykeeper_recovery_requests WHERE user_uuid = (SELECT uuid FROM users WHERE email = ?)",
        email,
      );
      throw new Error(`${e.message}\nThe account's requests: ${states}`);
    });
  await device.getByRole("textbox", { name: /^New master password/ }).first().fill(newPassword);
  await device.getByRole("textbox", { name: /Confirm new master password/ }).fill(newPassword);
  await device.getByTestId("keykeeper-recovery-finish-password").getByRole("button", { name: "Continue" }).click();
  const newWords = await saveRecoveryCode(device);
  expect(newWords).not.toEqual(words);

  // Signed in, in the vault.
  await device.waitForURL(/#\/vault/);

  // The server kept the new code, and only the new master password signs in.
  const id = await userId(server, email);
  expect(await server.read("SELECT proof_hash FROM keykeeper_recovery_codes WHERE user_uuid = ?", id!)).toBe(
    fromWords(newWords.join(" ")).proofHash,
  );
  const old = await server.http.post("/identity/connect/token", {
    form: {
      grant_type: "password",
      username: email,
      password: oldHash,
      scope: "api offline_access",
      client_id: "web",
      deviceType: "10",
      deviceIdentifier: randomUUID(),
      deviceName: "api-test",
    },
  });
  expect(old.status()).toBe(400);
  expect(await server.api.logIn(email, await masterPasswordHash(server.http, { email, password: newPassword }))).toBeTruthy();

  // The first device, its session ended by the recovery, signs in with the new
  // master password and is told, with This wasn't me right there.
  await page.goto(`${withEmail}/#/login`);
  await page.getByLabel(/Email address/).fill(email);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("textbox", { name: /Master password/ }).fill(newPassword);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByText(/Your account was recovered on .+ at /).first()).toBeVisible({ timeout: 60_000 });
  await page.getByRole("button", { name: "This wasn't me" }).first().click();
  await page.getByRole("dialog").getByRole("button", { name: /Sign it out|Sign out|Yes/ }).first().click();
  // That device set the master password, which the person answering never
  // knew, so nothing asks for it (review RW2-1): they're sent to set their own
  // from a device that still unlocks, and told why.
  await expect(
    page.getByText(/was signed out\. It set a new master password, which you don't know\. Set your own from PassBundle's app on a phone or computer of yours that still unlocks/),
  ).toBeVisible({ timeout: 30_000 });
  expect(await server.read("SELECT must_change_password FROM keykeeper_account_recovery WHERE user_uuid = ?", id)).toBe(0);
});

/** Upstream's verification dialog, as Getting back in opens it before a change. */
async function confirmMasterPassword(page: Page) {
  const prompt = page.getByRole("dialog").filter({ has: page.getByLabel(/Master password/) });
  await prompt.getByLabel(/Master password/).fill(PASSWORD);
  await prompt.getByRole("button", { name: "Submit" }).click();
  await expect(prompt).toHaveCount(0);
}

test("Settings, Getting back in: a new recovery code, a lowered wait shown with when it takes effect, and Strict on, then turning off after 7 days with Cancel", async ({
  page,
}) => {
  const { email, words } = await personWithCode(page, withEmail, server, "settings");
  const id = (await userId(server, email))!;
  await page.goto(`${withEmail}/#/settings/security/getting-back-in`);
  await expect(page.getByTestId("getting-back-in-code-made-on")).toContainText("Your recovery code was made on");

  // A new recovery code: the master password, then the sheet and its check.
  await page.getByTestId("getting-back-in-make-new-code").click();
  await confirmMasterPassword(page);
  const dialog = page.getByTestId("getting-back-in-make-code-dialog");
  await expect(dialog.getByText("The old one stops working once the new one is saved.")).toBeVisible();
  await expect(dialog.getByRole("checkbox", { name: "Change my encryption key too" })).not.toBeChecked();
  await dialog.getByTestId("getting-back-in-make-code-go-on").click();
  const newWords = await saveRecoveryCode(page);
  expect(newWords).not.toEqual(words);
  await expect
    .poll(() => server.read("SELECT proof_hash FROM keykeeper_recovery_codes WHERE user_uuid = ?", id))
    .toBe(fromWords(newWords.join(" ")).proofHash);

  // Lowering the code wait to none: the warning, then both values.
  await page.getByTestId("getting-back-in-code-wait").selectOption({ label: "None" });
  await expect(page.getByText(/With no wait, someone with your recovery code and your email gets in at once/)).toBeVisible();
  await confirmMasterPassword(page);
  await expect(page.getByTestId("getting-back-in-code-wait-lowering")).toContainText(/3 days, then none from /, {
    timeout: 30_000,
  });

  // Strict on: its warning and tick, then the master password; the code goes.
  await page.getByText("Strict: no way back", { exact: true }).click();
  const strict = page.getByTestId("getting-back-in-turn-on-strict-dialog");
  await expect(strict.getByTestId("getting-back-in-strict-confirm")).toBeDisabled();
  await strict.getByRole("checkbox", { name: "I understand nobody can get me back in" }).check();
  await strict.getByTestId("getting-back-in-strict-confirm").click();
  await confirmMasterPassword(page);
  await expect(page.getByText("With Strict, there's no recovery code.")).toBeVisible({ timeout: 30_000 });
  expect(await server.read("SELECT count(*) FROM keykeeper_recovery_codes WHERE user_uuid = ?", id)).toBe(0);
  expect(await server.read("SELECT strict FROM keykeeper_account_recovery WHERE user_uuid = ?", id)).toBe(1);

  // Turning it off waits 7 days, and can be canceled.
  await page.getByText("Strict: no way back", { exact: true }).click();
  await confirmMasterPassword(page);
  await expect(page.getByTestId("getting-back-in-strict-turning-off")).toContainText(/Strict turns off on /, {
    timeout: 30_000,
  });
  await page.getByTestId("getting-back-in-cancel-strict-off").click();
  await expect(page.getByTestId("getting-back-in-strict-turning-off")).toHaveCount(0, { timeout: 30_000 });
  expect(await server.read("SELECT strict FROM keykeeper_account_recovery WHERE user_uuid = ?", id)).toBe(1);
});

test("the sign-in history signs another device out, and This wasn't me from the new sign-in email signs a device out and asks for a new master password", async ({
  page,
  browser,
}) => {
  const { email, id } = await personWithCode(page, withEmail, server, "history");
  // Another device signs in.
  await server.api.logIn(email, await masterPasswordHash(server.http, { email, password: PASSWORD }));

  await page.goto(`${withEmail}/#/settings/security/sign-in-history`);
  await expect(page.getByText("This device").first()).toBeVisible({ timeout: 30_000 });
  await expect(page.getByText(/with your master password/).first()).toBeVisible();
  await expect(page.getByText("Sign-ins are kept 90 days.")).toBeVisible();
  const signOut = page.getByRole("button", { name: "Sign out this device" });
  await expect(signOut.first()).toBeVisible();
  await signOut.first().click();
  await page.getByRole("dialog").getByRole("button", { name: /Sign out|Yes/ }).first().click();
  // Only this device is signed in now, and no row offers to sign anything out.
  await expect(signOut).toHaveCount(0, { timeout: 30_000 });
  // Signing a device out ends the account's reload keys too, so this tab's
  // next reload asks once. Unlocking keeps a new one, and the reload after
  // that stays unlocked.
  await page.reload();
  await unlockTab(page);
  await expect(page.getByText("Sign-ins are kept 90 days.")).toBeVisible({ timeout: 30_000 });
  await expect.poll(() => reloadKeyKept(page), { timeout: 30_000 }).toBe(true);
  await page.reload();
  await expect(page.getByText("Sign-ins are kept 90 days.")).toBeVisible({ timeout: 30_000 });
  await expect(page.getByRole("textbox", { name: /^Master password/ })).toHaveCount(0);

  // The new-sign-in email's "This wasn't me", in a browser of its own.
  const told = await waitForMessage(email, /^New sign-in to your PassBundle account/);
  const token = linkToken(told, "not-me");
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const link = await context.newPage();
  await link.goto(`${withEmail}/#/not-me?t=${token}`);
  await expect(link.getByText(/Sign out .+ and change your master password\?/)).toBeVisible({ timeout: 30_000 });
  // Nothing happens until the person says yes.
  expect(await server.read("SELECT must_change_password FROM keykeeper_account_recovery WHERE user_uuid = ?", id)).toBe(0);
  await link.getByRole("button", { name: "Sign it out" }).click();
  await expect(link.getByText(/was signed out\./)).toBeVisible({ timeout: 30_000 });
  expect(await server.read("SELECT must_change_password FROM keykeeper_account_recovery WHERE user_uuid = ?", id)).toBe(1);
  // The link works once.
  await link.reload();
  await expect(link.getByText("This link doesn't work any more. It works once, for 7 days.")).toBeVisible({ timeout: 30_000 });

  // It ended every reload key of the account, so this tab, still signed in,
  // finds its vault locked at its next reload, and unlocking asks for a new
  // master password before the vault opens.
  await page.reload();
  await unlockTab(page);
  await expect(page.getByText(MUST_CHANGE)).toBeVisible({ timeout: 30_000 });
});

test("with Never as its timeout, the extension asks for a new master password at its next start after This wasn't me, before the vault opens", async () => {
  // Never keeps the vault's key on the device, so the extension's start opens
  // the vault with no lock screen to ask.
  const user = { email: `neverlock-${randomUUID().slice(0, 8)}@recovery.example.test`, name: "neverlock", password: PASSWORD };
  const { context, profile } = await launchWithExtension();
  let again: BrowserContext | undefined;
  try {
    const id = await extensionIdOf(context);
    await (await createExtensionAccount(context, user, withEmail)).close();
    const popup = await openPopup(context, id);
    await logInPopup(popup, user, withEmail);
    const worker = context.serviceWorkers()[0];
    await worker.evaluate(async () => {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const main = (self as any).bitwardenMain;
      const account = await new Promise<{ id: string }>((resolve) => {
        const watch = main.accountService.activeAccount$.subscribe((a: { id: string } | null) => {
          if (a != null) {
            resolve(a);
            setTimeout(() => watch.unsubscribe());
          }
        });
      });
      await main.vaultTimeoutSettingsService.setVaultTimeoutOptions(account.id, "never", "lock");
    });
    await expect
      .poll(() =>
        worker.evaluate(async () => {
          // eslint-disable-next-line @typescript-eslint/no-explicit-any
          const main = (self as any).bitwardenMain;
          const ids = Object.keys(await new Promise<Record<string, unknown>>((resolve) => {
            const watch = main.accountService.accounts$.subscribe((all: Record<string, unknown>) => {
              resolve(all);
              setTimeout(() => watch.unsubscribe());
            });
          }));
          return (await main.stateService.getUserKeyAutoUnlock({ userId: ids[0] })) != null;
        }),
      )
      .toBe(true);

    // Another device signs in, and its new-sign-in email's "This wasn't me" is used.
    const before = await newSignIns(user.email);
    await server.api.logIn(user.email, await masterPasswordHash(server.http, { email: user.email, password: PASSWORD }));
    await expect.poll(() => newSignIns(user.email)).toBe(before + 1);
    const token = linkToken(await waitForMessage(user.email, /^New sign-in/), "not-me");
    const done = await server.api.call(null, "POST", "/api/keykeeper/not-me", { token });
    expect(done.status, JSON.stringify(done.body)).toBe(200);
    expect(done.body.mustChangePassword).toBe(true);

    // The browser starts again, on the same profile.
    await context.close();
    again = (await launchWithExtension(undefined, undefined, profile)).context;
    expect(await extensionIdOf(again)).toBe(id);
    let shown: Page | undefined;
    await expect(async () => {
      await shown?.close().catch(() => {});
      shown = await openPopup(again!, id);
      await expect(shown.getByText(MUST_CHANGE)).toBeVisible({ timeout: 5_000 });
    }).toPass({ timeout: 60_000, intervals: [1_000] });
    await expect(shown!.getByRole("heading", { name: "Your vault is locked" })).toHaveCount(0);
  } finally {
    await again?.close().catch(() => {});
    await context.close().catch(() => {});
    fs.rmSync(profile, { recursive: true, force: true });
  }
});

test("changing the encryption key shows a new recovery code to save first, and keeps it and the new signing key", async ({
  page,
}) => {
  const { email, words, id } = await personWithCode(page, withEmail, server, "rotate");
  const oldKey = await server.read("SELECT signing_key FROM keykeeper_account_recovery WHERE user_uuid = ?", id);
  await page.goto(`${withEmail}/#/settings/security/getting-back-in`);
  await page.getByTestId("getting-back-in-make-new-code").click();
  await confirmMasterPassword(page);
  // Asked first, so the key change makes the one new sheet.
  await page.getByRole("checkbox", { name: "Change my encryption key too" }).check();
  await page.getByTestId("getting-back-in-make-code-go-on").click();
  // The key change's own dialog: the master password, then the new sheet.
  const rotate = page.getByRole("dialog").last();
  await rotate.getByLabel(/Master password/).fill(PASSWORD);
  await rotate.getByRole("button", { name: /Rotate|Change|Continue/ }).first().click();
  await expect(page.getByText("Changing your encryption key replaces your recovery code. Save the new one: your old sheet stops working once this is saved.")).toBeVisible({ timeout: 60_000 });
  const newWords = await saveRecoveryCode(page);
  expect(newWords).not.toEqual(words);
  // A key change signs this browser out; the server kept the new code and signing key.
  await expect
    .poll(() => server.read("SELECT proof_hash FROM keykeeper_recovery_codes WHERE user_uuid = ?", id), { timeout: 60_000 })
    .toBe(fromWords(newWords.join(" ")).proofHash);
  const newKey = await server.read("SELECT signing_key FROM keykeeper_account_recovery WHERE user_uuid = ?", id);
  expect(newKey).toMatch(/^B[A-Za-z0-9+/]{129}==$/);
  expect(newKey).not.toBe(oldKey);
  void email;
});

test("with Strict on, a recovery code is refused as any wrong code is, and nothing is sent by email", async ({ page, browser }) => {
  const { email, words, id } = await personWithCode(page, withEmail, server, "strictcode");
  // Strict on from Settings: the code goes.
  await page.goto(`${withEmail}/#/settings/security/getting-back-in`);
  await page.getByText("Strict: no way back", { exact: true }).click();
  const strict = page.getByTestId("getting-back-in-turn-on-strict-dialog");
  await strict.getByRole("checkbox", { name: "I understand nobody can get me back in" }).check();
  await strict.getByTestId("getting-back-in-strict-confirm").click();
  await confirmMasterPassword(page);
  await expect
    .poll(() => server.read("SELECT strict FROM keykeeper_account_recovery WHERE user_uuid = ?", id), { timeout: 30_000 })
    .toBe(1);

  const device = await anotherDevice(browser, withEmail, email);
  await device.getByRole("button", { name: "Forgot your master password?" }).click();
  await device.getByRole("button", { name: "Use my recovery code" }).click();
  await device.getByTestId("keykeeper-recovery-code-words").fill(words.join(" "));
  await device.getByRole("button", { name: "Continue" }).click();
  await expect(device.getByText("That recovery code isn't right.")).toBeVisible({ timeout: 30_000 });
  expect(await server.read("SELECT count(*) FROM keykeeper_recovery_requests WHERE user_uuid = ?", id)).toBe(0);
});

test("I lost my second step: the two-step recovery code offered first, a code by email, the wait, then a sign-in with two-step login off", async ({
  page,
  browser,
}) => {
  const { email, id } = await personWithCode(page, withEmail, server, "lost");
  await giveAuthenticator(server.http, { email, password: PASSWORD });

  const device = await anotherDevice(browser, withEmail, email);
  await device.getByRole("textbox", { name: /Master password/ }).fill(PASSWORD);
  await device.getByRole("button", { name: "Sign in", exact: true }).click();
  await device.getByRole("button", { name: "I lost my second step" }).click();
  await expect(device.getByText("If you have your two-step recovery code, use it instead: it works at once.")).toBeVisible();
  await device.getByTestId("keykeeper-lost-second-step-send").click();
  await device.getByLabel("Code from the email").fill(await emailedCode(email));
  await device.getByRole("button", { name: "Continue" }).click();
  await expect(device.getByText(/Your vault opens on this device on/)).toBeVisible({ timeout: 30_000 });
  await expect(device.getByText("When it opens, two-step login is turned off. Set it up again after.")).toBeVisible();

  // Seven days pass.
  const requestId = (await server.read(
    "SELECT uuid FROM keykeeper_recovery_requests WHERE user_uuid = ? AND kind = 'second-step'",
    id,
  )) as string;
  await server.age(requestId, 169);
  await device.goto(`${withEmail}/#/login`);
  await device.getByLabel(/Email address/).fill(email);
  await device.getByRole("button", { name: "Continue" }).click();
  await device.getByRole("button", { name: "Go to it" }).click();
  await expect(device.getByText("Your wait is over.")).toBeVisible({ timeout: 30_000 });
  await device.getByRole("button", { name: "Continue" }).click();
  await device.getByTestId("keykeeper-recovery-master-password").fill(PASSWORD);
  await device.getByTestId("keykeeper-recovery-sign-in").click();
  await device.waitForURL(/#\/(vault|setup-import)/, { timeout: 60_000 });
  expect(await server.read("SELECT count(*) FROM twofactor WHERE user_uuid = ? AND enabled = 1", id)).toBe(0);
});

/** "Set up two-step login", through a new authenticator app, to the sign-in page. Returns its key. */
async function setsUpAgain(device: Page, password: string): Promise<string> {
  await device.waitForURL(/#\/two-step-setup/, { timeout: 60_000 });
  await expect(device.getByTestId("two-step-setup-why")).toContainText(
    "Two-step login is required at Acme Dental, so set it up before you go on.",
  );
  const typed = device.getByTestId("two-step-setup-password");
  if (await typed.isVisible().catch(() => false)) {
    await typed.fill(password);
  }
  await device.getByTestId("two-step-setup-authenticator").click();
  const key = (await device.getByTestId("two-step-setup-key").innerText()).trim();
  await device.getByTestId("two-step-setup-code").fill(totp(key, Date.now()));
  await device.getByRole("button", { name: "Turn on" }).click();
  await expect(device.getByTestId("two-step-setup-done")).toBeVisible();
  await device.getByTestId("two-step-setup-continue").click();
  await device.waitForURL(/#\/login/);
  return key;
}

/** Signs in on this device, with this authenticator app where it's asked for, into the vault. */
async function signsIn(device: Page, email: string, password: string, key: string) {
  // The page before fills the email in, and may go on to the master password by itself.
  await device.waitForURL(/#\/login/);
  const [emailBox, passwordBox] = [
    device.getByLabel(/Email address/),
    device.getByRole("textbox", { name: /Master password/ }),
  ];
  await expect
    .poll(async () => (await emailBox.isVisible()) || (await passwordBox.isVisible()), { timeout: 30_000 })
    .toBe(true);
  if (await emailBox.isVisible()) {
    await emailBox.fill(email);
    await device.getByRole("button", { name: "Continue" }).click();
  }
  await passwordBox.fill(password);
  await device.getByRole("button", { name: "Sign in", exact: true }).click();
  await device.waitForURL(/#\/2fa/);
  await device.getByRole("textbox", { name: /Verification code/ }).fill(totp(key, Date.now() + 30_000));
  await device.getByRole("button", { name: "Continue" }).click();
  await device.waitForURL(/#\/vault/, { timeout: 60_000 });
}

/**
 * "I lost my second step" from the page that asks for it, or the recovery
 * code's "I lost my second step too", which sends the code at once, to the wait.
 */
async function losesSecondStep(device: Page, email: string, { withCode = false } = {}) {
  await device.getByRole("button", { name: `I lost my second step${withCode ? " too" : ""}`, exact: true }).click();
  if (!withCode) {
    await device.getByTestId("keykeeper-lost-second-step-send").click();
  }
  await device.getByLabel("Code from the email").fill(await emailedCode(email));
  await device.getByRole("button", { name: "Continue" }).click();
  await expect(device.getByTestId("keykeeper-recovery-opens")).toBeVisible({ timeout: 30_000 });
  await expect(device.getByTestId("keykeeper-recovery-ends-two-step")).toBeVisible();
}

const requestOf = (email: string) =>
  server.read(
    `SELECT r.uuid FROM keykeeper_recovery_requests r JOIN users u ON u.uuid = r.user_uuid
     WHERE u.email = ? ORDER BY r.created_at DESC`,
    email,
  ) as Promise<string>;

/** Back on the device whose wait is over, up to Continue. */
async function comesBack(device: Page, email: string) {
  await device.goto(`${withEmail}/#/login`);
  await device.getByLabel(/Email address/).fill(email);
  await device.getByRole("button", { name: "Continue" }).click();
  await device.getByRole("button", { name: "Go to it" }).click();
  await expect(device.getByText("Your wait is over.")).toBeVisible({ timeout: 30_000 });
  await device.getByRole("button", { name: "Continue" }).click();
}

/** What making a Business sends, as the web vault makes one: its preset requires two-step login of its admins. */
async function business(owner: { email: string; token: string; userId: string; kem: Person["kem"] }) {
  const made = newOrganizationKeys(owner);
  const created = await server.http.post("/api/keykeeper/organizations", {
    headers: { Authorization: `Bearer ${owner.token}` },
    data: {
      name: "Acme Dental",
      preset: "business",
      billingEmail: owner.email,
      collectionName: encrypt(made.key, "Everyone"),
      adminsCollectionName: encrypt(made.key, "Admins"),
      ...made.body,
    },
  });
  expect(created.status(), await created.text()).toBe(200);
  return made;
}

test("I lost my second step, for the only owner of a company that requires two-step login: the same wait, then setting it up again before the vault opens", async ({
  browser,
}) => {
  const olive = await realAccount(server.http, "lost-olive");
  await giveAuthenticator(server.http, { email: olive.email, password: olive.password });
  await business(olive);

  const device = await anotherDevice(browser, withEmail, olive.email);
  await device.getByRole("textbox", { name: /Master password/ }).fill(olive.password);
  await device.getByRole("button", { name: "Sign in", exact: true }).click();
  await losesSecondStep(device, olive.email);

  // Seven days pass.
  await server.age(await requestOf(olive.email), 169);
  await comesBack(device, olive.email);
  await device.getByTestId("keykeeper-recovery-master-password").fill(olive.password);
  await device.getByTestId("keykeeper-recovery-sign-in").click();

  // Two-step login is set up before anything opens, then she signs in with it.
  const key = await setsUpAgain(device, olive.password);
  await signsIn(device, olive.email, olive.password, key);

  // Security, "Getting back in" says the least she waits, and because of whom.
  await device.goto(`${withEmail}/#/settings/security/getting-back-in`);
  await expect(device.getByTestId("getting-back-in-second-step-wait-at-least")).toHaveText(
    "While Acme Dental requires two-step login of you, this is at least 7 days.",
    { timeout: 30_000 },
  );
});

/**
 * Olive and Omar, both owners of a Business that requires two-step login, with
 * account recovery on and Olive in it, each with an authenticator app. Made
 * with real keys over the API; Olive's recovery code is one a page takes.
 */
async function twoOwners(tag: string) {
  const [olives, omars] = [`reset-olive-${tag}`, `reset-omar-${tag}`];
  const olive = await server.person(olives, recoveryVectors().codes[0].code as string);
  const omar = await server.person(omars);
  for (const [who, name] of [
    [olive, olives],
    [omar, omars],
  ] as const) {
    await giveAuthenticator(server.http, { email: who.email, password: typedPassword(name) });
  }
  const org = await business(omar);
  const at = `/api/organizations/${org.id}`;
  const call = async (as: Person, method: "POST" | "PUT", to: string, data: object) => {
    const answer = await server.api.call(as, method, to, data);
    expect(answer.status, `${to}: ${JSON.stringify(answer.body)}`).toBe(200);
  };
  await call(omar, "PUT", `${at}/policies/8`, { policy: { enabled: true, data: { autoEnrollEnabled: true } } });
  await call(omar, "POST", `${at}/users/invite`, {
    emails: [olive.email],
    type: 0,
    collections: [],
    groups: [],
    permissions: {},
  });
  const link = inviteParams(await waitForMessage(olive.email, /Join Acme Dental/));
  const place = `${at}/users/${link.get("organizationUserId")}`;
  await call(olive, "POST", `${place}/accept`, {
    token: link.get("token"),
    resetPasswordKey: wrapForRecovery(org, olive.userId, olive.userKey),
  });
  await call(omar, "POST", `${place}/confirm`, { key: wrapOrganizationKey(olive, org.id, org.key) });
  return { olive, password: typedPassword(olives), omar, omarsPassword: typedPassword(omars), org };
}

/** Omar resets Olive's two-step login alone, in Members in his web vault. */
async function omarResetsIt(browser: Browser, { olive, omar, omarsPassword, org }: Awaited<ReturnType<typeof twoOwners>>) {
  const context = await browser.newContext({ baseURL: withEmail, ignoreHTTPSErrors: true });
  const admin = await context.newPage();
  await signInWithPassword(admin, { email: omar.email, password: omarsPassword });
  await answerTwoStep(admin, omar.email);
  await admin.waitForURL(/#\/vault/, { timeout: 60_000 });
  await admin.goto(`${withEmail}/#/organizations/${org.id}/members`);
  await admin.getByRole("row").filter({ hasText: olive.email }).getByRole("button", { name: "Options" }).click();
  await admin.getByRole("menuitem", { name: "Recover account" }).click();
  const dialog = admin.getByRole("dialog", { name: /Recover account/ });
  const resetPassword = dialog.getByRole("checkbox", { name: "Reset master password" });
  if (await resetPassword.isChecked()) {
    await resetPassword.uncheck();
  }
  await dialog.getByRole("checkbox", { name: "Reset two-step login" }).check();
  await dialog.getByRole("button", { name: "Save" }).click();
  const done = admin.getByRole("dialog").filter({ hasText: "Two-step login reset" });
  await expect(done).toBeVisible({ timeout: 30_000 });
  await done.getByRole("button", { name: "Ok" }).click();
  await context.close();
}

test("another owner resets her two-step login on day 2 of I lost my second step: the device that waits says so, and she sets it up again at once", async ({
  browser,
}) => {
  const both = await twoOwners("lost");
  const { olive, password } = both;
  const device = await anotherDevice(browser, withEmail, olive.email);
  await device.getByRole("textbox", { name: /Master password/ }).fill(password);
  await device.getByRole("button", { name: "Sign in", exact: true }).click();
  await losesSecondStep(device, olive.email);
  const told = await waitForMessage(both.omar.email, /An owner of Acme Dental is getting past a lost second step/);
  expect(told.text).toContain(
    "If you've talked to them and it's really them, you can get them in sooner: in Members for Acme Dental, use Recover account to reset their two-step login.",
  );

  await server.age(await requestOf(olive.email), 48);
  await omarResetsIt(browser, both);

  // The page asks how it stands every minute.
  await expect(
    device.getByText("An admin reset your two-step login, so this isn't needed any more. Sign in with your master password."),
  ).toBeVisible({ timeout: 90_000 });
  await waitForMessage(olive.email, /was canceled/);
  await device.goto(`${withEmail}/#/login`);
  await device.getByLabel(/Email address/).fill(olive.email);
  await device.getByRole("button", { name: "Continue" }).click();
  await device.getByRole("textbox", { name: /Master password/ }).fill(password);
  await device.getByRole("button", { name: "Sign in", exact: true }).click();
  const key = await setsUpAgain(device, password);
  await signsIn(device, olive.email, password, key);
});

test("another owner resets her two-step login on day 2 of a recovery code's wait: it keeps its date, and the second step she sets up meanwhile is asked for at the end", async ({
  browser,
}) => {
  const both = await twoOwners("code");
  const { olive, password } = both;
  const device = await anotherDevice(browser, withEmail, olive.email);
  await device.getByRole("button", { name: "Forgot your master password?" }).click();
  await device.getByRole("button", { name: "Use my recovery code" }).click();
  await device.getByTestId("keykeeper-recovery-code-words").fill(olive.code.words);
  await device.getByRole("button", { name: "Continue" }).click();
  await losesSecondStep(device, olive.email, { withCode: true });

  const id = await requestOf(olive.email);
  await server.age(id, 48);
  await omarResetsIt(browser, both);

  // The page asks how it stands every minute: the wait goes on, and it no
  // longer ends with two-step login off.
  await expect(device.getByTestId("keykeeper-recovery-ends-two-step")).toHaveCount(0, { timeout: 90_000 });
  await expect(device.getByTestId("keykeeper-recovery-opens")).toBeVisible();
  const hours = "SELECT round((julianday(ends_at) - julianday(started_at)) * 24) FROM keykeeper_recovery_requests WHERE uuid = ?";
  expect(await server.read(hours, id), "its own date").toBe(168);

  // She finds her master password meanwhile, and sets a second step up.
  const laptop = await anotherDevice(browser, withEmail, olive.email);
  await laptop.getByRole("textbox", { name: /Master password/ }).fill(password);
  await laptop.getByRole("button", { name: "Sign in", exact: true }).click();
  const key = await setsUpAgain(laptop, password);

  await server.age(id, 121);
  await comesBack(device, olive.email);
  await device.getByTestId("keykeeper-recovery-finish-words").fill(olive.code.words);
  await device.getByTestId("keykeeper-recovery-finish-open").click();
  const newPassword = "the second long walk home from the lighthouse";
  await device.getByRole("textbox", { name: /^New master password/ }).first().fill(newPassword);
  await device.getByRole("textbox", { name: /Confirm new master password/ }).fill(newPassword);
  await device.getByTestId("keykeeper-recovery-finish-password").getByRole("button", { name: "Continue" }).click();
  await saveRecoveryCode(device);
  await expect(device.getByTestId("keykeeper-recovery-finish-saved")).toContainText(
    "Your new master password is set. Sign in with it.",
    { timeout: 30_000 },
  );
  await device.getByTestId("keykeeper-recovery-finish-sign-in").click();
  await signsIn(device, olive.email, newPassword, key);
});

test("the cancel email's link asks what it cancels before the yes, then cancels it", async ({ page, browser }) => {
  const { email, words, id } = await personWithCode(page, withEmail, server, "cancellink");
  const device = await anotherDevice(browser, withEmail, email);
  await device.getByRole("button", { name: "Forgot your master password?" }).click();
  await device.getByRole("button", { name: "Use my recovery code" }).click();
  await device.getByTestId("keykeeper-recovery-code-words").fill(words.join(" "));
  await device.getByRole("button", { name: "Continue" }).click();
  await device.getByLabel("Code from the email").fill(await emailedCode(email));
  await device.getByRole("button", { name: "Continue" }).click();
  await expect(device.getByText(/Your vault opens on this device on/)).toBeVisible({ timeout: 30_000 });

  const token = linkToken(await waitForMessage(email, /Someone is getting back into your PassBundle account/), "recovery-cancel");
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const link = await context.newPage();
  await link.goto(`${withEmail}/#/recovery-cancel?t=${token}`);
  await expect(link.getByText("Cancel this request to get into your account?")).toBeVisible({ timeout: 30_000 });
  // Nothing is canceled before the yes.
  expect(await server.read("SELECT state FROM keykeeper_recovery_requests WHERE user_uuid = ?", id)).toBe("waiting");
  await link.getByRole("button", { name: "Cancel it" }).click();
  await expect(link.getByText("It's canceled.")).toBeVisible({ timeout: 30_000 });
  await expect(link.getByText("Someone has your recovery code. Make a new one.")).toBeVisible();
  expect(await server.read("SELECT state FROM keykeeper_recovery_requests WHERE user_uuid = ?", id)).toBe("canceled");
});

test("the cancel email's link to a request the organization's policy took over says it can't cancel it, with nothing to press", async ({
  page,
}) => {
  const owner = await server.person("cancel-policy-owner");
  const ana = await server.strictPerson("cancel-policy-ana");
  const name = `Acme Dental ${owner.userId.slice(0, 4)}`;
  const org = await server.api.organization(owner, name);
  await joinByEmail(server.api, owner, org, name, ana, { type: 2 });
  // She starts turning Strict off herself, and the email's link could cancel it.
  const off = await server.api.call(ana, "POST", "/api/keykeeper/recovery/strict/off", {
    masterPasswordHash: ana.password,
  });
  expect(off.status, JSON.stringify(off.body)).toBe(200);
  const token = linkToken(await waitForMessage(ana.email, /Strict is turning off/), "recovery-cancel");
  // Then her organization's policy turns Strict off, and takes her request over.
  const policy = await server.api.call(owner, "PUT", `/api/organizations/${org}/policies/1005`, {
    policy: { enabled: true, data: { strict: "off" } },
  });
  expect(policy.status, JSON.stringify(policy.body)).toBe(200);

  await page.goto(`${withEmail}/#/recovery-cancel?t=${token}`);
  await expect(page.getByText("Your organization's policy started this, so it can't be canceled.")).toBeVisible({
    timeout: 30_000,
  });
  await expect(page.getByText(/^Strict turns off on .+ at .+\.$/)).toBeVisible();
  await expect(page.getByText("You can leave the organization before it ends.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Cancel it" })).toHaveCount(0);
  const id = off.body.strict.turningOff.id as string;
  expect(await server.read("SELECT state FROM keykeeper_recovery_requests WHERE uuid = ?", id)).toBe("waiting");
});

test("in the web vault, a copied recovery code leaves the clipboard at the next step, and the page says to clear it", async ({
  page,
  context,
}) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await createAccount(page, withEmail, "clipboard");
  await page.getByRole("radio", { name: /Keep a way back/ }).click();
  await page.getByRole("button", { name: "Continue to my recovery code" }).click();
  await expect(page.getByTestId("keykeeper-recovery-code-word")).toHaveCount(12);
  await page.getByTestId("keykeeper-recovery-code-copy").click();
  await expect(page.getByText("Copied. Clear your clipboard when you're done.")).toBeVisible();
  const copied = await page.evaluate(() => navigator.clipboard.readText());
  expect(copied.split(" ")).toHaveLength(12);
  // The next step on the sheet clears it.
  await page.getByRole("checkbox", { name: "I saved my recovery code" }).check();
  await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).not.toContain(copied.split(" ")[0]);
});
