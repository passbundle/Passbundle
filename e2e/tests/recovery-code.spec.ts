// Getting back into a personal account, in the web vault (DESIGN.md, "Getting
// back into a personal account"): the sign-up steps "If you forget your master
// password" and the recovery code, Strict at sign-up, and (below) forgetting the
// master password and getting back in with the code. Each test signs up in the
// browser on a server of its own (tests/support/recovery-server.ts), which runs
// the job that ends waits every second, and reads what the server kept from its
// database.
import { randomUUID } from "node:crypto";

import { type Browser, expect, type Page, test } from "@playwright/test";

import { noEmailRecoveryWebServerPort, recoveryWebServerPort } from "../paths.mjs";
import { fromWords } from "./support/recovery-code";
import { emailedCode, RecoveryServer } from "./support/recovery-server";
import { masterPasswordHash } from "./support/two-step";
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

  // The person, signed in elsewhere, cancels it.
  const token = await server.api.logIn(email, await masterPasswordHash(server.http, { email, password: PASSWORD }));
  const waiting = await server.api.call({ token }, "GET", "/api/keykeeper/recovery/waiting");
  expect(waiting.body.data).toHaveLength(1);
  const canceled = await server.api.call({ token }, "POST", `/api/keykeeper/recovery/requests/${waiting.body.data[0].id}/cancel`);
  expect(canceled.status, JSON.stringify(canceled.body)).toBe(200);

  await device.getByRole("button", { name: "Go to it" }).click();
  await expect(device.getByText("This was canceled from one of your devices or your email.")).toBeVisible();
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
  await expect(device.getByText("Set a new master password").first()).toBeVisible();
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
  await page.getByRole("switch", { name: /Strict: no way back/ }).click();
  const strict = page.getByTestId("getting-back-in-turn-on-strict-dialog");
  await expect(strict.getByTestId("getting-back-in-strict-confirm")).toBeDisabled();
  await strict.getByRole("checkbox", { name: "I understand nobody can get me back in" }).check();
  await strict.getByTestId("getting-back-in-strict-confirm").click();
  await confirmMasterPassword(page);
  await expect(page.getByText("With Strict, there's no recovery code.")).toBeVisible({ timeout: 30_000 });
  expect(await server.read("SELECT count(*) FROM keykeeper_recovery_codes WHERE user_uuid = ?", id)).toBe(0);
  expect(await server.read("SELECT strict FROM keykeeper_account_recovery WHERE user_uuid = ?", id)).toBe(1);

  // Turning it off waits 7 days, and can be canceled.
  await page.getByRole("switch", { name: /Strict: no way back/ }).click();
  await confirmMasterPassword(page);
  await expect(page.getByTestId("getting-back-in-strict-turning-off")).toContainText(/Strict turns off on /, {
    timeout: 30_000,
  });
  await page.getByTestId("getting-back-in-cancel-strict-off").click();
  await expect(page.getByTestId("getting-back-in-strict-turning-off")).toHaveCount(0, { timeout: 30_000 });
  expect(await server.read("SELECT strict FROM keykeeper_account_recovery WHERE user_uuid = ?", id)).toBe(1);
});
