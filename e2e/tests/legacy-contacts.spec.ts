// Legacy contacts in the web vault on the hybrid wrap (DESIGN.md, "Legacy
// contacts", "On the hybrid wrap"): a grantor names two contacts and
// confirms each after its 8-word fingerprint phrase; each asks for access
// and is approved; one views the grantor's items, which the web vault opens
// with the contact's own quantum-safe key and decrypts in a short-lived SDK
// client of its own; the other takes over (refused while the leaked-password
// check can't answer, saved once it does), and the grantor signs in with the
// new master password. The wraps the server keeps are `pq1.` (its database is
// scanned for RSA as it stops, rsa-wraps.mjs). On the default test server,
// which sends no email, so naming someone who has an account accepts at once.
import { type Browser, expect, type Page, test } from "@playwright/test";

import { hybridFingerprintPhrase } from "./support/fingerprint";
import { newItem, signUp, webUserFor, type WebUser } from "./support/web";

test.describe.configure({ mode: "serial" });

/** A new account in a browser of its own, signed in and in its vault. */
async function person(browser: Browser, prefix: string, repeat: number) {
  const user: WebUser = { ...webUserFor(prefix, repeat), email: `${prefix}-${repeat}-${Date.now()}@example.test` };
  const context = await browser.newContext();
  const page = await context.newPage();
  await signUp(page, user);
  return { user, context, page };
}

/** The legacy contacts page (upstream's Emergency access), loaded afresh. */
async function legacyContactsPage(page: Page) {
  // The same address again keeps the lists as they were: go elsewhere first.
  if (page.url().includes("/settings/emergency-access")) {
    await page.goto("/#/vault");
    await page.waitForURL(/#\/vault/);
  }
  await page.goto("/#/settings/emergency-access");
  await expect(page.getByTestId("keykeeper-add-legacy-contact")).toBeVisible({ timeout: 30_000 });
}

/**
 * The phrase the account's own Settings, My account, shows: over its
 * quantum-safe key, which its browser makes from its own seed, so it never
 * comes from the server.
 */
async function ownPhrase(page: Page): Promise<string> {
  await page.goto("/#/settings/account");
  const phrase = page.locator("app-account-fingerprint code");
  await expect(phrase).toHaveText(hybridFingerprintPhrase, { timeout: 30_000 });
  return (await phrase.textContent())!.trim();
}

/** The row of someone in one of the page's two lists. */
const rowOf = (page: Page, email: string) => page.getByRole("row").filter({ hasText: email });

/** Picks an entry of a row's options menu. */
async function option(page: Page, email: string, name: string) {
  await rowOf(page, email).getByRole("button", { name: "Options" }).click();
  await page.getByRole("menuitem", { name }).click();
}

/** Names `email` a legacy contact with View or Takeover. */
async function name(page: Page, email: string, access: "View" | "Takeover") {
  await page.getByTestId("keykeeper-add-legacy-contact").click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("textbox", { name: "Email" }).fill(email);
  await dialog.getByRole("radio", { name: new RegExp(`^${access}`) }).check();
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(dialog).toBeHidden();
  await expect(rowOf(page, email)).toContainText("Needs confirmation");
}

test("a legacy contact confirmed after an 8-word phrase views the grantor's items, another takes over", async ({
  browser,
}, testInfo) => {
  test.setTimeout(480_000);
  const repeat = testInfo.repeatEachIndex;
  const grantor = await person(browser, "legacy-grantor", repeat);
  const viewer = await person(browser, "legacy-viewer", repeat);
  const heir = await person(browser, "legacy-heir", repeat);

  // Something of the grantor's own.
  await newItem(grantor.page, "Login");
  const add = grantor.page.getByRole("dialog", { name: "Add login" });
  await add.getByRole("textbox", { name: /Item name/ }).fill("Credit union");
  await add.getByRole("textbox", { name: /Username/ }).fill("grantor@credit-union.test");
  await add.getByLabel("Password", { exact: true }).fill("not-a-real-password-1");
  await add.getByRole("button", { name: "Save" }).click();
  await expect(add).toBeHidden();
  // Saving a new item opens its view.
  const saved = grantor.page.getByRole("dialog", { name: /View login/i });
  await saved.getByRole("button", { name: "Close" }).first().click();
  await expect(saved).toBeHidden();

  // The grantor names both, and confirms each after reading its phrase:
  // eight words, over the contact's quantum-safe key, the same phrase the
  // contact's own Settings shows.
  const phrases = new Map<string, string>();
  for (const contact of [viewer, heir]) {
    phrases.set(contact.user.email, await ownPhrase(contact.page));
  }
  await legacyContactsPage(grantor.page);
  await name(grantor.page, viewer.user.email, "View");
  await name(grantor.page, heir.user.email, "Takeover");
  for (const contact of [viewer, heir]) {
    await option(grantor.page, contact.user.email, "Confirm");
    const confirm = grantor.page.getByRole("dialog");
    await expect(confirm.locator("code")).toHaveText(phrases.get(contact.user.email)!);
    await confirm.getByRole("button", { name: "Confirm" }).click();
    await expect(confirm).toBeHidden();
    await expect(rowOf(grantor.page, contact.user.email)).not.toContainText("Needs confirmation");
  }

  // Each asks, and the grantor approves.
  for (const contact of [viewer, heir]) {
    await legacyContactsPage(contact.page);
    await option(contact.page, grantor.user.email, "Request Access");
    await contact.page.getByRole("dialog").getByRole("button", { name: "Request Access" }).click();
    await expect(rowOf(contact.page, grantor.user.email)).toContainText("Emergency access initiated");
  }
  await legacyContactsPage(grantor.page);
  for (const contact of [viewer, heir]) {
    await option(grantor.page, contact.user.email, "Approve");
    await grantor.page.getByRole("dialog").getByRole("button", { name: "Approve" }).click();
    await expect(rowOf(grantor.page, contact.user.email)).toContainText("Emergency access approved");
  }

  // View: the grantor's items, opened with the viewer's own key.
  await legacyContactsPage(viewer.page);
  await option(viewer.page, grantor.user.email, "View");
  const item = viewer.page.getByRole("link", { name: "Credit union" });
  await expect(item).toBeVisible({ timeout: 60_000 });
  await item.click();
  const shown = viewer.page.getByRole("dialog");
  await expect(shown.getByRole("textbox", { name: "Username" })).toHaveValue("grantor@credit-union.test");
  await expect(shown).not.toContainText("[error: cannot decrypt]");
  await shown.getByRole("button", { name: "Cancel" }).click();
  await expect(shown).toBeHidden();

  // Takeover: a new master password, made with the grantor's key the heir's
  // own key opened; the grantor then signs in with it.
  const newPassword = "the heir picked this long sentence for the vault 7";
  await legacyContactsPage(heir.page);
  await option(heir.page, grantor.user.email, "Takeover");
  const takeover = heir.page.getByRole("dialog");
  await takeover.getByRole("textbox", { name: /^New master password/ }).first().fill(newPassword);
  await takeover.getByRole("textbox", { name: /Confirm new master password/ }).fill(newPassword);
  // Someone else's new master password needs the leaked-password check to
  // answer (DESIGN.md, "Master password rules (D47.3)"): with the service
  // out of reach, as this browser has it, the dialog says so, stays open,
  // and sends no new password.
  const sent: string[] = [];
  heir.page.on("request", (request) => {
    if (/\/emergency-access\/[^/]+\/password$/.test(new URL(request.url()).pathname)) {
      sent.push(request.url());
    }
  });
  await takeover.getByRole("button", { name: "Save" }).click();
  await expect(
    takeover.getByText(
      "We couldn't check this password against leaked passwords, so nothing was saved. Try again in a moment.",
    ),
  ).toBeVisible();
  await expect(takeover).toBeVisible();
  expect(sent).toEqual([]);
  // In a moment, a stand-in for the service answers: not in a list. Save
  // asks again with nothing retyped.
  await heir.context.route("https://api.pwnedpasswords.com/**", async (route) => {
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
  await takeover.getByRole("button", { name: "Save" }).click();
  // Where to sign in to it first, in a window that stays until it's read.
  const done = heir.page.getByRole("dialog").filter({ hasText: "Sign in to their account in this browser first." });
  await expect(done).toContainText(
    "Sign in to their account in this browser first. After that, your other devices can get in too.",
    { timeout: 60_000 },
  );
  await done.getByRole("button", { name: "Ok" }).click();
  await expect(heir.page.getByRole("dialog")).toHaveCount(0);
  expect(sent).toHaveLength(1);

  await grantor.context.close();
  const again = await browser.newContext();
  const page = await again.newPage();
  await page.goto("/#/login");
  await page.getByLabel(/Email address/).fill(grantor.user.email);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("textbox", { name: /Master password/ }).fill(newPassword);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByText("Credit union")).toBeVisible({ timeout: 60_000 });

  for (const c of [viewer, heir]) {
    await c.context.close();
  }
  await again.close();
});
