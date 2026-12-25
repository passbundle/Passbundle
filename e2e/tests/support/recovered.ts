// Someone whose organization recovered their account chooses their own master
// password (DESIGN.md, "Someone recovered chooses their own"): the page they
// land on, in the web vault and the extension.
import { type BrowserContext, expect, type Page } from "@playwright/test";

/**
 * A stand-in for the leaked-passwords service, which no test server reaches:
 * it answers that no password is in a list.
 */
export async function notInAnyLeak(context: BrowserContext) {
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
}

/** The web vault's sign-in with a master password, up to where it lands. */
export async function signInWithPassword(page: Page, account: { email: string; password: string }) {
  await page.goto("/#/login");
  await page.getByLabel(/Email address/).fill(account.email);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("textbox", { name: /^Master password/ }).fill(account.password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
}

/** The page someone recovered is on until they've chosen, with what it says. */
export async function expectChoosesOwn(page: Page) {
  await expect(page.getByRole("heading", { name: "Choose your own master password" })).toBeVisible({ timeout: 30_000 });
  await expect(page).toHaveURL(/#\/change-password/);
  await expect(
    page.getByText(
      "Your organization recovered your account, so someone there knows the master password you were given. Enter that one, then choose a new one that only you know.",
    ),
  ).toBeVisible();
}

/** Fills in that page and saves. */
export async function fillOwnPassword(page: Page, given: string, own: string) {
  await page.getByRole("textbox", { name: /^Current master password/ }).fill(given);
  await page.getByRole("textbox", { name: /^New master password/ }).fill(own);
  await page.getByRole("textbox", { name: /^Confirm new master password/ }).fill(own);
  await page.getByRole("button", { name: "Change master password", exact: true }).click();
}

/**
 * Chooses one in the web vault, which signs them out: they sign in with their
 * own next. Signing out loads the page again.
 */
export async function chooseOwnPassword(page: Page, given: string, own: string) {
  await expectChoosesOwn(page);
  const loadedAgain = page.waitForEvent("load", { timeout: 60_000 });
  await fillOwnPassword(page, given, own);
  await loadedAgain;
  await expect(page).toHaveURL(/#\/login/, { timeout: 30_000 });
  await expect(page.getByLabel(/Email address/)).toBeVisible({ timeout: 30_000 });
}
