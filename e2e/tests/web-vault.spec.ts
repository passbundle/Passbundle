import { expect, test, type Page } from "@playwright/test";

import { brand } from "../paths.mjs";

import { keepAWayBack, newItem, openNewItem, skipSecondStep } from "./support/web";

// One account for the whole file. Tests run in order and build on each other,
// against a server that starts empty for every run.
const user = {
  email: "alice@example.test",
  name: "Alice",
  password: "correct horse battery staple 42",
};

// What everyone who sets a master password reads above the fields (DESIGN.md,
// "Master password rules (D47.3)").
const GUIDE =
  "Long beats complicated. Write a sentence or phrase only you would think of, at least 15 characters. Spaces are fine. We can't reset it, so make it one you'll remember.";

test.describe.configure({ mode: "serial" });

// Upstream interrupts every fresh login with an extension page (ours has
// none), an "Are you sure?" dialog, and a welcome tour. Our server turns them
// off by default.
async function expectNoNags(page: Page) {
  await page.waitForURL(/#\/vault/);
  await expect(page).toHaveTitle(/^Items/);
  await page.waitForLoadState("networkidle");
  await expect(page.getByRole("dialog")).toHaveCount(0);
}

async function logIn(page: Page) {
  await page.goto("/#/login");
  await page.getByLabel(/Email address/).fill(user.email);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("textbox", { name: /Master password/ }).fill(user.password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expectNoNags(page);
  await expect(page).toHaveTitle(/^Items/);
}

test("server identifies as PassBundle, links its source, and suppresses nags", async ({ request }) => {
  const config = await (await request.get("/api/config")).json();
  expect(config.server.name).toBe(brand.name);
  // AGPL-3.0 section 13: network users get a link to the server's source.
  expect(config.server.url).toBe("https://github.com/passbundle/passbundle-server");
  expect(config.settings.suppressOnboardingInterstitials).toBe(true);
});

test("landing page carries our brand and no Bitwarden branding", async ({ page }) => {
  await page.goto("/#/login");
  await expect(page.getByLabel(/Email address/)).toBeVisible();
  await expect(page).toHaveTitle(new RegExp(brand.name));
  // The wordmark uses its own color variable in light mode; it must be ours.
  const [r, g, b] = [1, 3, 5].map((i) => parseInt(brand.color.slice(i, i + 2), 16));
  const logoColor = await page.evaluate(() =>
    getComputedStyle(document.documentElement).getPropertyValue("--color-marketing-logo").trim(),
  );
  expect(logoColor).toBe(`${r} ${g} ${b}`);
  // GPLv3 requires keeping Bitwarden's copyright notice, so that line is allowed.
  const text = (await page.locator("body").innerText()).replaceAll(
    `Bitwarden Inc. and ${brand.name} contributors`,
    "",
  );
  expect(text).not.toContain("Bitwarden");
});

test("create an account", async ({ page, request }) => {
  await page.goto("/#/login");
  await page.getByRole("link", { name: "Create account" }).click();
  await page.getByLabel(/Email address/).fill(user.email);
  await page.getByLabel("Name").fill(user.name);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("textbox", { name: /^Master password/, exact: false }).first().fill(user.password);
  await page.getByRole("textbox", { name: /Confirm master password/ }).fill(user.password);
  // The guide, word for word, and no hint (DESIGN.md, "No master password hint (D64)").
  await expect(page.getByTestId("keykeeper-master-password-guide")).toHaveText(GUIDE);
  await expect(page.locator("#input-password-form_new-password-hint")).toHaveCount(0);
  await expect(page.getByText(/hint/i)).toHaveCount(0);
  await page.getByRole("button", { name: "Create account" }).click();
  // What happens if the master password is forgotten, and the recovery code.
  await keepAWayBack(page);
  // Then a second step, which this test skips.
  await skipSecondStep(page);
  // Then an offer to bring passwords over, from where they are now.
  await page.waitForURL(/#\/setup-import/);
  await expect(page.getByRole("heading", { name: "Bring your passwords over" })).toBeVisible();
  for (const source of ["Your browser", "Apple Passwords", "1Password", "Bitwarden", "LastPass", "Something else"]) {
    await expect(page.getByRole("button", { name: new RegExp(`^${source}`) })).toBeVisible();
  }
  await page.getByRole("button", { name: "Skip for now" }).click();
  await expectNoNags(page);
  await expect(page).toHaveTitle(/^Items/);
  // Made with a new account's KDF settings (DESIGN.md, "Password KDFs"), which
  // the server answers at prelogin: Argon2id at 64 MiB, 6 passes, 4 lanes.
  const prelogin = await request.post("/identity/accounts/prelogin", { data: { email: user.email } });
  expect(prelogin.status(), await prelogin.text()).toBe(200);
  expect(await prelogin.json()).toMatchObject({
    kdf: 1,
    kdfIterations: 6,
    kdfMemory: 64,
    kdfParallelism: 4,
  });
  // Skipped means skipped: the vault doesn't send it back.
  await page.goto("/#/sends");
  await page.goto("/#/vault");
  await expect(page).toHaveURL(/#\/vault/);
  await expect(page).toHaveTitle(/^Items/);
});

test("signing in offers no hint, the hint page's address goes to sign-in, and changing the master password asks for none", async ({
  page,
}) => {
  await page.goto("/#/hint");
  await expect(page).toHaveURL(/#\/login/);
  await page.getByLabel(/Email address/).fill(user.email);
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("textbox", { name: /Master password/ })).toBeVisible();
  await expect(page.getByText(/hint/i)).toHaveCount(0);
  await expect(page.locator('a[href*="hint"]')).toHaveCount(0);

  await page.getByRole("textbox", { name: /Master password/ }).fill(user.password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expectNoNags(page);
  await page.goto("/#/settings/security/password");
  await expect(page.getByTestId("keykeeper-master-password-guide")).toHaveText(GUIDE);
  await expect(page.getByRole("textbox", { name: /Confirm new master password/ })).toBeVisible();
  await expect(page.getByText(/hint/i)).toHaveCount(0);
});

test("vault page carries our brand, including logos", async ({ page }) => {
  await logIn(page);
  // Logos are SVG shapes, invisible to a text check. Ours carry data-brand.
  await expect(page.locator(`nav svg[data-brand="${brand.name}"]`).first()).toBeVisible();
  // Our color replaces upstream's blue: the theme scale and a primary button.
  const brand700 = await page.evaluate(() =>
    getComputedStyle(document.documentElement).getPropertyValue("--color-brand-700").trim(),
  );
  expect(brand700.toLowerCase()).toBe(brand.color.toLowerCase());
  const [r, g, b] = [1, 3, 5].map((i) => parseInt(brand.color.slice(i, i + 2), 16));
  await expect(page.getByRole("button", { name: "Add", exact: true })).toHaveCSS(
    "background-color",
    `rgb(${r}, ${g}, ${b})`,
  );
  // The icon font's shield glyphs draw our mark, not Bitwarden's shield.
  for (const glyph of await page.locator(".bwi-bitwarden-shield, .bwi-shield").all()) {
    const mask = await glyph.evaluate((el) => {
      const style = getComputedStyle(el, "::before");
      return style.maskImage || style.getPropertyValue("-webkit-mask-image");
    });
    expect(mask).toContain("data:image/svg+xml");
  }
  // Secrets Manager is a Bitwarden-only product; we never advertise it.
  await expect(page.getByText("Secrets Manager")).toHaveCount(0);
  const html = (await page.content()).replaceAll(`Bitwarden Inc. and ${brand.name} contributors`, "");
  const leftovers = html.match(/.{0,60}\bBitwarden\b.{0,60}/g) ?? [];
  expect(leftovers).toEqual([]);
});

test("upstream's pages about its own products are gone, with their pictures and videos", async ({ page, request }) => {
  await logIn(page);
  for (const address of ["setup-extension", "sm-landing", "request-sm-access"]) {
    await page.goto("about:blank");
    await page.goto(`/#/${address}`);
    // An address there isn't goes where the web vault opens: signed in after a
    // reload, that's the lock screen.
    await expect(page).toHaveURL(/#\/(lock|login|vault)/);
    await expect(page.locator("video")).toHaveCount(0);
  }
  for (const file of [
    "videos/new-login-item.mp4",
    "videos/onboarding-autofill.mp4",
    "images/sm-give-access.png",
    "images/new-experience/new-experience.light.png",
    "images/register-layout/logo-horizontal-white.svg",
    "images/integrations/bitwarden-vertical-blue.svg",
  ]) {
    expect((await request.get(`/${file}`)).status(), file).toBe(404);
  }
});

test("New offers the kinds people save most first, and the rest under More", async ({ page }) => {
  await logIn(page);
  const picker = await openNewItem(page);
  const main = picker.getByTestId("new-item-main").getByRole("button");
  await expect(main).toHaveCount(4);
  for (const [i, kind] of ["Login", "Secure note", "Card", "Identity"].entries()) {
    await expect(main.nth(i)).toContainText(kind);
  }
  await expect(picker.getByRole("button", { name: "API key", exact: true })).toHaveCount(0);
  await picker.getByRole("button", { name: "More categories" }).click();
  for (const name of ["SSH key", "API key", "Server", "Wi-Fi network"]) {
    await expect(picker.getByRole("button", { name, exact: true })).toBeVisible();
  }
  await picker.getByRole("searchbox", { name: "Find a category" }).fill("wi-fi");
  await expect(picker.getByRole("button", { name: "Server", exact: true })).toHaveCount(0);
  await picker.getByRole("button", { name: /Folder$/ }).click();
  await expect(page.getByRole("dialog", { name: /New folder|Add folder/ })).toBeVisible();
});

test("a saved login survives logging out and back in", async ({ page }) => {
  await logIn(page);
  await newItem(page, "Login");
  const dialog = page.getByRole("dialog", { name: "Add login" });
  await dialog.getByRole("textbox", { name: /Item name/ }).fill("Example Bank");
  await dialog.getByRole("textbox", { name: "Username", exact: true }).fill("alice-bank");
  await dialog.getByRole("textbox", { name: "Password", exact: true }).fill("not-a-real-password-1");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByText("Example Bank").first()).toBeVisible();

  await page.context().clearCookies();
  await page.evaluate(() => {
    localStorage.clear();
    sessionStorage.clear();
  });
  await page.reload();
  await logIn(page);
  await expect(page.getByText("Example Bank").first()).toBeVisible();
});
