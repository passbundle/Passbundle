import { brand } from "../paths.mjs";

import { createAccount, expect, logInPopup, openPopup, serverUrl, test, userFor } from "./support/extension";

test("extension is named after our brand", async ({ context, extensionId }) => {
  const worker = context.serviceWorkers().find((w) => w.url().includes(extensionId))!;
  const name = await worker.evaluate(() => chrome.i18n.getMessage("extName"));
  expect(name).toBe(brand.nameFull);
});

test("popup shows our brand and no Bitwarden branding", async ({ context, extensionId }) => {
  const popup = await openPopup(context, extensionId);
  await expect(popup.getByRole("region", { name: `Welcome to ${brand.name}` })).toBeVisible();
  await expect(popup).toHaveTitle(brand.name);
  const text = (await popup.locator("body").innerText()).replaceAll(
    `Bitwarden Inc. and ${brand.name} contributors`,
    "",
  );
  expect(text).not.toContain("Bitwarden");
});

// DESIGN.md, "No master password hint (D64)".
test("the popup's sign-in offers no hint, and the hint page's address goes to sign-in", async ({ context, extensionId }) => {
  const popup = await openPopup(context, extensionId);
  // Past the welcome, as logInPopup does it.
  await expect(async () => {
    await popup.getByRole("button", { name: "Sign in" }).click();
    await expect(popup).toHaveURL(/#\/login/, { timeout: 1000 });
  }).toPass();
  await popup.goto(`chrome-extension://${extensionId}/popup/index.html#/hint`);
  await expect(popup).toHaveURL(/#\/login/);
  await popup.getByRole("button", { name: "Self-hosted" }).click();
  await popup.getByRole("textbox", { name: "Server address" }).fill(serverUrl);
  await popup.getByLabel(/Email address/).fill("nobody@example.test");
  await popup.getByRole("button", { name: "Continue" }).click();
  await expect(popup.getByRole("textbox", { name: /Master password/ })).toBeVisible();
  await expect(popup.getByText(/hint/i)).toHaveCount(0);
  await expect(popup.locator('a[href*="hint"]')).toHaveCount(0);
});

test("popup logs in to our server", async ({ context, extensionId }, testInfo) => {
  test.setTimeout(60_000);
  // Each run gets a fresh browser profile, so create this run's own account.
  // The repeat index keeps the address unique and still deterministic.
  const user = userFor("ext", testInfo.repeatEachIndex);
  await (await createAccount(context, user)).close();
  await logInPopup(await openPopup(context, extensionId), user);
});
