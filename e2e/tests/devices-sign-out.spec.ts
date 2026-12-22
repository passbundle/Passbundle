// "Sign out" on the web vault's Devices page (DESIGN.md, "Sign-in history and
// 'This wasn't me'"): each device signed in now has it, asked first, so a lost
// laptop or phone can be signed out from another device. Cancel sends
// nothing. The device in use isn't signed out there: it says to use Sign out
// in the account menu.
import { type Browser, expect, test } from "@playwright/test";

import { signUp, webUserFor, type WebUser } from "./support/web";

/** Signs in to the web vault in a browser of its own: the other device. */
async function anotherBrowser(browser: Browser, user: WebUser) {
  const context = await browser.newContext();
  const page = await context.newPage();
  let token = "";
  page.on("response", async (r) => {
    if (r.ok() && new URL(r.url()).pathname.endsWith("/identity/connect/token")) {
      const body = await r.json().catch(() => null);
      token = typeof body?.access_token === "string" ? body.access_token : token;
    }
  });
  await page.goto("/#/login");
  await page.getByLabel(/Email address/).fill(user.email);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("textbox", { name: /Master password/ }).fill(user.password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.waitForURL(/#\/vault/, { timeout: 60_000 });
  const live = async () =>
    (await page.request.get("/api/accounts/profile", { headers: { Authorization: `Bearer ${token}` } })).status();
  expect(await live()).toBe(200);
  return { context, live };
}

test("a device signed in elsewhere is signed out from the Devices page, once asked", async ({ page, browser }, testInfo) => {
  test.setTimeout(240_000);
  const user = webUserFor("devices-sign-out", testInfo.repeatEachIndex);
  await signUp(page, user);
  const other = await anotherBrowser(browser, user);

  await page.goto("/#/settings/security/device-management");
  const rows = page.getByRole("row");
  const here = rows.filter({ hasText: "Current session" });
  await expect(here.getByTestId("keykeeper-device-sign-out")).toHaveText(
    "To sign out here, use Sign out in your account menu.",
    { timeout: 30_000 },
  );
  await expect(here.getByRole("button", { name: "Sign out" })).toHaveCount(0);
  const there = rows.filter({ has: page.getByRole("button", { name: "Sign out" }) });
  await expect(there).toHaveCount(1);

  // Cancel sends nothing.
  await there.getByRole("button", { name: "Sign out" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("Its session ends now");
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog).toBeHidden();
  expect(await other.live()).toBe(200);

  // Sign out: said so, its button goes, and its session is over.
  await there.getByRole("button", { name: "Sign out" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Sign out" }).click();
  await expect(page.getByRole("status")).toContainText(" was signed out.");
  await expect(rows.filter({ has: page.getByRole("button", { name: "Sign out" }) })).toHaveCount(0);
  await expect.poll(other.live, { timeout: 10_000 }).toBe(401);
  await other.context.close();
});
