// What someone in a company reads, in the web vault and the extension, when a
// login isn't theirs to change, or the server signed them out (DESIGN.md,
// "Folders and permissions", "Errors in plain words", and "Signed out by the
// server"): a login they can only view says so and has no Edit; a save that
// comes after their access changed, or after they were removed, says why it
// wasn't saved, with what they typed still there; and the sign-in page says
// they were signed out.
import type { BrowserContext, Page } from "@playwright/test";

import { expect, logInPopup, openPopup, serverUrl, test } from "./support/extension";
import {
  realAccount,
  realCollection,
  realLogin,
  realMember,
  realOrganization,
  realPersonalLogin,
  type RealAccount,
} from "./support/vault-crypto";
import { menu } from "./support/web";

const COMPANY = "Harbor Print Co";
const ALARM = "Alarm panel";
const TYPED = "Alarm panel, front door";
const VIEW_ONLY = `You can view this item but not change it. An owner or admin of ${COMPANY} can change that.`;
const CANT_CHANGE = `You can't change this item, so it wasn't saved. An owner or admin of ${COMPANY} can change that.`;
const NOT_IN_IT = `You're not in ${COMPANY} anymore, so this item wasn't saved.`;
const SIGNED_OUT = "You've been signed out.";

const login = (name: string) => ({
  name,
  username: "front-desk",
  password: "fixture-alarm-panel-2026",
  uri: "https://alarm.harbor.test",
});
const access = (id: string, readOnly: boolean) => [{ id, readOnly, hidePasswords: false, manage: false }];

async function webVault(context: BrowserContext, account: RealAccount) {
  const page = await context.newPage();
  await page.goto(`${serverUrl}/#/login`);
  await page.getByLabel(/Email address/).fill(account.email);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("textbox", { name: /Master password/ }).fill(account.password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(menu(page)).toBeVisible({ timeout: 30_000 });
  return page;
}

/** The item's panel, beside the list. */
async function openInWeb(page: Page, name: string) {
  await page.getByRole("row").filter({ hasText: name }).getByText(name, { exact: true }).click();
  const panel = page.getByRole("dialog", { name: "View Login" });
  await expect(panel.getByRole("heading", { name })).toBeVisible();
  return panel;
}

async function openInPopup(popup: Page, name: string) {
  const row = popup.locator("#allItems bit-item").filter({ hasText: name }).first();
  await expect(row).toBeVisible({ timeout: 30_000 });
  await row.getByText(name, { exact: true }).click();
  await expect(popup.getByRole("heading", { level: 1, name })).toBeVisible();
}

test("a company's login someone can only view says so, and has no Edit", async ({ context, extensionId, request }) => {
  const owner = await realAccount(request, "view-owner");
  const mia = await realAccount(request, "view-mia");
  const org = await realOrganization(request, owner, COMPANY);
  const folder = await realCollection(request, owner, org, "Front desk");
  await realMember(request, owner, org, mia, access(folder, true));
  await realLogin(request, owner, org, folder, login(ALARM));
  await realPersonalLogin(request, mia, login("My own bank"));

  const page = await webVault(context, mia);
  const theirs = await openInWeb(page, ALARM);
  await expect(theirs.getByTestId("keykeeper-view-only")).toHaveText(VIEW_ONLY);
  await expect(theirs.getByRole("button", { name: "Edit", exact: true })).toHaveCount(0);
  await theirs.getByRole("button", { name: "Close" }).first().click();
  const own = await openInWeb(page, "My own bank");
  await expect(own.getByRole("button", { name: "Edit", exact: true })).toBeEnabled();
  await expect(own.getByTestId("keykeeper-view-only")).toHaveCount(0);

  const popup = await openPopup(context, extensionId);
  await logInPopup(popup, { ...mia, name: "Mia" });
  await openInPopup(popup, ALARM);
  await expect(popup.getByTestId("keykeeper-view-only")).toHaveText(VIEW_ONLY);
  await expect(popup.getByTestId("keykeeper-edit")).toHaveCount(0);
  await popup.goBack();
  await openInPopup(popup, "My own bank");
  await expect(popup.getByTestId("keykeeper-edit")).toBeVisible();
  await expect(popup.getByTestId("keykeeper-view-only")).toHaveCount(0);
});

for (const where of ["web vault", "extension"] as const) {
  test(`a login being changed when the company takes it away says why it wasn't saved, in the ${where}`, async ({
    context,
    extensionId,
    request,
  }) => {
    test.setTimeout(120_000);
    const owner = await realAccount(request, "taken-owner");
    const mia = await realAccount(request, "taken-mia");
    const org = await realOrganization(request, owner, COMPANY);
    const folder = await realCollection(request, owner, org, "Front desk");
    const member = await realMember(request, owner, org, mia, access(folder, false));
    await realLogin(request, owner, org, folder, login(ALARM));

    const place = `/api/organizations/${org.id}/users/${member}`;
    const headers = { Authorization: `Bearer ${owner.token}` };
    let page: Page;
    if (where === "web vault") {
      page = await webVault(context, mia);
      await (await openInWeb(page, ALARM)).getByRole("button", { name: "Edit", exact: true }).click();
    } else {
      page = await openPopup(context, extensionId);
      await logInPopup(page, { ...mia, name: "Mia" });
      await openInPopup(page, ALARM);
      await page.getByTestId("keykeeper-edit").click();
    }
    const name = page.getByRole("textbox", { name: /Item name/ });
    await name.fill(TYPED);
    const save = page.getByRole("button", { name: "Save", exact: true });

    const changed = await request.put(place, {
      headers,
      data: { type: 2, collections: access(folder, true), groups: [], permissions: {} },
    });
    expect(changed.status(), await changed.text()).toBe(200);
    await save.click();
    await expect(page.getByText(CANT_CHANGE)).toBeVisible();
    await expect(page.getByText(/An error has occurred|write accessible/)).toHaveCount(0);
    await expect(name).toHaveValue(TYPED);

    const removed = await request.delete(place, { headers });
    expect(removed.status(), await removed.text()).toBe(200);
    // Told at once, or at its next sync: until then all it knows is the refusal.
    await expect(async () => {
      await save.click();
      await expect(page.getByText(NOT_IN_IT)).toBeVisible({ timeout: 2_000 });
    }).toPass({ timeout: 40_000 });
    await expect(page.getByText(/An error has occurred|elements in sequence/)).toHaveCount(0);
    await expect(name).toHaveValue(TYPED);
  });
}

test("someone the server signed out reads that on the sign-in page", async ({ context, extensionId, request }) => {
  test.setTimeout(120_000);
  const mia = await realAccount(request, "out-mia");
  const page = await webVault(context, mia);
  const popup = await openPopup(context, extensionId);
  await logInPopup(popup, { ...mia, name: "Mia" });
  // Signing out starts the whole extension again. One loaded from the command
  // line doesn't come back from that, so the test turns it off first (as
  // biometric-unlock.spec.ts does).
  await context.serviceWorkers()[0].evaluate(() => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (self as any).bitwardenMain.processReloadService.reloadProcess = async () => {};
  });

  const ended = await request.post("/api/accounts/security-stamp", {
    headers: { Authorization: `Bearer ${mia.token}` },
    data: { masterPasswordHash: mia.passwordHash },
  });
  expect(ended.status(), await ended.text()).toBe(200);
  await expect(page).toHaveURL(/#\/login/, { timeout: 30_000 });
  await expect(page.getByTestId("keykeeper-signed-out")).toHaveText(SIGNED_OUT);

  // The popup too, when it's opened again.
  await expect(popup.getByLabel(/Email address/)).toBeVisible({ timeout: 40_000 });
  await popup.close();
  const again = await openPopup(context, extensionId);
  await again.goto(`chrome-extension://${extensionId}/popup/index.html#/login`);
  await expect(again.getByTestId("keykeeper-signed-out")).toHaveText(SIGNED_OUT);

  // Signing out themselves says nothing.
  await page.getByLabel(/Email address/).fill(mia.email);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("textbox", { name: /Master password/ }).fill(mia.password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(menu(page)).toBeVisible({ timeout: 30_000 });
  await page.locator('button[aria-haspopup="menu"]:has(bit-avatar)').first().click();
  await page.getByRole("menuitem", { name: "Sign out" }).click();
  await expect(page).toHaveURL(/#\/login/, { timeout: 30_000 });
  await expect(page.getByLabel(/Email address/)).toBeVisible();
  await expect(page.getByTestId("keykeeper-signed-out")).toHaveCount(0);
});
