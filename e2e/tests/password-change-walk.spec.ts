// Assisted password change from the web vault's lists (DESIGN.md, "Assisted
// password change", "From the web vault, a list at a time"): an organization's
// owner removes a member, and the list of logins the member could see hands
// each one to the browser extension in the same browser. The extension starts
// nothing on its own: its list page offers the login, and its Change password
// changes it on the site. The note on the site then points to the toolbar
// button for the next one, which opens the list page at the next login, and
// the web vault's list shows each row's result. Only local test sites
// (change-password-site.mjs), never a real one.
import type { APIRequestContext, BrowserContext, Locator, Page } from "@playwright/test";

import { fixturePort } from "../paths.mjs";

import { expect, logInPopup, openPopup, serverUrl, test } from "./support/extension";
import {
  realAccount,
  realCollection,
  realLogin,
  realMember,
  realOrganization,
} from "./support/vault-crypto";

test.describe.configure({ timeout: 240_000 });

const OLD = "old-site-password-1";
const fixture = `https://127.0.0.1:${fixturePort}`;

/** Sets the test site's password, and forgets what was sent to it. */
async function setSitePassword(request: APIRequestContext, host: string, password: string) {
  const answer = await request.post(`${fixture}/cp/state?site=${host}`, {
    data: { password },
    ignoreHTTPSErrors: true,
  });
  expect(answer.status()).toBe(200);
}

/** The test site's password now. */
async function sitePassword(request: APIRequestContext, host: string): Promise<string> {
  const answer = await request.get(`${fixture}/cp/state?site=${host}`, {
    ignoreHTTPSErrors: true,
  });
  return (await answer.json()).password;
}

/** The login's password as the extension's background has it. */
async function itemPassword(context: BrowserContext, name: string): Promise<string> {
  return context.serviceWorkers()[0].evaluate(async (name) => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const main = (self as any).bitwardenMain;
    const userId = await new Promise<string>((resolve) =>
      main.accountService.activeAccount$.subscribe((a: { id: string }) => resolve(a.id)),
    );
    const ciphers: { name: string; login: { password: string } }[] =
      await main.cipherService.getAllDecrypted(userId);
    return ciphers.find((c) => c.name === name)!.login.password;
  }, name);
}

/** What the change in this browser last said: the login, how it ended, and the note's line about the list. */
async function changeStatus(context: BrowserContext) {
  return context.serviceWorkers()[0].evaluate(() => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const status = (self as any).bitwardenMain.keykeeperPasswordChange.status();
    return status == null
      ? null
      : {
          cipherId: status.cipherId as string,
          result: status.result as string | undefined,
          next: status.next as string | undefined,
        };
  });
}

/** Posts a hand-off and a question about results in a page, and answers with what's posted back within 2 seconds. */
async function answersIn(page: Page): Promise<string[]> {
  return page.evaluate(async () => {
    const answers: string[] = [];
    const listen = (event: MessageEvent) => {
      if (/^keykeeper\.passwordChange\w+Answer$/.test(String(event.data?.command))) {
        answers.push(event.data.command);
      }
    };
    window.addEventListener("message", listen);
    const id = "1b9b2c1e-0000-4000-8000-0000000000ff";
    const post = (message: object) => window.postMessage(message, location.origin);
    post({
      command: "keykeeper.passwordChangeHandOff",
      requestId: "ask-1",
      cipherId: id,
      list: "offboarding",
      ids: [id],
    });
    post({ command: "keykeeper.passwordChangeResults", requestId: "ask-2", ids: [id] });
    await new Promise((resolve) => setTimeout(resolve, 2_000));
    window.removeEventListener("message", listen);
    return answers.sort();
  });
}

/** The page the extension's toolbar button opens. */
async function toolbarPage(context: BrowserContext): Promise<string> {
  return context.serviceWorkers()[0].evaluate(() => chrome.action.getPopup({}));
}

/** Presses a button on the extension's page that opens a tab, and answers with the tab. */
async function opensTab(context: BrowserContext, page: Page, button: Locator): Promise<Page> {
  const [tab] = await Promise.all([
    context.waitForEvent("page"),
    // The page closes itself as the tab opens.
    button.click({ noWaitAfter: true }).catch((error: unknown) => {
      if (!page.isClosed() && !String(error).includes("has been closed")) {
        throw error;
      }
    }),
  ]);
  return tab;
}

test("an admin removes someone and changes two of the logins they could see, one after the other with Next", async ({
  context,
  extensionId,
  request,
}) => {
  const hosts = {
    shop: "cp-works.walk-shop.example.test",
    payroll: "cp-works.walk-payroll.example.test",
  };
  await setSitePassword(request, hosts.shop, OLD);
  await setSitePassword(request, hosts.payroll, OLD);

  const owner = await realAccount(request, "cpw-owner");
  const member = await realAccount(request, "cpw-member");
  const org = await realOrganization(request, owner, "Bayside Books");
  const folder = await realCollection(request, owner, org, "Front desk");
  await realMember(request, owner, org, member, [
    { id: folder, readOnly: false, hidePasswords: false, manage: false },
  ]);
  const ids = {
    shop: await realLogin(request, owner, org, folder, {
      name: "Shop admin",
      username: "frontdesk",
      password: OLD,
      uri: `https://${hosts.shop}/login`,
    }),
    payroll: await realLogin(request, owner, org, folder, {
      name: "Payroll portal",
      username: "frontdesk",
      password: OLD,
      uri: `https://${hosts.payroll}/login`,
    }),
  };

  // The owner in the extension and in the web vault, in the same browser.
  const popup = await openPopup(context, extensionId);
  const otherSite = await context.newPage();
  await otherSite.goto(`https://${hosts.shop}/cp/form`);
  expect(await answersIn(otherSite)).toEqual([]);
  await logInPopup(popup, { email: owner.email, password: owner.password, name: "cpw-owner" });
  // Another site hears nothing from the extension, signed out or unlocked.
  expect(await answersIn(otherSite)).toEqual([]);
  await otherSite.close();
  const web = await context.newPage();
  await web.goto(`${serverUrl}/#/vault`);
  await web.getByRole("textbox", { name: /Email address/ }).fill(owner.email);
  await web.getByRole("button", { name: "Continue" }).click();
  await web.getByRole("textbox", { name: /Master password/ }).fill(owner.password);
  await web.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(web.getByRole("heading", { name: "All items" }).first()).toBeVisible({
    timeout: 30_000,
  });
  // The account's own web vault does.
  expect(await answersIn(web)).toEqual([
    "keykeeper.passwordChangeHandOffAnswer",
    "keykeeper.passwordChangeResultsAnswer",
  ]);

  // Removing the member lists the logins they could see, each with Change on the site.
  await web.goto(`${serverUrl}/#/organizations/${org.id}/members`);
  await web.getByPlaceholder("Search members").fill(member.email);
  const memberRow = web.getByRole("row").filter({ hasText: member.email });
  await memberRow.getByRole("button", { name: "Options" }).click();
  await web.getByRole("menuitem", { name: "Remove" }).click();
  await web
    .getByRole("dialog")
    .filter({ hasText: /Remove .* access/ })
    .getByRole("button", { name: "Yes" })
    .click();
  const seen = web.getByRole("dialog", { name: /Passwords .* could see/ });
  await expect(seen.getByTestId("seen-password")).toHaveCount(2, { timeout: 30_000 });
  const row = (name: string) => seen.locator(`[data-testid="seen-password"][data-name="${name}"]`);
  const shopRow = row("Shop admin");
  const payrollRow = row("Payroll portal");
  await expect(shopRow.getByTestId("keykeeper-change-on-site")).toBeVisible();
  await expect(payrollRow.getByTestId("keykeeper-change-on-site")).toBeVisible();

  // The first: the extension opens its own list page in a window of its own, and
  // starts nothing until its Change password is pressed.
  const [walk] = await Promise.all([
    context.waitForEvent("page"),
    shopRow.getByTestId("keykeeper-change-on-site").click(),
  ]);
  await expect(walk).toHaveURL(/#\/password-change-walk/);
  await expect(walk.getByTestId("keykeeper-walk-next")).toContainText("Next: Shop admin", {
    timeout: 30_000,
  });
  await expect(walk.getByTestId("keykeeper-walk-rows")).toContainText("Payroll portal");
  expect(await sitePassword(request, hosts.shop)).toBe(OLD);
  expect(await itemPassword(context, "Shop admin")).toBe(OLD);

  const shopTab = await opensTab(context, walk, walk.getByTestId("keykeeper-walk-start"));
  await expect(shopTab).toHaveURL(`https://${hosts.shop}/cp/form`);
  await expect
    .poll(async () => (await changeStatus(context))?.result, { timeout: 60_000 })
    .toBe("changed");
  // The note on the site points to the toolbar button for the next one, without naming it.
  const afterShop = await changeStatus(context);
  expect(afterShop?.cipherId).toBe(ids.shop);
  expect(afterShop?.next).toMatch(/^1 more on your list\. To change the next one, click .+ in the browser's toolbar\.$/);
  expect(afterShop?.next).not.toContain("Payroll");
  expect(await toolbarPage(context)).toContain("#/password-change-walk");

  // Next: the toolbar button opens the list page at the next login.
  const next = await context.newPage();
  await next.goto(`chrome-extension://${extensionId}/popup/index.html#/password-change-walk`);
  await expect(next.getByTestId("keykeeper-walk-next")).toContainText("Next: Payroll portal", {
    timeout: 30_000,
  });
  await expect(
    next.locator('[data-testid="keykeeper-walk-row"][data-name="Shop admin"]'),
  ).toContainText("Changed");
  const payrollTab = await opensTab(context, next, next.getByTestId("keykeeper-walk-start"));
  await expect(payrollTab).toHaveURL(`https://${hosts.payroll}/cp/form`);
  await expect
    .poll(
      async () => {
        const status = await changeStatus(context);
        return status?.cipherId === ids.payroll ? status.result : undefined;
      },
      { timeout: 60_000 },
    )
    .toBe("changed");
  // The end of the list: no next one, and the toolbar button opens the items again.
  expect((await changeStatus(context))?.next).toBeUndefined();
  expect(await toolbarPage(context)).not.toContain("password-change-walk");

  // Both sites have the new passwords their items have.
  for (const [key, name] of [
    ["shop", "Shop admin"],
    ["payroll", "Payroll portal"],
  ] as const) {
    const password = await itemPassword(context, name);
    expect(password).not.toBe(OLD);
    expect(await sitePassword(request, hosts[key])).toBe(password);
  }

  // The web vault's list shows each row's result.
  await expect(shopRow.getByTestId("keykeeper-change-result")).toHaveText("Changed", {
    timeout: 30_000,
  });
  await expect(payrollRow.getByTestId("keykeeper-change-result")).toHaveText("Changed", {
    timeout: 30_000,
  });

  // The organization's event log has each change, as for one started from the item.
  const now = Date.now();
  const range = `start=${new Date(now - 3_600_000).toISOString()}&end=${new Date(now + 3_600_000).toISOString()}`;
  const changed = async () => {
    const answer = await request.get(`/api/organizations/${org.id}/events?${range}`, {
      headers: { Authorization: `Bearer ${owner.token}` },
    });
    return ((await answer.json()).data as { type: number; cipherId: string }[])
      .filter((e) => e.type === 1192)
      .map((e) => e.cipherId)
      .sort();
  };
  await expect.poll(changed).toEqual([ids.shop, ids.payroll].sort());
});
