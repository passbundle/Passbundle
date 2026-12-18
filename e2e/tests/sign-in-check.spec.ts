// "Check sign-in" (DESIGN.md, "Assisted password change", "Check sign-in"):
// in a login's view in the extension, it signs in to the item's own site
// with the saved username and password and says whether it worked, changing
// nothing on the site or in the item: the date and the result are kept for
// the account. After "didn't work", it won't check again until the password
// changes. Only local test sites
// (change-password-site.mjs), never a real one.
import type { APIRequestContext, BrowserContext, Page } from "@playwright/test";

import { fixturePort } from "../paths.mjs";

import { expect, logInPopup, openPopup, test } from "./support/extension";
import { realAccount, realPersonalLogin } from "./support/vault-crypto";

test.describe.configure({ timeout: 180_000 });

const OLD = "old-site-password-1";
const fixture = `https://127.0.0.1:${fixturePort}`;

async function setSitePassword(request: APIRequestContext, host: string, password: string) {
  const answer = await request.post(`${fixture}/cp/state?site=${host}`, {
    data: { password },
    ignoreHTTPSErrors: true,
  });
  expect(answer.status()).toBe(200);
}

async function siteState(request: APIRequestContext, host: string) {
  const answer = await request.get(`${fixture}/cp/state?site=${host}`, { ignoreHTTPSErrors: true });
  return (await answer.json()) as { password: string; posts: unknown[]; signIns?: { ok: boolean }[] };
}

async function checkStatus(context: BrowserContext, cipherId: string) {
  return context.serviceWorkers()[0].evaluate(
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (id) => (self as any).bitwardenMain.keykeeperSignInCheck.status(id),
    cipherId,
  ) as Promise<{ result?: string; running: boolean } | null>;
}

/** The item's revision date, as the extension's background has it: a check never changes it. */
async function revisionOf(context: BrowserContext, id: string): Promise<string> {
  return context.serviceWorkers()[0].evaluate(async (id) => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const main = (self as any).bitwardenMain;
    const userId = await new Promise<string>((resolve) =>
      main.accountService.activeAccount$.subscribe((a: { id: string }) => resolve(a.id)),
    );
    const ciphers: { id: string; revisionDate: Date }[] = await main.cipherService.getAllDecrypted(userId);
    return new Date(ciphers.find((c) => c.id === id)!.revisionDate).toISOString();
  }, id);
}

/** Presses a button on the extension's page that opens a tab (the page may close itself as it does). */
async function pressOpening(context: BrowserContext, page: Page, testId: string): Promise<Page> {
  const [tab] = await Promise.all([
    context.waitForEvent("page"),
    page
      .getByTestId(testId)
      .click({ noWaitAfter: true })
      .catch((error: unknown) => {
        if (!page.isClosed() && !String(error).includes("has been closed")) {
          throw error;
        }
      }),
  ]);
  return tab;
}

async function itemPage(context: BrowserContext, extensionId: string, id: string, name: string) {
  const page = await context.newPage();
  await page.goto(
    `chrome-extension://${extensionId}/popup/index.html#/view-cipher?cipherId=${id}&type=1`,
  );
  await expect(page.getByRole("heading", { level: 1, name })).toBeVisible({ timeout: 30_000 });
  return page;
}

test("Check sign-in says the saved password works, or that it didn't, and then waits for a new password", async ({
  context,
  extensionId,
  request,
}) => {
  const hosts = { good: "cp-works.signin-good.example.test", stale: "cp-works.signin-stale.example.test" };
  await setSitePassword(request, hosts.good, OLD);
  // The stale login's site has another password than the item's.
  await setSitePassword(request, hosts.stale, "changed-on-the-site-1");
  const person = await realAccount(request, "sic-person");
  const ids = {
    good: await realPersonalLogin(request, person, {
      name: "Good login",
      username: "alice@example.test",
      password: OLD,
      uri: `https://${hosts.good}/cp/login`,
    }),
    stale: await realPersonalLogin(request, person, {
      name: "Stale login",
      username: "alice@example.test",
      password: OLD,
      uri: `https://${hosts.stale}/cp/login`,
    }),
  };
  const popup = await openPopup(context, extensionId);
  await logInPopup(popup, { email: person.email, password: person.password, name: "sic-person" });

  // Works: it signs in, sees Sign out, and the item's view says so.
  const revision = await revisionOf(context, ids.good);
  let view = await itemPage(context, extensionId, ids.good, "Good login");
  const goodTab = await pressOpening(context, view, "keykeeper-check-sign-in");
  await expect(goodTab).toHaveURL(`https://${hosts.good}/cp/login`);
  await expect
    .poll(async () => (await checkStatus(context, ids.good))?.result, { timeout: 60_000 })
    .toBe("works");
  await expect(goodTab.getByRole("link", { name: "Sign out" })).toBeVisible();
  // Nothing changed on the site.
  const good = await siteState(request, hosts.good);
  expect(good.password).toBe(OLD);
  expect(good.posts).toHaveLength(0);
  expect(good.signIns).toEqual([expect.objectContaining({ ok: true })]);
  // Nor in the item: it was never saved.
  expect(await revisionOf(context, ids.good)).toBe(revision);
  view = await itemPage(context, extensionId, ids.good, "Good login");
  await expect(view.getByTestId("keykeeper-sign-in-check-last")).toContainText("Signed in fine on");
  // Not again within the hour.
  await expect(view.getByTestId("keykeeper-sign-in-check-wait")).toContainText(
    "Checked less than an hour ago",
  );
  await expect(view.getByTestId("keykeeper-check-sign-in")).toHaveCount(0);

  // Didn't work: the form comes back with an error, and the item says so.
  view = await itemPage(context, extensionId, ids.stale, "Stale login");
  await pressOpening(context, view, "keykeeper-check-sign-in");
  await expect
    .poll(async () => (await checkStatus(context, ids.stale))?.result, { timeout: 60_000 })
    .toBe("failed");
  view = await itemPage(context, extensionId, ids.stale, "Stale login");
  await expect(view.getByTestId("keykeeper-sign-in-check-last")).toContainText(
    "The saved password didn't sign in on",
  );
  await expect(view.getByTestId("keykeeper-sign-in-check-wait")).toContainText(
    "Change the password in this item first",
  );
  await expect(view.getByTestId("keykeeper-check-sign-in")).toHaveCount(0);
  // One try only, against a lockout.
  expect((await siteState(request, hosts.stale)).signIns).toHaveLength(1);
});
