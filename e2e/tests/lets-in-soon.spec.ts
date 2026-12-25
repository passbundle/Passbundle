// Someone new gets in while an owner has PassBundle open in a browser, and is
// told what they wait for when nobody has, or that their invitation still
// waits if they closed the tab first (DESIGN.md, "Joining"). On a server
// set up as the hosted one is (support/family-week.ts), with real keys
// throughout: letting someone in needs the organization's key, which only an
// owner's or admin's unlocked web vault or extension has. The extension lets
// people in from its background, with no popup and no vault tab open, also
// after the browser put its worker to sleep.
import { randomBytes } from "node:crypto";

import type { APIRequestContext, BrowserContext, Page } from "@playwright/test";

import { waitForMessage } from "./mail/mailbox";
import { expect, logInPopup, openPopup, test } from "./support/extension";
import { familyWeekServer } from "./support/family-week";
import { InviteOnly, linkIn } from "./support/invited";
import { giveAuthenticator } from "./support/two-step";
import { keepAWayBack, menu, skipImport, skipSecondStep } from "./support/web";

test.use({ baseURL: familyWeekServer, ignoreHTTPSErrors: true });

const people = new InviteOnly();
test.beforeAll(async () => {
  test.setTimeout(120_000);
  await people.start();
});
test.afterAll(() => people.end());

const PASSWORD = "correct horse battery staple 42";
const COMPANY = "Harbor Print Co";
const ENDED =
  "If you've already joined, sign in. If not, it ran out of time or was canceled: ask whoever sent it for a new one.";
/** Far under the five minutes after which an open vault looks on its own. */
const SOON = { timeout: 60_000 };
const at = (who: string) => `${who}-${randomBytes(4).toString("hex")}@harborprint.test`;
const waiting = (page: Page) => page.getByTestId("waiting-to-join");
const company = (page: Page) => menu(page).getByText(COMPANY).first();

/** Makes the account an emailed invitation is for, as far as the page after it. */
async function makeAccount(page: Page, link: string) {
  await page.goto(link);
  await page.getByRole("textbox", { name: /^Master password/ }).first().fill(PASSWORD);
  await page.getByRole("textbox", { name: /Confirm master password/ }).fill(PASSWORD);
  await page.getByRole("button", { name: /Create account|Join/ }).click();
}

/** A business's first person, who makes it and invites people by email; the links they got. */
async function ownerInvites(web: Page, request: APIRequestContext, names: string[]) {
  const email = at("maria");
  await makeAccount(web, linkIn(await people.operatorInvites(email)));
  await keepAWayBack(web);
  await skipSecondStep(web);
  await skipImport(web);
  await giveAuthenticator(request, { email, password: PASSWORD });
  await web.goto(`${familyWeekServer}/#/create-organization`);
  await web.getByRole("textbox", { name: /Organization name/ }).fill(COMPANY);
  await web.getByRole("button", { name: "Create organization" }).click();
  await web.waitForURL(/#\/organizations\/[0-9a-f-]{36}\/members/);
  const links: string[] = [];
  const invited = names.map(at);
  for (const address of invited) {
    await web.getByRole("button", { name: "Invite member" }).click();
    const dialog = web.getByRole("dialog", { name: /Invite member/ });
    await dialog.getByRole("textbox", { name: /Email/ }).fill(address);
    await dialog.getByRole("button", { name: "Invite", exact: true }).click();
    await expect(dialog).toBeHidden();
    links.push(linkIn(await waitForMessage(address, /^Join /)));
  }
  return { email, links, invited };
}

/**
 * Makes the account an invitation is for, and closes the tab before it sends
 * the join. The page itself holds that back: one held on its way out by
 * page.route goes through when its page closes.
 */
async function closesTheTab(context: BrowserContext, link: string) {
  const page = await context.newPage();
  await page.addInitScript(() => {
    const real = window.fetch.bind(window);
    window.fetch = (input, init) => {
      const { pathname } = new URL(input instanceof Request ? input.url : String(input), location.href);
      if (!/^\/api\/organizations\/[^/]+\/users\/[^/]+\/accept$/.test(pathname)) {
        return real(input, init);
      }
      (window as any).aboutToJoin = true;
      return new Promise(() => {});
    };
  });
  await makeAccount(page, link);
  await page.waitForFunction(() => (window as any).aboutToJoin === true, undefined, { timeout: 60_000 });
  await page.close();
}

/** Signs in on the web vault's sign-in page, wherever that leads; with no address, the page has it already. */
async function signsIn(page: Page, email?: string) {
  if (email) {
    await page.getByLabel(/Email address/).fill(email);
  }
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("textbox", { name: /Master password/ }).fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
}

/** An owner takes someone off Members, invited or joined. */
async function removes(owner: Page, email: string) {
  const row = owner.getByRole("row").filter({ hasText: email });
  await row.getByRole("button", { name: "Options" }).click();
  await owner.getByRole("menuitem", { name: "Remove" }).click();
  await owner.getByRole("dialog").getByRole("button", { name: "Yes" }).click();
  await expect(row).toHaveCount(0);
}

/** The page of a link there's nothing left of, for whoever opens it. */
async function readsItEnded(page: Page, link: string) {
  await page.goto(link);
  await expect(page.getByRole("heading", { name: "This invitation has ended" })).toBeVisible();
  await expect(page.getByTestId("registration-finish-error-message")).toHaveText(ENDED);
  await page.getByTestId("registration-finish-error-button").click();
  await expect(page).toHaveURL(/#\/login/);
}

const extensionPages = (context: BrowserContext) =>
  context.pages().filter((page) => page.url().startsWith("chrome-extension:"));

test("someone new reads what they wait for while no owner is around, gets in when one is back, and the next gets in within seconds", async ({
  browser,
  request,
}) => {
  test.setTimeout(300_000);
  const [owners, bens, cys] = await Promise.all(
    [0, 1, 2].map(() => browser.newContext({ baseURL: familyWeekServer, ignoreHTTPSErrors: true })),
  );
  const owner = await owners.newPage();
  const { links } = await ownerInvites(owner, request, ["ben", "cy"]);

  // The owner closes PassBundle, and Ben joins.
  await owner.goto("about:blank");
  try {
    const ben = await bens.newPage();
    await makeAccount(ben, links[0]);
    await ben.waitForURL(/#\/setup-import/, { timeout: 30_000 });
    await expect(waiting(ben)).toHaveText(
      `You've joined ${COMPANY}. Its shared logins show up in your vault once an owner or admin next opens PassBundle in a browser.`,
    );
    await skipImport(ben);
    await expect(waiting(ben)).toHaveText(
      `You've joined ${COMPANY}. Its shared logins show up here once an owner or admin next opens PassBundle in a browser.`,
    );
    await expect(company(ben)).toHaveCount(0);
    // All of it can be read: a banner covers the end of what comes before it.
    const banner = (await ben.getByTestId("two-step-nudge").boundingBox())!;
    expect((await waiting(ben).boundingBox())!.y).toBeGreaterThanOrEqual(banner.y + banner.height);

    // She's back: he's in without reloading, and the line is gone.
    await owner.goto(`${familyWeekServer}/#/vault`);
    await owner.getByRole("textbox", { name: /Master password/ }).fill(PASSWORD);
    await owner.getByRole("button", { name: "Unlock", exact: true }).click();
    await expect(company(ben)).toBeVisible(SOON);
    await expect(waiting(ben)).toHaveCount(0);

    // Her vault is open and she does nothing when Cy joins.
    const cy = await cys.newPage();
    await makeAccount(cy, links[1]);
    await skipImport(cy);
    await expect(company(cy)).toBeVisible(SOON);
    await expect(waiting(cy)).toHaveCount(0);
  } finally {
    await Promise.all([owners, bens, cys].map((context) => context.close()));
  }
});

test("someone whose tab closed before they had joined opens the email's link again, signs in, and gets in", async ({
  browser,
  request,
}) => {
  test.setTimeout(240_000);
  const settings = { baseURL: familyWeekServer, ignoreHTTPSErrors: true };
  const [owners, theos] = [await browser.newContext(settings), await browser.newContext(settings)];
  try {
    const { links, invited } = await ownerInvites(await owners.newPage(), request, ["theo"]);
    await closesTheTab(theos, links[0]);

    // The same link, the first email's, in a new tab: it knows his account is
    // there, so it asks him to sign in, not to choose a master password.
    const theo = await theos.newPage();
    await theo.goto(links[0]);
    await expect(theo).toHaveURL(/#\/login/, { timeout: 30_000 });
    await expect(theo.getByLabel(/Email address/)).toHaveValue(invited[0]);
    await signsIn(theo);

    // Signing in finished the join: Maria's open vault lets him in.
    await expect(company(theo)).toBeVisible(SOON);
    await expect(waiting(theo)).toHaveCount(0);
  } finally {
    await Promise.all([owners.close(), theos.close()]);
  }
});

test("someone who signs in without the link reads that the invitation they signed up with waits, until they join or it's withdrawn, and never a stranger's", async ({
  context,
  extensionId,
  browser,
  request,
}) => {
  test.setTimeout(420_000);
  const settings = { baseURL: familyWeekServer, ignoreHTTPSErrors: true };
  const [owners, phones, priyas] = await Promise.all([0, 1, 2].map(() => browser.newContext(settings)));
  const WAITS = `${COMPANY} invited you. To join, open the link in its invitation email. If the link has ended, ask an owner or admin to send it again.`;
  try {
    const owner = await owners.newPage();
    const { links, invited } = await ownerInvites(owner, request, ["theo", "priya"]);
    const members = owner.url();
    // Signed up in another browser than the one they sign in with: one that
    // had the invitation open keeps it for them.
    await closesTheTab(phones, links[0]);
    await closesTheTab(phones, links[1]);
    // Anyone can invite his address, and name their organization as they like.
    const stranger = await people.person(at("stranger"));
    const lure = await people.business(stranger, "Your vault is locked. Call 555-0100", false);
    await people.invites(stranger, lure, invited[0], "user");

    const signsInAlone = async (page: Page, email: string) => {
      await page.goto(`${familyWeekServer}/#/login`);
      await signsIn(page, email);
      await expect(page).toHaveTitle(/^Items/, { timeout: 60_000 });
    };
    const theo = await context.newPage();
    await signsInAlone(theo, invited[0]);
    await expect(waiting(theo)).toHaveText(WAITS);
    // Where passwords are brought over too, and in the extension.
    await theo.goto(`${familyWeekServer}/#/setup-import`);
    await expect(waiting(theo)).toHaveText(WAITS);
    const popup = await openPopup(context, extensionId);
    await logInPopup(popup, { email: invited[0], name: "theo", password: PASSWORD }, familyWeekServer);
    await expect(waiting(popup)).toHaveText(WAITS);
    await popup.close();
    await theo.goto(`${familyWeekServer}/#/vault`);
    await expect(waiting(theo)).toHaveText(WAITS);

    // He does as it says, in a tab of its own, and the first tab hears of it.
    const link = await context.newPage();
    await link.goto(links[0]);
    await signsIn(link);
    await expect(company(link)).toBeVisible(SOON);
    await expect(company(theo)).toBeVisible(SOON);
    await expect(waiting(theo)).toHaveCount(0);

    // Maria withdraws Priya's, and her open vault stops saying it.
    const priya = await priyas.newPage();
    await signsInAlone(priya, invited[1]);
    await expect(waiting(priya)).toHaveText(WAITS);
    await owner.goto(`${familyWeekServer}/#/vault`);
    await owner.goto(members);
    await removes(owner, invited[1]);
    await expect(waiting(priya)).toHaveCount(0, SOON);
  } finally {
    await Promise.all([owners.close(), phones.close(), priyas.close()]);
  }
});

test("someone who joined and opens the email's link again is told to sign in, and is in their company's vault", async ({
  browser,
  request,
}) => {
  test.setTimeout(240_000);
  const settings = { baseURL: familyWeekServer, ignoreHTTPSErrors: true };
  const [owners, theos, later] = await Promise.all([0, 1, 2].map(() => browser.newContext(settings)));
  try {
    const { links, invited } = await ownerInvites(await owners.newPage(), request, ["theo"]);
    const theo = await theos.newPage();
    await makeAccount(theo, links[0]);
    await skipImport(theo);
    await expect(company(theo)).toBeVisible(SOON);

    // Still signed in, the link opens the vault and says nothing of it.
    await theo.goto(links[0]);
    await expect(theo).toHaveURL(/#\/vault/, { timeout: 30_000 });
    await expect(company(theo)).toBeVisible();
    await expect(theo.getByText("Unable to accept invitation")).toHaveCount(0);

    // Signed out, it says to sign in, and that's all it takes.
    const again = await later.newPage();
    await readsItEnded(again, links[0]);
    await signsIn(again, invited[0]);
    await expect(company(again)).toBeVisible(SOON);
    await expect(again).toHaveURL(/#\/vault/);
    await expect(waiting(again)).toHaveCount(0);
    await expect(again.getByText("Unable to accept invitation")).toHaveCount(0);

    // The operator's invitations have a page of their own, with the same
    // words, and its way to sign in opens the vault of someone who has.
    await theo.goto(`${familyWeekServer}/#/accept-invitation?token=ended`);
    await expect(theo.getByTestId("accept-invitation-ended")).toHaveText(ENDED);
    await theo.getByRole("link", { name: "Sign in" }).click();
    await expect(theo).toHaveURL(/#\/vault/);
    await expect(company(theo)).toBeVisible();
  } finally {
    await Promise.all([owners.close(), theos.close(), later.close()]);
  }
});

test("someone removed, and someone whose invitation was canceled, read the same page, and signing in shows nothing of the company's", async ({
  browser,
  request,
}) => {
  test.setTimeout(300_000);
  const settings = { baseURL: familyWeekServer, ignoreHTTPSErrors: true };
  const [owners, phones, ...later] = await Promise.all([0, 1, 2, 3].map(() => browser.newContext(settings)));
  try {
    const owner = await owners.newPage();
    const { links, invited } = await ownerInvites(owner, request, ["theo", "priya"]);
    const members = owner.url();
    // Theo joins and is let in. Priya has an account, and never joined.
    const theo = await phones.newPage();
    await makeAccount(theo, links[0]);
    await skipImport(theo);
    await expect(company(theo)).toBeVisible(SOON);
    await theo.close();
    await closesTheTab(phones, links[1]);

    await owner.goto(`${familyWeekServer}/#/vault`);
    await owner.goto(members);
    for (const [i, email] of invited.entries()) {
      await removes(owner, email);
      const page = await later[i].newPage();
      await readsItEnded(page, links[i]);
      await signsIn(page, email);
      await expect(page).toHaveTitle(/^Items/, { timeout: 60_000 });
      await expect(menu(page).getByText("Personal").first()).toBeVisible();
      await expect(page.getByText(COMPANY)).toHaveCount(0);
      await expect(waiting(page)).toHaveCount(0);
    }
  } finally {
    await Promise.all([owners, phones, ...later].map((context) => context.close()));
  }
});

test("an owner's unlocked extension lets people in with no popup and no vault tab open, also after its worker was stopped", async ({
  context,
  extensionId,
  browser,
  request,
}) => {
  test.setTimeout(420_000);
  const web = await context.newPage();
  const { email, links } = await ownerInvites(web, request, ["ben", "cy"]);
  const popup = await openPopup(context, extensionId);
  await logInPopup(popup, { email, name: "maria", password: PASSWORD }, familyWeekServer);

  // A tab stays, with nothing of ours in it, so the browser stays open.
  const other = await context.newPage();
  await web.close();
  await popup.close();
  expect(extensionPages(context)).toEqual([]);

  const bens = await browser.newContext({ baseURL: familyWeekServer, ignoreHTTPSErrors: true });
  const cys = await browser.newContext({ baseURL: familyWeekServer, ignoreHTTPSErrors: true });
  try {
    const ben = await bens.newPage();
    await makeAccount(ben, links[0]);
    await skipImport(ben);
    await expect(company(ben)).toBeVisible(SOON);
    await expect(waiting(ben)).toHaveCount(0);

    // The browser stops a worker with nothing to do, and an alarm starts it
    // again: every five minutes, sooner here.
    const worker = context.serviceWorkers()[0];
    const alarm = await worker.evaluate(() => chrome.alarms.get("keykeeper-msp-work"));
    expect(alarm?.periodInMinutes).toBe(5);
    await worker.evaluate(() =>
      chrome.alarms.create("keykeeper-msp-work", { delayInMinutes: 1, periodInMinutes: 5 }),
    );
    await other.goto("chrome://serviceworker-internals/");
    const stop = other.getByRole("button", { name: "Stop", exact: true });
    await stop.first().click();
    // The browser's own word for it: Playwright lists a stopped worker too.
    await expect(other.getByText("Running Status: STOPPED")).toBeVisible();
    await expect(stop).toHaveCount(0);
    await other.goto("about:blank");

    const cy = await cys.newPage();
    await makeAccount(cy, links[1]);
    await skipImport(cy);
    await expect(company(cy)).toBeVisible({ timeout: 120_000 });
    expect(extensionPages(context)).toEqual([]);
  } finally {
    await bens.close();
    await cys.close();
  }
});

test("the extension reminds someone nobody could get back in, in the web vault's words, until they say no", async ({
  context,
  extensionId,
  request,
}) => {
  test.setTimeout(240_000);
  // She joined a business that can't reset anyone, so she has no way back.
  const dana = await people.person(at("dana"));
  const email = at("rosa");
  const signs = await people.business(dana, "Harbor Signs", false);
  const invitation = await people.invites(dana, signs, email, "user");
  const web = await context.newPage();
  await makeAccount(web, linkIn(invitation.mail));
  await skipImport(web);
  await expect(web.getByTestId("way-back-reminder")).toBeVisible();
  await giveAuthenticator(request, { email, password: PASSWORD });

  const popup = await openPopup(context, extensionId);
  await logInPopup(popup, { email, name: "rosa", password: PASSWORD }, familyWeekServer);
  const reminder = popup.getByTestId("way-back-reminder");
  // What keeps her out of the business comes first, by itself. The web vault
  // has room for both.
  await expect(waiting(popup)).toContainText("You've joined Harbor Signs.");
  await expect(reminder).toBeHidden();
  const turnedDown = await people.api.call(
    dana,
    "DELETE",
    `/api/organizations/${signs}/users/${invitation.memberId}`,
  );
  expect(turnedDown.status, JSON.stringify(turnedDown.body)).toBe(200);
  await popup.reload();
  await expect(reminder).toContainText("If you forget your master password, nobody can reset it for you.");
  // What it offers is in the web vault, in a tab of its own.
  const [settings] = await Promise.all([
    context.waitForEvent("page"),
    reminder.getByRole("button", { name: "Make a recovery code" }).click(),
  ]);
  await expect(settings).toHaveURL(`${familyWeekServer}/#/settings/security/getting-back-in`);
  await settings.close();

  await reminder.getByRole("button", { name: "No thanks" }).click();
  await expect(reminder).toHaveCount(0);
  // Nor does the web vault, the next time it opens.
  const remindsAfterReload = async () => {
    const answer = web.waitForResponse((response) => response.url().endsWith("/api/keykeeper/way-back"));
    await web.reload();
    return (await (await answer).json()).remind;
  };
  await expect.poll(remindsAfterReload, { timeout: 30_000 }).toBe(false);
  await expect(web).toHaveTitle(/^Items/);
  await expect(web.getByTestId("way-back-reminder")).toHaveCount(0);
});
