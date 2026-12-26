// What a new account sees when it opens the extension: its items, in the small
// popup, and in a window of its own, which single sign-on opens
// (extension-sso.spec.ts) and so does the pop-out button. The notices over the
// popup's list don't scroll away with it and take the room it has, so one of
// them shows each time the popup opens (DESIGN.md, "Nobody signs up without a
// way back in, or being told", "In the extension, one notice at a time").
import { randomBytes } from "node:crypto";

import type { APIRequestContext, Page } from "@playwright/test";

import { plansUiServerPort } from "../paths.mjs";

import { expect, logInPopup, openPopup, test } from "./support/extension";
import { DAY, fromNow, inWords, Operator } from "./support/plans";
import { newDevice, RecoveryServer, stage } from "./support/recovery-server";
import { type RealAccount, realAccount, realMember, realOrganization, realPersonalLogin } from "./support/vault-crypto";

/** Someone with no way back in and no two-step login, so every notice is for her. */
async function newAccount(request: APIRequestContext) {
  const ana = await realAccount(request, "ext-items");
  await itemsOfHerOwn(request, ana);
  return { email: ana.email, name: "ana", password: ana.password };
}

/** Short enough that the row never cuts it off sideways, with its buttons there too. */
const USERNAME = "ana@harbor.test";

async function itemsOfHerOwn(request: APIRequestContext, account: Pick<RealAccount, "token" | "userId" | "userKey">) {
  for (const name of ["Payroll portal", "Supplier orders"]) {
    await realPersonalLogin(request, account, {
      name,
      username: USERNAME,
      password: "correct horse battery staple 42",
      uri: `https://${name.split(" ")[0].toLowerCase()}.example.test`,
    });
  }
}

/** All of the first item is on screen, its name and the line under it, with nothing scrolled. */
async function firstItemShows(popup: Page) {
  const first = popup.locator("#allItems bit-item").first();
  await expect(first).toBeInViewport({ ratio: 1 });
  await expect(first.getByText("Payroll portal", { exact: true })).toBeInViewport({ ratio: 1 });
  await expect(first.getByText(USERNAME, { exact: true })).toBeInViewport({ ratio: 1 });
  const list = popup.getByTestId("popup-layout-scroll-region");
  expect(await list.evaluate((region) => region.scrollTop)).toBe(0);
}

/** What can stand over the list, in the order they take their turns. */
const notices = (popup: Page) => ({
  recovery: popup.getByTestId("keykeeper-recovery-banner"),
  plan: popup.getByTestId("keykeeper-plan-banner"),
  message: popup.locator("vault-organization-user-notifications bit-banner"),
  nudge: popup.getByTestId("two-step-nudge"),
  autofillNote: popup.getByTestId("browser-autofill-note"),
  autofillOffer: popup.getByTestId("browser-autofill-offer"),
  reminder: popup.getByTestId("way-back-reminder"),
  welcome: popup.getByRole("complementary", { name: "Welcome!" }),
});
type Notice = keyof ReturnType<typeof notices>;

/** This notice and no other, or none at all, with all of the first item on screen. */
async function onlyNotice(popup: Page, notice: Notice | null) {
  const all = notices(popup);
  if (notice != null) {
    await expect(all[notice]).toBeVisible();
  }
  await firstItemShows(popup);
  for (const [name, other] of Object.entries(all)) {
    if (name !== notice) {
      await expect(other, `${name} beside ${notice ?? "nothing"}`).toBeHidden();
    }
  }
}

/**
 * Each notice by itself, the same one again until it's answered, and nothing in its place then,
 * also after a look at another page of the popup, until it opens again.
 */
async function oneAtEachOpening(popup: Page, turns: [Notice, string][]) {
  for (const [notice, answer] of turns) {
    await onlyNotice(popup, notice);
    await popup.reload();
    await onlyNotice(popup, notice);
    await notices(popup)[notice].getByRole("button", { name: answer }).click();
    await expect(notices(popup)[notice]).toBeHidden();
    await onlyNotice(popup, null);
    await popup.getByRole("link", { name: "Settings" }).click();
    await expect(popup.getByText("Account security", { exact: true })).toBeVisible();
    // Every notice asks again there, the reminder's answer the last to be waited for.
    const answers = Promise.all(
      ["/two-step-nudge", "/way-back"].map((asks) =>
        popup.waitForResponse((response) => response.url().endsWith(`/api/keykeeper${asks}`)),
      ),
    );
    await popup.getByRole("link", { name: "Items" }).click();
    await answers;
    await onlyNotice(popup, null);
    await popup.reload();
  }
  await onlyNotice(popup, null);
}

/** The narrowest the popup can be set to, and as tall as a browser makes one. */
const SMALL = { width: 380, height: 600 };

test("a new account's first item shows in the popup with no scrolling, with one notice over it each time it opens", async ({
  context,
  extensionId,
  request,
}) => {
  test.setTimeout(180_000);
  const ana = await newAccount(request);
  const popup = await openPopup(context, extensionId);
  await popup.setViewportSize(SMALL);
  await logInPopup(popup, ana);
  await oneAtEachOpening(popup, [
    ["nudge", "Not now"],
    ["reminder", "No thanks"],
    ["welcome", "Close"],
  ]);
});

for (const who of ["member", "owner"] as const) {
  for (const mode of ["off", "offAndImport"] as const) {
    test(`a business's new ${who} sees the first item too, where it turned the browsers' autofill off${mode === "off" ? "" : ", with the offer"}`, async ({
      context,
      extensionId,
      request,
    }) => {
      test.setTimeout(180_000);
      const owner = await realAccount(request, "ext-items-owner");
      const org = await realOrganization(request, owner, "Harbor Print Co");
      let mia = owner;
      if (who === "member") {
        mia = await realAccount(request, "ext-items-mia");
        await realMember(request, owner, org, mia, []);
      }
      await itemsOfHerOwn(request, mia);
      const put = await request.put(`/api/keykeeper/organizations/${org.id}/browser-autofill`, {
        headers: { authorization: `Bearer ${owner.token}` },
        data: { mode },
      });
      expect(put.status(), await put.text()).toBe(200);

      const popup = await openPopup(context, extensionId);
      await popup.setViewportSize(SMALL);
      await logInPopup(popup, { email: mia.email, name: mia.email.split("@")[0], password: mia.password });
      await oneAtEachOpening(popup, [
        ["nudge", "Not now"],
        ["autofillNote", "Got it"],
        ...(mode === "offAndImport" ? ([["autofillOffer", "Done"]] as [Notice, string][]) : []),
        ["reminder", "No thanks"],
        ["welcome", "Close"],
      ]);
    });
  }
}

test("what has happened comes before the other notices, one at a time: a recovery request, a trial ending, and the organization's own message", async ({
  context,
  extensionId,
}) => {
  test.setTimeout(240_000);
  // A server of its own that enforces plans, with the operator's page on. It
  // sends no email, so a recovery code's request waits from the start.
  const adminToken = randomBytes(32).toString("base64url");
  const server = new RecoveryServer(plansUiServerPort);
  try {
    await server.start({ KK_MAIL: "0", KK_PLANS_ENFORCED: "1", KK_ADMIN_TOKEN: adminToken });
    const ana = await server.person("ext-events");
    await itemsOfHerOwn(server.http, ana);

    // Someone tried to get into her account, and she canceled it elsewhere.
    const asked = stage(await server.codeGrant(newDevice(), ana.email, ana.code.proof), "waiting");
    const canceled = await server.api.call(ana, "POST", `/api/keykeeper/recovery/requests/${asked.id}/cancel`);
    expect(canceled.status, JSON.stringify(canceled.body)).toBe(200);
    // Her business's trial ends in five days, and it has a message for its people.
    const org = await realOrganization(server.http, ana as unknown as RealAccount, "Harbor Print Co");
    expect((await server.http.post("/admin", { form: { token: adminToken } })).status()).toBe(200);
    const freeUntil = fromNow(5 * DAY);
    await new Operator(server.http).setPlan("organizations", org.id, {
      plan: "business",
      freeUntil,
      freeWhy: "trial",
      standing: "none",
      renews: false,
    });
    const message = await server.api.call(ana, "PUT", `/api/organizations/${org.id}/policies/20`, {
      policy: { enabled: true, data: { header: "Closed on Friday", description: "The shop opens again on Monday." } },
    });
    expect(message.status, JSON.stringify(message.body)).toBe(200);

    const popup = await openPopup(context, extensionId);
    await popup.setViewportSize(SMALL);
    await logInPopup(
      popup,
      { email: ana.email, name: "ext-events", password: "correct horse ext-events" },
      `https://127.0.0.1:${plansUiServerPort}`,
    );

    // Each shows as soon as the one before is closed.
    const all = notices(popup);
    await onlyNotice(popup, "recovery");
    await expect(all.recovery).toContainText("A request to get into your account from");
    await all.recovery.getByRole("button", { name: "Close" }).click();
    await onlyNotice(popup, "plan");
    await expect(all.plan).toContainText(`The trial for Harbor Print Co ends on ${inWords(freeUntil)}.`);
    await all.plan.getByRole("button", { name: "Close" }).click();
    await onlyNotice(popup, "message");
    await expect(all.message).toContainText("The shop opens again on Monday.");
    await all.message.getByRole("button", { name: "Close" }).click();

    // What isn't about something that happened waits until the popup opens again.
    await expect(all.message).toBeHidden();
    await onlyNotice(popup, null);
    await popup.reload();
    await onlyNotice(popup, "nudge");
  } finally {
    await server.end();
  }
});

test("a recovery's notice still waiting for its turn when the popup closes shows the next time, and the web vault shows both", async ({
  context,
  extensionId,
}) => {
  test.setTimeout(240_000);
  const server = new RecoveryServer(plansUiServerPort);
  const url = `https://127.0.0.1:${plansUiServerPort}`;
  try {
    // It sends no email, so a recovery code's request waits from the start.
    await server.start({ KK_MAIL: "0" });
    const ana = await server.person("ext-recovered");
    await itemsOfHerOwn(server.http, ana);

    // Someone got in with her recovery code. They tried the new one later, and that was canceled.
    const device = newDevice();
    const first = stage(await server.codeGrant(device, ana.email, ana.code.proof), "waiting");
    await server.age(first.id, 73);
    const released = await server.codeGrant(device, ana.email, ana.code.proof, {
      keykeeperRecoveryId: first.id,
      keykeeperRecoveryToken: first.token,
    });
    expect(released.status, JSON.stringify(released.body)).toBe(200);
    const { KeykeeperRecoverySession: session, KeykeeperRecovery: recovery } = released.body;
    const done = await server.finish(ana, first.id, session, recovery.challenge);
    expect(done.answer.status, JSON.stringify(done.answer.body)).toBe(200);
    const second = stage(await server.codeGrant(newDevice(), ana.email, done.code.proof), "waiting");
    const her = { token: await server.api.logIn(ana.email, done.password) };
    const canceled = await server.api.call(her, "POST", `/api/keykeeper/recovery/requests/${second.id}/cancel`);
    expect(canceled.status, JSON.stringify(canceled.body)).toBe(200);

    /** Which of the two this extension has put down as seen. */
    const seenHere = async (popup: Page) => {
      const kept = await popup.evaluate(async () => {
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        const all = await (globalThis as any).chrome.storage.local.get(null);
        return JSON.stringify(Object.entries(all).filter(([key]) => key.endsWith("_recoveryNoticesState")));
      });
      return [first.id, second.id].filter((id) => kept.includes(id));
    };
    const recovered = "Your account was recovered on Web vault in Firefox";
    const tried = "A request to get into your account from Web vault in Firefox was canceled";

    // One at a time. Only the one on screen is seen when she clicks away.
    let popup = await openPopup(context, extensionId);
    await popup.setViewportSize(SMALL);
    await logInPopup(popup, { email: ana.email, name: "ext-recovered", password: done.typed }, url);
    await onlyNotice(popup, "recovery");
    await expect(notices(popup).recovery).toHaveCount(1);
    await expect(notices(popup).recovery).toContainText(recovered);
    await expect(notices(popup).recovery.getByRole("button", { name: "This wasn't me" })).toBeVisible();
    await expect.poll(() => seenHere(popup)).toEqual([first.id]);
    await popup.close();

    // The web vault keeps a record of its own: it shows both, and takes neither from the extension.
    const web = await context.newPage();
    await web.goto(`${url}/#/login`);
    await web.getByLabel(/Email address/).fill(ana.email);
    await web.getByRole("button", { name: "Continue" }).click();
    await web.getByRole("textbox", { name: /Master password/ }).fill(done.typed);
    await web.getByRole("button", { name: "Sign in", exact: true }).click();
    const there = web.getByTestId("keykeeper-recovery-banner");
    await expect(there).toHaveCount(2, { timeout: 60_000 });
    await expect(there.filter({ hasText: recovered }).getByRole("button", { name: "This wasn't me" })).toBeVisible();
    await expect(there.filter({ hasText: tried })).toBeVisible();

    popup = await openPopup(context, extensionId);
    await popup.setViewportSize(SMALL);
    await onlyNotice(popup, "recovery");
    await expect(notices(popup).recovery).toHaveCount(1);
    await expect(notices(popup).recovery).toContainText(tried);
    await expect.poll(() => seenHere(popup)).toEqual([first.id, second.id]);
    await popup.close();

    // Both have been on screen, so neither comes back.
    popup = await openPopup(context, extensionId);
    await popup.setViewportSize(SMALL);
    await onlyNotice(popup, "nudge");
  } finally {
    await server.end();
  }
});

test("the items show to someone who signs in in a window of its own", async ({ context, extensionId, request }) => {
  test.setTimeout(120_000);
  const ana = await newAccount(request);
  const popup = await openPopup(context, extensionId);
  await popup.getByRole("button", { name: "Pop out to a new window" }).click();
  // By its address: a fresh install opens a page of its own about now.
  const itsWindow = () => context.pages().find((page) => page.url().includes("uilocation=popout"));
  await expect.poll(itsWindow).toBeDefined();
  const popout = itsWindow()!;

  // The first time the vault opens after a sign-in, with no page to fill and
  // so no list of logins for one. Opened or unlocked again, it showed them.
  await logInPopup(popout, ana);
  await expect(popout).toHaveURL(/uilocation=popout.*#\/tabs\/vault/);
  const items = popout.locator("#allItems bit-item");
  await expect(items).toHaveCount(2);
  await expect(items.filter({ hasText: "Payroll portal" })).toBeInViewport();
});
