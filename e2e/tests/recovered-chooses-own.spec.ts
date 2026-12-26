// Someone whose organization recovered their account chooses their own master
// password before anything else (DESIGN.md, "Someone recovered chooses their
// own"), with real keys: the owner's Recover account says what happens next;
// the member signs in with the one they were given and can't get past the page
// that asks, by going to their vault, reloading, unlocking, another tab, the
// back button, or the extension; and with their own, their items are there.
// Runs on the server that sends email, which only offers account recovery
// with email. The server's part is in tests/mail/recovered-chooses-own.spec.ts.
import { type APIRequestContext, type Page, request as requests } from "@playwright/test";

import { mailServerPort } from "../paths.mjs";

import { Api } from "./api/support";
import { inviteParams, waitForMessage } from "./mail/mailbox";
import { expect, openPopup, submitPopupLogin, test } from "./support/extension";
import {
  chooseOwnPassword,
  expectChoosesOwn,
  fillOwnPassword,
  notInAnyLeak,
  signInWithPassword,
} from "./support/recovered";
import { answerTwoStep, giveAuthenticator } from "./support/two-step";
import {
  encrypt,
  masterKeys,
  realAccount,
  realOrganization,
  realPersonalLogin,
  wrapForRecovery,
  wrapOrganizationKey,
} from "./support/vault-crypto";

const mailServer = `https://127.0.0.1:${mailServerPort}`;
const GIVEN = "a passphrase Olivia made up 2026";
const OWN = "only Mia knows this passphrase 2026";
const ITEM = "Mia's own bank";
const SIGNED_OUT =
  "You've been signed out. If your master password doesn't work, ask the person who manages your company's PassBundle.";

/**
 * Olivia, whose company uses account recovery, and Mia, who joined it by
 * email, enrolled with her real user key, and has a login of her own.
 */
async function company(request: APIRequestContext, name: string) {
  const api = new Api(request);
  const owner = await realAccount(request, `${name}-olivia`);
  const orgName = `Chooses ${name} ${Date.now()}`;
  const org = await realOrganization(request, owner, orgName);
  const policy = await api.call(owner, "PUT", `/api/organizations/${org.id}/policies/8`, {
    policy: { enabled: true, data: { autoEnrollEnabled: true } },
  });
  expect(policy.status, JSON.stringify(policy.body)).toBe(200);
  const mia = await realAccount(request, `${name}-mia`);
  await realPersonalLogin(request, mia, {
    name: ITEM,
    username: "mia",
    password: "bank-secret",
    uri: "https://bank.example.test",
  });
  const invited = await api.call(owner, "POST", `/api/organizations/${org.id}/users/invite`, {
    emails: [mia.email],
    type: 2,
    collections: [],
    groups: [],
    permissions: {},
  });
  expect(invited.status, JSON.stringify(invited.body)).toBe(200);
  const link = inviteParams(await waitForMessage(mia.email, new RegExp(`Join ${orgName}`)));
  const place = `/api/organizations/${org.id}/users/${link.get("organizationUserId")}`;
  const accepted = await api.call(mia, "POST", `${place}/accept`, {
    token: link.get("token"),
    resetPasswordKey: wrapForRecovery(org, mia.userId, mia.userKey),
  });
  expect(accepted.status, JSON.stringify(accepted.body)).toBe(200);
  const confirmed = await api.call(owner, "POST", `${place}/confirm`, { key: wrapOrganizationKey(mia, org.id, org.key) });
  expect(confirmed.status, JSON.stringify(confirmed.body)).toBe(200);
  return { api, owner, org, orgName, mia, place };
}

/**
 * Holds what a browser asks the server as the person signed in, so it can't
 * learn that its session ended, until the function this returns is called.
 */
async function holdRequests(page: Page) {
  let letGo = () => {};
  const held = new Promise<void>((resolve) => (letGo = resolve));
  await page.context().route(`${mailServer}/api/**`, async (route) => {
    if (route.request().headers().authorization != null) {
      await held;
    }
    // One from before a reload has no page left to answer.
    await route.continue().catch(() => {});
  });
  return letGo;
}

/** Does something that signs the web vault out, which loads the page again. */
async function signsOut(page: Page, doing: () => Promise<void>) {
  const loadedAgain = page.waitForEvent("load", { timeout: 60_000 });
  await doing();
  await loadedAgain;
  await expect(page).toHaveURL(/#\/login/, { timeout: 30_000 });
}

test("a member whose company recovered their account can't reach their vault, in the web vault or the extension, until they've chosen their own master password", async ({
  browser,
  context,
  extensionId,
}) => {
  test.setTimeout(300_000);
  const request = await requests.newContext({ baseURL: mailServer, ignoreHTTPSErrors: true });
  const { owner, org, orgName, mia } = await company(request, "own-web");
  await giveAuthenticator(request, owner);

  // Mia's own web vault is open somewhere.
  const openContext = await browser.newContext({ baseURL: mailServer, ignoreHTTPSErrors: true });
  const open = await openContext.newPage();
  await signInWithPassword(open, mia);
  await expect(open.getByText(ITEM, { exact: true }).first()).toBeVisible({ timeout: 30_000 });

  // Olivia recovers Mia's account. The dialog says to pass the password on,
  // and that Mia chooses her own.
  const ownerContext = await browser.newContext({ baseURL: mailServer, ignoreHTTPSErrors: true });
  await notInAnyLeak(ownerContext);
  const admin = await ownerContext.newPage();
  await signInWithPassword(admin, owner);
  await answerTwoStep(admin, owner.email);
  await expect(admin.getByRole("heading", { name: "All items" }).first()).toBeVisible({ timeout: 30_000 });
  await admin.goto(`/#/organizations/${org.id}/members`);
  await admin.getByRole("row").filter({ hasText: mia.email }).getByRole("button", { name: "Options" }).click();
  await admin.getByRole("menuitem", { name: "Recover account" }).click();
  const dialog = admin.getByRole("dialog", { name: /Recover account/ });
  await expect(dialog.getByTestId("recover-account-next")).toHaveText(
    "Give them this master password yourself, in person or on the phone. It's only for getting back in: when they sign in with it, they choose their own, and until then their vault stays closed.",
  );
  await dialog.getByLabel(/^New master password/).fill(GIVEN);
  await dialog.getByLabel(/^Confirm new master password/).fill(GIVEN);
  await dialog.getByRole("button", { name: "Save" }).click();
  // What to tell her stays on screen in a window of its own until it's closed
  // ("Recover account, and what comes next").
  const done = admin.getByRole("dialog").filter({ hasText: "Now give them the new master password." });
  await expect(
    done.getByText("Account recovered. Now give them the new master password. They'll choose their own when they sign in."),
  ).toBeVisible();
  await done.getByRole("button", { name: "Ok" }).click();
  await expect(dialog).toBeHidden();
  await ownerContext.close();
  await waitForMessage(mia.email, new RegExp(`^${orgName} recovered your`));

  // That signs the open one out, and its sign-in page says whom to ask when
  // her old one doesn't work (DESIGN.md, "Signed out by the server").
  await expect(open).toHaveURL(/#\/login/, { timeout: 40_000 });
  await expect(open.getByTestId("keykeeper-signed-out")).toHaveText(SIGNED_OUT);
  await openContext.close();

  // Mia signs in with it, and is asked for her own. Nothing of her vault
  // reaches the browser, and no request the page makes by itself shows an error.
  const given = { email: mia.email, password: GIVEN };
  const miaContext = await browser.newContext({ baseURL: mailServer, ignoreHTTPSErrors: true });
  await notInAnyLeak(miaContext);
  const synced: number[] = [];
  miaContext.on("response", (r) => {
    if (r.request().method() === "GET" && /\/api\/sync/.test(r.url()) && r.ok()) {
      void r
        .json()
        .then((body) => synced.push(body.ciphers.length))
        .catch(() => {});
    }
  });
  const page = await miaContext.newPage();
  await signInWithPassword(page, given);
  await expectChoosesOwn(page);
  await expect(page.locator("bit-toast")).toHaveCount(0);

  // Not by going there, and not with the back button.
  for (const elsewhere of ["/#/vault", "/#/settings/security", `/#/organizations/${org.id}/vault`]) {
    await page.goto(elsewhere);
    await expectChoosesOwn(page);
  }
  await page.goBack();
  await expectChoosesOwn(page);

  // A reload starts the web vault again: wherever it opens (the lock screen,
  // or still unlocked), it ends on the same page.
  const unlockIfAsked = async (at: typeof page) => {
    const unlock = at.getByRole("button", { name: "Unlock", exact: true });
    const asks = at.getByRole("heading", { name: "Choose your own master password" });
    await expect(unlock.or(asks).first()).toBeVisible({ timeout: 30_000 });
    if (await unlock.isVisible()) {
      await at.getByRole("textbox", { name: /Master password/ }).fill(GIVEN);
      await unlock.click();
    }
    await expectChoosesOwn(at);
  };
  await page.goto("/#/vault");
  await page.reload();
  await unlockIfAsked(page);

  // Another browser is another sign-in, and asks too. So does a third.
  const anotherBrowser = async () => {
    const itsContext = await browser.newContext({ baseURL: mailServer, ignoreHTTPSErrors: true });
    await notInAnyLeak(itsContext);
    const itsPage = await itsContext.newPage();
    await signInWithPassword(itsPage, given);
    await expectChoosesOwn(itsPage);
    return itsPage;
  };
  const second = await anotherBrowser();
  const third = await anotherBrowser();

  // So does the extension, and opening it again.
  await notInAnyLeak(context);
  const popup = await openPopup(context, extensionId);
  await submitPopupLogin(popup, given, mailServer);
  await expectChoosesOwn(popup);
  await popup.close();
  const reopened = await openPopup(context, extensionId);
  await expectChoosesOwn(reopened);
  await expect(reopened.getByText(ITEM)).toHaveCount(0);
  await reopened.close();

  // The same one again isn't her own.
  await fillOwnPassword(page, GIVEN, GIVEN);
  await expect(
    page.getByText("Your new password cannot be the same as your current password.").first(),
  ).toBeVisible();
  // Nor does a wrong one get her further.
  await fillOwnPassword(page, "not the one she was given", OWN);
  await expect(page.getByText(/Invalid master password|Current master password is/i).first()).toBeVisible();
  await expectChoosesOwn(page);
  expect(synced.length).toBeGreaterThan(0);
  expect(synced.every((items) => items === 0), `items in each sync: ${synced}`).toBe(true);

  // The change ends the other browsers' sessions. A browser learns that from
  // the first request it makes afterwards, and an unlocked one makes some every
  // 10 seconds. So the test holds both browsers' requests until each is to learn.
  const secondLearns = await holdRequests(second);
  const thirdLearns = await holdRequests(third);

  // Her own: she's signed out, signs in with it, and her vault is there.
  await chooseOwnPassword(page, GIVEN, OWN);
  await signInWithPassword(page, { email: mia.email, password: OWN });
  await expect(page.getByText(ITEM).first()).toBeVisible({ timeout: 30_000 });

  // The second is reloaded before it learns. Locked by the reload, it still
  // unlocks with the one she was given, finds out, and signs her out.
  await second.reload();
  await second.getByRole("textbox", { name: /Master password/ }).fill(GIVEN);
  await signsOut(second, async () => {
    await second.getByRole("button", { name: "Unlock", exact: true }).click();
    secondLearns();
  });

  // The third learns before its reload, when she tries to choose one there
  // too: it signs her out, and the reload opens on the sign-in page.
  await signsOut(third, async () => {
    await fillOwnPassword(third, GIVEN, "another one Mia thought of 2026");
    thirdLearns();
  });
  await third.reload();

  // Either way she's at the sign-in page, which says so, nothing of her vault
  // shows, and the one she was given no longer signs in.
  for (const other of [second, third]) {
    await expect(other.getByLabel(/Email address/)).toBeVisible({ timeout: 30_000 });
    await expect(other).toHaveURL(/#\/login/);
    await expect(other.getByTestId("keykeeper-signed-out")).toHaveText(SIGNED_OUT);
    await expect(other.getByText(ITEM)).toHaveCount(0);
    await signInWithPassword(other, given);
    await expect(other.getByText(/incorrect|Invalid/i).first()).toBeVisible({ timeout: 30_000 });
    await expect(other).toHaveURL(/#\/login/);
    await expect(other.getByText(ITEM)).toHaveCount(0);
  }

  await miaContext.close();
  await second.context().close();
  await third.context().close();
  await request.dispose();
});

test("they can choose it in the extension", async ({ context, extensionId }) => {
  test.setTimeout(240_000);
  const request = await requests.newContext({ baseURL: mailServer, ignoreHTTPSErrors: true });
  const { api, owner, mia, place } = await company(request, "own-ext");
  // As the owner's web vault does it: Mia's user key under the new password.
  const given = masterKeys(mia.email, GIVEN);
  const recovered = await api.call(owner, "PUT", `${place}/recover-account`, {
    newMasterPasswordHash: given.passwordHash,
    key: encrypt(given.stretched, mia.userKey),
    resetMasterPassword: true,
    resetTwoFactor: false,
  });
  expect(recovered.status, JSON.stringify(recovered.body)).toBe(200);

  await notInAnyLeak(context);
  const popup = await openPopup(context, extensionId);
  await submitPopupLogin(popup, { email: mia.email, password: GIVEN }, mailServer);
  await expectChoosesOwn(popup);
  // It signs her out, which starts the whole extension again. One loaded from
  // the command line doesn't come back from that, so the test turns it off
  // first (as biometric-unlock.spec.ts does).
  await context.serviceWorkers()[0].evaluate(() => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (self as any).bitwardenMain.processReloadService.reloadProcess = async () => {};
  });
  await fillOwnPassword(popup, GIVEN, OWN);
  // Signed out, with the server kept: her own signs in.
  await popup.getByLabel(/Email address/).fill(mia.email, { timeout: 30_000 });
  await popup.getByRole("button", { name: "Continue" }).click();
  await popup.getByRole("textbox", { name: /Master password/ }).fill(OWN);
  await popup.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(popup.getByText(ITEM).first()).toBeVisible({ timeout: 30_000 });
  await request.dispose();
});
