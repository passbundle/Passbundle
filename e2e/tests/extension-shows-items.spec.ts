// What a new account sees when it opens the extension: its items, in the small
// popup, and in a window of its own, which single sign-on opens
// (extension-sso.spec.ts) and so does the pop-out button. The notices over the
// popup's list don't scroll away with it and take the room it has, so one of
// them shows at a time (DESIGN.md, "Nobody signs up without a way back in, or
// being told", "The reminder").
import type { APIRequestContext, Page } from "@playwright/test";

import { expect, logInPopup, openPopup, test } from "./support/extension";
import { realAccount, realPersonalLogin } from "./support/vault-crypto";

/** Someone with no way back in and no two-step login, so every notice is for her. */
async function newAccount(request: APIRequestContext) {
  const ana = await realAccount(request, "ext-items");
  for (const name of ["Payroll portal", "Supplier orders"]) {
    await realPersonalLogin(request, ana, {
      name,
      username: ana.email,
      password: "correct horse battery staple 42",
      uri: `https://${name.split(" ")[0].toLowerCase()}.example.test`,
    });
  }
  return { email: ana.email, name: "ana", password: ana.password };
}

/** All of the first item is on screen, its name and the line under it, with nothing scrolled. */
async function firstItemShows(popup: Page, username: string) {
  const first = popup.locator("#allItems bit-item").first();
  await expect(first).toBeInViewport({ ratio: 1 });
  await expect(first.getByText("Payroll portal", { exact: true })).toBeInViewport({ ratio: 1 });
  await expect(first.getByText(username, { exact: true })).toBeInViewport({ ratio: 1 });
  const list = popup.getByTestId("popup-layout-scroll-region");
  expect(await list.evaluate((region) => region.scrollTop)).toBe(0);
}

test("a new account's first item shows in the popup with no scrolling, with one notice over it at a time", async ({
  context,
  extensionId,
  request,
}) => {
  test.setTimeout(120_000);
  const ana = await newAccount(request);
  const popup = await openPopup(context, extensionId);
  // The narrowest the popup can be set to, and as tall as a browser makes one.
  await popup.setViewportSize({ width: 380, height: 600 });
  await logInPopup(popup, ana);
  const nudge = popup.getByTestId("two-step-nudge");
  const reminder = popup.getByTestId("way-back-reminder");
  const welcome = popup.getByRole("complementary", { name: "Welcome!" });

  await expect(nudge).toBeVisible();
  await firstItemShows(popup, ana.email);
  await expect(reminder).toBeHidden();
  await expect(welcome).toHaveCount(0);

  await nudge.getByRole("button", { name: "Not now" }).click();
  await expect(reminder).toBeVisible();
  await firstItemShows(popup, ana.email);
  await expect(nudge).toHaveCount(0);
  await expect(welcome).toHaveCount(0);

  await reminder.getByRole("button", { name: "No thanks" }).click();
  await expect(welcome).toBeVisible();
  await firstItemShows(popup, ana.email);
  await expect(reminder).toHaveCount(0);

  await welcome.getByRole("button", { name: "Close" }).click();
  await expect(welcome).toHaveCount(0);
  await firstItemShows(popup, ana.email);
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
