// A family's first week: changing a login with no connection (DESIGN.md,
// "Errors in plain words": no answer from the server reads "Couldn't reach
// the server. Check your internet connection, then try again."). Found in a
// walk through the Rivera family's first week on the builds of December 21,
// 2026: with the server down, saving a change in the web vault and in the
// extension said "An error has occurred. Failed to fetch".
import { expect, type Page, test } from "@playwright/test";

import { addLogin } from "./support/autofill";
import {
  createAccount,
  test as extensionTest,
  logInPopup,
  openPopup,
  serverUrl,
  userFor,
} from "./support/extension";
import { saveLogin } from "./support/plans";
import { signUp, webUserFor } from "./support/web";

const OFFLINE = "Couldn't reach the server. Check your internet connection, then try again.";

test("saving a change to a login in the web vault while the server can't be reached says so in plain words", async ({
  page,
}, testInfo) => {
  test.setTimeout(120_000);
  await signUp(page, webUserFor("family-week-offline", testInfo.repeatEachIndex));
  await saveLogin(page, "Library");

  // The connection drops: nothing reaches the server.
  await page.route("**/api/**", (route) => route.abort("internetdisconnected"));
  await page.getByText("Library", { exact: true }).first().click();
  const view = page.getByRole("dialog", { name: "View Login" });
  await view.getByRole("button", { name: "Edit" }).click();
  const edit = page.getByRole("dialog", { name: /Edit login/i });
  await edit.getByRole("textbox", { name: "Password", exact: true }).fill("a new password while offline");
  await edit.getByRole("button", { name: "Save" }).click();

  await expect(page.getByText(OFFLINE)).toBeVisible();
  await expect(page.getByText("Failed to fetch")).toHaveCount(0);
  // The change is still there to save again.
  await expect(edit.getByRole("textbox", { name: "Password", exact: true })).toHaveValue("a new password while offline");
});

/** The popup's All items row for an item. */
const row = (popup: Page, name: string) => popup.locator("#allItems bit-item").filter({ hasText: name });

extensionTest(
  "saving a change to a login in the extension while the server can't be reached says so in plain words",
  async ({ context, extensionId }, testInfo) => {
    extensionTest.setTimeout(150_000);
    const user = userFor("family-week-offline-ext", testInfo.repeatEachIndex);
    const web = await createAccount(context, user);
    await web.goto(`${serverUrl}/#/vault`);
    await addLogin(web, {
      name: "Library",
      username: "sofia@rivera-home.test",
      password: "first-password-1",
      uri: "https://library.example.test",
    });
    await web.close();

    const popup = await openPopup(context, extensionId);
    await logInPopup(popup, user);
    await row(popup, "Library").getByText("Library", { exact: true }).click();
    await expect(popup.getByRole("heading", { level: 1, name: "Library" })).toBeVisible();
    await popup.getByTestId("keykeeper-edit").click();
    const password = popup.getByRole("textbox", { name: "Password", exact: true });
    await password.fill("a new password while offline");

    // The connection drops: nothing reaches the server.
    await context.route("**/api/**", (route) => route.abort("internetdisconnected"));
    await popup.getByRole("button", { name: "Save" }).click();

    // Toasts in the popup have no ARIA role: found by their text.
    await expect(popup.getByText(OFFLINE, { exact: true })).toBeVisible();
    await expect(popup.getByText("Failed to fetch")).toHaveCount(0);
    await expect(password).toHaveValue("a new password while offline");
  },
);
