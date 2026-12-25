// Attached files and exports (DESIGN.md, "Attached files and exports"): an
// organization's export has no attached files, and a person's own has them in
// one format only. Export, and the dialogs that delete the organization or
// the account, say so, with how many there are.
import fs from "node:fs";

import { expect, test, type Page } from "@playwright/test";

import { exportScenario } from "./support/organization-export";
import { attachFile, saveLogin } from "./support/plans";
import { type RealAccount } from "./support/vault-crypto";
import { menu, signUp, webUserFor } from "./support/web";

const ITEMS = "**/api/ciphers/organization-details?**";

async function logIn(page: Page, account: RealAccount) {
  await page.goto("/#/login");
  await page.getByLabel(/Email address/).fill(account.email);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("textbox", { name: /Master password/ }).fill(account.password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(menu(page)).toBeVisible({ timeout: 30_000 });
}

const leftOut = (page: Page) => page.getByTestId("files-left-out");
const format = (page: Page) => page.getByRole("combobox", { name: /File format/ });

/** Attaches a file to an item in one of the organization's shared folders, or in none ("Unassigned"), in the admin console. */
async function attachIn(page: Page, orgId: string, folder: string, item: string, file: string) {
  await page.goto(`/#/organizations/${orgId}/vault`);
  // The admin console's own menu: the person's own vault, which may still be
  // on screen for a moment, lists the same items and folders.
  await expect(page.getByRole("link", { name: "Members", exact: true })).toBeVisible();
  await page.getByRole("button", { name: folder, exact: true }).first().click();
  await expect(page).toHaveURL(/collectionId=/);
  await attachFile(page, item, file);
  // Cancel in the edit window goes back to the item.
  const view = page.getByRole("dialog", { name: "View login" });
  await view.getByRole("button", { name: "Close" }).first().click();
  await expect(view).toBeHidden();
}

/** Opens the organization's Export page, and waits until its items are counted, if it asks for them. */
async function openOrganizationExport(page: Page, orgId: string, counted: boolean) {
  const answered = counted ? page.waitForResponse(/\/api\/ciphers\/organization-details\?/, { timeout: 30_000 }) : undefined;
  await page.goto(`/#/organizations/${orgId}/settings/tools/export`);
  await expect(format(page)).toBeVisible();
  await answered;
}

/** Opens "Delete organization" from the organization's settings. */
async function openDeleteOrganization(page: Page, orgId: string) {
  await page.goto(`/#/organizations/${orgId}/settings/account`);
  await page.getByRole("button", { name: "Delete organization" }).click();
  const dialog = page.getByRole("dialog", { name: "Delete organization" });
  await expect(dialog.getByRole("textbox", { name: /Master password/ })).toBeVisible();
  return dialog;
}

test("an organization's Export and its delete dialog say how many attached files an export leaves out", async ({
  browser,
  request,
}) => {
  test.setTimeout(240_000);
  const s = await exportScenario(request, "files-org");
  const ownerContext = await browser.newContext();
  const owner = await ownerContext.newPage();
  await logIn(owner, s.owner);

  // Without a file, neither says anything.
  await openOrganizationExport(owner, s.org.id, true);
  await expect(leftOut(owner)).toHaveCount(0);
  let deleting = await openDeleteOrganization(owner, s.org.id);
  await expect(deleting).toContainText("6 Logins");
  await expect(deleting.getByTestId("files-lost")).toHaveCount(0);
  await expect(deleting).not.toContainText("attached file");
  await deleting.getByRole("button", { name: "Cancel" }).click();

  // One in a shared folder a custom role can export, one in a folder it
  // can't, and one in no folder at all.
  await attachIn(owner, s.org.id, "Reports", "Quarterly report", "report.txt");
  await attachIn(owner, s.org.id, "Payroll", "Payroll portal", "payroll.txt");
  await attachIn(owner, s.org.id, "Unassigned", "Retired router", "router.txt");

  await openOrganizationExport(owner, s.org.id, true);
  for (const name of [".json", ".csv", ".json (Encrypted)"]) {
    await format(owner).selectOption({ label: name });
    await expect(leftOut(owner)).toHaveText(
      "3 attached files aren't in this export. To keep them, download each one from its item.",
    );
  }
  deleting = await openDeleteOrganization(owner, s.org.id);
  await expect(deleting.getByRole("listitem")).toHaveText(["6 Logins", "3 attached files"]);
  await expect(deleting.getByTestId("files-lost")).toHaveText(
    "An export of the organization doesn't include attached files. To keep them, download each one from its item first.",
  );
  await deleting.getByRole("button", { name: "Cancel" }).click();

  // When its items can't be read, both say it without a number, and the
  // dialog opens all the same.
  await owner.route(ITEMS, (route) => route.abort());
  await owner.goto(`/#/organizations/${s.org.id}/settings/tools/export`);
  await expect(leftOut(owner)).toHaveText(
    "Files attached to items aren't in this export. To keep any, download them from their items.",
  );
  deleting = await openDeleteOrganization(owner, s.org.id);
  await expect(deleting.getByTestId("files-lost")).toHaveText(
    "Couldn't check this organization's items for attached files. An export doesn't include them, so download any you want to keep from their items first.",
  );
  await ownerContext.close();

  // A custom role that exports some folders is told of the files in those.
  const customContext = await browser.newContext();
  const custom = await customContext.newPage();
  await logIn(custom, s.customRole);
  await openOrganizationExport(custom, s.org.id, false);
  await expect(leftOut(custom)).toHaveText(
    "1 attached file isn't in this export. To keep it, download it from its item.",
  );
  await customContext.close();
});

test("a person's own Export says which format has the attached files, and Delete account does too", async ({
  page,
}, testInfo) => {
  test.setTimeout(180_000);
  const user = webUserFor("files-own", testInfo.repeatEachIndex);
  await signUp(page, user);
  await page.goto("/#/vault");
  await saveLogin(page, "Router");
  await page.goto("/#/tools/export");
  await expect(format(page)).toBeVisible();
  await expect(leftOut(page)).toHaveCount(0);

  await page.goto("/#/vault");
  await attachFile(page, "Router", "router-one.txt");
  await attachFile(page, "Router", "router-two.txt");
  await page.goto("/#/tools/export");
  for (const name of [".json", ".csv", ".json (Encrypted)"]) {
    await format(page).selectOption({ label: name });
    await expect(leftOut(page)).toHaveText(
      "2 attached files aren't in this format. To export them too, choose .zip (with attachments).",
    );
  }
  // That format has them, and says nothing.
  await format(page).selectOption({ label: ".zip (with attachments)" });
  await expect(leftOut(page)).toHaveCount(0);
  await page.getByRole("button", { name: "Export", exact: true }).click();
  const confirm = page.getByRole("dialog", { name: "Confirm export" });
  await confirm.getByRole("textbox", { name: /Master password/ }).fill(user.password);
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    confirm.getByRole("button", { name: "Continue" }).click(),
  ]);
  const zip = fs.readFileSync(await download.path()).toString("latin1");
  expect(zip).toContain("router-one.txt");
  expect(zip).toContain("router-two.txt");

  await page.goto("/#/settings/account");
  await page.getByRole("button", { name: "Delete account" }).click();
  const deleting = page.getByRole("dialog", { name: "Delete account" });
  await expect(deleting.getByTestId("files-lost")).toHaveText(
    "Your vault has 2 attached files. Of the export formats, only .zip includes them.",
  );
});
