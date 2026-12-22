// A family's first week: Maria, invited to the family by email (DESIGN.md, "A
// family's invite link"). Found in a walk through the Rivera family's first
// week on the builds of December 21, 2026: Dan typed Maria's email in Invite
// member and pressed Invite, the family's shared folder was under "More
// settings" with none chosen, and once Maria was let in her vault had none of
// the family's items. Someone who joins with the family's invite link gets its
// shared folder, Can edit; an emailed invitation from the web vault now gives
// the same, chosen in the dialog where Dan sees it. Runs on the test server,
// which sends no email, so the invitation joins Maria's account at once, and
// Dan's web vault lets her in by itself, as a family's does by default
// (joining.spec.ts).
import { expect, test } from "@playwright/test";

import { reloadVault, signUp, webUserFor } from "./support/web";

const FAMILY = "Rivera Family";
/** The one shared folder New organization makes for a family. */
const FOLDER = "Default shared folder";

test("Maria, invited to the family by email from the web vault with nothing else chosen, sees the family's shared items once she's let in, as someone who joins with the link does", async ({
  browser,
}, testInfo) => {
  test.setTimeout(240_000);
  const repeat = testInfo.repeatEachIndex;
  const mariaUser = webUserFor("family-week-maria", repeat);
  const maria = await (await browser.newContext()).newPage();
  await signUp(maria, mariaUser);

  const dan = await (await browser.newContext()).newPage();
  await signUp(dan, webUserFor("family-week-dan", repeat));

  // New organization, for a family.
  await dan.goto("/#/create-organization");
  await dan.getByRole("textbox", { name: /Organization name/ }).fill(FAMILY);
  await dan.getByRole("radio", { name: /A family or a group/ }).check();
  await dan.getByRole("button", { name: "Create organization" }).click();
  await dan.waitForURL(/#\/organizations\/[0-9a-f-]{36}\/members/);
  const org = dan.url().replace(/\/members.*$/, "");

  // Netflix, in the family's shared folder, from the admin console.
  await dan.goto(`${org}/vault`);
  await dan.getByRole("button", { name: FOLDER, exact: true }).first().click();
  await expect(dan).toHaveURL(/collectionId=[0-9a-f-]{36}/);
  await dan.getByRole("button", { name: "Add", exact: true }).click();
  await dan.getByRole("menuitem", { name: "Login" }).click();
  const login = dan.getByRole("dialog", { name: "Add login" });
  await login.getByRole("textbox", { name: /Item name/ }).fill("Netflix");
  await login.getByRole("textbox", { name: "Password", exact: true }).fill("rivera-movie-night-2026");
  await login.getByRole("button", { name: "Save" }).click();
  await expect(login).toBeHidden();
  await dan.getByRole("dialog", { name: "View Login" }).getByRole("button", { name: "Close" }).first().click();

  // Invite member: the family's shared folder is already chosen, Can edit,
  // in view without opening More settings. Dan types the email and invites.
  await dan.goto(`${org}/members`);
  await dan.getByRole("button", { name: "Invite member" }).click();
  const invite = dan.getByRole("dialog", { name: /Invite member/ });
  const folder = invite.getByRole("row").filter({ hasText: FOLDER });
  await expect(folder).toBeVisible();
  await expect(folder).toContainText("Can edit");
  await invite.getByRole("textbox", { name: /Email/ }).fill(mariaUser.email);
  await invite.getByRole("button", { name: "Invite", exact: true }).click();
  await expect(invite).toBeHidden();
  // Dan's web vault lets her in when he opens the Members page.
  await expect(async () => {
    await dan.goto("/#/vault");
    await expect(dan.getByRole("heading", { name: "All items" })).toBeVisible();
    await dan.goto(`${org}/members`);
    const row = dan.getByRole("row").filter({ hasText: mariaUser.email });
    await expect(row).toBeVisible({ timeout: 5_000 });
    await expect(row.getByText("Needs confirmation")).toHaveCount(0, { timeout: 1_000 });
  }).toPass({ timeout: 60_000, intervals: [3_000] });

  // Maria's vault has the family's Netflix.
  await reloadVault(maria);
  await expect(maria.getByText("Netflix", { exact: true }).first()).toBeVisible({ timeout: 30_000 });
});
