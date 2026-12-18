// Joining without typing or clicking (DESIGN.md, "Joining without typing or
// clicking (D60)"), in the web vault, on the server that sends email: an
// admin pastes "Alice Kim, alice@..." into Invite, Alice opens the emailed
// link, sees her email fixed and her name filled in, types only a master
// password, and lands in the company: the owner's web vault lets her in with
// no click, and her vault shows the company's Everyone folder. (Her own
// folder, D57, comes with branch work-and-personal.) The extension's set-up
// with the install command's code is covered by jest (passbundle-clients:
// work-setup.spec.ts, enrollment.spec.ts) and the mail API tests
// (mail/easy-join.spec.ts).
import { randomUUID } from "node:crypto";

import { expect, test, type Page } from "@playwright/test";

import { mailServerPort } from "../paths.mjs";

import { inviteParams, waitForMessage } from "./mail/mailbox";
import { signUpWithAuthenticator, webUserFor } from "./support/web";

const mailServer = `https://127.0.0.1:${mailServerPort}`;

/** Opens an organization's Members page afresh, so its list is current. */
async function openMembers(owner: Page, orgId: string) {
  await owner.goto("/#/vault");
  await expect(owner.getByRole("heading", { name: "All items" })).toBeVisible();
  await owner.goto(`/#/organizations/${orgId}/members`);
  await expect(owner.getByRole("button", { name: "Invite member" })).toBeVisible();
}

test("an admin pastes a name and an email, and the person types only a master password and lands in the company", async ({
  browser,
}, testInfo) => {
  test.setTimeout(240_000);
  const ownerContext = await browser.newContext({ baseURL: mailServer, ignoreHTTPSErrors: true });
  const owner = await ownerContext.newPage();
  const ownerUser = {
    ...webUserFor("easy-join-owner", testInfo.repeatEachIndex),
    email: `easy-owner-${randomUUID().slice(0, 8)}@example.test`,
  };
  // A business's owners need two-step login ("Two-step login for admins").
  await signUpWithAuthenticator(owner, ownerUser);
  const orgName = `Acme ${randomUUID().slice(0, 6)}`;
  await owner.goto("/#/create-organization");
  await owner.getByRole("textbox", { name: /Organization name/ }).fill(orgName);
  await owner.getByRole("radio", { name: /A business/ }).check();
  await owner.getByRole("button", { name: "Create organization" }).click();
  await owner.waitForURL(/#\/organizations\/[0-9a-f-]{36}\/members/);
  const orgId = /organizations\/([0-9a-f-]{36})/.exec(owner.url())![1];

  // The admin pastes a name and an email, as from a spreadsheet's row.
  const alice = `alice-${randomUUID().slice(0, 8)}@example.test`;
  await openMembers(owner, orgId);
  await owner.getByRole("button", { name: "Invite member" }).click();
  const dialog = owner.getByRole("dialog", { name: /Invite member/ });
  await expect(dialog.getByTestId("keykeeper-invite-names-hint")).toHaveText(
    "One person per line: a name and an email, or just an email. You can paste rows from a spreadsheet.",
  );
  await dialog.getByRole("textbox", { name: /Email/ }).fill(`Alice Kim, ${alice}`);
  await dialog.getByRole("button", { name: "Invite", exact: true }).click();
  await expect(dialog).toBeHidden();

  // Alice opens the emailed link: upstream's, with nothing new in it.
  const link = inviteParams(await waitForMessage(alice, new RegExp(`Join ${orgName}`)));
  expect(link.has("keykeeperName")).toBe(false);
  const aliceContext = await browser.newContext({ baseURL: mailServer, ignoreHTTPSErrors: true });
  const page = await aliceContext.newPage();
  await page.goto(`/#/accept-organization/?${link.toString()}`);

  // Her email is there and can't be changed; her name is filled in.
  const who = page.getByTestId("keykeeper-invited-sign-up");
  await expect(who).toBeVisible({ timeout: 30_000 });
  const email = page.getByTestId("keykeeper-sign-up-email");
  await expect(email).toHaveValue(alice);
  await expect(email).toHaveAttribute("readonly", "");
  await expect(page.getByTestId("keykeeper-sign-up-name")).toHaveValue("Alice Kim");

  // She types only a master password.
  const password = "correct horse battery staple 42";
  await page.getByRole("textbox", { name: /^Master password/ }).first().fill(password);
  await page.getByRole("textbox", { name: /Confirm master password/ }).fill(password);
  await page.getByRole("button", { name: "Create account" }).click();

  // Signed in, the invitation accepted on the way, and no question: past the
  // offer to import, she's in her vault.
  // (The web vault passes through accepting the invitation, then offers to
  // import once, in either order with the vault.)
  await expect(async () => {
    if (/#\/setup-import/.test(page.url())) {
      await page.getByRole("button", { name: "Skip for now" }).click();
    }
    await expect(page).toHaveURL(/#\/vault/, { timeout: 2_000 });
    await expect(page.getByRole("heading", { name: "All items" })).toBeVisible({ timeout: 2_000 });
  }).toPass({ timeout: 90_000, intervals: [2_000] });
  await expect(page.getByRole("dialog")).toHaveCount(0);

  // The owner's web vault lets her in by itself: no Confirm.
  await expect(async () => {
    await openMembers(owner, orgId);
    const row = owner.getByRole("row").filter({ hasText: alice });
    await expect(row).toBeVisible({ timeout: 5_000 });
    await expect(row.getByText("Alice Kim")).toBeVisible({ timeout: 1_000 });
    await expect(row.getByText("Needs confirmation")).toHaveCount(0, { timeout: 1_000 });
    await expect(row.getByText("Invited")).toHaveCount(0, { timeout: 1_000 });
  }).toPass({ timeout: 90_000, intervals: [3_000] });

  // She's in the company, with its Everyone folder.
  await expect(async () => {
    await page.goto("/#/vault");
    await expect(page.getByRole("button", { name: orgName }).first()).toBeVisible({ timeout: 5_000 });
    await expect(page.getByText("Everyone").first()).toBeVisible({ timeout: 5_000 });
  }).toPass({ timeout: 60_000, intervals: [3_000] });

  await aliceContext.close();
  await ownerContext.close();
});
