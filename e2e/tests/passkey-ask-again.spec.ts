// Asking again before a passkey sign-in, in the web vault (DESIGN.md,
// "Passkeys", "Asking again before a passkey sign-in (D38)"): a person's own
// setting in Settings, Security, Passkeys, their chosen sites checked and
// encrypted with their account's key before they're sent; and an
// organization's on its Settings page. Each is saved only with the master
// password, typed where the web vault asks; a line that isn't a site is said
// before anything is asked. The API test covers who may, and the rest.
import { expect, test, type Page } from "@playwright/test";

import { confirmWithPassword } from "./support/web";
import { decrypt, realAccount, realMember, realOrganization, type RealAccount } from "./support/vault-crypto";

async function signIn(page: Page, account: RealAccount) {
  await page.goto("/#/login");
  await page.getByLabel(/Email address/).fill(account.email);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("textbox", { name: /Master password/ }).fill(account.password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("heading", { name: "All items" }).first()).toBeVisible({ timeout: 30_000 });
}

const auth = (account: RealAccount) => ({ Authorization: `Bearer ${account.token}` });

test("a person asks again on the sites they choose, saved with their master password, the sites sent encrypted", async ({
  page,
  request,
}) => {
  test.setTimeout(180_000);
  const ana = await realAccount(request, "web-ask-again");
  await signIn(page, ana);
  await page.goto("/#/settings/security/passkeys");
  const own = page.getByTestId("own-passkey-ask-again");
  await expect(own.getByRole("radio", { name: "No, an unlocked vault is enough" })).toBeChecked({ timeout: 30_000 });

  // A line that isn't a site: said, and nothing asked or sent.
  await own.getByRole("radio", { name: "On these sites" }).check();
  await own.getByTestId("passkey-sites").fill("Bank.test\nnot a site");
  await own.getByRole("button", { name: "Save" }).click();
  await expect(own.getByTestId("passkey-sites-error")).toHaveText("Line 2 isn't a site, such as example.com.");

  // Fixed: the master password asked, then saved.
  await own.getByTestId("passkey-sites").fill("Bank.test\n\nhttps://mail.test/login");
  await own.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Confirm it's you to change when you're asked again before signing in with a passkey.")).toBeVisible();
  await confirmWithPassword(page, ana.password);
  await expect(
    page.getByText("Saved. You'll confirm it's you before signing in with a passkey on the sites you chose."),
  ).toBeVisible();

  // The server keeps the sites encrypted with the account's key.
  const kept = await request.get("/api/keykeeper/accounts/passkey-ask-again", { headers: auth(ana) });
  const body = await kept.json();
  expect(body.mode).toBe("chosenSites");
  expect(body.encryptedSites).not.toContain("bank.test");
  expect(JSON.parse(decrypt(ana.userKey, body.encryptedSites).toString())).toEqual(["bank.test", "mail.test"]);

  // Shown again as typed, opened here.
  await page.goto("/#/settings/security/session-timeout");
  await page.goto("/#/settings/security/passkeys");
  await expect(page.getByTestId("passkey-sites")).toHaveValue("bank.test\nmail.test", { timeout: 30_000 });
});

test("an organization's owner has its people asked again on every site, saved with the master password, and the member sees it named", async ({
  browser,
  request,
}) => {
  test.setTimeout(180_000);
  const owner = await realAccount(request, "web-ask-again-owner");
  const member = await realAccount(request, "web-ask-again-member");
  const org = await realOrganization(request, owner, "Ask Again Dental");
  await realMember(request, owner, org, member, []);

  const ownerContext = await browser.newContext();
  const page = await ownerContext.newPage();
  await signIn(page, owner);
  await page.goto(`/#/organizations/${org.id}/settings/joining`);
  const card = page.getByTestId("passkey-ask-again-setting");
  await expect(card.getByRole("radio", { name: "No, an unlocked vault is enough" })).toBeChecked({ timeout: 30_000 });
  await card.getByRole("radio", { name: "On every site" }).check();
  await card.getByRole("button", { name: "Save" }).click();
  await expect(
    page.getByText(
      "Confirm it's you to change when this organization's people are asked again before signing in with a passkey.",
    ),
  ).toBeVisible();
  await confirmWithPassword(page, owner.password);
  await expect(
    page.getByText("Saved. This organization's people confirm it's them before signing in with a passkey on every site."),
  ).toBeVisible();
  const kept = await request.get(`/api/keykeeper/organizations/${org.id}/passkey-ask-again`, { headers: auth(owner) });
  expect((await kept.json()).mode).toBe("everySite");
  await ownerContext.close();

  // The member's own setting names it, and can't turn it off.
  const memberContext = await browser.newContext();
  const memberPage = await memberContext.newPage();
  await signIn(memberPage, member);
  await memberPage.goto("/#/settings/security/passkeys");
  await expect(memberPage.getByTestId("passkey-org-asks")).toHaveText("Ask Again Dental asks on every site.", {
    timeout: 30_000,
  });
  await memberContext.close();
});
