// An organization's emailed invitation opened by someone who's signed in to
// the web vault (DESIGN.md, "Joining"). One that ended leaves them signed in
// and says so: where the company has rules for master passwords, it used to
// sign them out first, without a word, for an invitation with nothing to
// accept. One that waits still does, so that signing in checks theirs, and
// the sign-in page says why.
import { randomBytes } from "node:crypto";

import { expect, type Page, test } from "@playwright/test";

import { type Account } from "./api/support";
import { familyWeekServer } from "./support/family-week";
import { InviteOnly, linkIn } from "./support/invited";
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
const at = (who: string) => `${who}-${randomBytes(4).toString("hex")}@harborprint.test`;
const MASTER_PASSWORD_RULES = 1;

/** An owner's company, with rules for master passwords or without. */
async function companyWith(rules: boolean): Promise<{ owner: Account; orgId: string }> {
  const owner = await people.person(at("maria"));
  const orgId = await people.business(owner, COMPANY);
  const set = await people.api.call(owner, "PUT", `/api/organizations/${orgId}/policies/${MASTER_PASSWORD_RULES}`, {
    policy: {
      enabled: rules,
      data: rules
        ? {
            minComplexity: 3,
            minLength: 12,
            requireUpper: false,
            requireLower: false,
            requireNumbers: false,
            requireSpecial: false,
            enforceOnLogin: false,
          }
        : null,
    },
  });
  expect(set.status, JSON.stringify(set.body)).toBe(200);
  return { owner, orgId };
}

/** Someone with an account of their own, signed in to the web vault. */
async function signedIn(page: Page, email: string) {
  await page.goto(linkIn(await people.operatorInvites(email)));
  await page.getByRole("textbox", { name: /^Master password/ }).first().fill(PASSWORD);
  await page.getByRole("textbox", { name: /Confirm master password/ }).fill(PASSWORD);
  await page.getByRole("button", { name: "Create account" }).click();
  await keepAWayBack(page);
  await skipSecondStep(page);
  await skipImport(page);
  await expect(menu(page)).toBeVisible();
}

for (const rules of [true, false]) {
  test(`a canceled invitation says so and leaves them signed in, from a company ${rules ? "with" : "without"} rules for master passwords`, async ({
    page,
  }) => {
    test.setTimeout(180_000);
    const { owner, orgId } = await companyWith(rules);
    const email = at("priya");
    await signedIn(page, email);
    const { mail, memberId } = await people.invites(owner, orgId, email, "user");
    const canceled = await people.api.call(owner, "DELETE", `/api/organizations/${orgId}/users/${memberId}`);
    expect(canceled.status, JSON.stringify(canceled.body)).toBe(200);

    await page.goto(linkIn(mail));
    await expect(page.getByRole("heading", { name: "This invitation has ended" })).toBeVisible();
    await expect(page.getByTestId("keykeeper-invitation-ended")).toHaveText(
      `You're signed in as ${email}. If you've already joined, go to your vault. If not, it ran out of time or was canceled: ask whoever sent it for a new one.`,
    );
    await expect(page.getByText("Unable to accept invitation")).toHaveCount(0);
    await page.getByRole("link", { name: "Go to vault" }).click();
    await expect(page).toHaveURL(/#\/vault/);
    await expect(menu(page).getByText("Personal").first()).toBeVisible();
  });
}

test("one that waits, from a company with rules for master passwords, says on the sign-in page why they sign in, and joins", async ({
  page,
}) => {
  test.setTimeout(180_000);
  const { owner, orgId } = await companyWith(true);
  const email = at("theo");
  await signedIn(page, email);
  const { mail } = await people.invites(owner, orgId, email, "user");

  // Whatever the link says the company is called, the page has the server's name for it.
  await page.goto(linkIn(mail).replace(/organizationName=[^&]*/, "organizationName=Somebody%20Else"));
  await expect(page.getByTestId("keykeeper-sign-in-to-join")).toHaveText(
    `Sign in to join ${COMPANY}. It has rules for master passwords, so yours is checked when you sign in with it.`,
    { timeout: 30_000 },
  );
  await expect(page).toHaveURL(/#\/login/);
  await page.getByLabel(/Email address/).fill(email);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("textbox", { name: /Master password/ }).fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByTestId("waiting-to-join")).toContainText(COMPANY, { timeout: 60_000 });
});
