// A three-person business's first week on a server set up as the hosted one
// is (support/family-week.ts): invite-only, sending email, with the admin
// page on. Found in a walk through Harbor Print Co.'s first week on the builds
// of December 24, 2026: its owner was never offered a way back in, her
// invitation read as one to join a company called PassBundle, and the pages
// she needed talked to MSPs first (DESIGN.md, "An invitation from the server's
// operator" and "Nobody signs up without a way back in, or being told").
import { randomBytes } from "node:crypto";

import { expect, type Page, test } from "@playwright/test";

import { waitForMessage } from "./mail/mailbox";
import { familyWeekServer } from "./support/family-week";
import { InviteOnly, linkIn, messagesTo, OPERATOR_ID, tokenIn } from "./support/invited";
import { giveAuthenticator } from "./support/two-step";
import { keepAWayBack, saveRecoveryCode, skipImport, skipSecondStep } from "./support/web";

test.use({ baseURL: familyWeekServer, ignoreHTTPSErrors: true });

const people = new InviteOnly();
test.beforeAll(async () => {
  test.setTimeout(120_000);
  await people.start();
});
test.afterAll(() => people.end());

const PASSWORD = "correct horse battery staple 42";
const at = (who: string) => `${who}-${randomBytes(4).toString("hex")}@harborprint.test`;
const masterPassword = (page: Page) => page.getByRole("textbox", { name: /^Master password/ }).first();
const forgotten = (page: Page) => page.getByRole("heading", { name: "If you forget your master password" });

/** Opens an invitation's link and fills in the page it ends at, as far as making the account. */
async function makeAccount(page: Page, link: string, name?: string) {
  await page.goto(link);
  await masterPassword(page).fill(PASSWORD);
  await page.getByRole("textbox", { name: /Confirm master password/ }).fill(PASSWORD);
  if (name) {
    await page.getByTestId("keykeeper-sign-up-name").fill(name);
  }
  await page.getByRole("button", { name: /Create account|Join/ }).click();
}

/** The operator's invitation as the server wrote it before it had a page of its own: an organization's. */
const oldLink = (email: string, token: string) =>
  `/#/accept-organization/?${new URLSearchParams({
    email,
    organizationName: "PassBundle",
    organizationId: OPERATOR_ID,
    organizationUserId: OPERATOR_ID,
    token,
    initOrganization: "false",
    orgUserHasExistingUser: "false",
  })}`;

/** Makes the account of the first person of a business, invited by the operator. */
async function firstPerson(page: Page, email: string, name?: string) {
  await makeAccount(page, linkIn(await people.operatorInvites(email)), name);
  await keepAWayBack(page);
  await skipSecondStep(page);
  await skipImport(page);
  await expect(page).toHaveTitle(/^Items/);
}

test("the first person of a business, invited by the operator, is offered a way back in when they sign up, and has one", async ({
  page,
}) => {
  test.setTimeout(120_000);
  const email = at("maria");
  await makeAccount(page, linkIn(await people.operatorInvites(email)));
  // As at any sign-up of their own (DESIGN.md, "Strict: no way back (D54)"):
  // nobody else is in the organization yet, so no admin could recover them.
  await expect(forgotten(page)).toBeVisible({ timeout: 30_000 });
  await expect(page.getByRole("radio", { name: /Keep a way back/ })).toBeVisible();

  await keepAWayBack(page);
  await skipSecondStep(page);
  await skipImport(page);
  await expect(page).toHaveTitle(/^Items/);
  await expect(page.getByTestId("way-back-reminder")).toHaveCount(0);
  await page.goto("/#/settings/security/getting-back-in");
  await expect(page.getByTestId("getting-back-in-code-made-on")).toBeVisible();
});

test("the operator's invitation makes an account, not a place in an organization called PassBundle", async ({ page }) => {
  test.setTimeout(120_000);
  const email = at("maria");
  const mail = await people.operatorInvites(email);
  expect.soft(mail.subject).toBe("Your invitation to PassBundle");
  expect.soft(mail.text, "the invitation email").not.toMatch(/PassBundle\W* organization/);

  await page.goto(linkIn(mail));
  await expect(masterPassword(page)).toBeVisible();
  await expect(page.getByRole("heading", { name: "Your invitation to PassBundle" })).toBeVisible();
  await expect(page.getByText(`Choose the master password for ${email}.`)).toBeVisible();
  await expect.soft(page.getByText("Finish joining this organization by setting a master password.")).toHaveCount(0);
  // Nothing to fill in yet, so nothing's said about its strength.
  expect.soft(await page.locator("body").innerText()).not.toMatch(/__\$\d__/);
  expect(await page.locator("auth-input-password").textContent()).not.toMatch(/__\$\d__/);

  await masterPassword(page).fill(PASSWORD);
  await page.getByRole("textbox", { name: /Confirm master password/ }).fill(PASSWORD);
  await page.getByRole("button", { name: /Create account/ }).click();
  await keepAWayBack(page);
  await skipSecondStep(page);
  await waitForMessage(email, /^Welcome/);
  // Mail sent after it has come, so one about an organization would have too.
  await people.operatorInvites(at("marker"));
  const subjects = (await messagesTo(email)).map((m) => m.subject);
  expect(subjects.filter((s) => /confirmed|accepted|^Join/i.test(s)), "about an organization that doesn't exist").toEqual([]);
});

test("a link the operator sent before invitations had their own page still works, and leads to the same steps", async ({
  page,
}) => {
  test.setTimeout(120_000);
  const email = at("maria");
  const old = oldLink(email, tokenIn(await people.operatorInvites(email)));
  await makeAccount(page, old);
  await expect(forgotten(page)).toBeVisible({ timeout: 30_000 });
  await keepAWayBack(page);
  await skipSecondStep(page);
  await skipImport(page);
  await expect(page).toHaveTitle(/^Items/);
  // Used, it takes them to sign in rather than to a second account.
  await page.context().clearCookies();
  await page.evaluate(() => (localStorage.clear(), sessionStorage.clear()));
  await page.goto("about:blank");
  await page.goto(old);
  await expect(page).toHaveURL(/#\/login/);
});

test("an invitation that was canceled says so before anyone chooses a master password", async ({ page }) => {
  const email = at("maria");
  const link = linkIn(await people.operatorInvites(email));
  const id = await people.userId(email);
  expect((await people.operator.post(`/admin/users/${id}/delete`, { data: {} })).status()).toBe(200);
  await page.goto(link);
  await expect(page.getByTestId("accept-invitation-ended")).toBeVisible();
  await expect(masterPassword(page)).toHaveCount(0);
});

/** The server can't be asked what an invitation is: no connection, too many requests, or an error. */
const ABOUT = "**/api/keykeeper/invitations/about";
const NO_ANSWER = "The server didn't answer. Check your connection, then try again.";

for (const [what, old] of [
  ["the operator's invitation", false],
  ["a link the operator sent before", true],
] as const) {
  test(`${what}, opened while the server can't say what it is, offers Try again, and no master password until it has said`, async ({
    page,
  }) => {
    test.setTimeout(120_000);
    const email = at("maria");
    const mail = await people.operatorInvites(email);
    await page.route(ABOUT, (route) => route.abort());
    await page.goto(old ? oldLink(email, tokenIn(mail)) : linkIn(mail));
    await expect(page.getByText(NO_ANSWER)).toBeVisible();
    await expect(masterPassword(page)).toHaveCount(0);

    // It answers the page that opens the link, then not the sign-up's own question.
    let asked = 0;
    await page.unroute(ABOUT);
    await page.route(ABOUT, (route) => (asked++ === 0 ? route.continue() : route.fulfill({ status: 503 })));
    await page.getByRole("button", { name: "Try again" }).click();
    await expect.poll(() => asked).toBeGreaterThan(1);
    await expect(page.getByText(NO_ANSWER)).toBeVisible();
    await expect(masterPassword(page)).toHaveCount(0);

    await page.unroute(ABOUT);
    await page.getByRole("button", { name: "Try again" }).click();
    await masterPassword(page).fill(PASSWORD);
    await page.getByRole("textbox", { name: /Confirm master password/ }).fill(PASSWORD);
    await page.getByRole("button", { name: /Create account/ }).click();
    await expect(forgotten(page)).toBeVisible({ timeout: 30_000 });
    await expect(page.getByRole("radio", { name: /Keep a way back/ })).toBeVisible();
  });
}

test("a business's new member is told who could reset their master password, or that nobody could, and gives their name", async ({
  page,
  browser,
}) => {
  test.setTimeout(180_000);
  const owner = await people.person(at("dana"));
  const covered = await people.business(owner, "Harbor Print Co");
  const uncovered = await people.business(owner, "Harbor Signs", false);
  // The policy a new business starts with, whose 12 is less than any master password's 15.
  const asks = await people.api.call(owner, "PUT", `/api/organizations/${covered}/policies/1`, {
    policy: { enabled: true, data: { minComplexity: 3, minLength: 12, enforceOnLogin: false } },
  });
  expect(asks.status, JSON.stringify(asks.body)).toBe(200);

  const ben = at("ben");
  const forBen = await people.invites(owner, covered, ben, "user");
  await page.goto(linkIn(forBen.mail));
  await expect(page.getByTestId("keykeeper-if-forgotten")).toHaveText(
    "If you forget your master password, Harbor Print Co's owners and admins can reset it, once you've been let in.",
  );
  // The page says one thing about resetting it, and one length: the one it takes.
  const guide = "keykeeper-master-password-guide";
  await expect(page.getByTestId(guide)).toContainText("at least 15 characters");
  await expect(page.getByTestId(guide)).toContainText("PassBundle can't reset it");
  await expect(page.locator("auth-password-callout")).toContainText("Minimum length of 15");
  await expect(page.getByText("15 character minimum")).toBeVisible();
  await makeAccount(page, linkIn(forBen.mail), "Ben Okafor");
  // Asked once, the same on every device: his name shows where members are
  // listed, once his new account has taken the invitation, right after it's made.
  await skipImport(page);
  const listedName = async () => {
    const members = (await people.api.members(owner, covered)) as unknown as { email: string; name: string | null }[];
    return members.find((m) => m.email === ben)!.name;
  };
  await expect.poll(listedName).toBe("Ben Okafor");

  const context = await browser.newContext({ baseURL: familyWeekServer, ignoreHTTPSErrors: true });
  try {
    const cy = await context.newPage();
    const forCy = await people.invites(owner, uncovered, at("cy"), "user");
    await cy.goto(linkIn(forCy.mail));
    await expect(cy.getByTestId(guide)).toContainText("We can't reset it");
    await makeAccount(cy, linkIn(forCy.mail));
    // Nobody could reset hers: it said so, and the vault says it again, after
    // the offer to import that comes before it the first time.
    await skipImport(cy);
    const reminder = cy.getByTestId("way-back-reminder");
    await expect(reminder).toContainText("If you forget your master password, nobody can reset it for you.");
    await reminder.getByRole("link", { name: "Make a recovery code" }).click();
    await cy.waitForURL(/#\/settings\/security\/getting-back-in/);
  } finally {
    await context.close();
  }
});

test("someone making their own organization with no way back is told its account recovery won't cover them, until they have one or say no", async ({
  page,
  request,
}) => {
  test.setTimeout(240_000);
  // She joined a business that can't reset anyone, so she has no way back.
  const dana = await people.person(at("dana"));
  const email = at("rosa");
  const rosa = await people.invites(dana, await people.business(dana, "Harbor Signs", false), email, "user");
  await makeAccount(page, linkIn(rosa.mail), "Rosa Diaz");
  await skipImport(page);
  await giveAuthenticator(request, { email, password: PASSWORD });

  // The page that promises account recovery says whom it doesn't cover.
  await page.goto("/#/create-organization");
  await page.getByRole("textbox", { name: /Organization name/ }).fill("Rosa's Print Shop");
  await expect(page.getByText("Starts with account recovery for forgotten master passwords")).toBeVisible();
  const said = page.getByTestId("create-org-way-back");
  await expect(said).toContainText("Account recovery covers the people you invite, not you.");
  await expect(said).toContainText("invite a second owner on its Members page");
  // What an IT company's person needs is there, after the form.
  const [button, msp] = [
    await page.getByRole("button", { name: "Create organization" }).boundingBox(),
    await page.getByTestId("create-org-msp").boundingBox(),
  ];
  expect(msp!.y).toBeGreaterThan(button!.y);

  // To Getting back in and back, with the name still filled in.
  await said.getByRole("button", { name: "Make a recovery code" }).click();
  await page.waitForURL(/#\/settings\/security\/getting-back-in/);
  await page.getByTestId("two-step-detour").getByRole("button", { name: "Back to New organization" }).click();
  await expect(page.getByRole("textbox", { name: /Organization name/ })).toHaveValue("Rosa's Print Shop");
  await page.getByRole("button", { name: "Create organization" }).click();
  await page.waitForURL(/#\/organizations\/[0-9a-f-]{36}\/members/);

  // Members says it again, with the way to a second owner right there; the
  // code from an IT company comes after the list.
  const reminder = page.getByTestId("way-back-reminder");
  await expect(reminder).toContainText(
    "You're the only owner of Rosa's Print Shop, and its account recovery covers everyone but you. An admin can't reset an owner's master password.",
  );
  const row = page.getByRole("row").filter({ hasText: email });
  await expect(row).toContainText("Rosa Diaz");
  const join = page.getByTestId("client-msp-join-open");
  await expect(join).toBeVisible();
  expect((await join.boundingBox())!.y).toBeGreaterThan((await row.boundingBox())!.y);
  await reminder.getByRole("button", { name: "Add a second owner" }).click();
  await expect(page.getByRole("dialog", { name: /Invite member/ })).toBeVisible();
  await page.keyboard.press("Escape");

  // The vault page says it until she has a way back or says no, on every device.
  await page.goto("/#/vault");
  await expect(reminder).toBeVisible();
  await reminder.getByRole("button", { name: "No thanks" }).click();
  await expect(reminder).toHaveCount(0);
  await page.goto(`/#/organizations`);
  await page.goto("/#/vault");
  await expect(page).toHaveTitle(/^Items/);
  await expect(reminder).toHaveCount(0);

  // Nor does Settings promise what the business can't do for her.
  await page.goto("/#/settings/security/getting-back-in");
  await expect(page.getByTestId("getting-back-in-org-recovery-note")).toHaveText(
    "You're the only owner of Rosa's Print Shop, and its account recovery covers everyone but you. An admin can't reset an owner's master password.",
  );
  await expect(page.getByText("Your organization can still reset your master password.")).toHaveCount(0);
});

test("a recovery code made later ends the reminder", async ({ page }) => {
  test.setTimeout(180_000);
  const dana = await people.person(at("dana"));
  const joined = await people.invites(dana, await people.business(dana, "Harbor Signs", false), at("tess"), "user");
  await makeAccount(page, linkIn(joined.mail));
  await skipImport(page);
  await page.getByTestId("way-back-reminder").getByRole("link", { name: "Make a recovery code" }).click();
  await page.getByTestId("getting-back-in-make-code").click();
  const prompt = page.getByRole("dialog").filter({ has: page.getByLabel(/Master password/) });
  await prompt.getByLabel(/Master password/).fill(PASSWORD);
  await prompt.getByRole("button", { name: "Submit" }).click();
  await expect(prompt).toHaveCount(0);
  await saveRecoveryCode(page);
  await expect(page.getByTestId("getting-back-in-code-made-on")).toBeVisible();
  await page.goto("/#/vault");
  await expect(page).toHaveTitle(/^Items/);
  await expect(page.getByTestId("way-back-reminder")).toHaveCount(0);
});

test("the business's own pages name things in words its people know: a policy in the event log, and an import's logins", async ({
  page,
  request,
}) => {
  test.setTimeout(240_000);
  const email = at("maria");
  await firstPerson(page, email, "Maria Reyes");
  await giveAuthenticator(request, { email, password: PASSWORD });

  // A login the file has no name for takes its website's.
  await page.goto("/#/tools/import");
  const format = page.getByRole("combobox", { name: /File format/ });
  await format.click();
  await format.pressSequentially("Chrome");
  await page.getByRole("option", { name: "Chrome", exact: true }).click();
  await page
    .getByRole("textbox", { name: /copy\/paste the import file contents/i })
    .fill("name,url,username,password,note\n,https://www.paper-supplier.example/login,maria,hunter2 42,\n");
  await page.getByRole("button", { name: "Import", exact: true }).click();
  const result = page.getByRole("dialog", { name: "Data successfully imported" });
  await expect(result.getByText("A total of 1 items were imported.")).toBeVisible({ timeout: 30_000 });
  await result.getByRole("button", { name: "Ok" }).click();
  await page.goto("/#/vault");
  await expect(page.getByText("paper-supplier.example", { exact: true }).first()).toBeVisible();
  await expect(page.getByText("--", { exact: true })).toHaveCount(0);

  await page.goto("/#/create-organization");
  await page.getByRole("textbox", { name: /Organization name/ }).fill("Harbor Print Co");
  // She has a recovery code, so nothing's said about one.
  await expect(page.getByTestId("create-org-way-back")).toHaveCount(0);
  await page.getByRole("button", { name: "Create organization" }).click();
  await page.waitForURL(/#\/organizations\/[0-9a-f-]{36}\/members/);
  const orgId = /organizations\/([0-9a-f-]{36})/.exec(page.url())![1];
  await expect(page.getByRole("row").filter({ hasText: email })).toContainText("Maria Reyes");
  await expect(page.getByTestId("way-back-reminder")).toHaveCount(0);

  await page.goto(`/#/organizations/${orgId}/reporting/events`);
  await expect(page.getByText("Modified policy Account recovery administration.")).toBeVisible();
  await expect(page.getByText(/Modified policy [0-9a-f]{8}\./)).toHaveCount(0);
});
