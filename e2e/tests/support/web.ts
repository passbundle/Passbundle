// Helpers for tests that use the web vault directly, without the extension.
import { type APIRequestContext, expect, type Locator, type Page } from "@playwright/test";

import { giveAuthenticator } from "./two-step";

export type WebUser = { email: string; name: string; password: string };

export const webUserFor = (prefix: string, repeatIndex: number): WebUser => ({
  email: `${prefix}-${repeatIndex}@example.test`,
  name: prefix,
  password: "correct horse battery staple 42",
});

/** Creates an account and lands in its vault, skipping the offer to import. */
export async function signUp(page: Page, user: WebUser) {
  await startSignUp(page, user);
  await skipImport(page);
  await expect(page).toHaveTitle(/^Items/);
}

/**
 * Creates an account with an authenticator app, as someone who will own or run
 * a Business organization, or be on an MSP's staff, needs: without one, their
 * web vault goes straight to setting one up (DESIGN.md, "Straight to set-up").
 */
export async function signUpWithAuthenticator(
  page: Page,
  user: WebUser,
  request: APIRequestContext = page.context().request,
) {
  await signUp(page, user);
  await giveAuthenticator(request, user);
}

/** Creates an account, up to the offer to import that comes first. */
export async function startSignUp(page: Page, user: WebUser) {
  await page.goto("/#/signup");
  await page.getByLabel(/Email address/).fill(user.email);
  await page.getByLabel("Name").fill(user.name);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("textbox", { name: /^Master password/ }).first().fill(user.password);
  await page.getByRole("textbox", { name: /Confirm master password/ }).fill(user.password);
  await page.getByRole("button", { name: "Create account" }).click();
  await keepAWayBack(page);
  await skipSecondStep(page);
  await page.waitForURL(/#\/setup-import/);
}

/**
 * Right after a personal sign-up, "Add a second step" (DESIGN.md, "Two-step
 * login at sign-up (D47.2)"): Skip, which asks once, then "Skip for now". With
 * Strict chosen at sign-up, the question names no recovery code.
 */
export async function skipSecondStep(page: Page, options: { strict?: boolean } = {}) {
  await page.waitForURL(/#\/keykeeper\/second-step/);
  await expect(page.getByText("Then a stolen master password isn't enough to sign in.")).toBeVisible();
  await page.getByRole("button", { name: "Skip", exact: true }).click();
  const dialog = page.getByTestId("keykeeper-second-step-skip-dialog");
  await expect(dialog).toContainText("You can add a second step any time in Settings.");
  if (options.strict) {
    await expect(dialog).not.toContainText(/recovery code/i);
  } else {
    await expect(dialog).toContainText(/recovery code/i);
  }
  await expect(dialog).not.toContainText("helper");
  await dialog.getByRole("button", { name: "Skip for now" }).click();
}

/**
 * A personal sign-up's steps after the master password (DESIGN.md, "Strict: no
 * way back (D54)" and "The recovery code (D47.1)"): picks "Keep a way back",
 * reads the 12 words the sheet shows, ticks "I saved my recovery code", and
 * types back the two words it asks for. Returns the words, in order.
 */
export async function keepAWayBack(page: Page): Promise<string[]> {
  await page.getByRole("radio", { name: /Keep a way back/ }).click();
  await page.getByRole("button", { name: "Continue to my recovery code" }).click();
  return await saveRecoveryCode(page);
}

/**
 * The recovery code's sheet, wherever one is made (sign-up, the end of a
 * recovery): reads the 12 words, ticks "I saved my recovery code", and types
 * back the two words it asks for. Returns the words, in order.
 */
export async function saveRecoveryCode(page: Page): Promise<string[]> {
  const shown = page.getByTestId("keykeeper-recovery-code-word");
  await expect(shown).toHaveCount(12);
  const words = (await shown.allInnerTexts()).map((text) => text.replace(/^\s*\d+\.\s*/, "").trim());
  await page.getByRole("checkbox", { name: "I saved my recovery code" }).check();
  await page.getByTestId("keykeeper-recovery-code-continue").click();
  const prompt = await page.getByTestId("keykeeper-recovery-code-check-prompt").innerText();
  const [, first, second] = /word (\d+) and word (\d+)/.exec(prompt) ?? [];
  await page.getByLabel(`Word ${first}`, { exact: true }).fill(words[Number(first) - 1]);
  await page.getByLabel(`Word ${second}`, { exact: true }).fill(words[Number(second) - 1]);
  await page.getByTestId("keykeeper-recovery-code-check-continue").click();
  return words;
}

/** Right after signing up, the web vault offers to import first: skip it. */
export async function skipImport(page: Page) {
  await page.waitForURL(/#\/setup-import/);
  await page.getByRole("button", { name: "Skip for now" }).click();
  await page.waitForURL(/#\/vault/);
}

/**
 * The prompt the web vault shows before a sensitive change (DESIGN.md,
 * "Confirming sensitive changes"): upstream's "Verification required" dialog.
 * Making a provisioning token, saving single sign-on settings, adding,
 * changing, turning on or off, or making a new signing secret for an event
 * destination, and making a script token ask for the master password there.
 */
export function verificationPrompt(page: Page) {
  return page.getByRole("dialog", { name: "Verification required" });
}

/** Confirms a sensitive change in that prompt with the master password. */
export async function confirmWithPassword(page: Page, password: string) {
  const prompt = verificationPrompt(page);
  await prompt.getByLabel(/Master password/).fill(password);
  await prompt.getByRole("button", { name: "Continue" }).click();
  await expect(prompt).toBeHidden();
}

/**
 * An owner or admin approves someone waiting on the Members page they have
 * open, with upstream's Confirm and its fingerprint dialog.
 *
 * The list can reload just after the page opens (its background work, or a
 * sync after the organization changed). A reload used to hand the row whose
 * menu was open to another member, so the menu showed their actions; rows
 * keep their member now (members-menu.spec.ts). Opening the menu again until
 * Confirm opens its dialog stays, as a harmless guard.
 *
 * Their own vault, open there too, lets most people in by itself a few seconds
 * after they join (DESIGN.md, "Joining"). When it was first, there's nothing
 * left to confirm, as long as the row shows them as in: still in the list, and
 * with none of the badges of someone who isn't. Confirm by hand, where the
 * organization asks for approval, is in joining.spec.ts.
 */
export async function confirmMember(page: Page, email: string) {
  const row = page.getByRole("row").filter({ hasText: email });
  await expect(row).toBeVisible();
  const letIn = row.filter({ hasNotText: /Needs confirmation|Invited|Revoked|Staged/ });
  const dialog = page.getByRole("dialog", { name: /Confirm user/ });
  await expect(async () => {
    await page.keyboard.press("Escape");
    if (await letIn.isVisible()) {
      return;
    }
    await row.getByRole("button", { name: "Options" }).click();
    await page.getByRole("menuitem", { name: "Confirm" }).click({ timeout: 2_000 });
    await expect(dialog).toBeVisible({ timeout: 2_000 });
  }).toPass({ timeout: 30_000 });
  if (await dialog.isVisible()) {
    await dialog.getByRole("button", { name: "Confirm" }).click();
    await expect(dialog).toBeHidden();
  }
  await expect(letIn).toBeVisible();
}

/**
 * Reloads the web vault, which syncs it again. Within the vault timeout a
 * reload stays unlocked (DESIGN.md, "Staying unlocked across a reload"), so
 * it waits until the page is back, unlocked, with its left menu.
 */
export async function reloadVault(page: Page) {
  await page.reload();
  await expect(menu(page)).toBeVisible({ timeout: 30_000 });
  await expect(page.getByRole("textbox", { name: /^Master password/ })).toHaveCount(0);
}

/**
 * Accepts a role on the vault page. The test servers send no email, so an
 * invitation joins an existing account without asking, and a role that
 * requires two-step login for admins (an owner, an admin, or a custom role
 * that manages members, groups, shared folders, policies, or account
 * recovery) waits for its person
 * to accept it before anyone lets them in (DESIGN.md, "Two-step login for
 * admins"). With two-step login set up, accepting leaves them signed in.
 */
export async function acceptRole(page: Page) {
  await reloadVault(page);
  const role = page.getByTestId("accept-role");
  await role.getByRole("button", { name: "Accept the role" }).click();
  await expect(role).toHaveCount(0);
}

/**
 * The web vault's one left menu: search, the categories, and the folders
 * (Personal's, then each organization's), then the tools (DESIGN.md, "The
 * left menu").
 */
export function menu(page: Page) {
  return page.getByRole("navigation", { name: "Side navigation" });
}

/** One entry of the left menu, with its count. */
export function menuEntry(page: Page, name: string) {
  return menu(page)
    .locator("bit-nav-item")
    .filter({ has: page.getByRole("button", { name, exact: true }) });
}

/**
 * An organization's vault in the admin console, and nothing of the page that
 * was there before. A goto between two of the web vault's own addresses comes
 * back while the old page is still on screen, and your vault's left menu has
 * the shared folders' names on its buttons too.
 */
export function adminVault(page: Page) {
  return page.locator("app-org-vault");
}

/**
 * Opens a shared folder in the admin console's vault and returns its id. `org`
 * is the organization's address there, up to its id:
 * "/#/organizations/<id>", with or without the server in front.
 *
 * It goes by way of your vault: from one organization's vault to another's the
 * page stays, and for a moment lists the first one's folders.
 */
export async function openAdminFolder(page: Page, org: string, name: string) {
  const [, web, id] = /^(.*\/#\/)organizations\/([0-9a-f-]{36})$/.exec(org)!;
  await page.goto(`${web}vault`);
  await expect(adminVault(page)).toHaveCount(0);
  await page.goto(`${org}/vault`);
  await adminVault(page).getByRole("button", { name, exact: true }).first().click();
  const opened = new RegExp(`/organizations/${id}/vault\\?(?:.*&)?collectionId=([0-9a-f-]{36})`);
  await expect(page).toHaveURL(opened);
  return opened.exec(page.url())![1];
}

/** Picks an entry of the left menu, which filters the vault. */
export async function pick(page: Page, name: string) {
  await menu(page).getByRole("button", { name, exact: true }).click();
}

/** Opens the new item picker from Add in the vault (DESIGN.md, "Our own screens"). */
export async function openNewItem(page: Page) {
  await page.getByRole("button", { name: "Add", exact: true }).click();
  const picker = page.getByRole("dialog", { name: "What are you saving?" });
  await expect(picker).toBeVisible();
  return picker;
}

/**
 * Starts a new item: Login, Secure note, Card, or Identity, or a kind under
 * More. In an organization's vault in the admin console, Add is still
 * upstream's menu.
 */
export async function newItem(page: Page, kind: string) {
  await page.getByRole("button", { name: "Add", exact: true }).click();
  const picker = page.getByRole("dialog", { name: "What are you saving?" });
  const menuItem = page.getByRole("menuitem", { name: kind });
  await expect(picker.or(menuItem)).toBeVisible();
  if (await menuItem.isVisible()) {
    await menuItem.click();
    return;
  }
  const tile = picker.getByTestId("new-item-main").getByRole("button", { name: new RegExp(`^${kind}`) });
  if ((await tile.count()) > 0) {
    await tile.click();
    return;
  }
  await picker.getByRole("button", { name: "More categories" }).click();
  await picker.getByRole("button", { name: kind, exact: true }).click();
}

/** The picker with More open: the other kinds, and templates by group. */
export async function templatePicker(page: Page) {
  const picker = await openNewItem(page);
  await picker.getByRole("button", { name: "More categories" }).click();
  return picker;
}

/** Starts a new custom template whose items are logins or notes. */
export async function newTemplate(page: Page, items: "logins" | "notes") {
  const picker = await templatePicker(page);
  await picker.getByRole("button", { name: items === "logins" ? "a template for logins" : "for notes" }).click();
}

/** The role list in upstream's Invite member dialog (a list since web-v2026.10.1). */
export function roleOption(dialog: Locator, role: "User" | "Admin" | "Owner" | "Custom") {
  return dialog.page().getByRole("option", { name: new RegExp(`^${role}`) });
}

/** Picks a role in upstream's Invite member dialog. */
export async function chooseRole(dialog: Locator, role: "User" | "Admin" | "Owner" | "Custom") {
  await dialog.getByRole("combobox", { name: /Member role/ }).click();
  await roleOption(dialog, role).click();
}

/**
 * A policy's editor on the admin console's Policies page: a side panel since
 * web-v2026.10.1, not a dialog. (An MSP's default policy is still a dialog.)
 */
export function policyEditor(page: Page) {
  return page.locator("app-policy-edit-drawer");
}

/**
 * Turns on one of upstream's switches. Its knob covers the input, so a click
 * on the input never lands: focus it and press Space, as a keyboard does.
 */
export async function switchOn(control: Locator) {
  if (!(await control.isChecked())) {
    await control.focus();
    await control.press("Space");
  }
  await expect(control).toBeChecked();
}

/** Turns off one of upstream's switches, the same way. */
export async function switchOff(control: Locator) {
  if (await control.isChecked()) {
    await control.focus();
    await control.press("Space");
  }
  await expect(control).not.toBeChecked();
}

/** The Activity's words for someone's device letting `email` into `where` on its own. */
export const automaticConfirm = (who: string, email: string, where: string) =>
  `${who} confirmed ${email} in ${where} automatically, without comparing fingerprints`;

/**
 * Who let `email` into `client` with no click, as the MSP console's Activity
 * on `page` says. That's whichever owner's or admin's device runs its
 * background work first (DESIGN.md, "Joining"), so any of `could`: each
 * such entry must name one of them, and say nobody compared fingerprints.
 */
export async function automaticConfirmers(
  page: Page,
  email: string,
  client: string,
  could: string[],
): Promise<string[]> {
  const entries = page
    .getByTestId("msp-activity")
    .locator("li")
    .filter({ hasText: `confirmed ${email} in ${client}` });
  await expect(entries.first()).toBeVisible();
  const confirmers: string[] = [];
  for (const entry of await entries.all()) {
    const line = (await entry.locator("div").first().textContent())!.trim();
    const who = could.find((person) => line === automaticConfirm(person, email, client));
    expect(who, `who let ${email} into ${client}: "${line}"`).toBeDefined();
    confirmers.push(who!);
  }
  return confirmers;
}
