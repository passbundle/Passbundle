// Who can see what, and what to change when someone leaves (DESIGN.md,
// "Access and offboarding"). A business organization has two shared folders,
// Everyone and Admins, and a group that reaches both but hides passwords. Alex
// gets Everyone directly and joins the group, so they reach Everyone two ways
// and Admins only through the group. The Access page shows the merged
// permissions, and removing Alex lists only the logins whose passwords they
// could see. A custom role that manages members sees only the folders it opens
// itself, and nothing it opens is refused (which would sign it out). Runs on
// the test server with groups turned on.
import { generateKeyPairSync } from "node:crypto";

import { type APIRequestContext, expect, test, type Page } from "@playwright/test";

import { groupsServerPort } from "../paths.mjs";

import { Api } from "./api/support";
import { acceptRole, confirmMember, reloadVault, signUpWithAuthenticator, webUserFor } from "./support/web";

test.use({ baseURL: `https://127.0.0.1:${groupsServerPort}` });

/** A toast message. Toasts here have no ARIA role, so find them by text. */
const toast = (page: Page, text: string) => page.getByText(text, { exact: true });

/**
 * The web vault's own access token, from its latest API request, for the
 * setup that needs no keys: a group and an invitation.
 */
function tokenOf(page: Page) {
  let token = "";
  page.on("request", (request) => {
    const header = request.headers()["authorization"];
    if (header?.startsWith("Bearer ") && request.url().includes("/api/")) {
      token = header.slice("Bearer ".length);
    }
  });
  return () => ({ token });
}

/** Picks a shared folder in the admin console's vault, and returns its id. */
async function openFolder(page: Page, org: string, name: string) {
  await page.goto(`${org}/vault`);
  await page.getByRole("button", { name, exact: true }).first().click();
  await expect(page).toHaveURL(/collectionId=[0-9a-f-]{36}/);
  return /collectionId=([0-9a-f-]{36})/.exec(page.url())![1];
}

/** Front desk PC's authenticator key. */
const CODE_KEY = "JBSWY3DPEHPK3PXP";

/** Adds an item to the shared folder picked in the admin console's vault. */
async function addItem(page: Page, kind: "Login" | "Note", name: string, authenticatorKey?: string) {
  await page.getByRole("button", { name: "Add", exact: true }).click();
  await page.getByRole("menuitem", { name: kind }).click();
  const item = page.getByRole("dialog", { name: `Add ${kind}` });
  await item.getByRole("textbox", { name: /Item name/ }).fill(name);
  if (kind === "Login") {
    await item.getByRole("textbox", { name: "Username", exact: true }).fill("frontdesk@harbor.test");
    await item.getByRole("textbox", { name: "Password", exact: true }).fill(`${name} 2026!`);
  }
  if (authenticatorKey) {
    await item.getByRole("textbox", { name: /Authenticator key/ }).fill(authenticatorKey);
  }
  await item.getByRole("button", { name: "Save" }).click();
  await expect(item).toBeHidden();
  // Saving opens the item's view; close it.
  await page.getByRole("dialog", { name: `View ${kind}` }).getByRole("button", { name: "Close" }).first().click();
}

/** A real public key, since confirming someone encrypts the organization's key to it. */
function publicKey() {
  return generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "der" },
    privateKeyEncoding: { type: "pkcs8", format: "der" },
  }).publicKey.toString("base64");
}

/**
 * Harbor Dental: a business organization, which comes with the Everyone and
 * Admins shared folders, two logins and a note, and the Front office group,
 * which reaches both folders without passwords. Alex can edit Everyone
 * directly and is in the group.
 */
async function harborDental(page: Page, request: APIRequestContext) {
  const auth = tokenOf(page);
  await page.goto("/#/create-organization");
  await page.getByRole("textbox", { name: /Organization name/ }).fill("Harbor Dental");
  await page.getByRole("radio", { name: /A business/ }).check();
  await page.getByRole("button", { name: "Create organization" }).click();
  await page.waitForURL(/#\/organizations\/[0-9a-f-]{36}\/members/);
  const org = page.url().replace(/\/members.*$/, "");
  const orgId = /organizations\/([0-9a-f-]{36})/.exec(org)![1];

  const everyone = await openFolder(page, org, "Everyone");
  await addItem(page, "Login", "Front desk PC", CODE_KEY);
  await addItem(page, "Note", "Door codes");
  const admins = await openFolder(page, org, "Admins");
  await addItem(page, "Login", "Payroll portal");

  const api = new Api(request);
  const group = await api.call(auth(), "POST", `/api/organizations/${orgId}/groups`, {
    name: "Front office",
    accessAll: false,
    externalId: null,
    users: [],
    collections: [everyone, admins].map((id) => ({
      id,
      readOnly: true,
      hidePasswords: true,
      manage: false,
    })),
  });
  expect(group.status, JSON.stringify(group.body)).toBe(200);

  /** Invites someone with a role (2: user, 4: custom), folders, and groups. */
  const invite = async (email: string, type: number, extra: object) => {
    const invited = await api.call(auth(), "POST", `/api/organizations/${orgId}/users/invite`, {
      emails: [email],
      type,
      accessSecretsManager: false,
      permissions: {},
      collections: [],
      groups: [],
      ...extra,
    });
    expect(invited.status, JSON.stringify(invited.body)).toBe(200);
  };

  const alex = await api.account(
    "Alex Rivera",
    `alex.rivera-${Date.now()}@api.example.test`,
    publicKey(),
  );
  await invite(alex.email, 2, {
    collections: [{ id: everyone, readOnly: false, hidePasswords: false, manage: false }],
    groups: [group.body.id],
  });
  await page.goto(`${org}/members`);
  await confirmMember(page, alex.email);
  return { org, everyone, admins, alex, invite };
}

test("the Access page shows who reaches each shared folder and how, and removing someone lists the passwords they could see", async ({
  browser,
  request,
}, testInfo) => {
  test.setTimeout(180_000);
  const context = await browser.newContext();
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  const page = await context.newPage();
  const owner = webUserFor("access-owner", testInfo.repeatEachIndex);
  await signUpWithAuthenticator(page, owner);
  const { alex } = await harborDental(page, request);

  // By person: Everyone two ways, the more open one winning; Admins through
  // the group, without passwords. The owner sees every item.
  await page.getByRole("link", { name: "Access", exact: true }).click();
  await expect(page).toHaveURL(/\/access$/);
  const person = (email: string) =>
    page.locator(`[data-testid="access-person"][data-email="${email}"]`);
  const folder = (email: string, name: string) =>
    person(email).locator(`[data-testid="access-folder"][data-folder="${name}"]`);
  await expect(folder(alex.email, "Everyone").getByTestId("access-level")).toHaveText("Can edit");
  await expect(folder(alex.email, "Everyone").getByTestId("access-how")).toHaveText(
    "Directly (Can edit); Through Front office (Can view but not see passwords)",
  );
  await expect(folder(alex.email, "Admins").getByTestId("access-level")).toHaveText(
    "Can view but not see passwords",
  );
  await expect(folder(alex.email, "Admins").getByTestId("access-how")).toHaveText(
    "Through Front office",
  );
  await expect(person(owner.email).getByTestId("access-every-item")).toHaveText("Every item");

  // Expanding Alex shows how many items each folder holds.
  await person(alex.email).getByRole("button", { name: "Show item counts for Alex Rivera" }).click();
  await expect(folder(alex.email, "Everyone").getByTestId("access-items")).toHaveText("2 items");
  await expect(folder(alex.email, "Admins").getByTestId("access-items")).toHaveText("1 item");
  await expect(person(alex.email).getByTestId("access-total")).toHaveText(
    "2 shared folders, 3 items",
  );

  // By shared folder: everyone who reaches Admins, and the owner, who sees every item.
  await page.getByText("By shared folder", { exact: true }).click();
  const adminsFolder = page.locator('[data-testid="access-shared-folder"][data-folder="Admins"]');
  const alexInAdmins = adminsFolder.locator(
    `[data-testid="access-folder-person"][data-email="${alex.email}"]`,
  );
  await expect(alexInAdmins.getByTestId("access-level")).toHaveText(
    "Can view but not see passwords",
  );
  await expect(alexInAdmins.getByTestId("access-how")).toHaveText("Through Front office");
  await expect(adminsFolder.getByTestId("access-every-item-people")).toHaveText(
    `Also open to everyone who sees every item: ${owner.name} (Owner).`,
  );

  // The search narrows it down.
  await page.getByPlaceholder("Search people, groups, and shared folders").fill("everyone");
  await expect(adminsFolder).toHaveCount(0);
  await expect(
    page.locator('[data-testid="access-shared-folder"][data-folder="Everyone"]'),
  ).toBeVisible();

  // Removing Alex says what they can open first. The list shows only Alex,
  // so a reload just after the page opens (see confirmMember) can't put
  // another member's actions under the open menu.
  await page.getByRole("link", { name: "Members", exact: true }).click();
  await page.getByPlaceholder("Search members").fill(alex.email);
  await expect(page.getByRole("row").filter({ hasText: owner.email })).toHaveCount(0);
  const row = page.getByRole("row").filter({ hasText: alex.email });
  await row.getByRole("button", { name: "Options" }).click();
  await page.getByRole("menuitem", { name: "Remove" }).click();
  const confirm = page.getByRole("dialog").filter({ hasText: "Remove Alex Rivera access" });
  await expect(confirm).toContainText("Alex Rivera can open 2 shared folders with 3 items.");
  await confirm.getByRole("button", { name: "Yes" }).click();
  await expect(toast(page, "Removed user Alex Rivera.")).toBeVisible();

  // Then the logins whose passwords they could see: the one in Everyone. Not
  // Payroll portal, whose folder hid passwords from them every way, and not
  // the note.
  const seen = page.getByRole("dialog", { name: "Passwords Alex Rivera could see" });
  const logins = seen.getByTestId("seen-password");
  await expect(logins).toHaveCount(1);
  await expect(logins.first()).toHaveAttribute("data-name", "Front desk PC");
  await expect(logins.first().getByTestId("seen-password-folders")).toHaveText("Everyone");
  await expect(seen).not.toContainText("Payroll portal");
  await expect(seen).not.toContainText("Door codes");
  await expect(seen).toContainText("This list won't be shown again");
  // A new password alone leaves its one-time code working for whoever copied the key.
  await expect(logins.first().getByTestId("seen-password-username")).toHaveText("frontdesk@harbor.test");
  await expect(logins.first().getByTestId("seen-password-code")).toHaveText("Has a one-time code");
  await expect(seen.getByTestId("seen-passwords-codes")).toHaveText(
    "One of these logins has a one-time code saved with it. Whoever saw the password could have copied the code's key, so set up two-step login again on that site too.",
  );

  // Copy list: names, usernames, and folders, never a password or the code's key.
  await seen.getByRole("button", { name: "Copy list" }).click();
  await expect(toast(page, "Copied the list")).toBeVisible();
  const copied = await page.evaluate(() => navigator.clipboard.readText());
  expect(copied).toBe(
    "Name\tUsername\tShared folders\tHas a one-time code\nFront desk PC\tfrontdesk@harbor.test\tEveryone\tYes\n",
  );

  // Open shows the item over the list, which stays open to work through.
  await seen.getByRole("button", { name: "Open Front desk PC" }).click();
  const view = page.getByRole("dialog", { name: "View Login" });
  await expect(view.getByRole("textbox", { name: "Username" })).toHaveValue("frontdesk@harbor.test");
  await view.getByRole("button", { name: "Close" }).first().click();
  await expect(view).toBeHidden();
  await expect(seen).toBeVisible();
  await seen.getByRole("button", { name: "Done" }).click();
  await expect(seen).toBeHidden();

  await context.close();
});

test("revoking or removing several people at once says what each can open, then lists the passwords any of them could see", async ({
  browser,
  request,
}, testInfo) => {
  test.setTimeout(240_000);
  const context = await browser.newContext();
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  const page = await context.newPage();
  const owner = webUserFor("access-bulk-owner", testInfo.repeatEachIndex);
  await signUpWithAuthenticator(page, owner);
  const { org, admins, alex, invite } = await harborDental(page, request);

  // Sam can edit Admins directly, passwords and all, and Everyone too, which
  // confirming a member gives (DESIGN.md, "Defaults (Business preset)").
  const sam = await new Api(request).account(
    "Sam Lee",
    `sam.lee-${Date.now()}@api.example.test`,
    publicKey(),
  );
  await invite(sam.email, 2, {
    collections: [{ id: admins, readOnly: false, hidePasswords: false, manage: false }],
  });
  // The Members page is open already: reload it, so it lists Sam.
  await page.goto(`${org}/members`);
  await page.reload();
  await confirmMember(page, sam.email);

  /** Ticks Alex and Sam, and picks a bulk action from the list's Options. */
  const bulk = async (action: string) => {
    await page.getByPlaceholder("Search members").fill("@api.example.test");
    await expect(page.getByRole("row").filter({ hasText: owner.email })).toHaveCount(0);
    for (const email of [alex.email, sam.email]) {
      await page.getByRole("row").filter({ hasText: email }).getByRole("checkbox").check();
    }
    await page.getByRole("columnheader").getByRole("button", { name: "Options" }).click();
    await page.getByRole("menuitem", { name: action }).click();
  };
  const reach = (dialog: ReturnType<Page["getByRole"]>, email: string) =>
    dialog.getByRole("row").filter({ hasText: email }).getByTestId("keykeeper-reach");

  // Revoking says what each can open, as revoking one person does.
  await bulk("Revoke access");
  const revoking = page.getByRole("dialog").filter({ hasText: "Revoke members" });
  await expect(reach(revoking, alex.email)).toHaveText(
    "Alex Rivera can open 2 shared folders with 3 items.",
  );
  await expect(reach(revoking, sam.email)).toHaveText(
    "Sam Lee can open 2 shared folders with 3 items.",
  );
  await revoking.getByRole("button", { name: "Revoke members" }).click();
  await expect(revoking.getByText("Revoked organization access successfully")).toHaveCount(2);
  await revoking.locator("footer").getByRole("button", { name: "Close" }).click();

  // Then one list: the logins whose passwords either could see, and who could
  // see each. Front desk PC (Everyone) was both of theirs; Payroll portal
  // (Admins) was only Sam's, since the group hid its passwords from Alex.
  const seen = page.getByRole("dialog", { name: "Passwords these 2 people could see" });
  await expect(seen.getByTestId("seen-passwords-intro")).toHaveText(
    "Alex Rivera and Sam Lee could see these logins' passwords in the shared folders they could open. They may still know them, so change them.",
  );
  const logins = seen.getByTestId("seen-password");
  await expect(logins).toHaveCount(2);
  const login = (name: string) => seen.locator(`[data-testid="seen-password"][data-name="${name}"]`);
  await expect(login("Front desk PC").getByTestId("seen-password-who")).toHaveText(
    "Alex Rivera and Sam Lee",
  );
  await expect(login("Front desk PC").getByTestId("seen-password-folders")).toHaveText("Everyone");
  await expect(login("Payroll portal").getByTestId("seen-password-who")).toHaveText("Sam Lee");
  await expect(login("Payroll portal").getByTestId("seen-password-folders")).toHaveText("Admins");
  await expect(seen).not.toContainText("Door codes");

  // Copy list says who, and never a password or a code's key.
  await seen.getByRole("button", { name: "Copy list" }).click();
  const copied = await page.evaluate(() => navigator.clipboard.readText());
  expect(copied).toBe(
    "Name\tUsername\tShared folders\tHas a one-time code\tWho could see it\n" +
      "Front desk PC\tfrontdesk@harbor.test\tEveryone\tYes\tAlex Rivera, Sam Lee\n" +
      "Payroll portal\tfrontdesk@harbor.test\tAdmins\t\tSam Lee\n",
  );
  await seen.getByRole("button", { name: "Done" }).click();
  await expect(seen).toBeHidden();

  // Removing them now says what they could open before they were revoked,
  // and lists the same passwords once they're gone. Revoked members are
  // listed under Revoked.
  await page.locator("label").filter({ hasText: /^\s*Revoked/ }).click();
  await bulk("Remove");
  const removing = page.getByRole("dialog").filter({ hasText: "Remove members" });
  await expect(reach(removing, sam.email)).toHaveText(
    "Before they were revoked, Sam Lee could open 2 shared folders with 3 items.",
  );
  await removing.getByRole("button", { name: "Remove members" }).click();
  await expect(removing.getByText("Removed successfully")).toHaveCount(2);
  await removing.locator("footer").getByRole("button", { name: "Close" }).click();
  const seenAgain = page.getByRole("dialog", { name: "Passwords these 2 people could see" });
  await expect(seenAgain.getByTestId("seen-password")).toHaveCount(2);
  await seenAgain.getByRole("button", { name: "Done" }).click();

  await context.close();
});

test("a custom role that manages members sees the shared folders it opens itself, and nothing it opens is refused", async ({
  browser,
  request,
}, testInfo) => {
  test.setTimeout(180_000);
  const pocContext = await browser.newContext();
  const poc = await pocContext.newPage();
  const pocUser = webUserFor("access-poc", testInfo.repeatEachIndex);
  await signUpWithAuthenticator(poc, pocUser);

  const ownerContext = await browser.newContext();
  const page = await ownerContext.newPage();
  await signUpWithAuthenticator(page, webUserFor("access-owner-2", testInfo.repeatEachIndex));
  const { org, everyone, alex, invite } = await harborDental(page, request);

  // The point of contact manages members, and can view Everyone.
  await invite(pocUser.email, 4, {
    permissions: { manageUsers: true },
    collections: [{ id: everyone, readOnly: true, hidePasswords: false, manage: false }],
  });
  await acceptRole(poc);
  await page.goto("/#/vault");
  await page.goto(`${org}/members`);
  await confirmMember(page, pocUser.email);

  // Reloading syncs the vault, so it has Everyone's items.
  await poc.goto("/#/vault");
  await reloadVault(poc);
  await expect(poc.getByText("Front desk PC").first()).toBeVisible();

  const refused: string[] = [];
  poc.on("response", (response) => {
    if ([401, 403].includes(response.status()) && response.url().includes("/api/")) {
      refused.push(`${response.status()} ${response.request().method()} ${response.url()}`);
    }
  });
  await poc.goto(`${org}/access`);
  const alexRow = poc.locator(`[data-testid="access-person"][data-email="${alex.email}"]`);
  const alexEveryone = alexRow.locator('[data-testid="access-folder"][data-folder="Everyone"]');
  // Groups aren't theirs to list, so the group goes unnamed.
  await expect(alexEveryone.getByTestId("access-how")).toHaveText(
    "Directly (Can edit); Through a group (Can view but not see passwords)",
  );
  await expect(alexRow.locator('[data-testid="access-folder"][data-folder="Admins"]')).toHaveCount(0);
  await expect(poc.getByTestId("access-hidden-folders")).toContainText(
    "1 shared folder isn't shown, since you can't open it yourself.",
  );
  await alexRow.getByRole("button", { name: "Show item counts for Alex Rivera" }).click();
  await expect(alexEveryone.getByTestId("access-items")).toHaveText("2 items");

  await expect(poc).toHaveURL(/\/access$/);
  expect(refused).toEqual([]);

  await pocContext.close();
  await ownerContext.close();
});
