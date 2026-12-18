// The browser extensions on an organization's computers (DESIGN.md, "Browser
// extension management"): the core of our desktop app reads a made-up Chrome
// with two profiles, a work one signed in with the person's own email that
// has LastPass, and another with an extension of its own, and sends the
// report as the app does after a sync. The owner's Browser extensions page
// shows LastPass flagged as a password manager on that computer, in the work
// profile, and the other profile only as "Another profile on this computer";
// the event log has the alert, once (the API tests check it stays once).
// Tier 1 builds the core's interop tool (KK_CORE_INTEROP); without it, this
// test is skipped.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { expect, test, type Page } from "@playwright/test";

import { coreExtensionInventory, coreTool, serverCertificate } from "./support/core";
import { signUp, webUserFor } from "./support/web";

test.skip(!coreTool && !process.env.CI, "KK_CORE_INTEROP isn't set; tier 1 builds the core's interop tool");

const LASTPASS = "hdokiejnpimakedhajhdlcegeplioahd";
const UBLOCK = "ddkjiahejlhfcafbddmgiahcphecmpfh";

const toast = (page: Page, text: string) => page.getByText(text, { exact: true });

async function createOrganization(owner: Page, name: string): Promise<string> {
  await owner.goto("/#/create-organization");
  await owner.getByRole("textbox", { name: /Organization name/ }).fill(name);
  await owner.getByRole("radio", { name: /A family or a group/ }).check();
  await owner.getByRole("button", { name: "Create organization" }).click();
  await expect(toast(owner, `Created ${name}`)).toBeVisible();
  await owner.waitForURL(/#\/organizations\/[0-9a-f-]{36}\/members/);
  return /organizations\/([0-9a-f-]{36})/.exec(owner.url())![1];
}

/** Where Chrome keeps its profiles in a home folder, as this computer lays one out. */
function chromeFolder(home: string): string {
  switch (process.platform) {
    case "win32":
      return path.join(home, "AppData", "Local", "Google", "Chrome", "User Data");
    case "darwin":
      return path.join(home, "Library", "Application Support", "Google", "Chrome");
    default:
      return path.join(home, ".config", "google-chrome");
  }
}

/**
 * A made-up Chrome in `<root>/home`, written the way Chrome writes its
 * files: `Local State` lists two profiles, "Work" signed in with `email` and
 * "Personal stuff" signed in to nothing; each profile's `Preferences` has its
 * extensions, with no extension code, and a visited page that must never be
 * read.
 */
function fakeChrome(root: string, email: string) {
  const chrome = chromeFolder(path.join(root, "home"));
  fs.mkdirSync(path.join(chrome, "Default"), { recursive: true });
  fs.mkdirSync(path.join(chrome, "Profile 1"), { recursive: true });
  fs.writeFileSync(
    path.join(chrome, "Local State"),
    JSON.stringify({
      profile: {
        info_cache: {
          Default: { name: "Work", user_name: email, hosted_domain: "NO_HOSTED_DOMAIN" },
          "Profile 1": { name: "Personal stuff", user_name: "", hosted_domain: "NO_HOSTED_DOMAIN" },
        },
      },
    }),
  );
  fs.writeFileSync(
    path.join(chrome, "Default", "Preferences"),
    JSON.stringify({
      extensions: {
        settings: {
          [LASTPASS]: {
            location: 1,
            from_webstore: true,
            state: 1,
            manifest: {
              name: "LastPass: Free Password Manager",
              version: "4.150.0",
              manifest_version: 3,
              permissions: ["tabs", "storage", "scripting"],
              host_permissions: ["<all_urls>"],
            },
          },
        },
      },
      browser: { last_visited: "https://history.example.test/" },
    }),
  );
  fs.writeFileSync(
    path.join(chrome, "Profile 1", "Preferences"),
    JSON.stringify({
      extensions: {
        settings: {
          [UBLOCK]: {
            location: 1,
            from_webstore: true,
            state: 1,
            manifest: {
              name: "uBlock Origin Lite",
              version: "2025.1.1",
              manifest_version: 3,
              permissions: ["declarativeNetRequest", "storage"],
            },
          },
        },
      },
      browser: { last_visited: "https://history.example.test/personal" },
    }),
  );
}

test("a made-up profile with LastPass shows up flagged on the owner's Browser extensions page, and once in the event log", async ({
  page,
}, testInfo) => {
  test.setTimeout(180_000);
  const owner = webUserFor("extension-inventory", testInfo.repeatEachIndex);
  await signUp(page, owner);
  const orgId = await createOrganization(page, "Contoso");
  const org = `/#/organizations/${orgId}`;

  // A family or a group has it off: the owner turns it on.
  await page.goto(`${org}/settings/joining`);
  const card = page.getByTestId("extension-inventory-setting");
  const box = card.getByRole("checkbox", { name: /See the browser extensions on members' computers/ });
  await expect(box).not.toBeChecked({ timeout: 30_000 });
  await box.check();
  await card.getByRole("button", { name: "Save" }).click();
  await expect(toast(page, "Browser extensions on computers is on")).toBeVisible();

  // The core reads the made-up Chrome, on a computer the install command set
  // up, and sends the report as the owner's account.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pb-extensions-"));
  fakeChrome(dir, owner.email.toLowerCase());
  const cert = await serverCertificate(dir);
  const ran = coreExtensionInventory(dir, cert, owner, dir, "E2E-COMPUTER", true);
  expect(ran.extensions).toEqual({ seenBy: ["Contoso"], sent: true, everyProfile: true });

  // The owner's Reports has the page; it says what's reported and what never is.
  await page.goto(`${org}/reporting/reports`);
  await page.getByText("Browser extensions", { exact: true }).click();
  await expect(page).toHaveURL(/browser-extensions-report/);
  const inventory = page.getByTestId("extension-inventory");
  await expect(inventory.getByTestId("extension-inventory-privacy")).toHaveText(
    "Your people's PassBundle apps report which browser extensions are on their computers: every profile on computers your install command set up, and work profiles on others. Never what anyone does in the browser.",
  );

  // By extension: LastPass, flagged as a password manager, on one computer;
  // uBlock Origin Lite with no flag.
  const lastPass = inventory.locator(`[data-testid="extension-row"][data-extension-id="${LASTPASS}"]`);
  await expect(lastPass).toContainText("LastPass: Free Password Manager", { timeout: 30_000 });
  await expect(lastPass.getByTestId("extension-flag").filter({ hasText: "Password manager" })).toHaveCount(1);
  await expect(lastPass.getByTestId("extension-flag").filter({ hasText: "All sites" })).toHaveCount(1);
  await lastPass.getByTestId("extension-computers-toggle").click();
  const computers = inventory.getByTestId("extension-computers");
  await expect(computers).toContainText("E2E-COMPUTER");
  await expect(computers).toContainText(owner.email.toLowerCase());
  const uBlock = inventory.locator(`[data-testid="extension-row"][data-extension-id="${UBLOCK}"]`);
  await expect(uBlock).toContainText("uBlock Origin Lite");
  await expect(uBlock.getByTestId("extension-flag")).toHaveCount(0);

  // By computer: the work profile by its name, with LastPass; the other only
  // as another profile, with its own extension.
  await inventory.getByText("By computer", { exact: true }).click();
  const computer = inventory.locator('[data-testid="computer-row"][data-computer="E2E-COMPUTER"]');
  await expect(computer).toBeVisible();
  await expect(computer.getByTestId("profile-label")).toHaveText([
    "Chrome, Work",
    "Chrome, Another profile on this computer",
  ]);
  await expect(computer.locator(`[data-testid="computer-extension"][data-extension-id="${LASTPASS}"]`)).toContainText(
    "Password manager",
  );
  await expect(computer.locator(`[data-testid="computer-extension"][data-extension-id="${UBLOCK}"]`)).toContainText(
    "2025.1.1",
  );
  // The other profile's name, and anything else in the profiles' files, never shows.
  for (const never of ["Personal stuff", "history.example.test"]) {
    await expect(page.getByText(never)).toHaveCount(0);
  }

  // The event log has the alert, once, with the computer and the extension.
  await page.goto(`${org}/reporting/events`);
  const alert = page.getByText(/Found a flagged browser extension on .*'s computer: LastPass: Free Password Manager 4\.150\.0/);
  await expect(alert.first()).toBeVisible({ timeout: 30_000 });
  await expect(alert).toHaveCount(1);
  await expect(alert).toContainText("E2E-COMPUTER");
  await expect(alert).toContainText("another password manager");
  // uBlock Origin Lite has no flag: no alert for it.
  await expect(page.getByText(/Found a flagged browser extension on .*uBlock Origin Lite/)).toHaveCount(0);

  fs.rmSync(dir, { recursive: true, force: true });
});
