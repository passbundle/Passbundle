// Our own apps tell an organization's event log what someone does with its
// items, as the browser extension does (DESIGN.md, "Activity from the apps").
// The web vault makes an account, an organization (which keeps events, as
// every organization does on a server that doesn't enforce plans), a login
// in it, and a login of the person's own. Through the core's own calls (its
// interop tool, which tier 1 builds from passbundle-apps), the
// organization's login is viewed, its password shown and copied, and the
// person's own login the same; the core sends what waits. The
// organization's event log has the same events the extension sends for the
// same login (its request, sent here as the extension sends it), from the
// app's own kind of device, and nothing about the person's own login.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { expect, test, type Page } from "@playwright/test";

import { Api } from "./api/support";
import { core, coreTool, serverCertificate } from "./support/core";
import { newItem, signUp, webUserFor } from "./support/web";

test.skip(!coreTool && !process.env.CI, "KK_CORE_INTEROP isn't set; tier 1 builds the core's interop tool");

const VIEWED = 1107;
const PASSWORD_SHOWN = 1108;
const PASSWORD_COPIED = 1111;
/** Upstream's device types for the desktop apps: Windows, macOS, and Linux. */
const DESKTOP = [6, 7, 8];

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

/** A login made in the web vault, from the page given (a vault or an organization's). */
async function webLogin(page: Page, at: string, item: { name: string; username: string; password: string }) {
  await page.goto(at);
  await newItem(page, "Login");
  const dialog = page.getByRole("dialog", { name: "Add login" });
  await dialog.getByRole("textbox", { name: /Item name/ }).fill(item.name);
  await dialog.getByRole("textbox", { name: /Username/ }).fill(item.username);
  await dialog.getByLabel("Password", { exact: true }).fill(item.password);
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(dialog).toBeHidden();
  // Saving a new item opens its view.
  const view = page.getByRole("dialog", { name: "View Login" });
  await view.getByRole("button", { name: "Close" }).first().click();
  await expect(view).toBeHidden();
}

/** The web vault's own access token, from its latest API request. */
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

type Logged = {
  type: number;
  cipherId: string | null;
  organizationId: string | null;
  actingUserId: string | null;
  deviceType: number | null;
};

test("an organization's login viewed, shown, and copied in our apps shows in its event log as the extension's does", async ({
  page,
  request,
}, testInfo) => {
  test.setTimeout(180_000);
  const token = tokenOf(page);
  const user = webUserFor("core-activity", testInfo.repeatEachIndex);
  await signUp(page, user);
  await webLogin(page, "/#/vault", {
    name: "My own login",
    username: "me@example.test",
    password: "not-a-real-password-own",
  });
  const orgId = await createOrganization(page, "Contoso");
  await webLogin(page, `/#/organizations/${orgId}/vault`, {
    name: "Contoso login",
    username: "it@contoso.example.test",
    password: "not-a-real-password-contoso",
  });

  // In the app: each step noted for the organization's login, and sent.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pb-activity-"));
  const cert = await serverCertificate(dir);
  const steps = ["viewed", "shown:password", "copied:password"];
  const theirs = core(dir, cert, user, { action: "activity", item: "Contoso login", steps });
  expect(theirs.activity).toEqual({ id: expect.any(String), noted: [true, true, true], waiting: 3, sent: 3 });
  // The person's own login: nothing noted, nothing sent.
  const own = core(dir, cert, user, { action: "activity", item: "My own login", steps });
  expect(own.activity).toEqual({ id: expect.any(String), noted: [false, false, false], waiting: 0, sent: 0 });
  const itemId = theirs.activity!.id;
  const ownId = own.activity!.id;

  // What the extension sends when someone copies the same login's password
  // (upstream's EventCollectionService), with the web vault's own session.
  const api = new Api(request);
  const extension = await api.call(token(), "POST", "/events/collect", [
    { type: PASSWORD_COPIED, cipherId: itemId, organizationId: orgId, date: new Date().toISOString() },
  ]);
  expect(extension.status, JSON.stringify(extension.body)).toBe(200);

  const now = Date.now();
  const range = `start=${new Date(now - 3_600_000).toISOString()}&end=${new Date(now + 3_600_000).toISOString()}`;
  const log = await api.call(token(), "GET", `/api/organizations/${orgId}/events?${range}`);
  expect(log.status, JSON.stringify(log.body)).toBe(200);
  const events = log.body.data as Logged[];
  const about = events.filter((e) => e.cipherId === itemId);

  // The app's three, from the app's own kind of device.
  const fromApp = about.filter((e) => DESKTOP.includes(e.deviceType ?? -1));
  expect(fromApp.map((e) => e.type).sort()).toEqual([VIEWED, PASSWORD_SHOWN, PASSWORD_COPIED]);
  // The app's copy is the extension's event: the same type, item,
  // organization, and person; only the device differs.
  const appCopy = fromApp.find((e) => e.type === PASSWORD_COPIED)!;
  const extensionCopy = about.filter((e) => e.type === PASSWORD_COPIED && !DESKTOP.includes(e.deviceType ?? -1));
  expect(extensionCopy).toHaveLength(1);
  const shape = (e: Logged) => ({
    type: e.type,
    cipherId: e.cipherId,
    organizationId: e.organizationId,
    actingUserId: e.actingUserId,
  });
  expect(shape(appCopy)).toEqual(shape(extensionCopy[0]));
  expect(appCopy.organizationId).toBe(orgId);
  expect(appCopy.actingUserId).toEqual(expect.any(String));

  // Nothing about the person's own login.
  expect(events.filter((e) => e.cipherId === ownId)).toEqual([]);
  fs.rmSync(dir, { recursive: true, force: true });
});
