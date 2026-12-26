// Two-step login for admins in the browser extension (DESIGN.md, "Straight to
// set-up", "Two-step login for admins"): the extension doesn't set it up. An
// owner who hasn't set it up turns the rule on for her own organization with
// her web vault and the extension both open: the web vault goes straight to
// set-up, and the extension signs out and says who requires it. Signing in
// there again before it's set up says that it's set up in the web vault, which
// it offers to open. Once she has set it up, the web vault goes on into her
// vault, without signing in again, and the extension signs in with it.
import type { BrowserContext, Page } from "@playwright/test";

import { totp } from "./api/support";
import { createAccount, expect, logInPopup, openPopup, serverUrl, test, type User, userFor } from "./support/extension";
import { confirmWithPassword } from "./support/web";

/** The popup opened again after it signed out, signing in up to the answer: it keeps the server she chose. */
async function signInAgain(context: BrowserContext, extensionId: string, user: User): Promise<Page> {
  const popup = await openPopup(context, extensionId);
  await popup.goto(`chrome-extension://${extensionId}/popup/index.html#/login`);
  await popup.getByLabel(/Email address/).fill(user.email);
  await popup.getByRole("button", { name: "Continue" }).click();
  await popup.getByRole("textbox", { name: /Master password/ }).fill(user.password);
  await popup.getByRole("button", { name: "Sign in", exact: true }).click();
  return popup;
}

test("an owner who turns on two-step login for admins without having it goes straight to setting it up, and the extension says why it signed out", async ({
  context,
  extensionId,
}, testInfo) => {
  test.setTimeout(240_000);
  const user = userFor("ext-two-step-owner", testInfo.repeatEachIndex);
  // Someone without two-step login: a business, which requires it of its
  // owners and admins, asks them to set it up first (first-run.spec.ts), so
  // they make a group and require it of its admins themselves.
  const web = await createAccount(context, user);
  await web.goto(`${serverUrl}/#/create-organization`);
  await web.getByRole("textbox", { name: /Organization name/ }).fill("Contoso Clinic");
  await web.getByRole("radio", { name: /A family or a group/ }).check();
  await web.getByRole("button", { name: "Create organization" }).click();
  await web.waitForURL(/#\/organizations\/[0-9a-f-]{36}\/members/);
  const org = web.url().replace(/\/members.*$/, "");
  const popup = await openPopup(context, extensionId);
  await logInPopup(popup, user);
  // Signing out starts the whole extension again. One loaded from the command
  // line doesn't come back from that, so the test turns it off first (as
  // biometric-unlock.spec.ts does).
  await context.serviceWorkers()[0].evaluate(() => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (self as any).bitwardenMain.processReloadService.reloadProcess = async () => {};
  });

  const pages: string[] = [];
  web.on("framenavigated", (frame) => {
    if (frame === web.mainFrame()) {
      pages.push(frame.url());
    }
  });
  await web.goto(`${org}/settings/joining`);
  const card = web.getByTestId("admin-two-step");
  await card.getByRole("checkbox", { name: "Require two-step login for admins" }).check();
  await card.getByRole("button", { name: "Save" }).click();
  await confirmWithPassword(web, user.password);

  // The same page goes to set-up, with no sign-out.
  await web.waitForURL(/#\/two-step-setup/, { timeout: 30_000 });
  await expect(web.getByTestId("two-step-setup-why")).toContainText("Two-step login is required at Contoso Clinic");

  // The extension signed out, and says why.
  await expect(popup.getByTestId("keykeeper-signed-out")).toHaveText(
    "Contoso Clinic requires two-step login. Sign in again to set it up.",
    { timeout: 30_000 },
  );
  await popup.close();

  // Signing in there first says where it's set up.
  const again = await signInAgain(context, extensionId, user);
  const dialog = again.getByRole("dialog", { name: /Set up two-step login/ });
  await expect(dialog).toBeVisible({ timeout: 30_000 });
  await expect(dialog).toContainText("Two-step login is required at Contoso Clinic, so sign in to the web vault");
  await expect(dialog).toContainText(serverUrl);
  // Nothing signed in.
  await expect(again.getByRole("heading", { name: /Items/ })).toHaveCount(0);
  const opened = context.waitForEvent("page");
  await dialog.getByRole("button", { name: "Open the web vault" }).click();
  const another = await opened;
  expect(another.url()).toContain("127.0.0.1");
  await another.close();
  await again.close();

  // Set up where she was, and on into her vault. The page may ask for the
  // master password: it was typed in this page a while ago.
  const password = web.getByTestId("two-step-setup-password");
  if (await password.isVisible()) {
    await password.fill(user.password);
  }
  await web.getByTestId("two-step-setup-authenticator").click();
  const key = (await web.getByTestId("two-step-setup-key").innerText()).trim();
  await web.getByTestId("two-step-setup-code").fill(totp(key));
  await web.getByRole("button", { name: "Turn on" }).click();
  await expect(web.getByTestId("two-step-setup-done")).toBeVisible();
  await web.getByTestId("two-step-setup-continue").click();
  await web.waitForURL(/#\/vault/, { timeout: 30_000 });
  await expect(web).toHaveTitle(/^Items/);
  expect(
    pages.filter((url) => /#\/(login|lock|2fa)/.test(url)),
    "never the sign-in page",
  ).toEqual([]);

  // And the extension signs in with it.
  const last = await signInAgain(context, extensionId, user);
  await last.getByRole("textbox", { name: /Verification code/ }).fill(totp(key, Date.now() + 30_000));
  await last.getByRole("button", { name: "Continue" }).click();
  await expect(last.getByRole("heading", { name: /Items/ }).first()).toBeVisible({ timeout: 30_000 });
});
