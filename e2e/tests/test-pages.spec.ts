// The website's test pages (site/pages/test/, site/README.md "Test pages"),
// with the real extension: on each page, what the page says to watch for,
// and the walk-through, PassBundle in 10 minutes (/test/start/), step by
// step as a new user would do it. The built site is served as Cloudflare
// serves it, headers and all (support/site-server.ts), as passbundle.com
// and as the test pages' other site (site.json, testPages.otherSite), which
// the browser here reaches on this machine. On every page, nothing leaves
// the page once it has loaded: no request at all, from the page or its
// frames (the extension's own frames aside).
import fs from "node:fs";
import path from "node:path";

import type { BrowserContext, Frame, Page } from "@playwright/test";

import { testPagesPort } from "../paths.mjs";

import { totp } from "./api/support";
import { addLogin, type DeepNode, hasElementDeep, hasNotificationBar, waitForExtensionScan } from "./support/autofill";
import {
  createAccount,
  expect,
  launchWithExtension,
  logInPopup,
  openPopup,
  test as extensionTest,
  userFor,
} from "./support/extension";
import { siteDir, startSiteServer, type SiteServer } from "./support/site-server";

const ORIGIN = "https://passbundle.com";
const OTHER_SITE: string = JSON.parse(fs.readFileSync(path.join(siteDir, "site.json"), "utf8")).testPages.otherSite;
// passbundle.com and the other site are this machine's site server; every
// other host fails to resolve, except the test server on 127.0.0.1.
const RULES = `--host-resolver-rules=MAP passbundle.com 127.0.0.1:${testPagesPort}, MAP ${new URL(OTHER_SITE).hostname} 127.0.0.1:${testPagesPort}, MAP * ~NOTFOUND, EXCLUDE 127.0.0.1`;

// The made-up details the index page suggests, and its authenticator key.
const DEMO = { email: "demo@example.com", password: "Demo-password-1", key: "JBSWY3DPEHPK3PXP" };
const NOTICE = "A test page. Nothing you type is sent anywhere. Use made-up details.";

const test = extensionTest.extend({
  context: async ({}, use) => {
    const { context, profile } = await launchWithExtension(RULES);
    await use(context);
    await context.close();
    fs.rmSync(profile, { recursive: true, force: true });
  },
});

test.describe.configure({ timeout: 300_000 });

let site: SiteServer;
test.beforeAll(async () => {
  site = await startSiteServer(Number(testPagesPort));
});
test.afterAll(async () => {
  await site?.close();
});

type Opened = { page: Page; sent: string[] };

/**
 * Opens a test page and keeps every request the page or its frames make
 * once it has loaded: the extension's own frames (its menu and prompts)
 * aside, there should be none. Checks it's a test page: the notice at the
 * top, and kept out of search engines. Dialogs are refused and kept.
 */
async function open(context: BrowserContext, address: string, dialogs: string[] = []): Promise<Opened> {
  const page = await context.newPage();
  const sent: string[] = [];
  let loaded = false;
  page.once("load", () => {
    loaded = true;
  });
  page.on("request", (request) => {
    if (!loaded || !/^https?:/.test(request.url())) return;
    let from = "";
    try {
      from = request.frame().url();
    } catch {
      // A request with no frame is still counted.
    }
    if (from.startsWith("chrome-extension:")) return;
    sent.push(`${request.method()} ${request.url()}`);
  });
  page.on("dialog", (dialog) => {
    dialogs.push(dialog.message());
    dialog.dismiss().catch(() => {});
  });
  await page.goto(`${ORIGIN}${address}`);
  await expect(page.locator(".test-notice").first()).toHaveText(NOTICE);
  await expect(page.locator('meta[name="robots"]')).toHaveAttribute("content", "noindex");
  return { page, sent };
}

/** Closes a test page, once nothing it did left it. */
async function close({ page, sent }: Opened) {
  expect(sent, `requests that left ${page.url()} after it loaded`).toEqual([]);
  await page.close();
}

/** The page's own words once a form is done. */
const doneSays = (page: Page, words: string) => expect(page.locator("#test-done")).toHaveText(new RegExp(`^\\s*${words.replace(/[()]/g, "\\$&")}\\s*Start over\\s*$`));

const isTotpCode = (n: DeepNode) => {
  const attrs = n.attributes ?? [];
  const i = attrs.indexOf("data-testid");
  return i >= 0 && attrs[i + 1] === "totp-code";
};

/** Whether the menu inside a field lists `text` (or a login's one-time code), within `timeout`. */
async function menuOffers(context: BrowserContext, page: Page, text: string, timeout: number) {
  return expect
    .poll(
      async () => {
        const list = page.frames().find((f) => f.url().endsWith("menu-list.html"));
        if (!list) return false;
        try {
          return await hasElementDeep(context, list, (n) => (n.nodeType === 3 && (n.nodeValue ?? "").includes(text)) || isTotpCode(n));
        } catch {
          return false;
        }
      },
      { timeout },
    )
    .toBe(true)
    .then(
      () => true,
      () => false,
    );
}

/**
 * Picks the first thing in the open menu with the keyboard. ArrowDown moves
 * focus into the menu asynchronously, so Enter waits until focus has left
 * the field (asked in the field's own document: a frame from another site
 * can't be looked into from the page). False when the menu never takes the
 * keyboard, as one that went with another field doesn't.
 */
async function pickFirst(page: Page, where: Page | Frame, field: string) {
  const focusLeftTheField = () =>
    where
      .locator(field)
      .evaluate((el) => (el.getRootNode() as Document | ShadowRoot).activeElement !== el || !el.ownerDocument.hasFocus());
  const took = await expect(async () => {
    if (!(await focusLeftTheField())) await page.keyboard.press("ArrowDown");
    await expect.poll(focusLeftTheField, { timeout: 1000 }).toBe(true);
  })
    .toPass({ timeout: 10_000 })
    .then(
      () => true,
      () => false,
    );
  if (took) await page.keyboard.press("Enter");
  return took;
}

/**
 * Clicks into a field, as a person does, and says whether its menu offers
 * `text` (a login's username, "Fill generated password", or a login's
 * one-time code) within `timeout`. If not at first, the field is left (a
 * click on the form's heading) and clicked again, so it gets focus anew:
 * the page may have put the cursor there before the extension saw it.
 */
async function openMenu(context: BrowserContext, page: Page, where: Page | Frame, field: string, text: string, timeout: number) {
  for (let attempt = 1; attempt <= 2; attempt++) {
    if (attempt > 1) await where.locator(".test-form:not([hidden]) :is(h1, h2)").first().click();
    await where.locator(field).click();
    if (await menuOffers(context, page, text, timeout / 2)) return true;
  }
  return false;
}

/** The words in each menu open on the page, read through the DevTools protocol (the menu is in a closed shadow root). */
async function menuWords(context: BrowserContext, page: Page): Promise<string[]> {
  const shown: string[] = [];
  for (const list of page.frames().filter((f) => f.url().endsWith("menu-list.html"))) {
    try {
      const cdp = await context.newCDPSession(list);
      const { root } = await cdp.send("DOM.getDocument", { depth: -1, pierce: true });
      const words: string[] = [];
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const stack: any[] = [root];
      while (stack.length) {
        const node = stack.shift();
        if (node.nodeType === 3 && (node.nodeValue ?? "").trim()) words.push(node.nodeValue.trim());
        stack.push(...(node.children ?? []), ...(node.shadowRoots ?? []), ...(node.contentDocument ? [node.contentDocument] : []));
      }
      shown.push(`"${words.join(" | ")}"`);
      await cdp.detach();
    } catch (error) {
      shown.push(`(unreadable: ${error instanceof Error ? error.message : String(error)})`);
    }
  }
  return shown;
}

/**
 * Where a field is, for a failure's message: its box, the window's height,
 * and what the page has at the field's center. The extension draws its menu
 * for, and fills, only fields it finds at their own center there.
 */
async function whereIs(where: Page | Frame, selector: string): Promise<string> {
  return where
    .locator(selector)
    .evaluate((el, selector) => {
      const box = el.getBoundingClientRect();
      const hit = el.ownerDocument.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
      const name = hit ? `${hit.tagName.toLowerCase()}${hit.id ? `#${hit.id}` : ""}` : "nothing";
      return `${selector} is at ${Math.round(box.top)} to ${Math.round(box.bottom)} px in a window ${innerHeight} px high, scrolled ${Math.round(scrollY)} px, with ${name} at its center`;
    }, selector)
    .catch((error: Error) => `${selector}: ${error.message}`);
}

/**
 * For a failure's message: the menus open on the page, where the field is,
 * and what the extension's background has for the focused field (upstream's
 * `self.bitwardenMain` debugging handle), with its frame's offset when it's
 * in a frame. Never throws: a report that failed would hide the failure it
 * was asked to explain.
 */
async function menuReport(context: BrowserContext, page: Page, where: Page | Frame, field: string): Promise<string> {
  const shown = await menuWords(context, page);
  const background = await context
    .serviceWorkers()[0]
    .evaluate(() => {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const overlay = (self as any).bitwardenMain?.overlayBackground;
      if (!overlay) return "no overlay background";
      const focused = overlay.focusedFieldData;
      const offsets = focused ? overlay.subFrameOffsetsForTab?.[focused.tabId] : undefined;
      return JSON.stringify({
        focused: focused
          ? {
              fillType: focused.inlineMenuFillType,
              accountCreation: focused.accountCreationFieldType,
              frameId: focused.frameId,
              rects: focused.focusedFieldRects,
            }
          : null,
        frameOffsets: offsets ? Object.fromEntries(offsets) : "none for this tab",
        buttonVisible: overlay.isInlineMenuButtonVisible,
        listVisible: overlay.isInlineMenuListVisible,
        filling: overlay.isFieldCurrentlyFilling,
        focusedNow: overlay.isFieldCurrentlyFocused,
      });
    })
    .catch((error: Error) => `unreadable: ${error.message}`);
  return `Menus on the page: ${shown.length}${shown.length ? `, showing ${shown.join(" and ")}` : ""}. ${await whereIs(where, field)}. The background: ${background}.`;
}

/**
 * Picks what the menu in a field offers for `text`, and waits for the field
 * to fill. On the page itself it first waits for the extension to have seen
 * the field, which a frame can't be asked. Returns what the menu showed, for
 * the messages of the checks that follow.
 */
async function fillFromMenu(context: BrowserContext, page: Page, where: Page | Frame, field: string, text: string) {
  if (where === page) await waitForExtensionScan(context, page, field.slice(1));
  if (!(await openMenu(context, page, where, field, text, 20_000))) {
    throw new Error(`the menu in ${field} on ${where.url()} didn't offer ${text}. ${await menuReport(context, page, where, field)}`);
  }
  const shown = (await menuWords(context, page)).join(" and ");
  if (!(await pickFirst(page, where, field))) throw new Error(`the menu in ${field} on ${where.url()} didn't take the keyboard`);
  await expect(where.locator(field)).not.toHaveValue("", { timeout: 5000 });
  return shown;
}

/**
 * A field filled as a step expects. When it isn't, the message says where
 * the field is and what the menu showed before the pick.
 */
async function expectFilled(where: Page | Frame, selector: string, value: string, menu: string) {
  await expect(where.locator(selector))
    .toHaveValue(value)
    .catch(async (error: Error) => {
      throw new Error(`${error.message}\n${await whereIs(where, selector)}. The menu showed: ${menu || "nothing"}.`);
    });
}

/**
 * What the save or update prompt on a page offers, from the extension's
 * background (upstream's `self.bitwardenMain` debugging handle): the password
 * it would save, and for an update, how many logins it would update.
 */
async function promptOffers(context: BrowserContext, page: Page): Promise<{ password: string | null; logins: number } | null> {
  return context.serviceWorkers()[0].evaluate(async (url) => {
    const tab = (await chrome.tabs.query({})).find((t) => t.url === url);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const queue: any[] = (self as any).bitwardenMain.notificationBackground.notificationQueue ?? [];
    const prompt = queue.find((n) => n.tab?.id === tab?.id);
    if (!prompt) return null;
    return { password: prompt.data?.newPassword ?? prompt.data?.password ?? null, logins: prompt.data?.cipherIds?.length ?? 0 };
  }, page.url());
}

/** The save or update prompt on a page, once it shows. */
async function savePrompt(page: Page) {
  await expect.poll(() => hasNotificationBar(page), { timeout: 10_000, message: `no save prompt on ${page.url()}` }).toBe(true);
  return page.frames().find((f) => f.url().includes("notification/bar.html"))!;
}

// Absence can only be checked over a window. A form sent without a request
// prompts about 1.5 seconds later (the extension's fallback when no request
// follows a submit); give it five.
async function expectNoPrompt(page: Page) {
  await page.waitForTimeout(5000);
  expect(hasNotificationBar(page), `a save prompt on ${page.url()}`).toBe(false);
}

/**
 * Calibration for the checks that nothing prompts: on the plain sign-in, a
 * new password for a saved login prompts. Up to three tries, each in a tab
 * then closed, as autofill.spec.ts does: the detector sometimes misses one
 * on its own.
 */
async function proveSaveDetectorWorks(context: BrowserContext, email: string) {
  for (let attempt = 1; attempt <= 3; attempt++) {
    const opened = await open(context, "/test/sign-in/");
    const { page } = opened;
    await waitForExtensionScan(context, page, "email");
    await page.locator("#email").fill(email);
    await page.locator("#password").fill(`Changed-password-${attempt}`);
    await page.getByRole("button", { name: "Sign in" }).click();
    const prompted = await expect
      .poll(() => hasNotificationBar(page), { timeout: 10_000 })
      .toBe(true)
      .then(
        () => true,
        () => false,
      );
    await close(opened);
    if (prompted) return;
  }
  throw new Error("No save prompt for a changed password on the sign-in test page in three tries: the detector isn't working.");
}

/** The logins the extension has for passbundle.com, not counting the trash. */
async function logins(context: BrowserContext): Promise<{ username: string; password: string }[]> {
  return context.serviceWorkers()[0].evaluate(async (url) => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const main = (self as any).bitwardenMain;
    const userId = await new Promise<string>((resolve) => {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const subscription = main.accountService.activeAccount$.subscribe((account: any) => {
        resolve(account?.id);
        queueMicrotask(() => subscription.unsubscribe());
      });
    });
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const ciphers: any[] = await main.cipherService.getAllDecryptedForUrl(url, userId);
    return ciphers
      .filter((c) => c.deletedDate == null)
      .map((c) => ({ username: c.login?.username ?? "", password: c.login?.password ?? "" }))
      .sort((a, b) => a.username.localeCompare(b.username));
  }, `${ORIGIN}/test/`);
}

/**
 * Adds logins in the web vault, one after another. The vault opens each
 * login it saves; it's closed before the next, as fill-picker.spec.ts does,
 * or the next one's Add button is under it.
 */
async function addLogins(web: Page, logins: Parameters<typeof addLogin>[1][]) {
  for (const login of logins) {
    await addLogin(web, login);
    const view = web.getByRole("dialog", { name: "View Login" });
    await view.getByRole("button", { name: "Close" }).first().click();
    await expect(view).toBeHidden();
  }
}

const frameIn = async (page: Page, selector: string) => (await page.locator(selector).elementHandle())!.contentFrame() as Promise<Frame>;

test("PassBundle in 10 minutes, step by step, with the extension", async ({ context, extensionId }, testInfo) => {
  const user = userFor("test-pages-start", testInfo.repeatEachIndex);
  await (await createAccount(context, user)).close();

  // The walk-through: one step at a time, Next and Back as each step's own
  // address, and each step's page as the steps below use it.
  const start = await open(context, "/test/start/");
  const steps = start.page.locator("section.test-step");
  await expect(steps).toHaveCount(8);
  await expect(start.page.locator("#step-1")).toBeVisible();
  await expect(start.page.locator("#step-2")).toBeHidden();
  await expect(start.page.getByText("On a projector, sign in to a throwaway PassBundle account, not your own.")).toBeVisible();
  await start.page.getByRole("link", { name: "Next: make a practice login" }).click();
  await expect(start.page.locator("#step-2")).toBeVisible();
  await expect(start.page.locator("#step-1")).toBeHidden();
  await start.page.getByRole("link", { name: "Back" }).click();
  await expect(start.page.locator("#step-1")).toBeVisible();
  const pageOf = (step: number) => start.page.locator(`#step-${step} ol a`).first().getAttribute("href");
  expect([await pageOf(2), await pageOf(3), await pageOf(4), await pageOf(5), await pageOf(6)]).toEqual([
    "/test/sign-up/",
    "/test/sign-in/",
    "/test/two-step-code/",
    "/test/sign-up/",
    "/test/change-password/",
  ]);
  // The practice login's details, as step 2 shows them, and step 6's new password.
  const [email, password] = await start.page.locator("#step-2 dd").allTextContents();
  expect(email).toBe("practice@example.com");
  const newPassword = "Practice-password-2";
  await expect(start.page.locator("#step-6")).toContainText(`Type ${newPassword} in New password`);
  await close(start);

  // 1. The extension is there and unlocked: its popup shows the vault.
  const popup = await openPopup(context, extensionId);
  await logInPopup(popup, user);

  // 2. A practice login, saved from the prompt on the sign-up page.
  {
    const opened = await open(context, "/test/sign-up/");
    const { page } = opened;
    await waitForExtensionScan(context, page, "email");
    await page.getByLabel("Email").fill(email);
    await page.getByLabel("Password", { exact: true }).fill(password);
    await page.getByLabel("Confirm password").fill(password);
    await page.getByRole("button", { name: "Create account" }).click();
    await doneSays(page, "Account created (nothing was sent)");
    const bar = await savePrompt(page);
    expect(await promptOffers(context, page)).toEqual({ password, logins: 0 });
    await bar.getByRole("button", { name: "Save", exact: true }).click();
    await expect(bar.getByText("Login saved", { exact: true })).toBeVisible();
    await expect.poll(() => logins(context)).toEqual([{ username: email, password }]);
    await close(opened);
  }

  // 3. Signed in with it, from the menu in the Email box, and nothing to save.
  {
    const opened = await open(context, "/test/sign-in/");
    const { page } = opened;
    const menu = await fillFromMenu(context, page, page, "#email", email);
    await expectFilled(page, "#email", email, menu);
    await expectFilled(page, "#password", password, menu);
    await page.getByRole("button", { name: "Sign in" }).click();
    await doneSays(page, "Signed in (nothing was sent)");
    await expectNoPrompt(page);
    await close(opened);
  }

  // 4. The two-step code page: signed in from the menu, the code box never
  // gets the password (the practice login has no authenticator key, so
  // nothing at all), and the code typed there is never offered for saving.
  {
    const opened = await open(context, "/test/two-step-code/");
    const { page } = opened;
    await fillFromMenu(context, page, page, "#email", email);
    await page.getByRole("button", { name: "Sign in" }).click();
    const code = page.locator("#code");
    await expect(code).toBeVisible();
    if (await openMenu(context, page, page, "#code", email, 8000)) {
      await pickFirst(page, page, "#code");
      await page.waitForTimeout(1000);
    }
    await expect(code).toHaveValue("");
    await code.fill("123456");
    await page.getByRole("button", { name: "Verify" }).click();
    await doneSays(page, "Signed in (nothing was sent)");
    await expectNoPrompt(page);
    await close(opened);
  }

  // 5. A password the page's rules accept, from the menu in the Password box,
  // in both boxes. Not sent. The clients' generated-saves branch saves a
  // generated password the moment it's filled, before the form is sent; when
  // it lands, this step leaves a login behind, and step 6's count of the
  // site's logins has to allow for it.
  {
    const opened = await open(context, "/test/sign-up/");
    const { page } = opened;
    const menu = await fillFromMenu(context, page, page, "#new-password", "Fill generated password");
    const made = await page.locator("#new-password").inputValue();
    expect(made).toMatch(/^.{12,64}$/);
    expect(made).toMatch(/[A-Z]/);
    expect(made).toMatch(/[a-z]/);
    expect(made).toMatch(/[0-9]/);
    await expectFilled(page, "#confirm-password", made, menu);
    await expect(page.locator('#password-rules li[data-met="yes"]')).toHaveCount(4);
    await close(opened);
  }

  // 6. The practice password changed: the update goes to the practice login,
  // and there's still one.
  {
    const opened = await open(context, "/test/change-password/");
    const { page } = opened;
    await page.getByLabel("Email").fill(email);
    const menu = await fillFromMenu(context, page, page, "#current-password", email);
    await expectFilled(page, "#email", email, menu);
    await expectFilled(page, "#current-password", password, menu);
    await expect(page.locator("#new-password")).toHaveValue("");
    await expect(page.locator("#confirm-password")).toHaveValue("");
    await page.getByLabel("New password", { exact: true }).fill(newPassword);
    await page.getByLabel("Confirm new password").fill(newPassword);
    await page.getByRole("button", { name: "Change password" }).click();
    await doneSays(page, "Password changed (nothing was sent)");
    const bar = await savePrompt(page);
    expect(await promptOffers(context, page)).toEqual({ password: newPassword, logins: 1 });
    await bar.getByRole("button", { name: /^Update/ }).click();
    await expect(bar.getByText("Login updated", { exact: true })).toBeVisible();
    await expect.poll(() => logins(context)).toEqual([{ username: email, password: newPassword }]);
    await close(opened);
  }

  // 7. Work and personal passwords: words only.
  {
    const again = await open(context, "/test/start/#step-7");
    await expect(again.page.locator("#step-7")).toBeVisible();
    await expect(again.page.locator("#step-6")).toBeHidden();
    await expect(again.page.locator("#step-7")).toContainText("personal PassBundle account that only you can see");
    await close(again);
  }

  // 8. The practice login deleted from the popup: the trash can at the bottom
  // of the item, then Yes.
  await popup.reload();
  await popup.locator("#allItems bit-item").filter({ hasText: email }).getByText(email).click();
  await popup.getByRole("button", { name: "Delete", exact: true }).click();
  await popup.getByRole("dialog", { name: "Delete item" }).getByRole("button", { name: "Yes" }).click();
  await expect(popup.getByText("Item sent to trash", { exact: true })).toBeVisible();
  await expect.poll(() => logins(context)).toEqual([]);
});

test("the sign-in pages fill where they should and nowhere else: plain, email first, a PIN, frames, and late", async ({ context, extensionId }, testInfo) => {
  const user = userFor("test-pages-fill", testInfo.repeatEachIndex);
  const web = await createAccount(context, user);
  await addLogin(web, { name: "Demo login", username: DEMO.email, password: DEMO.password, uri: ORIGIN });
  await web.close();
  await logInPopup(await openPopup(context, extensionId), user);

  // The index: the made-up details it suggests are the ones used here.
  {
    const index = await open(context, "/test/");
    await expect(index.page.locator(".test-details")).toContainText(DEMO.email);
    await expect(index.page.locator(".test-details")).toContainText(DEMO.password);
    await expect(index.page.locator("main")).toContainText(DEMO.key);
    await expect(index.page.locator(".test-list li")).toHaveCount(10);
    await close(index);
  }

  // A plain sign-in.
  {
    const opened = await open(context, "/test/sign-in/");
    const { page } = opened;
    const menu = await fillFromMenu(context, page, page, "#email", DEMO.email);
    await expectFilled(page, "#email", DEMO.email, menu);
    await expectFilled(page, "#password", DEMO.password, menu);
    await page.getByRole("button", { name: "Sign in" }).click();
    await doneSays(page, "Signed in (nothing was sent)");
    await close(opened);
  }

  // Email first, then the password on the next page.
  {
    const opened = await open(context, "/test/email-first/");
    const { page } = opened;
    await fillFromMenu(context, page, page, "#email", DEMO.email);
    await expect(page.locator("#email")).toHaveValue(DEMO.email);
    await page.getByRole("button", { name: "Next" }).click();
    await expect(page.locator("#password")).toBeVisible();
    await expect(page.locator("[data-echo=email]")).toHaveText(DEMO.email);
    const menu = await fillFromMenu(context, page, page, "#password", DEMO.email);
    await expectFilled(page, "#password", DEMO.password, menu);
    await page.getByRole("button", { name: "Sign in" }).click();
    await doneSays(page, "Signed in (nothing was sent)");
    await close(opened);
  }

  // A PIN beside the password: the PIN box stays empty, and the PIN typed
  // there isn't offered as a password.
  {
    const opened = await open(context, "/test/pin/");
    const { page } = opened;
    const menu = await fillFromMenu(context, page, page, "#email", DEMO.email);
    await expectFilled(page, "#email", DEMO.email, menu);
    await expectFilled(page, "#password", DEMO.password, menu);
    await page.waitForTimeout(500);
    await expect(page.locator("#pin")).toHaveValue("");
    await page.getByLabel("Security PIN").fill("1234");
    await page.getByRole("button", { name: "Sign in" }).click();
    await doneSays(page, "Signed in (nothing was sent)");
    await expectNoPrompt(page);
    await close(opened);
  }

  // Frames: the one from this site fills; the same form from the other site
  // gets nothing, whether its menu offers the login or not. If it does and
  // the login is picked, the extension asks first, and the test says no.
  {
    const dialogs: string[] = [];
    const opened = await open(context, "/test/frames/", dialogs);
    const { page } = opened;
    await expect(page.locator("[data-same-site]")).toBeHidden();
    const thisSite = await frameIn(page, "#this-site");
    const otherSite = await frameIn(page, "#other-site");
    expect(new URL(otherSite.url()).origin).toBe(OTHER_SITE);
    await expect(thisSite.locator("[data-host]")).toHaveText("passbundle.com");
    await expect(otherSite.locator("[data-host]")).toHaveText(new URL(OTHER_SITE).hostname);
    const menu = await fillFromMenu(context, page, thisSite, "#email", DEMO.email);
    await expectFilled(thisSite, "#email", DEMO.email, menu);
    await expectFilled(thisSite, "#password", DEMO.password, menu);

    if (await openMenu(context, page, otherSite, "#email", DEMO.email, 12_000)) {
      await pickFirst(page, otherSite, "#email");
    }
    await page.waitForTimeout(2000);
    await expect(otherSite.locator("#email")).toHaveValue("");
    await expect(otherSite.locator("#password")).toHaveValue("");
    for (const asked of dialogs) expect(asked).toMatch(/different domain/i);
    testInfo.annotations.push({ type: "the other site's frame", description: dialogs.length ? `asked: ${dialogs.join(" / ")}` : "the menu didn't offer the login there" });
    await close(opened);
  }

  // A sign-in drawn after the page loads, with no request.
  {
    const opened = await open(context, "/test/late-sign-in/");
    const { page } = opened;
    await expect(page.locator("#email")).toBeVisible({ timeout: 10_000 });
    const menu = await fillFromMenu(context, page, page, "#email", DEMO.email);
    await expectFilled(page, "#password", DEMO.password, menu);
    await page.getByRole("button", { name: "Sign in" }).click();
    await doneSays(page, "Signed in (nothing was sent)");
    await close(opened);
  }
});

// Is it the test pages' headers that keep the menu from drawing on some of
// them? The corpus's plain sign-in (fixtures/autofill/simple-login.html),
// served as passbundle.com as the fixture server serves it, with no headers,
// and with exactly the headers a test page gets (the CSP, X-Frame-Options,
// and the rest; support/site-server.ts): the menu has to draw in the
// username field and fill the login both ways. And the window's height: the
// sign-up page's Confirm password box is below a 720-pixel window, and the
// extension fills only fields it finds at their own center, which a point
// below the window never is; in a window tall enough to show the whole
// form, the generated password has to go in both boxes.
test("the menu draws and fills on a corpus page with and without the test pages' headers, and a sign-up fills both password boxes when the window shows them", async ({ context, extensionId }, testInfo) => {
  const user = userFor("test-pages-headers", testInfo.repeatEachIndex);
  const web = await createAccount(context, user);
  await addLogin(web, { name: "Demo login", username: DEMO.email, password: DEMO.password, uri: ORIGIN });
  await web.close();
  await logInPopup(await openPopup(context, extensionId), user);

  const results: string[] = [];
  for (const headers of ["none", "test-pages"] as const) {
    const page = await context.newPage();
    const response = await page.goto(`${ORIGIN}/corpus/simple-login.html${headers === "test-pages" ? "?headers=test-pages" : ""}`);
    const csp = response?.headers()["content-security-policy"] ?? "";
    if (headers === "test-pages") expect(csp, "the test pages' CSP").toContain("default-src 'none'");
    else expect(csp, "no CSP").toBe("");
    await waitForExtensionScan(context, page, "username");
    const drawn = await openMenu(context, page, page, "#username", DEMO.email, 20_000);
    let filled = false;
    if (drawn && (await pickFirst(page, page, "#username"))) {
      filled = await expect(page.locator("#password"))
        .toHaveValue(DEMO.password)
        .then(
          () => true,
          () => false,
        );
    }
    const report = drawn && filled ? "" : ` ${await menuReport(context, page, page, "#username")}`;
    results.push(`${headers === "none" ? "No headers" : `The test pages' headers (CSP ${csp})`}: menu ${drawn ? "drawn" : "not drawn"}, ${filled ? "filled" : "not filled"}.${report}`);
    await page.close();
  }

  // The sign-up page in a window that shows the whole form.
  const opened = await open(context, "/test/sign-up/");
  const { page } = opened;
  await page.setViewportSize({ width: 1280, height: 1200 });
  const menu = await fillFromMenu(context, page, page, "#new-password", "Fill generated password");
  await page.waitForTimeout(1000);
  const made = await page.locator("#new-password").inputValue();
  const confirm = await page.locator("#confirm-password").inputValue();
  results.push(
    `Sign-up in a window 1200 px high: Confirm password ${confirm === made ? "has the generated password" : `has "${confirm}"`}. ${await whereIs(page, "#confirm-password")}. The menu showed: ${menu}.`,
  );

  testInfo.annotations.push({ type: "the menu, the headers, and the window", description: results.join("\n") });
  console.log(results.join("\n"));
  expect(results.slice(0, 2).filter((r) => !r.includes("menu drawn, filled.")), "the corpus page's menu, without and with the test pages' headers").toEqual([]);
  expect(confirm, "Confirm password in a window that shows it").toBe(made);
  await close(opened);
});

test("on the code pages, a code box gets the login's one-time code and never its password, and a code is never offered for saving", async ({ context, extensionId }, testInfo) => {
  const user = userFor("test-pages-codes", testInfo.repeatEachIndex);
  const web = await createAccount(context, user);
  await addLogin(web, { name: "Demo login", username: DEMO.email, password: DEMO.password, uri: ORIGIN, totp: DEMO.key });
  await web.close();
  await logInPopup(await openPopup(context, extensionId), user);
  await proveSaveDetectorWorks(context, DEMO.email);
  /** The login's code in the 30 seconds `from` started in, or in the next. */
  const codes = (from: number) => [totp(DEMO.key, from), totp(DEMO.key, Date.now())];

  // Signed in, then the code page: tagged as a code box, then masked as a
  // password box is. What main does today: the box never gets the password,
  // and the code is never offered for saving. Whether the menu in the box
  // offers the login's one-time code isn't asserted: that comes with
  // passbundle-clients#182 (branch code-field-menu, meta #370). When it
  // lands, require `offered` on both pages here, and in the box beside the
  // password below, and the pages can say the code box gets the code.
  for (const address of ["/test/two-step-code/", "/test/masked-code/"]) {
    const opened = await open(context, address);
    const { page } = opened;
    const menu = await fillFromMenu(context, page, page, "#email", DEMO.email);
    await expectFilled(page, "#password", DEMO.password, menu);
    await page.getByRole("button", { name: "Sign in" }).click();
    const box = page.locator("#code");
    await expect(box).toBeVisible();
    await page.waitForTimeout(1000);
    expect(await box.inputValue(), `${address}: the code box before anything is picked`).not.toBe(DEMO.password);
    const from = Date.now();
    const offered = await openMenu(context, page, page, "#code", DEMO.email, 8000);
    testInfo.annotations.push({ type: `the menu in the code box on ${address}`, description: offered ? "offered the login" : "offered nothing" });
    if (offered && (await pickFirst(page, page, "#code"))) await page.waitForTimeout(1500);
    expect(["", ...codes(from)], `${address}: the code box holds the login's code or nothing`).toContain(await box.inputValue());
    if ((await box.inputValue()) === "") await box.fill("123456");
    await expect(page.locator("#password")).toHaveValue(DEMO.password);
    await page.getByRole("button", { name: "Verify" }).click();
    await doneSays(page, "Signed in (nothing was sent)");
    await expectNoPrompt(page);
    await close(opened);
  }

  // A password and a code box on one page: the password in the password
  // box, the code in the code box, and nothing to save.
  {
    const opened = await open(context, "/test/password-and-code/");
    const { page } = opened;
    const box = page.locator("#code");
    const from = Date.now();
    const menu = await fillFromMenu(context, page, page, "#email", DEMO.email);
    await expectFilled(page, "#email", DEMO.email, menu);
    await expectFilled(page, "#password", DEMO.password, menu);
    // A sign-in fill may put the code in too, as upstream's does; never the password.
    await page.waitForTimeout(1000);
    expect(["", ...codes(from)]).toContain(await box.inputValue());
    await box.fill("");
    const pickedAt = Date.now();
    // What picking the login in the code box does comes with
    // passbundle-clients#182 (above); today, whatever it fills, the code box
    // never gets the password, and it's the code or nothing.
    if ((await openMenu(context, page, page, "#code", DEMO.email, 8000)) && (await pickFirst(page, page, "#code"))) {
      await page.waitForTimeout(1500);
      expect(["", ...codes(pickedAt)], "the code box after picking the login there").toContain(await box.inputValue());
    }
    await expect(page.locator("#password")).toHaveValue(DEMO.password);
    if ((await box.inputValue()) === "") await box.fill("123456");
    await page.getByRole("button", { name: "Sign in" }).click();
    await doneSays(page, "Signed in (nothing was sent)");
    await expectNoPrompt(page);
    await close(opened);
  }
});

test("sign-up makes a password to the page's rules and saves it, and a password change updates the right login without a second one", async ({ context, extensionId }, testInfo) => {
  const user = userFor("test-pages-save", testInfo.repeatEachIndex);
  const web = await createAccount(context, user);
  await addLogins(web, [
    { name: "Demo login", username: DEMO.email, password: DEMO.password, uri: ORIGIN },
    { name: "Second login", username: "second@example.com", password: "Second-password-1", uri: ORIGIN },
  ]);
  await web.close();
  await logInPopup(await openPopup(context, extensionId), user);

  // Sign-up: the password made in the Password box meets the page's rules,
  // goes in both boxes, and is the one offered for saving when the form is
  // sent, as main does today. With the clients' generated-saves branch, a
  // generated password is saved the moment it's filled, before the form is
  // sent; then the prompt here no longer offers a save, and this part checks
  // the login saved at the fill instead. Its rules are ones the menu's usual
  // password meets: that branch also makes it follow a form's own rules.
  {
    const opened = await open(context, "/test/sign-up/");
    const { page } = opened;
    await waitForExtensionScan(context, page, "email");
    await page.getByLabel("Email").fill("new@example.com");
    const menu = await fillFromMenu(context, page, page, "#new-password", "Fill generated password");
    const made = await page.locator("#new-password").inputValue();
    for (const rule of [/^.{12,64}$/, /[A-Z]/, /[a-z]/, /[0-9]/]) expect(made).toMatch(rule);
    await expectFilled(page, "#confirm-password", made, menu);
    await expect(page.locator('#password-rules li[data-met="yes"]')).toHaveCount(4);
    await page.getByRole("button", { name: "Create account" }).click();
    await doneSays(page, "Account created (nothing was sent)");
    const bar = await savePrompt(page);
    expect(await promptOffers(context, page)).toEqual({ password: made, logins: 0 });
    await bar.getByRole("button", { name: "Save", exact: true }).click();
    await expect(bar.getByText("Login saved", { exact: true })).toBeVisible();
    await expect
      .poll(() => logins(context))
      .toEqual([
        { username: DEMO.email, password: DEMO.password },
        { username: "new@example.com", password: made },
        { username: "second@example.com", password: "Second-password-1" },
      ]);
    await close(opened);
  }

  // Change password for the second of the site's logins, typed: the update
  // goes to that one, the others stay as they were, and none is added.
  {
    const opened = await open(context, "/test/change-password/");
    const { page } = opened;
    await waitForExtensionScan(context, page, "email");
    await page.getByLabel("Email").fill("second@example.com");
    await page.getByLabel("Current password").fill("Second-password-1");
    await page.getByLabel("New password", { exact: true }).fill("Second-password-2");
    await page.getByLabel("Confirm new password").fill("Second-password-2");
    await page.getByRole("button", { name: "Change password" }).click();
    await doneSays(page, "Password changed (nothing was sent)");
    const bar = await savePrompt(page);
    expect(await promptOffers(context, page)).toEqual({ password: "Second-password-2", logins: 1 });
    await expect(bar.getByRole("button", { name: /^Update/ })).toHaveCount(1);
    await bar.getByRole("button", { name: /^Update/ }).click();
    await expect(bar.getByText("Login updated", { exact: true })).toBeVisible();
    await expect
      .poll(() => logins(context))
      .toEqual([
        { username: DEMO.email, password: DEMO.password },
        { username: "new@example.com", password: expect.any(String) },
        { username: "second@example.com", password: "Second-password-2" },
      ]);
    await close(opened);
  }
});
