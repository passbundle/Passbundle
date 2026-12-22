// Helpers for autofill tests: reading the extension's background state,
// finding its frames, and creating items through the web vault.
import type { BrowserContext, Frame, Page } from "@playwright/test";

import { expect } from "./extension";
import { newItem } from "./web";

// The extension scans a page shortly after it loads and only then watches for
// a form submission. People take longer than that to start typing; tests
// don't, and a test that submits before the scan misses the very behavior it
// checks. So tests ask the extension's background (through upstream's own
// `self.bitwardenMain` debugging handle) whether it has scanned this page,
// including the field about to be typed into, and is watching the tab.
export async function waitForExtensionScan(context: BrowserContext, page: Page, fieldId: string) {
  const worker = context.serviceWorkers()[0];
  const url = page.url();
  await expect
    .poll(
      () =>
        worker.evaluate(
          async ({ url, fieldId }) => {
            const tab = (await chrome.tabs.query({})).find((t) => t.url === url);
            // eslint-disable-next-line @typescript-eslint/no-explicit-any
            const main = (self as any).bitwardenMain;
            if (!tab?.id || !main) return false;
            const details = main.overlayBackground.pageDetailsForTab[tab.id]?.get(0)?.details;
            const scanned = details?.fields?.some((f: { htmlID?: string }) => f.htmlID === fieldId);
            const watched = main.overlayNotificationsBackground.websiteOriginsWithFields.has(tab.id);
            return Boolean(scanned && watched);
          },
          { url, fieldId },
        ),
      { timeout: 15_000 },
    )
    .toBe(true);
}

// The id of the code field on each code-page fixture.
export const codeFieldId: Record<string, string> = {
  "otp-tagged.html": "code",
  "otp-masked.html": "otp",
  "otp-bare.html": "f1",
};

export const hasNotificationBar = (page: Page) =>
  page.frames().some((f) => f.url().includes("notification/bar.html"));

/**
 * What the save or update prompt on a page offers: the password it would save,
 * from the extension's background (through upstream's `self.bitwardenMain`
 * debugging handle), or null when the page has no prompt waiting.
 */
export async function offeredPassword(context: BrowserContext, page: Page): Promise<string | null> {
  const worker = context.serviceWorkers()[0];
  return worker.evaluate(async (url) => {
    const tab = (await chrome.tabs.query({})).find((t) => t.url === url);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const queue: any[] = (self as any).bitwardenMain.notificationBackground.notificationQueue ?? [];
    const prompt = queue.find((n) => n.tab?.id === tab?.id);
    return prompt?.data?.newPassword ?? prompt?.password ?? null;
  }, page.url());
}

/**
 * For a failure's message: what the save prompt shows, whether the background
 * still has the prompt's login waiting (a save never got there), and how many
 * logins the extension has for the page's site (a save did).
 */
export async function savePromptReport(context: BrowserContext, page: Page, bar: Frame): Promise<string> {
  const shows = await bar
    .locator("body")
    .innerText()
    .then((text) => `The prompt shows: ${text.replace(/\s+/g, " ").trim() || "nothing"}.`)
    .catch(() => "The prompt is gone.");
  // Never throws: a report that failed would hide the failure it was asked to explain.
  const background = await context
    .serviceWorkers()[0]
    ?.evaluate(async (url) => {
      const tab = (await chrome.tabs.query({})).find((t) => t.url === url);
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const main = (self as any).bitwardenMain;
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const queue: any[] = main.notificationBackground.notificationQueue ?? [];
      const userId = await new Promise<string>((resolve) => {
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        const subscription = main.accountService.activeAccount$.subscribe((account: any) => {
          resolve(account?.id);
          queueMicrotask(() => subscription.unsubscribe());
        });
      });
      return {
        waiting: queue.some((n) => n.tab?.id === tab?.id),
        logins: (await main.cipherService.getAllDecryptedForUrl(url, userId)).length,
      };
    }, page.url())
    .then(
      ({ waiting, logins }) =>
        `Its login ${waiting ? "still waits to be saved" : "no longer waits to be saved"}. The extension has ${logins} login(s) for this site.`,
    )
    .catch((error: Error) => `The extension's background couldn't be asked: ${error.message}`);
  return `${shows} ${background ?? "The extension's background isn't running."}`;
}

// Finds elements anywhere in a frame, including inside closed shadow roots,
// through the DevTools protocol. Page scripts can't do this; tests can.
export type DeepNode = {
  nodeName: string;
  nodeType?: number;
  nodeValue?: string;
  attributes?: string[];
};

export async function hasElementDeep(
  context: BrowserContext,
  frame: Frame,
  match: (node: DeepNode) => boolean,
) {
  const cdp = await context.newCDPSession(frame);
  const { root } = await cdp.send("DOM.getDocument", { depth: -1, pierce: true });
  const stack = [root];
  while (stack.length) {
    const node = stack.pop()!;
    if (match(node)) return true;
    stack.push(...(node.children ?? []), ...(node.shadowRoots ?? []));
    if (node.contentDocument) stack.push(node.contentDocument);
  }
  return false;
}

/**
 * Waits until the menu inside a field shows the item. Keys pressed before the
 * menu is ready go to the page instead, and Enter then submits the form.
 */
export async function waitForInlineMenuItem(context: BrowserContext, page: Page, itemName: string) {
  const list = await extensionFrame(page, "menu-list.html");
  await expect
    .poll(
      () =>
        hasElementDeep(context, list, (n) => n.nodeType === 3 && (n.nodeValue ?? "").includes(itemName)),
      { timeout: 15_000 },
    )
    .toBe(true);
}

export async function extensionFrame(page: Page, file: string) {
  await expect.poll(() => page.frames().some((f) => f.url().endsWith(file))).toBe(true);
  return page.frames().find((f) => f.url().endsWith(file))!;
}

export async function addLogin(
  web: Page,
  item: {
    name: string;
    username: string;
    password: string;
    uri: string;
    customFields?: Record<string, string>;
    /** Asks for the master password before it fills or shows its secrets. */
    reprompt?: boolean;
    /** An authenticator key (base32), so the login has a one-time code. */
    totp?: string;
  },
) {
  await newItem(web, "Login");
  const dialog = web.getByRole("dialog", { name: "Add login" });
  await dialog.getByRole("textbox", { name: /Item name/ }).fill(item.name);
  await dialog.getByRole("textbox", { name: "Username", exact: true }).fill(item.username);
  await dialog.getByRole("textbox", { name: "Password", exact: true }).fill(item.password);
  if (item.totp) {
    await dialog.getByRole("textbox", { name: /Authenticator key/ }).fill(item.totp);
  }
  await dialog.getByRole("textbox", { name: "Website (URI)" }).fill(item.uri);
  for (const [label, value] of Object.entries(item.customFields ?? {})) {
    await dialog.getByRole("button", { name: "Add field" }).click();
    const addField = web.getByRole("dialog", { name: "Add field" });
    await addField.getByRole("textbox", { name: /Field label/ }).fill(label);
    await addField.getByRole("button", { name: "Add", exact: true }).click();
    await expect(addField).toBeHidden();
    await dialog.getByRole("textbox", { name: label, exact: true }).fill(value);
  }
  if (item.reprompt) {
    await dialog.getByRole("checkbox", { name: "Master password re-prompt" }).check();
  }
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(dialog).toBeHidden();
}

/**
 * Picks the first item in the menu inside a field, with the keyboard. ArrowDown
 * moves focus into the menu asynchronously, so Enter waits until focus has left
 * the page's field; otherwise Enter would submit the page's form instead.
 */
export async function chooseFirstInlineMenuItem(context: BrowserContext, page: Page, itemName: string) {
  await waitForInlineMenuItem(context, page, itemName);
  const focusLeftThePage = () => page.evaluate(() => document.activeElement?.tagName !== "INPUT");
  await expect(async () => {
    if (!(await focusLeftThePage())) {
      await page.keyboard.press("ArrowDown");
    }
    await expect.poll(focusLeftThePage, { timeout: 1000 }).toBe(true);
  }).toPass({ timeout: 10_000 });
  await page.keyboard.press("Enter");
}
