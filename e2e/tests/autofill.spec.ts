// The start of the autofill corpus: fixture login pages on made-up
// *.example.test hosts, served by fixture-server.mjs over real local HTTPS,
// filled by the real extension. No live network.
import type { BrowserContext, Page } from "@playwright/test";

import { brand } from "../paths.mjs";

import { totp } from "./api/support";
import {
  createAccount,
  expect,
  logInPopup,
  openPopup,
  test,
  userFor,
  type User,
} from "./support/extension";
import {
  addLogin,
  codeFieldId,
  extensionFrame,
  hasElementDeep,
  type DeepNode,
  hasNotificationBar,
  chooseFirstInlineMenuItem,
  offeredPassword,
  savePromptReport,
  waitForExtensionScan,
} from "./support/autofill";

// Each test creates an account, logs the extension in, and calibrates the save
// detector before the actual check, so allow more than the default 30 seconds.
test.describe.configure({ timeout: 120_000 });

test("fills a simple login form from the icon inside the field", async ({
  context,
  extensionId,
}, testInfo) => {
  const user = userFor("fill", testInfo.repeatEachIndex);
  const site = "https://login.example.test";
  const web = await createAccount(context, user);
  await addLogin(web, {
    name: "Example login",
    username: "alice-example",
    password: "not-a-real-password-1",
    uri: site,
  });
  await web.close();
  await logInPopup(await openPopup(context, extensionId), user);

  const page = await context.newPage();
  await page.goto(`${site}/simple-login.html`);
  await page.getByLabel("Username").click();

  // The extension draws its button inside the field from its own frame, inside
  // a closed shadow root, so find the frame by URL.
  const buttonFrame = await extensionFrame(page, "menu-button.html");
  await expect
    .poll(() =>
      hasElementDeep(context, buttonFrame, (n) => {
        const attrs = n.attributes ?? [];
        const i = attrs.indexOf("data-brand");
        return n.nodeName === "svg" && i >= 0 && attrs[i + 1] === brand.name;
      }),
    )
    .toBe(true);

  // Keyboard path: ArrowDown moves into the menu, Enter fills the first match.
  await chooseFirstInlineMenuItem(context, page, "Example login");

  await expect(page.getByLabel("Username")).toHaveValue("alice-example");
  await expect(page.getByLabel("Password")).toHaveValue("not-a-real-password-1");
});

// The extension's background and every open extension page share one
// decrypted copy of the vault, and a vault page left open (here the popup as a
// tab) could write its copy from just before a save after it. A login saved
// from the save prompt is in the menu inside the field at once, with the
// vault open (DESIGN.md, "Passkeys", "A passkey saved a moment before").
test("a login saved from the save prompt, with the vault open in a tab, is in the menu inside the field at once", async ({
  context,
  extensionId,
}, testInfo) => {
  const user = userFor("saved-vault-open", testInfo.repeatEachIndex);
  const site = "https://saved.example.test";
  await (await createAccount(context, user)).close();
  await logInPopup(await openPopup(context, extensionId), user);

  const page = await context.newPage();
  await page.goto(`${site}/simple-login.html`);
  await waitForExtensionScan(context, page, "username");
  await page.getByLabel("Username").fill("ana-saved");
  const password = page.getByLabel("Password");
  await password.fill("a-new-password-1");
  await password.press("Enter");
  await page.waitForURL(`${site}/signed-in.html`);
  await expect.poll(() => hasNotificationBar(page), { timeout: 10_000 }).toBe(true);
  const bar = page.frames().find((f) => f.url().includes("notification/bar.html"))!;
  await bar.getByRole("button", { name: "Save", exact: true }).click();
  // Word for word: the prompt itself reads "Save login" beside this site's
  // name, saved.example.test, which a looser match takes for "Login saved".
  // If it never does, the failure says what the prompt shows instead and
  // whether the save got to the background.
  await expect(bar.getByText("Login saved", { exact: true }))
    .toBeVisible()
    .catch(async (error: Error) => {
      throw new Error(`${error.message}\n${await savePromptReport(context, page, bar)}`);
    });

  // At once: the sign-in page again, and the login in its menu.
  const again = await context.newPage();
  await again.goto(`${site}/simple-login.html`);
  await again.getByLabel("Username").click();
  await chooseFirstInlineMenuItem(context, again, "saved.example.test");
  await expect(again.getByLabel("Username")).toHaveValue("ana-saved");
  await expect(again.getByLabel("Password")).toHaveValue("a-new-password-1");
});

// The prompt slid in from the edge of the window, and a click on Save while it moved
// could miss it: nothing was saved, and nothing said so (DESIGN.md, "A click on Save
// lost while the prompt slid in"). It has to be in its final place the first time it's
// there, and take a click there and then. What moves on the page moves ten times slower
// here, so a prompt that slides is caught on its way.
test("the save prompt and the update prompt appear in place, and take a click at once", async ({
  context,
  extensionId,
}, testInfo) => {
  const user = userFor("prompt-in-place", testInfo.repeatEachIndex);
  const site = "https://saved.example.test";
  await (await createAccount(context, user)).close();
  await logInPopup(await openPopup(context, extensionId), user);

  for (const { password, button, done } of [
    { password: "a-new-password-1", button: /^Save$/, done: "Login saved" },
    { password: "a-new-password-2", button: /^Update/, done: "Login updated" },
  ]) {
    const page = await context.newPage();
    const devTools = await context.newCDPSession(page);
    await devTools.send("Animation.enable");
    await devTools.send("Animation.setPlaybackRate", { playbackRate: 0.1 });
    await page.goto(`${site}/simple-login.html`);
    await waitForExtensionScan(context, page, "username");
    await page.getByLabel("Username").fill("ana-in-place");
    await page.getByLabel("Password").fill(password);
    await page.getByLabel("Password").press("Enter");
    await page.waitForURL(`${site}/signed-in.html`);
    await expect.poll(() => hasNotificationBar(page), { timeout: 10_000 }).toBe(true);
    const bar = page.frames().find((f) => f.url().includes("notification/bar.html"))!;
    const frame = await bar.frameElement();
    const first = await frame.boundingBox();
    // Takes clicks only once it can be seen.
    const looks: string[] = [];
    await expect
      .poll(
        async () => {
          looks.push(
            await frame.evaluate((element) => {
              const { opacity, pointerEvents } = getComputedStyle(element as Element);
              return `opacity ${opacity}, clicks ${pointerEvents}`;
            }),
          );
          return looks.at(-1);
        },
        { intervals: [5] },
      )
      .toBe("opacity 1, clicks auto");
    expect(new Set(looks.slice(0, -1))).toEqual(
      new Set(looks.length > 1 ? ["opacity 0, clicks none"] : []),
    );
    await bar.getByRole("button", { name: button }).click();
    await expect(bar.getByText(done, { exact: true }))
      .toBeVisible()
      .catch(async (error: Error) => {
        throw new Error(`${error.message}\n${await savePromptReport(context, page, bar)}`);
      });
    expect(await frame.boundingBox()).toEqual(first);
    await page.close();
  }
});

// Calibration, not the thing under test: a real password change on the login
// page must prompt, which proves the save detector is alive in this browser.
// Upstream's detector itself sometimes misses a prompt (see DESIGN.md), so this
// gets up to three tries, each in a fresh tab that is then closed so its
// pending prompt can't show up later. If all three miss, the run is broken and
// the test fails here instead of passing for the wrong reason.
async function proveSaveDetectorWorks(context: BrowserContext, site: string) {
  for (let attempt = 1; attempt <= 3; attempt++) {
    const control = await context.newPage();
    await control.goto(`${site}/simple-login.html`);
    await waitForExtensionScan(context, control, "username");
    await control.getByLabel("Username").fill("alice-example");
    await control.getByLabel("Password").fill(`a-changed-password-${attempt}`);
    await control.getByRole("button", { name: "Sign in" }).click();
    const prompted = await expect
      .poll(() => hasNotificationBar(control), { timeout: 10_000 })
      .toBe(true)
      .then(() => true)
      .catch(() => false);
    await control.close();
    if (prompted) return;
  }
  throw new Error("No save prompt for a real password change in three tries: the detector isn't working.");
}

async function setUpSavedLogin(context: BrowserContext, extensionId: string, user: User, site: string) {
  const web = await createAccount(context, user);
  await addLogin(web, {
    name: "Example login",
    username: "alice-example",
    password: "not-a-real-password-1",
    uri: site,
  });
  await web.close();
  await logInPopup(await openPopup(context, extensionId), user);
}

// A site that answers a sign-in at once (fixture-server.mjs answers every
// request at once), signed in to by a quick typist: the last character, then
// Enter. Upstream lost the prompt when the page after the sign-in had loaded
// before the extension started waiting for it, and offered the password
// without the characters typed in the last tenth of a second before Enter
// (DESIGN.md, "Missed save prompts on fast sites"). Every sign-in here must
// prompt, with the password as typed: no tries again.
test("offers to update a password on a site that answers at once, every time, with every character typed", async ({
  context,
  extensionId,
}, testInfo) => {
  const site = "https://login.example.test";
  await setUpSavedLogin(context, extensionId, userFor("instant-site", testInfo.repeatEachIndex), site);

  for (let attempt = 1; attempt <= 5; attempt++) {
    const page = await context.newPage();
    await page.goto(`${site}/simple-login.html`);
    await waitForExtensionScan(context, page, "username");
    await page.getByLabel("Username").fill("alice-example");
    const password = page.getByLabel("Password");
    await password.fill(`a-changed-password-${attempt}`);
    await password.press("X");
    await password.press("Enter");
    await page.waitForURL(`${site}/signed-in.html`);
    await expect
      .poll(() => hasNotificationBar(page), { timeout: 10_000, message: `sign-in ${attempt} has no prompt` })
      .toBe(true);
    expect(await offeredPassword(context, page), `sign-in ${attempt}`).toBe(`a-changed-password-${attempt}X`);
    await page.close();
  }
});

// Absence can only be checked over a window. The calibration shows the prompt
// appears within about a second of a submit; give it five.
async function expectNoPromptAfterSubmit(page: Page) {
  await page.waitForTimeout(5000);
  expect(hasNotificationBar(page)).toBe(false);
}

// Product invariant: a one-time code is never offered as a password to save or
// update. Covers how sites actually build code fields.
for (const codePage of ["otp-tagged.html", "otp-masked.html", "otp-bare.html"]) {
  test(`never offers a one-time code as a password (${codePage})`, async ({
    context,
    extensionId,
  }, testInfo) => {
    const site = "https://login.example.test";
    await setUpSavedLogin(context, extensionId, userFor(codePage.replace(".html", ""), testInfo.repeatEachIndex), site);
    await proveSaveDetectorWorks(context, site);

    const page = await context.newPage();
    await page.goto(`${site}/${codePage}`);
    await waitForExtensionScan(context, page, codeFieldId[codePage]);
    await page.locator("input").first().fill("123456");
    await page.locator("button[type=submit]").click();
    await page.waitForURL(`${site}/signed-in.html`);
    await expectNoPromptAfterSubmit(page);
  });
}

// The way people actually meet code fields: password first, then the code page
// in the same tab, often with a code pasted right away. Upstream keeps a
// sign-in's form data for five seconds and merges a later username-less
// submission into it, which offers the code as a "changed password".
for (const codePage of ["otp-tagged.html", "otp-masked.html", "otp-bare.html"]) {
  test(`never offers the code from a two-step sign-in as a password (${codePage})`, async ({
    context,
    extensionId,
  }, testInfo) => {
    const site = "https://login.example.test";
    const user = userFor(`two-step-${codePage.replace(".html", "")}`, testInfo.repeatEachIndex);
    await setUpSavedLogin(context, extensionId, user, site);
    await proveSaveDetectorWorks(context, site);

    const page = await context.newPage();
    await page.goto(`${site}/login-then-code.html?next=${codePage}`);
    await waitForExtensionScan(context, page, "username");
    // The saved password, unchanged: nothing to offer at this step.
    await page.getByLabel("Username").fill("alice-example");
    await page.getByLabel("Password").fill("not-a-real-password-1");
    const passwordSubmittedAt = Date.now();
    await page.getByRole("button", { name: "Sign in" }).click();
    await page.waitForURL(`${site}/${codePage}`);
    await waitForExtensionScan(context, page, codeFieldId[codePage]);
    await page.locator("input").first().fill("123456");
    await page.locator("button[type=submit]").click();
    // Only a code submitted inside upstream's five-second window can trigger
    // the merge. Slower than that, this test couldn't catch the bug at all.
    expect(Date.now() - passwordSubmittedAt).toBeLessThan(4500);
    await page.waitForURL(`${site}/signed-in.html`);
    await expectNoPromptAfterSubmit(page);
  });
}

// A passwordless sign-in shows the email and the code that was sent on one
// page, so the submission has a username and a short numeric secret, just like
// a sign-in with a PIN, and the value check above can't tell them apart. The
// extension knows the field by what the page calls it. The same page with a
// PIN still offers to save, which also shows a prompt would have appeared.
test("never offers the code from a passwordless sign-in as a password, but saves a PIN", async ({
  context,
  extensionId,
}, testInfo) => {
  const site = "https://login.example.test";
  await setUpSavedLogin(context, extensionId, userFor("passwordless", testInfo.repeatEachIndex), site);
  await proveSaveDetectorWorks(context, site);

  const page = await context.newPage();
  await page.goto(`${site}/email-code.html`);
  await waitForExtensionScan(context, page, "code");
  await page.getByLabel("Email").fill("alice@example.test");
  await page.getByLabel("Enter the 6-digit code we sent you").fill("123456");
  await page.getByRole("button", { name: "Sign in" }).click();
  await page.waitForURL(`${site}/signed-in.html`);
  await expectNoPromptAfterSubmit(page);
  await page.close();

  // Up to three tries, like the calibration: upstream's detector sometimes
  // misses a prompt on its own.
  for (let attempt = 1; ; attempt++) {
    const pin = await context.newPage();
    await pin.goto(`${site}/email-pin.html`);
    await waitForExtensionScan(context, pin, "pin");
    await pin.getByLabel("Email").fill("alice@example.test");
    await pin.getByLabel("PIN").fill("123456");
    await pin.getByRole("button", { name: "Sign in" }).click();
    const prompted = await expect
      .poll(() => hasNotificationBar(pin), { timeout: 10_000 })
      .toBe(true)
      .then(() => true)
      .catch(() => false);
    await pin.close();
    if (prompted) return;
    if (attempt === 3) throw new Error("No save prompt for a sign-in with a PIN in three tries.");
  }
});

// The menu on a one-time code box (DESIGN.md, "One-time codes never become
// passwords"). A person on a two-step page sees the menu pop up on the code
// box and picks their login from it. That fills the login's current
// one-time code there when it has an authenticator key, and nothing at all
// when it hasn't: never the password or the username, in the code box or in
// any other field, so a password typed beside the box stays as it was. The
// keyboard shortcut and the right-click menu's Autofill, with the code box
// focused, do the same. Each page here is tried every way, with a login
// that has a key (on example.test) and one that hasn't (on elsewhere.test,
// another site, so each page offers only one of them).
const withKey = {
  name: "Code login",
  username: "alice-code",
  password: "not-a-real-password-code",
  uri: "https://login.example.test",
  totp: "JBSWY3DPEHPK3PXP",
};
const withoutKey = {
  name: "Plain login",
  username: "alice-plain",
  password: "not-a-real-password-plain",
  uri: "https://login.elsewhere.test",
};
type CodeBoxLogin = typeof withKey | typeof withoutKey;

type CodePage = {
  file: string;
  /** The code box. */
  box: string;
  /** What the person typed before they got to the code box, field by field. */
  typed?: Record<string, string>;
};

const codePages: CodePage[] = [
  { file: "otp-tagged.html", box: "#code" },
  { file: "otp-masked.html", box: "#otp" },
  { file: "otp-bare.html", box: "#f1" },
  // Comes with a typed username and password.
  { file: "password-and-code.html", box: "#code" },
  {
    file: "password-and-masked-code.html",
    box: "#verification",
    typed: { "#username": "typed-username", "#password": "typed-password-2" },
  },
];

type Way = "the menu" | "the keyboard shortcut" | "the right-click menu";

/** Every field on the page by its id, and what it holds. */
const fieldValues = (page: Page): Promise<Record<string, string>> =>
  page.$$eval("input", (inputs) =>
    Object.fromEntries(inputs.map((input) => [`#${input.id}`, (input as HTMLInputElement).value])),
  );

/** A value in words, for a failure's message. */
function said(value: string, login: CodeBoxLogin) {
  if (value === "") return "nothing";
  if (value === login.password) return "the password";
  if (value === login.username) return "the username";
  return `"${value}"`;
}

const isTotpCode = (n: DeepNode) => {
  const attrs = n.attributes ?? [];
  const i = attrs.indexOf("data-testid");
  return i >= 0 && attrs[i + 1] === "totp-code";
};

/**
 * Picks the first thing the menu inside the focused field offers, the login
 * or its code, with the keyboard. False when it offers neither.
 */
async function pickFirstFromMenu(context: BrowserContext, page: Page, itemName: string) {
  const offered = await expect
    .poll(
      async () => {
        const list = page.frames().find((f) => f.url().endsWith("menu-list.html"));
        if (!list) return false;
        try {
          return await hasElementDeep(
            context,
            list,
            (n) => (n.nodeType === 3 && (n.nodeValue ?? "").includes(itemName)) || isTotpCode(n),
          );
        } catch {
          return false;
        }
      },
      { timeout: 15_000 },
    )
    .toBe(true)
    .then(() => true)
    .catch(() => false);
  if (!offered) return false;
  // A menu that won't take the keyboard is one that went with the field
  // before (the username's, say): nothing to pick in this one.
  const focusLeftThePage = () => page.evaluate(() => document.activeElement?.tagName !== "INPUT");
  const tookTheKeyboard = await expect(async () => {
    if (!(await focusLeftThePage())) {
      await page.keyboard.press("ArrowDown");
    }
    await expect.poll(focusLeftThePage, { timeout: 1000 }).toBe(true);
  })
    .toPass({ timeout: 10_000 })
    .then(() => true)
    .catch(() => false);
  if (!tookTheKeyboard) return false;
  await page.keyboard.press("Enter");
  return true;
}

/** What the extension's keyboard shortcut for filling a login runs (commands.background.ts). Chrome's own shortcut can't be pressed from a test. */
async function runFillShortcut(context: BrowserContext) {
  await context.serviceWorkers()[0].evaluate(async () => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    await (self as any).bitwardenMain.commandsBackground.processCommand("autofill_login");
  });
}

/**
 * What the right-click menu's Autofill item for a login runs, for the field
 * last right-clicked in the page. Chrome's own menu can't be driven from a
 * test (fill-picker.spec.ts).
 */
async function runRightClickAutofill(context: BrowserContext, page: Page, itemName: string) {
  await context.serviceWorkers()[0].evaluate(
    async ({ url, itemName }) => {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const main = (self as any).bitwardenMain;
      const userId = await new Promise<string>((resolve) =>
        main.accountService.activeAccount$.subscribe((a: { id: string }) => resolve(a.id)),
      );
      const ciphers: { id: string; name: string }[] = await main.cipherService.getAllDecrypted(userId);
      const cipher = ciphers.find((c) => c.name === itemName)!;
      const tab = (await chrome.tabs.query({})).find((t) => t.url === url)!;
      await main.contextMenusBackground.contextMenuClickedHandler.run(
        { menuItemId: `autofill_${cipher.id}`, parentMenuItemId: "autofill", frameId: 0, editable: true, pageUrl: url },
        tab,
      );
    },
    { url: page.url(), itemName },
  );
}

/** Picks the login one way with the code box focused, and says what went wrong, if anything. */
async function pickOnCodeBox(context: BrowserContext, codePage: CodePage, login: CodeBoxLogin, way: Way) {
  const where = `${way}, ${login === withKey ? "with" : "without"} a key`;
  const page = await context.newPage();
  try {
    await page.goto(`${login.uri}/${codePage.file}`);
    await waitForExtensionScan(context, page, codePage.box.slice(1));
    for (const [field, value] of Object.entries(codePage.typed ?? {})) {
      await page.locator(field).fill(value);
    }
    if (codePage.typed) {
      // Closes the menu in the field typed into last.
      await page.keyboard.press("Escape");
    }
    const before = await fieldValues(page);
    await page.bringToFront();
    const box = page.locator(codePage.box);
    const startedAt = Date.now();
    if (way === "the menu") {
      await box.click();
      if (!(await pickFirstFromMenu(context, page, login.name))) {
        return [`${where}: the menu in the code box offered nothing to pick`];
      }
    } else if (way === "the keyboard shortcut") {
      await box.click();
      // Closes the menu inside the box; the cursor stays there.
      await page.keyboard.press("Escape");
      await runFillShortcut(context);
    } else {
      await box.click({ button: "right" });
      await page.keyboard.press("Escape");
      await runRightClickAutofill(context, page, login.name);
    }
    // Whatever the fill does has happened by now.
    await page.waitForTimeout(3000);
    const after = await fieldValues(page);

    const misses: string[] = [];
    const inBox = after[codePage.box];
    if ("totp" in login) {
      // The code of the 30 seconds the pick started in, or of the next.
      const codes = [startedAt, Date.now()].map((at) => totp(login.totp, at));
      if (!codes.includes(inBox)) {
        misses.push(`${where}: the code box has ${said(inBox, login)}, wanted the login's one-time code`);
      }
    } else if (inBox !== "") {
      misses.push(`${where}: the code box has ${said(inBox, login)}, wanted nothing`);
    }
    for (const [field, value] of Object.entries(after)) {
      if (field !== codePage.box && value !== before[field]) {
        misses.push(`${where}: ${field} had ${said(before[field], login)} and now has ${said(value, login)}`);
      }
    }
    return misses;
  } finally {
    await page.close();
  }
}

for (const codePage of codePages) {
  test(`picking a login on a code box fills only its one-time code there, from the menu, the shortcut, and the right-click menu (${codePage.file})`, async ({
    context,
    extensionId,
  }, testInfo) => {
    test.setTimeout(300_000);
    const user = userFor(`code-box-${codePage.file.replace(".html", "")}`, testInfo.repeatEachIndex);
    const web = await createAccount(context, user);
    for (const login of [withKey, withoutKey]) {
      await addLogin(web, login);
      // The web vault shows each login it saves, in a dialog over the next
      // one's Add button: closed first, as admin-console-folders.spec.ts does.
      const view = web.getByRole("dialog", { name: "View Login" });
      await view.getByRole("button", { name: "Close" }).first().click();
      await expect(view).toBeHidden();
    }
    await web.close();
    await logInPopup(await openPopup(context, extensionId), user);

    const misses: string[] = [];
    for (const way of ["the menu", "the keyboard shortcut", "the right-click menu"] as const) {
      misses.push(...(await pickOnCodeBox(context, codePage, withKey, way)));
    }
    // Without a key, the menu doesn't offer the login on a code box at all
    // (the corpus, autofill-corpus.spec.ts, picks it where it's offered).
    for (const way of ["the keyboard shortcut", "the right-click menu"] as const) {
      misses.push(...(await pickOnCodeBox(context, codePage, withoutKey, way)));
    }
    expect(misses).toEqual([]);
  });
}

/** The code the menu inside the focused field shows now ("123 456"), or null. */
async function menuCode(context: BrowserContext, page: Page): Promise<string | null> {
  const list = page.frames().find((f) => f.url().endsWith("menu-list.html"));
  if (!list) return null;
  const cdp = await context.newCDPSession(list);
  try {
    const { root } = await cdp.send("DOM.getDocument", { depth: -1, pierce: true });
    const stack: DeepNode[] = [root];
    while (stack.length) {
      const node = stack.pop()! as DeepNode & { children?: DeepNode[]; shadowRoots?: DeepNode[] };
      if (isTotpCode(node)) return node.children?.[0]?.nodeValue ?? null;
      stack.push(...(node.children ?? []), ...(node.shadowRoots ?? []));
    }
    return null;
  } finally {
    await cdp.detach().catch(() => {});
  }
}

// A code that runs out while the person is in the menu. Every 30 seconds
// the menu shows the login's next code. It used to draw the whole list
// again to do that, so the button the keyboard was on went away, and an
// Enter pressed just then filled nothing: the code box tests above failed
// now and then for it. Now the list changes the code in place, and the
// pick fills the code it shows (DESIGN.md, "One-time codes never become
// passwords"). This one waits for a code to run out with the keyboard on
// the login's button, then picks it.
test("a login's code that runs out while the menu is open still fills when picked", async ({
  context,
  extensionId,
}, testInfo) => {
  test.setTimeout(180_000);
  const user = userFor("code-runs-out", testInfo.repeatEachIndex);
  const web = await createAccount(context, user);
  await addLogin(web, withKey);
  await web.close();
  await logInPopup(await openPopup(context, extensionId), user);

  const page = await context.newPage();
  await page.goto(`${withKey.uri}/otp-tagged.html`);
  await waitForExtensionScan(context, page, "code");
  await page.bringToFront();
  await page.locator("#code").click();

  // Into the menu, onto the login's code, as a person does with the keyboard.
  await expect.poll(() => menuCode(context, page), { timeout: 15_000 }).not.toBeNull();
  const focusLeftThePage = () => page.evaluate(() => document.activeElement?.tagName !== "INPUT");
  await expect(async () => {
    if (!(await focusLeftThePage())) {
      await page.keyboard.press("ArrowDown");
    }
    await expect.poll(focusLeftThePage, { timeout: 1000 }).toBe(true);
  }).toPass({ timeout: 10_000 });

  // The code it shows runs out, and the menu shows the next one.
  const first = await menuCode(context, page);
  await expect.poll(() => menuCode(context, page), { timeout: 40_000 }).not.toBe(first);

  // Enter, with nothing else pressed: the login's button still has the keyboard.
  await page.keyboard.press("Enter");
  await expect
    .poll(() => page.locator("#code").inputValue(), {
      timeout: 5_000,
      message: "the code box after Enter on the menu's code, just after the code changed",
    })
    .toBe(totp(withKey.totp, Date.now()));
  await page.close();
});

// A masked box the page calls only "Verification", six characters long,
// beside the password: what's typed there is never the password to save.
// Up to three tries, like the calibration: upstream's detector sometimes
// misses a prompt on its own.
test("offers the password to save, never the code, from a sign-in with a masked code box beside the password", async ({
  context,
  extensionId,
}, testInfo) => {
  const site = "https://login.example.test";
  await setUpSavedLogin(context, extensionId, userFor("masked-code-beside", testInfo.repeatEachIndex), site);
  await proveSaveDetectorWorks(context, site);

  for (let attempt = 1; ; attempt++) {
    const page = await context.newPage();
    await page.goto(`${site}/password-and-masked-code.html`);
    await waitForExtensionScan(context, page, "verification");
    await page.getByLabel("Username").fill("alice-example");
    await page.getByLabel("Password").fill(`a-changed-password-${attempt}`);
    await page.getByLabel("Verification").fill("123456");
    await page.getByRole("button", { name: "Sign in" }).click();
    await page.waitForURL(`${site}/signed-in.html`);
    const prompted = await expect
      .poll(() => hasNotificationBar(page), { timeout: 10_000 })
      .toBe(true)
      .then(() => true)
      .catch(() => false);
    if (prompted) {
      expect(await offeredPassword(context, page)).toBe(`a-changed-password-${attempt}`);
      return;
    }
    await page.close();
    if (attempt === 3) throw new Error("No save prompt for a changed password beside a masked code box in three tries.");
  }
});
