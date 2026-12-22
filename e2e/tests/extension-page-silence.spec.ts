// What a plain web page learns from the extension (DESIGN.md, "What a web page
// learns from the extension"): nothing, whether the extension is signed in and
// unlocked, locked, or signed out. A site on silence.example.test (the fixture
// server, never the web vault) does what any page can do on its own, with no
// key pressed and nothing clicked: the web vault's install check, its requests
// to open the extension, the results the web vault's connector pages send
// during sign-in, focus on a sign-in field, a form filled in and submitted by
// script, passkey requests the extension doesn't take, and positioning
// messages between frames. In each state the page hears no answer, nothing
// opens or closes, nothing is added to it, and what it sees of each passkey
// request is the same as in the other two states.
import type { BrowserContext, Page } from "@playwright/test";

import { hasNotificationBar, waitForExtensionScan } from "./support/autofill";
import {
  createAccount,
  expect,
  logInPopup,
  openPopup,
  test,
  userFor,
} from "./support/extension";

const site = "https://silence.example.test";

// Upstream's AuthenticationStatus.
const LoggedOut = 0;
const Locked = 1;
const Unlocked = 2;

type Outcome = {
  settled: "resolved" | "rejected" | "pending";
  name?: string;
  message?: string;
  beforeAbort?: boolean;
};

/** Everything the site saw in one state. */
type Seen = {
  installReplies: string[];
  opened: number;
  closed: boolean;
  focusAdded: number;
  focusFrames: number;
  laterFocusAdded: number;
  laterFocusFrames: number;
  webauthnHeard: number;
  credentialsWrapped: boolean;
  passkeys: Record<"emptyUserId" | "otherAlgorithms" | "otherSite" | "conditional", Outcome>;
  conditionalAvailable: boolean;
  submitBar: boolean;
  submitAdded: number;
  submitFrames: number;
  forwarded: number;
};

// What the fixture pages keep for the tests (page-silence.html, page-silence-frames.html),
// read inside the page: functions passed to evaluate() can't use anything from here.
type Silent = {
  silence: {
    post(message: Record<string, unknown>): void;
    replies(): string[];
    added(): number;
    webauthn(): number;
    reset(): void;
    positioning(): number;
  };
};

async function authStatus(context: BrowserContext): Promise<number> {
  return context.serviceWorkers()[0].evaluate(() =>
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (self as any).bitwardenMain.authService.getAuthStatus(),
  );
}

/** The extension's popups open now, however they were opened. */
async function popupWindows(context: BrowserContext): Promise<number> {
  return context.serviceWorkers()[0].evaluate(
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    async () => (await (chrome.runtime as any).getContexts({ contextTypes: ["POPUP"] })).length,
  );
}

/**
 * Upstream reloads the whole extension after a lock or a sign-out, and an
 * extension loaded from the command line, as here, doesn't come back from
 * that reload (biometric-unlock.spec.ts). The reload isn't under test.
 */
async function keepExtensionLoaded(context: BrowserContext) {
  await context.serviceWorkers()[0].evaluate(() => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (self as any).bitwardenMain.processReloadService.reloadProcess = async () => {};
  });
}

async function lockNow(context: BrowserContext, extensionId: string) {
  await keepExtensionLoaded(context);
  const popup = await openPopup(context, extensionId);
  await popup.goto(`chrome-extension://${extensionId}/popup/index.html#/account-switcher`);
  await popup.getByRole("button", { name: "Lock now" }).click();
  await expect(popup.getByRole("heading", { name: "Your vault is locked" })).toBeVisible({
    timeout: 15_000,
  });
  await popup.close();
  await expect.poll(() => authStatus(context)).toBe(Locked);
}

/** Logs out from the lock screen, as a person would, and the account is gone from the extension. */
async function logOut(context: BrowserContext, extensionId: string) {
  await keepExtensionLoaded(context);
  const popup = await openPopup(context, extensionId);
  await expect(popup.getByRole("heading", { name: "Your vault is locked" })).toBeVisible({
    timeout: 15_000,
  });
  await popup.getByRole("button", { name: "Log out" }).click();
  await popup.getByRole("dialog").getByRole("button", { name: "Log out" }).click();
  await expect.poll(() => authStatus(context), { timeout: 15_000 }).toBe(LoggedOut);
  await popup.close();
}

/** The site scripts everything a page can on its own, and says what it saw. */
async function observe(context: BrowserContext, state: number): Promise<Seen> {
  expect(await authStatus(context)).toBe(state);
  const page = await context.newPage();
  await page.goto(`${site}/page-silence.html`);
  await page.bringToFront();
  if (state === Unlocked) {
    // The extension has scanned the form and watches the tab, so a quiet page
    // below is quiet for the right reason.
    await waitForExtensionScan(context, page, "username");
  }
  // The same fixed pause in every state: the extension's scan, when it scans.
  await page.waitForTimeout(1500);

  // The web vault's install check, ours and upstream's name for it.
  await page.evaluate(() => {
    const silence = (window as unknown as Silent).silence;
    silence.reset();
    silence.post({ command: "keykeeper.checkIfBWExtensionInstalled" });
    silence.post({ command: "checkIfBWExtensionInstalled" });
  });
  await page.waitForTimeout(1500);
  const installReplies = await page.evaluate(() => (window as unknown as Silent).silence.replies());

  // Requests to open the extension, and sign-in results from a connector page.
  const opened: string[] = [];
  const onPage = (p: Page) => opened.push(p.url());
  context.on("page", onPage);
  const popupsBefore = await popupWindows(context);
  await page.evaluate(() => {
    const silence = (window as unknown as Silent).silence;
    silence.post({ command: "keykeeper.openAtRiskPasswords" });
    silence.post({
      command: "keykeeper.openBrowserExtensionToUrl",
      url: "popup/index.html#/at-risk-passwords",
    });
    silence.post({ command: "authResult", code: "made-up-code", state: "made-up-state" });
    silence.post({ command: "webAuthnResult", data: "made-up-data", remember: false });
    silence.post({ command: "duoResult", code: "made-up-code", state: "made-up-state" });
  });
  await page.waitForTimeout(2000);
  context.off("page", onPage);
  const popupsAfter = await popupWindows(context);
  const closed = page.isClosed();
  for (const other of context.pages()) {
    if (opened.includes(other.url())) await other.close();
  }
  if (closed) {
    throw new Error("A sign-in result posted by a plain site closed its tab.");
  }

  // Focus on a sign-in field, and an input event on it, by script alone.
  await page.evaluate(() => {
    (window as unknown as Silent).silence.reset();
    const username = document.getElementById("username") as HTMLInputElement;
    username.focus();
    username.dispatchEvent(new Event("input", { bubbles: true }));
  });
  await page.waitForTimeout(1500);
  const focusAdded = await page.evaluate(() => (window as unknown as Silent).silence.added());
  const focusFrames = await page.evaluate(() => window.length);

  // A real click on something else, then, once the browser's user activation has run out (five
  // seconds in Chromium), a focus from the page's own timer.
  await page.evaluate(() => (document.getElementById("username") as HTMLInputElement).blur());
  await page.locator("#elsewhere").click();
  await page.waitForTimeout(6000);
  await page.evaluate(() => {
    (window as unknown as Silent).silence.reset();
    (document.getElementById("username") as HTMLInputElement).focus();
  });
  await page.waitForTimeout(1500);
  const laterFocusAdded = await page.evaluate(() => (window as unknown as Silent).silence.added());
  const laterFocusFrames = await page.evaluate(() => window.length);

  // Passkey requests the extension doesn't take, each stopped by the page.
  const credentials = await page.evaluate(async () => {
    const challenge = crypto.getRandomValues(new Uint8Array(32));
    const user = (id: Uint8Array) => ({ id, name: "silence", displayName: "Silence" });
    const base: PublicKeyCredentialCreationOptions = {
      challenge,
      rp: { name: "Silence" },
      user: user(new Uint8Array([1, 2, 3, 4])),
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      timeout: 60_000,
    };
    const attempt = async (
      run: (signal: AbortSignal) => Promise<unknown>,
      abortAfter: number,
    ): Promise<Outcome> => {
      const controller = new AbortController();
      let aborted = false;
      setTimeout(() => {
        aborted = true;
        controller.abort();
      }, abortAfter);
      return Promise.race([
        run(controller.signal).then(
          (): Outcome => ({ settled: "resolved", beforeAbort: !aborted }),
          (error: { name?: unknown; message?: unknown }): Outcome => ({
            settled: "rejected",
            name: String(error?.name),
            message: String(error?.message),
            beforeAbort: !aborted,
          }),
        ),
        new Promise<Outcome>((resolve) => setTimeout(() => resolve({ settled: "pending" }), 2500)),
      ]);
    };
    const passkeys = {
      emptyUserId: await attempt(
        (signal) =>
          navigator.credentials.create({
            publicKey: { ...base, user: user(new Uint8Array(0)) },
            signal,
          }),
        300,
      ),
      otherAlgorithms: await attempt(
        (signal) =>
          navigator.credentials.create({
            publicKey: {
              ...base,
              pubKeyCredParams: [
                { type: "public-key", alg: -8 },
                { type: "public-key", alg: -257 },
              ],
            },
            signal,
          }),
        300,
      ),
      otherSite: await attempt(
        (signal) =>
          navigator.credentials.create({
            publicKey: { ...base, rp: { name: "Elsewhere", id: "elsewhere.test" } },
            signal,
          }),
        300,
      ),
      conditional: await attempt(
        (signal) =>
          navigator.credentials.get({
            mediation: "conditional",
            publicKey: { challenge, rpId: "silence.example.test" },
            signal,
          } as CredentialRequestOptions),
        800,
      ),
    };
    const pkc = PublicKeyCredential as unknown as {
      isConditionalMediationAvailable?: () => Promise<boolean>;
    };
    return {
      passkeys,
      conditionalAvailable: (await pkc.isConditionalMediationAvailable?.()) ?? false,
      credentialsWrapped: !String(navigator.credentials.create).includes("[native code]"),
    };
  });
  // PassBundle's passkey messages go over a private channel, never the page's window.
  const webauthnHeard = await page.evaluate(() => (window as unknown as Silent).silence.webauthn());

  // A form filled in and submitted by script: no typing, nothing clicked.
  const loaded = page.waitForEvent("load");
  await page.evaluate(() => {
    const set = (id: string, value: string) => {
      const field = document.getElementById(id) as HTMLInputElement;
      field.value = value;
      field.dispatchEvent(new Event("input", { bubbles: true }));
      field.dispatchEvent(new Event("change", { bubbles: true }));
    };
    set("username", "scripted-user");
    set("password", "scripted-password-1");
    const form = document.getElementById("login") as HTMLFormElement;
    setTimeout(() => form.requestSubmit(), 50);
  });
  await loaded;
  // Longer than a save prompt takes to show after a real submission (autofill.spec.ts).
  await page.waitForTimeout(3000);
  const submitBar = hasNotificationBar(page);
  const submitAdded = await page.evaluate(() => (window as unknown as Silent).silence.added());
  const submitFrames = await page.evaluate(() => window.length);
  await page.close();

  // Frames: a made-up positioning message from two levels down, and two
  // frames at one address.
  const frames = await context.newPage();
  await frames.goto(`${site}/page-silence-frames.html`);
  await frames.bringToFront();
  await frames.waitForTimeout(3000);
  const inner = frames.frames().find((f) => f.url().endsWith("/page-silence-inner.html"));
  if (!inner) {
    throw new Error("The innermost frame of page-silence-frames.html didn't load.");
  }
  await inner.evaluate(() => (window as unknown as { forge: () => void }).forge());
  await frames.waitForTimeout(1500);
  const forwarded = await frames.evaluate(() => (window as unknown as Silent).silence.positioning());
  await frames.close();

  return {
    installReplies,
    opened: opened.length + Math.max(0, popupsAfter - popupsBefore),
    closed,
    focusAdded,
    focusFrames,
    laterFocusAdded,
    laterFocusFrames,
    webauthnHeard,
    credentialsWrapped: credentials.credentialsWrapped,
    passkeys: credentials.passkeys,
    conditionalAvailable: credentials.conditionalAvailable,
    submitBar,
    submitAdded,
    submitFrames,
    forwarded,
  };
}

/**
 * Calibration, not the thing under test: the person clicking the sign-in
 * field still gets the menu inside it, so the quiet focus above is the rule
 * at work, not a page the extension never reached.
 */
async function proveMenuStillOpens(context: BrowserContext) {
  const page = await context.newPage();
  await page.goto(`${site}/page-silence.html`);
  await page.bringToFront();
  await waitForExtensionScan(context, page, "username");
  await page.getByLabel("Username").click();
  await expect.poll(() => page.evaluate(() => window.length), { timeout: 10_000 }).toBeGreaterThan(0);
  await page.close();
}

test("a plain site learns nothing from the extension, signed in, locked, or signed out", async ({
  context,
  extensionId,
}, testInfo) => {
  test.setTimeout(300_000);
  const user = userFor("page-silence", testInfo.repeatEachIndex);
  await (await createAccount(context, user)).close();
  const popup = await openPopup(context, extensionId);
  await logInPopup(popup, user);
  await popup.close();

  const unlocked = await observe(context, Unlocked);
  await proveMenuStillOpens(context);
  await lockNow(context, extensionId);
  const locked = await observe(context, Locked);
  // Signed out after signing in: the passkey scripts stay on every page.
  await logOut(context, extensionId);
  const signedOut = await observe(context, LoggedOut);

  // The passkey requests above went through the extension's code.
  expect(unlocked.credentialsWrapped).toBe(true);

  for (const [state, seen] of Object.entries({ unlocked, locked, signedOut })) {
    expect.soft(seen.installReplies, `${state}: an answer to the install check`).toEqual([]);
    expect.soft(seen.opened, `${state}: a page or popup opened`).toBe(0);
    expect.soft(seen.closed, `${state}: the tab closed`).toBe(false);
    expect.soft(seen.focusAdded, `${state}: nodes added after a scripted focus`).toBe(0);
    expect.soft(seen.focusFrames, `${state}: frames after a scripted focus`).toBe(0);
    expect
      .soft(seen.laterFocusAdded, `${state}: nodes added after a timer's focus, a click earlier`)
      .toBe(0);
    expect
      .soft(seen.laterFocusFrames, `${state}: frames after a timer's focus, a click earlier`)
      .toBe(0);
    expect.soft(seen.webauthnHeard, `${state}: passkey messages the page heard`).toBe(0);
    expect.soft(seen.submitBar, `${state}: a save prompt after a scripted submit`).toBe(false);
    expect.soft(seen.submitAdded, `${state}: nodes added after a scripted submit`).toBe(0);
    expect.soft(seen.submitFrames, `${state}: frames after a scripted submit`).toBe(0);
    expect.soft(seen.forwarded, `${state}: positioning messages that reached the top`).toBe(0);
    if (seen.conditionalAvailable) {
      expect
        .soft(seen.passkeys.conditional, `${state}: a conditional request before it was stopped`)
        .toMatchObject({ settled: "rejected", beforeAbort: false });
    }
  }

  // And nothing the site saw tells one state from another.
  expect(locked, "what the site saw locked, against unlocked").toEqual(unlocked);
  expect(signedOut, "what the site saw signed out, against unlocked").toEqual(unlocked);
});
