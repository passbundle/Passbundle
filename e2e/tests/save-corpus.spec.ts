// The save corpus and its scoreboard (DESIGN.md, "Autofill", "Saving"). Each
// flow is something a person does on a site (signs up, signs in, changes a
// password, gets a code), on a local stand-in site of its own
// (save-corpus-site.mjs, pages in tests/fixtures/save-corpus), each with its
// own base domain so no flow's logins match another's pages. Each says what
// must happen when it ends: the save prompt offers to save a new login, to
// update one item, or nothing; and what the vault holds once the person
// answers the prompt (the login's name, website, username, and password).
//
// Every prompt the extension's background makes during a flow is recorded,
// not only the last, so a prompt that offered a one-time code or a wrong
// password a moment before the right one still counts against it. The
// person then answers the prompt, from the prompt itself, and the vault is
// read back.
//
// Ours runs in the first test, upstream's extension (KK_UPSTREAM_EXTENSION,
// the one the autofill scoreboard uses) in the second, on the same flows.
// The two are printed side by side and written, flow by flow, to
// save-scoreboard.json in the output folder. A flow ours gets right must
// stay right: if one breaks, the test fails. One ours gets wrong says why
// (`known`); when it starts working, the test fails too, so the list stays
// true. Upstream's results never fail anything: they're the comparison.
import fs from "node:fs";
import path from "node:path";

import type { APIRequestContext, BrowserContext, Page, TestInfo } from "@playwright/test";

import { fixturePort, paths } from "../paths.mjs";
import {
  chooseFirstInlineMenuItem,
  extensionFrame,
  hasElementDeep,
  hasNotificationBar,
  waitForExtensionScan,
} from "./support/autofill";
import {
  createAccount,
  expect,
  extensionIdOf,
  launchWithExtension,
  logInPopup,
  openPopup,
  serverUrl,
  test,
  userFor,
  type User,
} from "./support/extension";

// Every *.test host goes to the fixture server, so each flow can have a base
// domain of its own (the browsers of the other tests map only
// *.example.test and *.elsewhere.test there). Nothing else resolves.
// www.airfrance.com too: a site with published password rules (see
// site-password-rules.spec.ts), for adding a login by hand on it.
const hostRules = `--host-resolver-rules=MAP *.test 127.0.0.1:${fixturePort}, MAP www.airfrance.com 127.0.0.1:${fixturePort}, MAP * ~NOTFOUND, EXCLUDE 127.0.0.1`;
const fixtureServer = `https://127.0.0.1:${fixturePort}`;

type Website = { uri: string; /** Upstream's match detection: 1 is Host. */ match?: number };

/** A login the vault has before the flows start. Names are unique: flows name the item they update. */
type Item = { name: string; username: string; password: string; websites: Website[] };

const items: Item[] = [
  { name: "Cedar Bank", username: "cam@cedar-bank.test", password: "cedar-pass-1", websites: [{ uri: "https://login.cedar-bank.test" }] },
  { name: "Juniper CRM", username: "jo-juniper", password: "juniper-old-1", websites: [{ uri: "https://app.juniper-crm.test" }] },
  { name: "Nutmeg ISP", username: "nia-nutmeg", password: "nutmeg-old-1", websites: [{ uri: "https://account.nutmeg-isp.test" }] },
  { name: "Olive personal", username: "oli", password: "olive-personal-1", websites: [{ uri: "https://account.olive-hosting.test" }] },
  { name: "Olive work", username: "oli-work", password: "olive-work-1", websites: [{ uri: "https://account.olive-hosting.test" }] },
  { name: "Poplar home", username: "pat", password: "poplar-home-1", websites: [{ uri: "https://mail.poplar-mail.test" }] },
  { name: "Poplar office", username: "pat-office", password: "poplar-office-1", websites: [{ uri: "https://mail.poplar-mail.test" }] },
  { name: "Quince Games", username: "quinn", password: "quince-old-1", websites: [{ uri: "https://www.quince-games.test" }] },
  {
    name: "Rowan",
    username: "ro",
    password: "rowan-old-1",
    websites: [{ uri: "https://rowan-cloud.test" }, { uri: "https://rowan-console.test" }],
  },
  { name: "Spruce School", username: "sky", password: "spruce-old-1", websites: [{ uri: "https://www.spruce-school.test", match: 1 }] },
  { name: "Tamarack Tickets", username: "tam", password: "tamarack-1", websites: [{ uri: "https://www.tamarack-tickets.test" }] },
  { name: "Cobalt ISP", username: "cy-cobalt", password: "cobalt-old-1", websites: [{ uri: "https://account.cobalt-isp.test" }] },
  {
    name: "Sienna ISP",
    username: "sid@sienna-isp.test",
    password: "sienna-old-1",
    websites: [{ uri: "https://account.sienna-isp.test" }],
  },
];

/** What must happen when a flow ends. */
type Expect =
  | { offer: "nothing" }
  | { offer: "save"; username: string; password: string }
  | { offer: "update"; item: string; password: string };

type Steps = {
  /** Opens a page of the flow's site and waits until the extension has scanned it for this field. */
  open(path: string, field: string): Promise<void>;
  /** Types into a field key by key, as a person does. */
  type(selector: string, text: string): Promise<void>;
  /** Pastes into a field from the clipboard. */
  paste(selector: string, text: string): Promise<void>;
  /** Presses a button that sends the form, and waits for the page the site answers with. */
  submit(selector: string): Promise<void>;
};

type Flow = {
  id: string;
  /** The pattern it stands for. */
  what: string;
  /** The site, scheme and host: the website a saved login must have. */
  site: string;
  /** The site's password, when the site checks the one it's sent. */
  sitePassword?: string;
  /** What the person does, ending once the site's last page has loaded. */
  steps: (page: Page, s: Steps) => Promise<void>;
  expect: Expect;
  /** Why ours doesn't get it right today; leave out when it does. */
  known?: string;
};

/** A plain sign-in on the flow's site: the generic sign-in page, a username and a password. */
const signIn = (username: string, password: string, next?: string) => async (page: Page, s: Steps) => {
  await s.open(`/save/sign-in.html${next ? `?next=${next}` : ""}`, "username");
  await s.type("#username", username);
  await s.type("#password", password);
  await s.submit("button[type=submit]");
};

/** A sign-in, then a code step on a page of its own, the code typed or pasted. */
const withCode = (shape: "masked" | "tagged" | "bare", how: "typed" | "pasted", username: string, password: string) => {
  const field = { masked: "otp", tagged: "code", bare: "f1" }[shape];
  return async (page: Page, s: Steps) => {
    await signIn(username, password, `code-${shape}.html`)(page, s);
    await s.open("", field);
    await (how === "typed" ? s.type : s.paste)(`#${field}`, "731905");
    await s.submit("button[type=submit]");
  };
};

const flows: Flow[] = [
  {
    id: "sign-up",
    what: "a sign-up: an email address and a new password typed twice",
    site: "https://www.harbor-shop.test",
    steps: async (page, s) => {
      await s.open("/save/signup-email.html", "email");
      await s.type("#email", "hal@harbor-shop.test");
      await s.type("#password", "harbor-new-1");
      await s.type("#confirm", "harbor-new-1");
      await s.submit("button[type=submit]");
    },
    expect: { offer: "save", username: "hal@harbor-shop.test", password: "harbor-new-1" },
  },
  {
    id: "sign-up-username",
    what: "a sign-up with a username, then an email address typed twice: the username, never the confirmation",
    site: "https://www.lantern-forum.test",
    steps: async (page, s) => {
      await s.open("/save/signup-username.html", "username");
      await s.type("#username", "lark-lantern");
      await s.type("#email", "lark@lantern-forum.test");
      await s.type("#confirm-email", "lark@lantern-forum.test");
      await s.type("#password", "lantern-new-1");
      await s.type("#confirm-password", "lantern-new-1");
      await s.submit("button[type=submit]");
    },
    expect: { offer: "save", username: "lark-lantern", password: "lantern-new-1" },
  },
  {
    id: "signed-in-saved",
    what: "a sign-in with a login already saved, as saved: no prompt",
    site: "https://login.cedar-bank.test",
    steps: signIn("cam@cedar-bank.test", "cedar-pass-1"),
    expect: { offer: "nothing" },
  },
  {
    id: "changed-password",
    what: "a sign-in with a saved login's username and a new password: an update of that login",
    site: "https://app.juniper-crm.test",
    steps: signIn("jo-juniper", "juniper-new-2"),
    expect: { offer: "update", item: "Juniper CRM", password: "juniper-new-2" },
  },
  {
    id: "two-pages",
    what: "the username on one page, the password on the next, with no username field",
    site: "https://id.birch-mail.test",
    steps: async (page, s) => {
      await s.open("/save/username-step.html", "email");
      await s.type("#email", "bo@birch-mail.test");
      await s.submit("button[type=submit]");
      await s.open("", "password");
      await s.type("#password", "birch-new-1");
      await s.submit("button[type=submit]");
    },
    expect: { offer: "save", username: "bo@birch-mail.test", password: "birch-new-1" },
  },
  {
    id: "username-prefilled",
    what: "the username already in its field when the page comes, not typed",
    site: "https://www.elm-library.test",
    steps: async (page, s) => {
      await s.open("/save/prefilled.html", "password");
      await s.type("#password", "elm-new-1");
      await s.submit("button[type=submit]");
    },
    expect: { offer: "save", username: "eve-elm", password: "elm-new-1" },
  },
  {
    id: "username-remembered",
    what: "the site fills in the username it remembers after the page loads, not typed",
    site: "https://www.fern-travel.test",
    steps: async (page, s) => {
      await s.open("/save/remembered.html", "password");
      await expect(page.locator("#username")).toHaveValue("fen-fern", { timeout: 10_000 });
      await s.type("#password", "fern-new-1");
      await s.submit("button[type=submit]");
    },
    expect: { offer: "save", username: "fen-fern", password: "fern-new-1" },
  },
  {
    id: "code-masked-typed",
    what: "a sign-in, then a masked code field, the code typed: the password, never the code",
    site: "https://portal.fir-health.test",
    steps: withCode("masked", "typed", "fi-fir", "fir-new-1"),
    expect: { offer: "save", username: "fi-fir", password: "fir-new-1" },
  },
  {
    id: "code-masked-pasted",
    what: "a sign-in, then a masked code field, the code pasted",
    site: "https://portal.gorse-health.test",
    steps: withCode("masked", "pasted", "go-gorse", "gorse-new-1"),
    expect: { offer: "save", username: "go-gorse", password: "gorse-new-1" },
  },
  {
    id: "code-tagged-typed",
    what: "a sign-in, then a code field tagged one-time-code, the code typed",
    site: "https://my.hazel-tax.test",
    steps: withCode("tagged", "typed", "ha-hazel", "hazel-new-1"),
    expect: { offer: "save", username: "ha-hazel", password: "hazel-new-1" },
  },
  {
    id: "code-tagged-pasted",
    what: "a sign-in, then a code field tagged one-time-code, the code pasted",
    site: "https://my.holly-tax.test",
    steps: withCode("tagged", "pasted", "ho-holly", "holly-new-1"),
    expect: { offer: "save", username: "ho-holly", password: "holly-new-1" },
  },
  {
    id: "code-bare-typed",
    what: "a sign-in, then a masked field known only by its label, the code typed",
    site: "https://app.ivy-pay.test",
    steps: withCode("bare", "typed", "iv-ivy", "ivy-new-1"),
    expect: { offer: "save", username: "iv-ivy", password: "ivy-new-1" },
  },
  {
    id: "code-bare-pasted",
    what: "a sign-in, then a masked field known only by its label, the code pasted",
    site: "https://app.iris-pay.test",
    steps: withCode("bare", "pasted", "ir-iris", "iris-new-1"),
    expect: { offer: "save", username: "ir-iris", password: "iris-new-1" },
  },
  {
    id: "pin-beside",
    what: "a customer ID, a password, and a masked security PIN in one form: the password, never the PIN",
    site: "https://online.kestrel-bank.test",
    steps: async (page, s) => {
      await s.open("/save/pin-beside.html", "customer");
      await s.type("#customer", "kit-kestrel");
      await s.type("#password", "kestrel-new-1");
      await s.type("#pin", "4821");
      await s.submit("button[type=submit]");
    },
    expect: { offer: "save", username: "kit-kestrel", password: "kestrel-new-1" },
  },
  {
    id: "pin-after",
    what: "a PIN box after the password, known by its label and number keypad, typed last",
    site: "https://online.linden-bank.test",
    steps: async (page, s) => {
      await s.open("/save/pin-after.html", "email");
      await s.type("#email", "lin@linden-bank.test");
      await s.type("#password", "linden-new-1");
      await s.type("#extra", "9035");
      await s.submit("button[type=submit]");
    },
    expect: { offer: "save", username: "lin@linden-bank.test", password: "linden-new-1" },
  },
  {
    id: "account-number",
    what: "an account number instead of a username, in a phone-style field",
    site: "https://online.magnolia-power.test",
    steps: async (page, s) => {
      await s.open("/save/account-number.html", "account");
      await s.type("#account", "5550192837");
      await s.type("#password", "magnolia-new-1");
      await s.submit("button[type=submit]");
    },
    expect: { offer: "save", username: "5550192837", password: "magnolia-new-1" },
  },
  {
    id: "change-password",
    what: "a change-password form with no username on the page: an update of the site's login",
    site: "https://account.nutmeg-isp.test",
    steps: async (page, s) => {
      await s.open("/save/change-password.html", "current");
      await s.type("#current", "nutmeg-old-1");
      await s.type("#new", "nutmeg-new-2");
      await s.type("#confirm", "nutmeg-new-2");
      await s.submit("button[type=submit]");
    },
    expect: { offer: "update", item: "Nutmeg ISP", password: "nutmeg-new-2" },
  },
  {
    id: "change-password-two-accounts",
    what: "a change-password form on a site with two saved accounts: the one whose password was typed",
    site: "https://account.olive-hosting.test",
    steps: async (page, s) => {
      await s.open("/save/change-password.html", "current");
      await s.type("#current", "olive-work-1");
      await s.type("#new", "olive-work-2");
      await s.type("#confirm", "olive-work-2");
      await s.submit("button[type=submit]");
    },
    expect: { offer: "update", item: "Olive work", password: "olive-work-2" },
  },
  {
    id: "two-accounts",
    what: "a sign-in with a new password on a site with two saved accounts: the one signed in with",
    site: "https://mail.poplar-mail.test",
    steps: signIn("pat-office", "poplar-office-2"),
    expect: { offer: "update", item: "Poplar office", password: "poplar-office-2" },
  },
  {
    id: "subdomain",
    what: "a sign-in on another subdomain of a saved login's website: an update, not a second login",
    site: "https://accounts.quince-games.test",
    steps: signIn("quinn", "quince-new-2"),
    expect: { offer: "update", item: "Quince Games", password: "quince-new-2" },
  },
  {
    id: "second-website",
    what: "a sign-in on a saved login's second website: an update, not a second login",
    site: "https://login.rowan-console.test",
    steps: signIn("ro", "rowan-new-2"),
    expect: { offer: "update", item: "Rowan", password: "rowan-new-2" },
  },
  {
    id: "host-match",
    what: "a sign-in on the same site as a login set to match its host only: an update, never a second login",
    site: "https://portal.spruce-school.test",
    steps: signIn("sky", "spruce-new-2"),
    expect: { offer: "update", item: "Spruce School", password: "spruce-new-2" },
  },
  {
    id: "wrong-password-saved",
    what: "a saved login, a mistyped password the site refuses, then the right one: nothing, never the mistake",
    site: "https://www.tamarack-tickets.test",
    sitePassword: "tamarack-1",
    steps: async (page, s) => {
      await signIn("tam", "tamarack-oops")(page, s);
      await expect(page.getByRole("alert")).toHaveText("That password isn't right. Try again.");
      await s.open("", "password");
      await s.type("#password", "tamarack-1");
      await s.submit("button[type=submit]");
      await expect(page.getByRole("heading", { name: "Welcome back" })).toBeVisible();
    },
    expect: { offer: "nothing" },
  },
  {
    id: "wrong-password-new",
    what: "a new login, a mistyped password the site refuses, then the right one: the right one only",
    site: "https://www.umber-games.test",
    sitePassword: "umber-right-1",
    steps: async (page, s) => {
      await signIn("ula", "umber-wrong-1")(page, s);
      await expect(page.getByRole("alert")).toHaveText("That password isn't right. Try again.");
      await s.open("", "password");
      await s.type("#password", "umber-right-1");
      await s.submit("button[type=submit]");
      await expect(page.getByRole("heading", { name: "Welcome back" })).toBeVisible();
    },
    expect: { offer: "save", username: "ula", password: "umber-right-1" },
  },
  {
    id: "spa-button",
    what: "a single-page app: no form, a plain button, a fetch, and no new page",
    site: "https://app.violet-notes.test",
    steps: async (page, s) => {
      await s.open("/save/spa-button.html", "username");
      await s.type("#username", "vi-violet");
      await s.type("#password", "violet-new-1");
      await page.waitForTimeout(300);
      await page.getByRole("button", { name: "Sign in" }).click();
      await expect(page.getByRole("heading", { name: "Your notes" })).toBeVisible();
    },
    expect: { offer: "save", username: "vi-violet", password: "violet-new-1" },
  },
  {
    id: "spa-enter",
    what: "a single-page app that signs in on Enter in the password field: no form, no button, no new page",
    site: "https://app.willow-chat.test",
    steps: async (page, s) => {
      await s.open("/save/spa-enter.html", "username");
      await s.type("#username", "wil-willow");
      await s.type("#password", "willow-new-1");
      await page.waitForTimeout(300);
      await page.locator("#password").press("Enter");
      await expect(page.getByRole("heading", { name: "Your chats" })).toBeVisible();
    },
    expect: { offer: "save", username: "wil-willow", password: "willow-new-1" },
  },
];

/** The flows to run: SAVE_ONLY=<id>[,<id>...] runs only those, while working on them. */
const toRun = () => flows.filter((f) => !process.env.SAVE_ONLY || process.env.SAVE_ONLY.split(",").includes(f.id));

/** The extension's background, through upstream's `self.bitwardenMain` debugging handle. */
const worker = (context: BrowserContext) => context.serviceWorkers()[0];

/**
 * Records every prompt the background makes from now on: each message it
 * puts in its queue (upstream's `notificationQueue`) for a tab, with what it
 * offers. Installed again before each flow in case the worker started over.
 */
async function recordPrompts(context: BrowserContext) {
  await worker(context).evaluate(() => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const global = self as any;
    const queue = global.bitwardenMain.notificationBackground.notificationQueue;
    if (queue.saveCorpusRecorder) {
      return;
    }
    global.saveCorpusPrompts = [];
    const push = queue.push;
    queue.push = function (this: unknown, ...messages: { tab?: { id?: number }; type: string; data?: unknown }[]) {
      for (const message of messages) {
        global.saveCorpusPrompts.push({
          tabId: message.tab?.id ?? null,
          type: message.type,
          data: JSON.parse(JSON.stringify(message.data ?? null)),
        });
      }
      return push.apply(this, messages);
    };
    queue.saveCorpusRecorder = true;
  });
}

type Prompt =
  | { type: "add"; data: { username: string; password: string; uri: string } }
  | { type: "change"; data: { cipherIds: string[]; newPassword: string } }
  | { type: string; data: unknown };

async function promptsFor(context: BrowserContext, tabId: number): Promise<Prompt[]> {
  return worker(context).evaluate(
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (tabId) => ((self as any).saveCorpusPrompts ?? []).filter((p: { tabId: number }) => p.tabId === tabId),
    tabId,
  );
}

async function tabIdOf(context: BrowserContext, page: Page): Promise<number> {
  const id = await worker(context).evaluate(
    async (url) => (await chrome.tabs.query({})).find((t) => t.url === url)?.id ?? null,
    page.url(),
  );
  if (id == null) {
    throw new Error(`no tab for ${page.url()}`);
  }
  return id;
}

type Login = {
  id: string;
  name: string;
  username: string | null;
  password: string | null;
  uris: string[];
  /** Keykeeper's own notes on the item: the sign-up note and the password change marker. */
  notes: Record<string, string>;
  history: string[];
};

/** Every login in the vault, as the extension has it. */
async function vault(context: BrowserContext): Promise<Login[]> {
  return worker(context).evaluate(async () => {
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
    const all: any[] = await main.cipherService.getAllDecrypted(userId);
    return all
      .filter((c) => c.type === 1 && c.deletedDate == null)
      .map((c) => ({
        id: c.id,
        name: c.name,
        username: c.login?.username ?? null,
        password: c.login?.password ?? null,
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        uris: (c.login?.uris ?? []).map((u: any) => u.uri),
        notes: Object.fromEntries(
          // eslint-disable-next-line @typescript-eslint/no-explicit-any
          (c.fields ?? [])
            .filter((f: any) => ["keykeeper.signup", "keykeeper.password-change"].includes(f.name))
            .map((f: any) => [f.name, f.value]),
        ),
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        history: (c.passwordHistory ?? []).map((h: any) => h.password),
      }));
  });
}

const hostOf = (site: string) => new URL(site).hostname;
const nameFor = (site: string) => hostOf(site).replace(/^www\./, "");
const originOf = (uri: string) => {
  try {
    return new URL(uri).origin;
  } catch {
    return null;
  }
};

function describePrompt(prompt: Prompt, names: Map<string, string>): string {
  if (prompt.type === "add") {
    const { username, password } = (prompt as Extract<Prompt, { type: "add" }>).data;
    return `save ${username || "(no username)"} / ${password}`;
  }
  if (prompt.type === "change") {
    const { cipherIds, newPassword } = (prompt as Extract<Prompt, { type: "change" }>).data;
    const which = cipherIds.map((id) => names.get(id) ?? id);
    return `update ${which.length === 1 ? which[0] : `one of ${which.join(", ")}`} to ${newPassword}`;
  }
  return prompt.type;
}

function describeExpect(e: Expect): string {
  return e.offer === "nothing"
    ? "nothing"
    : e.offer === "save"
      ? `save ${e.username} / ${e.password}`
      : `update ${e.item} to ${e.password}`;
}

/** Whether a prompt is the one the flow must end with. */
function isExpected(prompt: Prompt, e: Expect, ids: Map<string, string>): boolean {
  if (e.offer === "save" && prompt.type === "add") {
    const { username, password } = (prompt as Extract<Prompt, { type: "add" }>).data;
    return username === e.username && password === e.password;
  }
  if (e.offer === "update" && prompt.type === "change") {
    const { cipherIds, newPassword } = (prompt as Extract<Prompt, { type: "change" }>).data;
    return newPassword === e.password && cipherIds.length === 1 && cipherIds[0] === ids.get(e.item);
  }
  return false;
}

type Saved = { name: string; websites: string[]; username: string | null; password: string | null };

type Result = {
  id: string;
  what: string;
  expected: string;
  right: boolean;
  known?: string;
  /** Every prompt during the flow, in order. */
  prompts: string[];
  /** What the vault holds after the person answered: the new or updated login. */
  saved?: Saved;
  detail: string;
};

/**
 * Answers the prompt on the page as the person would: Save for a new login,
 * Update beside the one login it offers. Then waits for the vault to change.
 */
async function answerPrompt(context: BrowserContext, page: Page, e: Expect, before: Login[]) {
  await expect.poll(() => hasNotificationBar(page), { timeout: 10_000, message: "the prompt never showed" }).toBe(true);
  const bar = page.frames().find((f) => f.url().includes("notification/bar.html"))!;
  if (e.offer === "save") {
    await bar.getByRole("button", { name: "Save", exact: true }).click();
  } else {
    await bar.getByRole("button", { name: /^Update/ }).click();
  }
  const changed = async () => {
    const after = await vault(context);
    return (
      after.length !== before.length ||
      after.some((login) => {
        const was = before.find((b) => b.id === login.id);
        return was == null || was.password !== login.password;
      })
    );
  };
  await expect.poll(changed, { timeout: 15_000, message: "the vault didn't change after the answer" }).toBe(true);
}

/** What the vault says about the flow's login, and what's wrong with it. */
function judgeVault(flow: Flow, before: Login[], after: Login[]): { saved?: Saved; wrong: string[] } {
  const wrong: string[] = [];
  const e = flow.expect;
  const added = after.filter((a) => !before.some((b) => b.id === a.id));
  const changed = after.filter((a) => {
    const was = before.find((b) => b.id === a.id);
    return was != null && (was.password !== a.password || was.username !== a.username || was.name !== a.name);
  });
  const asSaved = (login: Login): Saved => ({
    name: login.name,
    websites: login.uris,
    username: login.username,
    password: login.password,
  });
  if (e.offer === "save") {
    if (added.length !== 1) {
      wrong.push(`${added.length} new logins`);
    }
    if (changed.length) {
      wrong.push(`changed ${changed.map((c) => c.name).join(", ")}`);
    }
    const login = added[0];
    if (!login) {
      return { wrong };
    }
    if (login.name !== nameFor(flow.site)) {
      wrong.push(`named "${login.name}", not "${nameFor(flow.site)}"`);
    }
    if (!login.uris.some((uri) => originOf(uri) === flow.site)) {
      wrong.push(`websites ${JSON.stringify(login.uris)}, without ${flow.site}`);
    }
    if (login.username !== e.username) {
      wrong.push(`username "${login.username}"`);
    }
    if (login.password !== e.password) {
      wrong.push(`password "${login.password}"`);
    }
    return { saved: asSaved(login), wrong };
  }
  if (e.offer === "update") {
    if (added.length) {
      wrong.push(`a new login: ${added.map((a) => `"${a.name}" ${a.username}`).join(", ")}`);
    }
    const target = after.find((a) => a.name === e.item);
    const others = changed.filter((c) => c.name !== e.item);
    if (others.length) {
      wrong.push(`changed ${others.map((c) => c.name).join(", ")}`);
    }
    if (!target || target.password !== e.password) {
      wrong.push(`${e.item}'s password is "${target?.password}"`);
    }
    return { saved: target ? asSaved(target) : undefined, wrong };
  }
  return { wrong };
}

/**
 * What a person does in a flow's tab. A person takes a moment between fields
 * and before sending; so do these. `opened` hears of each page opened.
 */
function stepsFor(
  context: BrowserContext,
  page: Page,
  site: string,
  opened: () => Promise<void>,
): Steps {
  return {
    open: async (where, field) => {
      if (where) {
        await page.goto(`${site}${where}`);
      }
      await opened();
      await waitForExtensionScan(context, page, field);
    },
    type: async (selector, text) => {
      await page.locator(selector).click();
      await page.locator(selector).pressSequentially(text, { delay: 20 });
    },
    paste: async (selector, text) => {
      const field = page.locator(selector);
      await field.click();
      const copied = await page
        .evaluate((t) => navigator.clipboard.writeText(t), text)
        .then(() => true)
        .catch(() => false);
      if (copied) {
        await page.keyboard.press("ControlOrMeta+V");
      }
      // Where the browser's clipboard doesn't reach the page, the text goes
      // in as a paste does: one input, no keys.
      if ((await field.inputValue()) !== text) {
        await field.fill("");
        await page.keyboard.insertText(text);
      }
    },
    submit: async (selector) => {
      await page.waitForTimeout(300);
      await Promise.all([page.waitForEvent("load"), page.locator(selector).click()]);
    },
  };
}

/** Runs one flow in a tab of its own and says whether it ended as it must. */
async function run(context: BrowserContext, flow: Flow): Promise<Result> {
  const result: Result = {
    id: flow.id,
    what: flow.what,
    expected: describeExpect(flow.expect),
    right: false,
    known: flow.known,
    prompts: [],
    detail: "",
  };
  const page = await context.newPage();
  page.on("dialog", (dialog) => dialog.dismiss().catch(() => {}));
  const names = new Map<string, string>();
  const ids = new Map<string, string>();
  let tabId: number | null = null;
  try {
    await recordPrompts(context);
    const before = await vault(context);
    for (const login of before) {
      names.set(login.id, login.name);
      ids.set(login.name, login.id);
    }

    const steps = stepsFor(context, page, flow.site, async () => {
      tabId ??= await tabIdOf(context, page);
    });
    await flow.steps(page, steps);
    if (tabId == null) {
      throw new Error("the flow opened no page");
    }

    // Absence can only be checked over a window; a prompt comes within about
    // a second. Once one has, anything the flow's last page does after it
    // has its chance too.
    if (flow.expect.offer === "nothing") {
      await page.waitForTimeout(5000);
    } else {
      await expect
        .poll(async () => (await promptsFor(context, tabId!)).length, { timeout: 10_000 })
        .toBeGreaterThan(0)
        .catch(() => {});
      await page.waitForTimeout(3000);
    }
    const prompts = await promptsFor(context, tabId);
    result.prompts = prompts.map((p) => describePrompt(p, names));

    if (flow.expect.offer === "nothing") {
      result.right = prompts.length === 0;
      result.detail = result.right ? "" : `prompted: ${result.prompts.join("; ")}`;
      return result;
    }
    if (prompts.length === 0) {
      result.detail = "no prompt";
      return result;
    }
    const strays = prompts.filter((p) => !isExpected(p, flow.expect, ids));
    if (strays.length) {
      result.detail = `prompted: ${result.prompts.join("; ")}`;
      return result;
    }

    await answerPrompt(context, page, flow.expect, before);
    const judged = judgeVault(flow, before, await vault(context));
    result.saved = judged.saved;
    result.right = judged.wrong.length === 0;
    result.detail = judged.wrong.join("; ");
  } catch (e) {
    result.right = false;
    result.detail = `${result.detail ? `${result.detail}; ` : ""}${e instanceof Error ? e.message.split("\n")[0] : String(e)}`;
  } finally {
    await page.close();
  }
  return result;
}

// Generated passwords and logins added by hand (DESIGN.md, "Generated
// passwords are saved at once"). These flows check more than what the save
// prompt offers: what the vault holds before the form is sent, the note a
// login saved early carries, and the "Login saved" a finished one shows
// instead of a question. Each says what's wrong, if anything.

/** A flow checked along the way, not only at its end. */
type CheckedFlow = {
  id: string;
  what: string;
  /** What must happen, in words, for the scoreboard. */
  expected: string;
  site: string;
  /** The site turns sign-ups down. */
  refusesSignUps?: boolean;
  run: (kit: Kit) => Promise<string[]>;
  /** Why ours doesn't get it right today; leave out when it does. */
  known?: string;
};

type Kit = {
  context: BrowserContext;
  extensionId: string;
  page: Page;
  s: Steps;
  site: string;
  /** The vault before the flow. */
  before: Login[];
  vault: () => Promise<Login[]>;
  /** The login with this password, once there is one (within ten seconds), or null. */
  savedWith: (password: string) => Promise<Login | null>;
  /** Picks the generated password the menu inside a new-password field suggests, and gives it. */
  fillSuggested: (selector: string) => Promise<string>;
  /** What's wrong with the end of a sent form: a question asked, or no "Login saved". */
  confirmedWithoutQuestion: () => Promise<string[]>;
  /** Every prompt so far, in words. */
  prompts: () => Promise<string[]>;
};

const signupNote = (login: Login | null) => {
  try {
    return (JSON.parse(login?.notes["keykeeper.signup"] ?? "null") as { state?: string } | null)
      ?.state ?? null;
  } catch {
    return null;
  }
};

/**
 * What's wrong with a login a generated password was saved as: it isn't
 * there, or isn't the only new one, or doesn't have the site's address, a
 * name from the site, the username, the password, and the note (or none).
 */
function newLoginWrong(
  kit: Kit,
  login: Login | null,
  after: Login[],
  want: { username: string | null; password: string; note: string | null },
  when: string,
): string[] {
  if (login == null) {
    return [`nothing saved ${when}`];
  }
  const wrong: string[] = [];
  const added = after.filter((a) => !kit.before.some((b) => b.id === a.id));
  if (added.length !== 1) {
    wrong.push(`${added.length} new logins ${when}`);
  }
  if (login.name !== nameFor(kit.site)) {
    wrong.push(`named "${login.name}" ${when}`);
  }
  if (!login.uris.some((uri) => originOf(uri) === kit.site)) {
    wrong.push(`websites ${JSON.stringify(login.uris)} ${when}`);
  }
  if (want.username != null && login.username !== want.username) {
    wrong.push(`username "${login.username}" ${when}`);
  }
  if (signupNote(login) !== want.note) {
    wrong.push(`note ${signupNote(login) ?? "none"} ${when}, not ${want.note ?? "none"}`);
  }
  return wrong;
}

/** airfrance.com's published password rules (site-password-rules.spec.ts). */
const followsAirFranceRules = (password: string) =>
  /^[-A-Za-z0-9!#$&+/?@_]{8,12}$/.test(password) &&
  /[a-z]/.test(password) &&
  /[A-Z]/.test(password) &&
  /[0-9]/.test(password);

const signUpGenerated = async (kit: Kit, email: string) => {
  await kit.s.open("/save/signup-generated.html", "email");
  await kit.s.type("#email", email);
  return kit.fillSuggested("#new-password");
};

const checkedFlows: CheckedFlow[] = [
  {
    id: "generated-sign-up",
    what: "a sign-up with the menu's suggested password, then sent",
    expected: "saved before the form is sent, with the note; then the note off and Login saved, no question",
    site: "https://www.garnet-shop.test",
    run: async (kit) => {
      const password = await signUpGenerated(kit, "gil@garnet-shop.test");
      const early = await kit.savedWith(password);
      const wrong = newLoginWrong(
        kit,
        early,
        await kit.vault(),
        { username: "gil@garnet-shop.test", password, note: "pending" },
        "before the form was sent",
      );
      await kit.s.submit("button[type=submit]");
      wrong.push(...(await kit.confirmedWithoutQuestion()));
      const after = await kit.vault();
      const login = after.find((l) => l.password === password) ?? null;
      wrong.push(
        ...newLoginWrong(
          kit,
          login,
          after,
          { username: "gil@garnet-shop.test", password, note: null },
          "after the site took it",
        ),
      );
      return wrong;
    },
  },
  {
    id: "generated-left",
    what: "a sign-up with the menu's suggested password, left before it's sent",
    expected: "saved before the form is sent, and kept with the note after the page is left",
    site: "https://www.jasper-shop.test",
    run: async (kit) => {
      const password = await signUpGenerated(kit, "jo@jasper-shop.test");
      await kit.savedWith(password);
      await kit.page.goto("https://www.elsewhere-news.test/save/welcome.html");
      await kit.page.waitForTimeout(3000);
      const after = await kit.vault();
      const login = after.find((l) => l.password === password) ?? null;
      return newLoginWrong(
        kit,
        login,
        after,
        { username: "jo@jasper-shop.test", password, note: "pending" },
        "after the page was left",
      );
    },
  },
  {
    id: "generated-spa",
    what: "a single-page app's sign-up with the suggested password: no form, a button, a fetch",
    expected: "saved before it's sent, with the note; then the note off and Login saved, no question",
    site: "https://app.onyx-notes.test",
    run: async (kit) => {
      await kit.s.open("/save/spa-signup.html", "email");
      await kit.s.type("#email", "oz@onyx-notes.test");
      const password = await kit.fillSuggested("#new-password");
      const early = await kit.savedWith(password);
      const wrong = newLoginWrong(
        kit,
        early,
        await kit.vault(),
        { username: "oz@onyx-notes.test", password, note: "pending" },
        "before it was sent",
      );
      await kit.page.waitForTimeout(300);
      await kit.page.getByRole("button", { name: "Create account" }).click();
      await expect(kit.page.getByRole("heading", { name: "Welcome" })).toBeVisible();
      wrong.push(...(await kit.confirmedWithoutQuestion()));
      const after = await kit.vault();
      const login = after.find((l) => l.password === password) ?? null;
      wrong.push(
        ...newLoginWrong(
          kit,
          login,
          after,
          { username: "oz@onyx-notes.test", password, note: null },
          "after the site took it",
        ),
      );
      return wrong;
    },
  },
  {
    id: "generated-change-password",
    what: "a change-password page with the menu's suggested password",
    expected:
      "the site's login gets it before the form is sent, the old one in its history, marked; then unmarked and Login saved",
    site: "https://account.cobalt-isp.test",
    run: async (kit) => {
      const wrong: string[] = [];
      await kit.s.open("/save/change-password.html", "current");
      await kit.s.type("#current", "cobalt-old-1");
      const password = await kit.fillSuggested("#new");
      const early = await kit.savedWith(password);
      if (early == null) {
        wrong.push("nothing saved before the form was sent");
      } else {
        if (early.name !== "Cobalt ISP") {
          wrong.push(`saved on "${early.name}", not Cobalt ISP`);
        }
        if (!early.history.includes("cobalt-old-1")) {
          wrong.push("the old password isn't in its history");
        }
        if (early.notes["keykeeper.password-change"] == null) {
          wrong.push("not marked as a change not yet finished");
        }
      }
      await kit.s.submit("button[type=submit]");
      wrong.push(...(await kit.confirmedWithoutQuestion()));
      const after = await kit.vault();
      const cobalt = after.find((l) => l.name === "Cobalt ISP");
      if (cobalt?.password !== password) {
        wrong.push("Cobalt ISP hasn't the new password after the site took it");
      }
      if (cobalt?.notes["keykeeper.password-change"] != null) {
        wrong.push("still marked after the site took it");
      }
      if (after.length !== kit.before.length) {
        wrong.push(`${after.length - kit.before.length} new logins`);
      }
      return wrong;
    },
  },
  {
    id: "generated-sign-up-fails",
    what: "a sign-up with the suggested password that the site turns down",
    expected: "saved before the form is sent; kept, with the note saying it was turned down, no question",
    site: "https://www.flint-games.test",
    refusesSignUps: true,
    run: async (kit) => {
      const password = await signUpGenerated(kit, "fay@flint-games.test");
      await kit.savedWith(password);
      await kit.s.submit("button[type=submit]");
      await expect(kit.page.getByRole("alert")).toHaveText(
        "That email address already has an account.",
      );
      await kit.page.waitForTimeout(3000);
      const wrong: string[] = [];
      const asked = await kit.prompts();
      if (asked.length) {
        wrong.push(`asked: ${asked.join("; ")}`);
      }
      const after = await kit.vault();
      const login = after.find((l) => l.password === password) ?? null;
      wrong.push(
        ...newLoginWrong(
          kit,
          login,
          after,
          { username: "fay@flint-games.test", password, note: "refused" },
          "after the site turned it down",
        ),
      );
      return wrong;
    },
  },
  {
    id: "generated-username-after",
    what: "the suggested password first, then the username typed",
    expected: "one login, saved at once, that gets the username typed after; then Login saved",
    site: "https://www.amber-forum.test",
    run: async (kit) => {
      await kit.s.open("/save/signup-generated.html", "email");
      const password = await kit.fillSuggested("#new-password");
      await kit.savedWith(password);
      await kit.s.type("#email", "ada@amber-forum.test");
      await kit.page.keyboard.press("Tab");
      const typed = await expect
        .poll(
          async () => (await kit.vault()).find((l) => l.password === password)?.username ?? null,
          { timeout: 10_000 },
        )
        .toBe("ada@amber-forum.test")
        .then(() => true, () => false);
      const wrong = typed ? [] : ["the username typed after it never reached the login"];
      const early = await kit.vault();
      wrong.push(
        ...newLoginWrong(
          kit,
          early.find((l) => l.password === password) ?? null,
          early,
          { username: "ada@amber-forum.test", password, note: "pending" },
          "before the form was sent",
        ),
      );
      await kit.s.submit("button[type=submit]");
      wrong.push(...(await kit.confirmedWithoutQuestion()));
      const after = await kit.vault();
      wrong.push(
        ...newLoginWrong(
          kit,
          after.find((l) => l.password === password) ?? null,
          after,
          { username: "ada@amber-forum.test", password, note: null },
          "after the site took it",
        ),
      );
      return wrong;
    },
  },
  {
    id: "generated-form-rules",
    what: "a sign-up whose fields say what they take: 12 to 16 characters and one of - ! # $",
    expected: "the menu's suggested password meets the form's own rules, and is saved at once",
    site: "https://www.slate-bank.test",
    run: async (kit) => {
      await kit.s.open("/save/signup-rules.html", "email");
      await kit.s.type("#email", "sal@slate-bank.test");
      const password = await kit.fillSuggested("#new-password");
      const wrong: string[] = [];
      if (
        !/^.{12,16}$/.test(password) ||
        !/[a-z]/.test(password) ||
        !/[A-Z]/.test(password) ||
        !/[0-9]/.test(password) ||
        !/[-!#$]/.test(password)
      ) {
        wrong.push(`suggested "${password}", against the form's rules`);
      }
      if ((await kit.savedWith(password)) == null) {
        wrong.push("nothing saved before the form was sent");
      }
      return wrong;
    },
  },
  {
    id: "change-form-pick-login",
    what: "a change-password form with the email there: the saved login picked from the email's menu",
    expected: "the current password filled; the new and confirm boxes empty; the email as it was",
    site: "https://account.sienna-isp.test",
    run: async (kit) => {
      await kit.s.open("/save/change-password-email.html", "email");
      await kit.page.locator("#email").click();
      // The field has a value, so its menu opens on ArrowDown, as a person opens it.
      await kit.page.keyboard.press("ArrowDown");
      await chooseFirstInlineMenuItem(kit.context, kit.page, "Sienna ISP");
      await kit.page.waitForTimeout(1000);
      const wrong: string[] = [];
      const value = (selector: string) => kit.page.locator(selector).inputValue();
      if ((await value("#current")) !== "sienna-old-1") {
        wrong.push(`current password "${await value("#current")}"`);
      }
      for (const box of ["#new", "#confirm"]) {
        if ((await value(box)) !== "") {
          wrong.push(`${box.slice(1)} box filled with the saved password`);
        }
      }
      if ((await value("#email")) !== "sid@sienna-isp.test") {
        wrong.push(`email changed to "${await value("#email")}"`);
      }
      return wrong;
    },
  },
  {
    id: "added-by-hand",
    what: "a login added by hand from the popup on a site, with the editor's generator",
    expected:
      "starts with the site's address and name; the generator follows the site's rules; saved as such",
    site: "https://www.airfrance.com",
    run: async (kit) => {
      const wrong: string[] = [];
      const popup = await openPopup(kit.context, kit.extensionId);
      await kit.s.open("/save/sign-in.html", "username");
      // The popup works on the tab in front, so the site's goes in front, and
      // the popup loads fresh, as when it opens.
      await kit.page.bringToFront();
      await popup.reload();
      // The plus icon's glyph is part of the button's accessible name.
      await popup.getByRole("button", { name: /^\W*Add$/ }).click();
      await popup.getByRole("menuitem", { name: /Login/ }).click();
      const name = popup.getByRole("textbox", { name: /Item name/ });
      await expect(name).toBeVisible();
      if ((await name.inputValue()) !== "airfrance.com") {
        wrong.push(`starts named "${await name.inputValue()}"`);
      }
      const website = await popup.getByRole("textbox", { name: "Website (URI)" }).inputValue();
      if (originOf(website) !== kit.site) {
        wrong.push(`starts with the website "${website}"`);
      }
      await popup.getByRole("textbox", { name: "Username", exact: true }).fill("ana-af");
      await popup.getByTestId("generate-password-button").click();
      await popup.getByTestId("select-button").click();
      const password = await popup.getByRole("textbox", { name: "Password", exact: true }).inputValue();
      if (!followsAirFranceRules(password)) {
        wrong.push(`the generator made "${password}", against the site's rules`);
      }
      await popup.getByRole("button", { name: "Save", exact: true }).click();
      const saved = await kit.savedWith(password);
      if (saved == null) {
        wrong.push("nothing saved");
      } else if (!saved.uris.some((uri) => originOf(uri) === kit.site)) {
        wrong.push(`saved with the websites ${JSON.stringify(saved.uris)}`);
      }
      await popup.close();
      return wrong;
    },
  },
];

/** The checked flows to run, by SAVE_ONLY as well. */
const checkedToRun = () =>
  checkedFlows.filter((f) => !process.env.SAVE_ONLY || process.env.SAVE_ONLY.split(",").includes(f.id));

/**
 * Picks the generated password the menu inside a new-password field
 * suggests ("Fill generated password"), with the keyboard, and gives what
 * it filled.
 */
async function fillSuggestedPassword(context: BrowserContext, page: Page, selector: string) {
  const field = page.locator(selector);
  await field.click();
  const list = await extensionFrame(page, "menu-list.html");
  await expect
    .poll(
      () =>
        hasElementDeep(
          context,
          list,
          (n) => n.nodeType === 3 && (n.nodeValue ?? "").includes("Fill generated password"),
        ),
      { timeout: 15_000 },
    )
    .toBe(true);
  // ArrowDown moves focus into the menu asynchronously; Enter waits for it.
  const focusLeftThePage = () => page.evaluate(() => document.activeElement?.tagName !== "INPUT");
  await expect(async () => {
    if (!(await focusLeftThePage())) {
      await page.keyboard.press("ArrowDown");
    }
    await expect.poll(focusLeftThePage, { timeout: 1000 }).toBe(true);
  }).toPass({ timeout: 10_000 });
  await page.keyboard.press("Enter");
  await expect(field).not.toHaveValue("");
  return field.inputValue();
}

/** Runs one checked flow in a tab of its own. */
async function runChecked(
  context: BrowserContext,
  extensionId: string,
  flow: CheckedFlow,
): Promise<Result> {
  const result: Result = {
    id: flow.id,
    what: flow.what,
    expected: flow.expected,
    right: false,
    known: flow.known,
    prompts: [],
    detail: "",
  };
  const page = await context.newPage();
  page.on("dialog", (dialog) => dialog.dismiss().catch(() => {}));
  let tabId: number | null = null;
  const names = new Map<string, string>();
  try {
    await recordPrompts(context);
    const before = await vault(context);
    for (const login of before) {
      names.set(login.id, login.name);
    }
    const prompts = async () =>
      tabId == null ? [] : (await promptsFor(context, tabId)).map((p) => describePrompt(p, names));
    const kit: Kit = {
      context,
      extensionId,
      page,
      s: stepsFor(context, page, flow.site, async () => {
        tabId ??= await tabIdOf(context, page);
      }),
      site: flow.site,
      before,
      vault: () => vault(context),
      savedWith: (password) =>
        expect
          .poll(async () => (await vault(context)).some((l) => l.password === password), {
            timeout: 10_000,
          })
          .toBe(true)
          .then(
            async () => (await vault(context)).find((l) => l.password === password) ?? null,
            () => null,
          ),
      fillSuggested: (selector) => fillSuggestedPassword(context, page, selector),
      confirmedWithoutQuestion: async () => {
        const wrong: string[] = [];
        const confirmed = await expect
          .poll(
            async () => {
              const bar = page.frames().find((f) => f.url().includes("notification/bar.html"));
              const text = bar ? await bar.locator("body").innerText().catch(() => "") : "";
              return text.includes("Login saved");
            },
            { timeout: 10_000 },
          )
          .toBe(true)
          .then(() => true, () => false);
        if (!confirmed) {
          wrong.push('no "Login saved"');
        }
        const asked = await prompts();
        if (asked.length) {
          wrong.push(`asked: ${asked.join("; ")}`);
        }
        return wrong;
      },
      prompts,
    };
    const wrong = await flow.run(kit);
    result.prompts = await prompts();
    result.right = wrong.length === 0;
    result.detail = wrong.join("; ");
  } catch (e) {
    result.right = false;
    result.detail = e instanceof Error ? e.message.split("\n")[0] : String(e);
  } finally {
    await page.close();
  }
  return result;
}

/** The export the vault starts from: Bitwarden's unencrypted JSON, which the web vault imports. */
function startingVault(): string {
  return JSON.stringify({
    encrypted: false,
    folders: [],
    items: items.map((item, i) => ({
      id: `5a7ec0e0-0000-4000-8000-${String(i + 1).padStart(12, "0")}`,
      folderId: null,
      type: 1,
      reprompt: 0,
      name: item.name,
      notes: null,
      favorite: false,
      fields: [],
      login: {
        uris: item.websites.map((w) => ({ match: w.match ?? null, uri: w.uri })),
        username: item.username,
        password: item.password,
        totp: null,
      },
      collectionIds: null,
    })),
  });
}

/** A new account with the starting vault, imported in the web vault. */
async function setUpAccount(context: BrowserContext, user: User) {
  const web = await createAccount(context, user);
  await web.goto(`${serverUrl}/#/tools/import`);
  await web.getByRole("combobox", { name: /File format/ }).click();
  await web.getByRole("option", { name: "Bitwarden (json)" }).click();
  await web.getByRole("textbox", { name: /copy\/paste the import file contents/ }).fill(startingVault());
  await web.getByRole("button", { name: "Import", exact: true }).click();
  const done = web.getByRole("dialog", { name: "Data successfully imported" });
  await expect(done.getByText(`A total of ${items.length} items were imported.`)).toBeVisible();
  await done.getByRole("button", { name: "Ok" }).click();
  await web.close();
}

/** Each site's password, set at the start of a run, so a run starts with the sites as they were. */
async function setUpSites(request: APIRequestContext) {
  const sites = [
    ...flows.map((f) => ({ site: f.site, password: f.sitePassword ?? null, refuse: false })),
    ...checkedFlows.map((f) => ({ site: f.site, password: null, refuse: f.refusesSignUps === true })),
  ];
  for (const { site, password, refuse } of sites) {
    const answer = await request.post(`${fixtureServer}/save/state?site=${hostOf(site)}`, {
      data: { password, refuse },
      ignoreHTTPSErrors: true,
    });
    expect(answer.status()).toBe(200);
  }
}

async function runAll(context: BrowserContext, extensionId: string): Promise<Result[]> {
  // For the flows that paste a code. Without it, pasting falls back to text
  // put in as a paste does (Steps.paste).
  await context.grantPermissions(["clipboard-read", "clipboard-write"]).catch(() => {});
  const results: Result[] = [];
  for (const flow of toRun()) {
    results.push(await run(context, flow));
  }
  for (const flow of checkedToRun()) {
    results.push(await runChecked(context, extensionId, flow));
  }
  return results;
}

const oursFile = (testInfo: TestInfo) =>
  path.join(testInfo.project.outputDir, `save-corpus-ours-${testInfo.repeatEachIndex}.json`);
const summaryFile = (testInfo: TestInfo) => path.join(testInfo.project.outputDir, "save-scoreboard.json");

type Upstream = { version: string; tag: string | null; results: Result[] };

const said = (r: Result) =>
  `${r.prompts.length ? r.prompts.join("; ") : "no prompt"}${r.saved ? `; saved "${r.saved.name}" ${r.saved.websites.join(" ")} ${r.saved.username} / ${r.saved.password}` : ""}`;

/** The scoreboard's summary, ours and upstream's flow by flow, written where CI uploads it from. */
async function writeSummary(testInfo: TestInfo, ours: Result[] | null, upstream: Upstream | null) {
  const count = (results: Result[] | null) => (results ? results.filter((r) => r.right).length : null);
  const list = ours ?? upstream?.results ?? [];
  const side = (r: Result, result: string) => ({
    result,
    prompts: r.prompts,
    saved: r.saved,
    detail: r.detail || undefined,
  });
  const summary = {
    flows: list.length,
    ours: count(ours),
    upstream: upstream ? { version: upstream.version, tag: upstream.tag, right: count(upstream.results) } : null,
    results: list.map((r, i) => ({
      id: r.id,
      what: r.what,
      expected: r.expected,
      ours: ours ? side(ours[i], ours[i].right ? "right" : ours[i].known ? "known miss" : "broke") : undefined,
      upstream: upstream ? side(upstream.results[i], upstream.results[i].right ? "right" : "wrong") : undefined,
    })),
  };
  const body = JSON.stringify(summary, null, 2);
  fs.mkdirSync(testInfo.project.outputDir, { recursive: true });
  fs.writeFileSync(summaryFile(testInfo), body);
  await testInfo.attach("save-scoreboard.json", { body, contentType: "application/json" });
}

test.describe.configure({ timeout: 120_000 });

test("the save corpus: what ours saves, and what it doesn't yet", async ({ request }, testInfo) => {
  test.setTimeout((toRun().length + checkedToRun().length) * 60_000 + 180_000);
  await setUpSites(request);
  const { context, profile } = await launchWithExtension(hostRules);
  let results: Result[] = [];
  try {
    const extensionId = await extensionIdOf(context);
    const user = userFor("save-corpus", testInfo.repeatEachIndex);
    await setUpAccount(context, user);
    await logInPopup(await openPopup(context, extensionId), user);
    results = await runAll(context, extensionId);
  } finally {
    await context.close();
    fs.rmSync(profile, { recursive: true, force: true });
  }

  const right = results.filter((r) => r.right).length;
  const table = [
    `Save corpus: ${right} of ${results.length} flows end right`,
    ...results.map(
      (r) =>
        `${r.right ? "right " : r.known ? "known " : "BROKE "} ${r.id.padEnd(30)} ${r.what} (wanted ${r.expected}; got ${said(r)})${r.detail ? ` [${r.detail}]` : ""}`,
    ),
  ].join("\n");
  console.log(table);
  fs.mkdirSync(testInfo.project.outputDir, { recursive: true });
  fs.writeFileSync(oursFile(testInfo), JSON.stringify(results));
  await writeSummary(testInfo, results, null);

  const broke = results.filter((r) => !r.right && !r.known);
  const nowRight = results.filter((r) => r.right && r.known);
  expect(broke.map((r) => `${r.id}: ${r.detail}`), "flows that ended right before and don't now").toEqual([]);
  expect(nowRight.map((r) => r.id), "flows that end right now: drop their `known`").toEqual([]);
});

/**
 * Signs in to upstream's popup on our test server, the way a person picks a
 * self-hosted server there (as the autofill corpus does).
 */
async function logInUpstreamPopup(popup: Page, user: User) {
  // Its welcome screens draw their buttons before they work; an early click
  // is dropped.
  await expect(async () => {
    await popup.getByRole("button", { name: "Log in" }).click();
    await expect(popup).toHaveURL(/#\/login/, { timeout: 1000 });
  }).toPass();
  await popup.getByRole("button", { name: "bitwarden.com" }).click();
  await popup.getByRole("menuitem", { name: "self-hosted" }).click();
  const server = popup.getByRole("dialog", { name: "Self-hosted environment" });
  await server.getByRole("textbox", { name: "Server URL" }).fill(serverUrl);
  await server.getByRole("button", { name: "Save" }).click();
  await expect(server).toBeHidden();
  await popup.getByRole("textbox", { name: /Email address/ }).fill(user.email);
  await popup.getByRole("button", { name: "Continue" }).click();
  await popup.getByRole("textbox", { name: /Master password/ }).fill(user.password);
  await popup.getByRole("button", { name: "Log in", exact: true }).click();
  await expect(popup.getByRole("heading", { name: "Vault" })).toBeVisible({ timeout: 30_000 });
}

test("upstream's extension on the same flows, for the scoreboard", async ({ request }, testInfo) => {
  const upstreamBuild = paths.upstreamExtension;
  test.skip(!upstreamBuild, "no upstream build to compare with (KK_UPSTREAM_EXTENSION)");
  test.setTimeout((toRun().length + checkedToRun().length) * 60_000 + 180_000);
  const version: string = JSON.parse(fs.readFileSync(path.join(upstreamBuild!, "manifest.json"), "utf8")).version;
  const tag = process.env.KK_UPSTREAM_TAG ?? null;

  await setUpSites(request);
  const { context, profile } = await launchWithExtension(hostRules, upstreamBuild);
  let results: Result[] = [];
  try {
    const extensionId = await extensionIdOf(context);
    const user = userFor("save-corpus-upstream", testInfo.repeatEachIndex);
    await setUpAccount(context, user);
    await logInUpstreamPopup(await openPopup(context, extensionId), user);
    results = (await runAll(context, extensionId)).map((r) => ({ ...r, known: undefined }));
  } finally {
    await context.close();
    fs.rmSync(profile, { recursive: true, force: true });
  }

  // Ours, from the test before, when it ran.
  let ours: Result[] | null = null;
  try {
    ours = JSON.parse(fs.readFileSync(oursFile(testInfo), "utf8"));
  } catch {
    ours = null;
  }
  if (ours && ours.map((r) => r.id).join() !== results.map((r) => r.id).join()) {
    ours = null;
  }
  const count = (list: Result[]) => list.filter((r) => r.right).length;
  const name = `upstream's ${version}${tag ? ` (${tag})` : ""}`;
  const table = [
    `Save scoreboard: ${ours ? `ours ${count(ours)}, ` : ""}${name} ${count(results)}, of ${results.length} flows`,
    `${ours ? "ours   " : ""}upstream  flow`,
    ...results.map(
      (r, i) =>
        `${ours ? (ours[i].right ? "right  " : ours[i].known ? "known  " : "BROKE  ") : ""}${r.right ? "right   " : "wrong   "}  ${r.id.padEnd(30)} ${r.what} (upstream: ${said(r)}${r.detail ? `; ${r.detail}` : ""})`,
    ),
  ].join("\n");
  console.log(table);
  await writeSummary(testInfo, ours, { version, tag, results });
});
