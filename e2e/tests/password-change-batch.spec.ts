// "Change several" (DESIGN.md, "Assisted password change", "Change several"):
// a person picks logins in the extension, sees how many on which sites,
// enters the master password, and a window of its own goes through them one
// site at a time. A site with a CAPTCHA keeps its tab open for the person
// while the batch goes on; they finish it there, and it shows Changed.
// Closing the window stops the batch at once, and an item whose new password
// was saved asks "Did the new password work?". Only local test sites
// (change-password-site.mjs), never a real one.
import type { APIRequestContext, BrowserContext, Page } from "@playwright/test";

import { fixturePort } from "../paths.mjs";

import { expect, logInPopup, openPopup, test } from "./support/extension";
import { realAccount, realPersonalLogin } from "./support/vault-crypto";

test.describe.configure({ timeout: 240_000 });

const OLD = "old-site-password-1";
const fixture = `https://127.0.0.1:${fixturePort}`;
const MARKER = "keykeeper.password-change";

async function setSitePassword(request: APIRequestContext, host: string, password: string) {
  const answer = await request.post(`${fixture}/cp/state?site=${host}`, {
    data: { password },
    ignoreHTTPSErrors: true,
  });
  expect(answer.status()).toBe(200);
}

async function sitePassword(request: APIRequestContext, host: string): Promise<string> {
  const answer = await request.get(`${fixture}/cp/state?site=${host}`, {
    ignoreHTTPSErrors: true,
  });
  return (await answer.json()).password;
}

/** A login as the extension's background has it: its password, its history, and its change marker. */
async function itemState(context: BrowserContext, name: string) {
  return context.serviceWorkers()[0].evaluate(
    async ({ name, marker }) => {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const main = (self as any).bitwardenMain;
      const userId = await new Promise<string>((resolve) =>
        main.accountService.activeAccount$.subscribe((a: { id: string }) => resolve(a.id)),
      );
      const ciphers: {
        name: string;
        login: { password: string };
        passwordHistory?: { password: string }[];
        fields?: { name: string; value: string }[];
      }[] = await main.cipherService.getAllDecrypted(userId);
      const item = ciphers.find((c) => c.name === name)!;
      const field = item.fields?.find((f) => f.name === marker)?.value ?? null;
      return {
        password: item.login.password,
        history: (item.passwordHistory ?? []).map((h) => h.password),
        marker: field == null ? null : (JSON.parse(field) as { state: string }),
      };
    },
    { name, marker: MARKER },
  );
}

/** How each of the batch's logins went, by name, as the background has it. */
async function batchResults(context: BrowserContext): Promise<Record<string, string | null>> {
  return context.serviceWorkers()[0].evaluate(async () => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const main = (self as any).bitwardenMain;
    const state = main.keykeeperPasswordChange.batchState({ id: chrome.runtime.id });
    if (state == null) {
      return {};
    }
    const userId = await new Promise<string>((resolve) =>
      main.accountService.activeAccount$.subscribe((a: { id: string }) => resolve(a.id)),
    );
    const ciphers: { id: string; name: string }[] = await main.cipherService.getAllDecrypted(userId);
    return Object.fromEntries(
      (state.rows as { cipherId: string; result: string | null }[]).map((r) => [
        ciphers.find((c) => c.id === r.cipherId)?.name ?? r.cipherId,
        r.result,
      ]),
    );
  });
}

const pageAt = (context: BrowserContext, prefix: string): Page | undefined =>
  context.pages().find((p) => p.url().startsWith(prefix));

test("picks three logins, confirms with the master password, and a window goes through them, leaving a CAPTCHA for the person; closing it stops the batch", async ({
  context,
  extensionId,
  request,
}) => {
  const hosts = {
    shop: "cp-works.batch-shop.example.test",
    bank: "cp-captcha.batch-bank.example.test",
    mail: "cp-captcha.batch-mail.example.test",
  };
  for (const host of Object.values(hosts)) {
    await setSitePassword(request, host, OLD);
  }
  const person = await realAccount(request, "cpb-person");
  for (const [key, name] of [
    ["shop", "Batch shop"],
    ["bank", "Batch bank"],
    ["mail", "Batch mail"],
  ] as const) {
    await realPersonalLogin(request, person, {
      name,
      username: "alice",
      password: OLD,
      uri: `https://${hosts[key]}/login`,
    });
  }
  const popup = await openPopup(context, extensionId);
  await logInPopup(popup, { email: person.email, password: person.password, name: "cpb-person" });

  // "Change several": nothing is picked until a source is; then the logins are picked one by one.
  const picker = await context.newPage();
  await picker.goto(`chrome-extension://${extensionId}/popup/index.html#/password-change-several`);
  await expect(picker.getByTestId("keykeeper-several-sources")).toBeVisible({ timeout: 30_000 });
  await expect(picker.getByTestId("keykeeper-several-offered")).toHaveCount(0);
  await picker.locator('[data-source="pick"]').click();
  for (const name of ["Batch shop", "Batch bank", "Batch mail"]) {
    await picker.locator(`input[type="checkbox"][data-name="${name}"]`).check();
  }
  await picker.getByTestId("keykeeper-several-next").click();

  // The confirm screen: how many, on which sites, and that each is saved first.
  await expect(picker.getByTestId("keykeeper-several-confirm-title")).toHaveText(
    "Change 3 passwords?",
  );
  for (const host of Object.values(hosts)) {
    await expect(picker.getByTestId("keykeeper-several-sites")).toContainText(host);
  }
  await expect(picker.getByTestId("keykeeper-several")).toContainText(
    "Each new password is saved to its item before its site is touched",
  );
  await expect(picker.getByTestId("keykeeper-several-outlook")).toContainText(
    "With an authenticator key, likely to go through on their own: 0.",
  );

  // The master password, at that moment; then a window of its own opens.
  await picker.getByTestId("keykeeper-several-start").click();
  const prompt = picker.getByRole("dialog", { name: "Master password confirmation" });
  await prompt.getByRole("textbox", { name: "Master password" }).fill(person.password);
  await prompt.getByRole("button", { name: "Ok" }).click();

  // The first site changes; the two with a CAPTCHA wait for the person, their tabs open.
  await expect
    .poll(() => batchResults(context), { timeout: 90_000 })
    .toEqual({ "Batch shop": "changed", "Batch bank": "waiting", "Batch mail": "waiting" });
  const shop = await itemState(context, "Batch shop");
  expect(shop.password).not.toBe(OLD);
  expect(await sitePassword(request, hosts.shop)).toBe(shop.password);
  // Saved first, then filled and left for the person: nothing sent to those sites yet.
  for (const [key, name] of [
    ["bank", "Batch bank"],
    ["mail", "Batch mail"],
  ] as const) {
    const item = await itemState(context, name);
    expect(item.password).not.toBe(OLD);
    expect(item.history[0]).toBe(OLD);
    expect(await sitePassword(request, hosts[key])).toBe(OLD);
  }

  // The batch's page groups what's waiting for the person.
  const batchPage = context
    .pages()
    .find((p) => p.url().includes("uilocation=popout") && p.url().includes("password-change-several"));
  expect(batchPage).toBeDefined();
  const waiting = batchPage!.getByTestId("keykeeper-several-waiting");
  await expect(waiting).toContainText("Prove you're not a robot");
  await expect(waiting).toContainText("Batch bank");
  await expect(waiting).toContainText("Batch mail");

  // The person finishes the bank's CAPTCHA in its tab, and it carries on to Changed.
  const bank = pageAt(context, `https://${hosts.bank}/`)!;
  await bank.bringToFront();
  await bank.getByRole("checkbox", { name: /not a robot/ }).check();
  await bank.getByRole("button", { name: "Change password" }).click();
  await expect
    .poll(async () => (await batchResults(context))["Batch bank"], { timeout: 60_000 })
    .toBe("changed");
  const bankItem = await itemState(context, "Batch bank");
  expect(await sitePassword(request, hosts.bank)).toBe(bankItem.password);
  expect(bankItem.marker).toBeNull();

  // Closing the window stops the batch at once: the mail login keeps both passwords and asks.
  await context.serviceWorkers()[0].evaluate(async (host) => {
    const [tab] = await chrome.tabs.query({ url: `https://${host}/*` });
    await chrome.windows.remove(tab.windowId);
  }, hosts.mail);
  await expect
    .poll(async () => (await itemState(context, "Batch mail")).marker?.state, { timeout: 30_000 })
    .toBe("unsure");
  const mail = await itemState(context, "Batch mail");
  expect(mail.history[0]).toBe(OLD);
  expect(await sitePassword(request, hosts.mail)).toBe(OLD);
  expect((await batchResults(context))["Batch mail"]).toBe("unsure");
});
