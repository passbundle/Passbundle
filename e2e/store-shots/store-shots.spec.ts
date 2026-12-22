// Screenshots of the real extension for its store listings (store/listings.md),
// 1280 by 800 PNGs, the size both the Edge Add-ons store and Firefox Add-ons
// take, written to store-shots/out (or KK_STORE_SHOTS). Run with
// playwright.store.config.ts; .github/workflows/store-shots.yml runs it and
// keeps them as the run's artifact. The people and items are the website
// screenshots' made-up family (site-shots/data.ts), on the test server under
// the hosted service's name; the sites are made-up sign-in pages on the
// fixture server (tests/fixtures/autofill/store-sign-in.html).
//
//   store-1-fill.png       the menu inside the field, on a bank's sign-in page
//   store-2-vault.png      the popup's list of items, over that page
//   store-3-login.png      a login in the popup, with its one-time code
//   store-4-generator.png  the popup's password generator
//   store-5-save.png       the prompt to save a new login, after signing in on another site
//   store-logo.png         the 300 by 300 logo the Edge store asks for, from the app icon
//
// The popup is drawn over the page near its top right, where the browser
// opens it under the toolbar button: a browser draws its own toolbar and
// popups outside the page, so no screenshot of a page has them.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { chromium, expect, test, type APIRequestContext, type BrowserContext, type Page } from "@playwright/test";

import { brand, paths, siteHost, storeHostRules } from "../paths.mjs";
import { personalVault } from "../site-shots/data";
import { Api } from "../tests/api/support";
import { verifyEmail } from "../tests/mail/mailbox";
import { hasNotificationBar, waitForExtensionScan, waitForInlineMenuItem } from "../tests/support/autofill";
import { signUp, type WebUser } from "../tests/support/web";

const out =
  process.env.KK_STORE_SHOTS ?? path.resolve(path.dirname(fileURLToPath(import.meta.url)), "out");
const sam: WebUser = { email: "sam@example.com", name: "Sam Rivera", password: "correct horse battery staple 42" };
const size = { width: 1280, height: 800 };
const popupSize = { width: 380, height: 600 };
/** The test server, under the hosted service's name (see storeHostRules). */
const server = `https://${siteHost}`;
const bank = "https://bank.example/store-sign-in.html";
const library = "https://library.example/store-sign-in.html";

let encoder: Page;

/** A PNG's width and height, from its header. */
const dimensions = (png: Buffer) => [png.readUInt32BE(16), png.readUInt32BE(20)];

function save(png: Buffer, name: string, want = size) {
  expect(dimensions(png), name).toEqual([want.width, want.height]);
  fs.writeFileSync(path.join(out, `${name}.png`), png);
}

/** A still page: fonts loaded, no pointer hover, no toasts. */
async function settle(page: Page) {
  await page.evaluate(() => document.fonts.ready);
  await page.mouse.move(0, 0);
  await expect(page.locator("bit-toast")).toHaveCount(0, { timeout: 15_000 });
  await page.waitForTimeout(600);
}

async function shot(page: Page) {
  await settle(page);
  return page.screenshot({ animations: "disabled" });
}

/**
 * Draws the popup's picture over the page's, near the top right, with the
 * shadow a browser gives it, encoded as PNG by the browser itself.
 */
async function popupOver(pagePng: Buffer, popupPng: Buffer) {
  const dataUrl = await encoder.evaluate(
    async ([pageB64, popupB64]) => {
      const load = async (b64: string) => {
        const img = new Image();
        img.src = `data:image/png;base64,${b64}`;
        await img.decode();
        return img;
      };
      const [pageImg, popupImg] = await Promise.all([load(pageB64), load(popupB64)]);
      const canvas = document.createElement("canvas");
      canvas.width = pageImg.naturalWidth;
      canvas.height = pageImg.naturalHeight;
      const ctx = canvas.getContext("2d")!;
      ctx.drawImage(pageImg, 0, 0);
      const x = canvas.width - popupImg.naturalWidth - 24;
      const y = 12;
      ctx.save();
      ctx.shadowColor = "rgba(0, 0, 0, 0.28)";
      ctx.shadowBlur = 24;
      ctx.shadowOffsetY = 6;
      ctx.fillStyle = "#fff";
      ctx.fillRect(x, y, popupImg.naturalWidth, popupImg.naturalHeight);
      ctx.restore();
      ctx.drawImage(popupImg, x, y);
      ctx.strokeStyle = "rgba(0, 0, 0, 0.18)";
      ctx.strokeRect(x - 0.5, y - 0.5, popupImg.naturalWidth + 1, popupImg.naturalHeight + 1);
      return canvas.toDataURL("image/png");
    },
    [pagePng.toString("base64"), popupPng.toString("base64")] as const,
  );
  return Buffer.from(dataUrl.split(",")[1], "base64");
}

/** A square PNG of the given size, scaled down by the browser from a bigger one. */
async function scaled(png: Buffer, side: number) {
  const dataUrl = await encoder.evaluate(
    async ([b64, side]) => {
      const img = new Image();
      img.src = `data:image/png;base64,${b64}`;
      await img.decode();
      const canvas = document.createElement("canvas");
      canvas.width = side;
      canvas.height = side;
      const ctx = canvas.getContext("2d")!;
      ctx.imageSmoothingQuality = "high";
      ctx.drawImage(img, 0, 0, side, side);
      return canvas.toDataURL("image/png");
    },
    [png.toString("base64"), side] as const,
  );
  return Buffer.from(dataUrl.split(",")[1], "base64");
}

/**
 * Signs up in the web vault and verifies the email address from the link the
 * server emails, and says Not now to the nudge to set up two-step login, so
 * neither shows in the pictures (as site-shots.spec.ts does).
 */
async function signUpVerified(page: Page, request: APIRequestContext, user: WebUser) {
  let token = "";
  page.on("request", (r) => {
    const header = r.headers()["authorization"];
    if (header?.startsWith("Bearer ") && r.url().includes("/api/")) token = header.slice("Bearer ".length);
  });
  await signUp(page, user);
  await expect.poll(() => token).not.toBe("");
  await verifyEmail(new Api(request), { email: user.email, password: user.password, token, userId: "" });
  await expect(page.locator("#verify-email-banner")).toHaveCount(0, { timeout: 30_000 });
  const notNow = await request.post("/api/keykeeper/two-step-nudge/dismiss", {
    headers: { Authorization: `Bearer ${token}` },
  });
  expect(notNow.status(), await notNow.text()).toBe(200);
}

/** Imports an unencrypted Bitwarden JSON export into the person's own vault. */
async function importJson(page: Page, contents: string) {
  await page.goto("/#/tools/import");
  await page.getByRole("combobox", { name: /File format/ }).click();
  await page.getByRole("option", { name: "Bitwarden (json)" }).click();
  await page.getByRole("textbox", { name: /copy\/paste the import file contents/ }).fill(contents);
  await page.getByRole("button", { name: "Import", exact: true }).click();
  const done = page.getByRole("dialog", { name: "Data successfully imported" });
  await done.getByRole("button", { name: "Ok" }).click();
}

/**
 * Waits for a one-time code's new 30-second period, if this one is half over,
 * so the code on screen has most of its time left rather than a red countdown.
 */
async function freshCode(page: Page) {
  const left = 30 - ((Date.now() / 1000) % 30);
  if (left < 26) await page.waitForTimeout(left * 1000 + 250);
}

/** Closes a first-visit tip or card, if one is showing. */
async function dismissTip(page: Page) {
  await page
    .getByRole("button", { name: /^(Close|Dismiss)/ })
    .first()
    .click({ timeout: 5_000 })
    .catch(() => {});
}

test.beforeAll(async ({ browser }) => {
  fs.mkdirSync(out, { recursive: true });
  encoder = await (await browser.newContext()).newPage();
});

test("the store listings' screenshots and logo", async ({ browser, request }) => {
  test.setTimeout(300_000);

  // The Edge store's logo: the app icon (the extension's, drawn larger for
  // the web vault), 300 by 300.
  const icon = fs.readFileSync(path.join(paths.webVault, "images/icons/android-chrome-512x512.png"));
  save(await scaled(icon, 300), "store-logo", { width: 300, height: 300 });

  const web = await (
    await browser.newContext({ baseURL: server, ignoreHTTPSErrors: true, viewport: size })
  ).newPage();
  await signUpVerified(web, request, sam);
  await importJson(web, personalVault());
  await web.context().close();

  const profile = fs.mkdtempSync(path.join(os.tmpdir(), "keykeeper-store-shots-"));
  let context: BrowserContext | undefined;
  try {
    context = await chromium.launchPersistentContext(profile, {
      channel: "chromium",
      locale: "en-US",
      timezoneId: "UTC",
      viewport: size,
      deviceScaleFactor: 1,
      args: [
        `--disable-extensions-except=${paths.extension}`,
        `--load-extension=${paths.extension}`,
        "--ignore-certificate-errors",
        "--user-agent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36",
        storeHostRules,
      ],
    });
    await expect.poll(() => context!.serviceWorkers().length, { timeout: 15_000 }).toBeGreaterThan(0);
    const id = new URL(context.serviceWorkers()[0].url()).host;
    const popup = await context.newPage();
    await popup.setViewportSize(popupSize);
    const go = (route: string) => popup.goto(`chrome-extension://${id}/popup/index.html#${route}`);
    await go("/");

    // Signed in to the hosted service's name (the test server here).
    await expect(async () => {
      await popup.getByRole("button", { name: "Sign in" }).click();
      await expect(popup).toHaveURL(/#\/login/, { timeout: 1000 });
    }).toPass();
    const where = popup.getByRole("group", { name: "Where's your vault?" });
    await where.getByRole("button", { name: brand.name, exact: true }).click();
    await popup.getByLabel(/Email address/).fill(sam.email);
    await popup.getByRole("button", { name: "Continue" }).click();
    await popup.getByRole("textbox", { name: /Master password/ }).fill(sam.password);
    await popup.getByRole("button", { name: "Sign in", exact: true }).click();
    await expect(popup.getByRole("heading", { name: /Items/ }).first()).toBeVisible({ timeout: 30_000 });

    // The first-run card and the first-visit tips, as the website's
    // screenshots clear them: the generator's, the autofill settings', the
    // apps' download page, and the vault options.
    await dismissTip(popup);
    await go("/tabs/generator");
    await dismissTip(popup);
    await go("/autofill");
    await dismissTip(popup);
    await go("/download-bitwarden");
    await popup.waitForTimeout(1_000);
    await go("/tabs/settings");
    await popup.locator('a[href$="/vault-settings"]').click();
    await popup.waitForURL(/vault-settings/);
    await popup.waitForTimeout(1_000);

    // The bank's sign-in page, before anything is focused: the background
    // for the popup's pictures.
    const site = await context.newPage();
    await site.goto(bank);
    await waitForExtensionScan(context, site, "username");
    const page = await shot(site);

    // 1. The menu inside the field, with the bank's login.
    await site.getByLabel("Username").click();
    await waitForInlineMenuItem(context, site, "Hometown Credit Union");
    save(await shot(site), "store-1-fill");

    // 2 to 4. The popup: the list, the bank's login with its code, the generator.
    await popup.bringToFront();
    await go("/tabs/vault");
    await expect(popup.getByText("Hometown Credit Union").first()).toBeVisible();
    save(await popupOver(page, await shot(popup)), "store-2-vault");
    await popup.getByText("Hometown Credit Union").first().click();
    await expect(popup.getByText("sam.rivera").first()).toBeVisible();
    await freshCode(popup);
    save(await popupOver(page, await shot(popup)), "store-3-login");
    await go("/tabs/generator");
    await expect(popup.getByRole("heading", { name: "Generator" }).first()).toBeVisible();
    save(await popupOver(page, await shot(popup)), "store-4-generator");

    // 5. Signing in on a site PassBundle has no login for: the prompt to save it.
    const other = await context.newPage();
    await other.goto(library);
    await waitForExtensionScan(context, other, "username");
    await other.getByLabel("Username").fill("sam.rivera");
    const password = other.getByLabel("Password");
    await password.fill("Lk7#pW2r!Vb5");
    await password.press("Enter");
    await other.waitForURL(/store-signed-in\.html$/);
    await expect.poll(() => hasNotificationBar(other), { timeout: 10_000 }).toBe(true);
    const bar = other.frames().find((f) => f.url().includes("notification/bar.html"))!;
    await expect(bar.getByRole("button", { name: "Save", exact: true })).toBeVisible();
    save(await shot(other), "store-5-save");
  } finally {
    await context?.close();
    fs.rmSync(profile, { recursive: true, force: true });
  }
});
