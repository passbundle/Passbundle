// A family's first week: paying for Families (DESIGN.md, "Plans and billing",
// "The trial clock": a family's organization has Business's trial "until
// Families is paid for"). On a server that enforces plans with the billing
// stand-in (billing-standin.mjs) as its provider, as the hosted service has
// Stripe. Found in a walk through the Rivera family's first week on today's
// builds (December 21, 2026); it fails until a family can pay for Families.
import { type ChildProcess, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { type APIRequestContext, expect, test } from "@playwright/test";

import { familyWeekPlansServerPort, familyWeekStandinPagesPort, familyWeekStandinPort } from "../paths.mjs";

import { type PlansServer, startPlansServer } from "./support/plans";
import { signUp, webUserFor } from "./support/web";

const e2eDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const made = (prefix: string) => `${prefix}${randomBytes(18).toString("base64url")}`;
const API_KEY = made("sk_test_");
const SECRET = made("whsec_");
const standinBase = `http://127.0.0.1:${familyWeekStandinPort}`;

let server: PlansServer | undefined;
let standin: ChildProcess | undefined;
let standinHttp: APIRequestContext | undefined;

test.use({ baseURL: `https://127.0.0.1:${familyWeekPlansServerPort}`, ignoreHTTPSErrors: true });

test.beforeAll(async ({ playwright }) => {
  test.setTimeout(150_000);
  standin = spawn(process.execPath, ["billing-standin.mjs"], {
    cwd: e2eDir,
    env: {
      ...process.env,
      KK_BILLING_STANDIN_PORT: familyWeekStandinPort,
      KK_BILLING_STANDIN_PAGES_PORT: familyWeekStandinPagesPort,
      KK_BILLING_API_KEY: API_KEY,
      KK_BILLING_WEBHOOK_SECRET: SECRET,
    },
    stdio: "ignore",
  });
  standinHttp = await playwright.request.newContext();
  await expect
    .poll(async () => (await standinHttp!.get(`${standinBase}/alive`).catch(() => null))?.status() ?? 0, {
      timeout: 30_000,
    })
    .toBe(200);
  server = await startPlansServer(playwright, familyWeekPlansServerPort, true, {
    KK_BILLING_PROVIDER: "standin",
    KK_BILLING_API_BASE: standinBase,
    KK_BILLING_API_KEY: API_KEY,
    KK_BILLING_WEBHOOK_SECRET: SECRET,
  });
});

test.afterAll(async () => {
  await server?.stop();
  await standinHttp?.dispose();
  if (standin) {
    const exited = new Promise((resolve) => standin!.once("exit", resolve));
    standin.kill("SIGTERM");
    await exited;
  }
});

test("a family's owner pays for Families from the family's Plan page, and the family is on Families", async ({
  page,
  context,
}, testInfo) => {
  test.setTimeout(240_000);
  await signUp(page, { ...webUserFor("family-week-dan", testInfo.repeatEachIndex), name: "Dan Rivera" });

  // New organization, for a family: it starts on Business's trial.
  await page.goto("/#/create-organization");
  await page.getByRole("textbox", { name: /Organization name/ }).fill("Rivera Family");
  await page.getByRole("radio", { name: /A family or a group/ }).check();
  await page.getByRole("button", { name: "Create organization" }).click();
  await page.waitForURL(/#\/organizations\/[0-9a-f-]{36}\//);
  const orgId = /organizations\/([0-9a-f-]{36})/.exec(page.url())![1];

  // Its Plan page offers Families, the plan a family is sold, and paying
  // goes to the provider's page for Families, not Business.
  await page.goto(`/#/organizations/${orgId}/plan`);
  const button = page.getByTestId("keykeeper-plan-button");
  await expect(button).toBeVisible({ timeout: 30_000 });
  // (A server where Business is billed by the day says "Business can't be
  // paid for online yet." here instead, and no page opens.)
  const paying = context.waitForEvent("page", { timeout: 15_000 });
  await button.click();
  const provider = await paying;
  await expect(provider.getByText(/Paying for families/)).toBeVisible();

  // While the payment is under way, the Plan page says so, says why nobody
  // past six can be added yet, and its button opens that same page again.
  const pending = page
    .getByTestId("keykeeper-plan-status")
    .filter({ hasText: "A payment for Families is under way. This page changes once it's confirmed." });
  await expect(pending).toBeVisible({ timeout: 30_000 });
  await expect(
    page.getByText("Up to 6 people until the payment for Families is settled, so nobody past that can be added yet"),
  ).toBeVisible();
  await expect(button).toHaveText("Open the payment page");

  await provider.getByRole("button", { name: "Pay" }).click();

  // Paid: without reloading, the Plan page shows Families, and the line is gone.
  await expect(page.getByTestId("keykeeper-plan-name")).toHaveText("Families", { timeout: 45_000 });
  await expect(page.getByTestId("keykeeper-plan-status")).toHaveText([/Renews on /], { timeout: 45_000 });
  await expect(pending).toHaveCount(0);
});
