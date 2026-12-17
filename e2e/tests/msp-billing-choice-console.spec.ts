// Who pays for an MSP's client, in the MSP console (DESIGN.md, "Who pays for
// a client"): an MSP admin chooses on the client's row between "Billed to our
// pool" and "The client pays directly", is told what each means before it's
// saved, and the client's Plan page follows: "Covered by" the MSP on the
// pool, and its own plan, with a button to put a card on file at the payment
// provider, when it pays directly.
//
// It's there only where plans are enforced, so this starts a server of its
// own, with the billing stand-in (billing-standin.mjs) as its payment
// provider: the client's button opens the stand-in's page for that
// organization. No real provider, account, or key is involved.
import { type ChildProcess, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { type APIRequestContext, expect, type Page, test } from "@playwright/test";

import {
  billingChoiceUiServerPort,
  billingChoiceUiStandinPagesPort,
  billingChoiceUiStandinPort,
} from "../paths.mjs";

import { type Account, Api } from "./api/support";
import { type PlansServer, startPlansServer } from "./support/plans";
import { signUpWithAuthenticator, webUserFor } from "./support/web";

const e2eDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

/** The run's made-up provider secrets, kept in memory only. */
const made = (prefix: string) => `${prefix}${randomBytes(18).toString("base64url")}`;
const API_KEY = made("sk_test_");
const SECRET = made("whsec_");
const standinBase = `http://127.0.0.1:${billingChoiceUiStandinPort}`;
const pagesBase = `https://127.0.0.1:${billingChoiceUiStandinPagesPort}`;

let server: PlansServer | undefined;
let standin: ChildProcess | undefined;
let standinHttp: APIRequestContext | undefined;

test.use({ baseURL: `https://127.0.0.1:${billingChoiceUiServerPort}` });

test.beforeAll(async ({ playwright }) => {
  test.setTimeout(150_000);
  standin = spawn(process.execPath, ["billing-standin.mjs"], {
    cwd: e2eDir,
    env: {
      ...process.env,
      KK_BILLING_STANDIN_PORT: billingChoiceUiStandinPort,
      KK_BILLING_STANDIN_PAGES_PORT: billingChoiceUiStandinPagesPort,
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
  server = await startPlansServer(playwright, billingChoiceUiServerPort, true, {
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

/** The web vault's own access token, from its latest API request, for setup that needs no keys. */
function tokenOf(page: Page) {
  let token = "";
  page.on("request", (request) => {
    const header = request.headers()["authorization"];
    if (header?.startsWith("Bearer ") && request.url().includes("/api/")) {
      token = header.slice("Bearer ".length);
    }
  });
  return () => token;
}

test("an MSP admin chooses who pays for a client, is told what it means, and the client's Plan page follows", async ({
  page,
  request,
}, testInfo) => {
  test.setTimeout(240_000);
  const token = tokenOf(page);
  const user = webUserFor("msp-billing-choice", testInfo.repeatEachIndex);
  await signUpWithAuthenticator(page, user);
  await page.goto("/#/msp");
  await page.getByRole("textbox", { name: "Your MSP's name" }).fill("Northwind IT");
  await page.getByRole("button", { name: "Create MSP" }).click();
  await page.getByRole("textbox", { name: "New client's name" }).fill("Acme Dental");
  // Where plans are enforced, a client names one of its own people as its owner.
  await page.getByRole("textbox", { name: "Client's own owner" }).fill(`owner-acme-${Date.now()}@example.test`);
  await page.getByRole("button", { name: "Add client" }).click();
  await expect(page.getByText("Added Acme Dental", { exact: true })).toBeVisible();

  const api = new Api(request);
  const admin: Account = { email: user.email, password: "", token: token(), userId: "" };
  const mspId = (await api.call(admin, "GET", "/api/keykeeper/msp")).body.data[0].id as string;
  const clients = (await api.call(admin, "GET", `/api/keykeeper/msp/${mspId}`)).body.clients as {
    id: string;
    name: string;
  }[];
  const orgId = clients.find((c) => c.name === "Acme Dental")!.id;

  const choice = page.getByRole("combobox", { name: "Who pays for Acme Dental" });
  const planPage = page.getByTestId("keykeeper-plan");
  const openPlan = async () => {
    await page.goto(`/#/organizations/${orgId}/plan`);
    await page.reload();
    await expect(planPage).toBeVisible();
  };
  const openConsole = async () => {
    await page.goto("/#/msp");
    await page.reload();
    await expect(choice).toBeVisible();
  };

  // Every client starts on the pool: its Plan page says the MSP covers it,
  // with nothing to pay there.
  await openConsole();
  await expect(choice).toHaveValue("pool");
  await expect(choice.getByRole("option")).toHaveText(["Billed to our pool", "The client pays directly"]);
  await openPlan();
  await expect(planPage.getByTestId("keykeeper-plan-covered-by")).toHaveText("Covered by Northwind IT");
  await expect(planPage.getByTestId("keykeeper-plan-button")).toHaveCount(0);

  // Saying no changes nothing.
  await openConsole();
  await choice.selectOption("client");
  const toDirect = page.getByRole("dialog").filter({ hasText: "Have Acme Dental pay directly?" });
  await expect(toDirect).toContainText("its own owners see its plan and pay for it on its Plan page");
  await expect(toDirect).toContainText("If it has never had a plan of its own, its 30-day trial starts now.");
  await expect(toDirect).toContainText("Acme Dental's owners can see this change.");
  await toDirect.getByRole("button", { name: "Cancel" }).click();
  await expect(choice).toHaveValue("pool");

  // The client pays directly: its own trial, and a card to put on file at the provider.
  await choice.selectOption("client");
  await toDirect.getByRole("button", { name: "Have it pay directly" }).click();
  await expect(page.getByText("Acme Dental pays for PassBundle directly now.", { exact: true })).toBeVisible();
  await expect(choice).toHaveValue("client");
  await expect(page.getByText(`${user.email} set Acme Dental to pay for PassBundle directly`)).toBeVisible();
  // The Seats section reads the month again when the console opens.
  await openConsole();
  await expect(choice).toHaveValue("client");
  await expect(page.getByTestId("msp-seats-Acme Dental")).toContainText(
    "(pays directly, so none of its seats are in your pool)",
  );
  await openPlan();
  await expect(planPage.getByTestId("keykeeper-plan-name")).toHaveText("Business");
  await expect(planPage.getByTestId("keykeeper-plan-status")).toContainText("Trial until");
  await expect(planPage.getByTestId("keykeeper-plan-covered-by")).toHaveCount(0);
  const addCard = planPage.getByTestId("keykeeper-plan-button");
  await expect(addCard).toHaveText("Add a card");
  // The stand-in's page opens in a tab of its own, for this organization:
  // the client pays, not the pool.
  const opened = page.context().waitForEvent("page");
  await addCard.click();
  const checkout = await opened;
  await checkout.waitForLoadState();
  expect(checkout.url().startsWith(`${pagesBase}/checkout/`), checkout.url()).toBe(true);
  await expect(checkout.locator("body")).toContainText(`Paying for business, for organization:${orgId}.`);
  await checkout.close();

  // Back on the pool: covered again, with nothing to pay on its page.
  await openConsole();
  await expect(choice).toHaveValue("client");
  await choice.selectOption("pool");
  const toPool = page.getByRole("dialog").filter({ hasText: "Bill Acme Dental to your pool?" });
  await expect(toPool).toContainText("its own owners stop paying for it");
  await toPool.getByRole("button", { name: "Bill it to our pool" }).click();
  await expect(page.getByText("Acme Dental is billed to your pool now.", { exact: true })).toBeVisible();
  await expect(choice).toHaveValue("pool");
  await expect(page.getByText(`${user.email} set Acme Dental to be billed to the MSP's pool`)).toBeVisible();
  await openPlan();
  await expect(planPage.getByTestId("keykeeper-plan-covered-by")).toHaveText("Covered by Northwind IT");
  await expect(planPage.getByTestId("keykeeper-plan-button")).toHaveCount(0);
});
