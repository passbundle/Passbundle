// An MSP's own company in the MSP console (DESIGN.md, "An MSP's own
// company"): an MSP admin sees how many seats their other clients have of the
// number it takes, marks a client, and sees what the month means for it.
// Before a change the console says whether the month can still count, and
// that changing it partway through means neither company is free.
//
// It's there only where plans are enforced, so this starts a server of its own.
import path from "node:path";

import { expect, type Page, test } from "@playwright/test";

import { ownCompanyUiServerPort } from "../paths.mjs";

import { type Account, Api } from "./api/support";
import { type PlansServer, startPlansServer } from "./support/plans";
import { signUpWithAuthenticator, webUserFor } from "./support/web";

let server: PlansServer | undefined;

test.use({ baseURL: `https://127.0.0.1:${ownCompanyUiServerPort}` });

test.beforeAll(async ({ playwright }) => {
  test.setTimeout(120_000);
  // SQLite in either job: the test writes a reading into its file.
  server = await startPlansServer(playwright, ownCompanyUiServerPort, true, { KK_SQLITE: "1" });
});

test.afterAll(async () => {
  await server?.stop();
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

test("an MSP admin marks their own company, sees where it stands, and is told what changing it partway means", async ({
  page,
  request,
}, testInfo) => {
  test.setTimeout(180_000);
  const token = tokenOf(page);
  const user = webUserFor("msp-own-company", testInfo.repeatEachIndex);
  await signUpWithAuthenticator(page, user);
  await page.goto("/#/msp");
  await page.getByRole("textbox", { name: "Your MSP's name" }).fill("Northwind IT");
  await page.getByRole("button", { name: "Create MSP" }).click();
  for (const name of ["Northwind", "Acme Dental"]) {
    await page.getByRole("textbox", { name: "New client's name" }).fill(name);
    // Where plans are enforced, each client names one of its own people as its owner.
    await page
      .getByRole("textbox", { name: "Client's own owner" })
      .fill(`owner-${name.split(" ")[0].toLowerCase()}-${Date.now()}@example.test`);
    await page.getByRole("button", { name: "Add client" }).click();
    await expect(page.getByText(`Added ${name}`, { exact: true })).toBeVisible();
  }
  const api = new Api(request);
  const admin: Account = { email: user.email, password: "", token: token(), userId: "" };
  const mspId = (await api.call(admin, "GET", "/api/keykeeper/msp")).body.data[0].id as string;
  const clients = (await api.call(admin, "GET", `/api/keykeeper/msp/${mspId}`)).body.clients as { id: string; name: string }[];
  const acme = clients.find((c) => c.name === "Acme Dental")!.id;
  await api.addMember(admin, acme, await api.account("own-company-ui-ana"), "user");
  // No trial, so every day is billed.
  await server!.operator.setPlan("msps", mspId, { plan: "msp", standing: "open", renews: true, billed: "by_the_day" });

  await page.reload();
  const now = new Date();
  const days = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 1, 0)).getUTCDate();
  const month = now.toLocaleDateString("en-US", { month: "long", timeZone: "UTC" });
  const next = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 1, 1)).toLocaleDateString("en-US", {
    month: "long",
    timeZone: "UTC",
  });
  /** One seat on this many days, over the month's, as the server rounds it. */
  const seats = (seatDays: number) => (Math.floor((200 * seatDays + days) / (2 * days)) / 100).toFixed(2);
  const soFar =
    `Your other clients come to ${seats(1)} seats so far in ${month}, of the 50 needed. ` +
    `At today's count they'd end the month at ${seats(days - now.getUTCDate() + 1)}.`;

  const section = page.getByTestId("msp-seats");
  const line = section.getByTestId("msp-seats-own-company");
  const choice = section.getByRole("combobox", { name: "Your own company" });
  const save = section.getByRole("button", { name: "Save your own company" });
  await expect(line).toHaveText(
    `${soFar} In a month when they reach it, your own company's seats are free, up to one for every 5 of theirs. Choose your own company below.`,
  );
  await expect(choice.getByRole("option")).toHaveText(["None", "Acme Dental", "Northwind"]);

  // Both clients were added today, so the month can count for either.
  await choice.selectOption({ label: "Northwind" });
  await save.click();
  const marking = page.getByRole("dialog").filter({ hasText: "Make Northwind your own company?" });
  await expect(marking).toContainText(`${month} can count for Northwind if it stays marked until the month ends (UTC).`);
  await expect(marking).toContainText("The owners of each client this changes can see it.");
  await marking.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Northwind is now your own company", { exact: true })).toBeVisible();
  await expect(line).toHaveText(`${soFar} That isn't enough, so Northwind's seats would be billed this month.`);
  await expect(page.getByText(`${user.email} marked Northwind as the MSP's own company`)).toBeVisible();

  // Another client was marked at today's reading, and has left since, so the
  // month can't count for anyone now: the same as a change partway through
  // it, on any day of the month.
  const { DatabaseSync } = await import("node:sqlite");
  const db = new DatabaseSync(path.join(server!.dataDir, "db.sqlite3"));
  try {
    db.exec("PRAGMA busy_timeout = 5000");
    db.prepare(
      "INSERT INTO msp_client_seats (msp_uuid, org_uuid, day, seats, org_name, own_company) VALUES (?, ?, ?, 0, ?, 1)",
    ).run(mspId, "00000000-0000-0000-0000-00000000gone", new Date().toISOString().slice(0, 10), "Gone Ltd");
  } finally {
    db.close();
  }
  await page.reload();
  await expect(line).toContainText(`Northwind wasn't marked for all of ${month}, so its seats are billed this month.`);
  await expect(choice).toHaveValue(clients.find((c) => c.name === "Northwind")!.id);

  // Saying no changes nothing.
  await choice.selectOption({ label: "Acme Dental" });
  await save.click();
  const changing = page.getByRole("dialog").filter({ hasText: "Make Acme Dental your own company?" });
  await expect(changing).toContainText(
    `Changing it partway through ${month} means neither Northwind nor Acme Dental is free this month: both are billed.`,
  );
  await expect(changing).toContainText(`${next} is the first month that can count for Acme Dental`);
  await changing.getByRole("button", { name: "Cancel" }).click();
  await expect(choice).toHaveValue(clients.find((c) => c.name === "Northwind")!.id);
  await expect(line).toContainText("Northwind wasn't marked");

  await choice.selectOption({ label: "Acme Dental" });
  await save.click();
  await changing.getByRole("button", { name: "Save" }).click();
  await expect(line).toContainText(`Acme Dental wasn't marked for all of ${month}, so its seats are billed this month.`);
  await expect(page.getByText(`${user.email} stopped marking Northwind as the MSP's own company`)).toBeVisible();
});
