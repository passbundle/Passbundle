// The Rollout page (DESIGN.md, "Rollout"): an MSP admin adds a client in the
// console, and the client's people join through the API: one uses it today,
// one stopped (their last sign-in is three weeks old), one never started, and
// one is invited. The console's Rollout page shows the client's card with
// its numbers and bar, and its people with "Stopped using it" and "Never
// started" first, each last active in words; the client's own admin console
// shows its Rollout page with the same people.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { randomUUID } from "node:crypto";

import { expect, type Locator, type Page, test } from "@playwright/test";

import { port } from "../paths.mjs";

import { type Account, Api } from "./api/support";
import { signUpWithAuthenticator, webUserFor } from "./support/web";

/** A toast message. Toasts here have no ARIA role, so find them by text. */
const toast = (page: Page, text: string) => page.getByText(text, { exact: true });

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

/**
 * Moves someone's events in the test server's SQLite database this many days
 * back, as if they'd happened then: the server's clock can't be moved. With
 * them, when they were let in (only the current membership's activity
 * counts). Tests in the browser run on SQLite only.
 */
async function ageEvents(userId: string, membershipId: string, days: number) {
  const data = fs.readFileSync(path.join(os.tmpdir(), `keykeeper-e2e-data-${port}`), "utf8");
  const { DatabaseSync } = await import("node:sqlite");
  const db = new DatabaseSync(path.join(data, "db.sqlite3"));
  try {
    db.exec("PRAGMA busy_timeout = 5000");
    const changed = db
      .prepare(
        `UPDATE event SET event_date = strftime('%Y-%m-%d %H:%M:%f', event_date, ?)
          WHERE act_user_uuid = ? OR (event_type = 1501 AND org_user_uuid = ?)`,
      )
      .run(`-${days} days`, userId, membershipId);
    expect(Number(changed.changes)).toBeGreaterThan(0);
  } finally {
    db.close();
  }
}

/** A number on a card, by its key. */
const number = (card: Locator, key: string) =>
  card.locator(`[data-testid="rollout-number"][data-number="${key}"] span`).first();

/**
 * What's wider than the room it has, and by how much: the page itself, which
 * scrolls inside <main> rather than the document, and its cards and tables,
 * which cut off what doesn't fit instead of scrolling. A pixel is rounding.
 */
const tooWide = (page: Page) =>
  page.evaluate(() =>
    [...document.querySelectorAll("main, main bit-card, main bit-table")]
      .map((e) => ({ what: e.tagName.toLowerCase(), by: e.scrollWidth - e.clientWidth }))
      .filter(({ by }) => by > 1),
  );

/** The people's rows, top to bottom: each one's name, status, and last active. */
async function rows(page: Page) {
  const people = page.getByTestId("rollout-person");
  const found: string[][] = [];
  for (const row of await people.all()) {
    found.push([
      (await row.getByTestId("rollout-person-name").innerText()).trim(),
      (await row.getByTestId("rollout-person-status").innerText()).trim().split("\n")[0].trim(),
      (await row.getByTestId("rollout-person-last-active").innerText()).trim(),
    ]);
  }
  return found;
}

test("an MSP admin sees a client's rollout, and whom to help first, in the console and the client's admin console", async ({
  page,
  request,
}, testInfo) => {
  test.skip(!!process.env.KK_DATABASE_URL, "moves events back in the SQLite database");
  test.setTimeout(240_000);
  // A laptop's width: nothing on the pages scrolls sideways or is cut off.
  await page.setViewportSize({ width: 1280, height: 800 });
  const token = tokenOf(page);
  const adminUser = webUserFor("rollout-msp-admin", testInfo.repeatEachIndex);
  await signUpWithAuthenticator(page, adminUser);
  await page.goto("/#/msp");
  await page.getByRole("textbox", { name: "Your MSP's name" }).fill("Contoso IT");
  await page.getByRole("button", { name: "Create MSP" }).click();
  await page.getByRole("textbox", { name: "New client's name" }).fill("Acme Dental");
  await page.getByRole("button", { name: "Add client" }).click();
  await expect(toast(page, "Added Acme Dental")).toBeVisible();

  // The client's people join through the API, which needs no keys.
  const api = new Api(request);
  const admin: Account = { email: adminUser.email, password: "", token: token(), userId: "" };
  const mspId = (await api.call(admin, "GET", "/api/keykeeper/msp")).body.data.find(
    (m: { name: string }) => m.name === "Contoso IT",
  ).id as string;
  const clients = (await api.call(admin, "GET", `/api/keykeeper/msp/${mspId}`)).body.clients as {
    id: string;
    name: string;
  }[];
  const dental = clients.find((c) => c.name === "Acme Dental")!.id;
  // Each account is named after its prefix, which heads its row.
  const [ana, ben, cy] = await Promise.all(
    ["rollout-ui-ana", "rollout-ui-ben", "rollout-ui-cy"].map((name) => api.account(name)),
  );
  const memberships = new Map<Account, string>();
  for (const who of [ana, ben, cy]) {
    memberships.set(who, await api.addMember(admin, dental, who, "user"));
  }
  const invited = await api.call(admin, "POST", `/api/organizations/${dental}/users/invite`, {
    emails: [`rollout-ui-dee-${randomUUID().slice(0, 8)}@api.example.test`],
    type: 2,
    collections: [],
    groups: [],
    permissions: {},
  });
  expect(invited.status, JSON.stringify(invited.body)).toBe(200);
  // Ana signs in today on the extension; Ben signed in three weeks ago and
  // hasn't since; Cy never has, since joining.
  const signedIn = await api.signIn(ana.email, ana.password, { deviceType: "2" });
  expect(signedIn.status, JSON.stringify(signedIn.body)).toBe(200);
  await api.logIn(ben.email, ben.password);
  await ageEvents(ben.userId, memberships.get(ben)!, 21);

  // The console links its Rollout page.
  await page.goto("/#/msp");
  await page.getByTestId("msp-rollout-link").click();
  await expect(page).toHaveURL(/#\/msp\/rollout\?msp=/);
  const card = page.getByTestId("rollout-card").filter({ hasText: "Acme Dental" });
  await expect(card.getByTestId("rollout-card-name")).toHaveText("Acme Dental");
  await expect(number(card, "joined")).toHaveText("3");
  await expect(number(card, "activeWeek")).toHaveText("1");
  await expect(number(card, "stopped")).toHaveText("1");
  await expect(number(card, "neverStarted")).toHaveText("1");
  await expect(number(card, "extension")).toHaveText("1");
  await expect(card.getByTestId("rollout-using-line")).toHaveText("1 of 4 using it");
  await expect(card.getByTestId("rollout-bar")).toBeVisible();
  await expect(card.locator('[data-testid="rollout-number"][data-number="stopped"]')).toHaveAttribute(
    "title",
    "Used it before, and nothing for 14 days or more.",
  );
  expect(await tooWide(page)).toEqual([]);
  await testInfo.attach("rollout-msp", { body: await page.screenshot({ fullPage: true }), contentType: "image/png" });

  await card.getByTestId("rollout-open-client").click();
  await expect(page.getByTestId("rollout-client-name")).toHaveText("Acme Dental");
  await expect(page.getByTestId("rollout-person")).toHaveCount(4);
  const people = await rows(page);
  expect(people.slice(0, 2)).toEqual([
    ["rollout-ui-ben", "Stopped using it", "21 days ago"],
    ["rollout-ui-cy", "Never started", "never"],
  ]);
  expect(people[2][1]).toBe("Waiting");
  expect(people[3]).toEqual(["rollout-ui-ana", "Using it", "today"]);
  const anas = page.getByTestId("rollout-person").filter({ hasText: ana.email });
  await expect(anas.getByTestId("rollout-person-last-did")).toHaveText("Signed in, today");
  await expect(anas.getByTestId("rollout-person-device").first()).toHaveText("Chrome extension, today");
  expect(await tooWide(page)).toEqual([]);
  await testInfo.attach("rollout-msp-people", {
    body: await page.screenshot({ fullPage: true }),
    contentType: "image/png",
  });

  // The client's own admin console: Reporting, Rollout, with the same people.
  await page.goto(`/#/organizations/${dental}/reporting/rollout`);
  await expect(page.getByTestId("rollout-card")).toBeVisible();
  await expect(page.getByTestId("rollout-guide")).toHaveAttribute("href", /\/business\/rollout\/$/);
  await expect(page.getByTestId("rollout-person")).toHaveCount(4);
  expect((await rows(page)).slice(0, 2)).toEqual([
    ["rollout-ui-ben", "Stopped using it", "21 days ago"],
    ["rollout-ui-cy", "Never started", "never"],
  ]);
  expect(await tooWide(page)).toEqual([]);
  await testInfo.attach("rollout-organization", {
    body: await page.screenshot({ fullPage: true }),
    contentType: "image/png",
  });
});
