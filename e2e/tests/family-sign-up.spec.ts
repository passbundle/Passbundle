// Signing up with a family's invite link in the web vault on a server that
// isn't taking new accounts, as the hosted service is while it's invite-only
// (DESIGN.md, "A family's invite link", "Signing up with the link"): the join
// page's Create account opens the sign-up form there, not the closed
// server's sentence, and the account it makes is in the family, waiting for
// its key. The test starts a server of its own that sends email
// (support/closed-server.ts): open first, to make the family's owner, then
// closed over the same data.
import { randomBytes } from "node:crypto";

import { expect, request as apiRequest, test } from "@playwright/test";

import { Api, encString } from "./api/support";
import { ClosedServer, closedServer } from "./support/closed-server";
import { keepAWayBack, webUserFor } from "./support/web";

test.use({ baseURL: closedServer, ignoreHTTPSErrors: true });

const server = new ClosedServer();
test.afterAll(() => server.remove());

test("on an invite-only server, someone new opens a family's invite link, creates an account, and is in the family waiting for its key", async ({
  page,
}, testInfo) => {
  test.setTimeout(240_000);
  // Dan's account and family, made while the server still takes accounts.
  await server.start("open", { mail: true });
  const http = await apiRequest.newContext({ baseURL: closedServer, ignoreHTTPSErrors: true });
  const api = new Api(http);
  const run = randomBytes(4).toString("hex");
  const dan = await api.account("Dan", `dan-${run}@rivera-home.test`);
  const made = await api.call(dan, "POST", "/api/keykeeper/organizations", {
    name: "Rivera Family",
    collectionName: encString("collection-rivera"),
    preset: "family",
    ...(await api.orgCreation(dan, "Rivera Family")),
  });
  expect(made.status, JSON.stringify(made.body)).toBe(200);
  const orgId = made.body.id as string;
  // The link, as Dan's browser makes it: a token for the server, and a join
  // secret that stays in the link (stand-ins of the right form here).
  const token = randomBytes(32).toString("base64url");
  const secret = randomBytes(32).toString("base64url");
  const link = await api.call(dan, "PUT", `/api/keykeeper/organizations/${orgId}/family-link`, {
    token,
    sealed: encString(`settings-${token}`),
    automatic: false,
    days: 7,
    collectionId: null,
  });
  expect(link.status, JSON.stringify(link.body)).toBe(200);

  // The server is invite-only now.
  await server.start("closed", { mail: true });

  // Sofia has no account. The link's page names the family, and its Create
  // account opens the sign-up form, not the closed server's sentence.
  await page.goto(`/#/family-join?o=${orgId}&t=${token}&s=${secret}`);
  await expect(page.getByTestId("family-join-invited")).toContainText("Rivera Family");
  await page.getByRole("link", { name: "Create account" }).click();
  await expect(page.getByLabel(/Email address/)).toBeVisible();
  await expect(page.getByTestId("keykeeper-new-accounts-closed")).toHaveCount(0);

  const sofia = { ...webUserFor("sofia", testInfo.repeatEachIndex), email: `sofia-${run}@rivera-home.test` };
  await page.getByLabel(/Email address/).fill(sofia.email);
  await page.getByLabel("Name").fill(sofia.name);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("textbox", { name: /^Master password/ }).first().fill(sofia.password);
  await page.getByRole("textbox", { name: /Confirm master password/ }).fill(sofia.password);
  await page.getByRole("button", { name: "Create account" }).click();
  // A personal sign-up chooses what happens if she forgets her master
  // password, and saves her recovery code, before the account is made
  // (DESIGN.md, "If you forget your master password").
  await keepAWayBack(page);

  // Her account is in the family, waiting for Dan's tap.
  await expect
    .poll(
      async () => {
        const pending = await api.call(dan, "GET", "/api/keykeeper/organizations/pending");
        return pending.body?.data?.some((p: { email: string }) => p.email === sofia.email) ?? false;
      },
      { timeout: 60_000 },
    )
    .toBe(true);
  const members = await api.members(dan, orgId);
  expect(members.find((m) => m.email === sofia.email)?.status).toBe(1);
  await http.dispose();
});
