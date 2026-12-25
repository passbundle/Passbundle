// A family's first week on a server set up as the first family's is
// (support/family-week.ts): invite-only, sending email, with the admin page
// on. Found in a walk through the Rivera family's first week on the builds of
// December 21, 2026 (the meta branch family-week-tests): the operator's
// invitation said "Join Vaultwarden", from INVITATION_ORG_NAME's default.
import { randomBytes } from "node:crypto";

import { expect, request as apiRequest, test } from "@playwright/test";

import { waitForMessage } from "./mail/mailbox";
import { FamilyWeekServer, familyWeekServer } from "./support/family-week";

test.use({ baseURL: familyWeekServer, ignoreHTTPSErrors: true });

const server = new FamilyWeekServer();
test.afterAll(() => server.remove());

const at = (who: string) => `${who}-${randomBytes(4).toString("hex")}@rivera-home.test`;

test("the operator's invitation to Dan, the family's first person, names PassBundle, not Vaultwarden", async ({ page }) => {
  test.setTimeout(120_000);
  await server.start("closed");
  const http = await apiRequest.newContext({ baseURL: familyWeekServer, ignoreHTTPSErrors: true });
  expect((await http.post("/admin", { form: { token: server.adminToken } })).status()).toBe(200);
  const dan = at("dan");
  const invited = await http.post("/admin/invite", { data: { email: dan } });
  expect(invited.status(), await invited.text()).toBe(200);
  await http.dispose();

  const mail = await waitForMessage(dan, /./);
  expect(mail.subject).toBe("Your invitation to PassBundle");
  expect(mail.subject).not.toContain("Vaultwarden");
  expect(mail.text).not.toContain("Vaultwarden");
  // The page the link opens says the same.
  const link = /https?:\/\/\S*accept-invitation\S*/.exec(mail.text)![0];
  await page.goto(link);
  await expect(page.getByRole("textbox", { name: /^Master password/ }).first()).toBeVisible();
  await expect(page.getByText("Vaultwarden")).toHaveCount(0);
});
