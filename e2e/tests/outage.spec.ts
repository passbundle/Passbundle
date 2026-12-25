// A server whose database can't answer for a moment (DESIGN.md, "When the
// database can't answer"), seen from the web vault: someone saving a change
// then stays signed in with what they typed, and saves it once the database is
// back. It used to read as a session that had ended, so the web vault signed
// them out and dropped the change.
import { expect, test } from "@playwright/test";

import { outageServerPort } from "../paths.mjs";
import { saveLogin } from "./support/plans";
import { RecoveryServer } from "./support/recovery-server";
import { signUp, webUserFor } from "./support/web";

test.use({ baseURL: `https://127.0.0.1:${outageServerPort}` });

const server = new RecoveryServer(outageServerPort);
// No email, so signing up needs no link from one.
test.beforeAll(() => server.start({ KK_MAIL: "" }));
test.afterAll(() => server.end());

// The table every signed-in request looks its device up in: with it out of
// reach, the server can't tell whose request it is.
const away = () => server.sql("ALTER TABLE devices RENAME TO devices_out_of_reach");
const back = () => server.sql("ALTER TABLE devices_out_of_reach RENAME TO devices");

test("saving a change while the server's database can't answer leaves someone signed in, with the change to save again", async ({
  page,
}, testInfo) => {
  test.setTimeout(180_000);
  await signUp(page, webUserFor("outage", testInfo.repeatEachIndex));
  await saveLogin(page, "Library");
  const refreshes: number[] = [];
  page.on("response", (answer) => {
    if (answer.url().endsWith("/identity/connect/token")) {
      refreshes.push(answer.status());
    }
  });

  await page.getByText("Library", { exact: true }).first().click();
  await page.getByRole("dialog", { name: "View Login" }).getByRole("button", { name: "Edit" }).click();
  const edit = page.getByRole("dialog", { name: /Edit login/i });
  const password = edit.getByRole("textbox", { name: "Password", exact: true });
  await password.fill("typed while the database was away");
  const saved = () =>
    page.waitForResponse(
      (answer) => /\/api\/ciphers\/[0-9a-f-]+$/.test(answer.url()) && answer.request().method() === "PUT",
    );

  await away();
  try {
    const answer = saved();
    await edit.getByRole("button", { name: "Save" }).click();
    expect((await answer).status()).toBe(503);
    // Signed out, the web vault leaves for the sign-in page within a moment.
    await page.waitForTimeout(3_000);
    await expect(password).toHaveValue("typed while the database was away");
    expect(page.url()).toContain("#/vault");
  } finally {
    await back();
  }

  const answer = saved();
  await edit.getByRole("button", { name: "Save" }).click();
  expect((await answer).status()).toBe(200);
  await expect(edit).toBeHidden();
  // The same session all along: nothing asked the token endpoint again.
  expect(refreshes).toEqual([]);
});

test("a session refreshed while the server's database can't answer is still good after", async () => {
  const person = await server.person("outage-refresh");
  const grant = await server.passwordGrant({ id: crypto.randomUUID(), type: "10" }, person);
  expect(grant.status, JSON.stringify(grant.body)).toBe(200);
  const refresh = () =>
    server.grant({ id: crypto.randomUUID(), type: "10" }, {
      grant_type: "refresh_token",
      refresh_token: grant.body.refresh_token,
    });

  await away();
  try {
    const answer = await refresh();
    expect(answer.status).toBe(503);
    expect(answer.body.error).not.toBe("invalid_grant");
  } finally {
    await back();
  }
  expect((await refresh()).status).toBe(200);

  // What has really ended still says so, in the same words as any other.
  const nobody = await server.grant({ id: crypto.randomUUID(), type: "10" }, {
    grant_type: "refresh_token",
    refresh_token: "made up",
  });
  expect(nobody.status).toBe(400);
  expect(nobody.body.error).toBe("invalid_grant");
});
