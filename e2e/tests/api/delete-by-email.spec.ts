// Deleting an account by its emailed link (DESIGN.md, "Deleting an account"):
// the link starts a request that waits 7 days, with the notices and Cancel
// every wait has, and the account goes when it ends; Cancel keeps the
// account and signs nobody out; a family's only owner is kept; and asking for
// the link says nothing about whether an address has an account. From a
// signed-in app it's at once, but only with the master password typed for it.
//
// How many links a day isn't tested, as no login limit is.
import { expect, test } from "@playwright/test";

import { deleteByEmailServerPort, mailHttpPort } from "../../paths.mjs";
import { waitForMessage } from "../mail/mailbox";
import { linkToken, type Person, RecoveryServer } from "../support/recovery-server";

test.describe.configure({ timeout: 120_000 });

const server = new RecoveryServer(deleteByEmailServerPort);
test.beforeAll(() => server.start());
test.afterAll(() => server.end());

const ask = (email: string) => server.api.call(null, "POST", "/api/accounts/delete-recover", { email });

/** Follows the emailed link, as its page does. */
async function follow(who: Person) {
  expect((await ask(who.email)).status).toBe(200);
  const message = await waitForMessage(who.email, /Delete Your Account/i);
  const link = new URLSearchParams(/verify-recover-delete\?(\S+)/.exec(message.text)?.[1] ?? "");
  const followed = await server.api.call(null, "POST", "/api/accounts/delete-recover-token", {
    userId: link.get("userId"),
    token: link.get("token"),
  });
  expect(followed.status, JSON.stringify(followed.body)).toBe(200);
  const [request] = (await server.waiting(who)).data;
  expect(request).toMatchObject({ kind: "delete", stage: "waiting", device: null });
  expect(RecoveryServer.hours(request)).toBe(7 * 24);
  return request.id as string;
}

const exists = async (who: Person) =>
  (await server.read("SELECT count(*) FROM users WHERE uuid = ?", who.userId)) === 1;

test("the link waits 7 days, and then the account goes", async () => {
  const ana = await server.person("delete-ana");
  const id = await follow(ana);
  const told = await waitForMessage(ana.email, /Someone asked to delete your PassBundle account/);
  expect(told.text).toContain("It will be deleted on ");
  expect(told.text).toContain("Keep my account: ");
  expect((await server.api.call(ana, "GET", "/api/accounts/profile")).status, "she's still signed in").toBe(200);

  await server.age(id, 6 * 24 + 1);
  const reminder = await waitForMessage(ana.email, /will be deleted tomorrow/);
  linkToken(reminder, "recovery-cancel");
  expect(await exists(ana)).toBe(true);

  await server.age(id, 24);
  await waitForMessage(ana.email, /Your PassBundle account was deleted/);
  expect(await exists(ana)).toBe(false);
  expect((await server.api.call(ana, "GET", "/api/accounts/profile")).status).toBe(401);
  for (const table of ["keykeeper_recovery_requests", "keykeeper_recovery_codes", "keykeeper_account_recovery"]) {
    expect(await server.read(`SELECT count(*) FROM ${table} WHERE user_uuid = ?`, ana.userId), table).toBe(0);
  }
});

test("Keep my account, from a device or the email, keeps it and changes nothing else", async () => {
  const ben = await server.person("delete-ben");
  for (const how of ["device", "email"]) {
    const id = await follow(ben);
    const canceled =
      how === "device"
        ? await server.api.call(ben, "POST", `/api/keykeeper/recovery/requests/${id}/cancel`)
        : await server.api.call(null, "POST", "/api/keykeeper/recovery/cancel-by-email", {
            token: linkToken(await waitForMessage(ben.email, /Someone asked to delete/), "recovery-cancel"),
          });
    expect(canceled.status, `${how}: ${JSON.stringify(canceled.body)}`).toBe(200);
    await server.age(id, 8 * 24);
    await waitForMessage(ben.email, /won't be deleted/);
    // A few runs of the job later.
    await expect.poll(async () => (await server.waiting(ben)).data).toEqual([]);
    expect(await exists(ben), how).toBe(true);
    expect((await server.api.call(ben, "GET", "/api/accounts/profile")).status, `${how}: signed in as before`).toBe(200);
  }
});

test("an organization's only owner isn't deleted, and is told why", async () => {
  const owner = await server.person("delete-owner");
  await server.api.organization(owner, "Smith Family");
  const id = await follow(owner);
  expect((await waitForMessage(owner.email, /Someone asked to delete/)).text).toContain(
    "You're the only owner of Smith Family",
  );
  await server.age(id, 8 * 24);
  const told = await waitForMessage(owner.email, /wasn't deleted/);
  expect(told.text).toContain(
    "Your account wasn't deleted, because you're the only owner of Smith Family. Make someone else an owner, or delete the family, then ask again.",
  );
  expect(await exists(owner)).toBe(true);
});

test("asking for the link answers the same for an address with no account, and sends nothing", async () => {
  const nobody = "nobody-at-all@recovery.example.test";
  const cleo = await server.person("delete-cleo");
  expect(await ask(nobody)).toEqual(await ask(cleo.email));
  await waitForMessage(cleo.email, /Delete Your Account/i);
  const sent = await fetch(`http://127.0.0.1:${mailHttpPort}/messages?to=${encodeURIComponent(nobody)}`);
  expect(await sent.json()).toEqual([]);
});

test("from a signed-in session it takes the master password, never an emailed one-time code or the session alone", async () => {
  const dev = await server.person("delete-dev");
  const sent = await server.api.call(dev, "POST", "/api/accounts/request-otp");
  expect(sent.status, JSON.stringify(sent.body)).toBe(200);
  for (const data of [{}, { otp: "123456" }, { masterPasswordHash: "" }, { masterPasswordHash: "d3Jvbmc=" }]) {
    for (const [method, route] of [["DELETE", "/api/accounts"], ["POST", "/api/accounts/delete"]] as const) {
      expect((await server.api.call(dev, method, route, data)).status, JSON.stringify(data)).toBe(400);
    }
  }
  expect(await exists(dev)).toBe(true);
  const deleted = await server.api.call(dev, "DELETE", "/api/accounts", { masterPasswordHash: dev.password });
  expect(deleted.status, JSON.stringify(deleted.body)).toBe(200);
  expect(await exists(dev)).toBe(false);
});
