// Deleting an account by its emailed link (DESIGN.md, "Deleting an account"):
// the link starts a request that waits 7 days, with the notices and Cancel
// every wait has, and the account goes when it ends, which the link's answer
// says; Cancel keeps the account and signs nobody out; the cancel email's
// page learns what its link is about first; an organization's only owner is
// kept, and nothing says otherwise; and asking for the link says nothing about whether an address has an
// account. From a signed-in app it's at once, but only with the master
// password typed for it.
//
// How many links a day isn't tested, as no login limit is.
import { expect, test } from "@playwright/test";

import { deleteByEmailServerPort, mailHttpPort } from "../../paths.mjs";
import { waitForMessage } from "../mail/mailbox";
import { linkToken, type Person, RecoveryServer, said } from "../support/recovery-server";
import { encrypt, masterKeys } from "../support/vault-crypto";

test.describe.configure({ timeout: 120_000 });

const server = new RecoveryServer(deleteByEmailServerPort);
test.beforeAll(() => server.start());
test.afterAll(() => server.end());

const ask = (email: string) => server.api.call(null, "POST", "/api/accounts/delete-recover", { email });

/** How many emails with the link went to `to`. */
async function linksSent(to: string): Promise<number> {
  const response = await fetch(`http://127.0.0.1:${mailHttpPort}/messages?to=${encodeURIComponent(to)}`);
  return ((await response.json()) as { subject: string }[]).filter((m) => /Delete Your Account/i.test(m.subject)).length;
}

/**
 * What the emailed link carries: the one this asks for. The email goes after
 * the answer, so the answer takes as long whether or not the address has an
 * account; an earlier link is still in the mailbox until it comes.
 */
async function emailedLink(who: Person) {
  const before = await linksSent(who.email);
  expect((await ask(who.email)).status).toBe(200);
  await expect.poll(() => linksSent(who.email), { timeout: 15_000 }).toBe(before + 1);
  const message = await waitForMessage(who.email, /Delete Your Account/i);
  const link = new URLSearchParams(/verify-recover-delete\?(\S+)/.exec(message.text)?.[1] ?? "");
  return { userId: link.get("userId"), token: link.get("token") };
}

/** Follows it, as its page does. */
const take = (link: Awaited<ReturnType<typeof emailedLink>>) =>
  server.api.call(null, "POST", "/api/accounts/delete-recover-token", link);

/**
 * Asks for the link and follows it. Its answer says when the request ends, for
 * the page, and names the organizations whose only owner they are, which keep
 * the account; so does the list their devices ask from.
 */
async function follow(who: Person, onlyOwnerOf?: string[]) {
  const followed = await take(await emailedLink(who));
  expect(followed.status, JSON.stringify(followed.body)).toBe(200);
  const [request] = (await server.waiting(who)).data;
  expect(request).toMatchObject({ kind: "delete", stage: "waiting", device: null });
  expect(RecoveryServer.hours(request)).toBe(7 * 24);
  const kept = onlyOwnerOf ? { onlyOwnerOf } : {};
  expect(followed.body).toEqual({ endsAt: request.endsAt, object: "keykeeperDeleteRequest", ...kept });
  expect(request.onlyOwnerOf).toEqual(onlyOwnerOf);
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
    if (how === "email") {
      // The page asks first what the link is about: a delete, by no device.
      const token = linkToken(await waitForMessage(ben.email, /Someone asked to delete/), "recovery-cancel");
      const about = await server.api.call(null, "POST", "/api/keykeeper/recovery/cancel-by-email/about", { token });
      const [waiting] = (await server.waiting(ben)).data;
      expect(about.body).toEqual({
        kind: "delete",
        device: null,
        startedAt: waiting.startedAt,
        endsAt: waiting.endsAt,
        mayCancel: true,
        object: "keykeeperCancelLink",
      });
    }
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

test("the link ends with the Cancel, and the mailbox alone gets no link that signs a device out", async () => {
  const eve = await server.person("delete-eve");
  const link = await emailedLink(eve);
  const first = await take(link);
  expect(first.status, JSON.stringify(first.body)).toBe(200);
  const [request] = (await server.waiting(eve)).data;
  // Followed again while it waits: the same request's end, and nothing more.
  const whileWaiting = await take(link);
  expect([whileWaiting.status, whileWaiting.body]).toEqual([
    200,
    { endsAt: request.endsAt, object: "keykeeperDeleteRequest" },
  ]);
  expect(first.body).toEqual(whileWaiting.body);
  expect((await server.waiting(eve)).data).toHaveLength(1);
  const kept = await server.api.call(eve, "POST", `/api/keykeeper/recovery/requests/${request.id}/cancel`);
  expect(kept.status, JSON.stringify(kept.body)).toBe(200);
  const told = await waitForMessage(eve.email, /won't be deleted/);
  expect(told.text).toContain("It was canceled from ");
  expect(told.text).not.toContain("recovery-sign-out");

  const again = await take(link);
  expect(again.status).toBe(400);
  expect(said(again)).toBe("This link doesn't work any more. Ask for a new one from the sign-in page.");
  expect((await server.waiting(eve)).data).toEqual([]);

  // Nor one from before a new master password.
  const before = await emailedLink(eve);
  const next = masterKeys(eve.email, "a whole new sentence of mine");
  const changed = await server.api.call(eve, "POST", "/api/accounts/password", {
    masterPasswordHash: eve.password,
    newMasterPasswordHash: next.passwordHash,
    key: encrypt(next.stretched, eve.userKey),
  });
  expect(changed.status, JSON.stringify(changed.body)).toBe(200);
  expect((await take(before)).status).toBe(400);
});

test("an organization's only owner isn't deleted, and every answer and email says so, with what to do", async () => {
  const owner = await server.person("delete-owner");
  await server.api.organization(owner, "Smith Family");
  await server.api.organization(owner, "Harbor Print Co");
  const id = await follow(owner, ["Harbor Print Co", "Smith Family"]);
  const text = async (subject: RegExp) => (await waitForMessage(owner.email, subject)).text.replace(/\s+/g, " ");
  const whoCanHelp = "If you can't sign in to do that, ask the people who run PassBundle, at 127.0.0.1.";

  const asked = await text(/Someone asked to delete/);
  expect(asked).toContain("You're the only owner of Harbor Print Co and Smith Family, so it won't be deleted on ");
  expect(asked).toContain("unless you first make someone else an owner of each or delete them.");
  expect(asked).toContain(whoCanHelp);
  expect(asked).not.toContain("It will be deleted");

  await server.age(id, 6 * 24 + 1);
  const reminder = await text(/won't be deleted tomorrow/);
  expect(reminder).toContain("You're the only owner of Harbor Print Co and Smith Family, so it won't be deleted on ");
  expect(reminder).not.toContain("It will be deleted");

  await server.age(id, 2 * 24);
  const told = await text(/wasn't deleted/);
  expect(told).toContain(
    "Your account wasn't deleted, because you're the only owner of Harbor Print Co and Smith Family. To delete it, first make someone else an owner of each or delete them, then ask again.",
  );
  expect(told).toContain(whoCanHelp);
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
