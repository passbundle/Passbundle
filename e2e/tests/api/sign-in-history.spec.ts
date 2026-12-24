// The sign-in history and "This wasn't me" (DESIGN.md, "Sign-in history and
// 'This wasn't me'"), through the server's own endpoints: each sign-in kept
// with its device, how, and address, and shown to nobody but its person, an
// organization's owner included; "Sign out this device"; the email for a
// sign-in on a new device, whose link does nothing until the page sends its
// token, then signs that device out, cancels every request to get back in,
// and has the next unlock ask for a new master password, once; the same link
// after someone else's recovery, and the same from a signed-in device for the
// recovery its sign-in told of; and the cancel email's "sign that device
// out", refused for a device that has shown the master password since.
import { randomBytes, randomUUID } from "node:crypto";
import https from "node:https";

import { expect, test } from "@playwright/test";

import { mailHttpPort, signInHistoryServerPort } from "../../paths.mjs";
import { joinByEmail, waitForMessage } from "../mail/mailbox";
import { newRecoveryCode, signFinish } from "../support/recovery-code";
import {
  type Device,
  emailedCode,
  linkToken,
  newDevice,
  type Person,
  RecoveryServer,
  said,
  stage,
} from "../support/recovery-server";
import { encrypt, masterKeys } from "../support/vault-crypto";

// Each password check is slow in the server's debug build.
test.describe.configure({ timeout: 120_000 });

const LINK_DOESNT_WORK = "This link doesn't work any more. It works once, for 7 days.";
const NEW_SIGN_IN = /^New sign-in to your PassBundle account/;

const server = new RecoveryServer(signInHistoryServerPort);
test.beforeAll(() => server.start());
test.afterAll(() => server.end());

type Session = { token: string; device: Device };

/** Signs in on a device with the master password, and gives its session. */
async function signIn(who: { email: string; password: string }, device = newDevice()): Promise<Session & { refresh: string }> {
  const answer = await server.passwordGrant(device, who);
  expect(answer.status, JSON.stringify(answer.body)).toBe(200);
  return { token: answer.body.access_token, refresh: answer.body.refresh_token, device };
}

async function history(as: { token: string }) {
  const list = await server.api.call(as, "GET", "/api/keykeeper/sign-ins");
  expect(list.status, JSON.stringify(list.body)).toBe(200);
  return list.body.data as Record<string, any>[];
}

const live = async (as: { token: string }) =>
  (await server.api.call(as, "GET", "/api/accounts/profile")).status === 200;
const refresh = (token: string) => server.grant(newDevice(), { grant_type: "refresh_token", refresh_token: token });
const signOut = (as: { token: string } | null, device: string) =>
  server.api.call(as, "POST", `/api/keykeeper/sign-ins/${device}/sign-out`);
const notMe = (token: string) => server.api.call(null, "POST", "/api/keykeeper/not-me", { token });
const about = (token: string) => server.api.call(null, "POST", "/api/keykeeper/not-me/about", { token });
const profile = async (as: { token: string }) => (await server.api.call(as, "GET", "/api/accounts/profile")).body;

/** From the words to the start of the wait on a new device, with the code by email. */
async function startRecovery(who: Person & { code: { proof: string } }, device: Device) {
  const asked = stage(await server.codeGrant(device, who.email, who.code.proof), "email");
  const ids = { keykeeperRecoveryId: asked.id as string, keykeeperRecoveryToken: asked.token as string };
  const keykeeperRecoveryEmailCode = await emailedCode(who.email);
  stage(await server.codeGrant(device, who.email, who.code.proof, { ...ids, keykeeperRecoveryEmailCode }), "waiting");
  return ids;
}

test("each sign-in is kept for its person, newest first, for 90 days, and one that fails isn't", async () => {
  const ana = await server.person("history-ana");
  const laptop = await signIn(ana);
  const key = (await server.api.call(ana, "POST", "/api/accounts/api-key", { masterPasswordHash: ana.password })).body
    .apiKey as string;
  const script = newDevice("25");
  const byKey = await server.grant(script, {
    grant_type: "client_credentials",
    scope: "api",
    client_id: `user.${ana.userId}`,
    client_secret: key,
  });
  expect(byKey.status, JSON.stringify(byKey.body)).toBe(200);
  // Neither a wrong password nor a refresh is a sign-in.
  expect((await server.passwordGrant(newDevice(), { email: ana.email, password: "d3Jvbmc=" })).status).toBe(400);
  expect((await refresh(laptop.refresh)).status).toBe(200);

  const rows = await history(laptop);
  expect(rows.map((row) => row.how)).toEqual(["api-key", "password", "password"]);
  expect(rows[0]).toMatchObject({
    device: "CLI on Linux",
    deviceIdentifier: script.id,
    thisDevice: false,
    canSignOut: true,
    ipAddress: "127.0.0.1",
  });
  expect(rows[1]).toMatchObject({ device: "Web vault in Firefox", deviceIdentifier: laptop.device.id, thisDevice: true });
  expect(Date.parse(rows[0].date)).toBeGreaterThanOrEqual(Date.parse(rows[1].date));
  expect((await server.api.call(null, "GET", "/api/keykeeper/sign-ins")).status).toBe(401);

  // The job deletes what's older than 90 days; 89 days old stays.
  const aged = (device: string, days: number) =>
    server.sql(
      `UPDATE keykeeper_sign_in_history SET created_at = strftime('%Y-%m-%d %H:%M:%f', created_at, '-${days} days') WHERE device_uuid = ?`,
      device,
    );
  expect(await aged(script.id, 91)).toBe(1);
  expect(await aged(laptop.device.id, 89)).toBe(1);
  expect((await history(laptop)).map((row) => row.deviceIdentifier)).not.toContain(script.id);
  await expect
    .poll(() => server.read("SELECT count(*) FROM keykeeper_sign_in_history WHERE user_uuid = ?", ana.userId))
    .toBe(2);
  expect((await history(laptop)).map((row) => row.deviceIdentifier)).toContain(laptop.device.id);
});

test("an organization's owner sees none of a member's sign-ins, and can't sign a member's device out", async () => {
  const owner = await server.person("history-owner");
  const member = await server.person("history-member");
  const orgId = await server.api.organization(owner, "Acme Dental");
  await joinByEmail(server.api, owner, orgId, "Acme Dental", member, { type: 2 });
  const phone = await signIn(member);

  expect(JSON.stringify(await history(owner))).not.toContain(phone.device.id);
  for (const id of [phone.device.id, "nothing"]) {
    const refused = await signOut(owner, id);
    expect([refused.status, said(refused)]).toEqual([404, "That device isn't signed in to your account."]);
  }
  expect((await signOut(null, phone.device.id)).status).toBe(401);
  expect(await live(phone)).toBe(true);
});

/**
 * Whether an open app of the account, listening as the apps do, is told to
 * sync its settings within the time a test waits: the hub's notices are
 * MessagePack, and that one's `Type` is 10 (upstream's SyncSettings).
 */
async function toldToSync(as: { token: string }, action: () => Promise<unknown>): Promise<boolean> {
  const syncNotice = Buffer.from([0xa4, 0x54, 0x79, 0x70, 0x65, 0x0a]);
  const socket = await new Promise<import("node:stream").Duplex>((resolve, reject) => {
    const request = https.request({
      host: "127.0.0.1",
      port: signInHistoryServerPort,
      path: `/notifications/hub?access_token=${as.token}`,
      rejectUnauthorized: false,
      headers: {
        Connection: "Upgrade",
        Upgrade: "websocket",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": randomBytes(16).toString("base64"),
      },
    });
    request.on("upgrade", (_response, upgraded, head) => {
      upgraded.unshift(head);
      resolve(upgraded);
    });
    request.on("response", (response) => reject(new Error(`No notifications: ${response.statusCode}`)));
    request.on("error", reject);
    request.end();
  });
  let heard = Buffer.alloc(0);
  socket.on("error", () => {});
  socket.on("data", (chunk: Buffer) => (heard = Buffer.concat([heard, chunk])));
  try {
    await action();
    await expect.poll(() => heard.includes(syncNotice), { timeout: 10_000 }).toBe(true);
    return true;
  } catch {
    return false;
  } finally {
    socket.destroy();
  }
}

test("a lost phone that's still open is told, and its next sync is refused, so it stops showing the vault", async () => {
  const sofia = await server.person("history-sofia");
  const phone = await signIn(sofia, newDevice("0"));
  const laptop = await signIn(sofia);
  expect(await toldToSync(phone, () => signOut(laptop, phone.device.id))).toBe(true);
  expect((await server.api.call(phone, "GET", "/api/sync")).status).toBe(401);
  expect(await live(laptop)).toBe(true);
});

test("\"Sign out this device\" ends its session, cancels what it started, and leaves the others", async () => {
  const cleo = await server.person("history-cleo");
  const laptop = await signIn(cleo);
  const phone = await signIn(cleo);
  const out = await signOut(phone, laptop.device.id);
  expect(out.body, JSON.stringify(out.body)).toMatchObject({ signedOut: "Web vault in Firefox" });
  expect(await live(laptop)).toBe(false);
  expect((await refresh(laptop.refresh)).status).toBe(400);
  expect(await live(phone)).toBe(true);
  expect((await signOut(phone, laptop.device.id)).status, "it's out already").toBe(404);
  const row = (await history(phone)).find((r) => r.deviceIdentifier === laptop.device.id)!;
  expect(row.canSignOut).toBe(false);

  // The same browser signs in again: its old tokens stay dead.
  const again = await signIn(cleo, laptop.device);
  expect(await live(again)).toBe(true);
  // A token is dated by the second, so one from the second it came back in
  // can't be told apart; the first sign-in was seconds before.
  expect(await live(laptop)).toBe(false);
  expect((await refresh(laptop.refresh)).status).toBe(400);
  // It signs itself out too.
  expect((await signOut(again, laptop.device.id)).status).toBe(200);
  expect(await live(again)).toBe(false);
});

test("a sign-in on a new device is emailed, and \"This wasn't me\" does nothing until its token is sent, then signs that device out once", async () => {
  const dev = await server.person("history-dev");
  const recovering = newDevice();
  const ids = await startRecovery(dev, recovering);
  const stranger = await signIn(dev);
  const told = await waitForMessage(dev.email, NEW_SIGN_IN);
  expect(told.text).toContain("Your PassBundle account was just signed in to on Web vault in Firefox, with your master password.");
  expect(told.text).toContain("* Device: Web vault in Firefox");
  const token = linkToken(told, "not-me");

  // A mail scanner opens every link: the page, which asks first, and no route
  // that takes the token any way but in a POST's body.
  const link = /https:\/\/\S+\/#\/not-me\?t=\S+/.exec(told.text)![0];
  expect((await server.http.get(new URL(link).pathname)).status()).toBeLessThan(500);
  for (const path of ["/api/keykeeper/not-me", `/api/keykeeper/not-me?token=${token}`, `/api/keykeeper/not-me/${token}`]) {
    expect((await server.http.get(path)).status(), path).toBeGreaterThanOrEqual(400);
  }
  const shown = await about(token);
  expect(shown.body, JSON.stringify(shown.body)).toMatchObject({
    device: "Web vault in Firefox",
    how: "password",
    ipAddress: "127.0.0.1",
    newPasswordSet: false,
  });
  expect(await live(stranger), "asking what it's about changes nothing").toBe(true);

  for (const wrong of ["", "x".repeat(43)]) {
    for (const answer of [await notMe(wrong), await about(wrong)]) {
      expect([answer.status, said(answer)]).toEqual([404, LINK_DOESNT_WORK]);
    }
  }
  // Nor is it a link that cancels a request, or signs a canceler out.
  for (const route of ["cancel-by-email", "sign-out-by-email"]) {
    expect((await server.api.call(null, "POST", `/api/keykeeper/recovery/${route}`, { token })).status, route).toBe(404);
  }
  const kept = await server.read("SELECT count(*) FROM keykeeper_not_me_tokens WHERE token_hash = ?", token);
  expect(kept, "only its hash is kept").toBe(0);

  const done = await notMe(token);
  expect(done.body, JSON.stringify(done.body)).toMatchObject({
    signedOut: "Web vault in Firefox",
    mustChangePassword: true,
    newPasswordSet: false,
  });
  expect(await live(stranger)).toBe(false);
  expect(await live(dev), "only that device").toBe(true);
  expect((await profile(dev)).keykeeperMustChangePassword).toBe(true);
  expect((await server.waiting(dev)).data).toEqual([]);
  expect((await waitForMessage(dev.email, /was canceled/)).text).toContain('because "This wasn\'t me" was used');
  await waitForMessage(dev.email, /^A device was signed out of your PassBundle account/);
  expect(said(await server.codeGrant(recovering, dev.email, dev.code.proof, ids))).toBe(
    "This was canceled from one of your devices or your email.",
  );
  const again = await notMe(token);
  expect([again.status, said(again)]).toEqual([404, LINK_DOESNT_WORK]);

  // A new master password clears it.
  const next = masterKeys(dev.email, "something else entirely");
  const changed = await server.api.call(dev, "POST", "/api/accounts/password", {
    masterPasswordHash: dev.password,
    newMasterPasswordHash: next.passwordHash,
    key: encrypt(next.stretched, dev.userKey),
  });
  expect(changed.status, JSON.stringify(changed.body)).toBe(200);
  const back = await signIn({ email: dev.email, password: next.passwordHash });
  expect((await profile(back)).keykeeperMustChangePassword).toBe(false);
});

test("the link works for 7 days", async () => {
  const eli = await server.person("history-eli");
  await signIn(eli);
  const token = linkToken(await waitForMessage(eli.email, NEW_SIGN_IN), "not-me");
  await server.sql("UPDATE keykeeper_not_me_tokens SET expires_at = '2026-01-01 00:00:00' WHERE user_uuid = ?", eli.userId);
  expect((await notMe(token)).status).toBe(404);
  expect(await live(eli)).toBe(true);
});

/**
 * Someone else gets back in with the code on `device`, all the way: the wait,
 * the release, and a new master password and code. The finish's answer, and
 * the new password and code.
 */
async function recoveredOn(who: Person & { code: { proof: string } }, device: Device) {
  const ids = await startRecovery(who, device);
  await server.age(ids.keykeeperRecoveryId, 73);
  const released = await server.codeGrant(device, who.email, who.code.proof, ids);
  expect(released.status, JSON.stringify(released.body)).toBe(200);
  const next = masterKeys(who.email, "a password the thief made");
  const code = newRecoveryCode(who.userKey);
  const values = {
    requestId: ids.keykeeperRecoveryId,
    masterPasswordHash: next.passwordHash,
    key: encrypt(next.stretched, who.userKey),
    kdf: "0:600000::",
    recoveryCodeProofHash: code.proofHash,
    recoveryCodeWrap: code.wrap,
  };
  const done = await server.api.call(
    { token: released.body.KeykeeperRecoverySession },
    "POST",
    "/api/keykeeper/recovery/finish",
    {
      masterPasswordHash: values.masterPasswordHash,
      key: values.key,
      kdf: { kdfType: 0, iterations: 600_000 },
      recoveryCodeProofHash: code.proofHash,
      recoveryCodeWrap: code.wrap,
      signature: signFinish(who.userKey, who.userId, released.body.KeykeeperRecovery.challenge, values),
      clientId: "web",
    },
  );
  expect(done.status, JSON.stringify(done.body)).toBe(200);
  return { done, password: next.passwordHash, code };
}

test("after someone else finished a recovery, the \"finished\" email's link signs that device out and says a new password was set", async () => {
  const fay = await server.person("history-fay");
  const thief = newDevice();
  const { done } = await recoveredOn(fay, thief);
  const session = { token: done.body.access_token as string };
  expect((await history(session))[0]).toMatchObject({ how: "recovery", deviceIdentifier: thief.id });

  const token = linkToken(await waitForMessage(fay.email, /^Your PassBundle account was recovered/), "not-me");
  expect((await about(token)).body).toMatchObject({ how: "recovery", newPasswordSet: true });
  const out = await notMe(token);
  // Whoever recovered set the master password, which she never knew: nothing
  // asks her for it (review RW2-1). She sets her own from a device that still unlocks.
  expect(out.body, JSON.stringify(out.body)).toMatchObject({ newPasswordSet: true, mustChangePassword: false });
  expect(await live(session)).toBe(false);
  expect((await refresh(done.body.refresh_token)).status).toBe(400);
  const back = await server.passwordGrant(newDevice(), { email: fay.email, password: fay.password });
  expect(back.status, "her old master password was replaced").toBe(400);
  const signedIn = await server.passwordGrant(newDevice(), { email: fay.email, password: masterKeys(fay.email, "a password the thief made").passwordHash });
  expect(signedIn.status, JSON.stringify(signedIn.body)).toBe(200);
  expect((await profile({ token: signedIn.body.access_token })).keykeeperMustChangePassword).toBe(false);
});

test("a signed-in device's \"This wasn't me\" for the recovery its sign-in told of does what the email's link does, from no other device or account", async () => {
  const ida = await server.person("history-ida");
  const thief = newDevice();
  const { done, password, code } = await recoveredOn(ida, thief);
  const thiefs = { token: done.body.access_token as string };

  // Her laptop signs in, and its answer tells of the recovery.
  const signedIn = await server.passwordGrant(newDevice(), { email: ida.email, password });
  expect(signedIn.status, JSON.stringify(signedIn.body)).toBe(200);
  const recovered = signedIn.body.KeykeeperRecovered;
  expect(recovered).toMatchObject({ Kind: "code", Device: "Web vault in Firefox", DeviceIdentifier: thief.id });
  const laptop = { token: signedIn.body.access_token as string };
  // And something else of hers is waiting, from another device.
  await startRecovery({ ...ida, code }, newDevice());
  expect((await server.waiting(laptop)).data).toHaveLength(1);

  const answer = (as: { token: string } | null, id: string) =>
    server.api.call(as, "POST", `/api/keykeeper/recovered/${id}/not-me`);
  const NOT_ANSWERABLE = "That recovery isn't one this can answer.";
  expect((await answer(null, recovered.Id)).status, "nobody without a session").toBe(401);
  for (const [who, as, id] of [
    ["the device that recovered", thiefs, recovered.Id],
    ["another account", await server.person("history-hana"), recovered.Id],
    ["an id that isn't one", laptop, randomUUID()],
  ] as const) {
    const refused = await answer(as, id);
    expect([refused.status, said(refused)], who).toEqual([404, NOT_ANSWERABLE]);
  }
  expect(await live(thiefs), "nothing changed").toBe(true);
  expect((await profile(laptop)).keykeeperMustChangePassword).toBe(false);

  const out = await answer(laptop, recovered.Id);
  expect(out.status, JSON.stringify(out.body)).toBe(200);
  // The code's recovery set a master password she never knew: nothing asks
  // her for it (review RW2-1).
  expect(out.body).toEqual({
    signedOut: "Web vault in Firefox",
    mustChangePassword: false,
    newPasswordSet: true,
    object: "keykeeperNotMe",
  });
  expect(await live(thiefs)).toBe(false);
  expect((await refresh(done.body.refresh_token)).status).toBe(400);
  expect(await live(laptop), "the device that answered stays").toBe(true);
  expect((await profile(laptop)).keykeeperMustChangePassword).toBe(false);
  const waiting = await server.waiting(laptop);
  expect(waiting.data).toEqual([]);
  expect(waiting.recent).toEqual(
    expect.arrayContaining([
      expect.objectContaining({ what: "canceled", canceledBy: { by: "not-me", device: null } }),
    ]),
  );
  const told = await waitForMessage(ida.email, /^A device was signed out of your PassBundle account/);
  expect(told.text).toContain("Web vault in Firefox was signed out of your PassBundle account");

  // Again, with another request of hers waiting now: it answers as it did,
  // and does nothing more: nothing is canceled, nobody is told again (review RW2-3).
  await startRecovery({ ...ida, code }, newDevice());
  const toldBefore = await signedOutEmails(ida.email);
  const again = await answer(laptop, recovered.Id);
  expect([again.status, again.body]).toEqual([200, out.body]);
  expect((await server.waiting(laptop)).data).toHaveLength(1);
  expect(await signedOutEmails(ida.email)).toBe(toldBefore);

  // Not 90 days after it finished.
  const aged = await server.sql(
    `UPDATE keykeeper_recovery_requests SET finished_at = strftime('%Y-%m-%d %H:%M:%f', finished_at, '-90 days')
     WHERE uuid = ?`,
    recovered.Id,
  );
  expect(aged).toBe(1);
  const old = await answer(laptop, recovered.Id);
  expect([old.status, said(old)]).toEqual([404, NOT_ANSWERABLE]);
});

test("once her sessions end after the recovery, a signed-in device's \"This wasn't me\" for it is refused with what happened, and asks for no new master password", async () => {
  const jo = await server.person("history-jo");
  const thief = newDevice();
  const { password } = await recoveredOn(jo, thief);
  const answer = (as: { token: string }, id: string) =>
    server.api.call(as, "POST", `/api/keykeeper/recovered/${id}/not-me`);

  // Her laptop signs in, and its answer tells of the recovery, to be answered.
  const laptopDevice = newDevice();
  const signedIn = await server.passwordGrant(laptopDevice, { email: jo.email, password });
  expect(signedIn.status, JSON.stringify(signedIn.body)).toBe(200);
  const recovered = signedIn.body.KeykeeperRecovered;
  expect(recovered).toMatchObject({ DeviceIdentifier: thief.id, MayAnswer: true });
  const laptop = { token: signedIn.body.access_token as string };
  const finished = (await server.waiting(laptop)).recent.find((item: { id: string }) => item.id === recovered.Id);
  expect(finished).toMatchObject({ what: "finished", mayAnswer: true });

  // Before answering it, she sets another master password, which ends every
  // session, and signs in again.
  const next = masterKeys(jo.email, "jo's own new one");
  const changed = await server.api.call(laptop, "POST", "/api/accounts/password", {
    masterPasswordHash: password,
    newMasterPasswordHash: next.passwordHash,
    key: encrypt(next.stretched, jo.userKey),
  });
  expect(changed.status, JSON.stringify(changed.body)).toBe(200);
  const again = await server.passwordGrant(laptopDevice, { email: jo.email, password: next.passwordHash });
  expect(again.status, JSON.stringify(again.body)).toBe(200);
  expect(again.body.KeykeeperRecovered, "still told of, but not to be answered").toMatchObject({
    Id: recovered.Id,
    MayAnswer: false,
  });
  const back = { token: again.body.access_token as string };
  const ended = (await server.waiting(back)).recent.find((item: { id: string }) => item.id === recovered.Id);
  expect(ended).toMatchObject({ what: "finished", mayAnswer: false });

  const refused = await answer(back, recovered.Id);
  expect([refused.status, said(refused)]).toEqual([
    400,
    "Every device was signed out after this recovery, that one too, so This wasn't me has nothing left to do here. If a device you don't know is signed in now, sign it out in Sign-in history.",
  ]);
  expect((await profile(back)).keykeeperMustChangePassword, "no new master password asked for").toBe(false);
  expect(await live(back)).toBe(true);
});

test("a signed-in device's \"This wasn't me\" for the recovery its sign-in told of does what the email's link does, from no other device or account", async () => {
  const ida = await server.person("history-ida");
  const thief = newDevice();
  const { done, password, code } = await recoveredOn(ida, thief);
  const thiefs = { token: done.body.access_token as string };

  // Her laptop signs in, and its answer tells of the recovery.
  const signedIn = await server.passwordGrant(newDevice(), { email: ida.email, password });
  expect(signedIn.status, JSON.stringify(signedIn.body)).toBe(200);
  const recovered = signedIn.body.KeykeeperRecovered;
  expect(recovered).toMatchObject({ Kind: "code", Device: "Web vault in Firefox", DeviceIdentifier: thief.id });
  const laptop = { token: signedIn.body.access_token as string };
  // And something else of hers is waiting, from another device.
  await startRecovery({ ...ida, code }, newDevice());
  expect((await server.waiting(laptop)).data).toHaveLength(1);

  const answer = (as: { token: string } | null, id: string) =>
    server.api.call(as, "POST", `/api/keykeeper/recovered/${id}/not-me`);
  const NOT_ANSWERABLE = "That recovery isn't one this can answer.";
  expect((await answer(null, recovered.Id)).status, "nobody without a session").toBe(401);
  for (const [who, as, id] of [
    ["the device that recovered", thiefs, recovered.Id],
    ["another account", await server.person("history-hana"), recovered.Id],
    ["an id that isn't one", laptop, randomUUID()],
  ] as const) {
    const refused = await answer(as, id);
    expect([refused.status, said(refused)], who).toEqual([404, NOT_ANSWERABLE]);
  }
  expect(await live(thiefs), "nothing changed").toBe(true);
  expect((await profile(laptop)).keykeeperMustChangePassword).toBe(false);

  const out = await answer(laptop, recovered.Id);
  expect(out.status, JSON.stringify(out.body)).toBe(200);
  expect(out.body).toEqual({
    signedOut: "Web vault in Firefox",
    mustChangePassword: true,
    newPasswordSet: true,
    object: "keykeeperNotMe",
  });
  expect(await live(thiefs)).toBe(false);
  expect((await refresh(done.body.refresh_token)).status).toBe(400);
  expect(await live(laptop), "the device that answered stays").toBe(true);
  expect((await profile(laptop)).keykeeperMustChangePassword).toBe(true);
  const waiting = await server.waiting(laptop);
  expect(waiting.data).toEqual([]);
  expect(waiting.recent).toEqual(
    expect.arrayContaining([
      expect.objectContaining({ what: "canceled", canceledBy: { by: "not-me", device: null } }),
    ]),
  );
  const told = await waitForMessage(ida.email, /^A device was signed out of your PassBundle account/);
  expect(told.text).toContain("Web vault in Firefox was signed out of your PassBundle account");

  // Again: it does the same again.
  const again = await answer(laptop, recovered.Id);
  expect([again.status, again.body]).toEqual([200, out.body]);

  // Not 90 days after it finished.
  const aged = await server.sql(
    `UPDATE keykeeper_recovery_requests SET finished_at = strftime('%Y-%m-%d %H:%M:%f', finished_at, '-90 days')
     WHERE uuid = ?`,
    recovered.Id,
  );
  expect(aged).toBe(1);
  const old = await answer(laptop, recovered.Id);
  expect([old.status, said(old)]).toEqual([404, NOT_ANSWERABLE]);
});

test("once her sessions end after the recovery, a signed-in device's \"This wasn't me\" for it is refused with what happened, and asks for no new master password again", async () => {
  const jo = await server.person("history-jo");
  const thief = newDevice();
  const { password } = await recoveredOn(jo, thief);
  const answer = (as: { token: string }, id: string) =>
    server.api.call(as, "POST", `/api/keykeeper/recovered/${id}/not-me`);

  // Her laptop signs in, answers the recovery its sign-in told of, and is
  // asked for a new master password.
  const laptopDevice = newDevice();
  const signedIn = await server.passwordGrant(laptopDevice, { email: jo.email, password });
  expect(signedIn.status, JSON.stringify(signedIn.body)).toBe(200);
  const recovered = signedIn.body.KeykeeperRecovered;
  expect(recovered).toMatchObject({ DeviceIdentifier: thief.id, MayAnswer: true });
  const laptop = { token: signedIn.body.access_token as string };
  const finished = (await server.waiting(laptop)).recent.find((item: { id: string }) => item.id === recovered.Id);
  expect(finished).toMatchObject({ what: "finished", mayAnswer: true });
  expect((await answer(laptop, recovered.Id)).status).toBe(200);
  expect((await profile(laptop)).keykeeperMustChangePassword).toBe(true);

  // She sets one, which ends every session, and signs in again.
  const next = masterKeys(jo.email, "jo's own new one");
  const changed = await server.api.call(laptop, "POST", "/api/accounts/password", {
    masterPasswordHash: password,
    newMasterPasswordHash: next.passwordHash,
    key: encrypt(next.stretched, jo.userKey),
  });
  expect(changed.status, JSON.stringify(changed.body)).toBe(200);
  const again = await server.passwordGrant(laptopDevice, { email: jo.email, password: next.passwordHash });
  expect(again.status, JSON.stringify(again.body)).toBe(200);
  expect(again.body.KeykeeperRecovered, "still told of, but not to be answered").toMatchObject({
    Id: recovered.Id,
    MayAnswer: false,
  });
  const back = { token: again.body.access_token as string };
  expect((await profile(back)).keykeeperMustChangePassword).toBe(false);
  const ended = (await server.waiting(back)).recent.find((item: { id: string }) => item.id === recovered.Id);
  expect(ended).toMatchObject({ what: "finished", mayAnswer: false });

  const refused = await answer(back, recovered.Id);
  expect([refused.status, said(refused)]).toEqual([
    400,
    "Every device was signed out after this recovery, that one too, so This wasn't me has nothing left to do here. If a device you don't know is signed in now, sign it out in Sign-in history.",
  ]);
  expect((await profile(back)).keykeeperMustChangePassword, "no new master password asked for again").toBe(false);
  expect(await live(back)).toBe(true);
});

test("the cancel email can't sign out a device that has shown the master password since the request started", async () => {
  const gus = await server.person("history-gus");
  const canceled = async (as: Session) => {
    const { keykeeperRecoveryId: id } = await startRecovery(gus, newDevice());
    return async () => {
      const answer = await server.api.call(as, "POST", `/api/keykeeper/recovery/requests/${id}/cancel`);
      expect(answer.status, JSON.stringify(answer.body)).toBe(200);
      return linkToken(await waitForMessage(gus.email, /was canceled/), "recovery-sign-out");
    };
  };
  const byEmail = (token: string) =>
    server.api.call(null, "POST", "/api/keykeeper/recovery/sign-out-by-email", { token });

  // It cancels, then signs in with the master password, after the request
  // started. Signing in again ends the session it canceled from.
  const laptop = await signIn(gus);
  const token = await (await canceled(laptop))();
  const proved = await signIn(gus, laptop.device);
  const refused = await byEmail(token);
  expect([refused.status, said(refused)]).toEqual([
    400,
    "That device has shown your master password or your second step since this started, so it can't be signed out from an email. If it isn't yours, change your master password.",
  ]);
  expect(await live(proved)).toBe(true);

  // Another device that hasn't is signed out.
  const other = await signIn(gus);
  const otherToken = await (await canceled(other))();
  const out = await byEmail(otherToken);
  expect(out.status, JSON.stringify(out.body)).toBe(200);
  expect(await live(other)).toBe(false);
  expect(await live(proved)).toBe(true);
  expect((await byEmail(otherToken)).status).toBe(404);
});

test("nor one that has since signed in with the master password and a second step", async () => {
  const kim = await server.person("history-kim");
  await server.api.giveAuthenticator(kim);
  const { nextTotp } = await import("./support");
  const totp = async () => ({ twoFactorProvider: "0", twoFactorToken: await nextTotp(kim.email) });
  const laptop = newDevice();
  const before = await server.passwordGrant(laptop, kim, await totp());
  expect(before.status, JSON.stringify(before.body)).toBe(200);

  // Someone says they lost her second step, she cancels it on her laptop,
  // having signed in there again since.
  const thief = newDevice();
  const asked = stage(await server.passwordGrant(thief, kim, { keykeeperLostSecondStep: "start" }), "email");
  const ids = { keykeeperRecoveryId: asked.id, keykeeperRecoveryToken: asked.token };
  const keykeeperRecoveryEmailCode = await emailedCode(kim.email, /^Your code to recover your second step/);
  stage(await server.passwordGrant(thief, kim, { ...ids, keykeeperRecoveryEmailCode }), "waiting");
  const again = await server.passwordGrant(laptop, kim, await totp());
  expect(again.status, JSON.stringify(again.body)).toBe(200);
  const session = { token: again.body.access_token as string };
  expect((await server.api.call(session, "POST", `/api/keykeeper/recovery/requests/${asked.id}/cancel`)).status).toBe(200);

  const token = linkToken(await waitForMessage(kim.email, /was canceled/), "recovery-sign-out");
  const refused = await server.api.call(null, "POST", "/api/keykeeper/recovery/sign-out-by-email", { token });
  expect(refused.status, JSON.stringify(refused.body)).toBe(400);
  expect(said(refused)).toContain("That device has shown your master password or your second step since this started");
  expect(await live(session)).toBe(true);
});

test("a sign-in keeps which second step it passed, for the cancel email's check, and nothing that was never checked", async () => {
  const hal = await server.person("history-hal");
  await server.api.giveAuthenticator(hal);
  const { nextTotp } = await import("./support");
  const device = newDevice();
  const second = async () => ({ twoFactorProvider: "0", twoFactorToken: await nextTotp(hal.email) });
  const answer = await server.passwordGrant(device, hal, await second());
  expect(answer.status, JSON.stringify(answer.body)).toBe(200);
  expect(
    await server.read(
      "SELECT second_step FROM keykeeper_sign_in_history WHERE device_uuid = ? ORDER BY created_at DESC",
      device.id,
    ),
  ).toBe("authenticator");
  // What a sign-in sends for an account without two-step login was never
  // checked, so nothing of it is kept.
  const ivy = await server.person("history-ivy");
  const plain = newDevice();
  expect((await server.passwordGrant(plain, ivy, { twoFactorProvider: "0", twoFactorToken: "123456" })).status).toBe(200);
  expect(
    await server.read("SELECT second_step FROM keykeeper_sign_in_history WHERE device_uuid = ?", plain.id),
  ).toBeNull();
});

test("a sign-in with a device identifier the history couldn't name is refused, and makes no device", async () => {
  const lea = await server.person("history-lea");
  for (const id of ["stealth_1", "device.1", "a:b", "x".repeat(41)]) {
    const answer = await server.passwordGrant({ id, type: "10" }, lea);
    expect([answer.status, said(answer)], id).toEqual([400, "device_identifier isn't one"]);
    expect(await server.read("SELECT count(*) FROM devices WHERE uuid = ?", id)).toBe(0);
  }
});

/** How many new-sign-in emails went to `to`. */
/** How many "A device was signed out" emails went to `to`. */
async function signedOutEmails(to: string): Promise<number> {
  const response = await fetch(`http://127.0.0.1:${mailHttpPort}/messages?to=${encodeURIComponent(to)}`);
  const messages = (await response.json()) as { subject: string }[];
  return messages.filter((m) => /^A device was signed out of your PassBundle account/.test(m.subject)).length;
}

async function newSignIns(to: string): Promise<number> {
  const response = await fetch(`http://127.0.0.1:${mailHttpPort}/messages?to=${encodeURIComponent(to)}`);
  return ((await response.json()) as { subject: string }[]).filter((m) => NEW_SIGN_IN.test(m.subject)).length;
}

/** The devices signed in now, as Settings lists them above the history. */
async function signedInNow(as: { token: string }) {
  const list = await server.api.call(as, "GET", "/api/keykeeper/sign-ins");
  expect(list.status, JSON.stringify(list.body)).toBe(200);
  return (list.body.signedIn as Record<string, any>[]).map((device) => device.deviceIdentifier as string);
}

test("every device signed in now is listed, however long ago it signed in, and none once a new master password ends them", async () => {
  const mia = await server.person("history-mia");
  const phone = await signIn(mia, newDevice("0"));
  const laptop = await signIn(mia);
  // The phone signed in long ago: its row is gone from the history.
  expect(await server.sql("DELETE FROM keykeeper_sign_in_history WHERE device_uuid = ?", phone.device.id)).toBe(1);
  expect(await signedInNow(laptop)).toEqual(expect.arrayContaining([phone.device.id, laptop.device.id]));
  expect((await history(laptop)).map((row) => row.deviceIdentifier)).not.toContain(phone.device.id);

  const next = masterKeys(mia.email, "a new one for mia");
  const changed = await server.api.call(laptop, "POST", "/api/accounts/password", {
    masterPasswordHash: mia.password,
    newMasterPasswordHash: next.passwordHash,
    key: encrypt(next.stretched, mia.userKey),
  });
  expect(changed.status, JSON.stringify(changed.body)).toBe(200);
  // Signing back in after every session ended is a new sign-in, emailed;
  // signing in again on a device that's signed in isn't.
  const before = await newSignIns(mia.email);
  const back = await signIn({ email: mia.email, password: next.passwordHash }, laptop.device);
  await expect.poll(() => newSignIns(mia.email)).toBe(before + 1);
  expect((await waitForMessage(mia.email, NEW_SIGN_IN)).text).toContain(
    "If you just changed your master password and are signing back in on your own devices, you can ignore this email.",
  );
  expect(await signedInNow(back)).toEqual([laptop.device.id]);
  await signIn({ email: mia.email, password: next.passwordHash }, laptop.device);
  expect(await newSignIns(mia.email)).toBe(before + 1);
});

test("a new master password ends the \"This wasn't me\" links from before", async () => {
  const ned = await server.person("history-ned");
  const laptop = await signIn(ned);
  const token = linkToken(await waitForMessage(ned.email, NEW_SIGN_IN), "not-me");
  const next = masterKeys(ned.email, "a new one for ned");
  const changed = await server.api.call(laptop, "POST", "/api/accounts/password", {
    masterPasswordHash: ned.password,
    newMasterPasswordHash: next.passwordHash,
    key: encrypt(next.stretched, ned.userKey),
  });
  expect(changed.status, JSON.stringify(changed.body)).toBe(200);
  const back = await signIn({ email: ned.email, password: next.passwordHash }, laptop.device);
  for (const answer of [await about(token), await notMe(token)]) {
    expect([answer.status, said(answer)]).toEqual([404, LINK_DOESNT_WORK]);
  }
  expect(await live(back)).toBe(true);
  expect((await profile(back)).keykeeperMustChangePassword).toBeFalsy();
});

test("while the account is set to Strict, the cancel email signs no device out", async () => {
  const oli = await server.person("history-oli");
  const laptop = await signIn(oli);
  const { keykeeperRecoveryId: id } = await startRecovery(oli, newDevice());
  expect((await server.api.call(laptop, "POST", `/api/keykeeper/recovery/requests/${id}/cancel`)).status).toBe(200);
  const token = linkToken(await waitForMessage(oli.email, /was canceled/), "recovery-sign-out");
  const strict = await server.api.call(laptop, "PUT", "/api/keykeeper/recovery/strict", { masterPasswordHash: oli.password });
  expect(strict.status, JSON.stringify(strict.body)).toBe(200);
  const refused = await server.api.call(null, "POST", "/api/keykeeper/recovery/sign-out-by-email", { token });
  expect([refused.status, said(refused)]).toEqual([
    400,
    "Your account is set to Strict, so a device can't be signed out from an email. Sign it out from Settings, Sign-in history, on a device you're signed in to.",
  ]);
  expect(await live(laptop)).toBe(true);
});

/** Opens the notifications hub with `token`: the open socket, or the status it was refused with. */
async function hub(token: string): Promise<import("node:stream").Duplex | number> {
  return new Promise((resolve, reject) => {
    const request = https.request({
      host: "127.0.0.1",
      port: signInHistoryServerPort,
      path: `/notifications/hub?access_token=${token}`,
      rejectUnauthorized: false,
      headers: {
        Connection: "Upgrade",
        Upgrade: "websocket",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": randomBytes(16).toString("base64"),
      },
    });
    request.on("upgrade", (_response, upgraded) => resolve(upgraded));
    request.on("response", (response) => resolve(response.statusCode ?? 0));
    request.on("error", reject);
    request.end();
  });
}

test("a device signed out hears it, then its notifications close, and its token opens none again", async () => {
  const pia = await server.person("history-pia");
  const phone = await signIn(pia, newDevice("0"));
  const laptop = await signIn(pia);
  const socket = await hub(phone.token);
  expect(typeof socket, "a session that goes on").not.toBe("number");
  const open = socket as import("node:stream").Duplex;
  let closed = false;
  open.on("error", () => {});
  // Read what comes, so the socket hears the server close it.
  open.on("data", () => {});
  open.on("close", () => (closed = true));
  open.on("end", () => (closed = true));
  expect((await signOut(laptop, phone.device.id)).status).toBe(200);
  await expect.poll(() => closed, { timeout: 10_000 }).toBe(true);
  expect(await hub(phone.token)).toBe(401);
  const still = await hub(laptop.token);
  expect(typeof still).not.toBe("number");
  (still as import("node:stream").Duplex).destroy();
});

test("an API key's sign-in on a device keeps that device's own sign-in, a new sign-in keeps the one before, and each token works only while its session does", async () => {
  const rae = await server.person("history-rae");
  const laptop = await signIn(rae);
  const key = (await server.api.call(laptop, "POST", "/api/accounts/api-key", { masterPasswordHash: rae.password })).body
    .apiKey as string;
  const byKey = await server.grant(laptop.device, {
    grant_type: "client_credentials",
    scope: "api",
    client_id: `user.${rae.userId}`,
    client_secret: key,
  });
  expect(byKey.status, JSON.stringify(byKey.body)).toBe(200);
  const script = { token: byKey.body.access_token as string };
  expect(await live(laptop), "the sign-in's session is as it was").toBe(true);
  expect(await live(script)).toBe(true);
  expect((await refresh(laptop.refresh)).status).toBe(200);

  // Signing in there again is a session of its own, beside the one before
  // (a second tab of the web vault is the same device), which goes on, its
  // refresh token included, as does the API key's.
  const again = await signIn(rae, laptop.device);
  expect(await live(again)).toBe(true);
  expect(await live(laptop)).toBe(true);
  expect((await refresh(laptop.refresh)).status).toBe(200);
  expect(await live(script)).toBe(true);

  // Signed out, all of them end; signing in again there brings none back.
  const phone = await signIn(rae, newDevice("0"));
  expect((await signOut(phone, laptop.device.id)).status).toBe(200);
  const back = await signIn(rae, laptop.device);
  expect(await live(back)).toBe(true);
  expect(await live(again)).toBe(false);
  expect(await live(laptop)).toBe(false);
  expect((await refresh(laptop.refresh)).status).toBe(400);
  expect(await live(script)).toBe(false);
});

test("a new master password closes the other devices' notifications, and their tokens open none again", async () => {
  const quinn = await server.person("history-quinn");
  const phone = await signIn(quinn, newDevice("0"));
  const laptop = await signIn(quinn);
  const socket = await hub(phone.token);
  expect(typeof socket, "a session that goes on").not.toBe("number");
  const open = socket as import("node:stream").Duplex;
  let closed = false;
  open.on("error", () => {});
  open.on("data", () => {});
  open.on("close", () => (closed = true));
  open.on("end", () => (closed = true));
  const next = masterKeys(quinn.email, "a new one for quinn");
  const changed = await server.api.call(laptop, "POST", "/api/accounts/password", {
    masterPasswordHash: quinn.password,
    newMasterPasswordHash: next.passwordHash,
    key: encrypt(next.stretched, quinn.userKey),
  });
  expect(changed.status, JSON.stringify(changed.body)).toBe(200);
  await expect.poll(() => closed, { timeout: 10_000 }).toBe(true);
  expect(await hub(phone.token)).toBe(401);
  expect(await live(phone)).toBe(false);
});

test("a second sign-in on a device, as a second tab of the web vault, keeps the first one's session, and each tab refreshes its own", async () => {
  const tess = await server.person("history-tess");
  const first = await signIn(tess);
  const second = await signIn(tess, first.device);
  for (const [tab, session] of [
    ["first", first],
    ["second", second],
  ] as const) {
    expect(await live(session), `the ${tab} tab`).toBe(true);
    const again = await refresh(session.refresh);
    expect(again.status, JSON.stringify(again.body)).toBe(200);
    expect(await live({ token: again.body.access_token }), `the ${tab} tab, refreshed`).toBe(true);
    expect((await refresh(again.body.refresh_token)).status, `the ${tab} tab refreshes again`).toBe(200);
  }
  expect(await live(first), "the second tab's refresh left the first's").toBe(true);
  expect(await live(second)).toBe(true);
  expect((await signedInNow(first)).filter((id) => id === first.device.id), "listed once").toHaveLength(1);
});

test("\"This wasn't me\" for one tab's sign-in, and \"Deauthorize sessions\", end every tab's session, and neither refreshes after", async () => {
  // "This wasn't me" for the first tab's sign-in, the one emailed: the
  // device is in doubt, so the second tab's session ends too.
  const uma = await server.person("history-uma");
  const before = await newSignIns(uma.email);
  const first = await signIn(uma);
  await expect.poll(() => newSignIns(uma.email)).toBe(before + 1);
  const token = linkToken(await waitForMessage(uma.email, NEW_SIGN_IN), "not-me");
  const second = await signIn(uma, first.device);
  expect(await live(first)).toBe(true);
  const done = await notMe(token);
  expect(done.status, JSON.stringify(done.body)).toBe(200);
  for (const [tab, session] of [
    ["first", first],
    ["second", second],
  ] as const) {
    expect(await live(session), `the ${tab} tab`).toBe(false);
    expect((await refresh(session.refresh)).status, `the ${tab} tab's refresh`).toBe(400);
  }
  expect(await live(uma), "another device goes on").toBe(true);

  // "Deauthorize sessions" from the second tab ends both.
  const vic = await server.person("history-vic");
  const tabs = [await signIn(vic)];
  tabs.push(await signIn(vic, tabs[0].device));
  const ended = await server.api.call(tabs[1], "POST", "/api/accounts/security-stamp", {
    masterPasswordHash: vic.password,
  });
  expect(ended.status, JSON.stringify(ended.body)).toBe(200);
  for (const [i, session] of tabs.entries()) {
    expect(await live(session), `tab ${i + 1}`).toBe(false);
    expect((await refresh(session.refresh)).status, `tab ${i + 1}'s refresh`).toBe(400);
  }
});

test("a device keeps at most 10 sign-in sessions: an 11th ends the one that started first", async () => {
  const wes = await server.person("history-wes");
  const device = newDevice();
  const sessions: (Session & { refresh: string })[] = [];
  for (let i = 0; i < 11; i++) {
    sessions.push(await signIn(wes, device));
  }
  expect(await live(sessions[0]), "the first").toBe(false);
  expect((await refresh(sessions[0].refresh)).status).toBe(400);
  for (const [i, session] of sessions.slice(1).entries()) {
    expect(await live(session), `sign-in ${i + 2}`).toBe(true);
    expect((await refresh(session.refresh)).status, `sign-in ${i + 2}'s refresh`).toBe(200);
  }
  const kept = await server.read("SELECT count(*) FROM keykeeper_device_sessions WHERE device_uuid = ?", device.id);
  expect(kept).toBe(10);
});
