// A new master password from a device that still unlocks (DESIGN.md, "A
// device that still unlocks"), through the server's own endpoints with real
// keys: the app holds the user key, so it signs the new values with the key
// made from it, gives the code by email and the second step as a sign-in asks
// it, and the new password takes effect after the recovery code's wait. Until
// then the old one works, the person's other devices stay signed in and are
// told, and any of them, or the email's link, cancels it. A session without
// the user key can't; nor can one started by an API key; Strict refuses it at
// each point; and signing the device out throws it away.
//
// The wait is made short in the test server's database, as the recovery
// code's tests do. No limit on tries is tested here, as no login limit is.
import { randomBytes } from "node:crypto";

import { expect, test } from "@playwright/test";

import { unlockedResetServerPort } from "../../paths.mjs";
import { waitForMessage } from "../mail/mailbox";
import { recoveryVectors, signWithoutCurrent } from "../support/recovery-code";
import {
  type Device,
  emailedCode,
  linkToken,
  newDevice,
  type Person,
  RecoveryServer,
  said,
} from "../support/recovery-server";
import { decrypt, encrypt, masterKeys } from "../support/vault-crypto";

import { nextTotp, type Result } from "./support";

// Each password check is slow in the server's debug build.
test.describe.configure({ timeout: 180_000 });

const ANDROID = "0";
const CODE = /^Your code to set a new master password/;
const STRICT = "This account is set to Strict, so this way back is off.";
const TOOK_TOO_LONG = "That took too long, so nothing was saved. Start again.";
const ROUTE = "/api/keykeeper/password/without-current";

const server = new RecoveryServer(unlockedResetServerPort);
test.beforeAll(() => server.start());
test.afterAll(() => server.end());

type Phone = { token: string; refresh: string; device: Device };

/** An app signed in on a phone, which still unlocks with a PIN. */
async function phoneOf(who: Person, extra: Record<string, string> = {}): Promise<Phone> {
  const device = newDevice(ANDROID);
  const answer = await server.passwordGrant(device, who, extra);
  expect(answer.status, JSON.stringify(answer.body)).toBe(200);
  return { token: answer.body.access_token, refresh: answer.body.refresh_token, device };
}

const ask = (phone: { token: string } | null, data: Record<string, unknown> = {}) =>
  server.api.call(phone, "POST", `${ROUTE}/challenge`, data);

const NEW_PASSWORD = "a new sentence only I would write";

/** What the app sends: the new password's values, signed with the user key it holds. */
function reset(who: Person, challenge: string, extra: Record<string, unknown> = {}, userKey = who.userKey) {
  const next = masterKeys(who.email, NEW_PASSWORD);
  const values = { masterPasswordHash: next.passwordHash, key: encrypt(next.stretched, who.userKey), kdf: "0:600000::" };
  return {
    masterPasswordHash: values.masterPasswordHash,
    key: values.key,
    kdf: { kdfType: 0, iterations: 600_000 },
    challenge,
    signature: signWithoutCurrent(userKey, who.userId, challenge, values),
    ...extra,
  };
}

const send = (phone: { token: string } | null, data: Record<string, unknown>) =>
  server.api.call(phone, "POST", ROUTE, data);

/** From the challenge to the start of the wait, with the code by email. */
async function start(who: Person, phone: Phone, extra: Record<string, unknown> = {}): Promise<Result["body"]> {
  const asked = await ask(phone);
  expect(asked.status, JSON.stringify(asked.body)).toBe(200);
  const emailCode = await emailedCode(who.email, CODE);
  const answer = await send(phone, reset(who, asked.body.challenge, { emailCode, ...extra }));
  expect(answer.status, JSON.stringify(answer.body)).toBe(200);
  expect(answer.body).toMatchObject({ kind: "pin-reset", stage: "waiting" });
  return answer.body;
}

const newPassword = (who: Person) => ({ email: who.email, password: masterKeys(who.email, NEW_PASSWORD).passwordHash });
const signsIn = async (who: { email: string; password: string }, extra: Record<string, string> = {}) =>
  (await server.passwordGrant(newDevice(), who, extra)).status === 200;
const live = async (as: { token: string }) =>
  (await server.api.call(as, "GET", "/api/accounts/profile")).status === 200;
const stateOf = (id: string) => server.read("SELECT state FROM keykeeper_recovery_requests WHERE uuid = ?", id);
const valuesKept = (id: string) =>
  server.read("SELECT new_password IS NOT NULL FROM keykeeper_recovery_requests WHERE uuid = ?", id);

test("these tests sign a new master password as the vectors do", () => {
  const v = recoveryVectors();
  const cases = v.challenges.filter((c: any) => c.purpose === "without-current");
  expect(cases.length).toBeGreaterThan(0);
  for (const c of cases) {
    const { userKey } = v.signingKeys.find((k: any) => k.name === c.signingKey);
    // ECDSA's own nonce is random here, so the signatures differ; that the
    // server takes ours is what the next test shows. What's signed is pinned.
    expect(signWithoutCurrent(Buffer.from(userKey, "hex"), c.userId, c.challenge, c.values)).toHaveLength(128);
    expect(c.values.requestId + c.values.recoveryCodeProofHash + c.values.recoveryCodeWrap).toBe("");
  }
});

test("a phone that still unlocks sets a new master password, which takes effect after the wait", async () => {
  const ana = await server.person("reset-ana");
  const phone = await phoneOf(ana);
  const asked = await ask(phone);
  expect(asked.body, JSON.stringify(asked.body)).toMatchObject({
    TwoFactorProviders: [],
    emailSent: true,
    waitHours: 72,
    object: "keykeeperResetChallenge",
  });
  expect(asked.body.emailTo).toContain("@");
  // A fresh challenge doesn't send another code; asking for one does.
  expect((await ask(phone)).body.emailSent).toBe(false);
  const emailCode = await emailedCode(ana.email, CODE);
  const { challenge } = (await ask(phone)).body;

  // Nothing starts without the code, with a wrong one, or with a signature
  // by a user key that isn't hers, as a stolen session's would be.
  for (const [what, data, why] of [
    ["no code", reset(ana, challenge), "Enter the code we sent to your email."],
    ["a wrong code", reset(ana, challenge, { emailCode: "00000000" }), "That code didn't work. Check the email and try again."],
    ["another key", reset(ana, challenge, { emailCode }, randomBytes(64)), "This device couldn't show that it holds your account's key, so nothing was saved. Lock PassBundle, unlock it, and try again."],
    ["the replaced challenge", reset(ana, asked.body.challenge, { emailCode }), TOOK_TOO_LONG],
  ] as const) {
    const refused = await send(phone, data);
    expect([refused.status, said(refused)], what).toEqual([400, why]);
  }
  expect((await send(null, reset(ana, challenge, { emailCode }))).status).toBe(401);
  expect((await server.waiting(ana)).data).toEqual([]);

  const began = await send(phone, reset(ana, challenge, { emailCode }));
  expect(began.status, JSON.stringify(began.body)).toBe(200);
  expect(RecoveryServer.hours(began.body)).toBe(72);
  const { id } = began.body;

  // Her email and her other devices hear of it; until it ends the old
  // password works, and nobody is signed out.
  const told = await waitForMessage(ana.email, /^Your master password will be changed on /);
  expect(told.text).toContain("Until then your old one still works.");
  linkToken(told, "recovery-cancel");
  expect((await server.waiting(ana)).data).toEqual([
    expect.objectContaining({ id, kind: "pin-reset", device: "An app on Android", thisDevice: false, endsTwoStep: false }),
  ]);
  expect((await server.waiting(phone)).data[0].thisDevice).toBe(true);
  expect(await signsIn(ana)).toBe(true);
  expect(await signsIn(newPassword(ana))).toBe(false);
  const again = await ask(phone);
  expect(said(again)).toBe("A new master password is already waiting to take effect. Cancel it first if you want to set another.");

  await server.age(id, 73);
  await expect.poll(() => stateOf(id), { timeout: 20_000 }).toBe("done");
  const changed = await waitForMessage(ana.email, /^Your master password was changed/);
  expect(changed.text).toContain("Your master password was changed on An app on Android without the old one.");
  expect(await valuesKept(id)).toBe(0);
  for (const session of [ana, phone]) {
    expect(await live(session), "every session ended").toBe(false);
  }
  expect(await signsIn(ana)).toBe(false);
  // The new password opens the same user key, and the sheet still works.
  const back = await server.passwordGrant(newDevice(), newPassword(ana));
  expect(back.status, JSON.stringify(back.body)).toBe(200);
  const opened = decrypt(masterKeys(ana.email, NEW_PASSWORD).stretched, back.body.Key);
  expect(opened.equals(ana.userKey)).toBe(true);
  expect(back.body.KeykeeperRecovered).toMatchObject({ Kind: "pin-reset", Device: "An app on Android" });
  expect((await server.codeGrant(newDevice(), ana.email, ana.code.proof)).body.KeykeeperRecovery?.stage).toBe("email");

  // "This wasn't me" from that email.
  const token = linkToken(changed, "not-me");
  const out = await server.api.call(null, "POST", "/api/keykeeper/not-me", { token });
  // That device set the master password, which nobody asks her for (review RW2-1).
  expect(out.body, JSON.stringify(out.body)).toMatchObject({
    signedOut: "An app on Android",
    newPasswordSet: true,
    mustChangePassword: false,
  });
});

test("another device cancels it, and so does the email's link, and nothing is saved", async () => {
  const ben = await server.person("reset-ben");
  const phone = await phoneOf(ben);
  const first = await start(ben, phone);
  const canceled = await server.api.call(ben, "POST", `/api/keykeeper/recovery/requests/${first.id}/cancel`);
  expect(canceled.body, JSON.stringify(canceled.body)).toMatchObject({ canceled: true, afterRelease: false, kind: "pin-reset" });
  expect((await waitForMessage(ben.email, /^Your new master password was canceled/)).text).toContain(
    "Someone has An app on Android unlocked. Sign it out.",
  );
  expect(await valuesKept(first.id)).toBe(0);

  const second = await start(ben, phone);
  const link = linkToken(await waitForMessage(ben.email, /^Your master password will be changed on /), "recovery-cancel");
  const byEmail = await server.api.call(null, "POST", "/api/keykeeper/recovery/cancel-by-email", { token: link });
  expect(byEmail.status, JSON.stringify(byEmail.body)).toBe(200);
  for (const { id } of [first, second]) {
    await server.age(id, 73);
    expect(await stateOf(id)).toBe("canceled");
  }
  expect(await signsIn(ben)).toBe(true);
  expect(await live(phone)).toBe(true);
});

test("signing that device out throws it away, and so does its session ending before the wait does", async () => {
  const cleo = await server.person("reset-cleo");
  const phone = await phoneOf(cleo);
  const { id } = await start(cleo, phone);
  const out = await server.api.call(cleo, "POST", `/api/keykeeper/sign-ins/${phone.device.id}/sign-out`);
  expect(out.status, JSON.stringify(out.body)).toBe(200);
  expect(await stateOf(id)).toBe("canceled");
  expect(await valuesKept(id)).toBe(0);
  expect((await waitForMessage(cleo.email, /^Your new master password was canceled/)).text).toContain(
    "because the device that started it was signed out",
  );

  // Unused for longer than a phone's session lasts: canceled at its end.
  const other = await phoneOf(cleo);
  const late = await start(cleo, other);
  await server.sql(
    "UPDATE devices SET updated_at = strftime('%Y-%m-%d %H:%M:%f', updated_at, '-91 days') WHERE uuid = ?",
    other.device.id,
  );
  await server.age(late.id, 73);
  await expect.poll(() => stateOf(late.id), { timeout: 20_000 }).toBe("canceled");
  expect(await signsIn(cleo)).toBe(true);
});

test("the second step is asked as a sign-in asks it, never a remembered device, and two-step login stays on", async () => {
  const dev = await server.person("reset-dev");
  await server.api.giveAuthenticator(dev);
  const phone = await phoneOf(dev, {
    twoFactorProvider: "0",
    twoFactorToken: await nextTotp(dev.email),
    twoFactorRemember: "1",
  });
  const asked = await ask(phone);
  expect(asked.body.TwoFactorProviders, JSON.stringify(asked.body)).toEqual(["0"]);
  const emailCode = await emailedCode(dev.email, CODE);
  const { challenge } = asked.body;
  for (const second of [{}, { twoFactorProvider: 5, twoFactorToken: "remembered" }, { twoFactorProvider: 8, twoFactorToken: "A".repeat(32) }]) {
    const refused = await send(phone, reset(dev, challenge, { emailCode, ...second }));
    expect(refused.status).toBe(400);
    expect(refused.body.TwoFactorProviders, JSON.stringify(refused.body)).toEqual(["0"]);
  }
  expect((await server.waiting(dev)).data).toEqual([]);
  const second = { twoFactorProvider: 0, twoFactorToken: await nextTotp(dev.email) };
  const began = await send(phone, reset(dev, challenge, { emailCode, ...second }));
  expect(began.status, JSON.stringify(began.body)).toBe(200);
  expect(RecoveryServer.hours(began.body), "the code wait, with no 7-day floor").toBe(72);
  await server.age(began.body.id, 73);
  await expect.poll(() => stateOf(began.body.id), { timeout: 20_000 }).toBe("done");
  expect(await signsIn(newPassword(dev)), "the new password alone isn't enough").toBe(false);
  const step = { twoFactorProvider: "0", twoFactorToken: await nextTotp(dev.email) };
  expect(await signsIn(newPassword(dev), step)).toBe(true);
});

test("with email codes as the only second step, the reset's own code stands for it", async () => {
  const eli = await server.person("reset-eli");
  const phone = await phoneOf(eli);
  // As turning email codes on keeps it: to the account's own address.
  const method = JSON.stringify({ email: eli.email, last_token: null, token_sent: 0, attempts: 0 });
  await server.sql(
    "INSERT INTO twofactor (uuid, user_uuid, atype, enabled, data, last_used) VALUES (?, ?, 1, 1, ?, 0)",
    `reset-eli-email-codes`,
    eli.userId,
    method,
  );
  const asked = await ask(phone);
  expect(asked.body.TwoFactorProviders, JSON.stringify(asked.body)).toEqual([]);
  const emailCode = await emailedCode(eli.email, CODE);
  expect(said(await send(phone, reset(eli, asked.body.challenge)))).toBe("Enter the code we sent to your email.");
  const began = await send(phone, reset(eli, asked.body.challenge, { emailCode }));
  expect(began.status, JSON.stringify(began.body)).toBe(200);
  expect(RecoveryServer.hours(began.body)).toBe(72);

  // To another address, it's a second mailbox, so its own code is asked too.
  await server.api.call(phone, "POST", `/api/keykeeper/recovery/requests/${began.body.id}/cancel`);
  await server.sql(
    "UPDATE twofactor SET data = ? WHERE uuid = ?",
    JSON.stringify({ email: `other-${eli.email}`, last_token: null, token_sent: 0, attempts: 0 }),
    "reset-eli-email-codes",
  );
  const both = await ask(phone, { twoFactorProvider: 1 });
  expect(both.body.TwoFactorProviders, JSON.stringify(both.body)).toEqual(["1"]);
  const codes = { emailCode: await emailedCode(eli.email, CODE) };
  const missing = await send(phone, reset(eli, both.body.challenge, codes));
  expect(missing.body.TwoFactorProviders, JSON.stringify(missing.body)).toEqual(["1"]);
  const message = await waitForMessage(`other-${eli.email}`, /code/i);
  const twoFactorToken = /\b(\d{6,8})\b/.exec(message.text)![1];
  const taken = await send(phone, reset(eli, both.body.challenge, { ...codes, twoFactorProvider: 1, twoFactorToken }));
  expect(taken.status, JSON.stringify(taken.body)).toBe(200);
});

test("beside an authenticator, email codes to the account's own address aren't its second step: the reset's own code goes to that mailbox", async () => {
  const kim = await server.person("reset-kim");
  await server.api.giveAuthenticator(kim);
  // As turning email codes on keeps it: to the account's own address.
  const method = JSON.stringify({ email: kim.email, last_token: null, token_sent: 0, attempts: 0 });
  await server.sql(
    "INSERT INTO twofactor (uuid, user_uuid, atype, enabled, data, last_used) VALUES (?, ?, 1, 1, ?, 0)",
    "reset-kim-email-codes",
    kim.userId,
    method,
  );
  const phone = await phoneOf(kim, { twoFactorProvider: "0", twoFactorToken: await nextTotp(kim.email) });
  const asked = await ask(phone);
  expect(asked.body.TwoFactorProviders, JSON.stringify(asked.body)).toEqual(["0"]);
  const emailCode = await emailedCode(kim.email, CODE);
  // Picking email codes, with no code or with the reset's own, asks for the authenticator.
  for (const second of [{ twoFactorProvider: 1 }, { twoFactorProvider: 1, twoFactorToken: emailCode }]) {
    const refused = await send(phone, reset(kim, asked.body.challenge, { emailCode, ...second }));
    expect(refused.status, JSON.stringify(refused.body)).toBe(400);
    expect(refused.body.TwoFactorProviders, JSON.stringify(refused.body)).toEqual(["0"]);
  }
  expect((await server.waiting(kim)).data).toEqual([]);
  const second = { twoFactorProvider: 0, twoFactorToken: await nextTotp(kim.email) };
  const began = await send(phone, reset(kim, asked.body.challenge, { emailCode, ...second }));
  expect(began.status, JSON.stringify(began.body)).toBe(200);
  expect(began.body).toMatchObject({ kind: "pin-reset", stage: "waiting" });
});

test("only a session that proved who it is starts one, with a signing key on the account", async () => {
  const fay = await server.person("reset-fay");
  const key = (await server.api.call(fay, "POST", "/api/accounts/api-key", { masterPasswordHash: fay.password })).body
    .apiKey as string;
  const script = await server.grant(newDevice("25"), {
    grant_type: "client_credentials",
    scope: "api",
    client_id: `user.${fay.userId}`,
    client_secret: key,
  });
  const refused = await ask({ token: script.body.access_token });
  expect(refused.status).toBe(400);
  expect(said(refused)).toContain("started with another device's approval or an API key");
  expect((await ask(null)).status).toBe(401);

  const bare = await server.signUp("reset-bare");
  const token = await server.api.logIn(bare.email, bare.password);
  expect(said(await ask({ token }))).toContain("needs one unlock with its master password");
  expect(await server.read("SELECT count(*) FROM keykeeper_recovery_requests r JOIN users u ON u.uuid = r.user_uuid WHERE u.email = ?", bare.email)).toBe(0);
});

test("Strict refuses it at the challenge and when it's sent, and turning Strict on cancels one that waits", async () => {
  const gus = await server.person("reset-gus");
  const phone = await phoneOf(gus);
  const turnOn = () =>
    server.api.call(gus, "PUT", "/api/keykeeper/recovery/strict", { masterPasswordHash: gus.password });
  const { id } = await start(gus, phone);
  expect((await turnOn()).status).toBe(200);
  expect(await stateOf(id)).toBe("canceled");
  expect(await valuesKept(id)).toBe(0);
  await server.age(id, 73);
  expect(said(await ask(phone))).toBe(STRICT);
  expect(said(await send(phone, reset(gus, randomBytes(32).toString("base64"), { emailCode: "00000000" })))).toBe(STRICT);

  // With the flag set behind its back, its wait's end refuses it too.
  const hal = await server.person("reset-hal");
  const late = await start(hal, await phoneOf(hal));
  await server.sql(
    "INSERT INTO keykeeper_account_recovery (user_uuid, strict) VALUES (?, 1) ON CONFLICT (user_uuid) DO UPDATE SET strict = 1",
    hal.userId,
  );
  await server.age(late.id, 73);
  await expect.poll(() => stateOf(late.id), { timeout: 20_000 }).toBe("expired");
  expect(await valuesKept(late.id)).toBe(0);
  expect(await signsIn(hal)).toBe(true);
});

test("a new master password set the usual way cancels it, and a wait of none saves it at once", async () => {
  const ivy = await server.person("reset-ivy");
  const phone = await phoneOf(ivy);
  const { id } = await start(ivy, phone);
  const usual = masterKeys(ivy.email, "remembered after all");
  const changed = await server.api.call(ivy, "POST", "/api/accounts/password", {
    masterPasswordHash: ivy.password,
    newMasterPasswordHash: usual.passwordHash,
    key: encrypt(usual.stretched, ivy.userKey),
  });
  expect(changed.status, JSON.stringify(changed.body)).toBe(200);
  expect(await stateOf(id)).toBe("canceled");

  const jo = await server.person("reset-jo");
  const app = await phoneOf(jo);
  await server.api.call(jo, "PUT", "/api/keykeeper/recovery/waits", { masterPasswordHash: jo.password, code: 0 });
  await server.sql(
    "UPDATE keykeeper_recovery_settings SET code_lowered_from = '2026-01-01 00:00:00' WHERE user_uuid = ?",
    jo.userId,
  );
  const asked = await ask(app);
  expect(asked.body.waitHours).toBe(0);
  const emailCode = await emailedCode(jo.email, CODE);
  const done = await send(app, reset(jo, asked.body.challenge, { emailCode }));
  expect(done.body, JSON.stringify(done.body)).toMatchObject({ stage: "done" });
  expect(await signsIn(newPassword(jo))).toBe(true);
  expect(await live(app)).toBe(false);
});
