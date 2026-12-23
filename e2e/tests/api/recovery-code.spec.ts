// Getting back in with the recovery code (DESIGN.md, "The recovery code"),
// through the server's own endpoints with real keys: the code from sign-up, a
// code by email, the wait, and the vault opening on the new device with the
// user key the wrap held, which then sets a new master password and a new
// code. On the way: a stranger learns nothing and no email goes out; a second
// signed-in session and the email's link cancel it; only an authenticator
// app's code or a security key counts as the second step; "I lost my second
// step too"; a fresh recovery session carries nothing else; a recovery
// session opens no other route; the release and each fresh session carry the
// organizations' master password policy; the cancel email's page learns what
// its link is about first; and the waits, the new code, a key change, and an
// email change in Settings.
//
// No limit on tries is tested here, as no login limit is.
import { randomBytes } from "node:crypto";

import { expect, test } from "@playwright/test";

import { recoveryCodeServerPort } from "../../paths.mjs";
import { inviteParams, joinByEmail, waitForMessage } from "../mail/mailbox";
import {
  fromWords,
  newRecoveryCode,
  openWrap,
  type RecoveryCode,
  recoveryVectors,
  registerSigningKey,
  signFinish,
  signingKey,
  valuesHash,
} from "../support/recovery-code";
import { type Device, emailedCode, linkToken, newDevice, type Person, RecoveryServer, said, stage } from "../support/recovery-server";
import {
  decrypt,
  encrypt,
  masterKeys,
  openHybridPrivateForm,
  openOrganizationKey,
  type RealAccount,
  realCollection,
  realLogin,
  realOrganization,
  realPersonalLogin,
  sealedHybridPrivateForm,
  type SymmetricKey,
  wrapOrganizationKey,
} from "../support/vault-crypto";

import { type Result } from "./support";

const NOT_RIGHT = "That recovery code isn't right.";
const CANCELED = "This was canceled from one of your devices or your email.";

// Each password check is slow in the server's debug build.
test.describe.configure({ timeout: 120_000 });

const server = new RecoveryServer(recoveryCodeServerPort);
test.beforeAll(() => server.start());
test.afterAll(() => server.end());

type WithCode = Person & { code: RecoveryCode };

/** From the words to the start of the wait, with the code by email, on a new device. */
async function begin(who: WithCode, device: Device, extra: Record<string, string> = {}) {
  const asked = stage(await server.codeGrant(device, who.email, who.code.proof, extra), "email");
  expect(asked.token).toHaveLength(43);
  const ids = { keykeeperRecoveryId: asked.id as string, keykeeperRecoveryToken: asked.token as string };
  const started = stage(
    await server.codeGrant(device, who.email, who.code.proof, {
      ...ids,
      keykeeperRecoveryEmailCode: await emailedCode(who.email),
    }),
    "waiting",
  );
  return { ids, started, id: ids.keykeeperRecoveryId };
}

/** The device comes back once the wait has ended. */
const comeBack = (who: WithCode, device: Device, ids: Record<string, string>) =>
  server.codeGrant(device, who.email, who.code.proof, ids);

/** Finishes with a new master password, from the user key the device opened. */
async function finish(
  who: WithCode,
  requestId: string,
  session: string,
  challenge: string,
  userKey = who.userKey,
): Promise<{ answer: Result; password: string; code: RecoveryCode }> {
  const next = masterKeys(who.email, "a whole new sentence of mine");
  const code = newRecoveryCode(userKey);
  const values = {
    requestId,
    masterPasswordHash: next.passwordHash,
    key: encrypt(next.stretched, userKey),
    kdf: "0:600000::",
    recoveryCodeProofHash: code.proofHash,
    recoveryCodeWrap: code.wrap,
  };
  const answer = await server.api.call({ token: session }, "POST", "/api/keykeeper/recovery/finish", {
    masterPasswordHash: values.masterPasswordHash,
    key: values.key,
    kdf: { kdfType: 0, iterations: 600_000 },
    recoveryCodeProofHash: code.proofHash,
    recoveryCodeWrap: code.wrap,
    signature: signFinish(userKey, who.userId, challenge, values),
    clientId: "web",
  });
  return { answer, password: next.passwordHash, code };
}

test("these tests make codes and signatures as the vectors do", () => {
  const v = recoveryVectors();
  for (const code of v.codes) {
    const made = fromWords(code.code);
    expect(made.proof, code.name).toBe(code.proof);
    expect(made.proofHash, code.name).toBe(code.proofHash);
    expect(made.wrapKey.toString("hex"), code.name).toBe(code.wrapKey);
    expect(openWrap(code.code, code.wrap).toString("hex"), code.name).toBe(code.userKey);
  }
  for (const key of v.signingKeys) {
    expect(signingKey(Buffer.from(key.userKey, "hex"), key.userId).publicKey, key.name).toBe(key.publicKey);
  }
  const finishing = v.challenges.filter((c: any) => c.values && !c.values.helperHalfWrap);
  expect(finishing.length).toBeGreaterThan(0);
  for (const { name, values, hash } of finishing) {
    expect(valuesHash(values).toString("hex"), name).toBe(hash);
  }
});

test("the code, a code by email, and the wait open the vault on a new device, which sets a new master password and a new code", async () => {
  const ana = await server.person("ana");
  const device = newDevice();
  const { ids, started, id } = await begin(ana, device);
  expect(RecoveryServer.hours(started)).toBe(72);
  expect(started.endsTwoStep).toBe(false);

  // Her email and her other session hear of it, with how to stop it.
  const told = await waitForMessage(ana.email, /Someone is getting back into your PassBundle account/);
  expect(told.text).toContain("with your recovery code");
  expect(told.text).toContain("Web vault in Firefox");
  linkToken(told, "recovery-cancel");
  expect((await server.waiting(ana)).data).toEqual([
    expect.objectContaining({ id, kind: "code", stage: "waiting", device: "Web vault in Firefox", mayCancel: true }),
  ]);

  // Not before the wait ends, and then not from another device.
  expect(stage(await comeBack(ana, device, ids), "waiting").endsAt).toBe(started.endsAt);
  await server.age(id, 73);
  expect(said(await comeBack(ana, newDevice(), ids))).toBe("This request has ended. Start again.");

  const released = await comeBack(ana, device, ids);
  expect(released.status, JSON.stringify(released.body)).toBe(200);
  for (const never of ["Key", "access_token", "refresh_token"]) {
    expect(released.body, never).not.toHaveProperty(never);
  }
  // The words open the wrap, and the key opens the account's private keys.
  const userKey = openWrap(ana.code.words, released.body.KeykeeperRecovery.wrap);
  expect(userKey.equals(ana.userKey)).toBe(true);
  decrypt(userKey, released.body.PrivateKey);
  expect(openHybridPrivateForm(userKey, released.body.KeykeeperKemPrivateKey).publicKey.equals(ana.kem.publicKey)).toBe(true);
  expect(released.body.UserId).toBe(ana.userId);

  // The recovery session opens nothing else.
  const session = { token: released.body.KeykeeperRecoverySession as string };
  for (const [method, route] of [
    ["GET", "/api/sync"],
    ["GET", "/api/accounts/profile"],
    ["GET", "/api/keykeeper/recovery/waiting"],
    ["GET", "/api/keykeeper/recovery"],
    ["POST", `/api/keykeeper/recovery/requests/${id}/cancel`],
    ["POST", "/api/keykeeper/user-key-signing-key/challenge"],
    ["POST", `/api/keykeeper/recovered/${id}/not-me`],
  ] as const) {
    expect((await server.api.call(session, method, route)).status, `${method} ${route}`).toBe(401);
  }

  // A fresh session, while she writes the new sheet down: itself, its
  // challenge, and what the new master password has to meet, and nothing
  // else.
  const again = await comeBack(ana, device, ids);
  expect(Object.keys(again.body).sort()).toEqual([
    "KeykeeperRecovery",
    "KeykeeperRecoverySession",
    "MasterPasswordPolicy",
    "expires_in",
  ]);
  expect(Object.keys(again.body.KeykeeperRecovery).sort()).toEqual(["challenge", "kind"]);
  expect(again.body.KeykeeperRecovery.kind).toBe("session");
  const { challenge } = again.body.KeykeeperRecovery;

  // A device that opened another key can't save anything.
  const madeUp = await finish(ana, id, again.body.KeykeeperRecoverySession, challenge, randomBytes(64));
  expect(madeUp.answer.status, JSON.stringify(madeUp.answer.body)).toBe(400);
  expect((await server.passwordGrant(newDevice(), ana)).status, "her password still works").toBe(200);

  const done = await finish(ana, id, again.body.KeykeeperRecoverySession, challenge);
  expect(done.answer.status, JSON.stringify(done.answer.body)).toBe(200);
  expect(done.answer.body.TwoFactorToken, "a device the new-device check knows").toHaveLength(43);
  const synced = await server.api.call({ token: done.answer.body.access_token }, "GET", "/api/sync");
  expect(synced.status).toBe(200);

  // Every other session ended, the old password and the old code are gone,
  // and the new ones work.
  expect((await server.api.call(ana, "GET", "/api/accounts/profile")).status).toBe(401);
  expect((await server.passwordGrant(newDevice(), ana)).status).toBe(400);
  expect(said(await server.codeGrant(newDevice(), ana.email, ana.code.proof))).toBe(NOT_RIGHT);
  const later = await server.passwordGrant(newDevice(), { email: ana.email, password: done.password });
  expect(later.status, JSON.stringify(later.body)).toBe(200);
  expect(later.body.KeykeeperRecovered).toMatchObject({ Kind: "code", Device: "Web vault in Firefox" });
  await begin({ ...ana, code: done.code }, newDevice());
  const finished = await waitForMessage(ana.email, /Your PassBundle account was recovered/);
  linkToken(finished, "not-me");
});

test("an email with no account, an account without a code, and a wrong code get one answer, and nothing is emailed", async () => {
  const ben = await server.person("ben");
  const bare = await server.signUp("bare");
  expect(bare.answer.status, "a sign-up without a code is taken until W4-1").toBe(200);
  const device = newDevice();
  const wrong = newRecoveryCode(ben.userKey).proof;
  const answers: Result[] = [];
  for (const [email, proof] of [
    ["nobody@recovery.example.test", wrong],
    [bare.email, wrong],
    [ben.email, wrong],
    [ben.email, ben.code.proofHash],
    [ben.email, "not a proof"],
  ]) {
    answers.push(await server.codeGrant(device, email, proof));
  }
  expect(said(answers[0])).toBe(NOT_RIGHT);
  for (const answer of answers) {
    expect(answer).toEqual(answers[0]);
  }
  expect((await server.waiting(ben)).data).toEqual([]);
  // The next code by email is the first one she gets.
  await begin(ben, device);
  const sent = await fetch(`http://127.0.0.1:${process.env.KK_MAIL_HTTP_PORT ?? "8096"}/messages?to=${encodeURIComponent(ben.email)}`);
  const codes = ((await sent.json()) as { subject: string }[]).filter((m) => /^Your code to /.test(m.subject));
  expect(codes).toHaveLength(1);
});

test("a second session cancels it, the email's link cancels it, and the canceler's device is signed out from the email", async () => {
  const cleo = await server.person("cleo");
  const device = newDevice();
  const first = await begin(cleo, device);
  await server.age(first.id, 73);
  expect((await comeBack(cleo, device, first.ids)).status).toBe(200);

  // Another account can't, and nobody without a session.
  const cancel = `/api/keykeeper/recovery/requests/${first.id}/cancel`;
  expect((await server.api.call(await server.person("dev"), "POST", cancel)).status).toBe(404);
  expect((await server.api.call(null, "POST", cancel)).status).toBe(401);

  const canceled = await server.api.call(cleo, "POST", cancel);
  expect(canceled.status, JSON.stringify(canceled.body)).toBe(200);
  expect(canceled.body).toMatchObject({ canceled: true, afterRelease: true, kind: "code" });
  expect(said(await comeBack(cleo, device, first.ids))).toBe(CANCELED);
  expect((await server.api.call(cleo, "POST", cancel)).status, "once").toBe(404);
  const told = await waitForMessage(cleo.email, /was canceled/);
  expect(told.text).toContain("It was canceled after that device received your vault's key.");
  const status = await server.api.call(null, "POST", `/api/keykeeper/recovery/requests/${first.id}/status`, {
    token: first.ids.keykeeperRecoveryToken,
  });
  expect(status.body).toMatchObject({ stage: "canceled", message: CANCELED });
  expect((await server.waiting(cleo)).recent).toEqual([
    expect.objectContaining({ id: first.id, what: "canceled", canceledBy: expect.objectContaining({ by: "device" }) }),
  ]);

  // "That wasn't me: sign that device out", with the email's token alone, once.
  const token = linkToken(told, "recovery-sign-out");
  const byEmail = (route: string, t: string) =>
    server.api.call(null, "POST", `/api/keykeeper/recovery/${route}-by-email`, { token: t });
  expect((await byEmail("cancel", token)).status, "it isn't a link that cancels").toBe(404);
  const out = await byEmail("sign-out", token);
  expect(out.status, JSON.stringify(out.body)).toBe(200);
  expect((await server.api.call(cleo, "GET", "/api/accounts/profile")).status).toBe(401);
  expect((await byEmail("sign-out", token)).status).toBe(404);

  // The first email's link, for a request that hasn't ended.
  const second = await begin(cleo, device);
  const link = linkToken(await waitForMessage(cleo.email, /Someone is getting back into/), "recovery-cancel");
  expect((await byEmail("cancel", "x".repeat(43))).status).toBe(404);
  expect((await byEmail("cancel", link)).status).toBe(200);
  expect((await byEmail("cancel", link)).status).toBe(404);
  expect(said(await comeBack(cleo, device, second.ids))).toBe(CANCELED);
});

test("the reminder a day before the end cancels it too", async () => {
  const eli = await server.person("eli");
  const { id } = await begin(eli, newDevice());
  await server.age(id, 49);
  const reminder = await waitForMessage(eli.email, /still getting back into/);
  const first = linkToken(await waitForMessage(eli.email, /Someone is getting back into/), "recovery-cancel");
  const token = linkToken(reminder, "recovery-cancel");
  expect(token).not.toBe(first);
  const canceled = await server.api.call(null, "POST", "/api/keykeeper/recovery/cancel-by-email", { token });
  expect(canceled.status, JSON.stringify(canceled.body)).toBe(200);
  expect((await server.waiting(eli)).data).toEqual([]);
});

test("the cancel email's page learns what its link is about first, and asking changes nothing", async () => {
  const ivy = await server.person("ivy");
  const device = newDevice();
  const { ids, started, id } = await begin(ivy, device);
  const link = linkToken(await waitForMessage(ivy.email, /Someone is getting back into/), "recovery-cancel");
  const about = (token: string) =>
    server.api.call(null, "POST", "/api/keykeeper/recovery/cancel-by-email/about", { token });
  const cancel = (token: string) => server.api.call(null, "POST", "/api/keykeeper/recovery/cancel-by-email", { token });

  const asked = await about(link);
  expect(asked.status, JSON.stringify(asked.body)).toBe(200);
  expect(asked.body).toEqual({
    kind: "code",
    device: "Web vault in Firefox",
    startedAt: started.startedAt,
    endsAt: started.endsAt,
    mayCancel: true,
    object: "keykeeperCancelLink",
  });
  expect((await about(link)).body, "as often as the page asks").toEqual(asked.body);
  expect(stage(await comeBack(ivy, device, ids), "waiting").endsAt).toBe(started.endsAt);
  expect((await server.waiting(ivy)).data).toEqual([expect.objectContaining({ id, stage: "waiting" })]);

  // A link that doesn't work gets just what Cancel answers it.
  for (const token of ["x".repeat(43), ""]) {
    const unknown = await about(token);
    expect(unknown.status, token).toBe(404);
    expect(unknown.body, token).toEqual((await cancel(token)).body);
  }
  expect((await cancel(link)).status).toBe(200);
  const ended = await about(link);
  expect([ended.status, ended.body?.message]).toEqual([
    404,
    "This link doesn't work any more. The request may have ended already.",
  ]);
});

test("the release and every fresh session carry the master password policy of the person's organizations, as a sign-in does", async () => {
  const owner = await server.person("policy-owner");
  const gil = await server.person("gil");
  const name = `Acme Dental ${owner.userId.slice(0, 4)}`;
  const org = await server.api.organization(owner, name);
  await joinByEmail(server.api, owner, org, name, gil, { type: 2 });
  const data = {
    minComplexity: 3,
    minLength: 14,
    requireLower: false,
    requireUpper: true,
    requireNumbers: true,
    requireSpecial: false,
    enforceOnLogin: true,
  };
  const set = await server.api.call(owner, "PUT", `/api/organizations/${org}/policies/1`, {
    policy: { enabled: true, data },
  });
  expect(set.status, JSON.stringify(set.body)).toBe(200);
  const required = {
    MinComplexity: 3,
    MinLength: 14,
    RequireLower: false,
    RequireUpper: true,
    RequireNumbers: true,
    RequireSpecial: false,
    EnforceOnLogin: true,
    Object: "masterPasswordPolicy",
  };
  const hal = await server.person("hal");
  for (const [who, policy] of [
    [gil, required],
    [hal, { Object: "masterPasswordPolicy" }],
  ] as const) {
    const signedIn = await server.passwordGrant(newDevice(), who);
    expect(signedIn.status, JSON.stringify(signedIn.body)).toBe(200);
    expect(signedIn.body.MasterPasswordPolicy, `${who.email}: a sign-in's`).toEqual(policy);

    const device = newDevice();
    const { ids, id } = await begin(who, device);
    await server.age(id, 73);
    const released = await comeBack(who, device, ids);
    expect(released.status, JSON.stringify(released.body)).toBe(200);
    expect(released.body.MasterPasswordPolicy, `${who.email}: the release`).toEqual(policy);
    const again = await comeBack(who, device, ids);
    expect(again.body.KeykeeperRecovery.kind).toBe("session");
    expect(again.body.MasterPasswordPolicy, `${who.email}: a fresh session`).toEqual(policy);
  }
});

test("only an authenticator app's code or a security key counts as the second step, and a wrong one is told", async () => {
  const fay = await server.person("fay");
  const key = await server.api.giveAuthenticator(fay);
  expect(key).toBeTruthy();
  const device = newDevice();
  const grant = (extra: Record<string, string> = {}) => server.codeGrant(device, fay.email, fay.code.proof, extra);
  for (const extra of [{}, { twoFactorProvider: "5", twoFactorToken: "remembered" }, { twoFactorProvider: "8", twoFactorToken: "A".repeat(32) }]) {
    const asked = await grant(extra);
    expect(asked.status).toBe(400);
    expect(asked.body.TwoFactorProviders, JSON.stringify(extra)).toEqual(["0"]);
    expect(asked.body.KeykeeperRecovery).toEqual({ stage: "second-step", lostSecondStep: true });
  }
  expect((await grant({ twoFactorProvider: "0", twoFactorToken: "12345" })).status).toBe(400);
  const told = await waitForMessage(fay.email, /the second step was wrong/);
  expect(told.text).toContain("If that wasn't you, someone has your recovery code: make a new one.");

  const { nextTotp } = await import("./support");
  const { started } = await begin(fay, device, { twoFactorProvider: "0", twoFactorToken: await nextTotp(fay.email) });
  expect(RecoveryServer.hours(started), "the code wait, with two-step login kept").toBe(72);
  expect(started.endsTwoStep).toBe(false);
});

test("\"I lost my second step too\" waits at least 7 days and ends with two-step login off", async () => {
  const gus = await server.person("gus");
  await server.api.giveAuthenticator(gus);
  const device = newDevice();
  const { ids, started, id } = await begin(gus, device, { keykeeperLostSecondStep: "start" });
  expect(RecoveryServer.hours(started)).toBe(7 * 24);
  expect(started.endsTwoStep).toBe(true);
  expect((await server.api.call(gus, "GET", "/api/two-factor")).body.data, "on until it ends").toHaveLength(1);
  await server.age(id, 7 * 24 + 1);
  const released = await comeBack(gus, device, ids);
  expect(released.status, JSON.stringify(released.body)).toBe(200);
  const done = await finish(gus, id, released.body.KeykeeperRecoverySession, released.body.KeykeeperRecovery.challenge);
  expect(done.answer.status, JSON.stringify(done.answer.body)).toBe(200);
  const methods = await server.api.call({ token: done.answer.body.access_token }, "GET", "/api/two-factor");
  expect(methods.body.data).toEqual([]);
});

test("the waits: raising one is at once, lowering one waits out the old one, and a request keeps the one it started with", async () => {
  const hal = await server.person("hal");
  const put = (data: Record<string, unknown>, as: { token: string } = hal) =>
    server.api.call(as, "PUT", "/api/keykeeper/recovery/waits", { masterPasswordHash: hal.password, ...data });
  expect((await put({ code: 0, masterPasswordHash: "wrong" })).status).toBe(400);
  for (const code of [-1, 2161, 1.5, "72"]) {
    expect((await put({ code })).status, String(code)).toBeGreaterThanOrEqual(400);
  }
  const lowered = await put({ code: 0 });
  expect(lowered.status, JSON.stringify(lowered.body)).toBe(200);
  expect(lowered.body.waits.code).toMatchObject({ hours: 72, lowered: { hours: 0 } });
  expect(lowered.body.waits.secondStep).toEqual({ hours: 168, lowered: null });
  const told = await waitForMessage(hal.email, /Your recovery code wait was lowered/);
  expect(told.text).toContain("was lowered from 3 days to none. It takes effect on ");
  const { started, id } = await begin(hal, newDevice());
  expect(RecoveryServer.hours(started), "a lowering on its way doesn't count yet").toBe(72);

  const raised = await put({ code: 336 });
  expect(raised.body.waits.code).toEqual({ hours: 336, lowered: null });
  const [waiting] = (await server.waiting(hal)).data;
  expect(waiting.id).toBe(id);
  expect(RecoveryServer.hours(waiting)).toBe(72);
});

test("a new code in Settings, and turning it off, take the master password, and the old sheet stops working", async () => {
  const ivy = await server.person("ivy");
  const next = newRecoveryCode(ivy.userKey);
  const post = (data: Record<string, unknown>, as: { token: string } | null = ivy) =>
    server.api.call(as, "POST", "/api/keykeeper/recovery/code", {
      masterPasswordHash: ivy.password,
      recoveryCodeProofHash: next.proofHash,
      recoveryCodeWrap: next.wrap,
      ...data,
    });
  expect((await post({}, null)).status).toBe(401);
  expect((await post({ masterPasswordHash: "wrong" })).status).toBe(400);
  expect((await post({ recoveryCodeWrap: "2.AAAA|AAAA|AAAA" })).status).toBe(400);
  const made = await post({});
  expect(made.status, JSON.stringify(made.body)).toBe(200);
  expect(made.body.code.createdAt).toBeTruthy();
  await waitForMessage(ivy.email, /You have a new recovery code/);
  expect(said(await server.codeGrant(newDevice(), ivy.email, ivy.code.proof))).toBe(NOT_RIGHT);
  stage(await server.codeGrant(newDevice(), ivy.email, next.proof), "email");

  const off = (masterPasswordHash: string) =>
    server.api.call(ivy, "DELETE", "/api/keykeeper/recovery/code", { masterPasswordHash });
  expect((await off("wrong")).status).toBe(400);
  expect((await off(ivy.password)).body.code).toBeNull();
  await waitForMessage(ivy.email, /Your recovery code was turned off/);
  expect(said(await server.codeGrant(newDevice(), ivy.email, next.proof))).toBe(NOT_RIGHT);
  expect(await server.read("SELECT count(*) FROM keykeeper_recovery_codes WHERE user_uuid = ?", ivy.userId)).toBe(0);
});

test("a new code, or turning it off, ends a request made with the old one, even one that was released", async () => {
  for (const how of ["replaced", "turned off"]) {
    const kim = await server.person(`kim-${how.replace(" ", "-")}`);
    const device = newDevice();
    const { ids, id } = await begin(kim, device);
    await server.age(id, 73);
    const released = await comeBack(kim, device, ids);
    expect(released.status, JSON.stringify(released.body)).toBe(200);

    const next = newRecoveryCode(kim.userKey);
    const changed =
      how === "replaced"
        ? await server.api.call(kim, "POST", "/api/keykeeper/recovery/code", {
            masterPasswordHash: kim.password,
            recoveryCodeProofHash: next.proofHash,
            recoveryCodeWrap: next.wrap,
          })
        : await server.api.call(kim, "DELETE", "/api/keykeeper/recovery/code", { masterPasswordHash: kim.password });
    expect(changed.status, JSON.stringify(changed.body)).toBe(200);
    const told = await waitForMessage(kim.email, /was canceled/);
    expect(told.text).toContain("It was canceled because the recovery code it used was replaced or turned off.");
    expect(told.text).toContain("It was canceled after that device received your vault's key.");
    expect(told.text, "nobody is offered to sign this device out for it").not.toContain("recovery-sign-out");
    await waitForMessage(kim.email, how === "replaced" ? /You have a new recovery code/ : /was turned off/);

    const { challenge } = released.body.KeykeeperRecovery;
    const late = await finish(kim, id, released.body.KeykeeperRecoverySession, challenge);
    expect(late.answer.status, JSON.stringify(late.answer.body)).toBe(401);
    expect((await server.passwordGrant(newDevice(), kim)).status, "her password still works").toBe(200);
  }
});

test("a key change saves the new code and signing key with it, and without them the old ones go; either way every request is canceled", async () => {
  const jo = await server.person("jo");
  const { id } = await begin(jo, newDevice());
  let { userKey, password, token } = jo;

  const change = async (newKey: Buffer, recovery: Record<string, unknown>) => {
    const { body: account } = await server.api.call({ token }, "GET", "/api/accounts/profile");
    const next = masterKeys(jo.email, "correct horse jo");
    const changed = await server.api.call({ token }, "POST", "/api/accounts/key-management/rotate-user-account-keys", {
      accountUnlockData: {
        emergencyAccessUnlockData: [],
        organizationAccountRecoveryUnlockData: [],
        masterPasswordUnlockData: {
          kdfType: 0,
          kdfIterations: 600_000,
          kdfParallelism: null,
          kdfMemory: null,
          email: jo.email,
          masterKeyAuthenticationHash: next.passwordHash,
          masterKeyEncryptedUserKey: encrypt(next.stretched, newKey),
        },
      },
      accountKeys: {
        userKeyEncryptedAccountPrivateKey: encrypt(newKey, decrypt(userKey, account.privateKey)),
        accountPublicKey: account.accountKeys.publicKeyEncryptionKeyPair.publicKey,
      },
      keykeeperKemPrivateKey: sealedHybridPrivateForm(newKey, jo.kem),
      accountData: { ciphers: [], folders: [], sends: [] },
      oldMasterKeyAuthenticationHash: password,
      keykeeperRecovery: recovery,
    });
    if (changed.status === 200) {
      userKey = newKey;
      password = next.passwordHash;
      token = await server.api.logIn(jo.email, password);
    }
    return changed;
  };

  // With a signature that isn't the new key's, nothing changes.
  const newKey = randomBytes(64);
  const code = newRecoveryCode(newKey);
  const challenge = async () =>
    (await server.api.call({ token }, "POST", "/api/keykeeper/user-key-signing-key/challenge")).body.challenge as string;
  const recovery = async (signer: Buffer) => {
    const { publicKey, signature, challenge: given } = registerSigningKey(signer, jo.userId, await challenge());
    return {
      recoveryCodeProofHash: code.proofHash,
      recoveryCodeWrap: code.wrap,
      signingKey: signingKey(newKey, jo.userId).publicKey,
      challenge: given,
      signature,
      ...(signer === newKey ? { signingKey: publicKey } : {}),
    };
  };
  const refused = await change(newKey, await recovery(randomBytes(64)));
  expect(refused.status, JSON.stringify(refused.body)).toBe(400);
  expect((await server.waiting({ token })).data.map((r: { id: string }) => r.id)).toEqual([id]);
  stage(await server.codeGrant(newDevice(), jo.email, jo.code.proof), "email");

  const changed = await change(newKey, await recovery(newKey));
  expect(changed.status, JSON.stringify(changed.body)).toBe(200);
  expect((await server.waiting({ token })).data).toEqual([]);
  const told = await waitForMessage(jo.email, /was canceled/);
  expect(told.text).toContain("because your encryption key was changed");
  const profile = (await server.api.call({ token }, "GET", "/api/accounts/profile")).body;
  expect(profile.keykeeperSigningKey).toBe(signingKey(newKey, jo.userId).publicKey);
  expect(said(await server.codeGrant(newDevice(), jo.email, jo.code.proof)), "the old sheet").toBe(NOT_RIGHT);
  await begin({ ...jo, code, userKey }, newDevice());

  // From a web vault that doesn't send them yet.
  const without = await change(randomBytes(64), {});
  expect(without.status, JSON.stringify(without.body)).toBe(200);
  const stopped = await waitForMessage(jo.email, /Your recovery code stopped working/);
  expect(stopped.text).toContain("Your recovery code stopped working when your encryption key changed. Make a new one.");
  const after = (await server.api.call({ token }, "GET", "/api/accounts/profile")).body;
  expect([after.keykeeperSigningKey, after.keykeeperRecoveryCode]).toEqual([null, false]);
  expect(said(await server.codeGrant(newDevice(), jo.email, code.proof))).toBe(NOT_RIGHT);
});

test("a new master password cancels every request, and replacing the signing key takes the master password and is told", async () => {
  const kim = await server.person("kim");
  const device = newDevice();
  const { ids } = await begin(kim, device);
  const next = masterKeys(kim.email, "another one entirely");
  const changed = await server.api.call(kim, "POST", "/api/accounts/password", {
    masterPasswordHash: kim.password,
    newMasterPasswordHash: next.passwordHash,
    key: encrypt(next.stretched, kim.userKey),
  });
  expect(changed.status, JSON.stringify(changed.body)).toBe(200);
  expect(said(await comeBack(kim, device, ids))).toBe(CANCELED);
  expect((await waitForMessage(kim.email, /was canceled/)).text).toContain("because your master password was changed");

  const as = { token: await server.api.logIn(kim.email, next.passwordHash) };
  const ask = async () =>
    (await server.api.call(as, "POST", "/api/keykeeper/user-key-signing-key/challenge")).body.challenge as string;
  const put = (masterPasswordHash: string, signed: Record<string, string>) =>
    server.api.call(as, "PUT", "/api/keykeeper/user-key-signing-key", { masterPasswordHash, ...signed });
  const other = registerSigningKey(randomBytes(64), kim.userId, await ask());
  expect((await put(kim.password, other)).status, "the old master password").toBe(400);
  const replaced = await put(next.passwordHash, other);
  expect(replaced.body, "the challenge wasn't spent by the refusal").toEqual({ registered: true, replaced: true });
  expect((await put(next.passwordHash, other)).status, "a challenge is used once").toBe(400);
  const told = await waitForMessage(kim.email, /confirms your account's recoveries was replaced/);
  expect(told.text).toContain("change your master password");
});

/** What someone's own apps open after a sync: each login's password, by its id, with the keys they have. */
async function opened(token: string, userKey: SymmetricKey, userId: string): Promise<Map<string, string>> {
  const synced = await server.api.call({ token }, "GET", "/api/sync");
  expect(synced.status, JSON.stringify(synced.body)).toBe(200);
  const kem = openHybridPrivateForm(userKey, synced.body.profile.keykeeperKemPrivateKey);
  const orgKeys = new Map<string, SymmetricKey>();
  for (const org of synced.body.profile.organizations) {
    orgKeys.set(org.id, openOrganizationKey({ userId, kem }, org.id, org.key));
  }
  const passwords = new Map<string, string>();
  for (const item of synced.body.ciphers) {
    const key = item.organizationId ? orgKeys.get(item.organizationId) : userKey;
    if (key) {
      passwords.set(item.id, decrypt(key, item.login.password).toString());
    }
  }
  return passwords;
}

test("a family of three: one gets back in and still opens her own and the family's items, and nobody else's access changes; removed while she waited, only her own", async () => {
  for (const removed of [false, true]) {
    const name = removed ? "fam2" : "fam1";
    const asAccount = (p: WithCode) => ({ ...p, passwordHash: p.password, publicKey: Buffer.alloc(0) }) as unknown as RealAccount;
    const [owner, mia, leo] = await Promise.all(["owner", "mia", "leo"].map((who) => server.person(`${name}-${who}`)));
    const org = await realOrganization(server.http, asAccount(owner), `Family ${name}`);
    const family = await realCollection(server.http, asAccount(owner), org, "Family");
    const memberships = new Map<string, string>();
    for (const member of [mia, leo]) {
      const invited = await server.api.call(owner, "POST", `/api/organizations/${org.id}/users/invite`, {
        emails: [member.email],
        type: 2,
        collections: [{ id: family, readOnly: false, hidePasswords: false, manage: false }],
        groups: [],
        permissions: {},
      });
      expect(invited.status, JSON.stringify(invited.body)).toBe(200);
      const link = inviteParams(await waitForMessage(member.email, new RegExp(`Join Family ${name}`)));
      const id = link.get("organizationUserId")!;
      const users = `/api/organizations/${org.id}/users`;
      expect((await server.api.call(member, "POST", `${users}/${id}/accept`, { token: link.get("token") })).status).toBe(200);
      const confirmed = await server.api.call(owner, "POST", `${users}/${id}/confirm`, {
        key: wrapOrganizationKey(member, org.id, org.key),
      });
      expect(confirmed.status, JSON.stringify(confirmed.body)).toBe(200);
      memberships.set(member.email, id);
    }
    const wifi = await realLogin(server.http, asAccount(owner), org, family, {
      name: "Wi-Fi",
      username: "home",
      password: "the family's own",
      uri: "https://router.example.test",
    });
    const bank = await realPersonalLogin(server.http, asAccount(mia), {
      name: "Bank",
      username: "mia",
      password: "only mia's",
      uri: "https://bank.example.test",
    });
    const before = await opened(mia.token, mia.userKey, mia.userId);
    expect([before.get(bank), before.get(wifi)]).toEqual(["only mia's", "the family's own"]);
    for (const other of [owner, leo]) {
      expect((await opened(other.token, other.userKey, other.userId)).get(wifi)).toBe("the family's own");
    }

    // She forgets her master password, and gets back in with her code.
    const device = newDevice();
    const { ids, id } = await begin(mia, device);
    if (removed) {
      const gone = await server.api.call(owner, "DELETE", `/api/organizations/${org.id}/users/${memberships.get(mia.email)}`);
      expect(gone.status, JSON.stringify(gone.body)).toBe(200);
    }
    await server.age(id, 73);
    const released = await comeBack(mia, device, ids);
    expect(released.status, JSON.stringify(released.body)).toBe(200);
    const userKey = openWrap(mia.code.words, released.body.KeykeeperRecovery.wrap);
    const { challenge } = released.body.KeykeeperRecovery;
    const done = await finish(mia, id, released.body.KeykeeperRecoverySession, challenge, userKey);
    expect(done.answer.status, JSON.stringify(done.answer.body)).toBe(200);

    const after = await opened(done.answer.body.access_token, userKey, mia.userId);
    expect(after.get(bank), name).toBe("only mia's");
    expect(after.get(wifi), name).toBe(removed ? undefined : "the family's own");
    for (const other of [owner, leo]) {
      expect((await opened(other.token, other.userKey, other.userId)).get(wifi), name).toBe("the family's own");
    }
  }
});

