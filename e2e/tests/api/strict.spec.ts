// Strict, no way back (DESIGN.md, "Strict: no way back"): chosen at sign-up
// with no recovery code, or turned on in Settings at once with the master
// password, which deletes the code and cancels every request; refused on
// every way back while it's on, and the recovery code's grant tells a stranger
// nothing about it; turned off only after 7 days, with Cancel; and an
// organization's policy that forces it on at once, or off after 7 days that a
// member can't cancel. Its tick for only a passkey or security key needs
// one, which the server's own tests and the web vault's have.
import { expect, test } from "@playwright/test";

import { strictServerPort } from "../../paths.mjs";
import { joinByEmail, waitForMessage } from "../mail/mailbox";
import { newRecoveryCode } from "../support/recovery-code";
import { emailedCode, linkToken, newDevice, type Person, RecoveryServer, said, stage } from "../support/recovery-server";

test.describe.configure({ timeout: 120_000 });

const NOT_RIGHT = "That recovery code isn't right.";
const NO_CODE = "This account is set to Strict, so it has no recovery code.";
const STRICT_POLICY = 1005;

const server = new RecoveryServer(strictServerPort);
test.beforeAll(() => server.start());
test.afterAll(() => server.end());

const codesKept = (who: Person) =>
  server.read("SELECT count(*) FROM keykeeper_recovery_codes WHERE user_uuid = ?", who.userId);
const settings = async (who: Person) => (await server.api.call(who, "GET", "/api/keykeeper/recovery")).body;
const turnOn = (who: Person, data: Record<string, unknown> = {}) =>
  server.api.call(who, "PUT", "/api/keykeeper/recovery/strict", { masterPasswordHash: who.password, ...data });
const turnOff = (who: Person, data: Record<string, unknown> = {}) =>
  server.api.call(who, "POST", "/api/keykeeper/recovery/strict/off", { masterPasswordHash: who.password, ...data });

test("a sign-up that chose Strict keeps no code, and one that also carries a code is refused", async () => {
  const both = await server.signUp("strict-both", (userKey) => {
    const code = newRecoveryCode(userKey);
    return { keykeeperStrict: true, keykeeperRecoveryCodeProofHash: code.proofHash, keykeeperRecoveryCodeWrap: code.wrap };
  });
  expect(both.answer.status).toBe(400);
  expect(said(both.answer)).toBe(NO_CODE);
  const wrapOnly = await server.signUp("strict-wrap", (userKey) => ({
    keykeeperStrict: true,
    keykeeperRecoveryCodeWrap: newRecoveryCode(userKey).wrap,
  }));
  expect(said(wrapOnly.answer)).toBe(NO_CODE);

  const ana = await server.strictPerson("strict-ana");
  expect(await codesKept(ana)).toBe(0);
  expect(await settings(ana)).toMatchObject({ code: null, strict: { on: true, passkeyOnly: false, policy: "members" } });
  expect((await server.api.call(ana, "GET", "/api/accounts/profile")).body.keykeeperStrict).toBe(true);

  // No code from Settings, or in a key change.
  const code = newRecoveryCode(ana.userKey);
  const made = await server.api.call(ana, "POST", "/api/keykeeper/recovery/code", {
    masterPasswordHash: ana.password,
    recoveryCodeProofHash: code.proofHash,
    recoveryCodeWrap: code.wrap,
  });
  expect([made.status, said(made)]).toEqual([400, NO_CODE]);
  expect(await codesKept(ana)).toBe(0);
});

test("turned on in Settings, it's at once: the code goes, every request is canceled, and every way back is refused", async () => {
  const ben = await server.person("strict-ben");
  await server.api.giveAuthenticator(ben);
  const { nextTotp } = await import("./support");
  const device = newDevice();
  const second = { twoFactorProvider: "0", twoFactorToken: await nextTotp(ben.email) };
  const asked = stage(await server.codeGrant(device, ben.email, ben.code.proof, second), "email");
  const ids = { keykeeperRecoveryId: asked.id, keykeeperRecoveryToken: asked.token };
  const keykeeperRecoveryEmailCode = await emailedCode(ben.email);
  stage(await server.codeGrant(device, ben.email, ben.code.proof, { ...ids, keykeeperRecoveryEmailCode }), "waiting");
  await server.age(asked.id, 73);
  expect((await server.codeGrant(device, ben.email, ben.code.proof, ids)).status, "released").toBe(200);

  expect((await turnOn(ben, { masterPasswordHash: "d3Jvbmc=" })).status).toBe(400);
  expect((await server.api.call(null, "PUT", "/api/keykeeper/recovery/strict", {})).status).toBe(401);
  expect(await codesKept(ben)).toBe(1);
  const noKey = await turnOn(ben, { passkeyOnly: true });
  expect(said(noKey)).toBe("Add a passkey or security key first, in Settings, Two-step login.");
  expect((await settings(ben)).strict.on).toBe(false);

  const on = await turnOn(ben);
  expect(on.status, JSON.stringify(on.body)).toBe(200);
  expect(on.body).toMatchObject({ code: null, strict: { on: true, turningOff: null } });
  expect(await codesKept(ben)).toBe(0);
  expect((await server.waiting(ben)).data).toEqual([]);
  const told = await waitForMessage(ben.email, /Strict is on/);
  expect(told.text).toContain(
    "Strict is on. There's no way back into your account without your master password and your second step.",
  );

  // The recovery code's grant, as for an account that never had one.
  const bare = await server.signUp("strict-bare");
  const refused = await server.codeGrant(device, ben.email, ben.code.proof);
  expect(said(refused)).toBe(NOT_RIGHT);
  expect(refused).toEqual(await server.codeGrant(device, bare.email, ben.code.proof));
  expect(said(await server.codeGrant(device, ben.email, ben.code.proof, ids))).toBe(
    "This was canceled from one of your devices or your email.",
  );
  // A lost second step, for someone who has the master password.
  expect(said(await server.passwordGrant(newDevice(), ben, { keykeeperLostSecondStep: "start" }))).toBe(
    "This account is set to Strict, so this way back is off.",
  );
  // The emailed delete link: an email that says there's none, and the link itself.
  expect((await server.api.call(null, "POST", "/api/accounts/delete-recover", { email: ben.email })).status).toBe(200);
  const none = await waitForMessage(ben.email, /can't be deleted from an email link/);
  expect(none.text).not.toContain("verify-recover-delete");
});

test("a delete link from before Strict was turned on is refused too", async () => {
  const cleo = await server.person("strict-cleo");
  await server.api.call(null, "POST", "/api/accounts/delete-recover", { email: cleo.email });
  const message = await waitForMessage(cleo.email, /Delete Your Account/i);
  const link = new URLSearchParams(/verify-recover-delete\?(\S+)/.exec(message.text)?.[1] ?? "");
  expect((await turnOn(cleo)).status).toBe(200);
  const followed = await server.api.call(null, "POST", "/api/accounts/delete-recover-token", {
    userId: link.get("userId"),
    token: link.get("token"),
  });
  expect(followed.status).toBe(400);
  expect(said(followed)).toContain("Your account is set to Strict, so it can't be deleted from an email link.");
  expect((await server.waiting(cleo)).data).toEqual([]);
});

test("turning it off waits 7 days, and Cancel keeps it on", async () => {
  const dev = await server.strictPerson("strict-dev");
  expect((await turnOff(dev, { masterPasswordHash: "d3Jvbmc=" })).status).toBe(400);
  const started = await turnOff(dev);
  expect(started.status, JSON.stringify(started.body)).toBe(200);
  expect(started.body.strict.on).toBe(true);
  expect(started.body.strict.turningOff.mayCancel).toBe(true);
  const [first] = (await server.waiting(dev)).data;
  expect(first).toMatchObject({ kind: "strict-off" });
  expect(RecoveryServer.hours(first)).toBe(7 * 24);
  expect((await turnOff(dev)).body.strict.turningOff.id, "one at a time").toBe(first.id);
  const told = await waitForMessage(dev.email, /Strict is turning off/);
  const token = linkToken(told, "recovery-cancel");
  expect((await server.api.call(null, "POST", "/api/keykeeper/recovery/cancel-by-email", { token })).status).toBe(200);
  await server.age(first.id, 8 * 24);
  await waitForMessage(dev.email, /Strict stays on/);
  expect((await settings(dev)).strict).toMatchObject({ on: true, turningOff: null });

  const again = (await turnOff(dev)).body.strict.turningOff.id as string;
  await server.age(again, 7 * 24 + 1);
  await waitForMessage(dev.email, /Strict is off/);
  expect(await settings(dev)).toMatchObject({ code: null, strict: { on: false, turningOff: null } });
  // Nothing came back by itself: a new code is hers to make.
  const code = newRecoveryCode(dev.userKey);
  const made = await server.api.call(dev, "POST", "/api/keykeeper/recovery/code", {
    masterPasswordHash: dev.password,
    recoveryCodeProofHash: code.proofHash,
    recoveryCodeWrap: code.wrap,
  });
  expect(made.status, JSON.stringify(made.body)).toBe(200);
  stage(await server.codeGrant(newDevice(), dev.email, code.proof), "email");
});

test("once the policy takes over her own turning off, the cancel email's link says it can't cancel it, and Cancel refuses it", async () => {
  const owner = await server.person("strict-link-owner");
  const fay = await server.strictPerson("strict-fay");
  const name = `Acme Dental ${owner.userId.slice(0, 4)}`;
  const org = await server.api.organization(owner, name);
  await joinByEmail(server.api, owner, org, name, fay, { type: 2 });
  const started = await turnOff(fay);
  expect(started.status, JSON.stringify(started.body)).toBe(200);
  const link = linkToken(await waitForMessage(fay.email, /Strict is turning off/), "recovery-cancel");
  const about = (token: string) =>
    server.api.call(null, "POST", "/api/keykeeper/recovery/cancel-by-email/about", { token });
  const cancel = (token: string) => server.api.call(null, "POST", "/api/keykeeper/recovery/cancel-by-email", { token });
  expect((await about(link)).body).toMatchObject({ kind: "strict-off", mayCancel: true });

  const policy = await server.api.call(owner, "PUT", `/api/organizations/${org}/policies/${STRICT_POLICY}`, {
    policy: { enabled: true, data: { strict: "off" } },
  });
  expect(policy.status, JSON.stringify(policy.body)).toBe(200);
  const [taken] = (await server.waiting(fay)).data;
  expect(taken).toMatchObject({ id: started.body.strict.turningOff.id, kind: "strict-off", mayCancel: false });
  const asked = await about(link);
  expect(asked.status, JSON.stringify(asked.body)).toBe(200);
  expect(asked.body).toMatchObject({ kind: "strict-off", endsAt: taken.endsAt, mayCancel: false });
  const refused = await cancel(link);
  expect([refused.status, said(refused)]).toEqual([
    400,
    "Your organization's policy started this, so it can't be canceled. You can leave the organization before it ends.",
  ]);
  expect((await server.waiting(fay)).data).toEqual([expect.objectContaining({ id: taken.id, stage: "waiting" })]);
});

test("an organization's policy forces it on at once, and off after 7 days that a member can't cancel", async () => {
  const owner = await server.person("strict-owner");
  const eve = await server.person("strict-eve");
  const name = `Acme Dental ${owner.userId.slice(0, 4)}`;
  const org = await server.api.organization(owner, name);
  await joinByEmail(server.api, owner, org, name, eve, { type: 2 });
  const policy = (as: Person, enabled: boolean, data: unknown) =>
    server.api.call(as, "PUT", `/api/organizations/${org}/policies/${STRICT_POLICY}`, { policy: { enabled, data } });

  expect((await policy(eve, true, { strict: "on" })).status, "a member can't set it").toBeGreaterThanOrEqual(401);
  expect((await policy(owner, true, { strict: "sometimes" })).status).toBe(400);
  expect((await policy(owner, true, null)).status).toBe(400);
  const on = await policy(owner, true, { strict: "on" });
  expect(on.status, JSON.stringify(on.body)).toBe(200);
  expect(await settings(eve)).toMatchObject({ code: null, strict: { on: true, policy: "on", organization: name } });
  expect(said(await turnOff(eve))).toBe(`${name}'s policy keeps Strict on.`);
  expect((await settings(owner)).strict, "owners are exempt, as from its other member policies").toMatchObject({
    on: false,
    policy: "members",
  });

  expect((await policy(owner, true, { strict: "off" })).status).toBe(200);
  const [off] = (await server.waiting(eve)).data;
  expect(off).toMatchObject({ kind: "strict-off", mayCancel: false, organization: name });
  expect(RecoveryServer.hours(off)).toBe(7 * 24);
  const cancel = await server.api.call(eve, "POST", `/api/keykeeper/recovery/requests/${off.id}/cancel`);
  expect(cancel.status).toBe(400);
  expect(said(cancel)).toContain("Your organization's policy started this, so it can't be canceled.");
  expect(said(await turnOn(eve))).toBe(`${name}'s policy keeps Strict off.`);
  const told = await waitForMessage(eve.email, new RegExp(`${name} turns Strict off`));
  expect(told.text).toContain(`You can't cancel a policy, but you can leave ${name} before then.`);
  await server.age(off.id, 7 * 24 + 1);
  await waitForMessage(eve.email, /Strict is off/);
  expect((await settings(eve)).strict.on).toBe(false);
});
