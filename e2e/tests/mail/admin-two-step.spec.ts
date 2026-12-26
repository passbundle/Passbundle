// Two-step login for admins (DESIGN.md, "Two-step login for admins") where it
// needs a server that sends email: email codes don't count, for admins or for
// everyone where an organization requires it of everyone ("Two-step login for
// everyone"), and account recovery leaves a covered person to set it up at
// their next sign-in. And the nudge from email codes to a stronger method,
// for someone no rule covers ("A nudge for everyone else").
import { randomUUID } from "node:crypto";

import { expect, test } from "@playwright/test";

import { mailHttpPort } from "../../paths.mjs";
import { type Account, Api, type Result, encString, nextTotp, totp, withMasterPassword } from "../api/support";

// The master password these changes need is checked the way a sign-in is
// (600,000 rounds of PBKDF2 on the server, slow in its debug build), so tests
// that make several get more time.
test.describe.configure({ timeout: 120_000 });


import { joinByEmail, waitForMessage } from "./mailbox";

/** The number of messages to an address so far. */
async function messageCount(to: string): Promise<number> {
  const response = await fetch(`http://127.0.0.1:${mailHttpPort}/messages?to=${encodeURIComponent(to)}`);
  return ((await response.json()) as unknown[]).length;
}

/** The code in the newest login code email to an address, once one more than `before` arrived. */
async function emailedCode(to: string, before: number): Promise<string> {
  await expect(async () => {
    expect(await messageCount(to)).toBeGreaterThan(before);
  }).toPass({ timeout: 15_000 });
  const message = await waitForMessage(to, /Login Verification Code/);
  const code = /code is: (\d+)/.exec(message.text)?.[1];
  expect(code, message.text).toBeTruthy();
  return code!;
}

function expectSetup(result: Result) {
  expect(result.status, JSON.stringify(result.body)).toBe(400);
  expect(result.body.KeykeeperTwoStepSetup, JSON.stringify(result.body)).toMatch(/^[A-Za-z0-9_-]{43}$/);
  expect(result.body).not.toHaveProperty("access_token");
}

async function requireIt(api: Api, owner: Account, orgId: string, everyone = false) {
  const on = await api.call(
    owner,
    "PUT",
    `/api/keykeeper/organizations/${orgId}/admin-two-step`,
    withMasterPassword(owner, { required: true, everyone }),
  );
  expect(on.status, JSON.stringify(on.body)).toBe(200);
}

/** Turns on email codes, as upstream's two-step login settings do it. */
async function turnOnEmailCodes(api: Api, who: Account) {
  const before = await messageCount(who.email);
  const started = await api.call(who, "POST", "/api/two-factor/get-email", {
    masterPasswordHash: who.password,
  });
  expect(started.status, JSON.stringify(started.body)).toBe(200);
  const userVerificationToken = started.body.userVerificationToken;
  const sent = await api.call(who, "POST", "/api/two-factor/send-email", {
    email: who.email,
    userVerificationToken,
  });
  expect(sent.status, JSON.stringify(sent.body)).toBe(200);
  const on = await api.call(who, "PUT", "/api/two-factor/email", {
    email: who.email,
    token: await emailedCode(who.email, before),
    userVerificationToken,
  });
  expect(on.status, JSON.stringify(on.body)).toBe(200);
}

/** A password sign-in with an emailed code. */
async function signInWithEmailCode(api: Api, who: Account) {
  const before = await messageCount(who.email);
  const requested = await api.call(null, "POST", "/api/two-factor/send-email-login", {
    email: who.email,
    masterPasswordHash: who.password,
  });
  expect(requested.status, JSON.stringify(requested.body)).toBe(200);
  const code = await emailedCode(who.email, before);
  return api.signIn(who.email, who.password, { twoFactorProvider: "1", twoFactorToken: code });
}

test("an email code doesn't count: an owner with only email codes gets a setup session for the right one, and once they have an authenticator app, codes aren't taken", async ({
  request,
}) => {
  const api = new Api(request);
  const owner = await api.account("email-owner");
  const orgId = await api.organization(owner, `Email Co ${randomUUID().slice(0, 6)}`);

  // Email codes on, as upstream's two-step login settings do it.
  let before = await messageCount(owner.email);
  const started = await api.call(owner, "POST", "/api/two-factor/get-email", {
    masterPasswordHash: owner.password,
  });
  expect(started.status, JSON.stringify(started.body)).toBe(200);
  const userVerificationToken = started.body.userVerificationToken;
  const sent = await api.call(owner, "POST", "/api/two-factor/send-email", {
    email: owner.email,
    userVerificationToken,
  });
  expect(sent.status, JSON.stringify(sent.body)).toBe(200);
  const on = await api.call(owner, "PUT", "/api/two-factor/email", {
    email: owner.email,
    token: await emailedCode(owner.email, before),
    userVerificationToken,
  });
  expect(on.status, JSON.stringify(on.body)).toBe(200);
  await requireIt(api, owner, orgId);

  // The sign-in asks for the code first, as always.
  const asked = await api.signIn(owner.email, owner.password);
  expect(asked.status).toBe(400);
  expect(asked.body.TwoFactorProviders).toEqual(["1"]);
  expect(asked.body).not.toHaveProperty("KeykeeperTwoStepSetup");

  // A wrong code is a wrong code.
  const wrong = await api.signIn(owner.email, owner.password, { twoFactorProvider: "1", twoFactorToken: "000000" });
  expect(wrong.status).toBe(400);
  expect(wrong.body).not.toHaveProperty("KeykeeperTwoStepSetup");

  // The right code checks out, but doesn't count for an owner.
  before = await messageCount(owner.email);
  const requested = await api.call(null, "POST", "/api/two-factor/send-email-login", {
    email: owner.email,
    masterPasswordHash: owner.password,
  });
  expect(requested.status, JSON.stringify(requested.body)).toBe(200);
  const code = await emailedCode(owner.email, before);
  const setup = await api.signIn(owner.email, owner.password, { twoFactorProvider: "1", twoFactorToken: code });
  expectSetup(setup);

  // With an authenticator app as well, email codes aren't offered or taken
  // any more: the people who run the mailbox could read them.
  const key = await api.turnOnAuthenticator({ token: setup.body.KeykeeperTwoStepSetup }, owner.password);
  const offered = await api.signIn(owner.email, owner.password);
  expect(offered.status).toBe(400);
  expect(offered.body.TwoFactorProviders).toEqual(["0"]);
  before = await messageCount(owner.email);
  await api.call(null, "POST", "/api/two-factor/send-email-login", {
    email: owner.email,
    masterPasswordHash: owner.password,
  });
  const refused = await api.signIn(owner.email, owner.password, {
    twoFactorProvider: "1",
    twoFactorToken: await emailedCode(owner.email, before),
  });
  expect(refused.status).toBe(400);
  expect(refused.body).not.toHaveProperty("access_token");
  expect(refused.body).not.toHaveProperty("KeykeeperTwoStepSetup");
  expect(refused.body.TwoFactorProviders).toEqual(["0"]);
  const signedIn = await api.signIn(owner.email, owner.password, {
    twoFactorProvider: "0",
    twoFactorToken: totp(key, Date.now() + 30_000),
  });
  expect(signedIn.status, JSON.stringify(signedIn.body)).toBe(200);
});

test("an MSP resets a client admin's two-step login, which leads the web vault they have open to setting it up, and recovers their account; they set it up at their next sign-in", async ({
  request,
}) => {
  const api = new Api(request);
  const mspAdmin = await api.account("recovery-msp-admin");
  const mspId = await api.msp(mspAdmin, `Recovery IT ${randomUUID().slice(0, 6)}`);
  const clientName = `Recovered Dental ${randomUUID().slice(0, 6)}`;
  // The Business defaults, with this server's account recovery.
  const clientId = await api.client(mspAdmin, mspId, clientName, "business");

  // A client admin with an authenticator app joins by email, enrolling in
  // account recovery, and signs in.
  const admin = await api.account("recovered-admin");
  await api.giveAuthenticator(admin);
  const memberId = await joinByEmail(api, mspAdmin, clientId, clientName, admin, { type: 1 });
  const session = await api.signIn(admin.email, admin.password, {
    twoFactorProvider: "0",
    twoFactorToken: await nextTotp(admin.email),
  });
  expect(session.status, JSON.stringify(session.body)).toBe(200);
  const extension = await api.signIn(admin.email, admin.password, {
    twoFactorProvider: "0",
    twoFactorToken: await nextTotp(admin.email),
    deviceType: "2",
  });
  expect(extension.status, JSON.stringify(extension.body)).toBe(200);
  expect(await api.sessionState(session.body.access_token)).toBe("open");

  // They lose their phone; the MSP resets their two-step login only. That
  // leaves them without a method that counts, so the web vaults they have
  // open can only set one up, every other session ends at once, and their
  // next sign-in sets one up.
  const recover = (data: Record<string, unknown>) =>
    api.call(mspAdmin, "PUT", `/api/organizations/${clientId}/users/${memberId}/recover-account`, data);
  const reset = await recover({ resetMasterPassword: false, resetTwoFactor: true });
  expect(reset.status, JSON.stringify(reset.body)).toBe(200);
  expect(await api.sessionState(session.body.access_token)).toBe("held");
  expect(await api.sessionState(admin.token)).toBe("held");
  expect(await api.sessionState(extension.body.access_token)).toBe("ended");
  const signIn = await api.signIn(admin.email, admin.password);
  expectSetup(signIn);
  expect(signIn.body.KeykeeperTwoStepRequiredBy).toEqual([clientName]);
  const setup = { token: signIn.body.KeykeeperTwoStepSetup as string };
  expect((await api.call(setup, "GET", "/api/keykeeper/two-step-setup")).status).toBe(200);

  // They lose their master password too, before they set it up: recovering
  // it ends the setup session with the old password, as every session.
  const newHash = Buffer.from(`new-hash-${admin.email}`).toString("base64");
  const recovered = await recover({
    newMasterPasswordHash: newHash,
    key: encString(`user-key-after-recovery-${admin.email}`),
    resetMasterPassword: true,
    resetTwoFactor: false,
  });
  expect(recovered.status, JSON.stringify(recovered.body)).toBe(200);
  expect((await api.call(setup, "GET", "/api/keykeeper/two-step-setup")).status).toBe(401);
  expect(await api.sessionState(session.body.access_token)).toBe("ended");

  // The new password works, and leads straight to setting up two-step login,
  // in an app that then has them choose their own (DESIGN.md, "Someone
  // recovered chooses their own").
  const next = await api.signIn(admin.email, newHash, { keykeeperChoosesPassword: "1" });
  expectSetup(next);
  const key = await api.turnOnAuthenticator({ token: next.body.KeykeeperTwoStepSetup }, newHash);
  expect(key).toMatch(/^[A-Z2-7]+$/);
});

test("where an organization requires it of everyone, a member whose only second step is email codes gets a setup session for the right code, and once they have an authenticator app, codes aren't offered", async ({
  request,
}) => {
  const api = new Api(request);
  const owner = await api.account("email-all-owner");
  await api.giveAuthenticator(owner);
  const orgName = `Email All ${randomUUID().slice(0, 6)}`;
  const orgId = await api.organization(owner, orgName);
  await requireIt(api, owner, orgId, true);

  // A regular member with email codes joins by email: a method, but not one
  // that counts, so joining leads the web vault they join in to setting one up.
  const member = await api.account("email-all-member");
  await turnOnEmailCodes(api, member);
  await joinByEmail(api, owner, orgId, orgName, member, { type: 2 });
  expect(await api.sessionState(member.token)).toBe("held");

  // The sign-in asks for the code first, as always, and the right one gets a
  // setup session, not a login.
  const asked = await api.signIn(member.email, member.password);
  expect(asked.status).toBe(400);
  expect(asked.body.TwoFactorProviders).toEqual(["1"]);
  const setup = await signInWithEmailCode(api, member);
  expectSetup(setup);
  expect(setup.body.KeykeeperTwoStepRequiredBy).toEqual([orgName]);

  // With an authenticator app as well, email codes aren't offered any more.
  const key = await api.turnOnAuthenticator({ token: setup.body.KeykeeperTwoStepSetup }, member.password);
  const offered = await api.signIn(member.email, member.password);
  expect(offered.status).toBe(400);
  expect(offered.body.TwoFactorProviders).toEqual(["0"]);
  const signedIn = await api.signIn(member.email, member.password, {
    twoFactorProvider: "0",
    twoFactorToken: totp(key, Date.now() + 30_000),
  });
  expect(signedIn.status, JSON.stringify(signedIn.body)).toBe(200);
});

/**
 * Which nudge about two-step login the vault page shows, for this session:
 * "setUp", "stronger", or null. `show` stays the first nudge only, as clients
 * from before the second read it.
 */
async function nudgeOf(api: Api, as: { token: string }) {
  const answer = await api.call(as, "GET", "/api/keykeeper/two-step-nudge");
  expect(answer.status, JSON.stringify(answer.body)).toBe(200);
  expect(answer.body.show, JSON.stringify(answer.body)).toBe(answer.body.nudge === "setUp");
  return answer.body.nudge as "setUp" | "stronger" | null;
}

test("someone whose only second step is email codes is nudged to a stronger method until Not now or an authenticator app, and Not now to either nudge hides both", async ({
  request,
}) => {
  const api = new Api(request);
  // No two-step login: the first nudge. With email codes: the second, which
  // an older web vault or extension (reading only `show`) doesn't show.
  const dee = await api.account("nudge-email");
  expect(await nudgeOf(api, dee)).toBe("setUp");
  await turnOnEmailCodes(api, dee);
  expect(await nudgeOf(api, dee)).toBe("stronger");
  // Another device, signed in with a code, has it too, and Not now there
  // hides it on both.
  const elsewhere = await signInWithEmailCode(api, dee);
  expect(elsewhere.status, JSON.stringify(elsewhere.body)).toBe(200);
  const other = { token: elsewhere.body.access_token as string };
  expect(await nudgeOf(api, other)).toBe("stronger");
  const dismissed = await api.call(other, "POST", "/api/keykeeper/two-step-nudge/dismiss");
  expect(dismissed.status, JSON.stringify(dismissed.body)).toBe(200);
  expect(dismissed.body).toEqual({ show: false, nudge: null });
  expect(await nudgeOf(api, other)).toBeNull();
  expect(await nudgeOf(api, dee)).toBeNull();

  // An authenticator app beside the codes ends it.
  const eli = await api.account("nudge-email-app");
  await turnOnEmailCodes(api, eli);
  expect(await nudgeOf(api, eli)).toBe("stronger");
  await api.giveAuthenticator(eli);
  expect(await nudgeOf(api, eli)).toBeNull();

  // Not now to the first nudge, then email codes: the second waits out the
  // same 90 days.
  const fay = await api.account("nudge-first-dismissed");
  expect(await nudgeOf(api, fay)).toBe("setUp");
  expect((await api.call(fay, "POST", "/api/keykeeper/two-step-nudge/dismiss")).status).toBe(200);
  await turnOnEmailCodes(api, fay);
  expect(await nudgeOf(api, fay)).toBeNull();

  // Someone a rule covers is never nudged: a member with email codes alone,
  // whose organization requires it of everyone, is led straight to setting
  // up a method that counts as they join, and at their next sign-in.
  const owner = await api.account("nudge-email-owner");
  await api.giveAuthenticator(owner);
  const orgName = `Nudge All ${randomUUID().slice(0, 6)}`;
  const orgId = await api.organization(owner, orgName);
  await requireIt(api, owner, orgId, true);
  const gus = await api.account("nudge-email-member");
  await turnOnEmailCodes(api, gus);
  expect(await nudgeOf(api, gus)).toBe("stronger");
  await joinByEmail(api, owner, orgId, orgName, gus, { type: 2 });
  expect((await api.call(gus, "GET", "/api/keykeeper/two-step-nudge")).status).toBe(423);
  expectSetup(await signInWithEmailCode(api, gus));
});
