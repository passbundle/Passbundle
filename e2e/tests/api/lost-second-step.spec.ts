// A lost second step (DESIGN.md, "A lost second step"), through the password
// grant: once the master password has checked out, a code by email starts the
// account's lost second step wait, with the notices and Cancel on every
// device; after it, on the same device, two-step login is off, every other
// session has ended, and the sign-in goes through. Without the master
// password there's no such path, and someone an organization requires
// two-step login of is refused, with whom to ask, but for the organization's
// own owner, who has the same way back and then has to set two-step login up
// before anything opens (DESIGN.md, "People a two-step rule covers").
import { expect, test } from "@playwright/test";

import { lostSecondStepServerPort } from "../../paths.mjs";
import { joinByEmail, waitForMessage } from "../mail/mailbox";
import { type Device, emailedCode, linkToken, newDevice, type Person, RecoveryServer, said, stage } from "../support/recovery-server";
import { totp } from "./support";

test.describe.configure({ timeout: 120_000 });

const server = new RecoveryServer(lostSecondStepServerPort);
test.beforeAll(() => server.start());
test.afterAll(() => server.end());

const START = { keykeeperLostSecondStep: "start" };

async function begin(who: Person, device: Device) {
  const asked = stage(await server.passwordGrant(device, who, START), "email");
  const ids = { keykeeperRecoveryId: asked.id as string, keykeeperRecoveryToken: asked.token as string };
  const code = await emailedCode(who.email, /^Your code to recover your second step/);
  const started = stage(await server.passwordGrant(device, who, { ...ids, keykeeperRecoveryEmailCode: code }), "waiting");
  return { ids, started, id: ids.keykeeperRecoveryId };
}

test("after its wait, the same device signs in with two-step login off and every other session ended", async () => {
  const ana = await server.person("lost-ana");
  await server.api.giveAuthenticator(ana);
  const device = newDevice();
  expect((await server.passwordGrant(device, ana)).body.TwoFactorProviders).toEqual(["0"]);

  // Not without the master password, and nothing is emailed for it.
  const wrong = await server.passwordGrant(device, { email: ana.email, password: "d3Jvbmc=" }, START);
  expect(wrong.status).toBe(400);
  expect(wrong.body).not.toHaveProperty("KeykeeperRecovery");
  expect((await server.waiting(ana)).data).toEqual([]);

  const { ids, started, id } = await begin(ana, device);
  expect(RecoveryServer.hours(started)).toBe(7 * 24);
  expect((await server.waiting(ana)).data).toEqual([
    expect.objectContaining({ id, kind: "second-step", endsTwoStep: true }),
  ]);
  await waitForMessage(ana.email, /Someone is getting past your second step/);

  stage(await server.passwordGrant(device, ana, ids), "waiting");
  await server.age(id, 7 * 24 + 1);
  // Another device, and the right device without the master password.
  expect(said(await server.passwordGrant(newDevice(), ana, ids))).toBe("This request has ended. Start again.");
  expect((await server.passwordGrant(device, { email: ana.email, password: "d3Jvbmc=" }, ids)).status).toBe(400);
  expect((await server.api.call(ana, "GET", "/api/two-factor")).body.data).toHaveLength(1);

  const done = await server.passwordGrant(device, ana, ids);
  expect(done.status, JSON.stringify(done.body)).toBe(200);
  expect(done.body.TwoFactorToken, "the token this device is known by").toHaveLength(43);
  const as = { token: done.body.access_token as string };
  expect((await server.api.call(as, "GET", "/api/two-factor")).body.data).toEqual([]);
  expect((await server.api.call(ana, "GET", "/api/accounts/profile")).status, "her other session").toBe(401);
  await waitForMessage(ana.email, /Two-step login was turned off/);
  // Once; and from now on the master password signs in as for anyone
  // without two-step login.
  expect((await server.passwordGrant(device, ana, ids)).status).toBe(400);
  expect((await server.passwordGrant(newDevice(), ana)).status).toBe(200);
});

test("Cancel from a signed-in device or the email stops it", async () => {
  const ben = await server.person("lost-ben");
  await server.api.giveAuthenticator(ben);
  const device = newDevice();
  for (const how of ["device", "email"]) {
    const { ids, id } = await begin(ben, device);
    const canceled =
      how === "device"
        ? await server.api.call(ben, "POST", `/api/keykeeper/recovery/requests/${id}/cancel`)
        : await server.api.call(null, "POST", "/api/keykeeper/recovery/cancel-by-email", {
            token: linkToken(await waitForMessage(ben.email, /getting past your second step/), "recovery-cancel"),
          });
    expect(canceled.status, `${how}: ${JSON.stringify(canceled.body)}`).toBe(200);
    expect(said(await server.passwordGrant(device, ben, ids)), how).toBe(
      "This was canceled from one of your devices or your email.",
    );
  }
  const told = await waitForMessage(ben.email, /was canceled/);
  expect(told.text).toContain("Someone knows your master password. Change it.");
  expect((await server.api.call(ben, "GET", "/api/two-factor")).body.data).toHaveLength(1);
});

test("a wrong code by email starts nothing, and an account without two-step login has none to lose", async () => {
  const cleo = await server.person("lost-cleo");
  const plain = await server.passwordGrant(newDevice(), cleo, START);
  expect(plain.status, "it signs in as it always did").toBe(200);
  await server.api.giveAuthenticator(cleo);
  const device = newDevice();
  const asked = stage(await server.passwordGrant(device, cleo, START), "email");
  const ids = { keykeeperRecoveryId: asked.id, keykeeperRecoveryToken: asked.token };
  const right = await emailedCode(cleo.email, /^Your code to recover your second step/);
  const wrong = right === "00000000" ? "11111111" : "00000000";
  const refused = await server.passwordGrant(device, cleo, { ...ids, keykeeperRecoveryEmailCode: wrong });
  expect(said(refused)).toBe("That code didn't work. Check the email and try again.");
  expect((await server.waiting(cleo)).data).toEqual([]);
  stage(await server.passwordGrant(device, cleo, { ...ids, keykeeperRecoveryEmailCode: right }), "waiting");
});

test("someone an organization requires two-step login of can't skip it, here or with the recovery code", async () => {
  const owner = await server.person("lost-owner");
  const dana = await server.person("lost-dana");
  const name = `Acme Dental ${owner.userId.slice(0, 4)}`;
  const org = await server.api.organization(owner, name);
  await joinByEmail(server.api, owner, org, name, dana, { type: 1 });
  await server.api.giveAuthenticator(owner);
  await server.api.giveAuthenticator(dana);
  const required = await server.api.call(owner, "PUT", `/api/keykeeper/organizations/${org}/admin-two-step`, {
    required: true,
    masterPasswordHash: owner.password,
  });
  expect(required.status, JSON.stringify(required.body)).toBe(200);

  // She has a two-step recovery code, and another owner could help her. The
  // code needs her master password, so only where she proved it is it named.
  const cant = `${name} requires two-step login, so it can't be skipped.`;
  expect(said(await server.passwordGrant(newDevice(), dana, START))).toBe(
    `${cant} Use your two-step recovery code, or ask an owner of ${name} for help.`,
  );
  expect(said(await server.codeGrant(newDevice(), dana.email, dana.code.proof, START))).toBe(
    `${cant} Ask an owner of ${name} for help.`,
  );
  // The recovery code itself works for her, with the second step.
  const asked = await server.codeGrant(newDevice(), dana.email, dana.code.proof);
  expect(asked.body.KeykeeperRecovery).toEqual({ stage: "second-step", lostSecondStep: false });
  expect(asked.body.TwoFactorProviders).toEqual(["0"]);
});

test("an owner whose own company requires two-step login waits as anyone does, 7 days at least, and sets it up again before anything opens", async () => {
  const olive = await server.person("lost-olive");
  const omar = await server.person("lost-omar");
  const name = `Acme Dental ${olive.userId.slice(0, 4)}`;
  const org = await server.api.organization(olive, name);
  await joinByEmail(server.api, olive, org, name, omar, { type: 0 });
  for (const owner of [olive, omar]) {
    await server.api.giveAuthenticator(owner);
  }
  const required = await server.api.call(olive, "PUT", `/api/keykeeper/organizations/${org}/admin-two-step`, {
    required: true,
    masterPasswordHash: olive.password,
  });
  expect(required.status, JSON.stringify(required.body)).toBe(200);
  // Security, "Getting back in" says the least she waits, and for whom.
  const settings = await server.api.call(olive, "GET", "/api/keykeeper/recovery");
  expect(settings.body.waits.secondStep).toMatchObject({ hours: 168, atLeast: { hours: 168, requiredBy: [name] } });

  // The new-device check on, as in production, from here.
  await server.stop();
  await server.start({ KK_NEW_DEVICE: "1", KK_EVENTS: "1" });

  const device = newDevice();
  const { ids, started, id } = await begin(olive, device);
  expect(RecoveryServer.hours(started)).toBe(7 * 24);
  await waitForMessage(olive.email, /Someone is getting past your second step/);
  const told = await waitForMessage(omar.email, /is getting past a lost second step/);
  expect(told.subject).toContain(`An owner of ${name} is getting past a lost second step`);
  expect(told.text).toContain(olive.email);
  expect(told.text).toContain(`You can also revoke their access in Members for ${name}`);
  // Nothing opens before the wait is over.
  await server.age(id, 7 * 24 - 1);
  stage(await server.passwordGrant(device, olive, ids), "waiting");
  await server.age(id, 2);

  const expectSetup = (answer: Awaited<ReturnType<typeof server.passwordGrant>>) => {
    expect(answer.status, JSON.stringify(answer.body)).toBe(400);
    expect(answer.body.KeykeeperTwoStepSetup, JSON.stringify(answer.body)).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(answer.body).not.toHaveProperty("access_token");
    return answer.body.KeykeeperTwoStepSetup as string;
  };
  const done = await server.passwordGrant(device, olive, ids);
  const setup = expectSetup(done);
  expect(done.body.TwoFactorToken, "the token this device is known by").toHaveLength(43);
  expect((await server.api.call(olive, "GET", "/api/accounts/profile")).status, "her other session").toBe(401);
  expect((await server.api.call({ token: setup }, "GET", "/api/sync")).status, "the vault stays closed").toBe(401);

  // Given up halfway, the same device comes back to the same place.
  const known = { twoFactorProvider: "5", twoFactorToken: done.body.TwoFactorToken as string };
  const again = expectSetup(await server.passwordGrant(device, olive, known));
  const key = await server.api.turnOnAuthenticator({ token: again }, olive.password);
  const asked = await server.passwordGrant(device, olive, known);
  expect(asked.body.TwoFactorProviders, JSON.stringify(asked.body)).toEqual(["0"]);
  const signedIn = await server.passwordGrant(device, olive, {
    twoFactorProvider: "0",
    twoFactorToken: totp(key, Date.now() + 30_000),
  });
  expect(signedIn.status, JSON.stringify(signedIn.body)).toBe(200);

  // The company's event log says it started and finished, each once.
  const now = Date.now();
  const range = `start=${new Date(now - 3_600_000).toISOString()}&end=${new Date(now + 3_600_000).toISOString()}`;
  const as = { token: signedIn.body.access_token as string };
  const log = await server.api.call(as, "GET", `/api/organizations/${org}/events?${range}`);
  expect(log.status, JSON.stringify(log.body)).toBe(200);
  const types = (log.body.data as { type: number }[]).map((event) => event.type).filter((type) => type >= 1592 && type <= 1594);
  expect(types.sort()).toEqual([1592, 1594]);
});
