// Getting back in on a server that sends no email (DESIGN.md, "A server that
// sends no email"): the recovery code works without its code by email, with
// the second step that counts and the wait; a lost second step, and "I lost
// my second step too", are refused with why; the admin page says so at the top
// of every page; and a server that stops sending email cancels what needed
// it, and says so on every device of each account with a request going.
import { randomBytes } from "node:crypto";

import { expect, test } from "@playwright/test";

import { noEmailRecoveryServerPort } from "../../paths.mjs";
import { openWrap } from "../support/recovery-code";
import { emailedCode, newDevice, RecoveryServer, said, stage } from "../support/recovery-server";

test.describe.configure({ timeout: 180_000 });

const NO_EMAIL =
  "This server can't send email, so these ways back aren't available here. Use your recovery code, or ask whoever runs this server to set up email.";
const START = { keykeeperLostSecondStep: "start" };

const adminToken = randomBytes(32).toString("base64url");
const withoutEmail = { KK_MAIL: "0", KK_ADMIN_TOKEN: adminToken };

const server = new RecoveryServer(noEmailRecoveryServerPort);
// It sends email first, then stops: its last test is of that.
test.beforeAll(() => server.start());
test.afterAll(() => server.end());

test("a server that stops sending email cancels what needs it, and the recovery code goes on without", async () => {
  // While it sends email: a lost second step and a recovery code, both waiting.
  const ana = await server.person("stops-ana");
  await server.api.giveAuthenticator(ana);
  const asked = stage(await server.passwordGrant(newDevice(), ana, START), "email");
  const lostDevice = { keykeeperRecoveryId: asked.id, keykeeperRecoveryToken: asked.token };
  expect(asked.emailTo).toContain("@");
  const ben = await server.person("stops-ben");
  const device = newDevice();
  const first = stage(await server.codeGrant(device, ben.email, ben.code.proof), "email");
  const ids = { keykeeperRecoveryId: first.id, keykeeperRecoveryToken: first.token };
  const code = await emailedCode(ben.email);
  stage(await server.codeGrant(device, ben.email, ben.code.proof, { ...ids, keykeeperRecoveryEmailCode: code }), "waiting");
  // Hers waits too, so its canceling is told.
  const hers = await emailedCode(ana.email, /^Your code to recover your second step/);
  const again = newDevice();
  const second = stage(await server.passwordGrant(again, ana, START), "email");
  expect(hers).toMatch(/^\d{8}$/);
  const newest = await emailedCode(ana.email, /^Your code to recover your second step/);
  stage(
    await server.passwordGrant(again, ana, {
      keykeeperRecoveryId: second.id,
      keykeeperRecoveryToken: second.token,
      keykeeperRecoveryEmailCode: newest,
    }),
    "waiting",
  );
  expect((await server.waiting(ana)).notice).toBeNull();

  await server.stop();
  await server.start(withoutEmail);

  await expect.poll(async () => (await server.waiting(ana)).data, { timeout: 15_000 }).toEqual([]);
  const stopped =
    "This server stopped sending email, so helpers and recovering a lost second step are off until it does. Your recovery code still works.";
  expect((await server.waiting(ana)).notice).toBe(stopped);
  // On every device: a second session hears it as the first did.
  const other = { token: await server.api.logIn(ana.email, ana.password) };
  for (const as of [ana, other]) {
    const profile = await server.api.call(as, "GET", "/api/accounts/profile");
    expect(profile.body.keykeeperEmailStopped).toBe(true);
  }
  expect(said(await server.passwordGrant(newDevice(), ana, { ...lostDevice }))).toBe("This request has ended. Start again.");

  // His recovery code's request goes on, and he hears that email stopped too.
  expect((await server.waiting(ben)).data).toEqual([expect.objectContaining({ id: first.id })]);
  expect((await server.waiting(ben)).notice).toBe(stopped);
  expect((await server.api.call(ben, "GET", "/api/accounts/profile")).body.keykeeperEmailStopped).toBe(true);
  await server.age(first.id, 73);
  const released = await server.codeGrant(device, ben.email, ben.code.proof, ids);
  expect(released.status, JSON.stringify(released.body)).toBe(200);
  expect(openWrap(ben.code.words, released.body.KeykeeperRecovery.wrap).equals(ben.userKey)).toBe(true);
});

test("the recovery code needs no code by email, and a lost second step is refused with why", async () => {
  expect((await server.api.call(null, "GET", "/api/config")).body.keykeeper).toEqual({
    sendsEmail: false,
    newDeviceCheck: false,
  });
  const cleo = await server.person("no-email-cleo");
  const device = newDevice();
  const started = stage(await server.codeGrant(device, cleo.email, cleo.code.proof), "waiting");
  expect(RecoveryServer.hours(started)).toBe(72);
  expect(started.token).toHaveLength(43);
  expect((await server.waiting(cleo)).data, "every device is told").toEqual([
    expect.objectContaining({ id: started.id, kind: "code" }),
  ]);
  await server.age(started.id, 73);
  const released = await server.codeGrant(device, cleo.email, cleo.code.proof, {
    keykeeperRecoveryId: started.id,
    keykeeperRecoveryToken: started.token,
  });
  expect(released.status, JSON.stringify(released.body)).toBe(200);

  await server.api.giveAuthenticator(cleo);
  expect(said(await server.passwordGrant(newDevice(), cleo, START))).toBe(NO_EMAIL);
  expect(said(await server.codeGrant(newDevice(), cleo.email, cleo.code.proof, START))).toBe(NO_EMAIL);
  const asked = await server.codeGrant(newDevice(), cleo.email, cleo.code.proof);
  expect(asked.body.KeykeeperRecovery).toEqual({ stage: "second-step", lostSecondStep: false });
});

test("the admin page says what's off, at the top of every page", async ({ playwright }) => {
  const operator = await playwright.request.newContext({
    baseURL: `https://127.0.0.1:${noEmailRecoveryServerPort}`,
    ignoreHTTPSErrors: true,
  });
  expect((await operator.post("/admin", { form: { token: adminToken } })).status()).toBe(200);
  for (const page of ["/admin", "/admin/users/overview", "/admin/organizations/overview", "/admin/sites/overview"]) {
    const html = (await (await operator.get(page)).text()).replace(/&#x27;|&#39;/g, "'");
    expect(html, page).toContain(
      "Email isn't set up, so account recovery is limited. Nobody can name or ask a helper or recover a lost second step, and the recovery code works without its emailed code. Set up email (the SMTP settings) to turn these on.",
    );
  }
  await operator.dispose();
});
