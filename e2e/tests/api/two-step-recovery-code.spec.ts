// The two-step recovery code, kept only as a hash (DESIGN.md, "Two-step login
// at sign-up"): the server keeps "h1." and the base64 of SHA-256 of
// "passbundle two-step recovery code v1", a zero byte, and the code with its
// spaces, tabs, line breaks, and hyphens taken out and its letters lowercased.
// The code is shown only by the answer that makes it: turning on the first
// two-step method, or "Make a new recovery code" (POST
// /api/two-factor/get-recover), which asks for the master password and
// replaces the old one. Signing in with it works as before, and turns two-step
// login off. And the admin page has no "Remove 2FA" (DESIGN.md, "A lost second
// step"): nobody who runs the server turns someone's two-step login off.
// The setup session's code is in two-step-for-admins.spec.ts.
import { type ChildProcess, spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { type APIRequestContext, expect, test } from "@playwright/test";

import { twoStepAdminServerPort } from "../../paths.mjs";

import { type Account, Api, type Result, serverDatabase, totp } from "./support";

// Each change checks the master password the way a sign-in does (600,000
// rounds of PBKDF2 on the server, slow in its debug build).
test.describe.configure({ timeout: 120_000 });

const e2eDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

/** The code's canonical form, as DESIGN.md gives it. */
const canonical = (typed: string) => typed.replace(/[ \t\n\r-]/g, "").toLowerCase();

/** What the server keeps for a code, worked out here on its own. */
const kept = (code: string) =>
  `h1.${createHash("sha256")
    .update(Buffer.concat([Buffer.from("passbundle two-step recovery code v1"), Buffer.from([0]), Buffer.from(canonical(code))]))
    .digest("base64")}`;

/** A code as the server makes it: 20 random bytes in base32. */
const CODE = /^[A-Z2-7]{32}$/;

const inFours = (code: string) => code.replace(/(.{4})(?!$)/g, "$1 ");

/** Turns on an authenticator app, as the web vault does, and returns the answer. */
async function turnOnAuthenticator(api: Api, as: Account): Promise<Record<string, any>> {
  const started = await api.call(as, "POST", "/api/two-factor/get-authenticator", { masterPasswordHash: as.password });
  expect(started.status, JSON.stringify(started.body)).toBe(200);
  const key = started.body.authenticator.key as string;
  const on = await api.call(as, "POST", "/api/two-factor/authenticator", {
    key,
    token: totp(key),
    userVerificationToken: started.body.userVerificationToken,
  });
  expect(on.status, JSON.stringify(on.body)).toBe(200);
  expect(on.body.authenticator.enabled).toBe(true);
  return on.body;
}

/** "Make a new recovery code", with the master password. */
async function makeNewCode(api: Api, as: Account, password = as.password): Promise<Result> {
  return api.call(as, "POST", "/api/two-factor/get-recover", { masterPasswordHash: password });
}

/** A sign-in with the two-step recovery code (provider 8), typed as given. */
async function signInWithCode(api: Api, who: Account, typed: string): Promise<Result> {
  return api.signIn(who.email, who.password, { twoFactorProvider: "8", twoFactorToken: typed });
}

function expectRefusedCode(result: Result, label: string) {
  expect(result.status, `${label}: ${JSON.stringify(result.body)}`).toBe(400);
  expect(result.body, label).not.toHaveProperty("access_token");
  expect(JSON.stringify(result.body), label).toMatch(/Two-step token is invalid/);
}

function expectSignedIn(result: Result, label: string) {
  expect(result.status, `${label}: ${JSON.stringify(result.body)}`).toBe(200);
  expect(result.body.access_token, label).toBeTruthy();
}

/** Whether the server keeps exactly this for the account (SQLite only; null on PostgreSQL). */
async function keeps(who: Account, value: string | null): Promise<boolean | null> {
  const db = await serverDatabase();
  if (!db) {
    return null;
  }
  const count =
    value === null
      ? db("SELECT COUNT(*) FROM users WHERE email = ? AND totp_recover IS NULL", who.email)
      : db("SELECT COUNT(*) FROM users WHERE email = ? AND totp_recover = ?", who.email, value);
  return count === 1;
}

test("turning on the first method shows the code once, and the server keeps only its hash", async ({ request }) => {
  const api = new Api(request);
  const ana = await api.account("two-step-code-first");
  const on = await turnOnAuthenticator(api, ana);
  const code = on.keykeeperRecoveryCode as string;
  expect(code).toMatch(CODE);

  // Only its hash, never the code in any form.
  if ((await keeps(ana, kept(code))) !== null) {
    expect(await keeps(ana, kept(code))).toBe(true);
    for (const form of [code, canonical(code), inFours(code)]) {
      expect(await keeps(ana, form), form).toBe(false);
    }
  }

  // Nothing shows it again: not the methods, the authenticator's settings,
  // the profile, or a sync.
  for (const [method, route, data] of [
    ["GET", "/api/two-factor", undefined],
    ["POST", "/api/two-factor/get-authenticator", { masterPasswordHash: ana.password }],
    ["GET", "/api/accounts/profile", undefined],
    ["GET", "/api/sync", undefined],
  ] as const) {
    const answer = await api.call(ana, method, route, data);
    expect(answer.status, `${method} ${route}: ${JSON.stringify(answer.body)}`).toBe(200);
    expect(JSON.stringify(answer.body).toLowerCase(), `${method} ${route}`).not.toContain(canonical(code));
  }

  // Turned off and on again, the code is still the one made first: that
  // answer shows none.
  const off = await api.turnOffAuthenticator(ana, ana.password);
  expect(off.status, JSON.stringify(off.body)).toBe(200);
  const again = await turnOnAuthenticator(api, ana);
  expect(again).not.toHaveProperty("keykeeperRecoveryCode");

  // It signs in, typed in fours and lowercase, and turns two-step login off,
  // as upstream's does, which forgets the code.
  expectSignedIn(await signInWithCode(api, ana, inFours(code).toLowerCase()), "the code in fours");
  const methods = await api.call(ana, "GET", "/api/two-factor");
  expect(methods.body.data, JSON.stringify(methods.body)).toEqual([]);
  if ((await keeps(ana, null)) !== null) {
    expect(await keeps(ana, null)).toBe(true);
  }
  // A method turned on again makes a new code, shown once.
  const next = await turnOnAuthenticator(api, ana);
  expect(next.keykeeperRecoveryCode).toMatch(CODE);
  expect(next.keykeeperRecoveryCode).not.toBe(code);
});

test("Make a new recovery code asks for the master password, shows the new code once, and the old one stops working", async ({
  request,
}) => {
  const api = new Api(request);
  const ben = await api.account("two-step-code-new");
  const first = (await turnOnAuthenticator(api, ben)).keykeeperRecoveryCode as string;
  expect(first).toMatch(CODE);

  // Not without a session, and not without the right master password.
  const anonymous = await api.call(null, "POST", "/api/two-factor/get-recover", { masterPasswordHash: ben.password });
  expect(anonymous.status, JSON.stringify(anonymous.body)).toBe(401);
  const wrong = await makeNewCode(api, ben, Buffer.from("not the password").toString("base64"));
  expect(wrong.status, JSON.stringify(wrong.body)).toBe(400);
  expect(wrong.body).not.toHaveProperty("code");
  if ((await keeps(ben, kept(first))) !== null) {
    expect(await keeps(ben, kept(first)), "a refused request changes nothing").toBe(true);
  }

  // Each request makes a new code, and only its hash is kept.
  const second = await makeNewCode(api, ben);
  expect(second.status, JSON.stringify(second.body)).toBe(200);
  expect(second.body.object).toBe("twoFactorRecover");
  expect(second.body.code).toMatch(CODE);
  expect(second.body.code).not.toBe(first);
  const third = await makeNewCode(api, ben);
  expect(third.status, JSON.stringify(third.body)).toBe(200);
  const code = third.body.code as string;
  expect(code).toMatch(CODE);
  expect(code).not.toBe(second.body.code);
  if ((await keeps(ben, kept(code))) !== null) {
    expect(await keeps(ben, kept(code))).toBe(true);
    expect(await keeps(ben, code)).toBe(false);
  }

  // The old ones stop working, and a refused code leaves two-step login on.
  for (const [label, old] of [
    ["the first code", first],
    ["the second code", second.body.code as string],
  ]) {
    expectRefusedCode(await signInWithCode(api, ben, old), label);
  }
  const asked = await api.signIn(ben.email, ben.password);
  expect(asked.status, JSON.stringify(asked.body)).toBe(400);
  expect(asked.body.TwoFactorProviders).toEqual(["0"]);

  // The new one works, lowercase with hyphens.
  expectSignedIn(await signInWithCode(api, ben, inFours(code).toLowerCase().replace(/ /g, "-")), "the new code");
});

test("each account's code is its own: making one changes no one else's, and one account's code signs no one else in", async ({
  request,
}) => {
  const api = new Api(request);
  const cleo = await api.account("two-step-code-cleo");
  const dev = await api.account("two-step-code-dev");
  const cleosFirst = (await turnOnAuthenticator(api, cleo)).keykeeperRecoveryCode as string;
  const devs = (await turnOnAuthenticator(api, dev)).keykeeperRecoveryCode as string;
  expect(cleosFirst).toMatch(CODE);
  expect(devs).toMatch(CODE);

  // Dev's session can't make Cleo a code, even with her master password: it
  // asks for the caller's own.
  const withHers = await makeNewCode(api, dev, cleo.password);
  expect(withHers.status, JSON.stringify(withHers.body)).toBe(400);
  const cleos = (await makeNewCode(api, cleo)).body.code as string;
  expect(cleos).toMatch(CODE);
  if ((await keeps(dev, kept(devs))) !== null) {
    expect(await keeps(dev, kept(devs)), "Dev's code as it was").toBe(true);
  }

  expectRefusedCode(await signInWithCode(api, dev, cleos), "Cleo's code for Dev");
  expectRefusedCode(await signInWithCode(api, cleo, devs), "Dev's code for Cleo");
  expectSignedIn(await signInWithCode(api, dev, devs), "Dev's own");
  expectSignedIn(await signInWithCode(api, cleo, cleos), "Cleo's own");
});

test("a code typed with anything but spaces, tabs, line breaks, and hyphens between its characters is refused, and leaves two-step login on", async ({
  request,
}) => {
  const api = new Api(request);
  const eve = await api.account("two-step-code-typed");
  const code = (await turnOnAuthenticator(api, eve)).keykeeperRecoveryCode as string;
  expect(code).toMatch(CODE);
  const half = code.length / 2;

  for (const [label, typed] of [
    ["a non-breaking space in it", `${code.slice(0, half)} ${code.slice(half)}`],
    ["a form feed in it", `${code.slice(0, half)}\f${code.slice(half)}`],
    ["31 characters", code.slice(0, 31)],
    ["a 1, which base32 doesn't have", `1${code.slice(1)}`],
    ["the hash the server keeps", kept(code)],
  ]) {
    expectRefusedCode(await signInWithCode(api, eve, typed), label);
  }

  // A tab and a line break are fine.
  expectSignedIn(
    await signInWithCode(api, eve, `${code.slice(0, 8)}\t${code.slice(8, half)}\n${code.slice(half)}`),
    "the code with a tab and a line break",
  );
});

test.describe("on a server with the admin page on", () => {
  test.use({ baseURL: `https://127.0.0.1:${twoStepAdminServerPort}` });

  let server: ChildProcess | undefined;
  let dataDir = "";
  let operator: APIRequestContext;

  test.beforeAll(async ({ playwright }) => {
    test.setTimeout(120_000);
    const adminToken = randomBytes(32).toString("base64url");
    dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "keykeeper-e2e-two-step-admin-"));
    server = spawn(process.execPath, ["server.mjs"], {
      cwd: e2eDir,
      env: {
        ...process.env,
        KK_PORT: twoStepAdminServerPort,
        KK_DATA_DIR: dataDir,
        KK_ADMIN_TOKEN: adminToken,
      },
      stdio: "ignore",
    });
    operator = await playwright.request.newContext({
      baseURL: `https://127.0.0.1:${twoStepAdminServerPort}`,
      ignoreHTTPSErrors: true,
    });
    await expect
      .poll(async () => (await operator.get("/alive").catch(() => null))?.status() ?? 0, { timeout: 60_000 })
      .toBe(200);
    const signedIn = await operator.post("/admin", { form: { token: adminToken } });
    expect(signedIn.status(), "the operator's sign-in to the admin page").toBe(200);
  });

  test.afterAll(async () => {
    await operator?.dispose();
    if (server) {
      const exited = new Promise((resolve) => server!.once("exit", resolve));
      server.kill("SIGTERM");
      await exited;
    }
    fs.rmSync(dataDir, { recursive: true, force: true });
  });

  test("the admin page has no Remove 2FA, and its old route turns nobody's two-step login off", async ({ request }) => {
    const api = new Api(request);
    const fay = await api.account("two-step-code-admin");
    const code = (await turnOnAuthenticator(api, fay)).keykeeperRecoveryCode as string;
    expect(code).toMatch(CODE);

    // The page lists her with two-step login on, and offers nothing to turn
    // it off, in the page or its script.
    const page = await operator.get("/admin/users/overview");
    expect(page.status()).toBe(200);
    const html = await page.text();
    expect(html).toContain(fay.email);
    expect(html).toContain("Deauthorize sessions");
    expect(html).not.toMatch(/remove-?2fa|Remove all 2FA/i);
    const script = await operator.get("/vw_static/admin_users.js");
    expect(script.status()).toBe(200);
    expect(await script.text()).not.toMatch(/remove-?2fa/i);

    // Upstream's route, called as its button did, isn't there.
    const removed = await operator.post(`/admin/users/${fay.userId}/remove-2fa`, { data: {} });
    expect(removed.status(), await removed.text()).toBe(404);

    // Her two-step login is as it was, and her code still works.
    const asked = await api.signIn(fay.email, fay.password);
    expect(asked.status, JSON.stringify(asked.body)).toBe(400);
    expect(asked.body.TwoFactorProviders).toEqual(["0"]);
    expectSignedIn(await signInWithCode(api, fay, code), "her code");
  });
});
