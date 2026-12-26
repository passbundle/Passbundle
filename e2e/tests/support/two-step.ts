// Two-step login for tests whose people run an organization or an MSP
// (DESIGN.md, "Two-step login for admins"). A Business organization's owners
// and admins and every MSP's staff need an authenticator app, a security key
// or passkey, or Duo; without one, the web vault they have open and their next
// sign-in only set one up, and their other sessions end. These helpers give an account made in
// the web vault an authenticator app, as such a person would, and answer the
// web vault's and the extension's two-step login with its codes.
import { argon2Sync, createHash, pbkdf2Sync, randomUUID } from "node:crypto";

import { type APIRequestContext, expect, type Page } from "@playwright/test";

import { totp } from "../api/support";
import { waitForMessage } from "../mail/mailbox";

/** Each account's authenticator key, and the last 30-second step it used. */
const authenticators = new Map<string, { key: string; lastStep: number }>();

const stepOf = (ms: number) => Math.floor(ms / 30_000);

/**
 * The master password's hash as the apps send it: the master key from the
 * account's own KDF settings (its prelogin), then one more round of
 * PBKDF2-SHA256 salted with the password. The master key is PBKDF2-SHA256 of
 * the password salted with the email, or Argon2id salted with the email's
 * SHA-256, which the web vault makes new accounts with (64 MiB, 6 passes, 4
 * lanes: DESIGN.md, "Password KDFs").
 */
export async function masterPasswordHash(
  request: APIRequestContext,
  user: { email: string; password: string },
): Promise<string> {
  const email = user.email.trim().toLowerCase();
  const prelogin = await request.post("/identity/accounts/prelogin", { data: { email } });
  expect(prelogin.status(), await prelogin.text()).toBe(200);
  const kdf = await prelogin.json();
  expect([0, 1], "PBKDF2 or Argon2id").toContain(kdf.kdf);
  const masterKey =
    kdf.kdf === 0
      ? pbkdf2Sync(user.password, email, kdf.kdfIterations, 32, "sha256")
      : argon2Sync("argon2id", {
          message: Buffer.from(user.password, "utf8"),
          nonce: createHash("sha256").update(email, "utf8").digest(),
          parallelism: kdf.kdfParallelism,
          tagLength: 32,
          memory: kdf.kdfMemory * 1024,
          passes: kdf.kdfIterations,
        });
  return pbkdf2Sync(masterKey, user.password, 1, 32, "sha256").toString("base64");
}

/**
 * Turns on an authenticator app for an account made in the web vault, over
 * the API with a session of the test's own (or, if the account already needs
 * it, the setup session its sign-in gets). Its web vault sessions go on as
 * before.
 */
export async function giveAuthenticator(
  request: APIRequestContext,
  user: { email: string; password: string },
): Promise<string> {
  const hash = await masterPasswordHash(request, user);
  const signIn = await request.post("/identity/connect/token", {
    form: {
      grant_type: "password",
      username: user.email,
      password: hash,
      scope: "api offline_access",
      client_id: "web",
      deviceType: "10",
      deviceIdentifier: randomUUID(),
      deviceName: "e2e-authenticator",
    },
  });
  const body = await signIn.json();
  const token = (body.access_token ?? body.KeykeeperTwoStepSetup) as string | undefined;
  expect(token, JSON.stringify(body)).toBeTruthy();
  const headers = { Authorization: `Bearer ${token}` };
  const started = await request.post("/api/two-factor/get-authenticator", {
    headers,
    data: { masterPasswordHash: hash },
  });
  expect(started.status(), await started.text()).toBe(200);
  const answer = await started.json();
  const key = answer.authenticator.key as string;
  const now = Date.now();
  const on = await request.post("/api/two-factor/authenticator", {
    headers,
    data: { key, token: totp(key, now), userVerificationToken: answer.userVerificationToken },
  });
  expect(on.status(), await on.text()).toBe(200);
  authenticators.set(user.email.toLowerCase(), { key, lastStep: stepOf(now) });
  return key;
}

/**
 * Turns on email codes for an account made in the web vault, on the server
 * that sends email (`request`'s), as upstream's two-step login settings do
 * it: the code comes from the mail catcher. Its web vault sessions go on.
 * For the nudge to a stronger method (DESIGN.md, "A nudge for everyone
 * else").
 */
export async function giveEmailCodes(
  request: APIRequestContext,
  user: { email: string; password: string },
): Promise<void> {
  const hash = await masterPasswordHash(request, user);
  const signIn = await request.post("/identity/connect/token", {
    form: {
      grant_type: "password",
      username: user.email,
      password: hash,
      scope: "api offline_access",
      client_id: "web",
      deviceType: "10",
      deviceIdentifier: randomUUID(),
      deviceName: "e2e-email-codes",
    },
  });
  const body = await signIn.json();
  expect(body.access_token, JSON.stringify(body)).toBeTruthy();
  const headers = { Authorization: `Bearer ${body.access_token}` };
  const started = await request.post("/api/two-factor/get-email", {
    headers,
    data: { masterPasswordHash: hash },
  });
  expect(started.status(), await started.text()).toBe(200);
  const userVerificationToken = (await started.json()).userVerificationToken;
  const sent = await request.post("/api/two-factor/send-email", {
    headers,
    data: { email: user.email, userVerificationToken },
  });
  expect(sent.status(), await sent.text()).toBe(200);
  const message = await waitForMessage(user.email, /Login Verification Code/);
  const code = /code is: (\d+)/.exec(message.text)?.[1];
  expect(code, `a code in: ${message.text}`).toBeTruthy();
  const on = await request.put("/api/two-factor/email", {
    headers,
    data: { email: user.email, token: code, userVerificationToken },
  });
  expect(on.status(), await on.text()).toBe(200);
}

/**
 * A code the server hasn't seen from this account's authenticator: it takes
 * the current 30-second step's or the next one's, each once, so after two
 * sign-ins in one step this waits for the next.
 */
export async function nextCode(email: string): Promise<string> {
  const entry = authenticators.get(email.toLowerCase());
  expect(entry, `an authenticator for ${email}`).toBeTruthy();
  await expect
    .poll(() => stepOf(Date.now()) + 1 > entry!.lastStep, { timeout: 35_000, intervals: [1_000] })
    .toBe(true);
  const step = Math.max(stepOf(Date.now()), entry!.lastStep + 1);
  entry!.lastStep = step;
  return totp(entry!.key, step * 30_000 + 1_000);
}

/** Whether the tests gave this account an authenticator app. */
export function hasAuthenticator(email: string): boolean {
  return authenticators.has(email.toLowerCase());
}

/** Answers the web vault's or the extension's two-step login page with the next code. */
export async function answerTwoStep(page: Page, email: string) {
  await page.waitForURL(/#\/2fa/);
  await page.getByRole("textbox", { name: /Verification code/ }).fill(await nextCode(email));
  await page.getByRole("button", { name: "Continue" }).click();
}
