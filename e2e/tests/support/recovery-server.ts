// A test server of their own for the tests of getting back into an account
// (DESIGN.md, "Getting back into a personal account"): it sends email to the
// mail catcher unless told otherwise, runs the job that finishes requests
// every second, and keeps a SQLite file in either job, since the tests stand
// in for days passing in it. And what a device does there: signing up,
// starting a request, and reading its emails.
import { type ChildProcess, spawn } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { type APIRequestContext, expect, request as apiRequest } from "@playwright/test";

import { type Account, Api, type Result } from "../api/support";
import { type Message, waitForMessage } from "../mail/mailbox";

import { newRecoveryCode, type RecoveryCode, registerSigningKey, signFinish } from "./recovery-code";
import {
  encrypt,
  type HybridKeyPair,
  hybridKeyPair,
  KDF,
  masterKeys,
  rsaKeyPair,
  sealedHybridPrivateForm,
  type SymmetricKey,
} from "./vault-crypto";

const e2eDir = path.join(path.dirname(fileURLToPath(import.meta.url)), "../..");

/** The web vault in Firefox, as upstream numbers device types. */
export const FIREFOX = "10";

export type Person = Account & { userKey: SymmetricKey; kem: HybridKeyPair; code?: RecoveryCode };

export type Device = { id: string; type: string };
/** The master password of someone `person` makes, as they type it. */
export const typedPassword = (name: string) => `correct horse ${name}`;

export const newDevice = (type = FIREFOX): Device => ({ id: randomUUID(), type });

export class RecoveryServer {
  private server?: ChildProcess;
  private dataDir = "";
  http!: APIRequestContext;
  api!: Api;

  constructor(private readonly port: string) {}

  /** Starts it, on the data it has if it ran before. `env` wins over what's set here. */
  async start(env: Record<string, string> = {}) {
    this.dataDir ||= fs.mkdtempSync(path.join(os.tmpdir(), "keykeeper-e2e-recovery-"));
    this.server = spawn(process.execPath, ["server.mjs"], {
      cwd: e2eDir,
      env: {
        ...process.env,
        KK_PORT: this.port,
        KK_DATA_DIR: this.dataDir,
        KK_SQLITE: "1",
        KK_MAIL: "1",
        KK_RECOVERY_SCHEDULE: "* * * * * *",
        ...env,
      },
      stdio: "ignore",
    });
    this.http ??= await apiRequest.newContext({
      baseURL: `https://127.0.0.1:${this.port}`,
      ignoreHTTPSErrors: true,
    });
    this.api ??= new Api(this.http);
    await expect
      .poll(async () => (await this.http.get("/alive").catch(() => null))?.status() ?? 0, { timeout: 60_000 })
      .toBe(200);
  }

  async stop() {
    if (this.server) {
      const exited = new Promise((resolve) => this.server!.once("exit", resolve));
      this.server.kill("SIGTERM");
      await exited;
      this.server = undefined;
    }
  }

  async end() {
    await this.http?.dispose();
    await this.stop();
    fs.rmSync(this.dataDir, { recursive: true, force: true });
  }

  /** Runs SQL against the server's database, to stand in for time passing. */
  async sql(statement: string, ...params: (string | number)[]): Promise<number> {
    const { DatabaseSync } = await import("node:sqlite");
    const db = new DatabaseSync(path.join(this.dataDir, "db.sqlite3"));
    try {
      db.exec("PRAGMA busy_timeout = 5000");
      return Number(db.prepare(statement).run(...params).changes);
    } finally {
      db.close();
    }
  }

  /** The first value a query finds, or null. */
  async read(query: string, ...params: (string | number)[]): Promise<unknown> {
    const { DatabaseSync } = await import("node:sqlite");
    const db = new DatabaseSync(path.join(this.dataDir, "db.sqlite3"), { readOnly: true });
    try {
      return Object.values(db.prepare(query).get(...params) ?? {})[0] ?? null;
    } finally {
      db.close();
    }
  }

  /**
   * As if this many hours had passed for a request, its reminder's included,
   * and for its person's sign-ins so far, so one from before it started still
   * is: the cancel email's link refuses a device that signed in since.
   */
  async age(requestId: string, hours: number) {
    const back = `-${hours} hours`;
    const at = (column: string) => `${column} = strftime('%Y-%m-%d %H:%M:%f', ${column}, ?)`;
    const columns = ["created_at", "started_at", "ends_at", "reminder_reserved_at", "reminder_sent_at"];
    const changed = await this.sql(
      `UPDATE keykeeper_recovery_requests SET ${columns.map(at).join(", ")} WHERE uuid = ?`,
      ...columns.map(() => back),
      requestId,
    );
    expect(changed, `the request ${requestId}`).toBe(1);
    await this.sql(
      `UPDATE keykeeper_sign_in_history SET ${at("created_at")}
       WHERE user_uuid = (SELECT user_uuid FROM keykeeper_recovery_requests WHERE uuid = ?)`,
      back,
      requestId,
    );
  }

  /** The hours between a request's start and its end, as the server answers them. */
  static hours(stage: { startedAt: string; endsAt: string }): number {
    return Math.round((Date.parse(stage.endsAt) - Date.parse(stage.startedAt)) / 3_600_000);
  }

  /** Signs up, and whatever `extra` adds. The raw answer, and what the account would have. */
  async signUp(name: string, extra: (userKey: SymmetricKey) => Record<string, unknown> = () => ({})) {
    const email = `${name}-${randomUUID().slice(0, 8)}@recovery.example.test`;
    const { passwordHash, stretched } = masterKeys(email, typedPassword(name));
    const userKey = randomBytes(64) as SymmetricKey;
    const { publicKey, privateKey } = rsaKeyPair();
    const kem = hybridKeyPair();
    const verify = await this.http.post("/identity/accounts/register/send-verification-email", {
      data: { email, name, receiveMarketingEmails: false },
      headers: { Accept: "application/json" },
    });
    expect(verify.status(), await verify.text()).toBe(200);
    const finish = await this.http.post("/identity/accounts/register/finish", {
      data: {
        email,
        emailVerificationToken: await verify.json(),
        masterPasswordHash: passwordHash,
        masterPasswordHint: null,
        userSymmetricKey: encrypt(stretched, userKey),
        userAsymmetricKeys: {
          publicKey: publicKey.toString("base64"),
          encryptedPrivateKey: encrypt(userKey, privateKey),
        },
        keykeeperKemPublicKey: kem.publicKey.toString("base64"),
        keykeeperKemPrivateKey: sealedHybridPrivateForm(userKey, kem),
        ...KDF,
        ...extra(userKey),
      },
    });
    const body = await finish.json().catch(() => null);
    return { answer: { status: finish.status(), body } as Result, email, password: passwordHash, userKey, kem };
  }

  /** Signs in to a new account and gives it as a person with a session. */
  private async enter(made: { email: string; password: string; userKey: SymmetricKey; kem: HybridKeyPair }) {
    const token = await this.api.logIn(made.email, made.password);
    const profile = await this.api.call({ token }, "GET", "/api/accounts/profile");
    expect(profile.status).toBe(200);
    const { email, password, userKey, kem } = made;
    return { email, password, userKey, kem, token, userId: profile.body.id as string } satisfies Person;
  }

  /**
   * Someone with a recovery code from sign-up, signed in, whose first unlock
   * registered the user key's signing key. `words`: the code's, for a page
   * that checks them.
   */
  async person(name: string, words?: string): Promise<Person & { code: RecoveryCode }> {
    let code: RecoveryCode | undefined;
    const made = await this.signUp(name, (userKey) => {
      code = newRecoveryCode(userKey, words);
      return { keykeeperRecoveryCodeProofHash: code.proofHash, keykeeperRecoveryCodeWrap: code.wrap };
    });
    expect(made.answer.status, JSON.stringify(made.answer.body)).toBe(200);
    const person = await this.enter(made);
    await this.registerKey(person);
    return { ...person, code: code! };
  }

  /** Someone who chose Strict at sign-up, signed in, with their signing key registered. */
  async strictPerson(name: string): Promise<Person> {
    const made = await this.signUp(name, () => ({ keykeeperStrict: true }));
    expect(made.answer.status, JSON.stringify(made.answer.body)).toBe(200);
    const person = await this.enter(made);
    await this.registerKey(person);
    return person;
  }

  async registerKey(person: Person) {
    const asked = await this.api.call(person, "POST", "/api/keykeeper/user-key-signing-key/challenge");
    expect(asked.status, JSON.stringify(asked.body)).toBe(200);
    const saved = await this.api.call(person, "PUT", "/api/keykeeper/user-key-signing-key", {
      masterPasswordHash: person.password,
      ...registerSigningKey(person.userKey, person.userId, asked.body.challenge),
    });
    expect(saved.status, JSON.stringify(saved.body)).toBe(200);
  }

  /** The token endpoint, from a device. */
  async grant(device: Device, form: Record<string, string>): Promise<Result> {
    const response = await this.http.post("/identity/connect/token", {
      form: {
        scope: "api offline_access",
        client_id: "web",
        deviceType: device.type,
        deviceIdentifier: device.id,
        deviceName: "firefox",
        ...form,
      },
    });
    return { status: response.status(), body: await response.json().catch(() => null) };
  }

  codeGrant(device: Device, email: string, proof: string, extra: Record<string, string> = {}) {
    return this.grant(device, {
      grant_type: "keykeeper_recovery_code",
      username: email,
      keykeeperRecoveryProof: proof,
      ...extra,
    });
  }

  passwordGrant(device: Device, who: { email: string; password: string }, extra: Record<string, string> = {}) {
    return this.grant(device, { grant_type: "password", username: who.email, password: who.password, ...extra });
  }

  /** Finishes with a new master password, `typed` as it's typed, from the user key the device opened. */
  async finish(
    who: Pick<Person, "email" | "userId" | "userKey">,
    requestId: string,
    session: string,
    challenge: string,
    userKey = who.userKey,
  ): Promise<{ answer: Result; password: string; typed: string; code: RecoveryCode }> {
    const typed = "a whole new sentence of mine";
    const next = masterKeys(who.email, typed);
    const code = newRecoveryCode(userKey);
    const values = {
      requestId,
      masterPasswordHash: next.passwordHash,
      key: encrypt(next.stretched, userKey),
      kdf: "0:600000::",
      recoveryCodeProofHash: code.proofHash,
      recoveryCodeWrap: code.wrap,
    };
    const answer = await this.api.call({ token: session }, "POST", "/api/keykeeper/recovery/finish", {
      masterPasswordHash: values.masterPasswordHash,
      key: values.key,
      kdf: { kdfType: 0, iterations: 600_000 },
      recoveryCodeProofHash: code.proofHash,
      recoveryCodeWrap: code.wrap,
      signature: signFinish(userKey, who.userId, challenge, values),
      clientId: "web",
    });
    return { answer, password: next.passwordHash, typed, code };
  }

  /** What the account's devices are shown. */
  async waiting(as: { token: string }) {
    const list = await this.api.call(as, "GET", "/api/keykeeper/recovery/waiting");
    expect(list.status, JSON.stringify(list.body)).toBe(200);
    return list.body;
  }
}

/** The stage a step's 400 carries. */
export function stage(answer: Result, expected: string) {
  expect(answer.status, JSON.stringify(answer.body)).toBe(400);
  expect(answer.body.error).toBe("invalid_grant");
  expect(answer.body.KeykeeperRecovery?.stage, JSON.stringify(answer.body)).toBe(expected);
  return answer.body.KeykeeperRecovery;
}

/** What a refusal says. */
export const said = (answer: Result): string => answer.body?.message || answer.body?.error_description || "";

/** The 8-digit code in the newest email of its kind. */
export async function emailedCode(to: string, subject = /^Your code to /): Promise<string> {
  const message = await waitForMessage(to, subject);
  const code = /^(\d{8})$/m.exec(message.text)?.[1];
  expect(code, message.text).toBeTruthy();
  return code!;
}

/** The token after the `#` in an email's link to one of the web vault's pages. */
export function linkToken(message: Message, page: "recovery-cancel" | "recovery-sign-out" | "not-me"): string {
  const token = new RegExp(`/#/${page}\\?t=([A-Za-z0-9_-]{43})`).exec(message.text)?.[1];
  expect(token, `a ${page} link in: ${message.text}`).toBeTruthy();
  return token!;
}
