// Recovery helpers (DESIGN.md, "Recovery helpers (D47.6, D49)"), through the
// server's own endpoints with real keys: a helper key added with the master
// password and its notice, naming a helper by email, accepting, the bound
// comparison that confirms a helper with real six digits (each side keeps the
// inputs it takes before sending its own nonce), the helper's pin, confirming
// with real halves wrapped to the helping device's key, the person's list and
// its counter, replacing a helper key, and removing a helper. Refused: a web
// vault session, a helper key without the master password, a reveal that
// doesn't match its commitment, confirming before the pin, a wrap to another
// key, a list at the wrong counter, a fourth helping device, a sixth helper,
// Strict, MSP staff, and a server without the seal key or email.
import { randomBytes, randomUUID } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { expect, test } from "@playwright/test";

import { recoveryHelpersServerPort } from "../../paths.mjs";
import { waitForMessage } from "../mail/mailbox";
import { commitment, type Comparison, halves, list, numberOnScreen, openHalf, pin } from "../support/recovery-helpers";
import { newDevice, type Person, RecoveryServer, said } from "../support/recovery-server";
import { hybridKeyPair } from "../support/vault-crypto";

import { type Result } from "./support";

const server = new RecoveryServer(recoveryHelpersServerPort);
const helping = "/api/keykeeper/helping";
const recovery = "/api/keykeeper/recovery";
const helpers = recovery + "/helpers";
let folder: string;
let file: string;

test.describe.configure({ timeout: 180_000, mode: "serial" });
test.beforeAll(async () => {
  folder = fs.mkdtempSync(path.join(os.tmpdir(), "helper-key-"));
  file = path.join(folder, "secret");
  fs.writeFileSync(file, randomBytes(32).toString("base64") + "\n", { mode: 0o600 });
  await server.start({ KK_RECOVERY_SEAL_KEY_FILE: file });
});
test.afterAll(async () => {
  await server.end();
  if (folder) fs.rmSync(folder, { recursive: true, force: true });
});

function ok(answer: Result) {
  expect(answer.status, JSON.stringify(answer.body)).toBe(200);
  return answer.body;
}

function refused(answer: Result, reason?: string) {
  expect(answer.status, JSON.stringify(answer.body)).toBe(400);
  if (reason) expect(said(answer)).toContain(reason);
}

async function extension(person: Person) {
  const device = newDevice("3");
  const token = ok(await server.passwordGrant(device, person, { client_id: "browser" })).access_token as string;
  return { ...person, token, device: device.id };
}

async function entry(who: Person, route: string): Promise<Comparison> {
  const rows = ok(await server.api.call(who, "GET", route)).entries;
  expect(rows).toHaveLength(1);
  return rows[0];
}

test("both confirmations and the original half open as in the vectors", () => {
  const vectors = JSON.parse(fs.readFileSync(new URL("../../../docs/vectors/recovery-helpers-v1.json", import.meta.url), "utf8"));
  const key = (hash: string) => vectors.keys.find((item: { sha256: string }) => item.sha256 === hash);
  for (const c of vectors.confirms) {
    const comparison = {
      ...c, id: c.entryId, personKey: key(c.personKeySha256).publicKey, comparisonKey: key(c.helperKeySha256).publicKey,
    };
    expect(numberOnScreen(comparison)).toBe(c.number);
    const original = vectors.entries[0];
    if (c.helperKeySha256 === original.helperKeySha256) {
      const pair = hybridKeyPair(Buffer.from(key(c.helperKeySha256).seed, "hex"));
      expect(openHalf(comparison, pair, original.helperHalfWrap.wrap)).toEqual(Buffer.from(original.helperHalf, "hex"));
    }
  }
});

test("a helper accepts, reads six digits, pins the person and opens only the helping device's half", async () => {
  const web = await server.person("ana");
  const ana = await extension(web);
  const ben = await extension(await server.person("ben"));
  const pair = hybridKeyPair();
  const publicKey = pair.publicKey.toString("base64");
  const api = server.api;
  const putKey = (data: object) => api.call(ben, "PUT", helping + "/keys/" + ben.device, data);
  refused(await putKey({ publicKey }));
  refused(await putKey({ publicKey, masterPasswordHash: ana.password }));
  ok(await putKey({ publicKey, masterPasswordHash: ben.password }));
  const added = await waitForMessage(ben.email, /A helper key was added/);
  expect(added.text).toContain("If that wasn't you, remove it.");
  expect(ok(await api.call(ben, "GET", helping)).keys[0]).toMatchObject({ publicKey, deviceId: ben.device });

  refused(await api.call(web, "POST", helpers, { email: ben.email }), "PassBundle app or the browser extension");
  refused(await api.call(ana, "POST", helpers, { email: ana.email }));
  expect(ok(await api.call(ana, "POST", helpers, { email: ben.email }))).toEqual({ message: "Invitation sent" });
  const invite = await waitForMessage(ben.email, /invitation to help/);
  expect(invite.text).toContain("never on a web page");
  const { id } = await entry(ben, helping);
  expect(await entry(web, helpers)).toMatchObject({ id, helperId: null, status: "invited" });
  const side = helping + "/" + id;
  const own = helpers + "/" + id;
  expect(ok(await api.call(ben, "POST", side + "/accept"))).toEqual({ id });

  const round = 1;
  const secret = randomBytes(32);
  const first = { round, publicKey, commitment: commitment(id, round, pair.publicKey, secret) };
  ok(await api.call(ben, "POST", side + "/compare", first));
  refused(await api.call(ben, "POST", side + "/compare", first));
  const kept = await entry(ana, helpers);
  expect(kept).toMatchObject({ comparisonKey: publicKey, commitment: first.commitment, helperId: ben.userId });
  const personNonce = randomBytes(32).toString("base64");
  ok(await api.call(ana, "POST", own + "/compare", { round, personNonce }));
  refused(await api.call(ana, "POST", own + "/compare", { round, personNonce }));
  const onPhone = await entry(ben, helping);
  expect(onPhone.personNonce).toBe(personNonce);
  const reveal = (nonce: Buffer) => api.call(ben, "POST", side + "/compare", { round, helperNonce: nonce.toString("base64") });
  refused(await reveal(randomBytes(32)));
  ok(await reveal(secret));
  const shown = numberOnScreen({
    ...onPhone, helperId: ben.userId, helperEmail: ben.email, comparisonKey: publicKey, helperNonce: secret.toString("base64"),
  });
  const checked = {
    ...kept, personId: ana.userId, personEmail: ana.email, personKey: ana.kem.publicKey.toString("base64"),
    personNonce, helperNonce: (await entry(ana, helpers)).helperNonce,
  };
  expect(shown).toMatch(/^\d{6}$/);
  expect(numberOnScreen(checked)).toBe(shown);

  const copy = pin(onPhone, pair);
  const split = halves(ana, checked);
  const masterPasswordHash = ana.password;
  const saved = list(ana, 1, [checked]);
  const confirm = (extra: object = {}) =>
    api.call(ana, "POST", own + "/confirm", { masterPasswordHash, round, ...saved, ...split.send, ...extra });
  refused(await confirm(), "couldn't save");
  ok(await api.call(ben, "PUT", side + "/pin", { round, pin: copy }));
  const wrong = halves(ana, { ...checked, comparisonKey: hybridKeyPair().publicKey.toString("base64") });
  refused(await confirm(wrong.send), "current key");
  refused(await confirm({ helperListCounter: 2 }));
  refused(await confirm({ masterPasswordHash: ben.password }));
  expect(ok(await api.call(ana, "GET", recovery))).toMatchObject({ helperList: null, helperListCounter: 0 });
  ok(await confirm());
  expect(ok(await api.call(web, "GET", recovery))).toMatchObject(saved);
  const helped = ok(await api.call(ben, "GET", helping)).entries[0];
  expect(helped).toMatchObject({ pin: copy, status: "confirmed", helperHalfWrap: split.send.helperHalfWrap });
  expect(openHalf(checked, pair, helped.helperHalfWrap)).toEqual(split.helper);
  for (const column of ["server_half_sealed", "approval_key_sealed"]) {
    expect(await server.read(`SELECT ${column} FROM keykeeper_recovery_helpers WHERE uuid = ?`, id)).toMatch(/^v2\./);
  }
  for (const field of ["serverHalf", "approvalKey", "serverHalfSealed", "approvalKeySealed", "keyWrap"]) {
    expect(helped).not.toHaveProperty(field);
  }
  const update = (n: number) => api.call(ana, "PUT", recovery + "/helper-list", {
    masterPasswordHash, ...list(ana, n, [checked]), halves: [],
  });
  refused(await update(1));
  refused(await update(3));
  ok(await update(2));
  const replacement = hybridKeyPair().publicKey.toString("base64");
  ok(await putKey({ publicKey: replacement, masterPasswordHash: ben.password }));
  expect(await entry(ana, helpers)).toMatchObject({ helperKey: replacement, status: "checkAgain", needsNewHalves: true });
  expect(await entry(ben, helping)).toMatchObject({ pin: null, helperHalfWrap: null });
  refused(await confirm(list(ana, 3, [checked])));
  refused(await api.call(ana, "DELETE", own, list(ana, 2, [])));
  ok(await api.call(ana, "DELETE", own, list(ana, 3, [])));
  expect(ok(await api.call(ben, "GET", helping)).entries).toEqual([]);
  expect(ok(await api.call(ana, "GET", recovery)).helperListCounter).toBe(3);

  for (let i = 2; i <= 4; i++) {
    const other = await extension(ben);
    const answer = await api.call(other, "PUT", helping + "/keys/" + other.device, {
      masterPasswordHash: ben.password, publicKey: hybridKeyPair().publicKey.toString("base64"),
    });
    if (i === 4) refused(answer, "three devices");
    else ok(answer);
  }
});

test("five named helpers, Strict, MSP staff and servers without a seal or email", async () => {
  const ana = await extension(await server.person("ada"));
  const strict = await extension(await server.strictPerson("strict"));
  const staff = await extension(await server.person("staff"));
  const invite = (from: Person, email: string) => server.api.call(from, "POST", helpers, { email });
  refused(await invite(strict, ana.email), "Strict");
  await server.api.msp(staff, "Staff");
  // An MSP staff member's address gets the same answer as any other, and
  // they can't accept; nor can they name helpers of their own.
  expect(ok(await invite(ana, staff.email))).toEqual({ message: "Invitation sent" });
  const offered = await entry(staff, helping);
  refused(await server.api.call(staff, "POST", `${helping}/${offered.id}/accept`), "MSP staff");
  refused(await invite(staff, ana.email), "MSP staff");
  for (let i = 0; i < 4; i++) {
    const email = randomUUID() + "@recovery.example.test";
    expect(ok(await invite(ana, email))).toEqual({ message: "Invitation sent" });
    expect((await waitForMessage(email, /invitation to help/)).text).toContain("wants you as a helper");
  }
  refused(await invite(ana, strict.email), "five helpers");
  await server.stop();
  await server.start({ KK_RECOVERY_SEAL_KEY_FILE: "" });
  refused(await invite(ana, strict.email), "Helpers aren't set up on this server.");
  await server.stop();
  await server.start({ KK_RECOVERY_SEAL_KEY_FILE: file, KK_MAIL: "0" });
  refused(await invite(ana, strict.email), "can't send email");
});
