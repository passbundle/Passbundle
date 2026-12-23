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
// Strict, MSP staff, and a server without the seal key or email. Then asking
// a helper from a new device and getting back in with their approval; a
// family's owner as a member's helper until they're no longer an owner; and
// Strict turning on removing every entry, both ways.
import { randomBytes, randomUUID } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { expect, test } from "@playwright/test";

import { recoveryHelpersServerPort } from "../../paths.mjs";
import { joinByEmail, waitForMessage } from "../mail/mailbox";
import { signFinish } from "../support/recovery-code";
import {
  type Approval, approvalNumber, commitment, type Comparison, halves, handOff, list, numberOnScreen, openHalf,
  personHash, pin, proof, recover, requestCommitment,
} from "../support/recovery-helpers";
import { emailedCode, newDevice, type Person, RecoveryServer, said, stage } from "../support/recovery-server";
import { decrypt, encrypt, hybridKeyPair, masterKeys, openHybridPrivateForm } from "../support/vault-crypto";

import { encString, type Result } from "./support";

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
  for (const a of vectors.approvals) {
    const checked = { ...a, id: a.requestId, requestKey: key(a.requestKeySha256).publicKey };
    const { hash, digits } = approvalNumber(checked);
    expect(hash.toString("hex")).toBe(a.hash);
    expect(digits).toBe(a.number);
    const entry = vectors.entries.find((item: { id: string }) => item.id === a.entryId);
    const { message } = proof(entry, Buffer.from(entry.helperHalf, "hex"));
    expect(message(a.requestId, a.round, "approval", hash).mac).toBe(a.approvalMac);
    expect(message(a.requestId, a.round, "open", Buffer.from(a.commitment, "base64")).mac).toBe(a.openMac);
    expect(message(a.requestId, a.round, "wrong number", hash).mac).toBe(a.wrongNumberMac);
    expect(message(a.requestId, a.round, "deny").mac).toBe(a.denyMac);
  }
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
  refused(await api.call(ana, "DELETE", own, list(ana, 3, [])), "Invalid password");
  refused(await api.call(ana, "DELETE", own, { ...list(ana, 2, []), masterPasswordHash: ana.password }));
  ok(await api.call(ana, "DELETE", own, { ...list(ana, 3, []), masterPasswordHash: ana.password }));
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

type Helper = Person & { device: string; pair: ReturnType<typeof hybridKeyPair>; publicKey: string };

/** A helper on an extension, with a helper key for that device, added with the master password. */
async function helperWithKey(name: string): Promise<Helper> {
  const helper = await extension(await server.person(name));
  const pair = hybridKeyPair();
  const publicKey = pair.publicKey.toString("base64");
  ok(await server.api.call(helper, "PUT", helping + "/keys/" + helper.device, { publicKey, masterPasswordHash: helper.password }));
  return { ...helper, pair, publicKey };
}

const row = async (who: Person, route: string, id: string): Promise<Comparison> =>
  ok(await server.api.call(who, "GET", route)).entries.find((c: Comparison) => c.id === id);

// Each side keeps the comparison it checked, including the helper public key.
async function compareAndConfirm(ana: Person, helper: Helper, id: string, existing: Comparison[] = []) {
  const { pair, publicKey } = helper;
  const api = server.api;
  const side = helping + "/" + id;
  const own = helpers + "/" + id;
  const round = 1;
  const secret = randomBytes(32);
  const first = { round, publicKey, commitment: commitment(id, round, pair.publicKey, secret) };
  ok(await api.call(helper, "POST", side + "/compare", first));
  const kept = await row(ana, helpers, id);
  const personNonce = randomBytes(32).toString("base64");
  ok(await api.call(ana, "POST", own + "/compare", { round, personNonce }));
  const onPhone = await row(helper, helping, id);
  const helperNonce = secret.toString("base64");
  ok(await api.call(helper, "POST", side + "/compare", { round, helperNonce }));
  const reveal = await row(ana, helpers, id);
  const checked = { ...kept, personNonce, helperNonce: reveal.helperNonce, personKey: ana.kem.publicKey.toString("base64") };
  expect(numberOnScreen(checked)).toBe(numberOnScreen({ ...onPhone, helperNonce, comparisonKey: publicKey }));
  const saved = pin(onPhone, pair);
  ok(await api.call(helper, "PUT", side + "/pin", { round, pin: saved }));
  const split = halves(ana, checked);
  ok(await api.call(ana, "POST", own + "/confirm", {
    round, masterPasswordHash: ana.password, ...list(ana, existing.length + 1, [...existing, checked]), ...split.send,
  }));
  const record = await row(helper, helping, id);
  expect(record).toMatchObject({ pin: saved, status: "confirmed" });
  const half = openHalf(checked, pair, (record as Comparison & { helperHalfWrap: string }).helperHalfWrap);
  return { helper, pair, checked, half, ...proof(checked, half) };
}

async function confirmHelper(ana: Person, name: string, existing: Comparison[] = []) {
  const helper = await helperWithKey(name);
  ok(await server.api.call(ana, "POST", helpers, { email: helper.email }));
  const { id } = await entry(helper, helping);
  ok(await server.api.call(helper, "POST", helping + "/" + id + "/accept"));
  return compareAndConfirm(ana, helper, id, existing);
}

async function begin(ana: Person) {
  const device = newDevice();
  const id = randomUUID();
  const pair = hybridKeyPair();
  const secret = randomBytes(32);
  const requestKey = pair.publicKey.toString("base64");
  const commitment = requestCommitment(id, 1, pair.publicKey, secret);
  const grant = (fields: Record<string, string>) => server.grant(device, {
    grant_type: "keykeeper_recovery_helper", keykeeperRecoveryId: id, ...fields,
  });
  const { token } = stage(await grant({
    username: ana.email, keykeeperRecoveryRequestKey: requestKey, keykeeperRecoveryCommitment: commitment,
  }), "email");
  const back = (code?: string) => grant({
    keykeeperRecoveryToken: token, ...(code ? { keykeeperRecoveryEmailCode: code } : {}),
  });
  const ask = (action: string, fields: object = {}) =>
    server.api.call(null, "POST", recovery + "/requests/" + id + "/" + action, { token, ...fields });
  const path = helping + "/requests/" + id;
  const send = (who: Person, action: string, data: object) =>
    server.api.call(who, "POST", path + "/" + action, data);
  const details = async (who: Person) => ok(await server.api.call(who, "GET", path));
  const enter = async () => back(await emailedCode(ana.email));
  return { id, pair, ask, back, enter, send, details, requestKey, commitment, askerNonce: secret.toString("base64") };
}

async function compare(request: Awaited<ReturnType<typeof begin>>, ben: Awaited<ReturnType<typeof confirmHelper>>) {
  const { checked, helper, message } = ben;
  const { id, ask, send, details, commitment, requestKey, askerNonce } = request;
  const kept = await details(helper);
  expect(kept).toMatchObject({ commitment, requestKey, entryId: checked.id, round: 1 });
  const helperNonce = randomBytes(32).toString("base64");
  const opening = { ...message(id, 1, "open", Buffer.from(kept.commitment, "base64")), helperNonce };
  refused(await send(helper, "open", { ...opening, mac: randomBytes(32).toString("base64") }), "helper key");
  ok(await send(helper, "open", opening));
  const frozen = ok(await ask("status"));
  expect(frozen).toMatchObject({ helperNonce, entryId: checked.id, helperId: helper.userId, round: 1 });
  ok(await ask("reveal", { round: 1, askerNonce }));
  const shown: Approval = { ...frozen, commitment, requestKey, askerNonce };
  const heard: Approval = {
    ...kept, personId: checked.personId, personKeySha256: personHash(checked), helperId: helper.userId,
    helperNonce, askerNonce: (await details(helper)).askerNonce,
  };
  const number = approvalNumber(heard);
  expect(number.digits).toMatch(/^\d{6}$/);
  expect(approvalNumber(shown).digits).toBe(number.digits);
  return { shown, heard, hash: number.hash, handle: frozen.handle };
}

test("Ben checks in and hands his half to Ana's new device, which finishes with new halves", async () => {
  const ana = await extension(await server.person("Ana"));
  const ben = await confirmHelper(ana, "Ben");
  const { helper, checked, message } = ben;
  const api = server.api;
  const check = helping + "/check-in";
  const [issued] = ok(await api.call(helper, "GET", check)).challenges;
  const checkIn = () => api.call(helper, "POST", check, { entries: [{ entryId: checked.id, mac: ben.alive(issued.challenge) }] });
  ok(await checkIn());
  refused(await checkIn(), "check-in has ended");
  expect((await entry(ana, helpers) as Comparison & { lastCheckIn: string }).lastCheckIn).toBeTruthy();

  const request = await begin(ana);
  const { id, enter, back, send } = request;
  const wait = stage(await enter(), "waiting");
  expect(RecoveryServer.hours(wait)).toBe(24);
  expect(wait).not.toHaveProperty("helperId");
  const prompt = await waitForMessage(helper.email, /asked for your help/);
  expect(prompt.text).toContain("Ana asked for your help getting back into PassBundle.");
  expect(prompt.text).toContain("call Ana back on a number you already know");
  expect(prompt.text).toContain("hasn't passed Ana's second step");
  const [listed] = ok(await api.call(helper, "GET", helping)).requests;
  expect(listed).toMatchObject({ id, entryId: checked.id, round: 1 });
  expect(listed).not.toHaveProperty("device");
  expect(listed).not.toHaveProperty("location");

  const { shown, heard, hash } = await compare(request, ben);
  const approval = { ...message(id, 1, "approval", hash), handOff: handOff(heard, ben.half) };
  refused(await send(helper, "approve", { ...approval, mac: randomBytes(32).toString("base64") }), "helper key");
  ok(await send(helper, "approve", approval));
  // Stopping would cancel the request Ben approved, so while it's going on
  // a session alone can't: it takes his master password.
  const stop = (data?: object) => api.call(helper, "DELETE", helping + "/" + checked.id, data);
  refused(await stop(), "You approved a request that's still going on. Type your master password to stop helping.");
  refused(await stop({ masterPasswordHash: ana.password }), "Invalid password");
  stage(await back(), "waiting");
  await server.age(id, 25);
  stage(await back(), "email");
  const released = ok(await enter());
  expect(released).not.toHaveProperty("Key");
  // What the new master password has to meet, as a sign-in's answer says:
  // Ana is in no organization with a policy, so it asks for nothing.
  expect(released.MasterPasswordPolicy).toEqual({ Object: "masterPasswordPolicy" });
  const values = released.KeykeeperRecovery;
  expect(values.kind).toBe("helper");
  const userKey = recover(shown, request.pair, values);
  decrypt(userKey, released.PrivateKey);
  const kem = openHybridPrivateForm(userKey, released.KeykeeperKemPrivateKey);
  expect(personHash({ ...checked, personKey: kem.publicKey.toString("base64") })).toBe(shown.personKeySha256);
  expect(userKey).toEqual(ana.userKey);
  expect(values.helperKey).toBe(checked.comparisonKey);

  const next = masterKeys(ana.email, "a new phrase with many words");
  const replacement = halves({ ...ana, userKey }, checked).send;
  const signed = {
    requestId: id, masterPasswordHash: next.passwordHash, key: encrypt(next.stretched, userKey), kdf: "0:600000::",
    recoveryCodeProofHash: "", recoveryCodeWrap: "", ...replacement,
  };
  const done = ok(await api.call({ token: released.KeykeeperRecoverySession }, "POST", recovery + "/finish", {
    masterPasswordHash: next.passwordHash, key: signed.key, kdf: { kdfType: 0, iterations: 600_000 }, clientId: "web",
    signature: signFinish(userKey, shown.personId, values.challenge, signed), ...replacement,
  }));
  expect(done.access_token).toBeTruthy();
  const current = ok(await api.call(helper, "GET", helping)).entries[0];
  expect(openHalf(checked, ben.pair, current.helperHalfWrap)).not.toEqual(ben.half);
  const signedIn = ok(await server.passwordGrant(newDevice(), { email: ana.email, password: next.passwordHash }));
  expect(decrypt(next.stretched, signedIn.Key)).toEqual(userKey);
});

test("one opener at a time, a dropped helper and a wrong number that ends the request", async () => {
  const ana = await extension(await server.person("Ana"));
  const ben = await confirmHelper(ana, "Ben");
  const cleo = await confirmHelper(ana, "Cleo", [ben.checked]);
  const request = await begin(ana);
  stage(await request.enter(), "waiting");
  const { id, ask, send } = request;
  const { handle } = await compare(request, ben);
  const open = (n: number, commitment: string) => send(cleo.helper, "open", {
    ...cleo.message(id, n, "open", Buffer.from(commitment, "base64")), helperNonce: randomBytes(32).toString("base64"),
  });
  refused(await open(1, request.commitment), "helpers is helping already");
  ok(await ask("drop-helper", { handle }));
  refused(await send(ben.helper, "deny", ben.message(id, 1, "deny")), "can't help");
  const secret = randomBytes(32);
  const commitment = requestCommitment(id, 2, request.pair.publicKey, secret);
  ok(await ask("commit", { round: 2, commitment }));
  const kept = await request.details(cleo.helper);
  expect(kept.commitment).toBe(commitment);
  ok(await open(2, kept.commitment));
  const status = ok(await ask("status"));
  const askerNonce = secret.toString("base64");
  ok(await ask("reveal", { round: 2, askerNonce }));
  const { hash } = approvalNumber({ ...status, askerNonce, requestKey: request.requestKey, commitment });
  ok(await send(cleo.helper, "wrong-number", cleo.message(id, 2, "wrong number", hash)));
  expect(ok(await ask("status")).stage).toBe("canceled");
  refused(await send(cleo.helper, "approve", cleo.message(id, 2, "approval", hash)), "ended");
});

test("an account waiting for replacement halves is refused right after its email code", async () => {
  const ana = await extension(await server.person("Ana"));
  const ben = await confirmHelper(ana, "Ben");
  await server.sql("UPDATE keykeeper_recovery_helpers SET needs_new_halves = 1, helper_half_wrap = NULL WHERE uuid = ?", ben.checked.id);
  const request = await begin(ana);
  refused(await request.enter(), "Your helpers can't help until PassBundle sets them up again.");
  expect((await server.waiting(ana)).data).toEqual([]);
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
  // A seal key file that doesn't open what's stored is a wrong file as often
  // as a lost one: helpers are off for that run and nothing is cleared, so
  // the right file brings them back as they were.
  await confirmHelper(await extension(await server.person("zoe")), "Yan");
  const sealed = "SELECT COUNT(*) FROM keykeeper_recovery_helpers WHERE server_half_sealed IS NOT NULL";
  const stored = await server.read(sealed);
  expect(stored).toBeGreaterThan(0);
  const wrong = path.join(folder, "wrong");
  fs.writeFileSync(wrong, randomBytes(32).toString("base64") + "\n", { mode: 0o600 });
  await server.stop();
  await server.start({ KK_RECOVERY_SEAL_KEY_FILE: wrong });
  refused(await invite(ana, strict.email), "Helpers aren't set up on this server.");
  expect(await server.read(sealed)).toBe(stored);
  await server.stop();
  await server.start({ KK_RECOVERY_SEAL_KEY_FILE: "" });
  refused(await invite(ana, strict.email), "Helpers aren't set up on this server.");
  await server.stop();
  await server.start({ KK_RECOVERY_SEAL_KEY_FILE: file, KK_MAIL: "0" });
  refused(await invite(ana, strict.email), "can't send email");
  // The tests after this one need the server as it was.
  await server.stop();
  await server.start({ KK_RECOVERY_SEAL_KEY_FILE: file });
  expect(await server.read(sealed)).toBe(stored);
  refused(await invite(ana, strict.email), "five helpers");
});

/** Waits until the newest notice about someone's helpers says `words`. */
async function told(to: string, words: string) {
  await expect(async () => expect((await waitForMessage(to, /helpers/)).text).toContain(words)).toPass({
    timeout: 15_000,
  });
}

/** A family made with New organization, as the web vault makes it. */
async function newFamily(owner: Person, name: string): Promise<string> {
  const made = await server.api.call(owner, "POST", "/api/keykeeper/organizations", {
    name,
    collectionName: encString(`collection-${name}`),
    preset: "family",
    ...(await server.api.orgCreation(owner, name)),
  });
  expect(made.status, JSON.stringify(made.body)).toBe(200);
  return made.body.id as string;
}

test("a family's owner helps its member once they check each other, and stops when no longer an owner", async () => {
  const ana = await helperWithKey("ana-family");
  const ben = await extension(await server.person("ben-family"));
  const orgId = await newFamily(ana, "Rivera family");
  await joinByEmail(server.api, ana, orgId, "Rivera family", ben, { type: 2 });
  const offered = ok(await server.api.call(ben, "GET", `/api/keykeeper/organizations/${orgId}/owner-helpers`));
  expect(offered.optedOut).toBe(false);
  expect(offered.owners).toEqual([expect.objectContaining({ id: ana.userId, email: ana.email })]);
  expect(offered.owners[0].keys).toEqual([expect.objectContaining({ deviceId: ana.device, publicKey: ana.publicKey })]);
  const family = `${helpers}/family/${orgId}`;
  refused(await server.api.call(ben, "POST", family, { helperId: ben.userId, deviceId: ben.device }), "your own helper");
  const { id } = ok(await server.api.call(ben, "POST", family, { helperId: ana.userId, deviceId: ana.device }));
  expect(await row(ben, helpers, id)).toMatchObject({ kind: "family", organizationId: orgId, status: "accepted" });
  await compareAndConfirm(ben, ana, id);
  expect(ok(await server.api.call(ben, "GET", `/api/keykeeper/organizations/${orgId}/owner-helpers`)).owners).toEqual([]);

  // Ana made an admin instead: she's no longer Ben's family helper.
  const membership = (await server.api.members(ana, orgId)).find((m) => m.email === ana.email)!;
  const second = await extension(await server.person("cleo-family"));
  await joinByEmail(server.api, ana, orgId, "Rivera family", second, { type: 0 });
  ok(await server.api.call(second, "PUT", `/api/organizations/${orgId}/users/${membership.id}`, {
    type: 1, collections: [], groups: [], permissions: {},
  }));
  expect(ok(await server.api.call(ben, "GET", helpers)).entries).toEqual([]);
  await told(ben.email, "no longer an owner of Rivera family");
});

test("turning Strict on removes every helper entry, both ways", async () => {
  const ana = await helperWithKey("Ana");
  const ben = await confirmHelper(ana, "Ben");
  const cleo = await extension(await server.person("Cleo"));
  ok(await server.api.call(cleo, "POST", helpers, { email: ana.email }));
  const { id } = await entry(ana, helping);
  ok(await server.api.call(ana, "POST", `${helping}/${id}/accept`));
  await compareAndConfirm(cleo, ana, id);
  ok(await server.api.call(ana, "PUT", "/api/keykeeper/recovery/strict", { masterPasswordHash: ana.password }));
  expect(ok(await server.api.call(ana, "GET", helpers)).entries).toEqual([]);
  expect(ok(await server.api.call(ana, "GET", helping)).entries).toEqual([]);
  expect(ok(await server.api.call(cleo, "GET", helpers)).entries).toEqual([]);
  await told(ben.helper.email, "turned on Strict");
  await told(cleo.email, "turned on Strict");
});
