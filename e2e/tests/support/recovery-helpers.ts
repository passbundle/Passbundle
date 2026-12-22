// Recovery helper confirmation, as each device works it out (DESIGN.md, D49).
import { createCipheriv, createDecipheriv, createHash, createHmac, hkdfSync, randomBytes } from "node:crypto";

import { ml_kem1024_p384 } from "@noble/post-quantum/hybrid.js";
import { expect } from "@playwright/test";

import { type Person } from "./recovery-server";
import { decrypt, encrypt, type HybridKeyPair } from "./vault-crypto";

const sha = (bytes: Buffer) => createHash("sha256").update(bytes).digest();
const fields = (...items: string[]) => Buffer.from(items.join("\0") + "\0");
const derive = (input: Buffer, salt: string, info: string, length = 64) =>
  Buffer.from(hkdfSync("sha256", input, salt, info, length));

const label = "passbundle helper confirm v1";

export function commitment(id: string, round: number, key: Buffer, nonce: Buffer) {
  return sha(Buffer.concat([fields(label, "commit", id), Buffer.from([round]), sha(key), nonce])).toString("base64");
}

export type Comparison = {
  id: string;
  round: number;
  personId: string;
  personEmail: string;
  personKey: string;
  helperId: string;
  helperEmail: string;
  comparisonKey: string;
  commitment: string;
  helperNonce: string;
  personNonce: string;
};

export function numberOnScreen(c: Comparison) {
  const helper = Buffer.from(c.comparisonKey, "base64");
  const nonce = Buffer.from(c.helperNonce, "base64");
  expect(commitment(c.id, c.round, helper, nonce)).toBe(c.commitment);
  const hash = sha(Buffer.concat([
    fields(label, "number", c.id, c.personId, c.personEmail, c.helperId, c.helperEmail),
    Buffer.from([c.round]), sha(helper), sha(Buffer.from(c.personKey, "base64")), nonce, Buffer.from(c.personNonce, "base64"),
  ]));
  return (hash.readBigUInt64BE() % 1000000n).toString().padStart(6, "0");
}

// Purposes 7 and 8, HPKE base mode, HKDF-SHA384. The context belongs to the AAD.
const suite = Buffer.from([1, 0, 0x51, 0, 2, 0, 2]);
const header = (key: Buffer, purpose: 7 | 8) => Buffer.concat([suite, Buffer.from([purpose]), sha(key)]);
function schedule(shared: Uint8Array, purpose: 7 | 8) {
  const info = purpose === 7 ? "recovery helper" : "recovery hand-off";
  const prefix = Buffer.concat([Buffer.from("HPKE-v1HPKE"), suite.subarray(1)]);
  const extract = (salt: Uint8Array, name: string, input = "") =>
    createHmac("sha384", salt).update(prefix).update(name).update(input).digest();
  const empty = Buffer.alloc(48);
  const context = Buffer.concat([
    Buffer.from([0]), extract(empty, "psk_id_hash"), extract(empty, "info_hash", "passbundle wrap v1\0" + info),
  ]);
  const secret = extract(shared, "secret");
  const expand = (name: string, length: number) =>
    createHmac("sha384", secret).update(Buffer.from([0, length])).update(prefix).update(name)
      .update(context).update(Buffer.from([1])).digest().subarray(0, length);
  return { key: expand("key", 32), nonce: expand("base_nonce", 12) };
}

function context(c: Comparison) {
  return [c.id, c.personId, c.helperId, personHash(c)];
}

function aad(head: Buffer, ids: string[]) {
  return Buffer.concat([head, Buffer.from([0]), Buffer.from(ids.join("\0"))]);
}

function wrapHalf(recipient: Buffer, purpose: 7 | 8, ids: string[], half: Buffer) {
  const head = header(recipient, purpose);
  const { sharedSecret, cipherText } = ml_kem1024_p384.encapsulate(Uint8Array.from(recipient.subarray(3)));
  const { key, nonce } = schedule(sharedSecret, purpose);
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(aad(head, ids));
  const raw = Buffer.concat([head, cipherText, cipher.update(half), cipher.final(), cipher.getAuthTag()]);
  return "pq1." + raw.toString("base64");
}

export function openHalf(c: Comparison, pair: HybridKeyPair, wrap: string) {
  return unwrap(pair, 7, context(c), wrap);
}

function unwrap(pair: HybridKeyPair, purpose: 7 | 8, ids: string[], wrap: string) {
  expect(wrap.startsWith("pq1.")).toBe(true);
  const raw = Buffer.from(wrap.slice(4), "base64");
  expect(raw.length).toBe(1785);
  expect(raw.subarray(0, 40)).toEqual(header(pair.publicKey, purpose));
  const shared = ml_kem1024_p384.decapsulate(Uint8Array.from(raw.subarray(40, 1705)), Uint8Array.from(pair.seed));
  const { key, nonce } = schedule(shared, purpose);
  const cipher = createDecipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(aad(header(pair.publicKey, purpose), ids));
  cipher.setAuthTag(raw.subarray(1769));
  return Buffer.concat([cipher.update(raw.subarray(1705, 1769)), cipher.final()]);
}

export function pin(c: Comparison, pair: HybridKeyPair) {
  const name = "passbundle helped pin v1";
  const key = derive(pair.seed, name, c.helperId);
  const plain = Buffer.concat([fields(name, c.id, c.personId, c.personEmail), sha(Buffer.from(c.personKey, "base64"))]);
  return encrypt(key, plain);
}

export function list(person: Person, counter: number, entries: Comparison[]) {
  const count = Buffer.alloc(8);
  count.writeBigUInt64BE(BigInt(counter));
  const items = [...entries].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)).map((c) =>
    Buffer.concat([
      fields(c.id, c.helperId, c.helperEmail, (c as { kind?: string }).kind ?? "named"),
      sha(Buffer.from(c.comparisonKey, "base64")),
    ]));
  const plain = Buffer.concat([fields("passbundle helper list v1", person.userId), count, ...items]);
  return { helperList: encrypt(person.userKey, plain), helperListCounter: counter };
}

export function halves(person: Person, c: Comparison) {
  const helper = randomBytes(64);
  const server = randomBytes(64);
  const info = c.id + "\0" + c.personId;
  const recovery = derive(Buffer.concat([helper, server]), "passbundle recovery helper v1", info);
  const approval = derive(helper, "passbundle helper approval key v1", info, 32);
  const send = {
    helperHalfWrap: wrapHalf(Buffer.from(c.comparisonKey, "base64"), 7, context(c), helper),
    serverHalf: server.toString("base64"),
    approvalKey: approval.toString("base64"),
    keyWrap: encrypt(recovery, person.userKey),
  };
  expect(decrypt(recovery, send.keyWrap)).toEqual(person.userKey);
  return { helper, send };
}

const numberLabel = "passbundle helper number v1";
export const personHash = (c: Comparison) => sha(Buffer.from(c.personKey, "base64")).toString("hex");

export function requestCommitment(id: string, round: number, key: Buffer, nonce: Buffer) {
  return sha(Buffer.concat([fields(numberLabel, "commit", id), Buffer.from([round]), sha(key), nonce])).toString("base64");
}

export type Approval = {
  id: string;
  entryId: string;
  personId: string;
  personKeySha256: string;
  helperId: string;
  round: number;
  requestKey: string;
  commitment: string;
  helperNonce: string;
  askerNonce: string;
};

export function approvalNumber(c: Approval) {
  const key = Buffer.from(c.requestKey, "base64");
  const nonce = Buffer.from(c.askerNonce, "base64");
  expect(requestCommitment(c.id, c.round, key, nonce)).toBe(c.commitment);
  const hash = sha(Buffer.concat([
    fields(numberLabel, "number", c.id, c.entryId, c.personId, c.helperId),
    Buffer.from([c.round]), sha(key), Buffer.from(c.personKeySha256, "hex"), nonce, Buffer.from(c.helperNonce, "base64"),
  ]));
  return { hash, digits: (hash.readBigUInt64BE() % 1000000n).toString().padStart(6, "0") };
}

export function proof(c: Comparison, half: Buffer) {
  const key = derive(half, "passbundle helper approval key v1", c.id + "\0" + c.personId, 32);
  return {
    alive: (challenge: string) => createHmac("sha256", key).update(fields("passbundle helper alive v1", c.id))
      .update(Buffer.from(challenge, "base64")).digest("base64"),
    message: (id: string, round: number, kind: "open" | "approval" | "wrong number" | "deny", tail = Buffer.alloc(0)) => ({
      entryId: c.id, round,
      mac: createHmac("sha256", key).update(fields("passbundle helper " + kind + " v1", id, c.id))
        .update(Buffer.from([round])).update(tail).digest("base64"),
    }),
  };
}

function handOffContext(c: Approval) {
  return [c.id, c.entryId, c.personId, c.helperId, c.personKeySha256];
}

export function handOff(c: Approval, half: Buffer) {
  return wrapHalf(Buffer.from(c.requestKey, "base64"), 8, handOffContext(c), half);
}

export function recover(c: Approval, pair: HybridKeyPair, released: {
  handOff: string; serverHalf: string; keyWrap: string; entryId: string; helperId: string; personKeySha256: string;
}) {
  expect(released).toMatchObject({ entryId: c.entryId, helperId: c.helperId, personKeySha256: c.personKeySha256 });
  const half = unwrap(pair, 8, handOffContext(c), released.handOff);
  const key = derive(Buffer.concat([half, Buffer.from(released.serverHalf, "base64")]),
    "passbundle recovery helper v1", c.entryId + "\0" + c.personId);
  return decrypt(key, released.keyWrap);
}
