// Makes docs/vectors/recovery-helpers-v1.json:
//
//   node docs/vectors/make-recovery-helpers-v1.mjs > docs/vectors/recovery-helpers-v1.json
//
// Recovery helpers (DESIGN.md, "Getting back into a personal account",
// "Recovery helpers"): a 64-byte recovery key for each helper, made from two
// halves; the helper's half wrapped to the helper's hybrid key (purpose 7,
// "recovery helper"); the server's half sealed with the server's own secret;
// the user key wrapped under the key both halves make; the helper's half
// handed to the asking device's request key at approval (purpose 8,
// "recovery hand-off"); the two-digit number both devices work out, from a
// commitment, so the number the helper hears is for the request on their
// screen; the device's record of whose key it checked; and a family's tag on
// an owner's key.
//
// The hybrid wrap is "Quantum-safe encryption"'s (MLKEM1024-P384, HKDF-SHA384,
// AES-256-GCM, in HPKE's base mode), made as make-hybrid-wrap-v1.mjs makes it:
// Node can't encapsulate to an ML-KEM key from fixed randomness, so every
// hybrid key and every KEM output here is an official vector's
// (official/concrete-hybrid-kems-04-b3.json, which arrives with piece 1), each
// checked with Node first. Ben, Cleo, Dev, and Ana are hybrid-wrap-v1.json's
// people, with the same ids and keys. Plain Node only; Go's standard library
// (check-recovery/) checks every value again. Everything here is made up for
// these vectors and protects nothing.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const hex = (b) => Buffer.from(b).toString("hex");
const b64 = (b) => Buffer.from(b).toString("base64");
const b64url = (b) => Buffer.from(b).toString("base64url");
const H = (s) => Buffer.from(s, "hex");
const sha256 = (b) => crypto.createHash("sha256").update(b).digest();
const bytes = (start, length) => Buffer.from(Array.from({ length }, (_, i) => (start + i) & 0xff));
const utf8 = (s) => Buffer.from(s, "utf8");
const u16 = (n) => Buffer.from([n >> 8, n & 0xff]);
const zero = Buffer.from([0]);

// The suite and the wrap's fixed parts (DESIGN.md, "Formats").
const FORMAT = 1;
const KEM = 0x0051;
const KDF = 0x0002;
const AEAD = 0x0002;
const WRAP_LEN = 1785;
const HEADER_LEN = 40;
const ENC_LEN = 1665;
const PURPOSES = {
  1: "organization key",
  2: "account recovery",
  3: "legacy contact",
  4: "sign-in approval",
  5: "agent session",
  6: "trusted device",
  7: "recovery helper",
  8: "recovery hand-off",
};

// MLKEM1024-P384, as make-hybrid-wrap-v1.mjs has it.
const P384_ORDER = BigInt("0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973");
function expandSeed(seed) {
  if (seed.length !== 32) throw new Error("a seed is 32 bytes");
  const full = crypto.createHash("shake256", { outputLength: 112 }).update(seed).digest();
  const scalar = full.subarray(64);
  const k = BigInt(`0x${hex(scalar)}`);
  if (k === 0n || k >= P384_ORDER) throw new Error("rejection sampling failed");
  const pq = crypto.createPrivateKey({ key: full.subarray(0, 64), format: "raw-seed", asymmetricKeyType: "ml-kem-1024" });
  const ecdh = crypto.createECDH("secp384r1");
  ecdh.setPrivateKey(scalar);
  const ekT = ecdh.getPublicKey(null, "uncompressed");
  return { pq, ecdh, ekT, kemPublicKey: Buffer.concat([crypto.createPublicKey(pq).export({ format: "raw-public" }), ekT]) };
}
function decapsulate(seed, enc) {
  const { pq, ecdh, ekT } = expandSeed(seed);
  const ctT = enc.subarray(1568);
  const ssPQ = crypto.decapsulate(pq, enc.subarray(0, 1568));
  const ssT = ecdh.computeSecret(ctT);
  return crypto.createHash("sha3-256").update(Buffer.concat([ssPQ, ssT, ctT, ekT, Buffer.from("MLKEM1024-P384")])).digest();
}

// HPKE's key schedule (RFC 9180, 5.1), base mode, for this suite.
const SUITE_ID = Buffer.concat([Buffer.from("HPKE"), u16(KEM), u16(KDF), u16(AEAD)]);
const hmac384 = (key, data) => crypto.createHmac("sha384", key).update(data).digest();
const expand384 = (prk, info, len) => {
  let t = Buffer.alloc(0);
  let out = Buffer.alloc(0);
  for (let i = 1; out.length < len; i++) {
    t = hmac384(prk, Buffer.concat([t, info, Buffer.from([i])]));
    out = Buffer.concat([out, t]);
  }
  return out.subarray(0, len);
};
const labeledExtract = (salt, label, ikm) =>
  hmac384(salt.length ? salt : Buffer.alloc(48), Buffer.concat([Buffer.from("HPKE-v1"), SUITE_ID, Buffer.from(label), ikm]));
const labeledExpand = (prk, label, info, len) =>
  expand384(prk, Buffer.concat([u16(len), Buffer.from("HPKE-v1"), SUITE_ID, Buffer.from(label), info]), len);
function keySchedule(sharedSecret, info) {
  const context = Buffer.concat([
    zero,
    labeledExtract(Buffer.alloc(0), "psk_id_hash", Buffer.alloc(0)),
    labeledExtract(Buffer.alloc(0), "info_hash", info),
  ]);
  const secret = labeledExtract(sharedSecret, "secret", Buffer.alloc(0));
  return { key: labeledExpand(secret, "key", context, 32), baseNonce: labeledExpand(secret, "base_nonce", context, 12) };
}

// The official KEM parts, each checked with Node before it's used.
const b3 = JSON.parse(fs.readFileSync(path.join(here, "official", "concrete-hybrid-kems-04-b3.json"), "utf8")).vectors;
function b3Part(n) {
  const v = b3[n - 1];
  const part = {
    from: `draft-irtf-cfrg-concrete-hybrid-kems-04 B.3, vector ${n}`,
    seed: H(v.seed),
    kemPublicKey: H(v.encapsulation_key),
    randomness: v.randomness,
    enc: H(v.ciphertext),
    sharedSecret: H(v.shared_secret),
  };
  if (!expandSeed(part.seed).kemPublicKey.equals(part.kemPublicKey)) throw new Error(`${part.from}: the key isn't its seed's`);
  if (!decapsulate(part.seed, part.enc).equals(part.sharedSecret)) throw new Error(`${part.from}: the shared secret differs`);
  return part;
}
const publicKeyOf = (part) => Buffer.concat([Buffer.from([FORMAT]), u16(KEM), part.kemPublicKey]);

// Who and what, with fixed ids. Ben, Cleo, Dev, Ana, and Eve are
// hybrid-wrap-v1.json's people (the same ids, and the same official vectors
// for their keys); the rest are new here.
const ids = {
  ben: "b3e6a9d2-5c8f-4e1b-a4d7-0f2c6e9b3a58",
  cleo: "c1f4b7e0-3a6d-4c9f-8e2b-5d8a1c4f7e09",
  dev: "d5a8c1f4-7e0b-4d3a-b6c9-2f5e8b1d4a76",
  ana: "4d8f5c2a-6b1e-4f3a-9c7d-2e5b8a1f0c3d",
  family: "5e8b1d4a-7c0f-4a3e-b6d9-2f5c8e1b4a70",
  otherFamily: "be417da0-3c6f-4a9e-8cd5-8f1c4e7b0ad6",
  cleoEntry: "6f9c2e5b-8d1a-4b4f-97e0-3a6d9f2c5b81",
  devEntry: "7a0d3f6c-9e2b-4c5a-a8f1-4b7e0a3d6c92",
  anaEntry: "8b1e4a7d-0f3c-4d6b-b9a2-5c8f1b4e7da3",
  request: "9c2f5b8e-1a4d-4e7c-8ab3-6d9a2c5f8eb4",
  otherRequest: "ad306c9f-2b5e-4f8d-9bc4-7e0b3d6a9fc5",
};
const userKeys = { ben: bytes(0x20, 64) };
const familyKey = bytes(0x15, 64);
const keySpecs = [
  { name: "cleo", kind: "account", id: ids.cleo, part: b3Part(4) },
  { name: "dev", kind: "account", id: ids.dev, part: b3Part(1) },
  { name: "ana", kind: "account", id: ids.ana, part: b3Part(2) },
  { name: "eve", kind: "account", id: "f2b5e8c1-4a7d-4b0e-8c3f-6a9d2e5b8f14", part: b3Part(10) },
  { name: "request", kind: "recovery request", id: ids.request, part: b3Part(6) },
  { name: "other request", kind: "recovery request", id: ids.otherRequest, part: b3Part(7) },
];
const keys = keySpecs.map((k) => {
  const pub = publicKeyOf(k.part);
  return { name: k.name, kind: k.kind, id: k.id, seed: hex(k.part.seed), from: k.part.from, publicKey: b64(pub), sha256: hex(sha256(pub)) };
});
const keyNamed = (name) => keys.find((k) => k.name === name);
const partNamed = (name) => keySpecs.find((k) => k.name === name).part;
const pubOf = (name) => Buffer.from(keyNamed(name).publicKey, "base64");

// The hybrid wrap: seal with a KEM part, and open as DESIGN.md's order says.
const headerFor = (purpose, recipientHash) =>
  Buffer.concat([Buffer.from([FORMAT]), u16(KEM), u16(KDF), u16(AEAD), Buffer.from([purpose]), recipientHash]);
const infoFor = (purpose) => Buffer.concat([utf8("passbundle wrap v1"), zero, utf8(PURPOSES[purpose])]);
const aadFor = (header, context) => Buffer.concat([header, zero, utf8(context.join("\u0000"))]);
function seal({ recipient, purpose, context, key, sealPurpose = purpose }) {
  if (key.length !== 64) throw new Error("a wrap carries 64 bytes");
  const part = partNamed(recipient);
  const header = headerFor(purpose, sha256(pubOf(recipient)));
  const info = infoFor(sealPurpose);
  const aad = aadFor(header, context);
  const ks = keySchedule(part.sharedSecret, info);
  const c = crypto.createCipheriv("aes-256-gcm", ks.key, ks.baseNonce);
  c.setAAD(aad);
  const ct = Buffer.concat([c.update(key), c.final(), c.getAuthTag()]);
  const raw = Buffer.concat([header, part.enc, ct]);
  if (raw.length !== WRAP_LEN) throw new Error("a wrap is 1,785 bytes");
  return { text: `pq1.${b64(raw)}`, info, aad, hpkeKey: ks.key, baseNonce: ks.baseNonce, part };
}
const strictB64 = (s) => {
  if (s.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) return null;
  const b = Buffer.from(s, "base64");
  return b.toString("base64") === s ? b : null;
};
function open(text, readerName, purpose, context) {
  if (!text.startsWith("pq1.")) return { refusedAt: "prefix" };
  const raw = strictB64(text.slice(4));
  if (!raw) return { refusedAt: "base64" };
  if (raw.length < 7) return { refusedAt: "length" };
  if (raw[0] !== FORMAT) return { refusedAt: "format" };
  if (raw.readUInt16BE(1) !== KEM || raw.readUInt16BE(3) !== KDF || raw.readUInt16BE(5) !== AEAD) return { refusedAt: "suite" };
  if (raw.length !== WRAP_LEN) return { refusedAt: "length" };
  if (raw[7] !== purpose) return { refusedAt: "purpose" };
  // The reader's own public key, made from its own seed.
  const seed = H(keyNamed(readerName).seed);
  const mine = sha256(Buffer.concat([Buffer.from([FORMAT]), u16(KEM), expandSeed(seed).kemPublicKey]));
  if (!raw.subarray(8, HEADER_LEN).equals(mine)) return { refusedAt: "recipient" };
  try {
    const ss = decapsulate(seed, raw.subarray(HEADER_LEN, HEADER_LEN + ENC_LEN));
    const ks = keySchedule(ss, infoFor(purpose));
    const ct = raw.subarray(HEADER_LEN + ENC_LEN);
    const d = crypto.createDecipheriv("aes-256-gcm", ks.key, ks.baseNonce);
    d.setAAD(aadFor(raw.subarray(0, HEADER_LEN), context));
    d.setAuthTag(ct.subarray(ct.length - 16));
    const key = Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]);
    if (key.length !== 64) return { refusedAt: "open" };
    return { key };
  } catch {
    return { refusedAt: "open" };
  }
}

// HKDF-SHA256 (RFC 5869), Node's own and by hand.
const hmac256 = (key, data) => crypto.createHmac("sha256", key).update(data).digest();
function hkdf(ikm, salt, info, length) {
  const node = Buffer.from(crypto.hkdfSync("sha256", ikm, salt, info, length));
  const prk = hmac256(salt.length ? salt : Buffer.alloc(32), ikm);
  let t = Buffer.alloc(0);
  let out = Buffer.alloc(0);
  for (let i = 1; out.length < length; i++) {
    t = hmac256(prk, Buffer.concat([t, info, Buffer.from([i])]));
    out = Buffer.concat([out, t]);
  }
  if (!out.subarray(0, length).equals(node)) throw new Error("HKDF by hand differs from Node's");
  return node;
}

// Type 2, with a fixed IV.
function type2(key, iv, plaintext) {
  const c = crypto.createCipheriv("aes-256-cbc", key.subarray(0, 32), iv);
  const data = Buffer.concat([c.update(plaintext), c.final()]);
  return `2.${b64(iv)}|${b64(data)}|${b64(hmac256(key.subarray(32), Buffer.concat([iv, data])))}`;
}
function openType2(text, key) {
  const [iv, data, mac] = text.slice(2).split("|").map((p) => Buffer.from(p, "base64"));
  if (!crypto.timingSafeEqual(hmac256(key.subarray(32), Buffer.concat([iv, data])), mac)) return null;
  const d = crypto.createDecipheriv("aes-256-cbc", key.subarray(0, 32), iv);
  return Buffer.concat([d.update(data), d.final()]);
}

// The recovery key for one helper: HKDF-SHA256 of the helper's half then the
// server's half (64 bytes each), the salt naming it, the entry's id and the
// person's id as info, 64 bytes (32 to encrypt, 32 to authenticate).
const HELPER_SALT = utf8("passbundle recovery helper v1");
const recoveryKey = (helperHalf, serverHalf, entryId, userId) =>
  hkdf(Buffer.concat([helperHalf, serverHalf]), HELPER_SALT, Buffer.concat([utf8(entryId), zero, utf8(userId)]), 64);

// The server's half, sealed with a key from the server's own secret (piece
// 6's form: HKDF-SHA256 of the secret, an empty salt, the label as info, 32
// bytes; AES-256-GCM; "v2." and the base64 of the nonce, the ciphertext, and
// the tag), bound to its entry and its person.
const SERVER_LABEL = "passbundle recovery helper halves v1";
const serverSecret = Buffer.from(Array.from({ length: 32 }, (_, i) => (0x5a + 7 * i) & 0xff));
const serverKey = hkdf(serverSecret, Buffer.alloc(0), utf8(SERVER_LABEL), 32);
const serverAad = (entryId, userId) => utf8(`recovery helper half\u0000entry ${entryId}\u0000user ${userId}`);
function sealServer(key, nonce, aad, plaintext) {
  const c = crypto.createCipheriv("aes-256-gcm", key, nonce);
  c.setAAD(aad);
  return `v2.${b64(Buffer.concat([nonce, c.update(plaintext), c.final(), c.getAuthTag()]))}`;
}
function openServer(key, aad, sealed) {
  if (!sealed.startsWith("v2.")) return null;
  const raw = Buffer.from(sealed.slice(3), "base64");
  if (raw.length < 12 + 16) return null;
  try {
    const d = crypto.createDecipheriv("aes-256-gcm", key, raw.subarray(0, 12));
    d.setAAD(aad);
    d.setAuthTag(raw.subarray(raw.length - 16));
    return Buffer.concat([d.update(raw.subarray(12, raw.length - 16)), d.final()]);
  } catch {
    return null;
  }
}

// The person's own record of whose key they checked: a type 2 string under
// their user key of a label, the entry's id, the helper's id, and the SHA-256
// of the helper's hybrid public key, joined with zero bytes.
const pinPlaintext = (entryId, helperId, helperKeyHash) =>
  Buffer.concat([utf8("passbundle helper pin v1"), zero, utf8(entryId), zero, utf8(helperId), zero, helperKeyHash]);

// The helper entries.
const entrySpecs = [
  { name: "Cleo, named by Ben", id: ids.cleoEntry, kind: "named", helper: "cleo", helperHalf: bytes(0x41, 64), serverHalf: bytes(0x81, 64), nonce: bytes(0xe0, 12), ivs: [bytes(0xa0, 16), bytes(0xb0, 16)] },
  { name: "Dev, named by Ben", id: ids.devEntry, kind: "named", helper: "dev", helperHalf: bytes(0x51, 64), serverHalf: bytes(0x91, 64), nonce: bytes(0xe1, 12), ivs: [bytes(0xa1, 16), bytes(0xb1, 16)] },
  { name: "Ana, an owner of Ben's family", id: ids.anaEntry, kind: "family", organization: ids.family, helper: "ana", helperHalf: bytes(0x61, 64), serverHalf: bytes(0xa1, 64), nonce: bytes(0xe2, 12), ivs: [bytes(0xa2, 16), bytes(0xb2, 16)] },
];
const entries = entrySpecs.map((e) => {
  const helperId = keyNamed(e.helper).id;
  const context = [e.id, ids.ben, helperId];
  const w = seal({ recipient: e.helper, purpose: 7, context, key: e.helperHalf });
  const opened = open(w.text, e.helper, 7, context);
  if (!opened.key || !opened.key.equals(e.helperHalf)) throw new Error(`${e.name}: the helper's half doesn't open`);
  const k = recoveryKey(e.helperHalf, e.serverHalf, e.id, ids.ben);
  const keyWrap = type2(k, e.ivs[0], userKeys.ben);
  if (!openType2(keyWrap, k).equals(userKeys.ben)) throw new Error(`${e.name}: the key wrap doesn't open`);
  const sealedServerHalf = sealServer(serverKey, e.nonce, serverAad(e.id, ids.ben), e.serverHalf);
  if (!openServer(serverKey, serverAad(e.id, ids.ben), sealedServerHalf).equals(e.serverHalf)) throw new Error("the server's half");
  const helperKeyHash = sha256(pubOf(e.helper));
  const pin = type2(userKeys.ben, e.ivs[1], pinPlaintext(e.id, helperId, helperKeyHash));
  return {
    name: e.name,
    id: e.id,
    kind: e.kind,
    organization: e.organization ?? null,
    userId: ids.ben,
    userKey: hex(userKeys.ben),
    helper: e.helper,
    helperId,
    helperHalf: hex(e.helperHalf),
    helperHalfWrap: {
      purpose: 7,
      context,
      info: hex(w.info),
      aad: hex(w.aad),
      kem: { from: w.part.from, randomness: w.part.randomness, enc: hex(w.part.enc), sharedSecret: hex(w.part.sharedSecret) },
      hpke: { key: hex(w.hpkeKey), baseNonce: hex(w.baseNonce) },
      wrap: w.text,
    },
    serverHalf: hex(e.serverHalf),
    serverHalfSealed: { nonce: hex(e.nonce), aad: hex(serverAad(e.id, ids.ben)), sealed: sealedServerHalf },
    recoveryKey: hex(k),
    keyWrapIv: hex(e.ivs[0]),
    keyWrap,
    pin: { iv: hex(e.ivs[1]), plaintext: hex(pinPlaintext(e.id, helperId, helperKeyHash)), sealed: pin },
  };
});
const entryNamed = (name) => entries.find((e) => e.name === name);
const cleoEntry = entryNamed("Cleo, named by Ben");

// The number. The asking device commits to its request key and a nonce of
// its own; the helper's device answers with a nonce of its own; the asking
// device then shows its nonce, and both work out the number from all of it.
const NUMBER_LABEL = utf8("passbundle helper number v1");
const commitment = (requestId, round, requestKeyHash, askerNonce) =>
  sha256(Buffer.concat([NUMBER_LABEL, zero, utf8("commit"), zero, utf8(requestId), zero, Buffer.from([round]), requestKeyHash, askerNonce]));
function number(requestId, helperId, round, requestKeyHash, askerNonce, helperNonce) {
  const h = sha256(
    Buffer.concat([NUMBER_LABEL, zero, utf8("number"), zero, utf8(requestId), zero, utf8(helperId), zero, Buffer.from([round]), requestKeyHash, askerNonce, helperNonce]),
  );
  return { hash: h, number: String(10n + (h.readBigUInt64BE(0) % 90n)) };
}
const numberSpecs = [
  { name: "Ben asks, Cleo opens it (round 1)", request: ids.request, requestKey: "request", helper: "cleo", round: 1, askerNonce: bytes(0x11, 32), helperNonce: bytes(0x33, 32) },
  { name: "Ben asks again in the same request after a wrong number (round 2)", request: ids.request, requestKey: "request", helper: "cleo", round: 2, askerNonce: bytes(0x12, 32), helperNonce: bytes(0x34, 32) },
  { name: "Ben's other request, Dev opens it", request: ids.otherRequest, requestKey: "other request", helper: "dev", round: 1, askerNonce: bytes(0x13, 32), helperNonce: bytes(0x35, 32) },
];
const numbers = numberSpecs.map((s) => {
  const keyHash = sha256(pubOf(s.requestKey));
  const c = commitment(s.request, s.round, keyHash, s.askerNonce);
  const n = number(s.request, keyNamed(s.helper).id, s.round, keyHash, s.askerNonce, s.helperNonce);
  return {
    name: s.name,
    requestId: s.request,
    requestKey: s.requestKey,
    requestKeySha256: hex(keyHash),
    helper: s.helper,
    helperId: keyNamed(s.helper).id,
    round: s.round,
    askerNonce: b64(s.askerNonce),
    commitment: b64(c),
    helperNonce: b64(s.helperNonce),
    hash: hex(n.hash),
    number: n.number,
  };
});
const n1 = numbers[0];
// What the helper's device refuses, or where its number differs, each from
// the first: a commitment that doesn't match what's shown, and numbers made
// from anything else. "A key the server swapped in" is Eve's key with the
// same nonces: its number differs from the one on Ben's screen, so Cleo's
// device refuses when Cleo types what Ben reads.
const nk = H(n1.requestKeySha256);
const nA = Buffer.from(n1.askerNonce, "base64");
const nH = Buffer.from(n1.helperNonce, "base64");
const numberRefusals = [
  { name: "another nonce shown than the one committed to", why: "commitment", commitment: n1.commitment, requestId: ids.request, round: 1, requestKeySha256: n1.requestKeySha256, askerNonce: b64(bytes(0x14, 32)) },
  { name: "another request key than the one committed to", why: "commitment", commitment: n1.commitment, requestId: ids.request, round: 1, requestKeySha256: hex(sha256(pubOf("eve"))), askerNonce: n1.askerNonce },
  { name: "the commitment for round 1 shown in round 2", why: "commitment", commitment: n1.commitment, requestId: ids.request, round: 2, requestKeySha256: n1.requestKeySha256, askerNonce: n1.askerNonce },
  { name: "the commitment for another request", why: "commitment", commitment: n1.commitment, requestId: ids.otherRequest, round: 1, requestKeySha256: n1.requestKeySha256, askerNonce: n1.askerNonce },
].map((r) => {
  if (b64(commitment(r.requestId, r.round, H(r.requestKeySha256), Buffer.from(r.askerNonce, "base64"))) === r.commitment) {
    throw new Error(`${r.name}: the commitment matches`);
  }
  return r;
});
const numberDiffers = [
  { name: "a key the server swapped in (Eve's)", requestId: ids.request, helperId: ids.cleo, round: 1, requestKeySha256: hex(sha256(pubOf("eve"))), askerNonce: n1.askerNonce, helperNonce: n1.helperNonce },
  { name: "another helper (Dev) with the same nonces", requestId: ids.request, helperId: ids.dev, round: 1, requestKeySha256: n1.requestKeySha256, askerNonce: n1.askerNonce, helperNonce: n1.helperNonce },
  { name: "another helper nonce", requestId: ids.request, helperId: ids.cleo, round: 1, requestKeySha256: n1.requestKeySha256, askerNonce: n1.askerNonce, helperNonce: b64(bytes(0x36, 32)) },
  { name: "round 2 with round 1's nonces", requestId: ids.request, helperId: ids.cleo, round: 2, requestKeySha256: n1.requestKeySha256, askerNonce: n1.askerNonce, helperNonce: n1.helperNonce },
].map((d) => {
  const n = number(d.requestId, d.helperId, d.round, H(d.requestKeySha256), Buffer.from(d.askerNonce, "base64"), Buffer.from(d.helperNonce, "base64"));
  if (n.number === n1.number) throw new Error(`${d.name}: the same number; pick other inputs`);
  return { ...d, number: n.number };
});
if (!/^[1-9][0-9]$/.test(n1.number) || nk.length !== 32 || nA.length !== 32 || nH.length !== 32) throw new Error("the number's form");

// The hand-off: Cleo's device, once Cleo typed the right number, opens its
// half and wraps it to the request's key (purpose 8).
const handOffContext = [ids.request, ids.ben, ids.cleo];
const handOffWrap = seal({ recipient: "request", purpose: 8, context: handOffContext, key: Buffer.from(cleoEntry.helperHalf, "hex") });
const handOff = {
  name: "Cleo's half for Ben's request",
  entry: cleoEntry.name,
  purpose: 8,
  recipient: "request",
  context: handOffContext,
  key: cleoEntry.helperHalf,
  info: hex(handOffWrap.info),
  aad: hex(handOffWrap.aad),
  kem: { from: handOffWrap.part.from, randomness: handOffWrap.part.randomness, enc: hex(handOffWrap.part.enc), sharedSecret: hex(handOffWrap.part.sharedSecret) },
  hpke: { key: hex(handOffWrap.hpkeKey), baseNonce: hex(handOffWrap.baseNonce) },
  wrap: handOffWrap.text,
};

// The asking device, after the wait: the hand-off, the server's half, and
// the key wrap give the user key; its proof matches the account's.
const handOffOpened = open(handOff.wrap, "request", 8, handOffContext);
if (!handOffOpened.key || !handOffOpened.key.equals(H(cleoEntry.helperHalf))) throw new Error("the hand-off doesn't open");
const k = recoveryKey(handOffOpened.key, H(cleoEntry.serverHalf), cleoEntry.id, ids.ben);
const recovered = openType2(cleoEntry.keyWrap, k);
if (!recovered.equals(userKeys.ben)) throw new Error("the user key");
const userKeyProof = hkdf(userKeys.ben, utf8("passbundle user key proof v1"), utf8(ids.ben), 32);
const recovery = {
  name: "Ben's request, approved by Cleo",
  requestId: ids.request,
  handOff: handOff.wrap,
  serverHalf: cleoEntry.serverHalf,
  keyWrap: cleoEntry.keyWrap,
  entryId: cleoEntry.id,
  userId: ids.ben,
  recoveryKey: hex(k),
  userKey: hex(recovered),
  userKeyProofHash: b64(sha256(userKeyProof)),
};
// Neither half opens anything alone, nor with the other's place swapped.
const halvesAlone = [
  { name: "the helper's half twice", helperHalf: cleoEntry.helperHalf, serverHalf: cleoEntry.helperHalf },
  { name: "the server's half twice", helperHalf: cleoEntry.serverHalf, serverHalf: cleoEntry.serverHalf },
  { name: "the halves swapped", helperHalf: cleoEntry.serverHalf, serverHalf: cleoEntry.helperHalf },
  { name: "Dev's server half with Cleo's helper half", helperHalf: cleoEntry.helperHalf, serverHalf: entryNamed("Dev, named by Ben").serverHalf },
  { name: "the right halves under Dev's entry id", helperHalf: cleoEntry.helperHalf, serverHalf: cleoEntry.serverHalf, entryId: ids.devEntry },
].map((r) => {
  const key = recoveryKey(H(r.helperHalf), H(r.serverHalf), r.entryId ?? cleoEntry.id, ids.ben);
  if (openType2(cleoEntry.keyWrap, key)) throw new Error(`${r.name} opens`);
  return { ...r, entryId: r.entryId ?? cleoEntry.id, keyWrap: cleoEntry.keyWrap, refusedAt: "mac" };
});

// The server's half, refused when anything it's bound to changes.
const devEntry = entryNamed("Dev, named by Ben");
const changedSealed = (() => {
  const raw = Buffer.from(cleoEntry.serverHalfSealed.sealed.slice(3), "base64");
  raw[20] ^= 0x01;
  return `v2.${b64(raw)}`;
})();
const otherSecretKey = hkdf(Buffer.alloc(32, 0x11), Buffer.alloc(0), utf8(SERVER_LABEL), 32);
const serverHalfRefusals = [
  { name: "Cleo's entry's half read as Dev's entry", sealed: cleoEntry.serverHalfSealed.sealed, entryId: ids.devEntry, userId: ids.ben, secret: "the server's" },
  { name: "read for another person", sealed: cleoEntry.serverHalfSealed.sealed, entryId: ids.cleoEntry, userId: ids.ana, secret: "the server's" },
  { name: "a changed byte", sealed: changedSealed, entryId: ids.cleoEntry, userId: ids.ben, secret: "the server's" },
  { name: "the v1 prefix", sealed: `v1.${cleoEntry.serverHalfSealed.sealed.slice(3)}`, entryId: ids.cleoEntry, userId: ids.ben, secret: "the server's" },
  { name: "another server's secret", sealed: cleoEntry.serverHalfSealed.sealed, entryId: ids.cleoEntry, userId: ids.ben, secret: "another" },
].map((r) => {
  const key = r.secret === "another" ? otherSecretKey : serverKey;
  if (openServer(key, serverAad(r.entryId, r.userId), r.sealed)) throw new Error(`${r.name} opens`);
  return r;
});
if (devEntry.serverHalfSealed.sealed === cleoEntry.serverHalfSealed.sealed) throw new Error("two entries, one sealed half");

// A family vouches for its owners' keys: a tag only someone holding the
// family's key can make, over the owner's id and the SHA-256 of their hybrid
// public key. Each owner's own device makes theirs; a member's device checks
// it with the family's key before it wraps a half to that owner.
const FAMILY_SALT = utf8("passbundle family helpers v1");
const familyTagKey = (orgKey, orgId) => hkdf(orgKey, FAMILY_SALT, utf8(orgId), 32);
const familyTag = (orgKey, orgId, ownerId, ownerKeyHash) =>
  `v1.${b64url(hmac256(familyTagKey(orgKey, orgId), Buffer.concat([utf8("owner"), zero, utf8(orgId), zero, utf8(ownerId), zero, ownerKeyHash])))}`;
const anaTag = familyTag(familyKey, ids.family, ids.ana, sha256(pubOf("ana")));
const familyTags = {
  organizationId: ids.family,
  organizationKey: hex(familyKey),
  tagKey: hex(familyTagKey(familyKey, ids.family)),
  tags: [{ name: "Ana, an owner", ownerId: ids.ana, ownerKey: "ana", ownerKeySha256: hex(sha256(pubOf("ana"))), tag: anaTag }],
  refusals: [
    { name: "Ana's tag on Eve's key", tag: anaTag, ownerId: ids.ana, ownerKeySha256: hex(sha256(pubOf("eve"))), organizationId: ids.family, organizationKey: hex(familyKey) },
    { name: "Ana's tag for Cleo", tag: anaTag, ownerId: ids.cleo, ownerKeySha256: hex(sha256(pubOf("ana"))), organizationId: ids.family, organizationKey: hex(familyKey) },
    { name: "Ana's tag in another family", tag: anaTag, ownerId: ids.ana, ownerKeySha256: hex(sha256(pubOf("ana"))), organizationId: ids.otherFamily, organizationKey: hex(familyKey) },
    { name: "a tag made with another family's key", tag: familyTag(bytes(0x16, 64), ids.family, ids.ana, sha256(pubOf("ana"))), ownerId: ids.ana, ownerKeySha256: hex(sha256(pubOf("ana"))), organizationId: ids.family, organizationKey: hex(familyKey) },
    { name: "no prefix", tag: anaTag.slice(3), ownerId: ids.ana, ownerKeySha256: hex(sha256(pubOf("ana"))), organizationId: ids.family, organizationKey: hex(familyKey) },
  ],
};
for (const r of familyTags.refusals) {
  if (r.tag === familyTag(H(r.organizationKey), r.organizationId, r.ownerId, H(r.ownerKeySha256))) throw new Error(`${r.name} matches`);
}

// Wraps opening must refuse, as hybrid-wrap-v1.json names where: the stages
// piece 1 pins already aren't repeated; these are the new purposes'.
const cleoWrap = cleoEntry.helperHalfWrap.wrap;
const cleoCtx = cleoEntry.helperHalfWrap.context;
const legacyForCleo = seal({ recipient: "cleo", purpose: 3, context: ["2c5f8b1e-4a7d-4c0f-93e6-9d2a5c8f1b4a", ids.ben, ids.cleo], key: userKeys.ben });
const relabeled = (() => {
  const raw = Buffer.from(legacyForCleo.text.slice(4), "base64");
  raw[7] = 7;
  return `pq1.${b64(raw)}`;
})();
const sealedAs8 = seal({ recipient: "cleo", purpose: 7, sealPurpose: 8, context: cleoCtx, key: H(cleoEntry.helperHalf) });
const refusals = [
  { name: "Cleo's half read as a hand-off", wrap: cleoWrap, reader: "cleo", purpose: 8, context: cleoCtx, refusedAt: "purpose" },
  { name: "the hand-off read as a helper's half", wrap: handOff.wrap, reader: "request", purpose: 7, context: handOffContext, refusedAt: "purpose" },
  { name: "a legacy contact's wrap where a helper's half belongs", wrap: legacyForCleo.text, reader: "cleo", purpose: 7, context: cleoCtx, refusedAt: "purpose" },
  { name: "Cleo's half read as a legacy contact's wrap", wrap: cleoWrap, reader: "cleo", purpose: 3, context: cleoCtx, refusedAt: "purpose" },
  { name: "Cleo's half read by Dev", wrap: cleoWrap, reader: "dev", purpose: 7, context: [ids.cleoEntry, ids.ben, ids.dev], refusedAt: "recipient" },
  { name: "the hand-off read by the other request's key", wrap: handOff.wrap, reader: "other request", purpose: 8, context: [ids.otherRequest, ids.ben, ids.cleo], refusedAt: "recipient" },
  { name: "a legacy contact's wrap with its purpose byte changed to 7", wrap: relabeled, reader: "cleo", purpose: 7, context: cleoCtx, refusedAt: "open" },
  { name: "sealed as a hand-off, its header says helper's half", wrap: sealedAs8.text, reader: "cleo", purpose: 7, context: cleoCtx, refusedAt: "open" },
  { name: "Cleo's half for another entry", wrap: cleoWrap, reader: "cleo", purpose: 7, context: [ids.devEntry, ids.ben, ids.cleo], refusedAt: "open" },
  { name: "Cleo's half for another person", wrap: cleoWrap, reader: "cleo", purpose: 7, context: [ids.cleoEntry, ids.ana, ids.cleo], refusedAt: "open" },
  { name: "Cleo's half with the ids swapped", wrap: cleoWrap, reader: "cleo", purpose: 7, context: [ids.cleoEntry, ids.cleo, ids.ben], refusedAt: "open" },
  { name: "Cleo's half without the helper's id", wrap: cleoWrap, reader: "cleo", purpose: 7, context: [ids.cleoEntry, ids.ben], refusedAt: "open" },
  { name: "the hand-off for another request", wrap: handOff.wrap, reader: "request", purpose: 8, context: [ids.otherRequest, ids.ben, ids.cleo], refusedAt: "open" },
  { name: "the hand-off from another helper", wrap: handOff.wrap, reader: "request", purpose: 8, context: [ids.request, ids.ben, ids.dev], refusedAt: "open" },
  { name: "the hand-off with the request id in capitals", wrap: handOff.wrap, reader: "request", purpose: 8, context: [ids.request.toUpperCase(), ids.ben, ids.cleo], refusedAt: "open" },
].map((r) => {
  const got = open(r.wrap, r.reader, r.purpose, r.context);
  if (got.refusedAt !== r.refusedAt) throw new Error(`${r.name}: refused at ${got.refusedAt}, not ${r.refusedAt}`);
  return { ...r, outcome: "damaged" };
});

// The forms the server takes before it stores one (it opens neither): a
// helper's half is a wrap of purpose 7 whose recipient hash names the
// helper's current hybrid public key; a hand-off is a wrap of purpose 8 whose
// recipient hash names the request's key. Commitments and nonces are
// standard base64 of 32 bytes; a request's key is a hybrid public key.
const formOf = (text, purpose, recipient) => {
  if (!text.startsWith("pq1.")) return false;
  const raw = strictB64(text.slice(4));
  return !!raw && raw.length === WRAP_LEN && raw[0] === FORMAT && raw.readUInt16BE(1) === KEM && raw.readUInt16BE(3) === KDF &&
    raw.readUInt16BE(5) === AEAD && raw[7] === purpose && raw.subarray(8, HEADER_LEN).equals(sha256(pubOf(recipient)));
};
const forms = {
  helperHalves: [
    { name: "Cleo's", value: cleoWrap, helper: "cleo", valid: true },
    { name: "Cleo's, against Dev's key", value: cleoWrap, helper: "dev", valid: false },
    { name: "a legacy contact's wrap to Cleo", value: legacyForCleo.text, helper: "cleo", valid: false },
    { name: "a hand-off", value: handOff.wrap, helper: "cleo", valid: false },
    { name: "a type 4 string", value: "4.AAAA", helper: "cleo", valid: false },
  ],
  handOffs: [
    { name: "Cleo's for Ben's request", value: handOff.wrap, request: "request", valid: true },
    { name: "against the other request's key", value: handOff.wrap, request: "other request", valid: false },
    { name: "a helper's half", value: cleoWrap, request: "request", valid: false },
    { name: "empty", value: "", request: "request", valid: false },
  ],
  nonces: [
    { name: "a nonce", value: n1.askerNonce, valid: true },
    { name: "a commitment", value: n1.commitment, valid: true },
    { name: "31 bytes", value: b64(bytes(0x11, 31)), valid: false },
    { name: "base64url", value: b64url(bytes(0xfb, 32)), valid: false },
    { name: "empty", value: "", valid: false },
  ],
};
for (const f of forms.helperHalves) if (formOf(f.value, 7, f.helper) !== f.valid) throw new Error(`form ${f.name}`);
for (const f of forms.handOffs) if (formOf(f.value, 8, f.request) !== f.valid) throw new Error(`form ${f.name}`);
for (const f of forms.nonces) if (((strictB64(f.value) ?? Buffer.alloc(0)).length === 32) !== f.valid) throw new Error(`form ${f.name}`);

const out = {
  description:
    "Recovery helpers, version 1 (DESIGN.md, Getting back into a personal account): for each helper, the helper's half wrapped to their hybrid key (purpose 7), the server's half sealed with the server's secret, and the user key wrapped under HKDF-SHA256 of both halves; the number both devices work out from a commitment; the helper's half handed to the request's key (purpose 8); the user key recovered from them; the person's record of whose key they checked; a family's tag on an owner's key; wraps opening must refuse; and the forms the server takes. Hybrid keys and KEM outputs from official/concrete-hybrid-kems-04-b3.json. Made by make-recovery-helpers-v1.mjs.",
  suite: { format: FORMAT, kem: KEM, kdf: KDF, aead: AEAD, wrapBytes: WRAP_LEN, prefix: "pq1." },
  purposes: [7, 8].map((p) => ({ purpose: p, name: PURPOSES[p], info: hex(infoFor(p)) })),
  derivation: {
    helperSalt: HELPER_SALT.toString("utf8"),
    numberLabel: NUMBER_LABEL.toString("utf8"),
    serverLabel: SERVER_LABEL,
    familySalt: FAMILY_SALT.toString("utf8"),
    pinLabel: "passbundle helper pin v1",
    userKeyProofSalt: "passbundle user key proof v1",
  },
  server: { secret: b64(serverSecret), key: hex(serverKey) },
  keys,
  entries,
  numbers,
  numberRefusals,
  numberDiffers,
  handOff,
  recovery,
  halvesAlone,
  serverHalfRefusals,
  familyTags,
  refusals,
  forms,
};
process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
