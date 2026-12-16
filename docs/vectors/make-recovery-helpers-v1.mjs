// Makes docs/vectors/recovery-helpers-v1.json:
//
//   node docs/vectors/make-recovery-helpers-v1.mjs > docs/vectors/recovery-helpers-v1.json
//
// Recovery helpers (DESIGN.md, "Getting back into a personal account",
// "Recovery helpers"): for each helper entry, a helper's half and a server's
// half (64 bytes each); the helper's half wrapped to the helper's own helper
// key (a hybrid key, purpose 7, "recovery helper"); the server's half and the
// approval key sealed with the helpers' seal key; the user key wrapped under
// the key both halves make; the helper's pin of the person, under a key from
// the helper key's own seed (never a user key); the person's helper list
// with its counter. Then the two bound comparisons, each a six-digit number
// from a commitment and both devices' nonces, with every input frozen before
// it's used: confirming a helper, and a helper approving a request; the MACs
// on what a helper's device sends; the helper's half handed to
// the request's key (purpose 8, "recovery hand-off"); the user key recovered
// from them and checked against the person's key hash; keys a device must
// refuse to seal to; a key change on either side; a helper replacing their
// helper key; the order rules each device keeps; what
// must be refused; and the forms the server takes.
//
// The hybrid wrap is "Quantum-safe encryption"'s (MLKEM1024-P384, HKDF-SHA384,
// AES-256-GCM, in HPKE's base mode), made as make-hybrid-wrap-v1.mjs makes it:
// Node can't encapsulate to an ML-KEM key from fixed randomness, so every
// hybrid key and every KEM output here is an official vector's
// (official/concrete-hybrid-kems-04-b3.json, which arrives with piece 1), each
// checked with Node first. Ben, Cleo, Dev, and Ana have hybrid-wrap-v1.json's
// ids. Plain Node only; Go's standard library (check-recovery/) checks every
// value again. Everything here is made up for these vectors and protects
// nothing.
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


// Who and what, with fixed ids. Ben, Cleo, Dev, Ana, and Eve have
// hybrid-wrap-v1.json's ids; their hybrid keys here are other official
// vectors' (each person's helper key is its own pair, not the account's).
const ids = {
  ben: "b3e6a9d2-5c8f-4e1b-a4d7-0f2c6e9b3a58",
  cleo: "c1f4b7e0-3a6d-4c9f-8e2b-5d8a1c4f7e09",
  dev: "d5a8c1f4-7e0b-4d3a-b6c9-2f5e8b1d4a76",
  ana: "4d8f5c2a-6b1e-4f3a-9c7d-2e5b8a1f0c3d",
  eve: "f2b5e8c1-4a7d-4b0e-8c3f-6a9d2e5b8f14",
  carl: "1e4b7d0a-3c6f-4e9b-b2d5-8a1c4f7e0b3d",
  family: "5e8b1d4a-7c0f-4a3e-b6d9-2f5c8e1b4a70",
  cleoEntry: "6f9c2e5b-8d1a-4b4f-97e0-3a6d9f2c5b81",
  devEntry: "7a0d3f6c-9e2b-4c5a-a8f1-4b7e0a3d6c92",
  anaEntry: "8b1e4a7d-0f3c-4d6b-b9a2-5c8f1b4e7da3",
  carlEntry: "2f5c8e1b-4d7a-4f0c-83e6-9b2d5a8c1f4e",
  request: "9c2f5b8e-1a4d-4e7c-8ab3-6d9a2c5f8eb4",
  otherRequest: "ad306c9f-2b5e-4f8d-9bc4-7e0b3d6a9fc5",
};
const emails = {
  ben: "ben@example.test",
  cleo: "cleo@example.test",
  dev: "dev@example.test",
  ana: "ana@example.test",
  carl: "carl@example.test",
};
const userKeys = {
  ben: bytes(0x20, 64),
  benAfterKeyChange: bytes(0x24, 64),
  cleo: bytes(0x70, 64),
  cleoAfterKeyChange: bytes(0x74, 64),
  dev: bytes(0x60, 64),
  ana: bytes(0x30, 64),
};
const keySpecs = [
  { name: "ben account", kind: "account", owner: "ben", id: ids.ben, part: b3Part(9) },
  { name: "carl account", kind: "account", owner: "carl", id: ids.carl, part: b3Part(8) },
  { name: "cleo helper", kind: "helper key", owner: "cleo", id: ids.cleo, part: b3Part(4) },
  { name: "cleo new helper", kind: "helper key", owner: "cleo", id: ids.cleo, part: b3Part(3) },
  { name: "dev helper", kind: "helper key", owner: "dev", id: ids.dev, part: b3Part(1) },
  { name: "ana helper", kind: "helper key", owner: "ana", id: ids.ana, part: b3Part(2) },
  { name: "eve", kind: "a key the server made", owner: null, id: ids.eve, part: b3Part(10) },
  { name: "request", kind: "recovery request", owner: null, id: ids.request, part: b3Part(6) },
  { name: "other request", kind: "recovery request", owner: null, id: ids.otherRequest, part: b3Part(7) },
];
const privateForm = (seed) => Buffer.concat([Buffer.from([FORMAT]), u16(KEM), seed]);
const keys = keySpecs.map((k, i) => {
  const pub = publicKeyOf(k.part);
  const out = { name: k.name, kind: k.kind, id: k.id, seed: hex(k.part.seed), from: k.part.from, publicKey: b64(pub), sha256: hex(sha256(pub)) };
  if (k.kind === "account" && userKeys[k.owner]) {
    out.privateFormKey = hex(userKeys[k.owner]);
    out.privateFormType2 = type2(userKeys[k.owner], bytes(0xa0 + i, 16), privateForm(k.part.seed));
  }
  return out;
});
const keyNamed = (name) => {
  const k = keys.find((x) => x.name === name);
  if (!k) throw new Error(`no key ${name}`);
  return k;
};
const partNamed = (name) => keySpecs.find((k) => k.name === name).part;
const pubOf = (name) => Buffer.from(keyNamed(name).publicKey, "base64");
const keyHash = (name) => sha256(pubOf(name));
const benKeyHash = keyHash("ben account");
// Ben's account private form under his user key after his key change: the
// same seed, under the new user key.
const benPrivateFormAfter = type2(userKeys.benAfterKeyChange, bytes(0xaf, 16), privateForm(partNamed("ben account").seed));

// The helpers' seal key: a secret of its own, kept outside the data folder,
// in piece 6's file form; HKDF-SHA256 of it with an empty salt and the label
// as info, 32 bytes. Sealed values: AES-256-GCM, "v2." and the base64 of the
// nonce, the ciphertext, and the tag, bound to what they are by their
// associated data.
const SEAL_LABEL = "passbundle recovery helper halves v1";
const sealSecret = Buffer.from(Array.from({ length: 32 }, (_, i) => (0x21 + 5 * i) & 0xff));
const sealKey = hkdf(sealSecret, Buffer.alloc(0), utf8(SEAL_LABEL), 32);
const halfAad = (entryId, userId) => utf8(`recovery helper half\u0000entry ${entryId}\u0000user ${userId}`);
const approvalKeyAad = (entryId, userId) => utf8(`recovery helper approval key\u0000entry ${entryId}\u0000user ${userId}`);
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

// What each entry's halves make.
const HELPER_SALT = utf8("passbundle recovery helper v1");
const APPROVAL_SALT = utf8("passbundle helper approval key v1");
const idPair = (entryId, userId) => Buffer.concat([utf8(entryId), zero, utf8(userId)]);
const recoveryKey = (helperHalf, serverHalf, entryId, userId) =>
  hkdf(Buffer.concat([helperHalf, serverHalf]), HELPER_SALT, idPair(entryId, userId), 64);
const approvalKey = (helperHalf, entryId, userId) => hkdf(helperHalf, APPROVAL_SALT, idPair(entryId, userId), 32);

// The person's helper list: one type 2 string under the person's user key
// of a label, the person's id, a counter (8 bytes, big-endian) that grows
// with every change, then each entry, ordered by its id: the entry's id, the
// helper's id, email, and kind, each followed by a zero byte, then the
// SHA-256 of the helper key it was confirmed for. Each of the person's
// devices remembers the highest counter it has seen and refuses a lower one.
const LIST_LABEL = utf8("passbundle helper list v1");
const u64 = (n) => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(n));
  return b;
};
const listItem = (entryId, helperId, helperEmail, kind, helperKeyHash) =>
  Buffer.concat([utf8(entryId), zero, utf8(helperId), zero, utf8(helperEmail), zero, utf8(kind), zero, helperKeyHash]);
function listText(personId, counter, items) {
  const sorted = [...items].sort((a, b) => (a.entryId < b.entryId ? -1 : a.entryId > b.entryId ? 1 : 0));
  return Buffer.concat([LIST_LABEL, zero, utf8(personId), zero, u64(counter), ...sorted.map((i) => listItem(i.entryId, i.helperId, i.helperEmail, i.kind, i.helperKeyHash))]);
}
// The helper's pin of the person: a type 2 string under a key from the
// helper key's own seed (HKDF-SHA256, salt the label, info the helper's id,
// 64 bytes), never under the helper's user key, of the label, the entry's
// id, the person's id and email, each followed by a zero byte, then the
// SHA-256 of the person's account hybrid key. Emails as the server keeps
// them, in lowercase.
const HELPED_LABEL = utf8("passbundle helped pin v1");
const helperPinKey = (helperSeed, helperId) => hkdf(helperSeed, HELPED_LABEL, utf8(helperId), 64);
const helperPinText = (entryId, personId, personEmail, personKeyHash) =>
  Buffer.concat([HELPED_LABEL, zero, utf8(entryId), zero, utf8(personId), zero, utf8(personEmail), zero, personKeyHash]);

// The bound comparisons. Whoever's key is checked (the "shower") commits to
// it and a 32-byte nonce first; the other device (the "typer") stores the
// commitment, then sends a nonce of its own; the shower opens its nonce only
// after it holds the typer's; both work out six digits from everything, and
// the typer's person types what the shower's screen says.
const NUMBER_LABEL = utf8("passbundle helper number v1");
const CONFIRM_LABEL = utf8("passbundle helper confirm v1");
const sixDigits = (h) => String(h.readBigUInt64BE(0) % 1000000n).padStart(6, "0");
// Approving a request: the asking device shows, the helper's device types.
const approvalCommitment = (requestId, round, requestKeyHash, askerNonce) =>
  sha256(Buffer.concat([NUMBER_LABEL, zero, utf8("commit"), zero, utf8(requestId), zero, Buffer.from([round]), requestKeyHash, askerNonce]));
const approvalHash = (v) =>
  sha256(
    Buffer.concat([
      NUMBER_LABEL, zero, utf8("number"), zero, utf8(v.requestId), zero, utf8(v.entryId), zero, utf8(v.personId), zero, utf8(v.helperId), zero,
      Buffer.from([v.round]), H(v.requestKeySha256), H(v.personKeySha256), Buffer.from(v.askerNonce, "base64"), Buffer.from(v.helperNonce, "base64"),
    ]),
  );
// Confirming a helper: the helper's device shows, the person's device types.
const confirmCommitment = (entryId, round, helperKeyHash, helperNonce) =>
  sha256(Buffer.concat([CONFIRM_LABEL, zero, utf8("commit"), zero, utf8(entryId), zero, Buffer.from([round]), helperKeyHash, helperNonce]));
const confirmHash = (v) =>
  sha256(
    Buffer.concat([
      CONFIRM_LABEL, zero, utf8("number"), zero, utf8(v.entryId), zero, utf8(v.personId), zero, utf8(v.personEmail), zero, utf8(v.helperId), zero,
      utf8(v.helperEmail), zero, Buffer.from([v.round]), H(v.helperKeySha256), H(v.personKeySha256), Buffer.from(v.helperNonce, "base64"),
      Buffer.from(v.personNonce, "base64"),
    ]),
  );
// An approval's MAC, under the approval key, over the request, the entry,
// the round, and the number's hash.
// Every message a helper's device sends about a request carries a MAC under
// the approval key, each kind with its own label: opening (over the
// commitment it stored), approving and a wrong number (over the number's
// hash), and denying (over nothing more).
const MAC_LABELS = {
  approve: "passbundle helper approval v1",
  open: "passbundle helper open v1",
  deny: "passbundle helper deny v1",
  "wrong number": "passbundle helper wrong number v1",
};
const helperMac = (kind, key, requestId, entryId, round, tail) =>
  hmac256(key, Buffer.concat([utf8(MAC_LABELS[kind]), zero, utf8(requestId), zero, utf8(entryId), zero, Buffer.from([round]), tail]));
const approvalMac = (key, requestId, entryId, round, numberHash) => helperMac("approve", key, requestId, entryId, round, numberHash);

// The entries: Cleo and Dev, named by Ben; Ana, an owner of Ben's family.
const helperKeyOf = { cleo: "cleo helper", dev: "dev helper", ana: "ana helper" };
function makeEntry(e) {
  const helperKey = e.helperKey ?? helperKeyOf[e.helper];
  const helperId = ids[e.helper];
  const personKeyHash = hex(benKeyHash);
  const context = [e.id, ids.ben, helperId, personKeyHash];
  const w = seal({ recipient: helperKey, purpose: 7, context, key: e.helperHalf });
  const opened = open(w.text, helperKey, 7, context);
  if (!opened.key || !opened.key.equals(e.helperHalf)) throw new Error(`${e.name}: the helper's half doesn't open`);
  const k = recoveryKey(e.helperHalf, e.serverHalf, e.id, ids.ben);
  const keyWrap = type2(k, e.iv, e.userKey);
  if (!openType2(keyWrap, k).equals(e.userKey)) throw new Error(`${e.name}: the key wrap doesn't open`);
  const ak = approvalKey(e.helperHalf, e.id, ids.ben);
  const sealedHalf = sealServer(sealKey, e.nonce, halfAad(e.id, ids.ben), e.serverHalf);
  const sealedApprovalKey = sealServer(sealKey, bytes(e.nonce[0] + 0x10, 12), approvalKeyAad(e.id, ids.ben), ak);
  if (!openServer(sealKey, halfAad(e.id, ids.ben), sealedHalf).equals(e.serverHalf)) throw new Error("the sealed half");
  const hp = helperPinText(e.id, ids.ben, emails.ben, benKeyHash);
  const hpKey = helperPinKey(partNamed(helperKey).seed, helperId);
  return {
    name: e.name,
    id: e.id,
    kind: e.kind,
    organization: e.organization ?? null,
    personId: ids.ben,
    personEmail: emails.ben,
    personKeySha256: personKeyHash,
    userKey: hex(e.userKey),
    helper: e.helper,
    helperId,
    helperEmail: emails[e.helper],
    helperKey,
    helperKeySha256: hex(keyHash(helperKey)),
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
    serverHalfSealed: { nonce: hex(e.nonce), aad: hex(halfAad(e.id, ids.ben)), sealed: sealedHalf },
    approvalKey: hex(ak),
    approvalKeySealed: { nonce: hex(bytes(e.nonce[0] + 0x10, 12)), aad: hex(approvalKeyAad(e.id, ids.ben)), sealed: sealedApprovalKey },
    recoveryKey: hex(k),
    keyWrapIv: hex(e.iv),
    keyWrap,
    helperPin: { key: hex(hpKey), iv: hex(e.pinIvs[1]), plaintext: hex(hp), sealed: type2(hpKey, e.pinIvs[1], hp) },
  };
}
const entrySpecs = [
  { name: "Cleo, named by Ben", id: ids.cleoEntry, kind: "named", helper: "cleo", userKey: userKeys.ben, helperHalf: bytes(0x41, 64), serverHalf: bytes(0x81, 64), nonce: bytes(0xe0, 12), iv: bytes(0xb0, 16), pinIvs: [bytes(0xc0, 16), bytes(0xd0, 16)] },
  { name: "Dev, named by Ben", id: ids.devEntry, kind: "named", helper: "dev", userKey: userKeys.ben, helperHalf: bytes(0x51, 64), serverHalf: bytes(0x91, 64), nonce: bytes(0xe1, 12), iv: bytes(0xb1, 16), pinIvs: [bytes(0xc1, 16), bytes(0xd1, 16)] },
  { name: "Ana, an owner of Ben's family", id: ids.anaEntry, kind: "family", organization: ids.family, helper: "ana", userKey: userKeys.ben, helperHalf: bytes(0x61, 64), serverHalf: bytes(0xa1, 64), nonce: bytes(0xe2, 12), iv: bytes(0xb2, 16), pinIvs: [bytes(0xc2, 16), bytes(0xd2, 16)] },
];
const entries = entrySpecs.map(makeEntry);
const entryNamed = (name) => entries.find((e) => e.name === name);
const cleoEntry = entryNamed("Cleo, named by Ben");
const devEntry = entryNamed("Dev, named by Ben");

// Confirming Cleo as Ben's helper: Cleo's device shows the number.
const confirmBase = {
  entryId: ids.cleoEntry,
  personId: ids.ben,
  personEmail: emails.ben,
  personKeySha256: hex(benKeyHash),
  helperId: ids.cleo,
  helperEmail: emails.cleo,
  helperKeySha256: hex(keyHash("cleo helper")),
  round: 1,
  helperNonce: b64(bytes(0x15, 32)),
  personNonce: b64(bytes(0x25, 32)),
};
const withConfirm = (v) => {
  const h = confirmHash(v);
  return { ...v, commitment: b64(confirmCommitment(v.entryId, v.round, H(v.helperKeySha256), Buffer.from(v.helperNonce, "base64"))), hash: hex(h), number: sixDigits(h) };
};
const confirms = [
  { name: "Ben confirms Cleo", ...withConfirm(confirmBase) },
  { name: "Ben checks Cleo's new helper key", ...withConfirm({ ...confirmBase, helperKeySha256: hex(keyHash("cleo new helper")), helperNonce: b64(bytes(0x16, 32)), personNonce: b64(bytes(0x26, 32)) }) },
];
const confirmDiffers = [
  { name: "a helper key the server swapped in (Eve's)", field: "helperKeySha256", value: hex(keyHash("eve")) },
  { name: "the person's key as the server told Cleo's device (Carl's)", field: "personKeySha256", value: hex(keyHash("carl account")) },
  { name: "another person's email", field: "personEmail", value: emails.carl },
  { name: "another helper's email", field: "helperEmail", value: emails.dev },
  { name: "another helper", field: "helperId", value: ids.dev },
  { name: "another entry", field: "entryId", value: ids.devEntry },
  { name: "another person", field: "personId", value: ids.carl },
  { name: "another helper nonce", field: "helperNonce", value: b64(bytes(0x17, 32)) },
  { name: "another person nonce", field: "personNonce", value: b64(bytes(0x27, 32)) },
  { name: "round 2", field: "round", value: 2 },
].map((d) => {
  const v = { ...confirmBase, [d.field]: d.value };
  const n = sixDigits(confirmHash(v));
  if (n === confirms[0].number) throw new Error(`${d.name}: the same number`);
  return { ...d, number: n };
});

// Ben asks, and Cleo's device approves: the asking device shows the number.
const approvalBase = {
  requestId: ids.request,
  requestKey: "request",
  requestKeySha256: hex(keyHash("request")),
  entryId: ids.cleoEntry,
  personId: ids.ben,
  personKeySha256: hex(benKeyHash),
  helperId: ids.cleo,
  round: 1,
  askerNonce: b64(bytes(0x11, 32)),
  helperNonce: b64(bytes(0x33, 32)),
};
const withApproval = (v, entry) => {
  const h = approvalHash(v);
  const key = H(entry.approvalKey);
  const c = approvalCommitment(v.requestId, v.round, H(v.requestKeySha256), Buffer.from(v.askerNonce, "base64"));
  return {
    ...v,
    commitment: b64(c),
    hash: hex(h),
    number: sixDigits(h),
    approvalMac: b64(approvalMac(key, v.requestId, v.entryId, v.round, h)),
    openMac: b64(helperMac("open", key, v.requestId, v.entryId, v.round, c)),
    denyMac: b64(helperMac("deny", key, v.requestId, v.entryId, v.round, Buffer.alloc(0))),
    wrongNumberMac: b64(helperMac("wrong number", key, v.requestId, v.entryId, v.round, h)),
  };
};
const approvals = [
  { name: "Ben asks, Cleo approves (round 1)", ...withApproval(approvalBase, cleoEntry) },
  { name: "Ben asks again in round 2 after round 1 timed out", ...withApproval({ ...approvalBase, round: 2, askerNonce: b64(bytes(0x12, 32)), helperNonce: b64(bytes(0x34, 32)) }, cleoEntry) },
  { name: "Ben's other request, Dev approves", ...withApproval({ ...approvalBase, requestId: ids.otherRequest, requestKey: "other request", requestKeySha256: hex(keyHash("other request")), entryId: ids.devEntry, helperId: ids.dev, askerNonce: b64(bytes(0x13, 32)), helperNonce: b64(bytes(0x35, 32)) }, devEntry) },
];
const a1 = approvals[0];
// Each changes one input from the first; its number differs. "A request
// key the server swapped in" is how a hacked server would take the helper's
// half: the number on Ben's screen isn't the one Cleo's device works out.
const approvalDiffers = [
  { name: "a request key the server swapped in (Eve's)", field: "requestKeySha256", value: hex(keyHash("eve")) },
  { name: "another entry (Carl's, relabeled as Ben's)", field: "entryId", value: ids.carlEntry },
  { name: "another person", field: "personId", value: ids.carl },
  { name: "another person's key", field: "personKeySha256", value: hex(keyHash("carl account")) },
  { name: "another helper", field: "helperId", value: ids.dev },
  { name: "another request", field: "requestId", value: ids.otherRequest },
  { name: "another asker nonce", field: "askerNonce", value: b64(bytes(0x14, 32)) },
  { name: "another helper nonce", field: "helperNonce", value: b64(bytes(0x36, 32)) },
  { name: "round 2", field: "round", value: 2 },
].map((d) => {
  const v = { ...approvalBase, [d.field]: d.value };
  const n = sixDigits(approvalHash(v));
  if (n === a1.number) throw new Error(`${d.name}: the same number`);
  return { ...d, number: n };
});
// Commitments that mustn't check, each against the first approval's.
const commitmentRefusals = [
  { name: "another nonce shown than the one committed to", requestId: ids.request, round: 1, requestKeySha256: a1.requestKeySha256, askerNonce: b64(bytes(0x14, 32)) },
  { name: "another request key than the one committed to", requestId: ids.request, round: 1, requestKeySha256: hex(keyHash("eve")), askerNonce: a1.askerNonce },
  { name: "round 1's commitment shown in round 2", requestId: ids.request, round: 2, requestKeySha256: a1.requestKeySha256, askerNonce: a1.askerNonce },
  { name: "the commitment for another request", requestId: ids.otherRequest, round: 1, requestKeySha256: a1.requestKeySha256, askerNonce: a1.askerNonce },
].map((r) => {
  if (b64(approvalCommitment(r.requestId, r.round, H(r.requestKeySha256), Buffer.from(r.askerNonce, "base64"))) === a1.commitment) {
    throw new Error(`${r.name}: the commitment matches`);
  }
  return { ...r, commitment: a1.commitment };
});
// MACs the server must refuse. Each names the entry whose approval key the
// server would use, so the checker takes that key from the entry it checked.
const macRefusals = [
  { name: "the approval's MAC sent as a denial", kind: "deny", mac: a1.approvalMac, entry: cleoEntry.name, requestId: ids.request, round: 1 },
  { name: "the denial's MAC sent as an approval", kind: "approve", mac: a1.denyMac, entry: cleoEntry.name, requestId: ids.request, round: 1, hash: a1.hash },
  { name: "the opening's MAC sent as a wrong number", kind: "wrong number", mac: a1.openMac, entry: cleoEntry.name, requestId: ids.request, round: 1, hash: a1.hash },
  { name: "round 1's approval MAC for round 2", kind: "approve", mac: a1.approvalMac, entry: cleoEntry.name, requestId: ids.request, round: 2, hash: approvals[1].hash },
  { name: "the approval MAC for another request", kind: "approve", mac: a1.approvalMac, entry: cleoEntry.name, requestId: ids.otherRequest, round: 1, hash: a1.hash },
  { name: "Cleo's approval MAC checked under Dev's entry", kind: "approve", mac: a1.approvalMac, entry: devEntry.name, requestId: ids.request, round: 1, hash: a1.hash },
  { name: "a denial made without the helper's half (a stolen session's guess)", kind: "deny", mac: b64(hmac256(bytes(0x99, 32), Buffer.from("x"))), entry: cleoEntry.name, requestId: ids.request, round: 1 },
  { name: "an opening's MAC over another commitment", kind: "open", mac: a1.openMac, entry: cleoEntry.name, requestId: ids.request, round: 1, commitment: b64(bytes(0x55, 32)) },
].map((r) => {
  const e = entryNamed(r.entry);
  const tail = r.kind === "open" ? Buffer.from(r.commitment ?? a1.commitment, "base64") : r.kind === "deny" ? Buffer.alloc(0) : H(r.hash);
  const entryId = e.id;
  if (b64(helperMac(r.kind, H(e.approvalKey), r.requestId, entryId, r.round, tail)) === r.mac) throw new Error(`${r.name} matches`);
  return r;
});

// The hand-off: Cleo's device opens its half and wraps it to the request's
// key (purpose 8), bound to the request, the entry, Ben, Cleo, and Ben's key.
const handOffContext = [ids.request, ids.cleoEntry, ids.ben, ids.cleo, hex(benKeyHash)];
const handOffWrap = seal({ recipient: "request", purpose: 8, context: handOffContext, key: H(cleoEntry.helperHalf) });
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

// The asking device after the wait: the hand-off, the server's half, and the
// key wrap give the user key, which must open an account private form whose
// public key has the hash the number bound.
const handOffOpened = open(handOff.wrap, "request", 8, handOffContext);
if (!handOffOpened.key || !handOffOpened.key.equals(H(cleoEntry.helperHalf))) throw new Error("the hand-off doesn't open");
const k = recoveryKey(handOffOpened.key, H(cleoEntry.serverHalf), cleoEntry.id, ids.ben);
const recovered = openType2(cleoEntry.keyWrap, k);
if (!recovered.equals(userKeys.ben)) throw new Error("the user key");
const benPrivateForm = keyNamed("ben account").privateFormType2;
const recovery = {
  name: "Ben's request, approved by Cleo",
  requestId: ids.request,
  handOff: handOff.wrap,
  serverHalf: cleoEntry.serverHalf,
  keyWrap: cleoEntry.keyWrap,
  entryId: cleoEntry.id,
  personId: ids.ben,
  recoveryKey: hex(k),
  userKey: hex(recovered),
  accountPrivateForm: benPrivateForm,
  boundPersonKeySha256: hex(benKeyHash),
};
// A server that made up the account's keys: a user key of its own opening a
// private form of its own (Eve's seed), whose hash isn't the one bound.
const fakeUserKey = bytes(0x99, 64);
const fakeRecovery = {
  name: "keys a hacked server made up",
  userKey: hex(fakeUserKey),
  accountPrivateForm: type2(fakeUserKey, bytes(0xae, 16), privateForm(partNamed("eve").seed)),
  boundPersonKeySha256: hex(benKeyHash),
  refusedAt: "key hash",
};

// The key wrap refused under keys from the wrong halves or the wrong ids.
// Each half named by its entry and which half it is, so the checker takes
// them from the entries it checked.
const halfOf = (entry, which) => ({ entry: entry.name, half: which });
const halfBytes = (h) => H(entryNamed(h.entry)[h.half === "helper" ? "helperHalf" : "serverHalf"]);
const halvesRefused = [
  { name: "the halves in the wrong order", first: halfOf(cleoEntry, "server"), second: halfOf(cleoEntry, "helper"), entryId: ids.cleoEntry, personId: ids.ben },
  { name: "Dev's server half with Cleo's helper half", first: halfOf(cleoEntry, "helper"), second: halfOf(devEntry, "server"), entryId: ids.cleoEntry, personId: ids.ben },
  { name: "the right halves under Dev's entry id", first: halfOf(cleoEntry, "helper"), second: halfOf(cleoEntry, "server"), entryId: ids.devEntry, personId: ids.ben },
  { name: "the right halves for another person", first: halfOf(cleoEntry, "helper"), second: halfOf(cleoEntry, "server"), entryId: ids.cleoEntry, personId: ids.carl },
].map((r) => {
  if (openType2(cleoEntry.keyWrap, recoveryKey(halfBytes(r.first), halfBytes(r.second), r.entryId, r.personId))) throw new Error(`${r.name} opens`);
  return { ...r, keyWrap: cleoEntry.name, refusedAt: "mac" };
});

// Sealed values refused when anything they're bound to changes.
const changedSealed = (() => {
  const raw = Buffer.from(cleoEntry.serverHalfSealed.sealed.slice(3), "base64");
  raw[20] ^= 0x01;
  return `v2.${b64(raw)}`;
})();
const sealRefusals = [
  { name: "Cleo's entry's half read as Dev's entry", sealed: cleoEntry.serverHalfSealed.sealed, kind: "half", entryId: ids.devEntry, userId: ids.ben, secret: "this server's" },
  { name: "read for another person", sealed: cleoEntry.serverHalfSealed.sealed, kind: "half", entryId: ids.cleoEntry, userId: ids.carl, secret: "this server's" },
  { name: "a changed byte", sealed: changedSealed, kind: "half", entryId: ids.cleoEntry, userId: ids.ben, secret: "this server's" },
  { name: "the v1 prefix", sealed: `v1.${cleoEntry.serverHalfSealed.sealed.slice(3)}`, kind: "half", entryId: ids.cleoEntry, userId: ids.ben, secret: "this server's" },
  { name: "another seal key", sealed: cleoEntry.serverHalfSealed.sealed, kind: "half", entryId: ids.cleoEntry, userId: ids.ben, secret: "another" },
  { name: "the approval key read as a half", sealed: cleoEntry.approvalKeySealed.sealed, kind: "half", entryId: ids.cleoEntry, userId: ids.ben, secret: "this server's" },
  { name: "the half read as an approval key", sealed: cleoEntry.serverHalfSealed.sealed, kind: "approval key", entryId: ids.cleoEntry, userId: ids.ben, secret: "this server's" },
].map((r) => {
  const key = r.secret === "another" ? hkdf(Buffer.alloc(32, 0x11), Buffer.alloc(0), utf8(SEAL_LABEL), 32) : sealKey;
  const aad = r.kind === "half" ? halfAad(r.entryId, r.userId) : approvalKeyAad(r.entryId, r.userId);
  if (openServer(key, aad, r.sealed)) throw new Error(`${r.name} opens`);
  return r;
});

// The helper's pins that mustn't match what a server might say now.
const pinRefusals = [
  { name: "Cleo's pin of Ben, against Carl's key", entry: cleoEntry.name, entryId: ids.cleoEntry, personId: ids.ben, email: emails.ben, keySha256: hex(keyHash("carl account")) },
  { name: "Cleo's pin of Ben, relabeled as Carl", entry: cleoEntry.name, entryId: ids.cleoEntry, personId: ids.carl, email: emails.carl, keySha256: hex(benKeyHash) },
  { name: "Cleo's pin of Ben, read as Carl's entry", entry: cleoEntry.name, entryId: ids.carlEntry, personId: ids.ben, email: emails.ben, keySha256: hex(benKeyHash) },
  { name: "Cleo's pin of Ben, against another email", entry: cleoEntry.name, entryId: ids.cleoEntry, personId: ids.ben, email: emails.carl, keySha256: hex(benKeyHash) },
];
for (const r of pinRefusals) {
  if (hex(helperPinText(r.entryId, r.personId, r.email, H(r.keySha256))) === entryNamed(r.entry).helperPin.plaintext) throw new Error(`${r.name} matches`);
}
// A helper's own key change touches none of this: the pin's key comes from
// the helper key's seed, which the helper's user key never wraps.
const helperKeyChange = {
  name: "Cleo changes her account's key",
  entry: cleoEntry.name,
  oldUserKey: hex(userKeys.cleo),
  newUserKey: hex(userKeys.cleoAfterKeyChange),
};
if (openType2(cleoEntry.helperPin.sealed, userKeys.cleo) || openType2(cleoEntry.helperPin.sealed, userKeys.cleoAfterKeyChange)) throw new Error("a pin under a user key");

// Ben's key change: new halves for Cleo, wrapped to her pinned helper key,
// a key wrap of his new user key, and a new pin under it; the old values
// open none of it.
const afterKeyChange = makeEntry({ ...entrySpecs[0], name: "Cleo, after Ben's key change", userKey: userKeys.benAfterKeyChange, helperHalf: bytes(0x45, 64), serverHalf: bytes(0x85, 64), nonce: bytes(0xe3, 12), iv: bytes(0xb3, 16), pinIvs: [bytes(0xc3, 16), bytes(0xd3, 16)] });
const keyChangeRefusals = [
  { name: "the old halves on the new key wrap", helperHalf: cleoEntry.helperHalf, serverHalf: cleoEntry.serverHalf, keyWrap: afterKeyChange.keyWrap },
  { name: "the new halves on the old key wrap", helperHalf: afterKeyChange.helperHalf, serverHalf: afterKeyChange.serverHalf, keyWrap: cleoEntry.keyWrap },
].map((r) => {
  if (openType2(r.keyWrap, recoveryKey(H(r.helperHalf), H(r.serverHalf), ids.cleoEntry, ids.ben))) throw new Error(`${r.name} opens`);
  return { ...r, entryId: ids.cleoEntry, personId: ids.ben, refusedAt: "mac" };
});
const keyChange = {
  newUserKey: hex(userKeys.benAfterKeyChange),
  accountPrivateForm: benPrivateFormAfter,
  entry: afterKeyChange,
  refusals: keyChangeRefusals,
};
// Cleo replaces her helper key: once Ben checked the new one (the second
// confirm above), his device makes new halves for it.
const afterReplace = makeEntry({ ...entrySpecs[0], name: "Cleo, after she replaced her helper key", helperKey: "cleo new helper", helperHalf: bytes(0x47, 64), serverHalf: bytes(0x87, 64), nonce: bytes(0xe4, 12), iv: bytes(0xb4, 16), pinIvs: [bytes(0xc4, 16), bytes(0xd4, 16)] });

// Ben's helper lists: after confirming all three (counter 3), and after his
// key change, under his new user key (counter 4).
const itemOf = (e) => ({ entryId: e.id, helperId: e.helperId, helperEmail: e.helperEmail, kind: e.kind, helperKeyHash: H(e.helperKeySha256) });
const makeList = (name, counter, userKey, iv, list) => {
  const text = listText(ids.ben, counter, list.map(itemOf));
  return { name, personId: ids.ben, counter, userKey: hex(userKey), entries: list.map((e) => e.name), plaintext: hex(text), iv: hex(iv), sealed: type2(userKey, iv, text) };
};
const anaEntry = entryNamed("Ana, an owner of Ben's family");
const lists = [
  makeList("Ben's list after confirming Cleo, Dev, and Ana", 3, userKeys.ben, bytes(0xc8, 16), entries),
  makeList("Ben's list after Dev stopped helping", 4, userKeys.ben, bytes(0xca, 16), [cleoEntry, anaEntry]),
  makeList("Ben's list after his key change", 5, userKeys.benAfterKeyChange, bytes(0xc9, 16), [afterKeyChange, anaEntry]),
  makeList("Ben's list after Dev stopped, sealed again at his key change", 4, userKeys.benAfterKeyChange, bytes(0xcb, 16), [cleoEntry, anaEntry]),
  makeList("A list at counter 4 that names Dev again", 4, userKeys.ben, bytes(0xcc, 16), entries),
];
// What the person's devices refuse, read from the sealed list itself: a
// list older than one they've seen (one under the same user key included),
// no list once they've seen one, and a list at the counter they remember
// whose content differs from the one they saw there (M8). The web vault's
// re-seal at a key change keeps the counter and the content, so it passes.
// Also entries a server might offer that the list doesn't hold.
const listRefusals = [
  { name: "the list from before Dev stopped, under the same key, after seeing counter 4", list: lists[0].name, remembered: 4, rememberedList: lists[1].name, refusedAt: "older" },
  { name: "the list after Dev stopped, after seeing it", list: lists[1].name, remembered: 4, rememberedList: lists[1].name, refusedAt: null },
  { name: "the list after the key change, on a device that saw counter 3", list: lists[2].name, remembered: 3, rememberedList: lists[0].name, refusedAt: null },
  { name: "the list after Dev stopped, after seeing the key change's", list: lists[1].name, remembered: 5, rememberedList: lists[2].name, refusedAt: "older" },
  { name: "no list, after seeing counter 4", list: null, remembered: 4, rememberedList: lists[1].name, refusedAt: "no list" },
  { name: "the web vault's re-seal at the key change, after seeing counter 4", list: lists[3].name, remembered: 4, rememberedList: lists[1].name, refusedAt: null },
  { name: "a list at counter 4 that names Dev again, after seeing counter 4 without him", list: lists[4].name, remembered: 4, rememberedList: lists[1].name, refusedAt: "other content" },
];
for (const x of listRefusals) {
  const l = lists.find((y) => y.name === x.list);
  const seen = lists.find((y) => y.name === x.rememberedList);
  if (seen.counter !== x.remembered) throw new Error(`${x.name}: the remembered list's counter`);
  const plain = l && openType2(l.sealed, H(l.userKey)).toString("hex");
  let want = null;
  if (!l) want = x.remembered > 0 ? "no list" : null;
  else if (l.counter < x.remembered) want = "older";
  else if (l.counter === x.remembered && plain !== seen.plaintext) want = "other content";
  if (want !== x.refusedAt) throw new Error(`${x.name}: ${want}`);
}
const listEntryRefusals = [
  { name: "Cleo's entry with a helper key the server swapped in", list: lists[0].name, entryId: ids.cleoEntry, helperId: ids.cleo, helperEmail: emails.cleo, kind: "named", keySha256: hex(keyHash("eve")) },
  { name: "Cleo's entry with another email", list: lists[0].name, entryId: ids.cleoEntry, helperId: ids.cleo, helperEmail: emails.dev, kind: "named", keySha256: hex(keyHash("cleo helper")) },
  { name: "Cleo as Dev's entry", list: lists[0].name, entryId: ids.devEntry, helperId: ids.cleo, helperEmail: emails.cleo, kind: "named", keySha256: hex(keyHash("cleo helper")) },
  { name: "Cleo as a family owner", list: lists[0].name, entryId: ids.cleoEntry, helperId: ids.cleo, helperEmail: emails.cleo, kind: "family", keySha256: hex(keyHash("cleo helper")) },
  { name: "Dev, after he stopped helping", list: lists[1].name, entryId: ids.devEntry, helperId: ids.dev, helperEmail: emails.dev, kind: "named", keySha256: hex(keyHash("dev helper")) },
];
for (const r of listEntryRefusals) {
  const l = lists.find((x) => x.name === r.list);
  if (Buffer.from(l.plaintext, "hex").includes(listItem(r.entryId, r.helperId, r.helperEmail, r.kind, H(r.keySha256)))) throw new Error(`${r.name} is in the list`);
}

// The helper's device seals a hand-off only to the request key it hashed
// itself when it took the commitment; the person's device wraps a half only
// to a helper key whose SHA-256 is the one its list holds. Each case is a
// real wrap: the ones to another key name that key, not the one kept.
const eveHandOff = seal({ recipient: "eve", purpose: 8, context: handOffContext, key: H(cleoEntry.helperHalf) });
const cleoNewKeyHalf = seal({ recipient: "cleo new helper", purpose: 7, context: cleoEntry.helperHalfWrap.context, key: H(cleoEntry.helperHalf) });
const sealTargets = [
  { name: "the hand-off, to the request key the helper's device kept", storedSha256: a1.requestKeySha256, key: "request", purpose: 8, context: handOffContext, wrap: handOffWrap.text, sealed: true },
  { name: "a hand-off to a key fetched later, against the hash the device kept", storedSha256: a1.requestKeySha256, key: "eve", purpose: 8, context: handOffContext, wrap: eveHandOff.text, sealed: false },
  { name: "Cleo's half, to the helper key Ben's list holds", storedSha256: cleoEntry.helperKeySha256, key: "cleo helper", purpose: 7, context: cleoEntry.helperHalfWrap.context, wrap: cleoEntry.helperHalfWrap.wrap, sealed: true },
  { name: "Cleo's half, to another key offered for Cleo", storedSha256: cleoEntry.helperKeySha256, key: "cleo new helper", purpose: 7, context: cleoEntry.helperHalfWrap.context, wrap: cleoNewKeyHalf.text, sealed: false },
].map((t) => {
  const raw = Buffer.from(t.wrap.slice(4), "base64");
  const named = hex(raw.subarray(8, HEADER_LEN));
  if (named !== hex(keyHash(t.key))) throw new Error(`${t.name}: the wrap names another key`);
  if ((named === t.storedSha256) !== t.sealed) throw new Error(`${t.name}`);
  if (!open(t.wrap, t.key, t.purpose, t.context).key) throw new Error(`${t.name}: doesn't open for its own key`);
  return { ...t, refusedAt: t.sealed ? null : "key hash" };
});

// A helping device shows now and then that it still holds its key: a MAC
// under the approval key (which only opening its half gives) over a label
// and the entry's id, each followed by a zero byte, then a 32-byte
// challenge from the server.
const ALIVE_LABEL = utf8("passbundle helper alive v1");
const aliveMac = (key, entryId, challenge) => hmac256(key, Buffer.concat([ALIVE_LABEL, zero, utf8(entryId), zero, challenge]));
const alive = {
  entry: cleoEntry.name,
  challenge: b64(bytes(0x71, 32)),
  mac: b64(aliveMac(H(cleoEntry.approvalKey), ids.cleoEntry, bytes(0x71, 32))),
  refusals: [
    { name: "for another challenge", entry: cleoEntry.name, challenge: b64(bytes(0x72, 32)) },
    { name: "checked under Dev's entry", entry: devEntry.name, challenge: b64(bytes(0x71, 32)) },
  ],
};
for (const r of alive.refusals) {
  if (b64(aliveMac(H(entryNamed(r.entry).approvalKey), entryNamed(r.entry).id, Buffer.from(r.challenge, "base64"))) === alive.mac) throw new Error(`${r.name} matches`);
}

// The order each device keeps, written as events and each device's answer.
// The typer (the helper's device when approving, the person's when
// confirming) takes the commitment with the full key it names and hashes
// that key itself; a device that took no earlier round of this request takes
// any round from 1 to 3 as its first (another helper taking a request over),
// and after that only the next round, never above 3, and one commitment a
// round. It freezes every input it doesn't make itself ("inputs") before it
// makes its nonce, takes the reveal only after its nonce and only for the
// current round, and a reveal that doesn't match, an input that changes, or
// a wrong number ends everything. The shower (the asking device, or the
// helper's when confirming) goes up one round at a time to 3, freezes the
// typer's nonce and every input it doesn't make itself before it reveals,
// reveals once a round, and a second, different nonce or a changed input
// ends everything.
function runTyper(c) {
  const st = { last: 0, stored: {}, inputs: {}, made: {}, revealed: {}, typed: {}, ended: false };
  return c.events.map((ev) => {
    let result;
    if (st.ended) result = "ended";
    else if (ev.type === "commit") {
      if (st.stored[ev.round]) result = "second commitment";
      else if (ev.round < 1 || ev.round > 3) result = "above 3";
      else if (st.last !== 0 && ev.round !== st.last + 1) result = "not next";
      else {
        st.stored[ev.round] = { keySha256: hex(keyHash(ev.key)), commitment: ev.commitment };
        st.last = ev.round;
        result = "ok";
      }
    } else if (ev.type === "inputs") {
      if (ev.round !== st.last) result = "not current";
      else if (st.inputs[ev.round] !== undefined && st.inputs[ev.round] !== ev.value) {
        st.ended = true;
        result = "inputs changed";
      } else {
        st.inputs[ev.round] = ev.value;
        result = "ok";
      }
    } else if (ev.type === "nonce") {
      if (ev.round !== st.last) result = "not current";
      else if (st.inputs[ev.round] === undefined) result = "no inputs";
      else if (st.made[ev.round]) result = "already made";
      else {
        st.made[ev.round] = true;
        result = "ok";
      }
    } else if (ev.type === "reveal") {
      const s = st.stored[ev.round];
      if (ev.round !== st.last || !s) result = "not current";
      else if (!st.made[ev.round]) result = "no nonce";
      else if (st.revealed[ev.round]) result = "already revealed";
      else {
        const nonce = Buffer.from(ev.nonce, "base64");
        const want = c.protocol === "approval" ? approvalCommitment(c.id, ev.round, H(s.keySha256), nonce) : confirmCommitment(c.id, ev.round, H(s.keySha256), nonce);
        if (b64(want) !== s.commitment) {
          st.ended = true;
          result = "commitment";
        } else {
          st.revealed[ev.round] = true;
          result = "ok";
        }
      }
    } else if (ev.type === "typed") {
      if (ev.round !== st.last || !st.revealed[ev.round]) result = "not current";
      else if (st.typed[ev.round]) result = "already typed";
      else {
        st.typed[ev.round] = true;
        if (ev.match) result = "ok";
        else {
          st.ended = true;
          result = "mismatch";
        }
      }
    } else throw new Error(`no event ${ev.type}`);
    if (result !== ev.expect) throw new Error(`${c.name}: ${JSON.stringify(ev)} gave ${result}`);
    return ev;
  });
}
function runShower(c) {
  const st = { last: 0, nonces: {}, inputs: {}, revealed: {}, ended: false };
  return c.events.map((ev) => {
    let result;
    if (st.ended) result = "ended";
    else if (ev.type === "commit") {
      if (ev.round > 3) result = "above 3";
      else if (ev.round !== st.last + 1) result = "not next";
      else {
        st.last = ev.round;
        result = "ok";
      }
    } else if (ev.type === "typerNonce") {
      if (ev.round !== st.last) result = "not current";
      else if (st.nonces[ev.round] && st.nonces[ev.round] !== ev.nonce) {
        st.ended = true;
        result = "second nonce";
      } else {
        st.nonces[ev.round] = ev.nonce;
        result = "ok";
      }
    } else if (ev.type === "inputs") {
      if (ev.round !== st.last) result = "not current";
      else if (st.inputs[ev.round] !== undefined && st.inputs[ev.round] !== ev.value) {
        st.ended = true;
        result = "inputs changed";
      } else {
        st.inputs[ev.round] = ev.value;
        result = "ok";
      }
    } else if (ev.type === "reveal") {
      if (ev.round !== st.last) result = "not current";
      else if (!st.nonces[ev.round]) result = "no nonce";
      else if (st.inputs[ev.round] === undefined) result = "no inputs";
      else if (st.revealed[ev.round]) result = "already revealed";
      else {
        st.revealed[ev.round] = true;
        result = "ok";
      }
    } else throw new Error(`no event ${ev.type}`);
    if (result !== ev.expect) throw new Error(`${c.name}: ${JSON.stringify(ev)} gave ${result}`);
    return ev;
  });
}
// The inputs a device freezes, written as the SHA-256 of what it took, so a
// case only needs to say whether two sets are the same.
const inputsOf = (...parts) => hex(sha256(utf8(parts.join("\u0000"))));
const helperInputs = inputsOf(ids.request, a1.requestKeySha256);
const askerInputs = inputsOf(a1.entryId, a1.personId, a1.personKeySha256, a1.helperId);
const askerInputsLied = inputsOf(a1.entryId, a1.personId, a1.personKeySha256, ids.dev);
const commitFor = (round, nonce, key = "request") => b64(approvalCommitment(ids.request, round, keyHash(key), nonce));
const n = (x) => b64(bytes(x, 32));
const opened = (round, nonceByte, extra = []) => [
  { type: "commit", round, key: "request", commitment: commitFor(round, bytes(nonceByte, 32)), expect: "ok" },
  { type: "inputs", round, value: helperInputs, expect: "ok" },
  { type: "nonce", round, expect: "ok" },
  ...extra,
];
const typerCases = [
  {
    name: "one round, in order",
    events: [...opened(1, 0x11), { type: "reveal", round: 1, nonce: n(0x11), expect: "ok" }, { type: "typed", round: 1, match: true, expect: "ok" }],
  },
  {
    name: "three rounds, one after another",
    events: [
      ...opened(1, 0x11),
      { type: "reveal", round: 1, nonce: n(0x11), expect: "ok" },
      ...opened(2, 0x12),
      { type: "reveal", round: 2, nonce: n(0x12), expect: "ok" },
      ...opened(3, 0x13),
      { type: "reveal", round: 3, nonce: n(0x13), expect: "ok" },
      { type: "typed", round: 3, match: true, expect: "ok" },
    ],
  },
  {
    name: "another helper takes the request over at round 2",
    events: [
      ...opened(2, 0x12),
      { type: "reveal", round: 2, nonce: n(0x12), expect: "ok" },
      { type: "commit", round: 3, key: "request", commitment: commitFor(3, bytes(0x13, 32)), expect: "ok" },
      { type: "commit", round: 4, key: "request", commitment: commitFor(4, bytes(0x14, 32)), expect: "above 3" },
    ],
  },
  {
    name: "a second commitment for round 1, after the nonce was made",
    events: [
      ...opened(1, 0x11),
      { type: "commit", round: 1, key: "eve", commitment: commitFor(1, bytes(0x18, 32), "eve"), expect: "second commitment" },
      { type: "reveal", round: 1, nonce: n(0x18), expect: "commitment" },
    ],
  },
  {
    name: "a round skipped after taking one",
    events: [...opened(1, 0x11), { type: "commit", round: 3, key: "request", commitment: commitFor(3, bytes(0x13, 32)), expect: "not next" }],
  },
  {
    name: "a fourth round",
    events: [...opened(1, 0x11), ...opened(2, 0x12), ...opened(3, 0x13), { type: "commit", round: 4, key: "request", commitment: commitFor(4, bytes(0x14, 32)), expect: "above 3" }],
  },
  {
    name: "the nonce asked for before the inputs are frozen",
    events: [
      { type: "commit", round: 1, key: "request", commitment: commitFor(1, bytes(0x11, 32)), expect: "ok" },
      { type: "nonce", round: 1, expect: "no inputs" },
      { type: "inputs", round: 1, value: helperInputs, expect: "ok" },
      { type: "nonce", round: 1, expect: "ok" },
    ],
  },
  {
    name: "an input that changes after the nonce ends it",
    events: [
      ...opened(1, 0x11),
      { type: "inputs", round: 1, value: helperInputs, expect: "ok" },
      { type: "inputs", round: 1, value: inputsOf(ids.otherRequest, a1.requestKeySha256), expect: "inputs changed" },
      { type: "reveal", round: 1, nonce: n(0x11), expect: "ended" },
    ],
  },
  {
    name: "a reveal before the nonce",
    events: [
      { type: "commit", round: 1, key: "request", commitment: commitFor(1, bytes(0x11, 32)), expect: "ok" },
      { type: "inputs", round: 1, value: helperInputs, expect: "ok" },
      { type: "reveal", round: 1, nonce: n(0x11), expect: "no nonce" },
    ],
  },
  {
    name: "a reveal that doesn't match its commitment ends the request",
    events: [...opened(1, 0x11), { type: "reveal", round: 1, nonce: n(0x19), expect: "commitment" }, { type: "reveal", round: 1, nonce: n(0x11), expect: "ended" }],
  },
  {
    name: "a reveal for an earlier round",
    events: [...opened(1, 0x11), ...opened(2, 0x12), { type: "reveal", round: 1, nonce: n(0x11), expect: "not current" }],
  },
  {
    name: "a number typed before the reveal",
    events: [...opened(1, 0x11), { type: "typed", round: 1, match: true, expect: "not current" }],
  },
  {
    name: "a wrong number ends the request",
    events: [
      ...opened(1, 0x11),
      { type: "reveal", round: 1, nonce: n(0x11), expect: "ok" },
      { type: "typed", round: 1, match: false, expect: "mismatch" },
      { type: "commit", round: 2, key: "request", commitment: commitFor(2, bytes(0x12, 32)), expect: "ended" },
      { type: "typed", round: 1, match: true, expect: "ended" },
    ],
  },
  {
    name: "two numbers typed in one round",
    events: [...opened(1, 0x11), { type: "reveal", round: 1, nonce: n(0x11), expect: "ok" }, { type: "typed", round: 1, match: true, expect: "ok" }, { type: "typed", round: 1, match: true, expect: "already typed" }],
  },
].map((c) => ({ ...c, role: "typer", protocol: "approval", id: ids.request, events: runTyper({ ...c, protocol: "approval", id: ids.request }) }));
const confirmCase = {
  name: "confirming: the person's device as the typer",
  role: "typer",
  protocol: "confirm",
  id: ids.cleoEntry,
  events: [
    { type: "commit", round: 1, key: "cleo helper", commitment: confirms[0].commitment, expect: "ok" },
    { type: "inputs", round: 1, value: inputsOf(ids.cleoEntry, ids.cleo, emails.cleo), expect: "ok" },
    { type: "nonce", round: 1, expect: "ok" },
    { type: "reveal", round: 1, nonce: confirmBase.helperNonce, expect: "ok" },
    { type: "typed", round: 1, match: true, expect: "ok" },
  ],
};
confirmCase.events = runTyper(confirmCase);
const showerCases = [
  {
    name: "reveal only after holding the typer's nonce and every input",
    events: [
      { type: "commit", round: 1, expect: "ok" },
      { type: "reveal", round: 1, expect: "no nonce" },
      { type: "typerNonce", round: 1, nonce: n(0x33), expect: "ok" },
      { type: "reveal", round: 1, expect: "no inputs" },
      { type: "inputs", round: 1, value: askerInputs, expect: "ok" },
      { type: "reveal", round: 1, expect: "ok" },
      { type: "reveal", round: 1, expect: "already revealed" },
    ],
  },
  {
    name: "a second, different typer nonce ends it",
    events: [
      { type: "commit", round: 1, expect: "ok" },
      { type: "typerNonce", round: 1, nonce: n(0x33), expect: "ok" },
      { type: "typerNonce", round: 1, nonce: n(0x33), expect: "ok" },
      { type: "typerNonce", round: 1, nonce: n(0x37), expect: "second nonce" },
      { type: "reveal", round: 1, expect: "ended" },
    ],
  },
  {
    name: "an input the server changes after the reveal ends it (another helper's id)",
    events: [
      { type: "commit", round: 1, expect: "ok" },
      { type: "typerNonce", round: 1, nonce: n(0x33), expect: "ok" },
      { type: "inputs", round: 1, value: askerInputs, expect: "ok" },
      { type: "reveal", round: 1, expect: "ok" },
      { type: "inputs", round: 1, value: askerInputsLied, expect: "inputs changed" },
      { type: "commit", round: 2, expect: "ended" },
    ],
  },
  {
    name: "rounds one at a time, at most three",
    events: [
      { type: "commit", round: 2, expect: "not next" },
      { type: "commit", round: 1, expect: "ok" },
      { type: "typerNonce", round: 2, nonce: n(0x33), expect: "not current" },
      { type: "commit", round: 2, expect: "ok" },
      { type: "commit", round: 3, expect: "ok" },
      { type: "commit", round: 4, expect: "above 3" },
    ],
  },
].map((c) => ({ ...c, role: "shower", events: runShower(c) }));
const order = [...typerCases, confirmCase, ...showerCases];

// Wraps opening must refuse, named as hybrid-wrap-v1.json names where; the
// stages piece 1 pins already aren't repeated.
const cleoWrap = cleoEntry.helperHalfWrap.wrap;
const cleoCtx = cleoEntry.helperHalfWrap.context;
const legacyForCleo = seal({ recipient: "cleo helper", purpose: 3, context: ["2c5f8b1e-4a7d-4c0f-93e6-9d2a5c8f1b4a", ids.ben, ids.cleo], key: userKeys.ben });
const relabeled = (() => {
  const raw = Buffer.from(legacyForCleo.text.slice(4), "base64");
  raw[7] = 7;
  return `pq1.${b64(raw)}`;
})();
const sealedAs8 = seal({ recipient: "cleo helper", purpose: 7, sealPurpose: 8, context: cleoCtx, key: H(cleoEntry.helperHalf) });
const withField = (ctx, i, v) => ctx.map((x, j) => (j === i ? v : x));
const refusals = [
  { name: "Cleo's half read as a hand-off", wrap: cleoWrap, reader: "cleo helper", purpose: 8, context: cleoCtx, refusedAt: "purpose" },
  { name: "the hand-off read as a helper's half", wrap: handOff.wrap, reader: "request", purpose: 7, context: handOffContext, refusedAt: "purpose" },
  { name: "a legacy contact's wrap where a helper's half belongs", wrap: legacyForCleo.text, reader: "cleo helper", purpose: 7, context: cleoCtx, refusedAt: "purpose" },
  { name: "Cleo's half read as a legacy contact's wrap", wrap: cleoWrap, reader: "cleo helper", purpose: 3, context: cleoCtx, refusedAt: "purpose" },
  { name: "Cleo's half read by Dev's helper key", wrap: cleoWrap, reader: "dev helper", purpose: 7, context: withField(cleoCtx, 2, ids.dev), refusedAt: "recipient" },
  { name: "Cleo's half read by her new helper key", wrap: cleoWrap, reader: "cleo new helper", purpose: 7, context: cleoCtx, refusedAt: "recipient" },
  { name: "the hand-off read by the other request's key", wrap: handOff.wrap, reader: "other request", purpose: 8, context: withField(handOffContext, 0, ids.otherRequest), refusedAt: "recipient" },
  { name: "a legacy contact's wrap with its purpose byte changed to 7", wrap: relabeled, reader: "cleo helper", purpose: 7, context: cleoCtx, refusedAt: "open" },
  { name: "sealed as a hand-off, its header says helper's half", wrap: sealedAs8.text, reader: "cleo helper", purpose: 7, context: cleoCtx, refusedAt: "open" },
  { name: "Cleo's half for another entry", wrap: cleoWrap, reader: "cleo helper", purpose: 7, context: withField(cleoCtx, 0, ids.devEntry), refusedAt: "open" },
  { name: "Cleo's half for another person", wrap: cleoWrap, reader: "cleo helper", purpose: 7, context: withField(cleoCtx, 1, ids.carl), refusedAt: "open" },
  { name: "Cleo's half for another person's key", wrap: cleoWrap, reader: "cleo helper", purpose: 7, context: withField(cleoCtx, 3, hex(keyHash("carl account"))), refusedAt: "open" },
  { name: "Cleo's half with the ids swapped", wrap: cleoWrap, reader: "cleo helper", purpose: 7, context: [ids.cleoEntry, ids.cleo, ids.ben, hex(benKeyHash)], refusedAt: "open" },
  { name: "Cleo's half without the person's key hash", wrap: cleoWrap, reader: "cleo helper", purpose: 7, context: cleoCtx.slice(0, 3), refusedAt: "open" },
  { name: "the hand-off for another request", wrap: handOff.wrap, reader: "request", purpose: 8, context: withField(handOffContext, 0, ids.otherRequest), refusedAt: "open" },
  { name: "the hand-off for another entry", wrap: handOff.wrap, reader: "request", purpose: 8, context: withField(handOffContext, 1, ids.carlEntry), refusedAt: "open" },
  { name: "the hand-off for another person", wrap: handOff.wrap, reader: "request", purpose: 8, context: withField(handOffContext, 2, ids.carl), refusedAt: "open" },
  { name: "the hand-off from another helper", wrap: handOff.wrap, reader: "request", purpose: 8, context: withField(handOffContext, 3, ids.dev), refusedAt: "open" },
  { name: "the hand-off for another person's key", wrap: handOff.wrap, reader: "request", purpose: 8, context: withField(handOffContext, 4, hex(keyHash("carl account"))), refusedAt: "open" },
  { name: "the hand-off with the request id in capitals", wrap: handOff.wrap, reader: "request", purpose: 8, context: withField(handOffContext, 0, ids.request.toUpperCase()), refusedAt: "open" },
].map((r) => {
  const got = open(r.wrap, r.reader, r.purpose, r.context);
  if (got.refusedAt !== r.refusedAt) throw new Error(`${r.name}: refused at ${got.refusedAt}, not ${r.refusedAt}`);
  return { ...r, outcome: "damaged" };
});

// The forms the server takes before it stores one (it opens neither): a
// helper's half is a wrap of purpose 7 whose recipient hash names the
// helper's current helper key; a hand-off is a wrap of purpose 8 whose
// recipient hash names the request's key. Nonces, commitments, and approval
// MACs are standard base64 of 32 bytes.
const formOf = (text, purpose, recipient) => {
  if (!text.startsWith("pq1.")) return false;
  const raw = strictB64(text.slice(4));
  return !!raw && raw.length === WRAP_LEN && raw[0] === FORMAT && raw.readUInt16BE(1) === KEM && raw.readUInt16BE(3) === KDF &&
    raw.readUInt16BE(5) === AEAD && raw[7] === purpose && raw.subarray(8, HEADER_LEN).equals(sha256(pubOf(recipient)));
};
const forms = {
  helperHalves: [
    { name: "Cleo's", value: cleoWrap, helperKey: "cleo helper", valid: true },
    { name: "Cleo's, against Dev's helper key", value: cleoWrap, helperKey: "dev helper", valid: false },
    { name: "Cleo's old one, against her new helper key", value: cleoWrap, helperKey: "cleo new helper", valid: false },
    { name: "a legacy contact's wrap to Cleo's helper key", value: legacyForCleo.text, helperKey: "cleo helper", valid: false },
    { name: "a hand-off", value: handOff.wrap, helperKey: "cleo helper", valid: false },
    { name: "a type 4 string", value: "4.AAAA", helperKey: "cleo helper", valid: false },
  ],
  handOffs: [
    { name: "Cleo's for Ben's request", value: handOff.wrap, request: "request", valid: true },
    { name: "against the other request's key", value: handOff.wrap, request: "other request", valid: false },
    { name: "a helper's half", value: cleoWrap, request: "request", valid: false },
    { name: "empty", value: "", request: "request", valid: false },
  ],
  thirtyTwoBytes: [
    { name: "a nonce", value: a1.askerNonce, valid: true },
    { name: "a commitment", value: a1.commitment, valid: true },
    { name: "an approval MAC", value: a1.approvalMac, valid: true },
    { name: "31 bytes", value: b64(bytes(0x11, 31)), valid: false },
    { name: "base64url", value: b64url(bytes(0xfb, 32)), valid: false },
    { name: "empty", value: "", valid: false },
  ],
};
for (const f of forms.helperHalves) if (formOf(f.value, 7, f.helperKey) !== f.valid) throw new Error(`form ${f.name}`);
for (const f of forms.handOffs) if (formOf(f.value, 8, f.request) !== f.valid) throw new Error(`form ${f.name}`);
for (const f of forms.thirtyTwoBytes) if (((strictB64(f.value) ?? Buffer.alloc(0)).length === 32) !== f.valid) throw new Error(`form ${f.name}`);

const out = {
  description:
    "Recovery helpers, version 1 (DESIGN.md, Getting back into a personal account): each entry's halves, the helper's half wrapped to the helper's helper key (purpose 7), the server's half and approval key sealed with the helpers' seal key, the key wrap, and the helper's pin under a key from the helper key's seed; the person's helper lists with their counters; the bound comparisons for confirming a helper and approving a request (six digits from a commitment and both nonces), with numbers that differ when one input changes and commitments that mustn't check; the MACs on opening, approving, denying, and a wrong number; the hand-off (purpose 8); the user key recovered and checked against the bound key hash; keys a device must refuse to seal to; a key change on either side; a replaced helper key; each device's order rules; what must be refused; and the forms the server takes. Hybrid keys and KEM outputs from official/concrete-hybrid-kems-04-b3.json. Made by make-recovery-helpers-v1.mjs.",
  suite: { format: FORMAT, kem: KEM, kdf: KDF, aead: AEAD, wrapBytes: WRAP_LEN, prefix: "pq1." },
  purposes: [7, 8].map((p) => ({ purpose: p, name: PURPOSES[p], info: hex(infoFor(p)) })),
  derivation: {
    helperSalt: HELPER_SALT.toString("utf8"),
    approvalSalt: APPROVAL_SALT.toString("utf8"),
    numberLabel: NUMBER_LABEL.toString("utf8"),
    confirmLabel: CONFIRM_LABEL.toString("utf8"),
    sealLabel: SEAL_LABEL,
    listLabel: LIST_LABEL.toString("utf8"),
    helperPinLabel: HELPED_LABEL.toString("utf8"),
    macLabels: MAC_LABELS,
    aliveLabel: ALIVE_LABEL.toString("utf8"),
    digits: 6,
    rounds: 3,
  },
  seal: { secret: b64(sealSecret), key: hex(sealKey) },
  keys,
  entries,
  confirms,
  confirmDiffers,
  approvals,
  approvalDiffers,
  commitmentRefusals,
  macRefusals,
  handOff,
  recovery,
  fakeRecovery,
  halvesRefused,
  sealRefusals,
  pinRefusals,
  helperKeyChange,
  lists,
  listRefusals,
  listEntryRefusals,
  sealTargets,
  alive,
  keyChange,
  replacedHelperKey: afterReplace,
  order,
  refusals,
  forms,
};
process.stdout.write(`${JSON.stringify(out, null, 2)}\n`);
